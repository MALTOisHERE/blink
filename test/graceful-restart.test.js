'use strict';

// ── Graceful-restart snapshot ────────────────────────────────────────────────
// Verifies the graceful-restart snapshot round trip: pending secrets and
// rate-limiter usage counts must survive a deploy instead of silently
// resetting. A real SIGTERM can't drive this reliably across platforms
// (Windows in particular doesn't deliver it to a child process the way
// POSIX does), so this calls the exported save functions directly — the
// same ones the real shutdown handler calls — then re-requires the module
// fresh against the same snapshot files to simulate the new process
// starting up, exactly as `loadSecretsSnapshot`/`loadRateLimitsSnapshot` do
// on every real boot.
const path = require('node:path');
const fs   = require('node:fs');

const TMP_DIR = __dirname;
const SECRETS_SNAPSHOT_FILE     = path.join(TMP_DIR, '.tmp-secrets-snapshot.json');
const RATE_LIMITS_SNAPSHOT_FILE = path.join(TMP_DIR, '.tmp-rate-limits-snapshot.json');

process.env.NODE_ENV                  = 'test';
process.env.SECRET_KEY                = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY                = 'deadbeef'.repeat(8);
process.env.SECRETS_SNAPSHOT_FILE     = SECRETS_SNAPSHOT_FILE;
process.env.RATE_LIMITS_SNAPSHOT_FILE = RATE_LIMITS_SNAPSHOT_FILE;
process.env.CREATE_RATE_LIMIT         = '1000';
process.env.READ_RATE_LIMIT           = '1000';
process.env.USAGE_RATE_LIMIT          = '2';

const { describe, test, after } = require('node:test');
const assert                    = require('node:assert/strict');
const request                   = require('supertest');
const { hashK1Header, makePayload, clientDecrypt } = require('./helpers');

const SERVER_PATH = require.resolve('../server');

// What a new process starts without: every module of the server, except the
// logger, whose process-wide hooks and open file must exist once.
function forgetServer() {
  const lib = path.join(__dirname, '..', 'lib');
  for (const file of Object.keys(require.cache)) {
    if (file === SERVER_PATH || (file.startsWith(lib) && !file.endsWith('logger.js'))) delete require.cache[file];
  }
}

function cleanupSnapshotFiles() {
  for (const f of [SECRETS_SNAPSHOT_FILE, RATE_LIMITS_SNAPSHOT_FILE, SECRETS_SNAPSHOT_FILE + '.tmp', RATE_LIMITS_SNAPSHOT_FILE + '.tmp']) {
    try { fs.unlinkSync(f); } catch {}
  }
}
after(cleanupSnapshotFiles);

describe('Graceful-restart snapshot', () => {
  test('a pending secret and the daily usage count both survive a simulated restart', async () => {
    cleanupSnapshotFiles();

    // ── "Before the deploy" ──────────────────────────────────────────────
    const before = require(SERVER_PATH);
    const { payload, k1, plaintext } = makePayload('still here after the restart');
    const createRes = await request(before.app).post('/api/secret').send(payload);
    assert.equal(createRes.status, 201);
    const { id } = createRes.body;

    // Use up the daily limit (2) so the restored count can be
    // checked precisely: the secret above was create #1, this is #2.
    const secondCreate = await request(before.app).post('/api/secret').send(makePayload('second').payload);
    assert.equal(secondCreate.status, 201);

    assert.equal(before.secrets.size, 2, 'both secrets should still be pending (unviewed)');

    before.saveSecretsSnapshot();
    before.saveRateLimitsSnapshot();
    assert.ok(fs.existsSync(SECRETS_SNAPSHOT_FILE), 'secrets snapshot file should have been written');
    assert.ok(fs.existsSync(RATE_LIMITS_SNAPSHOT_FILE), 'rate-limits snapshot file should have been written');

    const savedSecrets = JSON.parse(fs.readFileSync(SECRETS_SNAPSHOT_FILE, 'utf8'));
    assert.equal(savedSecrets.length, 2);
    assert.ok(savedSecrets.some(([savedId]) => savedId === id));

    const savedLimits = JSON.parse(fs.readFileSync(RATE_LIMITS_SNAPSHOT_FILE, 'utf8'));
    assert.ok(Array.isArray(savedLimits.usage), 'usage limiter state should be serialized by name');

    // ── Simulate the process exiting and a fresh one starting up ──────────
    forgetServer();
    const after_ = require(SERVER_PATH);

    // The snapshot is single-use: loaded once, then deleted immediately.
    assert.ok(!fs.existsSync(SECRETS_SNAPSHOT_FILE), 'secrets snapshot should be consumed after loading');
    assert.ok(!fs.existsSync(RATE_LIMITS_SNAPSHOT_FILE), 'rate-limits snapshot should be consumed after loading');

    // The pending secret survived and still decrypts correctly.
    const revealRes = await request(after_.app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
    assert.equal(revealRes.status, 200);
    assert.equal(clientDecrypt(revealRes.body.ciphertext, revealRes.body.iv, k1, revealRes.body.k2), plaintext);

    // The daily count (2 used, limit 2) carried over, not reset to 0 -
    // a 3rd create should be rejected immediately on the restored process.
    const thirdCreate = await request(after_.app).post('/api/secret').send(makePayload('third').payload);
    assert.equal(thirdCreate.status, 429);
  });

  test('an already-expired secret in the snapshot is dropped, not restored', async () => {
    cleanupSnapshotFiles();
    forgetServer(); // fresh instance - the previous test left its rate-limit counters exhausted
    const mod = require(SERVER_PATH);
    const { payload } = makePayload('about to expire');
    const createRes = await request(mod.app).post('/api/secret').send(payload);
    assert.equal(createRes.status, 201);
    const { id } = createRes.body;

    // Force it into the past directly on the live Map, then snapshot it.
    mod.secrets.get(id).expiresAt = Date.now() - 1000;
    mod.saveSecretsSnapshot();
    mod.saveRateLimitsSnapshot();

    forgetServer();
    const fresh = require(SERVER_PATH);
    assert.equal(fresh.secrets.has(id), false, 'an expired secret should not be restored into the new process');
  });

  test('a corrupted (non-JSON) snapshot file is discarded, not crashed on', async () => {
    cleanupSnapshotFiles();
    fs.writeFileSync(SECRETS_SNAPSHOT_FILE, 'this is not json{{{');

    forgetServer();
    const mod = require(SERVER_PATH); // must not throw
    assert.equal(mod.secrets.size, 0);
  });

  test('a snapshot whose top level is not an array is discarded, not crashed on', async () => {
    cleanupSnapshotFiles();
    fs.writeFileSync(SECRETS_SNAPSHOT_FILE, JSON.stringify({ not: 'an array' }));

    forgetServer();
    const mod = require(SERVER_PATH);
    assert.equal(mod.secrets.size, 0);
  });

  test('malformed entries in an otherwise-valid snapshot are skipped individually, a well-formed one alongside them still restores', async () => {
    cleanupSnapshotFiles();

    const before = require(SERVER_PATH);
    const { payload } = makePayload('the one good entry');
    const createRes = await request(before.app).post('/api/secret').send(payload);
    assert.equal(createRes.status, 201);
    const goodId = createRes.body.id;
    const goodEntry = [...before.secrets.entries()].find(([id]) => id === goodId);

    const future = Date.now() + 3_600_000;
    const handCrafted = [
      goodEntry,
      ['not-a-uuid', { ciphertext: 'YWJj', iv: 'YWJj', k2: 'YWJj', expiresAt: future, viewsLeft: 1, otpAttempts: 0, passAttempts: 0, isFile: false }],
      ['11111111-1111-4111-8111-111111111111', { ciphertext: 123, iv: 'YWJj', k2: 'YWJj', expiresAt: future, viewsLeft: 1, otpAttempts: 0, passAttempts: 0, isFile: false }], // ciphertext wrong type
      ['22222222-2222-4222-8222-222222222222', { iv: 'YWJj', k2: 'YWJj', expiresAt: future, viewsLeft: 1, otpAttempts: 0, passAttempts: 0, isFile: false }], // ciphertext missing
      ['33333333-3333-4333-8333-333333333333', { ciphertext: 'YWJj', iv: 'YWJj', k2: 'YWJj', expiresAt: future, viewsLeft: -1, otpAttempts: 0, passAttempts: 0, isFile: false }], // negative viewsLeft
      'not even a pair',
      null,
    ];
    fs.writeFileSync(SECRETS_SNAPSHOT_FILE, JSON.stringify(handCrafted));

    forgetServer();
    const mod = require(SERVER_PATH); // must not throw despite the garbage entries
    assert.equal(mod.secrets.size, 1, 'only the one well-formed entry should have been restored');
    assert.ok(mod.secrets.has(goodId));
  });

  test('an entry whose protection is damaged is dropped, not restored without it', async () => {
    cleanupSnapshotFiles();
    forgetServer();
    const before = require(SERVER_PATH);
    const { payload } = makePayload('behind a passphrase');
    const { id } = (await request(before.app).post('/api/secret').send({ ...payload, passphrase: 'open sesame' })).body;
    const good = before.secrets.get(id);

    const damaged = {
      'no passphrase hash':     { passHash: undefined },
      'a hash without its salt': { passSalt: null },
      'a salt without its hash': { passHash: null },
      'a hash cut short':        { passHash: good.passHash.slice(2) },
      'a hash of another type':  { passHash: 7 },
      'no code hash field':      { otpHash: undefined },
      'a code hash cut short':   { otpHash: 'abcd' },
      'an address of another type': { notifyEmail: ['a@example.com'] },
      'a file name of another type': { filename: {} },
      'a file type of another type': { mimetype: 5 },
    };
    for (const [what, change] of Object.entries(damaged)) {
      fs.writeFileSync(SECRETS_SNAPSHOT_FILE, JSON.stringify([[id, { ...good, ...change }]]));
      forgetServer();
      assert.equal(require(SERVER_PATH).secrets.size, 0, what);
    }

    fs.writeFileSync(SECRETS_SNAPSHOT_FILE, JSON.stringify([[id, good]]));
    forgetServer();
    assert.ok(require(SERVER_PATH).secrets.has(id), 'the undamaged entry restores');
  });
});
