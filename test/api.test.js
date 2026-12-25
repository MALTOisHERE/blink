'use strict';

// ── Core secret create/reveal flow ──────────────────────────────────────────
// Payload validation on POST /api/secret, the full create-then-reveal round
// trip, view-once deletion, and GET /api/stats. See secret-options.test.js
// for passphrase/multi-view/7-day expiry and otp.test.js for the email-OTP
// gate - both build secrets through this same endpoint.
//
// Set env vars before requiring server (K3/K4/rates read at module load)
process.env.NODE_ENV          = 'test';
process.env.SECRET_KEY        = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY        = 'deadbeef'.repeat(8); // 64 hex chars = 32 bytes
process.env.CREATE_RATE_LIMIT     = '1000';
process.env.READ_RATE_LIMIT       = '1000';
process.env.USAGE_RATE_LIMIT      = '1000';

const { describe, test } = require('node:test');
const assert             = require('node:assert/strict');
const crypto             = require('node:crypto');
const request            = require('supertest');
const { app }            = require('../server');

function sha256B64(buf) {
  return crypto.createHash('sha256').update(buf).digest('base64');
}

// SHA-256(K1) as a base64 string - what's actually sent in X-Key-Hash,
// since K1 itself never crosses the network. Callers that only have a k1
// base64 string (not the full makePayload() result) use this directly.
function hashK1Header(k1B64) {
  return sha256B64(Buffer.from(k1B64, 'base64'));
}

// Build a valid AES-256-GCM payload matching what the browser sends
function makePayload(plaintext = 'test secret value') {
  const key = crypto.randomBytes(32);
  const iv  = crypto.randomBytes(12);
  const k1  = crypto.randomBytes(32);
  const k2  = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) k2[i] = key[i] ^ k1[i];

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc    = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag    = cipher.getAuthTag();

  return {
    payload: {
      ciphertext: Buffer.concat([enc, tag]).toString('base64'),
      iv:         iv.toString('base64'),
      k2:         k2.toString('base64'),
      k1Hash:     sha256B64(k1),
    },
    k1: k1.toString('base64'),
    plaintext,
  };
}

// Mirrors clientDecrypt() in public/view.js - the server never decrypts,
// so tests reveal a secret and then do this themselves, same as a real
// recipient's browser would, to verify the full round trip actually works.
function clientDecrypt(ciphertextB64, ivB64, k1B64, k2B64) {
  const k1  = Buffer.from(k1B64, 'base64');
  const k2  = Buffer.from(k2B64, 'base64');
  const key = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) key[i] = k1[i] ^ k2[i];
  const ctWithTag = Buffer.from(ciphertextB64, 'base64');
  const tag = ctWithTag.subarray(ctWithTag.length - 16);
  const ct  = ctWithTag.subarray(0, ctWithTag.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

describe('POST /api/secret', () => {
  test('creates a secret and returns a UUID', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').send(payload);
    assert.equal(res.status, 201);
    assert.match(res.body.id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
  });

  test('rejects a payload with missing fields', async () => {
    const res = await request(app).post('/api/secret').send({ ciphertext: 'abc' });
    assert.equal(res.status, 400);
  });

  test('rejects an invalid iv length', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').send({ ...payload, iv: 'tooshort' });
    assert.equal(res.status, 400);
  });

  test('rejects an invalid k2 length', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').send({ ...payload, k2: 'tooshort' });
    assert.equal(res.status, 400);
  });

  test('rejects ciphertext that is too short', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').send({ ...payload, ciphertext: 'abc' });
    assert.equal(res.status, 400);
  });

  test('accepts all valid expiresIn values', async () => {
    for (const expiresIn of [1, 6, 24, 48]) {
      const { payload } = makePayload();
      const res = await request(app).post('/api/secret').send({ ...payload, expiresIn });
      assert.equal(res.status, 201, `expiresIn=${expiresIn} should be accepted`);
    }
  });

  test('ignores an invalid expiresIn and falls back to 48h', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').send({ ...payload, expiresIn: 999 });
    assert.equal(res.status, 201);
  });
});

describe('GET /api/secret/:id', () => {
  test('returns 400 for a non-UUID id', async () => {
    const key = hashK1Header(Buffer.alloc(32).toString('base64'));
    const res = await request(app).get('/api/secret/not-a-uuid').set('X-Key-Hash', key);
    assert.equal(res.status, 400);
  });

  test('returns 400 when the X-Key-Hash header is missing', async () => {
    const res = await request(app).get('/api/secret/00000000-0000-4000-8000-000000000000');
    assert.equal(res.status, 400);
  });

  test('returns 404 for an unknown id', async () => {
    const key = hashK1Header(Buffer.alloc(32).toString('base64'));
    const res = await request(app)
      .get('/api/secret/00000000-0000-4000-8000-000000000000')
      .set('X-Key-Hash', key);
    assert.equal(res.status, 404);
  });

  test('full create then reveal flow decrypts plaintext correctly, client-side', async () => {
    const { payload, k1, plaintext } = makePayload('super secret password 123!');

    const createRes = await request(app).post('/api/secret').send(payload);
    assert.equal(createRes.status, 201);

    const revealRes = await request(app)
      .get(`/api/secret/${createRes.body.id}`)
      .set('X-Key-Hash', hashK1Header(k1));
    assert.equal(revealRes.status, 200);
    // The server never returns plaintext - only ciphertext/iv/k2, which the
    // recipient's browser (simulated here) combines with K1 to decrypt.
    assert.equal(typeof revealRes.body.plaintext, 'undefined');
    assert.equal(clientDecrypt(revealRes.body.ciphertext, revealRes.body.iv, k1, revealRes.body.k2), plaintext);
  });

  test('secret is deleted after the first reveal (view once)', async () => {
    const { payload, k1 } = makePayload('one-time secret');

    const createRes = await request(app).post('/api/secret').send(payload);
    assert.equal(createRes.status, 201);
    const { id } = createRes.body;

    const first = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
    assert.equal(first.status, 200);

    const second = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
    assert.equal(second.status, 404);
  });

  test('returns 400 when a wrong key is provided', async () => {
    const { payload } = makePayload('secret');
    const createRes = await request(app).post('/api/secret').send(payload);
    assert.equal(createRes.status, 201);

    const wrongKey = crypto.randomBytes(32).toString('base64');
    const res = await request(app)
      .get(`/api/secret/${createRes.body.id}`)
      .set('X-Key-Hash', hashK1Header(wrongKey));
    assert.equal(res.status, 400); // key hash doesn't match
  });
});

describe('GET /api/stats', () => {
  test('returns a numeric secretsCreated count', async () => {
    const res = await request(app).get('/api/stats');
    assert.equal(res.status, 200);
    assert.equal(typeof res.body.secretsCreated, 'number');
  });
});

// The process holds every pending secret in memory, so a request that ends it
// destroys them all: anything unexpected must end as an error response.
describe('POST /api/secret with input it cannot handle', () => {
  const notANumber = { valueOf: 1, toString: 1 }; // Number() throws on this

  test('an object as views is rejected', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').timeout(2000).send({ ...payload, views: notANumber });
    assert.equal(res.status, 400);
  });

  test('an object as expiresIn falls back to the default expiry', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').timeout(2000).send({ ...payload, expiresIn: notANumber });
    assert.equal(res.status, 201);
  });

  test('an unexpected error while creating is a 500, and the server lives on', async (t) => {
    const failing = t.mock.method(crypto, 'randomUUID', () => { throw new Error('unexpected'); });
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').timeout(2000).send(payload);
    assert.equal(res.status, 500);
    failing.mock.restore();
    assert.equal((await request(app).post('/api/secret').send(payload)).status, 201);
  });
});
