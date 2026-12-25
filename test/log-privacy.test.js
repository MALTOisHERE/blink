'use strict';

// ── What the logs must not hold ──────────────────────────────────────────────
// The privacy page promises it: no full secret id, nothing a visitor typed, and
// no IP address except that of a visitor who goes over a limit. Runs a real
// server and reads everything it logged.
const { spawn } = require('node:child_process');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const { test }   = require('node:test');
const assert     = require('node:assert/strict');
const { hashK1Header, makePayload } = require('./helpers');

const PORT = 39737;
const IP     = '203.0.113.77';
const ABUSER = '203.0.113.99';

test('the logs name a visitor who goes over a limit, and nobody else', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blink-logs-'));
  const server = spawn(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'),
    env: {
      ...process.env, NODE_ENV: 'development', PORT, LOG_LEVEL: 'debug', LOG_PRETTY: 'false', TRUSTED_PROXIES: 'loopback', CREATE_RATE_LIMIT: '3', USAGE_RATE_LIMIT: '2',
      SECRET_KEY: 'test', CIPHER_KEY: 'deadbeef'.repeat(8), LOGS_DIR: dir, STATS_FILE: path.join(dir, 'stats.json'),
      SECRETS_SNAPSHOT_FILE: path.join(dir, 'secrets.json'), RATE_LIMITS_SNAPSHOT_FILE: path.join(dir, 'limits.json'),
    },
  });
  t.after(() => { server.kill(); });
  let log = '';
  await new Promise((resolve, reject) => {
    server.stdout.on('data', chunk => { log += chunk; if (log.includes('Blink listening')) resolve(); });
    server.on('exit', code => reject(new Error(`server exited with ${code}: ${log}`)));
  });
  server.removeAllListeners('exit');

  const headers = { 'Content-Type': 'application/json', 'X-Forwarded-For': IP, 'X-Real-IP': IP };
  const send = body => fetch(`http://127.0.0.1:${PORT}/api/secret`, { method: 'POST', headers, body });
  const { payload, k1 } = makePayload();
  const { id } = await (await send(JSON.stringify({ ...payload, passphrase: 'typed-passphrase' }))).json();
  const reveal = passphrase => fetch(`http://127.0.0.1:${PORT}/api/secret/${id}`, {
    headers: { ...headers, 'X-Key-Hash': hashK1Header(k1), 'X-Passphrase': passphrase },
  });
  assert.equal((await reveal('wrong-guess')).status, 403);
  assert.equal((await reveal('typed-passphrase')).status, 200);
  assert.equal((await send('{"passphrase":"typed-passphrase", broken')).status, 400);
  await fetch(`http://127.0.0.1:${PORT}/view/${id}/unknown`, { headers });
  // The third is over the daily limit, the fourth over the one per minute too.
  for (const expected of [201, 201, 429, 429]) {
    const res = await fetch(`http://127.0.0.1:${PORT}/api/secret`, {
      method: 'POST', headers: { ...headers, 'X-Forwarded-For': ABUSER }, body: JSON.stringify(payload),
    });
    assert.equal(res.status, expected);
  }
  await new Promise(resolve => setTimeout(resolve, 200));

  assert.match(log, /secret viewed/);
  assert.ok(log.includes(id.slice(-8)), 'the end of the id is still there to trace a secret');
  const naming = log.split('\n').filter(line => line.includes(ABUSER)).map(line => JSON.parse(line));
  assert.deepEqual(naming.map(line => [line.msg, line.limiter, line.ip]), [
    ['rate limit exceeded', 'usage', ABUSER],
    ['rate limit exceeded', 'create', ABUSER],
  ]);
  for (const [what, text] of Object.entries({ address: IP, id, passphrase: 'typed-passphrase', guess: 'wrong-guess', 'key hash': hashK1Header(k1) })) {
    assert.ok(!log.includes(text), `${what} found in: ${log.split('\n').find(line => line.includes(text))?.slice(0, 400)}`);
  }
});
