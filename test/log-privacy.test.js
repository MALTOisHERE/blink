'use strict';

// ── What the logs must not hold ──────────────────────────────────────────────
// The privacy page promises it: no IP address, no full secret id, and nothing a
// visitor typed. Runs a real server and reads everything it logged.
const { spawn } = require('node:child_process');
const fs   = require('node:fs');
const os   = require('node:os');
const path = require('node:path');
const { test }   = require('node:test');
const assert     = require('node:assert/strict');
const { hashK1Header, makePayload } = require('./helpers');

const PORT = 39737;
const IP   = '203.0.113.77';

test('a visit leaves no address, full id or typed text in the logs', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blink-logs-'));
  const server = spawn(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'),
    env: {
      ...process.env, NODE_ENV: 'development', PORT, LOG_LEVEL: 'debug', LOG_PRETTY: 'false', TRUSTED_PROXIES: 'loopback',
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
  await new Promise(resolve => setTimeout(resolve, 200));

  assert.match(log, /secret viewed/);
  assert.ok(log.includes(id.slice(-8)), 'the end of the id is still there to trace a secret');
  for (const [what, text] of Object.entries({ address: IP, id, passphrase: 'typed-passphrase', guess: 'wrong-guess', 'key hash': hashK1Header(k1) })) {
    assert.ok(!log.includes(text), `${what} found in: ${log.split('\n').find(line => line.includes(text))?.slice(0, 400)}`);
  }
});
