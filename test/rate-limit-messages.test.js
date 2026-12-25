'use strict';

// ── Daily rate-limit message ─────────────────────────────────────────────────
// Deliberately low daily limit so this test can actually trip it —
// regression coverage for a real bug: the frontend used to show a generic
// "too many requests" message for every 429, masking the server's real one
// (the daily per-IP cap). This asserts the server's response body directly.
process.env.NODE_ENV          = 'test';
process.env.SECRET_KEY        = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY        = 'deadbeef'.repeat(8);
process.env.USAGE_RATE_LIMIT  = '2';
process.env.EMAIL_RATE_LIMIT  = '1000'; // not under test here
process.env.CREATE_RATE_LIMIT = '1000'; // keep the burst limiter out of the way
process.env.READ_RATE_LIMIT   = '1000';

const { describe, test } = require('node:test');
const assert             = require('node:assert/strict');
const request            = require('supertest');
const { makePayload } = require('./helpers');
const { app }           = require('../server');

describe('Daily limit message', () => {
  // Runs first: with a limit of 2, any of these counting would fail the next test.
  test('requests that are refused as invalid do not use up the day', async () => {
    for (const bad of [{ nope: 1 }, { ...makePayload().payload, views: 99 }, { ...makePayload().payload, passphrase: 'ab' }]) {
      assert.equal((await request(app).post('/api/secret').send(bad)).status, 400);
    }
    const { status } = await request(app).post('/api/secret').send(makePayload().payload);
    assert.equal(status, 201);
  });

  test('the 3rd secret of the day from one IP returns the real daily-cap message, not a generic one', async () => {
    await request(app).post('/api/secret').send(makePayload().payload);
    const res = await request(app).post('/api/secret').send(makePayload().payload);

    assert.equal(res.status, 429);
    assert.match(res.body.error, /Limited to 2 secrets per day per IP/);
    assert.ok(res.headers['retry-after']);
  });
});
