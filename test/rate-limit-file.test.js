'use strict';

// ── Daily file rate limit ────────────────────────────────────────────────────
// Files get their own, tighter daily cap on top of the general usage limit,
// since they cost far more memory/disk per secret than text. Deliberately
// low here so the test can actually trip it.
process.env.NODE_ENV          = 'test';
process.env.SECRET_KEY        = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY        = 'deadbeef'.repeat(8);
process.env.USAGE_RATE_LIMIT  = '1000'; // not under test here
process.env.FILE_RATE_LIMIT   = '2';
process.env.EMAIL_RATE_LIMIT  = '1000';
process.env.CREATE_RATE_LIMIT = '1000';
process.env.READ_RATE_LIMIT   = '1000';

const { describe, test } = require('node:test');
const assert             = require('node:assert/strict');
const request            = require('supertest');
const { makePayload, makeFilePayload } = require('./helpers');
const { app }           = require('../server');

describe('Daily file limit', () => {
  test('the 3rd file secret of the day from one IP is rejected with the file-cap message', async () => {
    await request(app).post('/api/secret').send(makeFilePayload().payload);
    await request(app).post('/api/secret').send(makeFilePayload().payload);
    const res = await request(app).post('/api/secret').send(makeFilePayload().payload);

    assert.equal(res.status, 429);
    assert.match(res.body.error, /Limited to 2 file uploads per day per IP/);
    assert.ok(res.headers['retry-after']);
  });

  test('a text secret is unaffected once the file cap is spent', async () => {
    const res = await request(app).post('/api/secret').send(makePayload().payload);
    assert.equal(res.status, 201);
  });
});
