'use strict';

// ── Characterization tests for POST /api/secret and GET /api/secret/:id ────
// Branches the other files don't reach: expired-on-read, a legacy secret
// without k1Hash, a corrupted at-rest ciphertext, a failed OTP email send, and
// the fire-and-forget view notification email.

const { mockResend } = require('./helpers');

let otpSendShouldFail = false;
let notifyReceived    = null;
const resend = mockResend(39541, body => {
  if (otpSendShouldFail) return false;
  if (body.includes('was viewed')) notifyReceived = body;
});

process.env.NODE_ENV           = 'test';
process.env.SECRET_KEY         = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY         = 'deadbeef'.repeat(8);
process.env.CREATE_RATE_LIMIT     = '1000';
process.env.READ_RATE_LIMIT       = '1000';
process.env.USAGE_RATE_LIMIT      = '1000';
process.env.EMAIL_RATE_LIMIT      = '1000';

const { describe, test, after } = require('node:test');
const assert                    = require('node:assert/strict');
const request                   = require('supertest');
const { hashK1Header, makePayload } = require('./helpers');
const { app, secrets }         = require('../server');

after(() => { resend.close(); });

describe('GET /api/secret/:id edge cases', () => {
  test('an expired secret returns 410 and is deleted from the store', async () => {
    const { payload, k1 } = makePayload('will expire');
    const createRes = await request(app).post('/api/secret').send(payload);
    const { id } = createRes.body;

    secrets.get(id).expiresAt = Date.now() - 1000;

    const res = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
    assert.equal(res.status, 410);
    assert.equal(res.body.error, 'expired');
    assert.equal(secrets.has(id), false);
  });

  test('a secret restored from a snapshot that predates k1Hash support is treated as gone', async () => {
    const { payload, k1 } = makePayload('legacy secret');
    const createRes = await request(app).post('/api/secret').send(payload);
    const { id } = createRes.body;

    delete secrets.get(id).k1Hash;

    const res = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
    assert.equal(res.status, 410);
    assert.equal(res.body.error, 'expired');
    assert.equal(secrets.has(id), false);
  });

  test('a corrupted at-rest ciphertext that fails K4 unwrap returns 500, not a crash', async () => {
    const { payload, k1 } = makePayload('will be corrupted at rest');
    const createRes = await request(app).post('/api/secret').send(payload);
    const { id } = createRes.body;

    // K4 is configured (CIPHER_KEY above) - the stored ciphertext is already
    // K4-wrapped at this point. Corrupting it should surface as a clean 500
    // from decryptWithK4's own catch, not an unhandled exception.
    secrets.get(id).ciphertext = Buffer.from('not valid ciphertext at all!!').toString('base64');

    const res = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
    assert.equal(res.status, 500);
    assert.equal(secrets.has(id), true, 'a failed unwrap should not destroy the secret - the real ciphertext was never actually broken');
  });

  test('a view notification email fires after a successful reveal', async () => {
    notifyReceived = null;
    const { payload, k1 } = makePayload('notify on view');
    const createRes = await request(app).post('/api/secret').send({ ...payload, notifyEmail: 'owner@example.com' });
    assert.equal(createRes.status, 201);
    const { id } = createRes.body;

    const res = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
    assert.equal(res.status, 200);

    // Fire-and-forget on the server side - give it a moment to land.
    for (let i = 0; i < 20 && !notifyReceived; i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(notifyReceived, 'the mock Resend server should have received a notification request');
  });
});

describe('POST /api/secret: OTP email send failure', () => {
  test('a failed OTP email send returns 500 and does not create the secret', async () => {
    otpSendShouldFail = true;
    try {
      const { payload } = makePayload('otp send will fail');
      const res = await request(app).post('/api/secret').send({ ...payload, recipientEmail: 'recipient@example.com' });
      assert.equal(res.status, 500);
      assert.equal(res.body.error, 'Failed to send verification email. Please try again.');
    } finally {
      otpSendShouldFail = false;
    }
  });
});
