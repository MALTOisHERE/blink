'use strict';

// ── Email OTP: creation + reveal (full flow) ────────────────────────────────
// Create and reveal flows for the email-OTP gate, including a real success
// case - the mock Resend server below captures the actual generated code
// from the sent email's subject, so this isn't just testing failure paths -
// plus the 5-attempt lockout. otp-unconfigured.test.js covers the 503 case.

const { mockResend } = require('./helpers');

// Captures the generated code from the email's subject, where a notification
// shows it without opening the email.
let lastOtpSent = null;
const resend = mockResend(39731, body => {
  lastOtpSent = JSON.parse(body).subject.match(/^(\d{6}) is your Blink verification code$/)?.[1] ?? lastOtpSent;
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
const { hashK1Header, makePayload, clientDecrypt } = require('./helpers');
const { app }                  = require('../server');

after(() => { resend.close(); });

describe('Email OTP: creation', () => {
  test('rejects an invalid email address', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').send({ ...payload, recipientEmail: 'not-an-email' });
    assert.equal(res.status, 400);
  });

  test('creates an OTP-gated secret for a valid email, free accounts included', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').send({ ...payload, recipientEmail: 'friend@example.com' });
    assert.equal(res.status, 201);
  });
});

describe('Email OTP: reveal', () => {
  test('correct OTP (captured from the mock email send) decrypts the secret', async () => {
    const { payload, k1, plaintext } = makePayload('otp protected, real code');
    lastOtpSent = null;
    const createRes = await request(app).post('/api/secret').send({ ...payload, recipientEmail: 'friend@example.com' });
    assert.equal(createRes.status, 201);
    assert.ok(/^\d{6}$/.test(lastOtpSent), 'mock Resend server should have captured a 6-digit OTP');
    const { id } = createRes.body;

    const res = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1)).set('X-Otp', lastOtpSent);
    assert.equal(res.status, 200);
    assert.equal(clientDecrypt(res.body.ciphertext, res.body.iv, k1, res.body.k2), plaintext);
  });

  test('requires an OTP before revealing', async () => {
    const { payload, k1 } = makePayload('otp protected');
    const createRes = await request(app).post('/api/secret').send({ ...payload, recipientEmail: 'friend@example.com' });
    const { id } = createRes.body;

    const res = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
    assert.equal(res.status, 403);
    assert.equal(res.body.error, 'otp_required');
  });

  test('rejects a malformed (non-6-digit) OTP', async () => {
    const { payload, k1 } = makePayload('otp protected');
    const createRes = await request(app).post('/api/secret').send({ ...payload, recipientEmail: 'friend@example.com' });
    const { id } = createRes.body;

    const res = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1)).set('X-Otp', 'abc');
    assert.equal(res.status, 403);
    assert.equal(res.body.error, 'invalid_otp');
  });

  test('destroys the secret after 5 wrong OTP attempts', async () => {
    const { payload, k1 } = makePayload('otp protected');
    const createRes = await request(app).post('/api/secret').send({ ...payload, recipientEmail: 'friend@example.com' });
    const { id } = createRes.body;

    let last;
    for (let i = 0; i < 5; i++) {
      last = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1)).set('X-Otp', '000000');
    }
    assert.equal(last.status, 410);
    assert.equal(last.body.error, 'too_many_attempts');

    const after = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1)).set('X-Otp', '111111');
    assert.equal(after.status, 404);
  });
});
