'use strict';

// ── Email rate-limit message ─────────────────────────────────────────────────
// Regression guard: asserts the real "too many verification emails" error
// body on the 2nd OTP request within an hour, not a generic 429 message.

const { mockResend } = require('./helpers');

const resend = mockResend(39733);

process.env.NODE_ENV              = 'test';
process.env.SECRET_KEY            = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY            = 'deadbeef'.repeat(8);
process.env.EMAIL_RATE_LIMIT      = '1';
process.env.USAGE_RATE_LIMIT      = '1000'; // not under test here
process.env.CREATE_RATE_LIMIT     = '1000';
process.env.READ_RATE_LIMIT       = '1000';

const { describe, test, after } = require('node:test');
const assert                    = require('node:assert/strict');
const request                   = require('supertest');
const { makePayload } = require('./helpers');
const { app }                  = require('../server');

after(() => { resend.close(); });

describe('Verification-email rate limit message', () => {
  test('the 2nd OTP email request within an hour returns the real email-limit message', async () => {
    const first = await request(app).post('/api/secret').send({ ...makePayload().payload, recipientEmail: 'a@example.com' });
    assert.equal(first.status, 201);

    const second = await request(app).post('/api/secret').send({ ...makePayload().payload, recipientEmail: 'b@example.com' });
    assert.equal(second.status, 429);
    assert.match(second.body.error, /Too many verification emails/);
    assert.ok(second.headers['retry-after']);
  });
});
