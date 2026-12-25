'use strict';

// ── Characterization tests: POST /api/secret's two capacity checks ─────────
// The early check runs before any work, the late one after the OTP email is
// sent. A tiny MAX_SECRETS_BYTES makes each reachable on its own.

const { mockResend } = require('./helpers');

const resend = mockResend(39542);

process.env.NODE_ENV           = 'test';
process.env.SECRET_KEY         = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY         = 'deadbeef'.repeat(8);
process.env.CREATE_RATE_LIMIT     = '1000';
process.env.READ_RATE_LIMIT       = '1000';
process.env.USAGE_RATE_LIMIT      = '1000';
process.env.EMAIL_RATE_LIMIT      = '1000';
// Small enough that one real secret's ciphertext + the 512-byte per-secret
// overhead margin is close to the ceiling, but not so small the early check
// fires before a payload can even be constructed.
process.env.MAX_SECRETS_BYTES = '2000';

const { describe, test, after } = require('node:test');
const assert                    = require('node:assert/strict');
const request                   = require('supertest');
const { makePayload } = require('./helpers');
const { app, secrets }         = require('../server');

after(() => { resend.close(); });

describe('POST /api/secret: capacity checks', () => {
  test('the early check rejects a create when the store is already over budget', async () => {
    secrets.set('filler-already-over-budget', { ciphertext: 'X'.repeat(3000) });
    try {
      const res = await request(app).post('/api/secret').send(makePayload().payload);
      assert.equal(res.status, 503);
      assert.equal(res.body.error, 'Server is at capacity. Try again shortly.');
    } finally {
      secrets.delete('filler-already-over-budget');
    }
  });

  test('the late check rejects a create that only goes over budget during the OTP email send', async () => {
    // Nothing in the store yet - the early check passes. While this request
    // is awaiting the (mocked) OTP email send, something else fills the
    // store past budget - the late re-check must catch that, even though
    // the early check already let the request through.
    resend.once('request', () => {
      secrets.set('filler-added-mid-request', { ciphertext: 'X'.repeat(3000) });
    });
    try {
      const res = await request(app).post('/api/secret').send({ ...makePayload().payload, recipientEmail: 'recipient@example.com' });
      assert.equal(res.status, 503);
      assert.equal(res.body.error, 'Server is at capacity. Try again shortly.');
    } finally {
      secrets.delete('filler-added-mid-request');
    }
  });
});
