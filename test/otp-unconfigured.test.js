'use strict';

// ── Email OTP: no provider configured ───────────────────────────────────────
// Confirms POST /api/secret with recipientEmail fails clearly (503) when
// RESEND_API_KEY isn't set, rather than silently accepting an OTP it can
// never actually send.
process.env.NODE_ENV   = 'test';
process.env.SECRET_KEY = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY = 'deadbeef'.repeat(8);
delete process.env.RESEND_API_KEY;

const { describe, test } = require('node:test');
const assert             = require('node:assert/strict');
const request            = require('supertest');
const { makePayload } = require('./helpers');
const { app }           = require('../server');

describe('Email OTP when no provider is configured', () => {
  test('POST /api/secret with recipientEmail returns 503', async () => {
    const payload = makePayload().payload;
    const res = await request(app).post('/api/secret').send({ ...payload, recipientEmail: 'friend@example.com' });
    assert.equal(res.status, 503);
  });
});
