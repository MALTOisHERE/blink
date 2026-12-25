'use strict';

// ── Daily limit on view notifications ────────────────────────────────────────
// Anyone can ask for notices to any address, so how many emails one visitor can
// cause is capped. Every allowed view counts, since each can send one.
const { mockResend, makePayload } = require('./helpers');

const resend = mockResend(39735);

process.env.NODE_ENV          = 'test';
process.env.SECRET_KEY        = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY        = 'deadbeef'.repeat(8);
process.env.NOTIFY_RATE_LIMIT = '6';
process.env.USAGE_RATE_LIMIT  = '1000'; // not under test here
process.env.CREATE_RATE_LIMIT = '1000';

const { describe, test, after } = require('node:test');
const assert                    = require('node:assert/strict');
const request                   = require('supertest');
const { app }                   = require('../server');

after(() => { resend.close(); });

function create(options) {
  return request(app).post('/api/secret').send({ ...makePayload().payload, ...options });
}

describe('Daily notification limit', () => {
  test('stops at the number of emails, not of secrets', async () => {
    assert.equal((await create({ notifyEmail: 'a@example.com', views: 5 })).status, 201);

    const refused = await create({ notifyEmail: 'b@example.com', views: 5 });
    assert.equal(refused.status, 429);
    assert.match(refused.body.error, /Limited to 6 view notifications per day per IP/);
    assert.ok(refused.headers['retry-after']);

    assert.equal((await create({ notifyEmail: 'a@example.com' })).status, 201, 'one view still fits');
    assert.equal((await create({ views: 5 })).status, 201, 'secrets without notices are unaffected');
  });
});
