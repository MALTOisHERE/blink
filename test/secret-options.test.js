'use strict';

// ── Optional secret options: passphrase, multi-view, 7-day expiry ──────────
// Every feature here is free for anyone - no account, no login. Covers
// passphrase-protected reveal (right/wrong attempts, lockout), multi-view
// links, and validates the view-count bound. otp.test.js covers the
// separate email-OTP gate.
process.env.NODE_ENV          = 'test';
process.env.SECRET_KEY        = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY        = 'deadbeef'.repeat(8);
process.env.CREATE_RATE_LIMIT = '1000';
process.env.READ_RATE_LIMIT   = '1000';
process.env.USAGE_RATE_LIMIT  = '1000';

const { describe, test } = require('node:test');
const assert             = require('node:assert/strict');
const crypto             = require('node:crypto');
const request            = require('supertest');
const { app }           = require('../server');

function sha256B64(buf) {
  return crypto.createHash('sha256').update(buf).digest('base64');
}

function hashK1Header(k1B64) {
  return sha256B64(Buffer.from(k1B64, 'base64'));
}

function makePayload(plaintext = 'test secret value') {
  const key = crypto.randomBytes(32);
  const iv  = crypto.randomBytes(12);
  const k1  = crypto.randomBytes(32);
  const k2  = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) k2[i] = key[i] ^ k1[i];

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc    = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag    = cipher.getAuthTag();

  return {
    payload: {
      ciphertext: Buffer.concat([enc, tag]).toString('base64'),
      iv:         iv.toString('base64'),
      k2:         k2.toString('base64'),
      k1Hash:     sha256B64(k1),
    },
    k1: k1.toString('base64'),
    plaintext,
  };
}

// Mirrors clientDecrypt() in public/view.js - the server never decrypts.
function clientDecrypt(ciphertextB64, ivB64, k1B64, k2B64) {
  const k1  = Buffer.from(k1B64, 'base64');
  const k2  = Buffer.from(k2B64, 'base64');
  const key = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) key[i] = k1[i] ^ k2[i];
  const ctWithTag = Buffer.from(ciphertextB64, 'base64');
  const tag = ctWithTag.subarray(ctWithTag.length - 16);
  const ct  = ctWithTag.subarray(0, ctWithTag.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

describe('Optional secret options', () => {
  test('a 7-day, 3-view secret can be created with no account at all', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').send({ ...payload, views: 3, expiresIn: 168 });
    assert.equal(res.status, 201);
  });

  test('rejects an out-of-range views value', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').send({ ...payload, views: 99 });
    assert.equal(res.status, 400);
  });

  test('view notifications without an email provider configured return 503', async () => {
    const { payload } = makePayload();
    const res = await request(app).post('/api/secret').send({ ...payload, notifyEmail: 'owner@example.com' });
    assert.equal(res.status, 503);
  });

  describe('passphrase-protected reveal', () => {
    test('full round trip: correct passphrase decrypts, wrong passphrase is rejected', async () => {
      const { payload, k1, plaintext } = makePayload('shh, a real secret');
      const createRes = await request(app).post('/api/secret').send({ ...payload, passphrase: 'correct horse' });
      assert.equal(createRes.status, 201);
      const { id } = createRes.body;

      // Missing passphrase entirely
      const missing = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
      assert.equal(missing.status, 403);
      assert.equal(missing.body.error, 'passphrase_required');

      // Wrong passphrase
      const wrong = await request(app)
        .get(`/api/secret/${id}`)
        .set('X-Key-Hash', hashK1Header(k1))
        .set('X-Passphrase', 'nope');
      assert.equal(wrong.status, 403);
      assert.equal(wrong.body.error, 'invalid_passphrase');
      assert.equal(wrong.body.attemptsLeft, 4);

      // Correct passphrase
      const right = await request(app)
        .get(`/api/secret/${id}`)
        .set('X-Key-Hash', hashK1Header(k1))
        .set('X-Passphrase', 'correct horse');
      assert.equal(right.status, 200);
      assert.equal(clientDecrypt(right.body.ciphertext, right.body.iv, k1, right.body.k2), plaintext);
    });

    test('destroys the secret after 5 wrong passphrase attempts', async () => {
      const { payload, k1 } = makePayload('will self-destruct');
      const createRes = await request(app).post('/api/secret').send({ ...payload, passphrase: 'correct horse' });
      const { id } = createRes.body;

      let last;
      for (let i = 0; i < 5; i++) {
        last = await request(app)
          .get(`/api/secret/${id}`)
          .set('X-Key-Hash', hashK1Header(k1))
          .set('X-Passphrase', 'wrong');
      }
      assert.equal(last.status, 410);
      assert.equal(last.body.error, 'too_many_attempts');

      // Secret is gone even with the right passphrase now
      const after = await request(app)
        .get(`/api/secret/${id}`)
        .set('X-Key-Hash', hashK1Header(k1))
        .set('X-Passphrase', 'correct horse');
      assert.equal(after.status, 404);
    });
  });

  describe('multi-view secrets', () => {
    test('a 3-view secret survives two reveals and is gone after the third', async () => {
      const { payload, k1, plaintext } = makePayload('shared with a small team');
      const createRes = await request(app).post('/api/secret').send({ ...payload, views: 3 });
      const { id } = createRes.body;

      const first = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
      assert.equal(first.status, 200);
      assert.equal(clientDecrypt(first.body.ciphertext, first.body.iv, k1, first.body.k2), plaintext);
      assert.equal(first.body.viewsLeft, 2);

      const second = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
      assert.equal(second.status, 200);
      assert.equal(second.body.viewsLeft, 1);

      const third = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
      assert.equal(third.status, 200);
      assert.equal(third.body.viewsLeft, 0);

      const fourth = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
      assert.equal(fourth.status, 404);
    });
  });
});
