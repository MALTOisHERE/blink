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
const crypto             = require('node:crypto');
const request            = require('supertest');
const { app }           = require('../server');

function makeFilePayload(fileBytes = Buffer.from('fake file contents')) {
  const key = crypto.randomBytes(32);
  const iv  = crypto.randomBytes(12);
  const k1  = crypto.randomBytes(32);
  const k2  = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) k2[i] = key[i] ^ k1[i];

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc    = Buffer.concat([cipher.update(fileBytes), cipher.final()]);
  const tag    = cipher.getAuthTag();

  return {
    ciphertext: Buffer.concat([enc, tag]).toString('base64'),
    iv:         iv.toString('base64'),
    k2:         k2.toString('base64'),
    k1Hash:     crypto.createHash('sha256').update(k1).digest('base64'),
    isFile:     true,
    filename:   'notes.txt',
    mimetype:   'text/plain',
  };
}

function makeTextPayload(plaintext = 'test secret value') {
  const key = crypto.randomBytes(32);
  const iv  = crypto.randomBytes(12);
  const k1  = crypto.randomBytes(32);
  const k2  = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) k2[i] = key[i] ^ k1[i];

  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc    = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag    = cipher.getAuthTag();

  return {
    ciphertext: Buffer.concat([enc, tag]).toString('base64'),
    iv:         iv.toString('base64'),
    k2:         k2.toString('base64'),
    k1Hash:     crypto.createHash('sha256').update(k1).digest('base64'),
  };
}

describe('Daily file limit', () => {
  test('the 3rd file secret of the day from one IP is rejected with the file-cap message', async () => {
    await request(app).post('/api/secret').send(makeFilePayload());
    await request(app).post('/api/secret').send(makeFilePayload());
    const res = await request(app).post('/api/secret').send(makeFilePayload());

    assert.equal(res.status, 429);
    assert.match(res.body.error, /Limited to 2 file uploads per day per IP/);
    assert.ok(res.headers['retry-after']);
  });

  test('a text secret is unaffected once the file cap is spent', async () => {
    const res = await request(app).post('/api/secret').send(makeTextPayload());
    assert.equal(res.status, 201);
  });
});
