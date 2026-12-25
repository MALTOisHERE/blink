'use strict';

// ── File secrets ─────────────────────────────────────────────────────────────
// The isFile payload path on POST /api/secret and GET /api/secret/:id:
// filename/mimetype validation and the create-then-reveal round trip
// returning the original bytes intact.
process.env.NODE_ENV           = 'test';
process.env.SECRET_KEY         = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY         = 'deadbeef'.repeat(8);
process.env.CREATE_RATE_LIMIT     = '1000';
process.env.READ_RATE_LIMIT       = '1000';
process.env.USAGE_RATE_LIMIT      = '1000';
process.env.FILE_RATE_LIMIT       = '1000';

const { describe, test } = require('node:test');
const assert             = require('node:assert/strict');
const request            = require('supertest');
const { hashK1Header, makeFilePayload, clientDecryptRaw } = require('./helpers');
const { app }           = require('../server');

describe('File secrets', () => {
  test('creates and reveals a file secret with filename and mimetype intact', async () => {
    const { payload, k1, fileBytes } = makeFilePayload();
    const createRes = await request(app).post('/api/secret').send(payload);
    assert.equal(createRes.status, 201);

    const revealRes = await request(app)
      .get(`/api/secret/${createRes.body.id}`)
      .set('X-Key-Hash', hashK1Header(k1));
    assert.equal(revealRes.status, 200);
    assert.equal(revealRes.body.filename, 'notes.txt');
    assert.equal(revealRes.body.mimetype, 'text/plain');
    assert.equal(typeof revealRes.body.data, 'undefined'); // server never decrypts
    const decrypted = clientDecryptRaw(revealRes.body.ciphertext, revealRes.body.iv, k1, revealRes.body.k2);
    assert.equal(decrypted.toString(), fileBytes.toString());
  });

  test('rejects a file secret with a missing filename', async () => {
    const { payload } = makeFilePayload();
    delete payload.filename;
    const res = await request(app).post('/api/secret').send(payload);
    assert.equal(res.status, 400);
  });

  test('rejects a file secret with a missing mimetype', async () => {
    const { payload } = makeFilePayload();
    delete payload.mimetype;
    const res = await request(app).post('/api/secret').send(payload);
    assert.equal(res.status, 400);
  });

  test('rejects a filename over the max length', async () => {
    const { payload } = makeFilePayload();
    payload.filename = 'a'.repeat(256);
    const res = await request(app).post('/api/secret').send(payload);
    assert.equal(res.status, 400);
  });
});
