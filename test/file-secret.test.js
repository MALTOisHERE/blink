'use strict';

// ── File secrets ─────────────────────────────────────────────────────────────
// The isFile payload path on POST /api/secret and GET /api/secret/:id: the
// bytes come back intact, and the server never handles a file's name or type,
// which travel inside the ciphertext.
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
const { app, secrets }  = require('../server');

describe('File secrets', () => {
  test('returns the bytes intact, and knows neither name nor type', async () => {
    const { payload, k1, packed } = makeFilePayload();
    const { id } = (await request(app).post('/api/secret').send(payload).expect(201)).body;
    assert.doesNotMatch(JSON.stringify(secrets.get(id)), /filename|mimetype/);

    const { body } = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1)).expect(200);
    assert.deepEqual(Object.keys(body).sort(), ['ciphertext', 'isFile', 'iv', 'k2', 'viewsLeft']);
    assert.equal(body.isFile, true);
    assert.deepEqual(clientDecryptRaw(body.ciphertext, body.iv, k1, body.k2), packed);
  });

  // A page or CLI from before names were encrypted, which would leak the name
  // and make a file the recipient's page can't unpack.
  test('refuses a file whose name is readable', async () => {
    for (const readable of [{ filename: 'notes.txt', mimetype: 'text/plain' }, { filename: 'notes.txt' }, { mimetype: 'text/plain' }]) {
      const res = await request(app).post('/api/secret').send({ ...makeFilePayload().payload, ...readable });
      assert.equal(res.status, 400);
      assert.match(res.body.error, /reload/i);
    }
  });

  test('accepts a file of exactly 5 MB, and nothing larger', async () => {
    const MAX = 5 * 1024 * 1024;
    await request(app).post('/api/secret').send(makeFilePayload(Buffer.alloc(MAX)).payload).expect(201);
    await request(app).post('/api/secret').send(makeFilePayload(Buffer.alloc(MAX + 3)).payload).expect(400);
  });

  test('a file stored before names were encrypted still opens with its name', async () => {
    const { payload, k1 } = makeFilePayload();
    const { id } = (await request(app).post('/api/secret').send(payload)).body;
    Object.assign(secrets.get(id), { filename: 'old.txt', mimetype: 'text/plain' });
    const { body } = await request(app).get(`/api/secret/${id}`).set('X-Key-Hash', hashK1Header(k1));
    assert.equal(body.filename, 'old.txt');
    assert.equal(body.mimetype, 'text/plain');
  });
});
