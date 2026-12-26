'use strict';

// ── What a client does, for the tests ────────────────────────────────────────
// The browser's half of the encryption: building a payload to POST, proving
// possession of K1, and decrypting what comes back. The server never decrypts,
// so tests do it themselves to verify that the full round trip works.
const crypto = require('node:crypto');
const http   = require('node:http');

function sha256B64(buf) {
  return crypto.createHash('sha256').update(buf).digest('base64');
}

// SHA-256(K1) - what's actually sent in X-Key-Hash, since K1 itself never
// crosses the network.
function hashK1Header(k1B64) {
  return sha256B64(Buffer.from(k1B64, 'base64'));
}

function xor(a, b) {
  return Buffer.from(a.map((byte, i) => byte ^ b[i]));
}

// Mirrors encrypt() in public/shared/crypto.js: AES-256-GCM with K = K1 XOR K2.
function encrypt(plaintext) {
  const key = crypto.randomBytes(32);
  const iv  = crypto.randomBytes(12);
  const k1  = crypto.randomBytes(32);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc    = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return {
    payload: {
      ciphertext: enc.toString('base64'),
      iv:         iv.toString('base64'),
      k2:         xor(key, k1).toString('base64'),
      k1Hash:     sha256B64(k1),
    },
    k1: k1.toString('base64'),
  };
}

function makePayload(plaintext = 'test secret value') {
  return { ...encrypt(plaintext), plaintext };
}

// Mirrors packFile() in public/shared/file.js: name and type in the first 1 KB.
function makeFilePayload(fileBytes = Buffer.from('fake file contents')) {
  const header = JSON.stringify({ name: 'notes.txt', type: 'text/plain' }).padEnd(1024);
  const packed = Buffer.concat([Buffer.from(header), fileBytes]);
  const { payload, k1 } = encrypt(packed);
  return { payload: { ...payload, isFile: true }, k1, packed };
}

// Mirrors decrypt() in public/shared/crypto.js.
function clientDecryptRaw(ciphertextB64, ivB64, k1B64, k2B64) {
  const key = xor(Buffer.from(k1B64, 'base64'), Buffer.from(k2B64, 'base64'));
  const ct  = Buffer.from(ciphertextB64, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(ct.subarray(-16));
  return Buffer.concat([decipher.update(ct.subarray(0, -16)), decipher.final()]);
}

function clientDecrypt(...args) {
  return clientDecryptRaw(...args).toString('utf8');
}

// A fake Resend API, so emails "send" without a real network call or API key.
// The resend package reads its settings once at load, so this must be called
// before `require('../server')`. onEmail gets each request's body and may
// return false to make that send fail. Each test file needs its own port, below
// the ranges Windows reserves for Hyper-V/WSL.
function mockResend(port, onEmail = () => {}) {
  process.env.RESEND_API_KEY  = 'test-resend-key';
  process.env.RESEND_BASE_URL = `http://127.0.0.1:${port}`;
  return http.createServer((req, res) => {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      const sent = onEmail(body) !== false;
      res.writeHead(sent ? 200 : 500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(sent ? { id: 'mock-email-id' } : { message: 'mock send failure' }));
    });
  }).listen(port, '127.0.0.1');
}

module.exports = { hashK1Header, makePayload, makeFilePayload, clientDecrypt, clientDecryptRaw, mockResend };
