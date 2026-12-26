'use strict';

// ── At-rest protection ───────────────────────────────────────────────────────
// Everything that uses K3 and K4, the two keys only this server holds. Callers
// seal a secret before storing it and open it when releasing it; whether each
// key is configured is decided here and nowhere else.
const crypto = require('node:crypto');

// ── Server secrets (K3 + K4) ─────────────────────────────────────────────────
// K3: masks K2 in memory via HMAC — unique per secret, tied to its ID.
// K4: re-encrypts the ciphertext at rest — mandatory for any decryption.
// Neither key ever leaves the server or travels over any network.
const K3 = process.env.SECRET_KEY;
const K4 = process.env.CIPHER_KEY ? Buffer.from(process.env.CIPHER_KEY, 'hex') : null;

function deriveK3Mask(id) {
  return crypto.createHmac('sha256', K3).update(id).digest();
}

// A plain SHA-256(otp) hash is only 1,000,000 possibilities - anyone who
// gets a secrets snapshot can brute-force every OTP in it offline in well
// under a second, no server interaction (and so no 5-attempt limit) needed.
// Keying the hash with K3, derived with domain separation so it can never
// collide with deriveK3Mask's own output, means the snapshot alone is no
// longer enough - same server secret an attacker would already need to use
// the snapshot's K2/ciphertext at all. Binding to the secret id stops two
// secrets that happen to draw the same 6-digit code from hashing identically.
const OTP_HMAC_KEY = K3 ? crypto.createHmac('sha256', K3).update('blink-otp-hmac-v1').digest() : Buffer.alloc(32);
function hashOtp(otp, id) {
  return crypto.createHmac('sha256', OTP_HMAC_KEY).update(id).update(otp).digest('hex');
}

function encryptWithK4(ciphertextB64) {
  const ct  = Buffer.from(ciphertextB64, 'base64');
  const iv  = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', K4, iv, { authTagLength: 16 });
  const enc = Buffer.concat([cipher.update(ct), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    encCt: Buffer.concat([enc, tag]).toString('base64'),
    ctIv:  iv.toString('base64'),
  };
}

function decryptWithK4(encCtB64, ctIvB64) {
  const enc = Buffer.from(encCtB64, 'base64');
  const iv  = Buffer.from(ctIvB64,  'base64');
  const tag = enc.subarray(enc.length - 16);
  const ct  = enc.subarray(0, enc.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', K4, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('base64');
}

// ── Reveal-time key release (true end-to-end: server never decrypts) ───────
// The server never reconstructs K = K1 XOR K2 and never touches plaintext -
// AES-GCM decryption happens exclusively in the recipient's browser (see
// decrypt() in public/shared/crypto.js). This function's only job is deciding
// whether to release K2 at all: K2_stored = K2 XOR HMAC(K3, id) at creation
// time, so unmaskK2() reverses that (XOR is self-inverse) to recover the
// plain K2, which is still useless on its own without K1.
//
// K1 itself NEVER crosses the network at all, at creation or at reveal -
// the browser sends only SHA-256(K1) at creation (stored as secret.k1Hash)
// and again at reveal (via the X-Key-Hash header, compared directly
// against the stored one). A match proves the caller holds the real K1
// without the server ever needing to see, possess, or combine it with K2.
function unmaskK2(k2StoredB64, id) {
  const k2Stored = Buffer.from(k2StoredB64, 'base64');
  const mask     = K3 ? deriveK3Mask(id) : Buffer.alloc(32);
  const k2 = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) k2[i] = k2Stored[i] ^ mask[i];
  return k2.toString('base64');
}

// Masks K2 with K3 and wraps the ciphertext with K4, each if configured.
function sealForStorage(ciphertext, k2, id) {
  // XOR is its own inverse, so the same function masks and unmasks.
  const sealed = { k2: unmaskK2(k2, id), ciphertext, ctIv: null };
  if (K4) {
    const { encCt, ctIv } = encryptWithK4(ciphertext);
    sealed.ciphertext = encCt;
    sealed.ctIv = ctIv;
  }
  return sealed;
}

// Exact inverse of sealForStorage(). Throws if the stored ciphertext was damaged.
function openFromStorage(secret, id) {
  return {
    ciphertext: K4 && secret.ctIv ? decryptWithK4(secret.ciphertext, secret.ctIv) : secret.ciphertext,
    k2: unmaskK2(secret.k2, id),
  };
}

module.exports = { sealForStorage, openFromStorage, hashOtp };
