'use strict';

// ── GET /api/secret/:id ─────────────────────────────────────────────────────
const crypto = require('node:crypto');
const { HttpError }              = require('./http-error');
const { PASSPHRASE_MAX_LEN }     = require('./create-request');
const { emailConfigured, sendViewNotification } = require('./emails');
const { UUID_RE, B64_RE, KEY_B64_LEN } = require('./formats');
const { hashPassphrase }         = require('./passphrase');
const { idFragment, requestSource } = require('./request-log');
const { openFromStorage, hashOtp }  = require('./sealing');
const { secrets }                = require('./secret-store');
const { stats }                  = require('./stats');

const MAX_AUTH_ATTEMPTS = 5;

// SHA-256(K1), not K1 itself - K1 never crosses the network at all, at creation
// or at reveal, only this one-way hash of it does. See the comment above
// unmaskK2() in sealing.js for the full reasoning.
function readKeyHash(req) {
  const keyHash = (req.headers['x-key-hash'] || '').trim();
  if (keyHash.length !== KEY_B64_LEN || !B64_RE.test(keyHash)) {
    throw new HttpError(400, 'Missing or invalid key.');
  }
  return keyHash;
}

function findLiveSecret(id, log) {
  const secret = secrets.get(id);
  if (!secret) {
    log.debug({ secretId: idFragment(id) }, 'secret not found (already viewed, expired, or never existed)');
    throw new HttpError(404, 'not_found');
  }
  if (Date.now() > secret.expiresAt) {
    secrets.delete(id);
    log.info({ secretId: idFragment(id) }, 'secret access attempted after expiry');
    throw new HttpError(410, 'expired');
  }
  // A secret created by a server process from before this field existed
  // (restored from a graceful-restart snapshot across a deploy) has no
  // k1Hash to check against - treat it the same as "gone" rather than
  // crash on a missing field.
  if (!secret.k1Hash) {
    secrets.delete(id);
    log.warn({ secretId: idFragment(id) }, 'secret predates k1Hash support, discarding');
    throw new HttpError(410, 'expired');
  }
  return secret;
}

// Verifies the caller holds the real K1, purely by comparing the supplied hash
// to the one recorded at creation - no K1 or K ever constructed. This must run
// before any other gate: an attacker who only knows a secret's UUID, but not
// its key, must never be able to spend down the passphrase/OTP attempts and get
// the secret destroyed without ever proving key possession.
function checkKeyHash(keyHash, secret, id, log) {
  const supplied = Buffer.from(keyHash, 'base64');
  const stored   = Buffer.from(secret.k1Hash, 'base64');
  if (supplied.length === stored.length && crypto.timingSafeEqual(supplied, stored)) return;
  log.warn({ secretId: idFragment(id) }, 'reveal rejected: wrong key');
  throw new HttpError(400, 'Invalid key. The link may be corrupted.');
}

// Counts a wrong passphrase or code, and destroys the secret at the last one.
function failAttempt(gate, secret, id, log) {
  const counter = gate === 'otp' ? 'otpAttempts' : 'passAttempts';
  secret[counter]++;
  const attemptsLeft = MAX_AUTH_ATTEMPTS - secret[counter];
  if (attemptsLeft <= 0) {
    secrets.delete(id);
    stats.secretsBruteForced++;
    log.warn({ secretId: idFragment(id) }, `secret destroyed: too many ${gate} attempts`);
    throw new HttpError(410, 'too_many_attempts');
  }
  log.warn({ secretId: idFragment(id), attemptsLeft }, `invalid ${gate} attempt`);
  throw new HttpError(403, `invalid_${gate}`, { attemptsLeft });
}

function checkPassphrase(req, secret, id) {
  if (!secret.passHash) return;
  const header = (req.headers['x-passphrase'] || '').trim();
  if (!header) {
    req.log.debug({ secretId: idFragment(id) }, 'passphrase required, not yet supplied');
    throw new HttpError(403, 'passphrase_required');
  }
  let passphrase;
  try { passphrase = decodeURIComponent(header); } catch { passphrase = header; }
  const supplied = hashPassphrase(passphrase.slice(0, PASSPHRASE_MAX_LEN), Buffer.from(secret.passSalt, 'hex'));
  if (!crypto.timingSafeEqual(Buffer.from(secret.passHash, 'hex'), supplied)) failAttempt('passphrase', secret, id, req.log);
}

function checkOtp(req, secret, id) {
  if (!secret.otpHash) return;
  const otp = (req.headers['x-otp'] || '').trim();
  if (!otp) {
    req.log.debug({ secretId: idFragment(id) }, 'otp required, not yet supplied');
    throw new HttpError(403, 'otp_required');
  }
  // Can't be right, so it costs no attempt; the page still shows what's left.
  if (!/^\d{6}$/.test(otp)) {
    throw new HttpError(403, 'invalid_otp', { attemptsLeft: MAX_AUTH_ATTEMPTS - secret.otpAttempts });
  }
  if (!crypto.timingSafeEqual(Buffer.from(secret.otpHash, 'hex'), Buffer.from(hashOtp(otp, id), 'hex'))) {
    stats.otpFailures++;
    failAttempt('otp', secret, id, req.log);
  }
}

// The server's half of the decryption. The rest happens only in the recipient's
// browser, which already holds K1 and now receives K2 to combine with it.
function releaseSecret(secret, id, log) {
  let opened;
  try {
    opened = openFromStorage(secret, id);
  } catch (err) {
    log.error({ err, secretId: idFragment(id) }, 'failed to unwrap stored ciphertext');
    throw new HttpError(500, 'Internal server error.');
  }
  // Multi-view: only destroy once all allowed views are consumed
  secret.viewsLeft = (secret.viewsLeft ?? 1) - 1;
  if (secret.viewsLeft <= 0) secrets.delete(id);
  return {
    ...opened,
    iv: secret.iv,
    isFile: secret.isFile,
    // Only on files stored before v3.1.0, which are gone after 7 days.
    ...(secret.filename && { filename: secret.filename, mimetype: secret.mimetype }),
    viewsLeft: secret.viewsLeft,
  };
}

function revealSecret(req, res) {
  const { id } = req.params;
  if (!UUID_RE.test(id)) throw new HttpError(400, 'Invalid identifier.');
  const keyHash = readKeyHash(req);
  res.setHeader('Cache-Control', 'no-store');

  const secret = findLiveSecret(id, req.log);
  checkKeyHash(keyHash, secret, id, req.log);
  checkPassphrase(req, secret, id);
  checkOtp(req, secret, id);

  const payload = releaseSecret(secret, id, req.log);
  const { viewsLeft } = payload;
  stats.secretsRevealed++;
  req.log.info({ secretId: idFragment(id), source: requestSource(req), viewsLeft, destroyed: viewsLeft <= 0 }, 'secret viewed');

  if (secret.notifyEmail && emailConfigured) {
    sendViewNotification(secret.notifyEmail, viewsLeft, id)
      .then(() => { stats.emailsSent++; })
      .catch(err => req.log.error({ err, secretId: idFragment(id) }, 'failed to send view notification email'));
  }
  res.json(payload);
}

module.exports = { revealSecret };
