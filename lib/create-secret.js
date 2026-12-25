'use strict';

// ── POST /api/secret ────────────────────────────────────────────────────────
const crypto = require('node:crypto');
const { HttpError }          = require('./http-error');
const { parseCreateRequest } = require('./create-request');
const { sendOTPEmail }       = require('./emails');
const { hashPassphrase }     = require('./passphrase');
const { sealForStorage, hashOtp }   = require('./sealing');
const { idFragment, requestSource } = require('./request-log');
const { stats }              = require('./stats');
const { secrets, capacityExceeded, totalStoredCiphertextBytes } = require('./secret-store');
const { emailLimiter, usageLimiter, fileLimiter, notifyLimiter, enforceLimit } = require('./limits');

function rejectWhenFull(ciphertextLen, log, logMessage) {
  if (!capacityExceeded(ciphertextLen)) return;
  log.error({ secretsInMemory: secrets.size, bytesInMemory: totalStoredCiphertextBytes() }, logMessage);
  throw new HttpError(503, 'Server is at capacity. Try again shortly.');
}

// Emails a fresh code to the recipient and returns what to store to check it.
async function sendOtp(id, { recipientEmail, viewsAllowed, expiresInHours }, log) {
  const otp = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
  try {
    await sendOTPEmail(recipientEmail, otp, id, viewsAllowed, expiresInHours);
  } catch (err) {
    log.error({ err, secretId: idFragment(id) }, 'failed to send otp email');
    throw new HttpError(500, 'Failed to send verification email. Please try again.');
  }
  stats.emailsSent++;
  log.info({ secretId: idFragment(id) }, 'otp email sent');
  return hashOtp(otp, id);
}

function storeSecret(id, input, otpHash, expiresAt) {
  const passSalt = input.passphrase === null ? null : crypto.randomBytes(16);
  secrets.set(id, {
    ...sealForStorage(input.ciphertext, input.k2, id),
    iv: input.iv, k1Hash: input.k1Hash, expiresAt,
    otpHash, otpAttempts: 0,
    isFile: input.isFile, filename: input.filename, mimetype: input.mimetype,
    viewsLeft: input.viewsAllowed,
    passHash: passSalt && hashPassphrase(input.passphrase, passSalt).toString('hex'),
    passSalt: passSalt?.toString('hex') ?? null,
    passAttempts: 0,
    notifyEmail: input.notifyEmail,
  });
}

async function createSecret(req, res) {
  const input = parseCreateRequest(req.body);
  rejectWhenFull(input.ciphertext.length, req.log, 'server at capacity, rejecting create');

  // Only requests that could succeed count against the longer limits.
  if (input.isFile) {
    enforceLimit(fileLimiter, req, res, `Limited to ${fileLimiter.max} file uploads per day per IP. Try again tomorrow.`);
  }
  if (input.recipientEmail) {
    enforceLimit(emailLimiter, req, res, 'Too many verification emails. Try again in an hour.');
  }
  if (input.notifyEmail) {
    enforceLimit(notifyLimiter, req, res, `Limited to ${notifyLimiter.max} view notifications per day per IP. Try again tomorrow.`, input.viewsAllowed);
  }
  enforceLimit(usageLimiter, req, res, `Limited to ${usageLimiter.max} secrets per day per IP. Try again tomorrow.`);

  // Made before the email, which shows the end of it so that a recipient with
  // several pending secrets can match a code to the right link.
  const id        = crypto.randomUUID();
  const expiresAt = Date.now() + input.expiresInHours * 3_600_000;
  const otpHash   = input.recipientEmail ? await sendOtp(id, input, req.log) : null;

  // Re-checked here, after the only await in this handler - see
  // capacityExceeded()'s comment. A reject at this point is rarer and means a
  // code may already be in the recipient's inbox for a secret that was never
  // stored; logged distinctly so that's visible.
  rejectWhenFull(input.ciphertext.length, req.log, 'server reached capacity while this create request was in flight, rejecting');
  storeSecret(id, input, otpHash, expiresAt);

  stats.secretsCreated++;
  if (otpHash) stats.secretsWithEmail++;
  req.log.info({
    secretId:       idFragment(id),
    source:         requestSource(req),
    isFile:         input.isFile,
    viewsAllowed:   input.viewsAllowed,
    expiresInHours: input.expiresInHours,
    hasOtp:         input.recipientEmail !== null,
    hasPassphrase:  input.passphrase !== null,
    hasNotify:      input.notifyEmail !== null,
  }, 'secret created');

  res.status(201).json({ id });
}

module.exports = { createSecret };
