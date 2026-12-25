'use strict';

// ── What POST /api/secret accepts ────────────────────────────────────────────
// Turns the untrusted body into a request the server can rely on, or throws an
// HttpError. No side effects: nothing is counted, sent or stored here.
const { HttpError }       = require('./http-error');
const { emailConfigured } = require('./emails');
const { B64_RE, KEY_B64_LEN } = require('./formats');

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// AES-GCM IV must be 12 raw bytes → exactly 16 base-64 chars
const IV_B64_LEN  = 16;
// AES-GCM output is always at least 16-byte auth tag → min 24 base-64 chars
const MIN_CT_LEN      = 24;
// Max plaintext 10 KB + 16-byte GCM tag → ≤ 13 720 base-64 chars
const MAX_CT_LEN      = 13_720;
// Max file 5 MB + 16-byte GCM tag → ≤ 6 990 528 base-64 chars
const MAX_FILE_CT_LEN = 6_990_528;
const MAX_FILENAME_LEN = 255;
const MAX_MIMETYPE_LEN = 127;

const ALLOWED_TTL_HOURS  = new Set([1, 6, 24, 48, 168]);
const DEFAULT_TTL_HOURS  = 48;
const MAX_VIEWS          = 5;
const PASSPHRASE_MIN_LEN = 4;
const PASSPHRASE_MAX_LEN = 128;

// JSON can hold objects that Number() throws on.
function toNumber(v) {
  return typeof v === 'number' || typeof v === 'string' ? Number(v) : Number.NaN;
}

function isBase64(v) { return typeof v === 'string' && B64_RE.test(v); }

function isShortText(v, maxLen) {
  return typeof v === 'string' && v.trim() !== '' && v.length <= maxLen;
}

function parseEncrypted({ ciphertext, iv, k2, k1Hash }, maxCtLen) {
  const valid = isBase64(ciphertext) && ciphertext.length >= MIN_CT_LEN && ciphertext.length <= maxCtLen
    && isBase64(iv)     && iv.length === IV_B64_LEN
    && isBase64(k2)     && k2.length === KEY_B64_LEN
    && isBase64(k1Hash) && k1Hash.length === KEY_B64_LEN;
  if (!valid) throw new HttpError(400, 'Invalid payload.');
  return { ciphertext, iv, k2, k1Hash };
}

function parseFile({ filename, mimetype }) {
  if (!isShortText(filename, MAX_FILENAME_LEN)) throw new HttpError(400, 'Invalid filename.');
  if (!isShortText(mimetype, MAX_MIMETYPE_LEN)) throw new HttpError(400, 'Invalid mimetype.');
  return { filename: filename.trim(), mimetype: mimetype.trim() };
}

function parseViews(raw) {
  if (raw === undefined) return 1;
  const views = toNumber(raw);
  if (!Number.isInteger(views) || views < 1 || views > MAX_VIEWS) throw new HttpError(400, 'Invalid views value.');
  return views;
}

function parsePassphrase(raw) {
  if (raw === undefined) return null;
  if (typeof raw !== 'string' || raw.length < PASSPHRASE_MIN_LEN || raw.length > PASSPHRASE_MAX_LEN) {
    throw new HttpError(400, `Passphrase must be ${PASSPHRASE_MIN_LEN}-${PASSPHRASE_MAX_LEN} characters.`);
  }
  return raw;
}

function parseEmail(raw, { invalid, unavailable }) {
  if (raw === undefined) return null;
  if (!emailConfigured) throw new HttpError(503, unavailable);
  if (typeof raw !== 'string' || !EMAIL_RE.test(raw)) throw new HttpError(400, invalid);
  return raw;
}

function parseCreateRequest(body) {
  if (!body || typeof body !== 'object') throw new HttpError(400, 'Invalid payload.');
  const isFile = body.isFile === true;
  const hours  = toNumber(body.expiresIn);
  return {
    ...parseEncrypted(body, isFile ? MAX_FILE_CT_LEN : MAX_CT_LEN),
    isFile,
    ...(isFile ? parseFile(body) : { filename: null, mimetype: null }),
    viewsAllowed: parseViews(body.views),
    passphrase:   parsePassphrase(body.passphrase),
    notifyEmail:  parseEmail(body.notifyEmail, {
      invalid:     'Invalid notification email address.',
      unavailable: 'Email is not configured on this server.',
    }),
    recipientEmail: parseEmail(body.recipientEmail, {
      invalid:     'Invalid email address.',
      unavailable: 'Email verification is not configured on this server.',
    }),
    expiresInHours: ALLOWED_TTL_HOURS.has(hours) ? hours : DEFAULT_TTL_HOURS,
  };
}

module.exports = { parseCreateRequest, PASSPHRASE_MAX_LEN };
