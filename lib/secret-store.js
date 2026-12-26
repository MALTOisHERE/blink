'use strict';

const { UUID_RE } = require('./formats');
const { logger }  = require('./logger');
const { stats }   = require('./stats');
const { dataFile, writeDataFile, takeSnapshot } = require('./data-files');

// ── In-memory store ─────────────────────────────────────────────────────────
// Deliberately never touches disk during normal operation - that's what
// makes a VPS compromise or disk forensics unable to recover a pending
// secret. The one exception: a GRACEFUL shutdown (a deploy, `docker compose
// restart`) snapshots this Map to the existing /data volume just before
// exiting, and reloads it on the next startup - see saveSecretsSnapshot()
// and loadSecretsSnapshot() below. This loses nothing extra in security
// terms: every value already stored here is the same encrypted ciphertext
// and K3-masked K2 that would be written to the snapshot, never plaintext,
// never usable without K1 (which never reaches the server). A hard crash,
// SIGKILL, or power loss still loses everything unviewed - there's no
// graceful-shutdown moment to snapshot in that case, same as always.
const secrets     = new Map();
const MAX_SECRETS      = 10_000;
// MAX_SECRETS alone doesn't bound memory: a file secret's ciphertext can be
// ~35MB (base64), so 10,000 of those would be ~350GB, nowhere near
// the container's actual memory limit (512MB by default - see
// docker-compose.yml). This caps the combined ciphertext size actually
// held in memory at once, independent of how many secrets that is.
const MAX_TOTAL_CIPHERTEXT_BYTES = Number(process.env.MAX_SECRETS_BYTES) || 256 * 1024 * 1024;
// ciphertext is always base64 (ASCII-only), so .length (UTF-16 code units)
// and its real byte count are numerically identical - Buffer.byteLength is
// used anyway so this stays correct even if that ever changed, and reads
// honestly as a byte count rather than a string-length stand-in for one.
// It's still only the dominant cost for a *file* secret, though: a text
// secret's own ciphertext is tiny, and this still ignores every other
// stored field (iv, k2, k1Hash, ctIv, otpHash, ...) plus each
// entry's own Map/object overhead in V8 - all real bytes this number would
// otherwise pretend don't exist. PER_SECRET_OVERHEAD_BYTES is a deliberately
// generous fixed estimate covering that, so the total stays a safe upper
// bound even for a store full of many small text secrets, not just a few
// large file ones.
const PER_SECRET_OVERHEAD_BYTES = 512;
function totalStoredCiphertextBytes() {
  let total = 0;
  for (const s of secrets.values()) total += Buffer.byteLength(s.ciphertext, 'utf8') + PER_SECRET_OVERHEAD_BYTES;
  return total;
}
// Checked once up front (cheap fail-fast before any validation/scrypt/email
// work) and again right before secrets.set() in POST /api/secret. Two calls
// because the handler's only await - sending the OTP email, when the request
// asks for one - sits between them: without a check on both sides of it,
// concurrent requests already past the first check could all still be
// in-flight when they each reach secrets.set(), overrunning both caps before
// any of them is reflected in secrets.size/totalStoredCiphertextBytes(). The
// final check has no await after it, so it's effectively atomic per request.
function capacityExceeded(ciphertextLen) {
  return secrets.size >= MAX_SECRETS
    || totalStoredCiphertextBytes() + ciphertextLen + PER_SECRET_OVERHEAD_BYTES > MAX_TOTAL_CIPHERTEXT_BYTES;
}
const SNAPSHOT_FILE = dataFile(process.env.SECRETS_SNAPSHOT_FILE, 'secrets-snapshot.json');

function loadSecretsSnapshot() {
  const entries = takeSnapshot(SNAPSHOT_FILE, 'secrets');
  if (entries === null) return;
  if (!Array.isArray(entries)) {
    logger.error({ type: typeof entries }, 'secrets snapshot was not an array, discarding it');
    return;
  }

  const now = Date.now();
  let restored = 0;
  let expired  = 0;
  let rejected = 0;
  let capped   = 0;
  for (const entry of entries) {
    if (!isValidSnapshotEntry(entry)) { rejected++; continue; }
    const [id, secret] = entry;
    if (secret.expiresAt <= now) { expired++; continue; }
    // A corrupted or tampered snapshot could otherwise carry far more
    // entries/bytes than MAX_SECRETS/MAX_TOTAL_CIPHERTEXT_BYTES allow for a
    // live create - those caps exist to keep this server inside its
    // container memory limit, so restoring past them would defeat the point.
    if (capacityExceeded(secret.ciphertext.length)) { capped++; continue; }
    secrets.set(id, secret);
    restored++;
  }
  logger.info({ restored, expired, rejected, capped }, 'secrets restored from graceful-shutdown snapshot');
}

// Structural sanity check on one [id, secret] pair from a restored snapshot,
// not a full semantic re-validation (a K4-wrapped ciphertext's length, for
// example, doesn't follow the same bounds POST /api/secret enforces on a
// fresh submission) - just enough to guarantee every field this file
// actually reads later (ciphertext.length, expiresAt comparisons, etc.)
// is the type it's assumed to be, so a corrupted or hand-edited snapshot
// can't crash the server or silently create an unusable/malformed secret.
function isNonEmptyString(v) { return typeof v === 'string' && v.length > 0; }
function isNullableString(v) { return v === null || typeof v === 'string'; }
function isOptionalString(v)  { return v === undefined || isNullableString(v); }
function isNonNegativeInt(v)  { return Number.isInteger(v) && v >= 0; }
function isHex(v, bytes)      { return typeof v === 'string' && v.length === bytes * 2 && /^[0-9a-f]+$/.test(v); }

// A lost passphrase or code hash would otherwise read as "none was set", and
// the secret would open without it.
function hasValidProtection({ passHash, passSalt, otpHash }) {
  const passphrase = (passHash === null && passSalt === null) || (isHex(passHash, 32) && isHex(passSalt, 16));
  return passphrase && (otpHash === null || isHex(otpHash, 32));
}

function isValidSnapshotEntry(entry) {
  if (!Array.isArray(entry) || entry.length !== 2) return false;
  const [id, secret] = entry;
  if (!UUID_RE.test(id) || !secret || typeof secret !== 'object') return false;
  return isNonEmptyString(secret.ciphertext)
    && isNonEmptyString(secret.iv)
    && isNonEmptyString(secret.k2)
    && isNullableString(secret.k1Hash)
    && isNullableString(secret.ctIv)
    && Number.isFinite(secret.expiresAt)
    && isNonNegativeInt(secret.viewsLeft)
    && isNonNegativeInt(secret.otpAttempts)
    && isNonNegativeInt(secret.passAttempts)
    && typeof secret.isFile === 'boolean'
    && isOptionalString(secret.filename)
    && isOptionalString(secret.mimetype)
    && isNullableString(secret.notifyEmail)
    && hasValidProtection(secret);
}

function saveSecretsSnapshot() {
  try {
    writeDataFile(SNAPSHOT_FILE, JSON.stringify([...secrets.entries()]));
    logger.info({ count: secrets.size }, 'secrets snapshotted for graceful restart');
  } catch (err) {
    logger.error({ err }, 'failed to snapshot secrets before shutdown - any unviewed secret will be lost');
  }
}

loadSecretsSnapshot();

setInterval(() => {
  const now = Date.now();
  let purged = 0;
  for (const [id, s] of secrets) {
    if (now > s.expiresAt) {
      secrets.delete(id);
      stats.secretsExpired++;
      purged++;
    }
  }
  if (purged > 0) {
    logger.info({ purged, remaining: secrets.size }, 'expired secrets purged');
  }
}, 60_000).unref();

module.exports = { secrets, capacityExceeded, totalStoredCiphertextBytes, saveSecretsSnapshot };
