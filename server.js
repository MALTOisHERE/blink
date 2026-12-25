'use strict';

// ── Blink server ─────────────────────────────────────────────────────────────
// Express app for the whole backend: creating/revealing view-once encrypted
// secrets, the optional passphrase/email-OTP gates on a reveal, rate
// limiting, and the in-memory store with graceful-restart snapshotting. See
// the README's "Key architecture" section for the K1-K4 model this file
// implements; this is the only place K3/K4 live. AES-GCM decryption itself
// never happens here, on purpose - this server only ever sees ciphertext and
// key *halves*, never the complete key or any plaintext; see unmaskK2()
// below and clientDecrypt() in public/view.js.
//
// Blink is entirely free - every feature below (passphrase, multi-view,
// 7-day expiry, view notifications) is available to anyone, no account or
// payment involved. If you'd like to support development, there's a donate
// link in the site header.

const express      = require('express');
const crypto       = require('node:crypto');
const fs           = require('node:fs');
const path         = require('node:path');
const { Resend }   = require('resend');
const pinoHttp     = require('pino-http');

const { RateLimiter }  = require('./lib/ratelimiter');
const { logger, LOGS_DIR, flushLogs } = require('./lib/logger');

const { version: APP_VERSION } = require('./package.json');

const app = express();

// Every persisted file under the data directory (secrets/rate-limit
// snapshots, stats) holds encrypted secret state, so both the directory and
// the files themselves are created non-world/group readable rather than
// left to the process umask. Each save goes through a temp-file-then-rename
// (see saveStats() etc. below), so a file that predates this restriction
// gets corrected to 0600 the next time it's saved, not just on first creation.
const SENSITIVE_DIR_MODE  = 0o700;
const SENSITIVE_FILE_MODE = 0o600;

// ── Trust reverse proxy (Docker bridge, plus whatever each deployment adds) ─
// Used to be a bare hop count (`trust proxy, 2`): trusts the 2 rightmost
// X-Forwarded-For entries unconditionally, no matter whose IP they actually
// are. That only stays correct as long as the request path never changes -
// if the origin ever became directly reachable, anyone could hand-craft a
// 2-entry X-Forwarded-For and have Express believe whatever client IP they
// put first.
//
// 'uniquelocal' is the one hop this project can assume for everyone: the
// included docker-compose.yml always puts this behind a reverse proxy on
// the same host, reached through Docker's own bridge network - Docker's
// userland proxy (the host's published-port listener) connects in from the
// bridge gateway (a private RFC1918 address), not literally 127.0.0.1, so
// that hop needs trusting unconditionally for req.ip to resolve past
// Docker's own NAT at all.
//
// Anything in front of that reverse proxy - a CDN, a tunnel, nothing - is a
// per-deployment choice this project can't assume (Blink is self-hosted;
// hard-coding one provider's IP ranges here would be wrong for anyone not
// using it). TRUSTED_PROXIES lets each operator say what else to trust: a
// comma-separated list of IPs/CIDRs, or the special values 'loopback' /
// 'linklocal' / 'uniquelocal' that `proxy-addr` (Express's own trust-proxy
// implementation) understands. For a deployment behind Cloudflare, for
// example, that means Cloudflare's current published ranges - copy them
// from https://www.cloudflare.com/ips/ when setting this up, not from
// memory or an old copy, since they do change over time.
//
// Leaving TRUSTED_PROXIES unset trusts only the Docker-bridge hop, correct
// for a deployment with nothing but the bundled reverse proxy in front -
// but wrong (silently misattributing every visitor to one rotating edge IP,
// breaking every IP-keyed rate limiter and the `ip` field on every log
// line) for a deployment that adds a CDN/proxy in front of that without
// also setting this.
const TRUSTED_PROXIES = (process.env.TRUSTED_PROXIES || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
app.set('trust proxy', ['uniquelocal', ...TRUSTED_PROXIES]);

// ── Request logging ──────────────────────────────────────────────────────────
// Every request still gets req.log attached (route handlers log their own
// business events through it, carrying the same request id, so a single
// request's whole story can be traced by id) — but the automatic "request
// completed" line is only emitted for /api/* traffic, where the actions
// actually are. Static assets and plain page loads (CSS, JS, images, /,
// /about, /view/:id, ...) would otherwise produce one log line per file on
// every page load, which is pure noise next to the business-event logs
// already scattered through the API routes. Errors are never silenced by
// this: the global error handler and the 404 handler below log explicitly,
// regardless of path, independent of this ignore rule.
app.use(pinoHttp({
  logger,
  autoLogging: {
    ignore(req) { return !req.url.startsWith('/api/'); },
  },
  customLogLevel(_req, res, err) {
    if (err || res.statusCode >= 500) return 'error';
    if (res.statusCode >= 400) return 'warn';
    return 'info';
  },
  customSuccessMessage(req, res) {
    return `${req.method} ${req.url} ${res.statusCode}`;
  },
  customErrorMessage(req, res, err) {
    return `${req.method} ${req.url} ${res.statusCode} - ${err.message}`;
  },
  // pino-http's own req.remoteAddress reads the raw TCP socket, which behind
  // nginx/Cloudflare is always the reverse proxy's address, not the visitor's
  // - useless for "who actually did this." req.ip is Express's own address,
  // already trust-proxy-aware (see the app.set('trust proxy', ...) call
  // above, which the rate limiters already rely on for the same reason) and
  // resolves to the real client IP. customProps runs per-request, so it sees the same
  // req.ip every route handler does. Added here, not as a replacement for
  // remoteAddress, so both are visible: `ip` for attribution, remoteAddress
  // for proxy-layer debugging if that's ever actually what's being debugged.
  customProps(req) {
    return { ip: req.ip };
  },
}));

// ── Branding (optional) ──────────────────────────────────────────────────────
// Nothing here has a hardcoded default pointing at this deployment's own
// domain/CDN - a self-hoster who doesn't set LOGO_URL just gets emails with
// no logo image (still shows the "Blink" wordmark text) instead of someone
// else's branding; the CSP's img-src only widens to LOGO_URL's own origin
// when it's actually set.
const LOGO_URL = process.env.LOGO_URL || null;
let LOGO_ORIGIN = null;
if (LOGO_URL) {
  try { LOGO_ORIGIN = new URL(LOGO_URL).origin; }
  catch { logger.warn('LOGO_URL is not a valid URL, ignoring it'); }
}

// ── Security headers ────────────────────────────────────────────────────────
// CSP default-src 'none' plus narrow allowlists per directive: every
// resource type must be explicitly opted in, so a new script/style/image
// source added anywhere in the frontend fails closed until it's added here
// too. LOGO_ORIGIN (above) is the only external image origin, added only
// when LOGO_URL is configured.
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options',     'nosniff');
  res.setHeader('X-Frame-Options',            'DENY');
  res.setHeader('X-XSS-Protection',           '0');
  res.setHeader('Referrer-Policy',            'no-referrer');
  res.setHeader('Permissions-Policy',         'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy',   'same-origin');
  // COEP requires every cross-origin resource (including an <iframe>) to
  // send a matching header back, which youtube-nocookie.com's embed does
  // not - both /about's demo video and /'s first-visit intro video popup
  // would otherwise fail to load with ERR_BLOCKED_BY_RESPONSE. Nothing on
  // this site needs cross-origin isolation (no SharedArrayBuffer/WASM
  // threads), so this is safe to skip on the pages that embed something.
  if (req.path !== '/about' && req.path !== '/') {
    res.setHeader('Cross-Origin-Embedder-Policy', 'credentialless');
  }
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'none'",
      "script-src 'self'",
      "style-src 'self'",
      "font-src 'self'",
      `img-src 'self' data:${LOGO_ORIGIN ? ` ${LOGO_ORIGIN}` : ''}`,
      // api.github.com is called client-side by github-stars.js, straight
      // from each visitor's own browser - never through this server.
      "connect-src 'self' https://api.github.com",
      "manifest-src 'self'",
      "worker-src 'self'",
      // The about page's demo video is the one embedded frame on the site -
      // youtube-nocookie.com is YouTube's privacy-enhanced embed domain
      // (no tracking cookies until playback actually starts).
      "frame-src https://www.youtube-nocookie.com",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; ')
  );
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }
  next();
});

// ── HTTPS redirect (production only) ───────────────────────────────────────
// Uses a configured HOST env var to avoid open-redirect via attacker-controlled Host header.
if (process.env.NODE_ENV === 'production' && process.env.HOST) {
  const CANONICAL_HOST = process.env.HOST; // e.g. "yourdomain.com"
  app.use((req, res, next) => {
    if (req.headers['x-forwarded-proto'] && req.headers['x-forwarded-proto'] !== 'https') {
      return res.redirect(301, `https://${CANONICAL_HOST}${req.url}`);
    }
    next();
  });
}

// ── Rate limiters (configurable via env for testing) ───────────────────────
const createLimiter = new RateLimiter(60_000,    parseInt(process.env.CREATE_RATE_LIMIT || '10',  10), 'create');
const readLimiter   = new RateLimiter(60_000,    parseInt(process.env.READ_RATE_LIMIT   || '30',  10), 'read');
const emailLimiter  = new RateLimiter(3_600_000, parseInt(process.env.EMAIL_RATE_LIMIT  || '3',   10), 'email');
// Every creator is anonymous (no accounts), so this is bucketed by IP - the
// only signal available. One tier for everyone now that every feature is free.
const usageLimiter = new RateLimiter(86_400_000, parseInt(process.env.USAGE_RATE_LIMIT || '20', 10), 'usage');
// Files cost far more memory/disk per secret than text, so they get their own,
// tighter daily cap - counted against usageLimiter too, not instead of it.
const fileLimiter = new RateLimiter(86_400_000, parseInt(process.env.FILE_RATE_LIMIT || '5', 10), 'file');

// All five share one list purely so the snapshot below can loop over them —
// the limiters themselves are otherwise unrelated and bucket independently.
const allRateLimiters = [createLimiter, readLimiter, emailLimiter, usageLimiter, fileLimiter];

// ── Body parser ──────────────────────────────────────────────────────────────
// 10mb covers the largest allowed file upload (5 MB file, base64-encoded)
// plus headroom. Applied per-route (not globally) so static assets never pay
// for parsing a body that isn't there.
const jsonBody = express.json({ limit: '10mb', strict: true });

// ── Static files (HTML pages served no-store) ──────────────────────────────
app.use(express.static(path.join(__dirname, 'public'), {
  etag: true,
  lastModified: true,
  setHeaders(res, filePath) {
    if (filePath.endsWith('.html')) {
      res.setHeader('Cache-Control', 'no-store');
    }
  },
}));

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
// stored field (iv, k2, k1Hash, ctIv, otpHash, filename, ...) plus each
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
const ALLOWED_TTL_HOURS   = new Set([1, 6, 24, 48, 168]);
const DEFAULT_TTL_HOURS   = 48;
const MAX_VIEWS           = 5;
const PASSPHRASE_MIN_LEN  = 4;
const PASSPHRASE_MAX_LEN  = 128;
const MAX_AUTH_ATTEMPTS   = 5;

const SECRETS_SNAPSHOT_FILE = process.env.SECRETS_SNAPSHOT_FILE || path.join(__dirname, 'data', 'secrets-snapshot.json');

function loadSecretsSnapshot() {
  let raw;
  try {
    raw = fs.readFileSync(SECRETS_SNAPSHOT_FILE, 'utf8');
  } catch {
    return; // normal case: no snapshot exists (last shutdown wasn't graceful, or this is a fresh start)
  }
  // Delete immediately after reading, graceful or not - a snapshot should
  // never linger on disk longer than the one restart it was written for.
  try { fs.unlinkSync(SECRETS_SNAPSHOT_FILE); } catch {}

  let entries;
  try {
    entries = JSON.parse(raw);
  } catch (err) {
    logger.error({ err }, 'secrets snapshot was corrupt, discarding it');
    return;
  }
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
// Inlined rather than reusing the shared UUID_RE further down this file:
// that constant isn't defined yet at the point loadSecretsSnapshot() runs
// (module-load time, before the "Validators" section below it), so
// referencing it here would throw on startup.
const SNAPSHOT_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
function isNonEmptyString(v) { return typeof v === 'string' && v.length > 0; }
function isNullableString(v) { return v === null || typeof v === 'string'; }
function isNonNegativeInt(v)  { return Number.isInteger(v) && v >= 0; }

function isValidSnapshotEntry(entry) {
  if (!Array.isArray(entry) || entry.length !== 2) return false;
  const [id, secret] = entry;
  if (!SNAPSHOT_UUID_RE.test(id) || !secret || typeof secret !== 'object') return false;
  return isNonEmptyString(secret.ciphertext)
    && isNonEmptyString(secret.iv)
    && isNonEmptyString(secret.k2)
    && isNullableString(secret.k1Hash)
    && isNullableString(secret.ctIv)
    && Number.isFinite(secret.expiresAt)
    && isNonNegativeInt(secret.viewsLeft)
    && isNonNegativeInt(secret.otpAttempts)
    && isNonNegativeInt(secret.passAttempts)
    && typeof secret.isFile === 'boolean';
}

function saveSecretsSnapshot() {
  try {
    const tmp = SECRETS_SNAPSHOT_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify([...secrets.entries()]), { mode: SENSITIVE_FILE_MODE });
    fs.renameSync(tmp, SECRETS_SNAPSHOT_FILE);
    logger.info({ count: secrets.size }, 'secrets snapshotted for graceful restart');
  } catch (err) {
    logger.error({ err }, 'failed to snapshot secrets before shutdown - any unviewed secret will be lost');
  }
}

try { fs.mkdirSync(path.dirname(SECRETS_SNAPSHOT_FILE), { recursive: true, mode: SENSITIVE_DIR_MODE }); } catch {}
loadSecretsSnapshot();

// Same graceful-restart snapshot idea as the secrets Map above, but for
// rate-limiter state: without this, a deploy silently zeroes everyone's
// daily free/pro usage count and resets every in-progress burst window,
// which is a real abuse window (max out the free tier, wait for the next
// deploy, repeat) rather than just a UX surprise.
const RATE_LIMITS_SNAPSHOT_FILE = process.env.RATE_LIMITS_SNAPSHOT_FILE || path.join(__dirname, 'data', 'rate-limits-snapshot.json');

function loadRateLimitsSnapshot() {
  let raw;
  try {
    raw = fs.readFileSync(RATE_LIMITS_SNAPSHOT_FILE, 'utf8');
  } catch {
    return;
  }
  try { fs.unlinkSync(RATE_LIMITS_SNAPSHOT_FILE); } catch {}

  let byName;
  try {
    byName = JSON.parse(raw);
  } catch (err) {
    logger.error({ err }, 'rate limits snapshot was corrupt, discarding it');
    return;
  }

  let restored = 0;
  for (const limiter of allRateLimiters) {
    const entries = byName[limiter.name];
    if (!entries) continue;
    limiter.restore(entries);
    restored++;
  }
  logger.info({ restored }, 'rate limiter state restored from graceful-shutdown snapshot');
}

function saveRateLimitsSnapshot() {
  try {
    const byName = {};
    for (const limiter of allRateLimiters) byName[limiter.name] = limiter.serialize();
    const tmp = RATE_LIMITS_SNAPSHOT_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(byName), { mode: SENSITIVE_FILE_MODE });
    fs.renameSync(tmp, RATE_LIMITS_SNAPSHOT_FILE);
    logger.info('rate limiter state snapshotted for graceful restart');
  } catch (err) {
    logger.error({ err }, 'failed to snapshot rate limiter state before shutdown - usage counts will reset');
  }
}

try { fs.mkdirSync(path.dirname(RATE_LIMITS_SNAPSHOT_FILE), { recursive: true, mode: SENSITIVE_DIR_MODE }); } catch {}
loadRateLimitsSnapshot();

// ── Statistics ───────────────────────────────────────────────────────────────
const STATS_FILE = process.env.STATS_FILE || path.join(__dirname, 'data', 'stats.json');

const STATS_DEFAULTS = {
  secretsCreated:      0,
  secretsWithEmail:    0,
  emailsSent:          0,
  secretsRevealed:     0,
  secretsExpired:      0,
  secretsBruteForced:  0,
  otpFailures:         0,
};

let stats = { ...STATS_DEFAULTS };

try {
  fs.mkdirSync(path.dirname(STATS_FILE), { recursive: true, mode: SENSITIVE_DIR_MODE });
  const raw = fs.readFileSync(STATS_FILE, 'utf8');
  stats = { ...STATS_DEFAULTS, ...JSON.parse(raw) };
} catch {}

function saveStats() {
  try {
    const tmp = STATS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(stats, null, 2), { mode: SENSITIVE_FILE_MODE });
    fs.renameSync(tmp, STATS_FILE);
  } catch (err) {
    logger.error({ err }, 'failed to persist stats file');
  }
}

// Purge interval declared after stats so stats.secretsExpired is always initialised
const purge = setInterval(() => {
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
}, 60_000);

const statsPersist = setInterval(saveStats, 60_000);
if (purge.unref) purge.unref();
if (statsPersist.unref) statsPersist.unref();

// ── Validators ──────────────────────────────────────────────────────────────
const UUID_RE  = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const B64_RE   = /^[A-Za-z0-9+/]+=*$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
// AES-GCM IV must be 12 raw bytes → exactly 16 base-64 chars
const IV_B64_LEN  = 16;
// AES-256 key half (32 bytes) → exactly 44 base-64 chars. A SHA-256 digest
// (K1's hash, sent at both creation and reveal - K1 itself never crosses
// the network) is also 32 bytes, so this length applies to both.
const K2_B64_LEN  = 44;
// AES-GCM output is always at least 16-byte auth tag → min 24 base-64 chars
const MIN_CT_LEN      = 24;
// Max plaintext 10 KB + 16-byte GCM tag → ≤ 13 720 base-64 chars
const MAX_CT_LEN      = 13_720;
// Max file 5 MB + 16-byte GCM tag → ≤ 6 990 528 base-64 chars
const MAX_FILE_CT_LEN = 6_990_528;
const MAX_FILENAME_LEN = 255;

// ── Startup checks ────────────────────────────────────────────────────────────
if (process.env.CIPHER_KEY && !/^[0-9a-f]{64}$/i.test(process.env.CIPHER_KEY)) {
  logger.fatal('CIPHER_KEY must be exactly 64 hex characters (32 bytes). Exiting.');
  process.exit(1);
}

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

// ── Email client ─────────────────────────────────────────────────────────────
const resendClient = process.env.RESEND_API_KEY ? new Resend(process.env.RESEND_API_KEY) : null;

// ── Reveal-time key release (true end-to-end: server never decrypts) ───────
// The server never reconstructs K = K1 XOR K2 and never touches plaintext -
// AES-GCM decryption happens exclusively in the recipient's browser (see
// clientDecrypt() in public/view.js). This function's only job is deciding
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

// ── Email (Resend) ───────────────────────────────────────────────────────────
// Last 8 hex chars of the secret's UUID — enough to eyeball-match this email
// against the tail of a specific share link, without dumping a full 36-char
// UUID into the email body. Not sensitive: it doesn't help decrypt anything.
function idFragment(id) {
  return id.slice(-8);
}

// Every first-party client (website, extension, CLI) sends an explicit
// X-Blink-Client header identifying itself - just a self-reported label for
// log/stats breakdowns, not a security boundary, so it's trusted as-is.
// Falls back to sniffing Origin (set by the browser itself, not the caller -
// a fetch() from an extension's background worker always carries
// Origin: chrome-extension://<id>/moz-extension://<id>, the website's own
// same-origin requests carry Origin: https://blink.malto.icu) for older
// extension builds and third-party scripts that predate the header.
function requestSource(req) {
  const declared = (req.headers['x-blink-client'] || '').toLowerCase();
  if (declared === 'web' || declared === 'extension' || declared === 'cli') return declared;
  const origin = req.headers.origin || '';
  if (origin.startsWith('chrome-extension://') || origin.startsWith('moz-extension://')) return 'extension';
  if (origin) return 'web';
  return 'unknown';
}

function formatExpiry(hours) {
  if (hours < 24) return `${hours} hour${hours === 1 ? '' : 's'}`;
  const days = Math.round(hours / 24);
  return `${days} day${days === 1 ? '' : 's'}`;
}

function viewsSetByLine(viewsAllowed) {
  return viewsAllowed > 1
    ? `The sender set this secret to be viewed up to ${viewsAllowed} times.`
    : 'The sender set this secret to be viewed only once.';
}

// Shared chrome for both transactional emails: logo + wordmark, a green
// eyebrow badge naming the email's type, and a fading green divider —
// mirrors the site's own light-theme tokens (style.css) and badge pattern
// (e.g. .about-hero-badge), since CSS mask-recoloring isn't available in
// email clients. The logo cell is skipped entirely when LOGO_URL isn't
// configured, rather than falling back to this deployment's own image.
function emailHeader(eyebrow) {
  const logoCell = LOGO_URL
    ? `<td style="vertical-align:middle;width:32px;"><img src="${LOGO_URL}" alt="Blink" width="32" height="32" style="display:block;height:32px;width:32px;"></td>`
    : '';
  return `
    <tr><td style="padding:24px 28px 18px;">
      <table role="presentation" cellpadding="0" cellspacing="0" width="100%"><tr>
        ${logoCell}
        <td style="vertical-align:middle;padding-left:10px;white-space:nowrap;">
          <span style="color:#2f9e2a;font-size:18px;font-weight:700;">Blink</span>
          <span style="display:inline-block;margin-left:8px;border:1px solid rgba(0,0,0,0.10);border-radius:999px;padding:3px 9px;font-size:10px;color:#9aa0aa;vertical-align:middle;">by MALTO</span>
        </td>
        <td style="vertical-align:middle;text-align:right;">
          <span style="display:inline-block;border:1px solid rgba(97,207,90,.2);background:rgba(97,207,90,.10);border-radius:999px;padding:4px 12px;font-size:10px;font-weight:600;letter-spacing:0.08em;color:#2f9e2a;text-transform:uppercase;">${eyebrow}</span>
        </td>
      </tr></table>
    </td></tr>
    <tr><td style="padding:0 28px;"><div style="height:1px;background:linear-gradient(90deg, rgba(255,255,255,0), rgba(97,207,90,.55), rgba(255,255,255,0));"></div></td></tr>
  `;
}

// The version/site line links to this deployment's own HOST, not a
// hardcoded domain - without HOST configured, it's still just plain text.
function emailFooter() {
  const siteLine = process.env.HOST
    ? `Blink v${APP_VERSION} &middot; <a href="https://${process.env.HOST}" style="color:#9aa0aa;text-decoration:none;">${process.env.HOST}</a>`
    : `Blink v${APP_VERSION}`;
  return `
    <tr><td style="padding:9px 28px;border-top:1px solid rgba(0,0,0,0.10);text-align:center;">
      <p style="margin:0;font-size:10px;line-height:1.3;color:#9aa0aa;">${siteLine}</p>
    </td></tr>
  `;
}

// Hidden preheader text: without it, clients fall back to showing boilerplate
// (e.g. "View in browser") as the inbox preview snippet instead of context.
function preheader(text) {
  const padding = '&#8203;'.repeat(20);
  return `<div style="display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all;">${text} ${padding}</div>`;
}

async function sendOTPEmail(to, otp, id, viewsAllowed = 1, expiresInHours = 48) {
  const { error } = await resendClient.emails.send({
    from:    process.env.EMAIL_FROM || 'Blink <noreply@malto.icu>',
    to,
    subject: '[Blink - Verification] Your Blink verification code',
    html: `
      <div style="margin:0;padding:0;background:#f5f5f5;">
        ${preheader(`Your Blink code: ${otp}. Someone shared a secret with you.`)}
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f5f5;"><tr><td align="center" style="padding:36px 16px;">
          <table role="presentation" width="480" cellpadding="0" cellspacing="0" style="max-width:480px;width:100%;background:#ffffff;border:1px solid rgba(0,0,0,0.10);border-radius:10px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.05);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
            ${emailHeader('Verification')}
            <tr><td style="padding:26px 28px 20px;text-align:center;">
              <p style="margin:0 0 20px;font-size:15px;color:#111111;line-height:1.5;">Someone shared a secret with you. Enter this code on the Blink page to reveal it:</p>
              <div style="background:#f0f0f0;border:1px solid rgba(0,0,0,0.10);border-top:2px solid rgba(97,207,90,.5);border-radius:10px;padding:24px 20px 18px;">
                <span style="font-family:ui-monospace,'SF Mono',Consolas,'Courier New',monospace;font-size:38px;font-weight:700;letter-spacing:9px;color:#2f9e2a;">${otp}</span>
                <div style="margin-top:10px;font-size:11px;color:#68707c;">${viewsSetByLine(viewsAllowed)} Expires in ${formatExpiry(expiresInHours)}.</div>
              </div>
              <p style="margin:16px 0 0;font-size:11px;color:#b5b9bf;line-height:1.6;">Link ...${idFragment(id)} &nbsp;&middot;&nbsp; works once &nbsp;&middot;&nbsp; didn't request it? ignore this email.</p>
            </td></tr>
            ${emailFooter()}
          </table>
        </td></tr></table>
      </div>
    `,
  });
  if (error) throw new Error(error.message);
}

async function sendViewNotification(to, viewsLeft, id) {
  const remaining = viewsLeft > 0
    ? `It can be viewed ${viewsLeft} more time${viewsLeft === 1 ? '' : 's'} before it is destroyed.`
    : 'It has now been permanently deleted from the server.';
  const pill = viewsLeft > 0
    ? `<span style="display:inline-block;background:rgba(97,207,90,.10);border:1px solid rgba(97,207,90,.2);border-radius:999px;padding:7px 16px;font-size:12px;font-weight:600;color:#2f9e2a;">&#9679;&nbsp; ${viewsLeft} view${viewsLeft === 1 ? '' : 's'} left</span>`
    : `<span style="display:inline-block;background:#f0f0f0;border:1px solid rgba(0,0,0,.10);border-radius:999px;padding:7px 16px;font-size:12px;font-weight:600;color:#68707c;">&#9679;&nbsp; Deleted</span>`;
  const previewText = viewsLeft > 0
    ? 'A secret you shared was just viewed.'
    : 'A secret you shared was viewed and deleted.';
  const { error } = await resendClient.emails.send({
    from:    process.env.EMAIL_FROM || 'Blink <noreply@malto.icu>',
    to,
    subject: '[Blink - Activity] Your Blink secret was viewed',
    html: `
      <div style="margin:0;padding:0;background:#f5f5f5;">
        ${preheader(previewText)}
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f5f5;"><tr><td align="center" style="padding:36px 16px;">
          <table role="presentation" width="480" cellpadding="0" cellspacing="0" style="max-width:480px;width:100%;background:#ffffff;border:1px solid rgba(0,0,0,0.10);border-radius:10px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.05);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
            ${emailHeader('Activity')}
            <tr><td style="padding:26px 28px 20px;text-align:center;">
              <p style="margin:0 0 16px;font-size:15px;color:#111111;line-height:1.5;">A secret you shared on Blink was just viewed.</p>
              <div style="margin:0 0 12px;">${pill}</div>
              <p style="margin:0 0 16px;font-size:12px;color:#68707c;line-height:1.5;">${remaining}</p>
              <p style="margin:0;font-size:11px;color:#b5b9bf;line-height:1.6;">Link ...${idFragment(id)}</p>
            </td></tr>
            ${emailFooter()}
          </table>
        </td></tr></table>
      </div>
    `,
  });
  if (error) throw new Error(error.message);
}

// Express 4 ignores the promise a handler returns: a rejection would reach
// lib/logger.js's unhandledRejection hook, which ends the process and with it
// every secret in memory. This sends it to the error handler instead.
function asyncHandler(handler) {
  return (req, res, next) => { handler(req, res, next).catch(next); };
}

// JSON can hold objects that Number() throws on.
function toNumber(v) {
  return typeof v === 'number' || typeof v === 'string' ? Number(v) : Number.NaN;
}

// ── POST /api/secret ────────────────────────────────────────────────────────
app.post('/api/secret', createLimiter.middleware(), jsonBody, asyncHandler(async (req, res) => {
  const body = req.body;
  if (!body || typeof body !== 'object') {
    return res.status(400).json({ error: 'Invalid payload.' });
  }

  const {
    ciphertext, iv, k2, k1Hash, recipientEmail, expiresIn: expiresInRaw,
    isFile, filename: rawFilename, mimetype: rawMimetype,
    views: viewsRaw, passphrase: passphraseRaw, notifyEmail: notifyEmailRaw,
  } = body;

  const retryAfter = usageLimiter.check(req.ip);
  if (retryAfter > 0) {
    res.setHeader('Retry-After', String(retryAfter));
    req.log.warn({ limiter: 'usage', retryAfter }, 'rate limit exceeded');
    return res.status(429).json({ error: `Limited to ${usageLimiter.max} secrets per day per IP. Try again tomorrow.` });
  }
  const isFileSecret = isFile === true;
  const maxCtLen = isFileSecret ? MAX_FILE_CT_LEN : MAX_CT_LEN;

  if (isFileSecret) {
    const fileRetryAfter = fileLimiter.check(req.ip);
    if (fileRetryAfter > 0) {
      res.setHeader('Retry-After', String(fileRetryAfter));
      req.log.warn({ limiter: 'file', retryAfter: fileRetryAfter }, 'rate limit exceeded');
      return res.status(429).json({ error: `Limited to ${fileLimiter.max} file uploads per day per IP. Try again tomorrow.` });
    }
  }

  if (
    typeof ciphertext !== 'string' || typeof iv !== 'string' || typeof k2 !== 'string' || typeof k1Hash !== 'string' ||
    !ciphertext || !iv || !k2 || !k1Hash ||
    !B64_RE.test(iv) || !B64_RE.test(ciphertext) || !B64_RE.test(k2) || !B64_RE.test(k1Hash) ||
    iv.length !== IV_B64_LEN ||
    k2.length !== K2_B64_LEN ||
    k1Hash.length !== K2_B64_LEN ||
    ciphertext.length < MIN_CT_LEN ||
    ciphertext.length > maxCtLen
  ) {
    return res.status(400).json({ error: 'Invalid payload.' });
  }

  if (isFileSecret) {
    if (typeof rawFilename !== 'string' || !rawFilename.trim() || rawFilename.length > MAX_FILENAME_LEN) {
      return res.status(400).json({ error: 'Invalid filename.' });
    }
    if (typeof rawMimetype !== 'string' || !rawMimetype.trim() || rawMimetype.length > 127) {
      return res.status(400).json({ error: 'Invalid mimetype.' });
    }
  }

  if (capacityExceeded(ciphertext.length)) {
    req.log.error({ secretsInMemory: secrets.size, bytesInMemory: totalStoredCiphertextBytes() }, 'server at capacity, rejecting create');
    return res.status(503).json({ error: 'Server is at capacity. Try again shortly.' });
  }

  // Generated early so it can be embedded in the OTP email below, letting a
  // recipient with multiple pending secrets match a code to the right link.
  const id = crypto.randomUUID();

  let viewsAllowed = 1;
  if (viewsRaw !== undefined) {
    const v = toNumber(viewsRaw);
    if (!Number.isInteger(v) || v < 1 || v > MAX_VIEWS) {
      return res.status(400).json({ error: 'Invalid views value.' });
    }
    viewsAllowed = v;
  }

  let passHash = null;
  let passSalt = null;
  if (passphraseRaw !== undefined) {
    if (typeof passphraseRaw !== 'string' ||
        passphraseRaw.length < PASSPHRASE_MIN_LEN || passphraseRaw.length > PASSPHRASE_MAX_LEN) {
      return res.status(400).json({ error: `Passphrase must be ${PASSPHRASE_MIN_LEN}-${PASSPHRASE_MAX_LEN} characters.` });
    }
    passSalt = crypto.randomBytes(16);
    passHash = crypto.scryptSync(passphraseRaw, passSalt, 32);
  }

  let notifyEmail = null;
  if (notifyEmailRaw !== undefined) {
    if (!resendClient) {
      req.log.warn('view notification requested but RESEND_API_KEY is not configured');
      return res.status(503).json({ error: 'Email is not configured on this server.' });
    }
    if (typeof notifyEmailRaw !== 'string' || !EMAIL_RE.test(notifyEmailRaw)) {
      return res.status(400).json({ error: 'Invalid notification email address.' });
    }
    notifyEmail = notifyEmailRaw;
  }

  // Computed before the OTP email below so the email can tell the recipient
  // how long the link lasts and how many times the sender allowed it to be viewed.
  const requestedHours = toNumber(expiresInRaw);
  const expiresInHours = ALLOWED_TTL_HOURS.has(requestedHours) ? requestedHours : DEFAULT_TTL_HOURS;
  const expiresAt = Date.now() + expiresInHours * 3_600_000;

  let otpHash = null;
  if (recipientEmail !== undefined) {
    if (!resendClient) {
      req.log.warn('otp email verification requested but RESEND_API_KEY is not configured');
      return res.status(503).json({ error: 'Email verification is not configured on this server.' });
    }
    if (typeof recipientEmail !== 'string' || !EMAIL_RE.test(recipientEmail)) {
      return res.status(400).json({ error: 'Invalid email address.' });
    }
    const emailRetryAfter = emailLimiter.check(req.ip);
    if (emailRetryAfter > 0) {
      res.setHeader('Retry-After', String(emailRetryAfter));
      req.log.warn({ limiter: 'email', retryAfter: emailRetryAfter }, 'rate limit exceeded');
      return res.status(429).json({ error: 'Too many verification emails. Try again in an hour.' });
    }

    const otp = String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');
    otpHash   = hashOtp(otp, id);
    try {
      await sendOTPEmail(recipientEmail, otp, id, viewsAllowed, expiresInHours);
      stats.emailsSent++;
      req.log.info({ secretId: idFragment(id) }, 'otp email sent');
    } catch (err) {
      req.log.error({ err, secretId: idFragment(id) }, 'failed to send otp email');
      return res.status(500).json({ error: 'Failed to send verification email. Please try again.' });
    }
  }

  // Apply K3 mask to K2 before storage: k2Stored = K2 XOR HMAC(K3, id)
  let k2Stored = k2;
  if (K3) {
    const mask     = deriveK3Mask(id);
    const k2Buf    = Buffer.from(k2, 'base64');
    const maskedBuf = Buffer.alloc(32);
    for (let i = 0; i < 32; i++) maskedBuf[i] = k2Buf[i] ^ mask[i];
    k2Stored = maskedBuf.toString('base64');
  }

  // Wrap ciphertext with K4 before storage — K4 is mandatory for any decryption
  let storedCt = ciphertext;
  let ctIv     = null;
  if (K4) {
    ({ encCt: storedCt, ctIv } = encryptWithK4(ciphertext));
  }

  // Re-checked here, after the only await in this handler (the OTP email
  // send above) - see capacityExceeded()'s comment. A reject at this point
  // is rarer and means an OTP email may already be in the recipient's inbox
  // for a secret that was never stored; logged distinctly so that's visible.
  if (capacityExceeded(ciphertext.length)) {
    req.log.error({ secretsInMemory: secrets.size, bytesInMemory: totalStoredCiphertextBytes() }, 'server reached capacity while this create request was in flight, rejecting');
    return res.status(503).json({ error: 'Server is at capacity. Try again shortly.' });
  }

  const filename = isFileSecret ? rawFilename.trim() : null;
  const mimetype = isFileSecret ? rawMimetype.trim() : null;
  secrets.set(id, {
    ciphertext: storedCt, ctIv, iv, k2: k2Stored, k1Hash, expiresAt,
    otpHash, otpAttempts: 0,
    isFile: isFileSecret, filename, mimetype,
    viewsLeft: viewsAllowed,
    passHash: passHash ? passHash.toString('hex') : null,
    passSalt: passSalt ? passSalt.toString('hex') : null,
    passAttempts: 0,
    notifyEmail,
  });

  stats.secretsCreated++;
  if (otpHash) stats.secretsWithEmail++;

  req.log.info({
    secretId:    idFragment(id),
    source:      requestSource(req),
    isFile:      isFileSecret,
    viewsAllowed,
    expiresInHours,
    hasOtp:      !!otpHash,
    hasPassphrase: !!passHash,
    hasNotify:   !!notifyEmail,
  }, 'secret created');

  res.status(201).json({ id });
}));

// ── GET /api/secret/:id ─────────────────────────────────────────────────────
app.get('/api/secret/:id', readLimiter.middleware(), (req, res) => {
  const { id } = req.params;

  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'Invalid identifier.' });
  }

  // This is SHA-256(K1), not K1 itself - K1 never crosses the network at
  // all, at creation or at reveal, only this one-way hash of it does. See
  // the big comment above unmaskK2() for the full reasoning.
  const k1HashHeader = (req.headers['x-key-hash'] || '').trim();
  if (!k1HashHeader || k1HashHeader.length !== K2_B64_LEN || !B64_RE.test(k1HashHeader)) {
    return res.status(400).json({ error: 'Missing or invalid key.' });
  }

  res.setHeader('Cache-Control', 'no-store');

  const secret = secrets.get(id);
  if (!secret) {
    req.log.debug({ secretId: idFragment(id) }, 'secret not found (already viewed, expired, or never existed)');
    return res.status(404).json({ error: 'not_found' });
  }

  if (Date.now() > secret.expiresAt) {
    secrets.delete(id);
    req.log.info({ secretId: idFragment(id) }, 'secret access attempted after expiry');
    return res.status(410).json({ error: 'expired' });
  }

  // A secret created by a server process from before this field existed
  // (restored from a graceful-restart snapshot across a deploy) has no
  // k1Hash to check against - treat it the same as "gone" rather than
  // crash on a missing field.
  if (!secret.k1Hash) {
    secrets.delete(id);
    req.log.warn({ secretId: idFragment(id) }, 'secret predates k1Hash support, discarding');
    return res.status(410).json({ error: 'expired' });
  }

  // Verify the caller holds the real K1 - purely by comparing the supplied
  // hash to the one recorded at creation, no decrypt attempt, no K1 or K
  // ever constructed - before touching the passphrase/OTP gates or burning
  // an attempt against them. This must run before any other gate: an
  // attacker who only knows a secret's UUID, but not its key, must never be
  // able to spend down the passphrase/OTP attempt counters and get the
  // secret destroyed without ever proving key possession. See the big
  // comment above unmaskK2() for why the hash comparison alone is enough.
  const suppliedHash = Buffer.from(k1HashHeader, 'base64');
  const storedHash   = Buffer.from(secret.k1Hash, 'base64');
  if (suppliedHash.length !== storedHash.length || !crypto.timingSafeEqual(suppliedHash, storedHash)) {
    req.log.warn({ secretId: idFragment(id) }, 'reveal rejected: wrong key');
    return res.status(400).json({ error: 'Invalid key. The link may be corrupted.' });
  }

  // Passphrase verification
  if (secret.passHash) {
    const rawHeader = (req.headers['x-passphrase'] || '').trim();
    if (!rawHeader) {
      req.log.debug({ secretId: idFragment(id) }, 'passphrase required, not yet supplied');
      return res.status(403).json({ error: 'passphrase_required' });
    }
    let pass;
    try { pass = decodeURIComponent(rawHeader); } catch { pass = rawHeader; }
    const inputHash = crypto.scryptSync(
      pass.slice(0, PASSPHRASE_MAX_LEN),
      Buffer.from(secret.passSalt, 'hex'),
      32
    );
    const passValid = crypto.timingSafeEqual(Buffer.from(secret.passHash, 'hex'), inputHash);
    if (!passValid) {
      secret.passAttempts++;
      if (secret.passAttempts >= MAX_AUTH_ATTEMPTS) {
        secrets.delete(id);
        stats.secretsBruteForced++;
        req.log.warn({ secretId: idFragment(id) }, 'secret destroyed: too many passphrase attempts');
        return res.status(410).json({ error: 'too_many_attempts' });
      }
      req.log.warn({ secretId: idFragment(id), attemptsLeft: MAX_AUTH_ATTEMPTS - secret.passAttempts }, 'invalid passphrase attempt');
      return res.status(403).json({ error: 'invalid_passphrase', attemptsLeft: MAX_AUTH_ATTEMPTS - secret.passAttempts });
    }
  }

  // OTP verification
  if (secret.otpHash) {
    const otp = (req.headers['x-otp'] || '').trim();
    if (!otp) {
      req.log.debug({ secretId: idFragment(id) }, 'otp required, not yet supplied');
      return res.status(403).json({ error: 'otp_required' });
    }
    if (!/^\d{6}$/.test(otp)) {
      return res.status(403).json({ error: 'invalid_otp' });
    }
    const inputHash = hashOtp(otp, id);
    const valid     = crypto.timingSafeEqual(
      Buffer.from(secret.otpHash, 'hex'),
      Buffer.from(inputHash,      'hex')
    );
    if (!valid) {
      secret.otpAttempts++;
      stats.otpFailures++;
      if (secret.otpAttempts >= 5) {
        secrets.delete(id);
        stats.secretsBruteForced++;
        req.log.warn({ secretId: idFragment(id) }, 'secret destroyed: too many otp attempts');
        return res.status(410).json({ error: 'too_many_attempts' });
      }
      req.log.warn({ secretId: idFragment(id), attemptsLeft: 5 - secret.otpAttempts }, 'invalid otp attempt');
      return res.status(403).json({ error: 'invalid_otp', attemptsLeft: 5 - secret.otpAttempts });
    }
  }

  // Unwrap ciphertext from K4 and unmask K2 from K3 - both are server-only
  // at-rest protections, unrelated to the AES-GCM key itself. The actual
  // decrypt happens only in the recipient's browser, which already holds
  // K1 and now receives K2 to combine with it.
  let rawCt;
  try {
    rawCt = (K4 && secret.ctIv) ? decryptWithK4(secret.ciphertext, secret.ctIv) : secret.ciphertext;
  } catch (err) {
    req.log.error({ err, secretId: idFragment(id) }, 'failed to unwrap stored ciphertext');
    return res.status(500).json({ error: 'Internal server error.' });
  }
  const k2 = unmaskK2(secret.k2, id);

  const payload = secret.isFile
    ? { ciphertext: rawCt, iv: secret.iv, k2, isFile: true, filename: secret.filename, mimetype: secret.mimetype }
    : { ciphertext: rawCt, iv: secret.iv, k2, isFile: false };

  // Multi-view: only destroy once all allowed views are consumed
  secret.viewsLeft = (secret.viewsLeft ?? 1) - 1;
  const viewsLeft = secret.viewsLeft;
  if (viewsLeft <= 0) {
    secrets.delete(id);
  }
  stats.secretsRevealed++;
  req.log.info({ secretId: idFragment(id), source: requestSource(req), viewsLeft, destroyed: viewsLeft <= 0 }, 'secret viewed');

  if (secret.notifyEmail && resendClient) {
    sendViewNotification(secret.notifyEmail, viewsLeft, id)
      .then(() => { stats.emailsSent++; })
      .catch(err => req.log.error({ err, secretId: idFragment(id) }, 'failed to send view notification email'));
  }

  payload.viewsLeft = viewsLeft;
  res.json(payload);
});

// ── GET /api/config ──────────────────────────────────────────────────────────
// Public frontend configuration - just the running version today.
app.get('/api/config', (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json({ version: APP_VERSION });
});

// ── GET /api/stats ───────────────────────────────────────────────────────────
app.get('/api/stats', (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json({ secretsCreated: stats.secretsCreated });
});

// ── About page ───────────────────────────────────────────────────────────────
app.get('/about', readLimiter.middleware(), (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'public', 'about.html'));
});

// ── Privacy policy page ────────────────────────────────────────────────────
app.get('/privacy', readLimiter.middleware(), (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'public', 'privacy.html'));
});

// ── Changelog page ─────────────────────────────────────────────────────────
app.get('/changelog', readLimiter.middleware(), (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'public', 'changelog.html'));
});

// ── CLI page ───────────────────────────────────────────────────────────────
app.get('/cli', readLimiter.middleware(), (_req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'public', 'cli.html'));
});

// ── View page ────────────────────────────────────────────────────────────────
app.get('/view/:id', readLimiter.middleware(), (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.redirect('/');
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'public', 'view.html'));
});

// ── 404 ─────────────────────────────────────────────────────────────────────
app.use((req, res) => {
  req.log.debug('no route matched (unknown path or scan)');
  res.status(404).json({ error: 'Not found.' });
});

// ── Global error handler ────────────────────────────────────────────────────
app.use((err, req, res, _next) => {
  if (err.type === 'entity.too.large' || err.status === 413) {
    req.log.warn({ contentLength: req.headers['content-length'] }, 'request rejected: payload too large');
    return res.status(413).json({ error: 'Payload too large.' });
  }
  if (err.status && err.status >= 400 && err.status < 500) {
    req.log.warn({ err, status: err.status }, 'request rejected: malformed');
    return res.status(err.status).json({ error: 'Invalid request.' });
  }
  req.log.error({ err }, 'unhandled request error');
  res.status(500).json({ error: 'Internal server error.' });
});

// ── Startup checks ────────────────────────────────────────────────────────────
if (process.env.NODE_ENV !== 'test') {
  // K3/K4 are the only thing standing between a leaked snapshot and usable
  // K2/ciphertext (see the comment above K3/K4's declaration) - silently
  // running without them in production would contradict that guarantee, so
  // this is fatal there instead of a warning. Non-production stays a warning
  // so local dev/CI doesn't need either key set.
  if (!process.env.SECRET_KEY) {
    if (process.env.NODE_ENV === 'production') {
      logger.fatal('SECRET_KEY not set: required in production for K3 HMAC binding. Exiting.');
      process.exit(1);
    }
    logger.warn('SECRET_KEY not set: K3 HMAC binding is disabled (K2 stored unmasked)');
  }
  if (!process.env.CIPHER_KEY) {
    if (process.env.NODE_ENV === 'production') {
      logger.fatal('CIPHER_KEY not set: required in production for K4 ciphertext encryption. Exiting.');
      process.exit(1);
    }
    logger.warn('CIPHER_KEY not set: K4 ciphertext encryption is disabled');
  }
  if (!process.env.RESEND_API_KEY) {
    logger.warn('RESEND_API_KEY not set: email OTP feature is disabled');
  }
  if (process.env.NODE_ENV === 'production' && !process.env.HOST) {
    logger.warn('HOST not set: HTTPS redirect will not work in production');
  }
}

// ── Start ────────────────────────────────────────────────────────────────────
if (require.main === module) {
  const PORT   = parseInt(process.env.PORT || '3000', 10);
  const server = app.listen(PORT, () => {
    logger.info({ port: PORT, env: process.env.NODE_ENV || 'development', logsDir: LOGS_DIR }, 'Blink listening');
  });

  // ── Graceful shutdown ────────────────────────────────────────────────────────
  // process.exit() never waits for pending disk I/O, so logging right before
  // it is not enough on its own — flushLogs() must be awaited first, or the
  // "shutting down" line (and anything just before it) can be lost exactly
  // when it matters most. The 5s timer is the absolute last-resort kill if
  // something above hangs; flushLogs()'s own 2s internal timeout keeps it
  // from ever being what causes that.
  const shutdown = (signal) => {
    logger.info({ signal }, 'shutting down');
    saveStats();
    server.close(() => {
      saveSecretsSnapshot();
      saveRateLimitsSnapshot();
      secrets.clear();
      flushLogs().then(() => process.exit(0));
    });
    setTimeout(() => process.exit(1), 5_000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT',  () => shutdown('SIGINT'));
}

// Test-only hooks: the snapshot save functions are normally only reached via
// the SIGTERM/SIGINT handlers above, which real signals can't reliably drive
// in an automated test (Windows in particular doesn't deliver SIGTERM to a
// child process the way POSIX does). Exporting them lets tests exercise the
// exact save path directly, then simulate a restart by re-requiring the
// module against the same snapshot file. No behavior change for production.
module.exports = { app, saveSecretsSnapshot, saveRateLimitsSnapshot, secrets, allRateLimiters };
