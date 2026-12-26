'use strict';

// ── Blink server ─────────────────────────────────────────────────────────────
// Puts the backend together: middleware, routes, errors, start and shutdown.
// Creating and revealing a secret live in lib/create-secret.js and
// lib/reveal-secret.js. See the README's "Key architecture" section for the
// K1-K4 model; K3/K4 live in lib/sealing.js. AES-GCM decryption itself never
// happens on the server, on purpose - it only ever sees ciphertext and key
// *halves*, never the complete key or any plaintext; see decrypt() in
// public/shared/crypto.js.
//
// Blink is entirely free - every feature below (passphrase, multi-view,
// 7-day expiry, view notifications) is available to anyone, no account or
// payment involved. If you'd like to support development, there's a donate
// link in the site header.

require('./lib/check-config'); // first - see its comment

// Before anything reads the snapshot of pending secrets, because reading it
// deletes it: a stop during startup must still save them again. Node runs these
// only once this file has finished loading, so shutdown() has all it needs.
if (require.main === module) {
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT',  () => shutdown('SIGINT'));
}

const path    = require('node:path');
const express = require('express');

const { createSecret }    = require('./lib/create-secret');
const { UUID_RE }         = require('./lib/formats');
const { HttpError }       = require('./lib/http-error');
const { createLimiter, readLimiter, saveRateLimitsSnapshot } = require('./lib/limits');
const { logger, LOGS_DIR, flushLogs } = require('./lib/logger');
const { requestLog }      = require('./lib/request-log');
const { revealSecret }    = require('./lib/reveal-secret');
const { secrets, saveSecretsSnapshot } = require('./lib/secret-store');
const { securityHeaders } = require('./lib/security-headers');
const { sendPage, servePageFiles } = require('./lib/pages');
const { stats, saveStats } = require('./lib/stats');
const { version: APP_VERSION } = require('./package.json');

const app = express();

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
// breaking every IP-keyed rate limiter) for a deployment that adds a CDN/proxy in front of that without
// also setting this.
const TRUSTED_PROXIES = (process.env.TRUSTED_PROXIES || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
app.set('trust proxy', ['uniquelocal', ...TRUSTED_PROXIES]);

app.use(requestLog);
app.use(securityHeaders);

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

// ── Static files (HTML pages served no-store) ──────────────────────────────
app.get(['/', '/:name.html'], servePageFiles);
app.use(express.static(path.join(__dirname, 'public'), {
  etag: true,
  lastModified: true,
  setHeaders(res, filePath) {
    if (filePath.endsWith('.html')) {
      res.setHeader('Cache-Control', 'no-store');
    }
  },
}));

// ── Secrets ──────────────────────────────────────────────────────────────────
// 10mb covers the largest allowed file upload (5 MB file, base64-encoded)
// plus headroom. Applied per-route (not globally) so static assets never pay
// for parsing a body that isn't there.
const jsonBody = express.json({ limit: '10mb', strict: true });

// Express 4 ignores the promise a handler returns: a rejection would reach
// lib/logger.js's unhandledRejection hook, which ends the process and with it
// every secret in memory. This sends it to the error handler instead.
function asyncHandler(handler) {
  return (req, res, next) => { handler(req, res).catch(next); };
}

app.post('/api/secret', createLimiter.middleware(), jsonBody, asyncHandler(createSecret));
app.get('/api/secret/:id', readLimiter.middleware(), revealSecret);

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

// ── Pages ────────────────────────────────────────────────────────────────────
for (const name of ['about', 'privacy', 'changelog', 'cli', 'onetimesecret-alternative', 'share-api-key']) {
  app.get(`/${name}`, readLimiter.middleware(), (_req, res) => sendPage(res, name));
}
app.get('/view/:id', readLimiter.middleware(), (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.redirect('/');
  sendPage(res, 'view');
});

// ── 404 ─────────────────────────────────────────────────────────────────────
app.use((req, res) => {
  req.log.debug('no route matched (unknown path or scan)');
  res.status(404).json({ error: 'Not found.' });
});

// ── Global error handler ────────────────────────────────────────────────────
app.use((err, req, res, _next) => {
  if (err instanceof HttpError) return res.status(err.status).json(err.body);
  if (err.type === 'entity.too.large' || err.status === 413) {
    req.log.warn({ contentLength: req.headers['content-length'] }, 'request rejected: payload too large');
    return res.status(413).json({ error: 'Payload too large.' });
  }
  if (err.status && err.status >= 400 && err.status < 500) {
    // Not the error itself: for bad JSON it carries the body, and quotes it.
    req.log.warn({ type: err.type, status: err.status }, 'request rejected: malformed');
    return res.status(err.status).json({ error: 'Invalid request.' });
  }
  req.log.error({ err }, 'unhandled request error');
  res.status(500).json({ error: 'Internal server error.' });
});

// ── Start ────────────────────────────────────────────────────────────────────
let server;
if (require.main === module) {
  const PORT = parseInt(process.env.PORT || '3000', 10);
  server = app.listen(PORT, () => {
    logger.info({ port: PORT, env: process.env.NODE_ENV || 'development', logsDir: LOGS_DIR }, 'Blink listening');
  });
}

// ── Graceful shutdown ────────────────────────────────────────────────────────
// process.exit() never waits for pending disk I/O, so logging right before
// it is not enough on its own — flushLogs() must be awaited first, or the
// "shutting down" line (and anything just before it) can be lost exactly
// when it matters most. The 5s timer is the absolute last-resort kill if
// something above hangs; flushLogs()'s own 2s internal timeout keeps it
// from ever being what causes that.
function shutdown(signal) {
  logger.info({ signal }, 'shutting down');
  saveStats();
  server.close(() => {
    saveSecretsSnapshot();
    saveRateLimitsSnapshot();
    secrets.clear();
    flushLogs().then(() => process.exit(0));
  });
  setTimeout(() => process.exit(1), 5_000).unref();
}

// Test-only hooks: the snapshot save functions are normally only reached via
// the SIGTERM/SIGINT handlers, which real signals can't reliably drive
// in an automated test (Windows in particular doesn't deliver SIGTERM to a
// child process the way POSIX does). Exporting them lets tests exercise the
// exact save path directly, then simulate a restart by re-requiring the
// module against the same snapshot file. No behavior change for production.
module.exports = { app, saveSecretsSnapshot, saveRateLimitsSnapshot, secrets };
