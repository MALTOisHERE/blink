'use strict';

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
const pinoHttp   = require('pino-http');
const { logger } = require('./logger');

const requestLog = pinoHttp({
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
});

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

module.exports = { requestLog, idFragment, requestSource };
