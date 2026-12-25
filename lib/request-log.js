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
// this: the global error handler and the 404 handler in server.js log explicitly,
// regardless of path, independent of this ignore rule.
const pinoHttp   = require('pino-http');
const { logger } = require('./logger');

// A link's id is most of what it takes to open or destroy a pending secret, so
// a url is logged with only the end of it.
function maskIds(url) {
  return url.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, id => `…${idFragment(id)}`);
}

const requestLog = pinoHttp({
  logger,
  // The default logs every header, X-Forwarded-For among them, and the address.
  // The privacy page promises that an IP address is logged only when it goes
  // over a rate limit, which ratelimiter.js and limits.js do themselves.
  serializers: {
    req: ({ id, method, url }) => ({ id, method, url: maskIds(url) }),
  },
  autoLogging: {
    ignore(req) { return !req.url.startsWith('/api/'); },
  },
  customLogLevel(_req, res, err) {
    if (err || res.statusCode >= 500) return 'error';
    if (res.statusCode >= 400) return 'warn';
    return 'info';
  },
  customSuccessMessage(req, res) {
    return `${req.method} ${maskIds(req.url)} ${res.statusCode}`;
  },
  customErrorMessage(req, res, err) {
    return `${req.method} ${maskIds(req.url)} ${res.statusCode} - ${err.message}`;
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
