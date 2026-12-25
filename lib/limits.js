'use strict';

const { RateLimiter } = require('./ratelimiter');
const { HttpError }   = require('./http-error');
const { logger }      = require('./logger');
const { dataFile, writeDataFile, takeSnapshot } = require('./data-files');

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

// Counts emails, one per view allowed, not secrets: anyone can name any address
// to be notified, so this is what one visitor can make Blink send to a stranger.
const notifyLimiter = new RateLimiter(86_400_000, parseInt(process.env.NOTIFY_RATE_LIMIT || '20', 10), 'notify');

const allRateLimiters = [createLimiter, readLimiter, emailLimiter, usageLimiter, fileLimiter, notifyLimiter];

// Throws a 429 once the caller has used up this limiter's allowance.
function enforceLimit(limiter, req, res, message, cost) {
  const retryAfter = limiter.check(req.ip, cost);
  if (retryAfter === 0) return;
  res.setHeader('Retry-After', String(retryAfter));
  req.log.warn({ limiter: limiter.name, retryAfter, ip: req.ip }, 'rate limit exceeded');
  throw new HttpError(429, message);
}

// Without a snapshot across restarts, a deploy silently zeroes everyone's daily
// usage count and resets every in-progress burst window, which is a real abuse
// window (use up the day, wait for the next deploy, repeat) rather than just a
// UX surprise.
const SNAPSHOT_FILE = dataFile(process.env.RATE_LIMITS_SNAPSHOT_FILE, 'rate-limits-snapshot.json');

function loadRateLimitsSnapshot() {
  const byName = takeSnapshot(SNAPSHOT_FILE, 'rate limits');
  if (!byName) return;
  let restored = 0;
  for (const limiter of allRateLimiters) {
    if (!byName[limiter.name]) continue;
    limiter.restore(byName[limiter.name]);
    restored++;
  }
  logger.info({ restored }, 'rate limiter state restored from graceful-shutdown snapshot');
}

function saveRateLimitsSnapshot() {
  try {
    writeDataFile(SNAPSHOT_FILE, JSON.stringify(Object.fromEntries(allRateLimiters.map(l => [l.name, l.serialize()]))));
    logger.info('rate limiter state snapshotted for graceful restart');
  } catch (err) {
    logger.error({ err }, 'failed to snapshot rate limiter state before shutdown - usage counts will reset');
  }
}

loadRateLimitsSnapshot();

module.exports = {
  createLimiter, readLimiter, emailLimiter, usageLimiter, fileLimiter, notifyLimiter,
  enforceLimit, saveRateLimitsSnapshot,
};
