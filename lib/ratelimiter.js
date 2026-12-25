'use strict';

// ── Rate limiter ─────────────────────────────────────────────────────────────
// Fixed-window rate limiter (no external dependencies). limits.js creates one
// instance per limit; each keeps its own counts per visitor and can be
// serialized to/from a snapshot file so usage survives a graceful restart.
const net = require('node:net');

// Who an address counts as. One IPv6 visitor is routinely handed a whole /64,
// 2^64 addresses to pick from, so the network is counted and not the address.
function visitorKey(ip) {
  if (!ip) return '0.0.0.0';
  const address = ip.split('%')[0].replace(/^::ffff:(?=\d+\.)/i, '');
  if (!net.isIPv6(address)) return address;
  const [head, tail] = address.split('::');
  const groups = head ? head.split(':') : [];
  if (tail !== undefined) {
    // '::' stands for as many zero groups as are missing from the eight; an
    // IPv4 ending takes the place of two.
    const rest    = tail ? tail.split(':') : [];
    const missing = 8 - groups.length - rest.length - (tail.includes('.') ? 1 : 0);
    groups.push(...Array(missing).fill('0'), ...rest);
  }
  return `${groups.slice(0, 4).map(g => parseInt(g, 16).toString(16)).join(':')}::/64`;
}

class RateLimiter {
  constructor(windowMs, max, name) {
    this.windowMs = windowMs;
    this.max      = max;
    this.name     = name || null;
    this.store    = new Map();
    const t = setInterval(() => {
      const now = Date.now();
      for (const [k, v] of this.store) {
        if (v.resetAt < now) this.store.delete(k);
      }
    }, windowMs);
    if (t.unref) t.unref();
  }

  // Returns retry-after seconds if limited, 0 if allowed. A refused check costs
  // nothing, so a smaller one may still fit.
  check(ip, cost = 1) {
    const key = visitorKey(ip);
    const now = Date.now();
    let e = this.store.get(key);
    if (!e || now >= e.resetAt) {
      e = { count: 0, resetAt: now + this.windowMs };
      this.store.set(key, e);
    }
    if (e.count + cost > this.max) return Math.ceil((e.resetAt - now) / 1000);
    e.count += cost;
    return 0;
  }

  middleware() {
    return (req, res, next) => {
      const retryAfter = this.check(req.ip);
      if (retryAfter > 0) {
        res.setHeader('Retry-After', String(retryAfter));
        req.log?.warn({ limiter: this.name, retryAfter, ip: req.ip }, 'rate limit exceeded');
        return res.status(429).json({ error: 'Too many requests. Please slow down.' });
      }
      next();
    };
  }

  // For the graceful-restart snapshot — plain [key, entry] pairs, same shape
  // the Map already stores.
  serialize() {
    return [...this.store.entries()];
  }

  // Skips anything already past its window so a restored limiter never
  // holds stale counts longer than a live one would have.
  restore(entries) {
    const now = Date.now();
    for (const [key, entry] of entries) {
      if (entry.resetAt > now) this.store.set(key, entry);
    }
  }
}

module.exports = { RateLimiter };
