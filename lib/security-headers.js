'use strict';

// ── Security headers ────────────────────────────────────────────────────────
// CSP default-src 'none' plus narrow allowlists per directive: every
// resource type must be explicitly opted in, so a new script/style/image
// source added anywhere in the frontend fails closed until it's added here
// too. Images come from this server only.
function securityHeaders(req, res, next) {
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
  // Webmail shows the logo in Blink's emails from its own site.
  res.setHeader('Cross-Origin-Resource-Policy', req.path.startsWith('/icons/') ? 'cross-origin' : 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'none'",
      "script-src 'self'",
      "style-src 'self'",
      "font-src 'self'",
      "img-src 'self' data:",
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
}

module.exports = { securityHeaders };
