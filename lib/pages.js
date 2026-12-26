'use strict';

// ── Pages ────────────────────────────────────────────────────────────────────
// Link previews need the full address of the page and its picture. {{SITE}} in
// the HTML stands for this deployment's own, from HOST; without HOST it is
// dropped, and links simply have no preview picture. Read once at startup.
const fs   = require('node:fs');
const path = require('node:path');

const PUBLIC = path.join(__dirname, '..', 'public');
const SITE   = process.env.HOST ? `https://${process.env.HOST}` : '';

const pages = new Map(['index', 'about', 'privacy', 'changelog', 'cli', 'onetimesecret-alternative', 'share-api-key', 'view'].map(name => {
  const html = fs.readFileSync(path.join(PUBLIC, `${name}.html`), 'utf8');
  return [name, html.replaceAll('{{SITE}}', SITE)];
}));

function sendPage(res, name) {
  res.setHeader('Cache-Control', 'no-store');
  res.type('html').send(pages.get(name));
}

// For the addresses that name the file: / and /about.html.
function servePageFiles(req, res, next) {
  const name = req.params.name ?? 'index';
  if (!pages.has(name)) return next();
  sendPage(res, name);
}

module.exports = { sendPage, servePageFiles };
