const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const PUBLIC = path.join(__dirname, '..', 'public');
const read = file => fs.readFileSync(path.join(PUBLIC, file), 'utf8');

const imported = [...read('style.css').matchAll(/@import url\('(.+?)'\)/g)].map(m => m[1]);

test('style.css imports every file in css/ exactly once', () => {
  const onDisk = fs.readdirSync(path.join(PUBLIC, 'css')).map(f => `/css/${f}`);
  assert.deepEqual([...imported].sort(), onDisk.sort());
});

// cache.addAll() rejects as a whole on a single 404, which would silently
// break the service worker's install.
test('service worker precaches every stylesheet, and only files that exist', () => {
  const list = read('sw.js').match(/const STATIC = \[([\s\S]*?)\]/)[1];
  const cached = [...list.matchAll(/'(.+?)'/g)].map(m => m[1]);
  for (const file of imported) assert.ok(cached.includes(file), `${file} is not precached`);
  for (const file of cached) assert.ok(fs.existsSync(path.join(PUBLIC, file)), `${file} does not exist`);
});

// The CSP blocks other hosts unless LOGO_URL is set, and a host that is down
// takes the header's logo with it.
test('stylesheets load nothing from another host', () => {
  for (const file of imported) assert.doesNotMatch(read(file), /url\(['"]?(https?:)?\/\//, file);
});
