'use strict';

// ── Images ───────────────────────────────────────────────────────────────────
// Every image comes from the server Blink runs on, so a self-hoster has nothing
// to set up and none of their visitors ask another host for one. The two that
// need a full address, the link preview and the logo in emails, use HOST.
process.env.NODE_ENV          = 'test';
process.env.HOST              = 'secrets.example.com';
process.env.SECRET_KEY        = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY        = 'deadbeef'.repeat(8);
process.env.CREATE_RATE_LIMIT = '1000';
process.env.READ_RATE_LIMIT   = '1000';

const { describe, test, after } = require('node:test');
const assert  = require('node:assert/strict');
const fs      = require('node:fs');
const path    = require('node:path');
const request = require('supertest');
const { makePayload, mockResend } = require('./helpers');

const emails = [];
const resend = mockResend(39896, body => { emails.push(JSON.parse(body).html); });
const { app } = require('../server');

const PUBLIC = path.join(__dirname, '..', 'public');
const ORIGIN = 'https://secrets.example.com';

async function assertIsImage(url) {
  assert.ok(url.startsWith(`${ORIGIN}/`), url);
  const res = await request(app).get(url.slice(ORIGIN.length)).expect(200);
  assert.match(res.headers['content-type'], /^image\/png/);
  // Webmail shows it from another site.
  assert.equal(res.headers['cross-origin-resource-policy'], 'cross-origin');
}

describe('Images', () => {
  after(() => resend.close());

  test('each page is previewed with an image and address of this server', async () => {
    for (const url of ['/', '/index.html', '/about', '/about.html', '/cli', '/changelog', '/privacy', '/onetimesecret-alternative', '/share-api-key']) {
      const res  = await request(app).get(url).expect(200).expect('Content-Type', /html/).expect('Cache-Control', 'no-store');
      const meta = name => res.text.match(new RegExp(`property="${name}" content="(.*?)"`))?.[1];
      await assertIsImage(meta('og:image'));
      assert.equal(new URL(meta('og:url')).origin, ORIGIN);
      assert.doesNotMatch(res.text, /\{\{/, 'a placeholder is left');
    }
  });

  test('emails show the logos of this server', async () => {
    await request(app).post('/api/secret').send({ ...makePayload().payload, recipientEmail: 'a@example.com' }).expect(201);
    const logos = [...emails[0].matchAll(/<img src="(.*?)"/g)].map(m => m[1]);
    assert.equal(logos.length, 2);
    for (const url of logos) await assertIsImage(url);
  });

  test('emails link to pages this server has', async () => {
    await request(app).post('/api/secret').send({ ...makePayload().payload, recipientEmail: 'a@example.com' }).expect(201);
    const pages = [...emails.at(-1).matchAll(/href="(.*?)"/g)].map(m => m[1]).filter(url => url.startsWith(`${ORIGIN}/`));
    assert.ok(pages.length > 0);
    for (const url of pages) await request(app).get(url.slice(ORIGIN.length)).expect(200);
  });

  test('nothing in public/ loads an image from another host', () => {
    const files = fs.readdirSync(PUBLIC, { recursive: true }).filter(f => /\.(html|css|js|json)$/.test(f) && !f.includes('changelog-data'));
    assert.ok(files.length > 20);
    for (const file of files) {
      assert.doesNotMatch(fs.readFileSync(path.join(PUBLIC, file), 'utf8'), /https?:[^\s"')]+\.(png|jpe?g|gif|webp|svg|ico)\b/, file);
    }
  });
});
