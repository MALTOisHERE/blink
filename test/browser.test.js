'use strict';

// ── The pages, in a real browser ─────────────────────────────────────────────
// Creates and opens secrets the way a visitor does, in Chrome. Skipped where
// Chrome isn't installed, except in CI, where that is a failure. CHROME_PATH
// points at a browser in an unusual place.
const { mockResend } = require('./helpers');

let code        = null;
let viewNotices = 0;
const resend = mockResend(39739, body => {
  code = body.match(/Your Blink code: (\d{6})/)?.[1] ?? code;
  if (body.includes('was viewed')) viewNotices++;
});

process.env.NODE_ENV          = 'test';
process.env.SECRET_KEY        = 'test-hmac-secret-key-for-k3';
process.env.CIPHER_KEY        = 'deadbeef'.repeat(8);
process.env.CREATE_RATE_LIMIT = '1000';
process.env.READ_RATE_LIMIT   = '1000';

const fs     = require('node:fs');
const os     = require('node:os');
const path   = require('node:path');
const { describe, test, before, after } = require('node:test');
const assert    = require('node:assert/strict');
const puppeteer = require('puppeteer-core');
const { app }   = require('../server');

const CHROME = [
  process.env.CHROME_PATH,
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
].find(file => file && fs.existsSync(file));

describe('In the browser', { skip: !CHROME && !process.env.CI && 'Chrome not found' }, () => {
  let browser, server, site;
  const pageErrors = [];

  before(async () => {
    assert.ok(CHROME, 'CI needs Chrome for these tests');
    server = app.listen(0, '127.0.0.1');
    await new Promise(resolve => { server.once('listening', resolve); });
    site = `http://127.0.0.1:${server.address().port}`;
    // CI's containers often forbid Chrome's sandbox; only our own pages load here.
    browser = await puppeteer.launch({ executablePath: CHROME, args: process.env.CI ? ['--no-sandbox'] : [] });
  });
  after(async () => {
    await browser?.close();
    server?.closeAllConnections();
    server?.close();
    resend.close();
  });

  // A visitor of their own, who has already seen the introduction.
  async function open(url) {
    const context = await browser.createBrowserContext();
    const page    = await context.newPage();
    page.setDefaultTimeout(8000);
    page.on('pageerror', err => pageErrors.push(err.message));
    // Otherwise the page is still sliding into place, and a click can land beside
    // the button it was aimed at.
    await page.emulateMediaFeatures([{ name: 'prefers-reduced-motion', value: 'reduce' }]);
    await page.setRequestInterception(true);
    page.on('request', req => (/^(data|blob):/.test(req.url()) || req.url().startsWith(site) ? req.continue() : req.abort()));
    await page.evaluateOnNewDocument(() => { localStorage.setItem('blinkIntroVideoSeen', '1'); });
    await page.goto(url, { waitUntil: 'load' });
    return page;
  }
  const textOf = (page, selector) => page.$eval(selector, el => el.value ?? el.textContent.trim());

  async function submit(page) {
    await page.click('#btn-create');
    await page.waitForSelector('#result:not(.hidden)');
    return textOf(page, '#link-output');
  }

  async function createText(fields = {}, views = 1) {
    const page = await open(site);
    await page.type('#secret-input', 'top secret');
    for (const [selector, value] of Object.entries(fields)) await page.type(selector, value);
    await page.$eval(`input[name="views"][value="${views}"]`, el => el.click());
    return { page, link: () => submit(page) };
  }

  async function reveal(link) {
    const page = await open(link);
    await page.click('#btn-reveal');
    return page;
  }

  async function typeAndEnter(page, selector, value) {
    await page.waitForSelector(selector, { visible: true });
    await page.type(selector, value);
    await page.keyboard.press('Enter');
  }

  test('a secret opens once, then is gone', async () => {
    const link = await (await createText()).link();
    const page = await reveal(link);
    await page.waitForSelector('#state-secret.active');
    assert.equal(await textOf(page, '#secret-text'), 'top secret');
    assert.ok(!page.url().includes('#'), 'the key has left the address bar');

    const again = await reveal(link);
    await again.waitForSelector('#state-expired.active');
    assert.equal(await textOf(again, '#expired-title'), 'Secret Not Found');
  });

  test('a passphrase is asked for, sent with Enter, and the sender is told', async () => {
    const link = await (await createText({ '#passphrase-input': 'open sesame', '#notify-email': 'me@example.com' }, 3)).link();
    const page = await reveal(link);
    await typeAndEnter(page, '#passphrase-view-input', 'wrong');
    await page.waitForSelector('#passphrase-error:not(.hidden)');
    assert.equal(await textOf(page, '#passphrase-error'), 'Invalid passphrase. 4 attempts remaining.');

    await typeAndEnter(page, '#passphrase-view-input', 'open sesame');
    await page.waitForSelector('#state-secret.active');
    assert.match(await textOf(page, '#secret-notice-text'), /2 more times/);
    for (let i = 0; i < 40 && viewNotices === 0; i++) await new Promise(resolve => setTimeout(resolve, 50));
    assert.equal(viewNotices, 1);
  });

  test('five wrong passphrases destroy the secret', async () => {
    const page = await reveal(await (await createText({ '#passphrase-input': 'open sesame' })).link());
    for (const left of [4, 3, 2, 1]) {
      await typeAndEnter(page, '#passphrase-view-input', 'wrong');
      await page.waitForFunction((el, n) => el.textContent.includes(`${n} attempt`), {}, await page.$('#passphrase-error'), left);
    }
    await typeAndEnter(page, '#passphrase-view-input', 'wrong');
    await page.waitForSelector('#state-expired.active');
    assert.equal(await textOf(page, '#expired-title'), 'Secret Destroyed');
  });

  test('a recipient enters the emailed code', async () => {
    const { page: sender } = await createText({ '#recipient-email': 'you@example.com' });
    await sender.click('#btn-create');
    await (await sender.waitForSelector('#modal-confirm', { visible: true })).click();
    await sender.waitForSelector('#result:not(.hidden)');

    const page  = await reveal(await textOf(sender, '#link-output'));
    const wrong = code === '000000' ? '111111' : '000000';
    await page.waitForSelector('#otp-input .otp-box', { visible: true });
    await page.click('#otp-input .otp-box');
    await page.keyboard.type(wrong);
    await page.keyboard.press('Enter');
    await page.waitForSelector('#otp-error:not(.hidden)');
    assert.equal(await textOf(page, '#otp-error'), 'Invalid code. 4 attempts remaining.');

    await page.click('#otp-input .otp-box');
    await page.keyboard.type(code);
    await page.keyboard.press('Enter');
    await page.waitForSelector('#state-secret.active');
    assert.equal(await textOf(page, '#secret-text'), 'top secret');
  });

  test('a file arrives with its name, which the server never sees', async (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blink-file-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const file = path.join(dir, 'salaires été.txt');
    fs.writeFileSync(file, 'file contents');

    const sender = await open(site);
    await sender.click('[data-tab=file]');
    await (await sender.$('#file-input')).uploadFile(file);
    const sent = sender.waitForRequest(req => req.method() === 'POST');
    const link = await submit(sender);
    assert.doesNotMatch((await sent).postData(), /salaires|text\/plain/);
    const page = await reveal(link);
    await page.waitForSelector('#state-file.active');
    assert.equal(await textOf(page, '#file-reveal-name'), 'salaires été.txt');
    // Reads the bytes behind the download button instead of saving a file.
    const contents = await page.evaluate(() => new Promise(resolve => {
      URL.createObjectURL = blob => { resolve(blob.text()); return '#'; };
      document.getElementById('btn-download-file').click();
    }));
    assert.equal(contents, 'file contents');
  });

  test('a generated password is what the recipient gets', async () => {
    const page = await open(site);
    await page.click('[data-tab=generate]');
    await (await page.waitForSelector('#gen-refresh', { visible: true })).click();
    const password = await textOf(page, '#gen-preview');
    assert.ok(password.length >= 8);
    const recipient = await reveal(await submit(page));
    await recipient.waitForSelector('#state-secret.active');
    assert.equal(await textOf(recipient, '#secret-text'), password);
  });

  test('a link that was not copied is not lost without asking', async () => {
    const { page, link } = await createText();
    const created = await link();
    await page.click('#result-close');
    await (await page.waitForSelector('#tab-warn-stay', { visible: true })).click();
    await page.waitForSelector('#tab-warn-overlay', { hidden: true });
    assert.equal(await textOf(page, '#link-output'), created);
    assert.ok(await page.$('#result:not(.hidden)'), 'the link is still shown');

    await page.click('#result-close');
    await (await page.waitForSelector('#tab-warn-leave', { visible: true })).click();
    await page.waitForSelector('#result', { hidden: true });
  });

  test('the logo intro plays on arrival and when the header moves, never with reduced motion', async () => {
    const page = await open(site);
    assert.equal(await page.$('.logo-intro'), null, 'reduced motion');

    await page.emulateMediaFeatures([{ name: 'prefers-reduced-motion', value: 'no-preference' }]);
    await page.goto(site);
    const playsAndEnds = async () => {
      await page.waitForSelector('.logo-spark');
      await page.waitForFunction(() => document.querySelector('.logo').outerHTML === '<span class="logo" role="img" aria-label="Blink by MALTO"></span>');
    };
    await playsAndEnds();
    await page.waitForSelector('.header-animated');
    for (const top of [400, 0]) {
      await page.evaluate(y => window.scrollTo({ top: y, behavior: 'instant' }), top);
      await playsAndEnds();
    }

    await page.goto(`${site}/about`);
    assert.equal(await page.$('.logo-intro'), null, 'second page');
  });

  test('no page raised an error', () => {
    assert.deepEqual(pageErrors, []);
  });
});
