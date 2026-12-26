// ── Homepage: create-secret page ─────────────────────────────────────────────
// From what the visitor typed or picked to a link. Every option (passphrase,
// multi-view, 7-day expiry, view notifications) is free for anyone. Encryption
// is in shared/crypto.js: nothing here ever sends plaintext or the full key.
import { confirmEmail, showLimitModal } from './create/dialogs.js';
import { readFile } from './create/file-input.js';
import { hideError, showError } from './create/messages.js';
import { putLinkAway, showLink } from './create/result.js';
import { encrypt } from './shared/crypto.js';
import { setupPassphraseToggle } from './shared/passphrase-toggle.js';
import './create/generator.js';
import './create/intro-video.js';
import './create/secrets-count.js';

// ── Tab switching ──────────────────────────────────────────────────────────
const tabs = [...document.querySelectorAll('.tab')];
tabs.forEach((tab, index) => {
  tab.addEventListener('click', async () => {
    const prevIndex = tabs.indexOf(document.querySelector('.tab.active'));
    if (index === prevIndex) return;

    const free = await putLinkAway(
      'You have a secure link ready to share. Switching tabs will discard it and you will need to create a new one.',
      'Discard and switch'
    );
    if (!free) return;

    tabs.forEach(t => { t.classList.remove('active'); });
    document.querySelectorAll('.tab-content').forEach(c => { c.classList.remove('active'); });

    tab.classList.add('active');
    document.getElementById(`tab-${tab.dataset.tab}`).classList.add('active');
  });
});

// ── Text tab ─────────────────────────────────────────────────────────────────
const MAX_SECRET_BYTES = 10 * 1024; // 10 KB
const secretInput  = document.getElementById('secret-input');
const byteCounter  = document.getElementById('byte-counter');
secretInput.addEventListener('input', () => {
  const bytes = new TextEncoder().encode(secretInput.value).length;
  byteCounter.textContent = `${(bytes / 1024).toFixed(1)} / 10 KB`;
  byteCounter.classList.toggle('byte-counter-warn',   bytes > MAX_SECRET_BYTES * 0.8);
  byteCounter.classList.toggle('byte-counter-danger', bytes >= MAX_SECRET_BYTES);
});

function encodeText(text) {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length > MAX_SECRET_BYTES) throw new RangeError('Secret is too large. Maximum size is 10 KB.');
  return bytes;
}

// ── Options ──────────────────────────────────────────────────────────────────
setupPassphraseToggle(document.getElementById('passphrase-toggle'), document.getElementById('passphrase-input'));

// The options as the API takes them; the ones left empty are left out. Null
// after telling the visitor what is wrong.
function readOptions() {
  const value = id => document.getElementById(id).value;
  const options = {
    expiresIn: parseInt(document.querySelector('input[name="expiry"]:checked').value, 10),
    views:     parseInt(document.querySelector('input[name="views"]:checked').value, 10),
  };
  const passphrase     = value('passphrase-input');
  const recipientEmail = value('recipient-email').trim();
  const notifyEmail    = value('notify-email').trim();
  if (passphrase && (passphrase.length < 4 || passphrase.length > 128)) {
    showError('Passphrase must be between 4 and 128 characters.');
    return null;
  }
  if (passphrase)     options.passphrase     = passphrase;
  if (recipientEmail) options.recipientEmail = recipientEmail;
  if (notifyEmail)    options.notifyEmail    = notifyEmail;
  return options;
}

// ── Create ───────────────────────────────────────────────────────────────────
const btnCreate = document.getElementById('btn-create');
const BTN_HTML  = `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Encrypt &amp; Create Link`;

// What to encrypt, from the active tab: { file } or { text }. Null after
// telling the visitor what is missing.
function readSecretInput() {
  const activeTab = document.querySelector('.tab.active').dataset.tab;
  if (activeTab === 'file') {
    const file = readFile();
    return file && { file };
  }
  const text = activeTab === 'enter'
    ? document.getElementById('secret-input').value
    : document.getElementById('gen-preview').value.trim();
  if (text) return { text };
  showError(activeTab === 'enter'
    ? 'Please enter a secret before creating a link.'
    : 'Click Generate first to create a password.');
  return null;
}

// Encrypts, stores, and returns the link. Null after showing the server's reason.
async function createLink({ file, text }, options) {
  const { k1, ...encrypted } = await encrypt(file ? new Uint8Array(await file.arrayBuffer()) : encodeText(text));
  const payload = { ...encrypted, ...options };
  if (file) {
    payload.isFile   = true;
    payload.filename = file.name;
    payload.mimetype = file.type || 'application/octet-stream';
  }

  const res = await fetch('/api/secret', {
    method:  'POST',
    headers: { 'Content-Type': 'application/json', 'X-Blink-Client': 'web' },
    body:    JSON.stringify(payload),
  });
  if (!res.ok) {
    const { error } = await res.json().catch(() => ({}));
    if (res.status === 429) showLimitModal(error || 'Too many requests. Please wait a moment and try again.');
    else showError(error || 'Something went wrong. Please try again.');
    return null;
  }
  const { id } = await res.json();
  return `${window.location.origin}/view/${id}#${encodeURIComponent(k1)}`;
}

function clearInputs({ file }) {
  const ids = ['recipient-email', 'passphrase-input', 'notify-email'];
  if (!file) ids.push('secret-input', 'gen-preview');
  for (const id of ids) document.getElementById(id).value = '';
}

btnCreate.addEventListener('click', async () => {
  const free = await putLinkAway(
    'You already have a link ready to share. Creating a new one will discard it permanently.',
    'Discard and create new'
  );
  if (!free) return;

  const input = readSecretInput();
  const options = input && readOptions();
  if (!options) return;
  if (options.recipientEmail && !await confirmEmail(options.recipientEmail)) return;

  hideError();
  btnCreate.disabled = true;
  btnCreate.textContent = 'Encrypting…';
  try {
    const link = await createLink(input, options);
    if (!link) return;
    showLink(link, options);
    clearInputs(input);
  } catch (err) {
    showError(err instanceof RangeError ? err.message : 'Failed to create link. Please try again.');
  } finally {
    btnCreate.disabled = false;
    btnCreate.innerHTML = BTN_HTML;
  }
});
