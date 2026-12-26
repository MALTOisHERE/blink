// ── View page: reveal flow ───────────────────────────────────────────────────
// Drives view.html, the page a recipient lands on from a shared link. Reads
// K1 from the URL fragment and keeps it local - only its SHA-256 hash is
// ever sent to the server, never K1 itself (see shared/crypto.js). Calls
// GET /api/secret/:id, walks through whatever the server asks for next (a
// passphrase, an email OTP), and once it releases K2, decrypts entirely
// client-side - the server never sees the plaintext.
import { decrypt, fromB64, hashK1 } from './shared/crypto.js';
import { unpackFile } from './shared/file.js';
import { setupPassphraseToggle } from './shared/passphrase-toggle.js';

const UUID_RE  = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const K1_B64_RE = /^[A-Za-z0-9+/]{43}=$/;

function setState(id) {
  document.querySelectorAll('.view-state').forEach(el => { el.classList.remove('active'); });
  document.getElementById(id).classList.add('active');
}

function showExpired(title, msg) {
  document.getElementById('expired-title').textContent = title;
  document.getElementById('expired-msg').textContent   = msg;
  setState('state-expired');
}

function viewsLeftLabel(viewsLeft) {
  return `Can still be viewed ${viewsLeft} more time${viewsLeft === 1 ? '' : 's'} before it is destroyed`;
}

function showFile({ bytes, name, type }, viewsLeft = 0) {
  document.getElementById('file-reveal-name').textContent = name;
  if (viewsLeft > 0) {
    document.getElementById('file-notice-text').textContent = viewsLeftLabel(viewsLeft);
  }
  setState('state-file');

  document.getElementById('btn-download-file').onclick = () => {
    const blob = new Blob([bytes], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };
}

function showSecret(plaintext, viewsLeft = 0) {
  document.getElementById('secret-text').value = plaintext;
  if (viewsLeft > 0) {
    document.getElementById('secret-notice-text').textContent = viewsLeftLabel(viewsLeft) + '.';
  }
  setState('state-secret');

  // Defined once here rather than inside copyBtn.onclick, so calling
  // showSecret() again (e.g. after a multi-view reveal) doesn't rebuild
  // this string every time for no reason.
  const copyBtn = document.getElementById('btn-copy-secret');
  const COPY_HTML = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg> Copy to Clipboard`;

  copyBtn.onclick = () => {
    navigator.clipboard.writeText(plaintext).then(() => {
      copyBtn.textContent = 'Copied!';
      copyBtn.classList.add('copied');
      setTimeout(() => {
        copyBtn.innerHTML = COPY_HTML;
        copyBtn.classList.remove('copied');
      }, 2000);
    }).catch(() => {
      // Clipboard unavailable — select the textarea as fallback
      document.getElementById('secret-text').select();
    });
  };
}

// What the server can ask for before it releases a secret, by the error it
// answers with: the first time, and after a wrong entry.
const PASSPHRASE_GATE = { state: 'state-passphrase', input: 'passphrase-view-input', errorBox: 'passphrase-error', name: 'passphrase', setup: setupPassphrase };
const OTP_GATE        = { state: 'state-otp', input: 'otp-input', errorBox: 'otp-error', name: 'code', setup: setupOTP };
const GATES = {
  passphrase_required: PASSPHRASE_GATE, invalid_passphrase: PASSPHRASE_GATE,
  otp_required:        OTP_GATE,        invalid_otp:        OTP_GATE,
};

function showWrongEntry({ input, errorBox, name }, attemptsLeft) {
  const el = document.getElementById(errorBox);
  el.textContent = `Invalid ${name}. ${attemptsLeft} attempt${attemptsLeft === 1 ? '' : 's'} remaining.`;
  el.classList.remove('hidden');
  document.getElementById(input).value = '';
}

// Title and text for the refusals that end the visit, by error or by status.
const REFUSALS = {
  404: ['Secret Not Found', 'This secret has already been viewed, has expired, or the link is invalid. Ask the sender to create a new one.'],
  410: ['Link Expired', 'This link has expired. Ask the sender to create a fresh link.'],
  429: ['Too Many Requests', 'You have made too many requests. Please wait a moment and try again.'],
  too_many_attempts: ['Secret Destroyed', 'Too many incorrect attempts. The secret has been permanently deleted for security.'],
};

async function requestSecret(id, k1B64, { otp, passphrase }) {
  const headers = { 'X-Key-Hash': await hashK1(fromB64(k1B64)), 'X-Blink-Client': 'web' };
  if (otp)        headers['X-OTP']        = otp;
  if (passphrase) headers['X-Passphrase'] = encodeURIComponent(passphrase);
  return fetch(`/api/secret/${id}`, { headers });
}

async function revealSecret(id, k1B64, auth = {}, onDone = null) {
  try {
    const res = await requestSecret(id, k1B64, auth);

    if (res.status === 403) {
      const { error, attemptsLeft } = await res.json();
      const gate = GATES[error];
      if (!gate) throw new Error(`HTTP 403 ${error}`);
      setState(gate.state);
      if (attemptsLeft !== undefined) showWrongEntry(gate, attemptsLeft);
      gate.setup(id, k1B64, auth, onDone);
      return;
    }
    if (res.status === 404 || res.status === 410 || res.status === 429) {
      const { error } = await res.json().catch(() => ({}));
      // After a 429 the secret is still there, so its key is kept.
      if (res.status !== 429) onDone?.();
      showExpired(...(REFUSALS[error] || REFUSALS[res.status]));
      return;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);

    const data = await res.json();
    const viewsLeft = typeof data.viewsLeft === 'number' ? data.viewsLeft : 0;
    if (viewsLeft <= 0) onDone?.();

    // The server already verified this request holds the real K1 (that's
    // what let it release K2 at all) - decrypt happens here, client-side,
    // never on the server.
    const plainBytes = await decrypt(data, fromB64(k1B64));
    if (data.isFile) {
      // Files stored before v3.1.0 came with a readable name, for at most 7 days.
      const file = data.filename
        ? { bytes: plainBytes, name: data.filename, type: data.mimetype }
        : unpackFile(plainBytes);
      showFile(file, viewsLeft);
    } else {
      showSecret(new TextDecoder().decode(plainBytes), viewsLeft);
    }
  } catch (err) {
    console.error('[Blink] failed to reveal secret:', err);
    onDone?.();
    showExpired('Something Went Wrong', 'Could not retrieve or decrypt the secret. The link may be malformed or have been tampered with.');
  }
}

function setupPassphrase(id, k1B64, auth = {}, onDone = null) {
  const btn   = document.getElementById('btn-passphrase-submit');
  const input = document.getElementById('passphrase-view-input');
  input.focus();
  // revealSecret() re-calls setupPassphrase() on every wrong attempt, so the
  // button keeps picking up a fresh listener each time; cloning it first
  // drops any listener(s) from a previous attempt instead of stacking more
  // on top (which would fire the same submit multiple times per click).
  const clone = btn.cloneNode(true);
  btn.parentNode.replaceChild(clone, btn);
  clone.addEventListener('click', () => {
    const passphrase = input.value;
    if (!passphrase) return;
    document.getElementById('passphrase-error').classList.add('hidden');
    setState('state-loading');
    revealSecret(id, k1B64, { ...auth, passphrase }, onDone);
  });
  // A property, so a new attempt replaces the handler of the one before.
  input.onkeydown = (e) => { if (e.key === 'Enter') clone.click(); };

  setupPassphraseToggle(document.getElementById('passphrase-view-toggle'), input);
}

function setupOTP(id, k1B64, auth = {}, onDone = null) {
  const btn   = document.getElementById('btn-otp-submit');
  const input = document.getElementById('otp-input');
  input.focus();
  // Same reset-the-listener reason as setupPassphrase() above.
  const clone = btn.cloneNode(true);
  btn.parentNode.replaceChild(clone, btn);
  clone.addEventListener('click', () => {
    const otp = input.value.trim();
    if (otp.length !== 6) return;
    document.getElementById('otp-error').classList.add('hidden');
    setState('state-loading');
    revealSecret(id, k1B64, { ...auth, otp }, onDone);
  });
  // A property, so a new attempt replaces the handler of the one before.
  input.onkeydown = (e) => { if (e.key === 'Enter') clone.click(); };
}

function init() {
  const pathParts = window.location.pathname.split('/');
  const id        = pathParts[pathParts.length - 1];
  const SESS_KEY  = `blink_k1_${id}`;

  // Read K1 from URL hash. If the page was refreshed (hash already stripped),
  // fall back to sessionStorage so OTP users don't lose access mid-flow.
  let k1B64 = decodeURIComponent(window.location.hash.slice(1));
  if (k1B64 && K1_B64_RE.test(k1B64)) {
    try { sessionStorage.setItem(SESS_KEY, k1B64); } catch {}
    history.replaceState(null, '', window.location.pathname);
  } else {
    try { k1B64 = sessionStorage.getItem(SESS_KEY) || ''; } catch {}
  }

  if (!id || !UUID_RE.test(id)) {
    showExpired('Invalid Link', 'The link format is invalid.');
    return;
  }

  if (!k1B64 || !K1_B64_RE.test(k1B64)) {
    showExpired('Invalid Link', 'This link is missing or has a corrupted key.');
    return;
  }

  const clearK1 = () => { try { sessionStorage.removeItem(SESS_KEY); } catch {} };

  setState('state-reveal');

  document.getElementById('btn-reveal').addEventListener('click', () => {
    setState('state-loading');
    revealSecret(id, k1B64, {}, clearK1);
  }, { once: true });
}

init();
