// ── Password generator ───────────────────────────────────────────────────────
import { openModal, setupClose } from './dialogs.js';
import { copyText } from './messages.js';

const CHARS = {
  upper:   'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower:   'abcdefghijklmnopqrstuvwxyz',
  numbers: '0123456789',
  symbols: '!@#$%^&*()_+-=[]{}|;:,.?',
};

function buildCharset() {
  let cs = '';
  if (document.getElementById('opt-upper').checked)   cs += CHARS.upper;
  if (document.getElementById('opt-lower').checked)   cs += CHARS.lower;
  if (document.getElementById('opt-numbers').checked) cs += CHARS.numbers;
  if (document.getElementById('opt-symbols').checked) cs += CHARS.symbols;
  return cs || CHARS.lower;
}

// Rejection-sampling to eliminate modulo bias
function generatePassword(length, charset) {
  const csLen  = charset.length;
  const maxVal = 256 - (256 % csLen); // largest multiple of csLen that fits in a byte
  const result = [];
  while (result.length < length) {
    const buf = new Uint8Array(length * 3);
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && result.length < length; i++) {
      if (buf[i] < maxVal) result.push(charset[buf[i] % csLen]);
    }
  }
  return result.join('');
}

function calcStrength(pwd) {
  let score = 0;
  if (pwd.length >= 10) score++;
  if (pwd.length >= 16) score++;
  if (pwd.length >= 24) score++;
  if (/[A-Z]/.test(pwd)) score++;
  if (/[a-z]/.test(pwd)) score++;
  if (/[0-9]/.test(pwd)) score++;
  if (/[^A-Za-z0-9]/.test(pwd)) score++;
  if (score <= 2) return { level: 1, label: 'Weak' };
  if (score <= 3) return { level: 2, label: 'Fair' };
  if (score <= 4) return { level: 3, label: 'Good' };
  if (score <= 5) return { level: 4, label: 'Strong' };
  if (score <= 6) return { level: 5, label: 'Very Strong' };
  // 24 or more characters using all four kinds.
  return { level: 6, label: 'Extreme' };
}

// quick: the change comes from dragging or ticking, so the effect stays short.
function regenerate(quick = false) {
  const length  = parseInt(document.getElementById('length-slider').value, 10);
  const charset = buildCharset();
  const pwd     = generatePassword(length, charset);
  document.getElementById('gen-preview').value = pwd;
  document.getElementById('gen-full').textContent = pwd;
  const { level, label } = calcStrength(pwd);
  document.getElementById('strength').dataset.level = level;
  document.getElementById('strength-text').textContent = label;
  document.dispatchEvent(new CustomEvent('password-generated', { detail: { quick } }));
}

const slider = document.getElementById('length-slider');
slider.addEventListener('input', () => {
  document.getElementById('length-val').textContent = slider.value;
  slider.style.setProperty('--fill', `${(slider.value - slider.min) / (slider.max - slider.min) * 100}%`);
  regenerate(true);
});
['opt-upper', 'opt-lower', 'opt-numbers', 'opt-symbols'].forEach(id => {
  document.getElementById(id).addEventListener('change', () => regenerate(true));
});
document.getElementById('gen-refresh').addEventListener('click', () => regenerate());
for (const id of ['gen-copy', 'gen-full-copy']) {
  const btn = document.getElementById(id);
  btn.addEventListener('click', () => {
    const val = document.getElementById('gen-preview').value;
    if (val) copyText(val, btn, btn.querySelector('span'));
  });
}

// ── Its options ──────────────────────────────────────────────────────────────
// Length/charset/strength controls live in a popup rather than inline, so
// switching to this tab never changes the card's height (which otherwise
// shifted the hero column next to it, since the two sit in a centered row).
const genOptionsOverlay = document.getElementById('gen-options-overlay');
function openGenOptions() {
  if (!document.getElementById('gen-preview').value) regenerate();
  openModal(genOptionsOverlay);
}
document.getElementById('gen-options').addEventListener('click', openGenOptions);
document.getElementById('gen-options-link').addEventListener('click', openGenOptions);
setupClose(genOptionsOverlay, document.getElementById('gen-options-close'));
document.getElementById('btn-generate').addEventListener('click', () => regenerate());
