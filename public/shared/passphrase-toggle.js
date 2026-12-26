// ── Show or hide a passphrase ────────────────────────────────────────────────
// Swaps the icon itself (not just aria attrs) so there's a visible cue that
// the field is showing cleartext, not just masked dots.
const EYE_ICON_OPEN = '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>';
const EYE_ICON_OFF  = '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>';
function setIcon(btn, show) {
  btn.querySelector('svg').innerHTML = show ? EYE_ICON_OFF : EYE_ICON_OPEN;
  btn.setAttribute('aria-pressed', String(show));
  btn.setAttribute('aria-label', show ? 'Hide passphrase' : 'Show passphrase');
}

// A property, not a listener: the view page sets this up again on every attempt.
export function setupPassphraseToggle(btn, input) {
  btn.onclick = () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    setIcon(btn, show);
  };
}
