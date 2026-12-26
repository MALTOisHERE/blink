// ── Messages ─────────────────────────────────────────────────────────────────
// The error toast, and the "Copied!" a copy button answers with.
const TOAST_HTML = `
  <div class="toast-icon"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><line x1="12" y1="6" x2="12" y2="13"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg></div>
  <span></span>
  <button class="toast-close" type="button" aria-label="Dismiss"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/></svg></button>`;

let _toast = null;
let _toastTimer = null;

export function showError(msg) {
  if (_toast) { _toast.remove(); clearTimeout(_toastTimer); }
  _toast = document.createElement('div');
  _toast.className = 'toast toast-error';
  _toast.setAttribute('role', 'alert');
  _toast.innerHTML = TOAST_HTML;
  _toast.querySelector('span').textContent = msg;
  _toast.querySelector('.toast-close').addEventListener('click', hideError);
  document.body.appendChild(_toast);
  void _toast.offsetWidth;
  _toast.classList.add('toast-show');
  _toastTimer = setTimeout(hideError, 6000);
}

export function hideError() {
  if (!_toast) return;
  clearTimeout(_toastTimer);
  _toast.classList.remove('toast-show');
  const el = _toast;
  _toast = null;
  setTimeout(() => el.remove(), 350);
}

export function copyText(text, btn, labelEl) {
  navigator.clipboard.writeText(text).then(() => {
    // A second click while it says "Copied!" must not save that as the label.
    if (labelEl && !btn.classList.contains('copied')) labelEl.dataset.label = labelEl.textContent;
    btn.classList.add('copied');
    if (labelEl) labelEl.textContent = 'Copied!';
    clearTimeout(btn._resetTimer);
    btn._resetTimer = setTimeout(() => {
      btn.classList.remove('copied');
      if (labelEl) labelEl.textContent = labelEl.dataset.label;
    }, 2000);
  }).catch(() => {
    // Clipboard API unavailable (requires HTTPS or localhost)
    showError('Copy failed. Please select and copy the link manually.');
  });
}
