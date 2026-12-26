// ── Popups ───────────────────────────────────────────────────────────────────
const byId = id => document.getElementById(id);

// All modal overlays share one stacking context with the same z-index, so
// whichever one is LAST in the DOM paints on top. Moving an overlay to the
// end of <body> right before showing it guarantees it's the one the user
// sees, even if another modal is already open underneath it.
export function openModal(overlay) {
  document.body.appendChild(overlay);
  overlay.classList.remove('hidden');
}

export function onBackdropClick(overlay, close) {
  overlay.onclick = e => { if (e.target === overlay) close(); };
}

// Opens a popup with two buttons. Resolves to whether `yes` was clicked; a
// click outside the popup counts as no.
function ask(overlay, yes, no) {
  return new Promise(resolve => {
    const answer = value => {
      overlay.classList.add('hidden');
      resolve(value);
    };
    yes.onclick = () => answer(true);
    no.onclick  = () => answer(false);
    onBackdropClick(overlay, () => answer(false));
    openModal(overlay);
  });
}

export function confirmEmail(email) {
  byId('modal-email').textContent = email;
  return ask(byId('email-confirm-overlay'), byId('modal-confirm'), byId('modal-cancel'));
}

export function confirmDiscard(body, discardLabel) {
  byId('tab-warn-title').textContent       = 'Your link will be lost';
  byId('tab-warn-body').textContent        = body;
  byId('tab-warn-leave-label').textContent = discardLabel;
  byId('tab-warn-stay-label').textContent  = 'Copy link first';
  return ask(byId('tab-warn-overlay'), byId('tab-warn-leave'), byId('tab-warn-stay'));
}

// A popup with only a close button.
export function setupClose(overlay, closeBtn) {
  const close = () => overlay.classList.add('hidden');
  closeBtn.addEventListener('click', close);
  onBackdropClick(overlay, close);
}

// ── Rate limit ───────────────────────────────────────────────────────────────
// A 429 is rare enough, and important enough to actually read (when the
// daily cap resets), that it deserves a popup instead of a toast that
// auto-dismisses after a few seconds.
const limitOverlay = byId('limit-overlay');
setupClose(limitOverlay, byId('limit-modal-close'));

export function showLimitModal(msg) {
  byId('limit-modal-body').textContent = msg;
  openModal(limitOverlay);
}
