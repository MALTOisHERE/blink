// ── The link that was just made ──────────────────────────────────────────────
// Shown as a popup instead of growing inline in the card, so creating a link
// never changes the card's height (which would shift the hero column next to it).
import { confirmDiscard, onBackdropClick, openModal, setupClose } from './dialogs.js';
import { copyText } from './messages.js';

const resultOverlay = document.getElementById('result');
const linkOutput    = document.getElementById('link-output');

// True from the moment a link is shown until it is copied or given up: it can't
// be shown again, so leaving asks first.
let linkPending = false;

function setLinkPending(val) {
  linkPending = val;
  if (val) {
    window.addEventListener('beforeunload', onBeforeUnload);
  } else {
    window.removeEventListener('beforeunload', onBeforeUnload);
  }
}

function onBeforeUnload(e) {
  e.preventDefault();
  e.returnValue = '';
}

// Puts the current link away, asking first if it was never copied. False if the
// visitor would rather keep it.
export async function putLinkAway(question, discardLabel) {
  if (linkPending && !await confirmDiscard(question, discardLabel)) return false;
  setLinkPending(false);
  resultOverlay.classList.add('hidden');
  return true;
}

export function showLink(link, { expiresIn, views }) {
  linkOutput.value = link;
  openModal(resultOverlay);
  setLinkPending(true);

  const expiryLabel = expiresIn === 168 ? '7 days' : expiresIn === 1 ? '1 hour' : `${expiresIn} hours`;
  const viewsLabel  = views === 1 ? 'View once only' : `Can be viewed ${views} times`;
  document.querySelector('.warn-box span').textContent = `${viewsLabel} · Expires after ${expiryLabel} if unopened · Never stored in plaintext`;
}

function closeResult() {
  putLinkAway(
    'You have a secure link ready to share. Closing this without copying it means you will need to create a new one.',
    'Close without copying'
  );
}
document.getElementById('result-close').addEventListener('click', closeResult);
onBackdropClick(resultOverlay, closeResult);

document.getElementById('link-copy').addEventListener('click', () => {
  copyText(linkOutput.value, document.getElementById('link-copy'), document.querySelector('#link-copy span'));
  setLinkPending(false);
});

// ── As a QR code ─────────────────────────────────────────────────────────────
const qrOverlay = document.getElementById('qr-overlay');
setupClose(qrOverlay, document.getElementById('qr-modal-close'));
document.getElementById('btn-show-qr').addEventListener('click', () => {
  if (!linkOutput.value) return;
  const qr = qrcode(0, 'M'); // from qrcode.min.js
  qr.addData(linkOutput.value);
  qr.make();
  document.getElementById('qr-code-wrap').innerHTML = qr.createSvgTag({ cellSize: 6, margin: 2 });
  openModal(qrOverlay);
});
