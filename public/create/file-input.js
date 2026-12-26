// ── File tab ─────────────────────────────────────────────────────────────────
import { showError } from './messages.js';

// UX nudge, not a real security boundary - a file is just encrypted bytes
// to Blink either way, and renaming the extension would bypass this
// trivially. Blocking these up front just stops someone from accidentally
// sharing an executable through a tool built for passwords/notes.
const BLOCKED_EXTENSIONS = new Set([
  'exe', 'bat', 'cmd', 'com', 'msi', 'msp', 'msc', 'scr', 'pif', 'lnk',
  'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'jse', 'wsf', 'wsh', 'hta',
  'sh', 'bash', 'zsh', 'fish', 'csh', 'ksh',
  'reg', 'inf', 'cpl', 'dll', 'so', 'dylib',
  'jar', 'apk', 'ipa', 'dmg', 'pkg', 'deb', 'rpm',
]);
// Mirrors MAX_FILE_CT_LEN in lib/create-request.js - this is just an early, friendlier
// rejection before spending time encrypting; the server re-checks the
// real ciphertext size regardless and is the actual limit.
const MAX_FILE_BYTES = 5 * 1024 * 1024;

let selectedFile = null;

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function setSelectedFile(file) {
  selectedFile = file;
  const inner = document.getElementById('file-drop-inner');
  const info  = document.getElementById('file-selected-info');
  if (file) {
    document.getElementById('file-selected-name').textContent = file.name;
    document.getElementById('file-selected-size').textContent = formatBytes(file.size);
    inner.classList.add('hidden');
    info.classList.remove('hidden');
  } else {
    inner.classList.remove('hidden');
    info.classList.add('hidden');
  }
}

const dropZone  = document.getElementById('file-drop-zone');
const fileInput = document.getElementById('file-input');

document.getElementById('btn-file-pick').addEventListener('click', () => fileInput.click());
document.getElementById('btn-file-clear').addEventListener('click', () => {
  setSelectedFile(null);
  fileInput.value = '';
});

fileInput.addEventListener('change', () => {
  if (fileInput.files[0]) setSelectedFile(fileInput.files[0]);
});

dropZone.addEventListener('dragover', e => {
  e.preventDefault();
  dropZone.classList.add('drag-over');
});
dropZone.addEventListener('dragleave', e => {
  if (!dropZone.contains(e.relatedTarget)) dropZone.classList.remove('drag-over');
});
dropZone.addEventListener('drop', e => {
  e.preventDefault();
  dropZone.classList.remove('drag-over');
  const file = e.dataTransfer.files[0];
  if (file) setSelectedFile(file);
});

// The chosen file, or null after telling the visitor what is wrong with it.
export function readFile() {
  const file = selectedFile;
  if (!file) {
    showError('Please select or drop a file first.');
    return null;
  }
  const ext = file.name.includes('.') ? file.name.split('.').pop().toLowerCase() : '';
  if (BLOCKED_EXTENSIONS.has(ext)) {
    showError(`.${ext} files are not allowed for security reasons.`);
    return null;
  }
  if (file.size > MAX_FILE_BYTES) {
    showError('File is too large. Maximum size is 5 MB.');
    return null;
  }
  return file;
}
