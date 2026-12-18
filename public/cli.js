// ── CLI page ─────────────────────────────────────────────────────────────────
// Copy-to-clipboard for every command line in the Install/Usage blocks.
(() => {
  document.querySelectorAll('.cli-copy-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const code = btn.closest('.cli-line').querySelector('code').textContent;
      navigator.clipboard.writeText(code).then(() => {
        btn.classList.add('copied');
        clearTimeout(btn._resetTimer);
        btn._resetTimer = setTimeout(() => btn.classList.remove('copied'), 2000);
      });
    });
  });
})();
