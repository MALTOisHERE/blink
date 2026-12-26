// ── Floating header ──────────────────────────────────────────────────────────
// The header sits flat at the top of the page and turns into a floating bar
// once the page scrolls under it. header.css owns how both look.
// Loaded right after the header's markup, not at the end of the page: a
// refresh restores the scroll position before that, and the header has to be
// in its final shape for the first paint.
(() => {
  const header = document.querySelector('.header');
  let settled = false;
  const update = () => {
    // Asks where the header is, since the banner above it can be dismissed.
    const floating = window.scrollY > 8 && header.getBoundingClientRect().top <= 0;
    if (floating === header.classList.contains('header-floating')) return;
    header.classList.toggle('header-floating', floating);
    if (settled) header.dispatchEvent(new CustomEvent('header-moved', { detail: { floating } }));
  };
  window.addEventListener('scroll', update, { passive: true });
  window.addEventListener('resize', update);
  // Restoring scroll only fires a scroll event one frame later, so check every
  // frame until the page has loaded. Animate from then on: only changes the
  // visitor makes, never the browser's own.
  (function settle() {
    update();
    if (settled) header.classList.add('header-animated');
    else requestAnimationFrame(settle);
  })();
  window.addEventListener('load', () => setTimeout(() => { settled = true; }, 200));
})();
