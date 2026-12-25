// ── Floating header ──────────────────────────────────────────────────────────
// The header sits flat at the top of the page and turns into a floating bar
// once the page scrolls under it. header.css owns how both look.
(() => {
  const header = document.querySelector('.header');
  if (!header) return;
  // offsetTop - scrollY would miss the banner above being dismissed, so ask
  // where the header actually is.
  const update = () => {
    header.classList.toggle('header-floating', window.scrollY > 8 && header.getBoundingClientRect().top <= 0);
  };
  window.addEventListener('scroll', update, { passive: true });
  window.addEventListener('resize', update);
  update();
})();
