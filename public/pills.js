// ── Option pills ─────────────────────────────────────────────────────────────
// Makes the green outline and the hover fill travel between pills. The pills
// differ in width, so this measures them; forms.css does the moving.
(() => {
  for (const group of document.querySelectorAll('.expiry-pills')) {
    const place = (what, pill) => {
      group.style.setProperty(`--${what}-x`, `${pill.offsetLeft}px`);
      group.style.setProperty(`--${what}-w`, `${pill.offsetWidth}px`);
    };
    const selected = () => group.querySelector('input:checked').closest('.expiry-pill');
    const select = () => place('selected', selected());

    group.addEventListener('change', select);
    group.addEventListener('pointerover', e => {
      const pill = e.target.closest('.expiry-pill');
      if (!pill || e.pointerType === 'touch') return;
      // The first hover sets off from the selection, not from a stale spot.
      if (!group.classList.contains('pills-hover')) {
        place('hover', selected());
        void group.offsetWidth;
        group.classList.add('pills-hover');
      }
      place('hover', pill);
    });
    group.addEventListener('pointerleave', () => group.classList.remove('pills-hover'));
    // Also runs once at the start, and pageshow covers a restored choice.
    new ResizeObserver(select).observe(group);
    window.addEventListener('pageshow', select);
  }
})();
