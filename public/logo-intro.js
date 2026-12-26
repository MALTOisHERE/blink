// ── Logo intro ───────────────────────────────────────────────────────────────
// Once per visit, a spark flies in, opens the eye, and the letters pop up. The
// parts exist only while that plays; the logo itself is drawn by header.css.
// Loaded right after the header's markup, so the logo is hidden before the
// first paint and doesn't flash. logo-intro.css owns the timing.
(() => {
  const logo = document.querySelector('.logo');
  const PARTS = ['b', 'l', 'i', 'n', 'k', 'eye', 'dot', 'arm', 'by', 'burst', 'spark'];

  function firstTimeThisVisit() {
    try {
      if (sessionStorage.getItem('blinkLogoIntro')) return false;
      sessionStorage.setItem('blinkLogoIntro', '1');
      return true;
    } catch {
      return false; // Storage is blocked, and it would play on every page.
    }
  }

  function load(src) {
    const image = new Image();
    image.src = src;
    return image.decode();
  }

  async function play() {
    logo.classList.add('logo-intro');
    try {
      await Promise.all([load('/logo-letters.svg'), load('/logo-accent.svg')]);
      logo.append(...PARTS.map(name => {
        const part = document.createElement('i');
        part.className = `logo-part logo-${name}`;
        return part;
      }));
      await Promise.all(logo.getAnimations({ subtree: true }).map(animation => animation.finished));
    } finally {
      logo.replaceChildren();
      logo.classList.remove('logo-intro');
    }
  }

  if (!window.matchMedia('(prefers-reduced-motion: reduce)').matches && firstTimeThisVisit()) {
    play().catch(() => {}); // The finished logo is showing either way.
  }
})();
