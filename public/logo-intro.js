// ── Logo intro ───────────────────────────────────────────────────────────────
// A spark flies in, opens the eye, and the letters pop up: on the first page of
// a visit, and faster each time the header starts or stops floating. The parts
// exist only while that plays; the logo itself is drawn by header.css.
// Loaded right after the header's markup, so the logo is hidden before the
// first paint and doesn't flash. logo-intro.css owns the timing.
(() => {
  const logo = document.querySelector('.logo');
  const still = window.matchMedia('(prefers-reduced-motion: reduce)');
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

  let shapes = null;
  function loadShapes() {
    shapes ??= Promise.all([load('/logo-letters.svg'), load('/logo-accent.svg')]);
    return shapes;
  }

  // One that is still playing moves along with the header, so it isn't restarted.
  let playing = false;

  async function play(speed, ...classes) {
    if (playing || still.matches) return;
    playing = true;
    logo.classList.add('logo-intro', ...classes);
    try {
      await loadShapes();
      logo.append(...PARTS.map(name => {
        const part = document.createElement('i');
        part.className = `logo-part logo-${name}`;
        return part;
      }));
      const animations = logo.getAnimations({ subtree: true });
      for (const animation of animations) animation.playbackRate = speed;
      await Promise.all(animations.map(animation => animation.finished));
    } catch {
      // The finished logo shows either way.
    } finally {
      logo.replaceChildren();
      logo.className = 'logo';
      playing = false;
    }
  }

  document.querySelector('.header').addEventListener('header-moved', e => {
    // The spark comes from where the header is heading away from.
    play(1.5, 'logo-again', e.detail.floating ? 'logo-from-above' : 'logo-from-below');
  });
  if (!still.matches && firstTimeThisVisit()) play(1);
})();
