// ── Floating letters ─────────────────────────────────────────────────────────
// Random characters drifting behind the whole page, continuing the ones around
// the hero eye. Decorative only: it knows the pointer and scroll position and
// nothing about any field.
(() => {
  const canvas = document.getElementById('letters');
  const ctx = canvas?.getContext('2d');
  if (!ctx) return;

  const GLYPHS = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghkmnpqrstuvwxyz23456789+/=#%&@$?!';
  const AREA_PER_LETTER = 6000;  // px², so phones get fewer letters than desktops
  const MARGIN = 30;             // letters wrap this far outside the edges
  const PUSH_RADIUS = 130;
  const still = window.matchMedia('(prefers-reduced-motion: reduce)');
  const pointer = { x: -1e4, y: -1e4 };
  let letters = [], width = 0, height = 0, colors = [], frame = 0, last = 0;

  const glyph = () => GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
  const wrap = (n, size) => ((n % size) + size) % size;

  function makeLetter() {
    const depth = Math.random(); // 0 is far away, 1 is close
    return {
      x: Math.random(), y: Math.random(), depth,
      driftX: (Math.random() - 0.5) * 10, driftY: -(3 + depth * 9),
      font: `600 ${Math.round(10 + depth * depth * 12)}px ui-monospace, Consolas, monospace`,
      alpha: 0.2 + depth * 0.28,
      color: Math.random() < 0.25 ? 0 : 1,
      char: glyph(), changeIn: Math.random() * 6,
      pushX: 0, pushY: 0,
    };
  }

  function readColors() {
    const css = getComputedStyle(document.documentElement);
    colors = ['--green', '--text-muted'].map(token => css.getPropertyValue(token).trim());
  }

  function resize() {
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    width = canvas.clientWidth;
    height = canvas.clientHeight;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    ctx.scale(ratio, ratio);
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    const count = Math.round(width * height / AREA_PER_LETTER);
    while (letters.length < count) letters.push(makeLetter());
    letters.length = count;
  }

  function draw(dt) {
    const spanX = width + MARGIN * 2, spanY = height + MARGIN * 2;
    const ease = 1 - Math.exp(-dt * 6);
    ctx.clearRect(0, 0, width, height);
    for (const l of letters) {
      l.x += l.driftX * dt / spanX;
      l.y += l.driftY * dt / spanY;
      l.changeIn -= dt;
      if (l.changeIn < 0) { l.char = glyph(); l.changeIn = 2 + Math.random() * 6; }

      // Closer letters travel further on scroll, which is what gives depth.
      const x = wrap(l.x * spanX, spanX) - MARGIN;
      const y = wrap(l.y * spanY - window.scrollY * (0.15 + l.depth * 0.45), spanY) - MARGIN;
      const dx = x - pointer.x, dy = y - pointer.y;
      const distance = Math.hypot(dx, dy) || 1;
      const push = Math.max(0, 1 - distance / PUSH_RADIUS) * 46 * (0.4 + l.depth);
      l.pushX += (dx / distance * push - l.pushX) * ease;
      l.pushY += (dy / distance * push - l.pushY) * ease;

      ctx.globalAlpha = l.alpha;
      ctx.fillStyle = colors[l.color];
      ctx.font = l.font;
      ctx.fillText(l.char, x + l.pushX, y + l.pushY);
    }
  }

  function loop(now) {
    draw(Math.min((now - last) / 1000, 0.05));
    last = now;
    frame = requestAnimationFrame(loop);
  }

  function update() {
    cancelAnimationFrame(frame);
    if (still.matches) { draw(0); return; }
    if (document.hidden) return;
    last = performance.now();
    frame = requestAnimationFrame(loop);
  }

  const recolor = () => { readColors(); draw(0); };
  window.addEventListener('pointermove', e => { pointer.x = e.clientX; pointer.y = e.clientY; }, { passive: true });
  document.documentElement.addEventListener('pointerleave', () => { pointer.x = pointer.y = -1e4; });
  document.addEventListener('visibilitychange', update);
  still.addEventListener('change', update);
  new ResizeObserver(() => { resize(); draw(0); }).observe(canvas);
  new MutationObserver(recolor).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', recolor);

  readColors();
  resize();
  update();
})();
