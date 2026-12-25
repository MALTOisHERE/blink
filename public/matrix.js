// ── Password decode effect ───────────────────────────────────────────────────
// When app.js makes a password, characters rain through its box while the text
// scrambles and locks in from left to right. All of it is a layer on top: the
// real password is already in the field, so copying or sending it mid-effect
// uses the right value.
(() => {
  const still = window.matchMedia('(prefers-reduced-motion: reduce)');
  const NOISE = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghkmnpqrstuvwxyz0123456789!@#$%&*+=?';
  const RAIN = 'アイウエオカキクケコサシスセソタチツテトナニハヒフヘホマミムメモヤユラリルレロワ0123456789';
  const COLUMN = 15; // px, both the rain's column width and its line height
  const pick = chars => chars[Math.floor(Math.random() * chars.length)];
  const source = document.getElementById('gen-preview');

  function makeEffect(text) {
    const box = text.parentElement;
    const canvas = document.createElement('canvas');
    canvas.className = 'matrix-rain';
    const layer = document.createElement('div');
    layer.className = 'matrix-text';
    const locked = document.createElement('span');
    const noise = document.createElement('span');
    noise.className = 'matrix-noise';
    layer.append(locked, noise);
    for (const el of [canvas, layer]) el.setAttribute('aria-hidden', 'true');
    box.append(canvas, layer);

    const ctx = canvas.getContext('2d');
    let frame = 0, drops = [];

    function stop() {
      cancelAnimationFrame(frame);
      box.classList.remove('decoding');
      locked.textContent = noise.textContent = '';
    }

    function setup() {
      const ratio = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = canvas.clientWidth * ratio;
      canvas.height = canvas.clientHeight * ratio;
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      ctx.font = `600 ${COLUMN - 2}px ui-monospace, Consolas, monospace`;
      ctx.fillStyle = getComputedStyle(box).getPropertyValue('--green');
      drops = Array.from({ length: Math.ceil(canvas.clientWidth / COLUMN) }, () => ({
        start: -Math.random() * 1.1, speed: 1.5 + Math.random() * 1.3, tail: 4 + Math.floor(Math.random() * 5),
      }));
      // Sit exactly over the real text, which is transparent meanwhile.
      layer.style.left = `${text.offsetLeft}px`;
      layer.style.top = `${text.offsetTop}px`;
      layer.style.width = `${text.offsetWidth}px`;
      layer.style.height = `${text.offsetHeight}px`;
    }

    function drawRain(progress, seconds) {
      const w = canvas.clientWidth, h = canvas.clientHeight;
      const strength = Math.min(1, progress * 8) * Math.min(1, (1 - progress) * 2.5);
      ctx.clearRect(0, 0, w, h);
      drops.forEach((drop, column) => {
        const head = Math.floor((drop.start + seconds * drop.speed) * h / COLUMN);
        for (let i = 0; i < drop.tail; i++) {
          ctx.globalAlpha = strength * (i === 0 ? 0.75 : 0.4 * (1 - i / drop.tail));
          ctx.fillText(pick(RAIN), column * COLUMN, (head - i) * COLUMN);
        }
      });
    }

    return function play(duration) {
      stop();
      const password = source.value;
      if (!password || still.matches || !box.clientWidth) return;
      setup();
      box.classList.add('decoding');
      const begin = performance.now();
      let drawn = -1;
      (function loop() {
        const elapsed = performance.now() - begin;
        // The page empties the field once a link is made; stop with it.
        if (elapsed >= duration || !source.value) { stop(); return; }
        const tick = Math.floor(elapsed / 40); // 25 changes a second reads as code, 60 as blur
        if (tick !== drawn) {
          drawn = tick;
          const progress = elapsed / duration;
          const done = Math.floor(Math.max(0, (progress - 0.3) / 0.65) * password.length);
          locked.textContent = password.slice(0, done);
          noise.textContent = Array.from(password.slice(done), () => pick(NOISE)).join('');
          drawRain(progress, elapsed / 1000);
        }
        frame = requestAnimationFrame(loop);
      })();
    };
  }

  const effects = ['gen-preview', 'gen-full'].map(id => makeEffect(document.getElementById(id)));
  // The event carries no password; both layers read the field themselves.
  document.addEventListener('password-generated', e => {
    // One frame later, so a popup opening right now has its size.
    requestAnimationFrame(() => effects.forEach(play => { play(e.detail.quick ? 550 : 1300); }));
  });
})();
