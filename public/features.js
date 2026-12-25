/* global qrcode */
// ── Feature pictures ─────────────────────────────────────────────────────────
// Every [data-steps] picture is a loop of numbered steps. This only counts:
// it writes the step to the element, and features.css draws it. Pictures run
// while they are on screen. With reduced motion they rest on data-still.
(() => {
  const still = window.matchMedia('(prefers-reduced-motion: reduce)');

  // Runs start() while the element is on screen and motion is welcome, and
  // stop() otherwise.
  function whileVisible(el, start, stop) {
    let visible = false, running = false;
    const update = () => {
      const run = visible && !still.matches;
      if (run === running) return;
      running = run;
      if (run) start(); else stop();
    };
    new IntersectionObserver(entries => {
      visible = entries[entries.length - 1].isIntersecting;
      update();
    }, { threshold: 0.35 }).observe(el);
    still.addEventListener('change', update);
  }

  for (const el of document.querySelectorAll('[data-steps]')) {
    const { steps, ms, still: rest } = el.dataset;
    const number = el.querySelector('[data-from]');
    let step = Number(rest), timer = 0;
    const show = () => {
      el.dataset.step = step;
      el.style.setProperty('--step', step);
      if (number) number.textContent = Math.max(0, number.dataset.from - step);
    };
    show();
    whileVisible(el, () => {
      timer = setInterval(() => { step = (step + 1) % steps; show(); }, ms);
    }, () => {
      clearInterval(timer);
      if (still.matches) { step = Number(rest); show(); }
    });
  }

  // ── Encryption: the text turns into ciphertext and back ──
  const cipher = document.getElementById('cipher');
  const text = document.getElementById('cipher-text');
  const plain = text.textContent;
  const BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const scramble = s => {
    const bytes = crypto.getRandomValues(new Uint8Array(s.length));
    return s.replace(/[^\n]/g, (_char, i) => BASE64[bytes[i] % BASE64.length]);
  };
  const TICK = 45, TURN = 22, HOLD = 50; // ms per tick, ticks per turn, ticks between turns
  let tick = 0, secret = '', timer = 0;
  function drawCipher() {
    const phase = tick % (2 * (TURN + HOLD));
    const locking = phase < TURN + HOLD;
    const done = Math.min(1, (phase % (TURN + HOLD)) / TURN);
    if (phase === 0) secret = scramble(plain);
    if (done < 1 || phase % (TURN + HOLD) === TURN) {
      const cut = Math.floor(done * plain.length);
      const [from, to] = locking ? [plain, secret] : [secret, plain];
      // A few characters flicker at the edge of the change.
      text.textContent = to.slice(0, cut) + scramble(from.slice(cut, cut + 6)) + from.slice(cut + 6);
      if (done === 1) text.textContent = to;
    }
    cipher.classList.toggle('locked', locking);
    tick++;
  }
  whileVisible(cipher, () => { timer = setInterval(drawCipher, TICK); }, () => {
    clearInterval(timer);
    tick = 0;
    text.textContent = plain;
    cipher.classList.remove('locked');
  });

  // ── QR: a real code for this site ──
  const qr = qrcode(0, 'M');
  qr.addData(location.origin);
  qr.make();
  document.getElementById('qr-draw').innerHTML = `${qr.createSvgTag({ cellSize: 4, margin: 0 })}<i></i>`;

  // ── Limits: count up once ──
  for (const el of document.querySelectorAll('[data-count]')) {
    const goal = Number(el.dataset.count);
    let counted = false;
    whileVisible(el, () => {
      if (counted) return;
      counted = true;
      const begin = performance.now();
      (function count() {
        const p = Math.min(1, (performance.now() - begin) / 900);
        el.textContent = Math.round(goal * (1 - (1 - p) ** 3));
        if (p < 1) requestAnimationFrame(count);
      })();
    }, () => {});
  }
})();
