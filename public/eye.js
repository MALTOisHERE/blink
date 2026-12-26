// ── Hero eye ─────────────────────────────────────────────────────────────────
// A 3D eye built from random characters: it follows the pointer, blinks, takes
// in new characters while a secret is typed, and bursts once the link exists.
// In a new tab it arrives as the eye of a face that comes closer from far away.
// Decorative only. It reacts to the fact that something was typed and never
// reads a field's value, so no part of a secret can reach the canvas.
import { buildFace, OTHER_EYE } from './eye-face.js';

(() => {
  const box = document.getElementById('eye');
  if (!box) return;
  // The canvas spans the whole hero so letters can fly past the eye's own box;
  // the box decides where the eye sits and how big it is.
  const canvas = document.getElementById('eye-canvas');
  const gl = canvas.getContext('webgl', { alpha: true, antialias: false, powerPreference: 'low-power' });
  if (!gl) { box.classList.add('eye-static'); return; }

  const GLYPHS = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghkmnpqrstuvwxyz23456789+/=#%&@$?!';
  const GRID = 8; // the atlas is GRID x GRID glyphs, matching GLYPHS.length
  const KIND = { iris: 0, white: 1, lid: 2, edge: 3, dust: 4, stream: 5, face: 6 };
  const STREAM_SIZE = 240;
  const STREAM_LIFE = 1.3;
  const FAR = 0.125; // the zoom at which the whole face is about as tall as the eye's box
  const APPROACH = 3.4; // seconds
  const still = window.matchMedia('(prefers-reduced-motion: reduce)');
  const narrow = window.matchMedia('(max-width: 833px)');

  const VERTEX = `
    precision highp float;
    attribute vec3 aShape;   // kind, then two coordinates on that part
    attribute vec4 aSeed;
    attribute float aBirth;
    uniform float uTime, uOpen, uBurst, uPupil, uPoint, uZoom, uShift, uFace;
    uniform vec2 uLook, uFrom, uCenter, uUnit, uOffset;
    uniform vec3 uGreen, uInk, uSoft, uGlint, uPupilInk;
    varying vec4 vColor;
    varying vec2 vGlyph;

    const float WIDTH = 1.62;

    mat3 turn(vec2 a) {
      float cx = cos(a.y), sx = sin(a.y), cy = cos(a.x), sy = sin(a.x);
      return mat3(cy, 0., -sy, sx * sy, cx, sx * cy, cx * sy, -sx, cx * cy);
    }
    float arch(float x) { float t = clamp(x / WIDTH, -1., 1.); return pow(1. - t * t, .85); }
    float upper(float x) { return arch(x) * mix(-.34, .80, uOpen); }
    float lower(float x) { return arch(x) * mix(-.36, -.56, uOpen); }
    vec3 onLid(vec2 p) { return vec3(p, 1.02 * exp(-.42 * p.x * p.x - .30 * p.y * p.y)); }

    void main() {
      float kind = aShape.x, u = aShape.y, v = aShape.z;
      float alpha = 1., size = 1.;
      vec3 p, color = uSoft;
      vec2 sway = vec2(sin(uTime * .45) * .26 - .22, sin(uTime * .31) * .09 + .06);

      if (kind < 1.5) {
        // Iris characters sit on 64 strands running from the pupil outwards.
        float strand = kind < .5 ? (floor(u * 10.186) + .5) / 10.186 + sin(v * 5. + u * 3.) * .05 : u;
        bool inPupil = kind < .5 && aSeed.w < .22;
        float angle = kind < .5 ? mix(uPupil, .62, v) : mix(.67, 1.45, v);
        if (inPupil) { angle = uPupil * sqrt(v) * .97; strand = u; }
        p = vec3(sin(angle) * cos(strand), sin(angle) * sin(strand), cos(angle));
        // The iris is a bowl behind the surface, so it shifts against the lids.
        if (kind < .5) p.z -= (inPupil ? 1. : 1. - v) * .22;
        p = turn(uLook * .6 + sway * .5) * p;
        // Widen the white so it reaches both corners of the lids.
        if (kind > .5) p.x *= 1. + .5 * smoothstep(.55, 1., abs(p.x));
        float light = clamp(.62 + .45 * dot(normalize(p), normalize(vec3(-.5, .7, .6))), .25, 1.);
        // The upper lid throws a shadow on whatever is just under it.
        float shade = smoothstep(0., .34, upper(p.x) - p.y);
        float inside = smoothstep(0., .05, upper(p.x) - p.y) * smoothstep(0., .05, p.y - lower(p.x));
        if (kind < .5) {
          float streak = .5 + .5 * sin(u * 23. + sin(u * 7.) * 3.);
          float rim = smoothstep(.82, 1., v) + smoothstep(.14, 0., v);
          color = mix(uGreen, uInk, clamp(rim * .6 + (1. - shade) * .25, 0., .75));
          alpha = inside * mix(.35, 1., streak) * mix(.45, 1., light) * mix(.45, 1., shade);
          if (inPupil) { color = uPupilInk; alpha = inside * .9; }
          // A window reflection: characters inside it brighten to the glint.
          float glint = smoothstep(.17, .10, length(p.xy - uLook * vec2(.45, -.45) - vec2(-.22, .24)));
          color = mix(color, uGlint, glint);
          alpha = max(alpha, glint * inside);
          size = .95;
        } else {
          alpha = inside * mix(.62, .22, light) * mix(1.5, 1., shade);
          size = .82;
        }
      } else if (kind < 2.5) {
        // Skin between the fixed crease and the moving lid edge.
        float x = u * WIDTH;
        float top = arch(x) * 1.06 + .05, bottom = -arch(x) * .80 - .05;
        float y = aSeed.w < .68 ? mix(top, upper(x), v) : mix(bottom, lower(x), v);
        p = onLid(vec2(x * (1. + (1. - v) * .05), y));
        color = mix(uSoft, uGreen, .35);
        alpha = .12 + .55 * v * v * v;
        size = .82;
      } else if (kind < 3.5) {
        float x = u * WIDTH;
        float isTop = step(.42, aSeed.w);
        float y = mix(lower(x), upper(x), isTop);
        // Lashes fan out from the upper edge.
        float lash = isTop * step(.62, aSeed.x) * v;
        float slot = floor(u * 11. + .5) / 11.;
        if (lash > 0.) { x = slot * WIDTH; y = upper(x); }
        vec2 q = vec2(x, y) + lash * vec2(slot * .42, .34) * mix(vec2(1.), vec2(1., -.5), 1. - uOpen);
        p = onLid(q) + vec3(0., 0., .04 + lash * .22);
        p.xy += (aSeed.yz - .5) * vec2(.03, .055);
        color = uInk;
        alpha = (.45 + .5 * aSeed.y) * (1. - lash * .55);
        size = 1. - lash * .3;
      } else if (kind < 4.5) {
        float a = u + uTime * (.03 + .05 * aSeed.x);
        float r = 1.5 + v * 1.3;
        p = vec3(cos(a) * r, (aSeed.y - .5) * 2.5 + sin(uTime * .5 + aSeed.z * 6.3) * .08, sin(a) * r * .8);
        alpha = (.14 + .22 * aSeed.w) * smoothstep(.6, 1., uZoom);
        size = .8;
      } else if (kind < 5.5) {
        float t = (uTime - aBirth) / ${STREAM_LIFE.toFixed(1)};
        float e = t * t * (3. - 2. * t);
        vec3 from = vec3(uFrom + (aSeed.xy - .5) * vec2(.4, 1.6), .6 + aSeed.z);
        p = mix(from, turn(uLook * .55) * vec3(0., 0., .92), e);
        p.y += sin(t * 3.14) * (aSeed.w - .5) * 1.1;
        color = uGreen;
        alpha = step(0., t) * step(t, 1.) * smoothstep(0., .15, t) * smoothstep(1., .85, t);
        size = mix(1.35, .6, e);
      } else {
        // The face: built in eye-face.js, with its depth and strength as seeds.
        p = vec3(u, v, aSeed.x);
        color = mix(uSoft, uInk, aSeed.w);
        alpha = aSeed.w * uFace;
        size = mix(1.4, 3.6, smoothstep(.5, .125, uZoom));
      }

      // Burst: each character leaves along its own path, curling as it goes.
      float gone = kind > 5.5 ? 0. : clamp(uBurst * 1.5 - aSeed.x * .5, 0., 1.);
      float ease = 1. - pow(1. - gone, 2.);
      vec3 away = normalize(p + (aSeed.yzw - .5) * 1.6 + vec3(0., .12, .1));
      p += away * ease * (1. + aSeed.y * 2.6);
      p.xz = mat2(cos(ease), sin(ease), -sin(ease), cos(ease)) * p.xz;
      alpha *= 1. - gone;

      p.x += uShift;
      p = turn(uLook * .30 + sway) * p;

      float depth = 5.2 / uZoom - p.z;
      float near = 4.2 / depth;
      vec2 at = uCenter + (p.xy * near + uOffset) * uUnit;
      gl_Position = vec4(at, 0., 1.);
      // Dissolve before the canvas ends, so no edge ever shows.
      alpha *= smoothstep(1., .86, abs(at.x)) * smoothstep(1., .86, abs(at.y));
      gl_PointSize = uPoint * size * near * (.8 + .4 * aSeed.z);
      vColor = vec4(color, alpha * clamp(.45 + near * .55, .3, 1.));
      float glyph = floor(mod(aSeed.y * 64. + floor(uTime * (.15 + aSeed.z * .6) + aSeed.w * 9.) * 7., 64.));
      vGlyph = vec2(mod(glyph, ${GRID}.), floor(glyph / ${GRID}.));
    }`;

  const FRAGMENT = `
    precision mediump float;
    uniform sampler2D uAtlas;
    varying vec4 vColor;
    varying vec2 vGlyph;
    void main() {
      float a = texture2D(uAtlas, (vGlyph + gl_PointCoord) / ${GRID}.).a * vColor.a;
      if (a < .02) discard;
      gl_FragColor = vec4(vColor.rgb * a, a);
    }`;

  function compile(type, source) {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    return shader;
  }

  function buildProgram() {
    const program = gl.createProgram();
    gl.attachShader(program, compile(gl.VERTEX_SHADER, VERTEX));
    gl.attachShader(program, compile(gl.FRAGMENT_SHADER, FRAGMENT));
    gl.linkProgram(program);
    return gl.getProgramParameter(program, gl.LINK_STATUS) ? program : null;
  }

  function buildAtlas() {
    const cell = 64;
    const sheet = document.createElement('canvas');
    sheet.width = cell * GRID;
    sheet.height = cell * GRID;
    const ctx = sheet.getContext('2d');
    ctx.font = `600 ${cell * 0.8}px ui-monospace, Consolas, monospace`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    [...GLYPHS].forEach((char, i) => {
      ctx.fillText(char, (i % GRID + 0.5) * cell, (Math.floor(i / GRID) + 0.54) * cell);
    });
    gl.bindTexture(gl.TEXTURE_2D, gl.createTexture());
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, sheet);
    gl.generateMipmap(gl.TEXTURE_2D);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
  }

  // Stream characters come first so new births only rewrite the buffer's start.
  function buildParts(density) {
    const parts = [];
    const add = (count, kind, place) => {
      for (let i = 0; i < count; i++) parts.push(kind, ...place(), Math.random(), Math.random(), Math.random(), Math.random());
    };
    const around = () => [Math.random() * Math.PI * 2, Math.random()];
    const across = () => [Math.random() * 2 - 1, Math.random()];
    add(STREAM_SIZE, KIND.stream, () => [0, 0]);
    add(320 * density, KIND.dust, around);
    const firstEyePart = parts.length / 7;
    add(1300 * density, KIND.white, around);
    add(2500 * density, KIND.iris, around);
    add(1300 * density, KIND.lid, across);
    add(850 * density, KIND.edge, across);
    const eyeCount = parts.length / 7;
    // Last, so that leaving it out is a matter of drawing fewer.
    if (approach < 1) {
      for (const [x, y, z, strength] of buildFace(5200 * density)) parts.push(KIND.face, x, y, z, Math.random(), Math.random(), strength);
    }
    return { parts: new Float32Array(parts), firstEyePart, eyeCount };
  }

  // Once per tab; a refresh finds the eye already there.
  function firstTimeInTab() {
    try {
      if (sessionStorage.getItem('blinkFaceIntro')) return false;
      sessionStorage.setItem('blinkFaceIntro', '1');
      return true;
    } catch {
      return false;
    }
  }

  const program = buildProgram();
  if (!program) { box.classList.add('eye-static'); return; }
  gl.useProgram(program);
  gl.enable(gl.BLEND);
  gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
  buildAtlas();

  const uniforms = {};
  for (const name of ['uTime', 'uOpen', 'uBurst', 'uPupil', 'uPoint', 'uZoom', 'uShift', 'uFace', 'uOffset', 'uLook', 'uFrom', 'uCenter', 'uUnit', 'uGreen', 'uInk', 'uSoft', 'uGlint', 'uPupilInk']) {
    uniforms[name] = gl.getUniformLocation(program, name);
  }

  let approach = !still.matches && firstTimeInTab() ? 0 : 1; // 0: the face is far away, 1: only the eye is left
  const { parts, firstEyePart, eyeCount } = buildParts(narrow.matches ? 0.5 : 1);
  const total = parts.length / 7;
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, parts, gl.STATIC_DRAW);
  for (const [name, size, offset] of [['aShape', 3, 0], ['aSeed', 4, 12]]) {
    const at = gl.getAttribLocation(program, name);
    gl.enableVertexAttribArray(at);
    gl.vertexAttribPointer(at, size, gl.FLOAT, false, 28, offset);
  }
  const births = new Float32Array(total).fill(-100);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, births, gl.DYNAMIC_DRAW);
  const birthAt = gl.getAttribLocation(program, 'aBirth');
  gl.enableVertexAttribArray(birthAt);
  gl.vertexAttribPointer(birthAt, 1, gl.FLOAT, false, 0, 0);

  // ── State ──────────────────────────────────────────────────────────────────
  const look = { x: 0, y: 0, toX: 0, toY: 0 };
  let time = 0, last = 0, frame = 0;
  let open = still.matches ? 1 : 0, blinkAt = 1.3;
  let burst = 0, sealed = false;
  let pupil = 0.24, excited = 0, nextStream = 0;
  let onScreen = true, lost = false;

  function readColors() {
    const css = getComputedStyle(box);
    for (const [uniform, token] of [['uGreen', '--green'], ['uInk', '--text'], ['uSoft', '--text-muted'], ['uGlint', '--eye-glint'], ['uPupilInk', '--eye-pupil']]) {
      const hex = parseInt(css.getPropertyValue(token).trim().slice(1), 16);
      gl.uniform3f(uniforms[uniform], (hex >> 16) / 255, (hex >> 8 & 255) / 255, (hex & 255) / 255);
    }
  }

  function resize() {
    const ratio = Math.min(window.devicePixelRatio || 1, 2);
    const { clientWidth: w, clientHeight: h } = canvas;
    if (!w || !h) return;
    canvas.width = Math.round(w * ratio);
    canvas.height = Math.round(h * ratio);
    gl.viewport(0, 0, canvas.width, canvas.height);
    const area = canvas.getBoundingClientRect(), eye = box.getBoundingClientRect();
    const unit = Math.min(eye.height * 0.48, eye.width * 0.253); // px per 3D unit
    const x = eye.left - area.left + eye.width / 2, y = eye.top - area.top + eye.height / 2;
    gl.uniform2f(uniforms.uCenter, x / w * 2 - 1, 1 - y / h * 2);
    gl.uniform2f(uniforms.uUnit, unit * 2 / w, unit * 2 / h);
    gl.uniform1f(uniforms.uPoint, Math.max(7, unit * 0.124) * ratio);
    // Characters come out from behind the form: below on phones, else right.
    if (narrow.matches) gl.uniform2f(uniforms.uFrom, 0, -(eye.height / 2 + 50) / unit);
    else gl.uniform2f(uniforms.uFrom, (eye.width / 2 + 90) / unit, -0.3);
  }

  function draw() {
    gl.uniform1f(uniforms.uTime, time);
    gl.uniform1f(uniforms.uOpen, open);
    gl.uniform1f(uniforms.uBurst, burst);
    gl.uniform1f(uniforms.uPupil, pupil);
    gl.uniform2f(uniforms.uLook, look.x, look.y);
    const arrived = approach * approach * (3 - 2 * approach);
    const zoom = FAR ** (1 - arrived);
    gl.uniform1f(uniforms.uZoom, zoom);
    gl.uniform1f(uniforms.uShift, 0);
    // Fades in far away, and out as it grows past the edges.
    gl.uniform1f(uniforms.uFace, Math.min(1, approach * 8) * Math.max(0, Math.min(1, (0.6 - zoom) / 0.4)));
    // Far away the whole face is centred, close up the eye is.
    gl.uniform2f(uniforms.uOffset, -OTHER_EYE / 2 * 0.8 * FAR * (1 - arrived), 0.4 * FAR * (1 - arrived));
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.drawArrays(gl.POINTS, 0, approach < 1 ? total : eyeCount);
    if (approach < 1) {
      gl.uniform1f(uniforms.uShift, OTHER_EYE);
      gl.drawArrays(gl.POINTS, firstEyePart, eyeCount - firstEyePart);
    }
  }

  function blinkShape() {
    const t = (time - blinkAt) / 0.32;
    if (t > 1) {
      blinkAt = time + (Math.random() < 0.2 ? 0.1 : 2.5 + Math.random() * 4);
      return 1;
    }
    return t < 0 ? 1 : Math.abs(t * 2 - 1) ** 1.5;
  }

  function step(dt) {
    time += dt;
    approach = Math.min(1, approach + dt / APPROACH);
    const follow = 1 - Math.exp(-dt * 5);
    look.x += (look.toX - look.x) * follow;
    look.y += (look.toY - look.y) * follow;
    excited = Math.max(0, excited - dt * 0.8);
    pupil += (0.24 + excited * 0.12 - pupil) * follow;
    if (sealed) {
      // Shut first, then burst.
      open = Math.max(0, open - dt * 6);
      if (open === 0) burst = Math.min(1, burst + dt * 0.8);
    } else {
      burst = Math.max(0, burst - dt * 0.6);
      open = burst > 0.15 ? Math.min(open, 0.05) : Math.min(open + dt * 3, blinkShape());
    }
  }

  function loop(now) {
    step(Math.min((now - last) / 1000, 0.05));
    last = now;
    draw();
    frame = requestAnimationFrame(loop);
  }

  function update() {
    cancelAnimationFrame(frame);
    if (lost) return;
    if (still.matches) {
      burst = 0; open = 1; approach = 1; look.x = look.y = 0;
      draw();
    } else if (onScreen && !document.hidden) {
      last = performance.now();
      frame = requestAnimationFrame(loop);
    }
  }

  function feed() {
    if (still.matches || sealed) return;
    excited = Math.min(1, excited + 0.25);
    for (let i = 0; i < 10; i++) {
      births[nextStream] = time + Math.random() * 0.25;
      nextStream = (nextStream + 1) % STREAM_SIZE;
    }
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, births.subarray(0, STREAM_SIZE));
  }

  // ── Events ─────────────────────────────────────────────────────────────────
  window.addEventListener('pointermove', e => {
    const r = box.getBoundingClientRect();
    const clamp = n => Math.max(-1, Math.min(1, n));
    look.toX = clamp((e.clientX - r.left - r.width / 2) / (window.innerWidth * 0.5));
    look.toY = clamp((e.clientY - r.top - r.height / 2) / (window.innerHeight * 0.5));
  }, { passive: true });
  for (const id of ['secret-input', 'passphrase-input']) document.getElementById(id).addEventListener('input', feed);
  document.getElementById('gen-refresh').addEventListener('click', feed);
  document.getElementById('file-input').addEventListener('change', feed);

  // The result dialog being open is what "the link exists" means on this page.
  const result = document.getElementById('result');
  new MutationObserver(() => { sealed = !result.classList.contains('hidden'); })
    .observe(result, { attributes: true, attributeFilter: ['class'] });

  const recolor = () => { if (!lost) { readColors(); draw(); } };
  new MutationObserver(recolor).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', recolor);
  const resized = new ResizeObserver(() => { if (!lost) { resize(); draw(); } });
  resized.observe(canvas);
  resized.observe(box);
  new IntersectionObserver(([entry]) => { onScreen = entry.isIntersecting; update(); }).observe(canvas);
  document.addEventListener('visibilitychange', update);
  still.addEventListener('change', update);
  canvas.addEventListener('webglcontextlost', () => { lost = true; box.classList.add('eye-static'); update(); });

  readColors();
  resize();
  update();
})();
