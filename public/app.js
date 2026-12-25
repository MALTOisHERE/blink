// ── Homepage: create-secret page ─────────────────────────────────────────────
// Drives index.html's create flow end to end: client-side AES-256-GCM
// encryption and the K1/K2 key split, the password generator, file-secret
// drag/drop, and the result/rate-limit popups. Every option here (passphrase,
// multi-view, 7-day expiry, view notifications) is free for anyone. Nothing
// here ever sends plaintext or the full key to the server - see
// encryptSecret()/encryptFile() below for the split itself.
(() => {
  const MAX_SECRET_BYTES = 10 * 1024; // 10 KB

  // All modal overlays share one stacking context with the same z-index, so
  // whichever one is LAST in the DOM paints on top. Moving an overlay to the
  // end of <body> right before showing it guarantees it's the one the user
  // sees, even if another modal is already open underneath it.
  function openModal(overlay) {
    document.body.appendChild(overlay);
    overlay.classList.remove('hidden');
  }

  // ── First-visit intro video ─────────────────────────────────────────────────
  // Shown once per browser, like a quick ad for the product - autoplay-muted
  // since it's meant to be glanced at, not something blocking the page. The
  // "seen it" flag is set the moment it's shown, not on close, so it can
  // never come back just because someone navigated away without dismissing
  // it. The iframe's src is only ever set while the modal is open and cleared
  // on close, so closing it actually stops playback instead of just hiding it.
  const INTRO_VIDEO_SEEN_KEY = 'blinkIntroVideoSeen';
  const introVideoOverlay = document.getElementById('intro-video-overlay');
  const introVideoIframe  = document.getElementById('intro-video-iframe');
  function closeIntroVideo() {
    introVideoOverlay.classList.add('hidden');
    introVideoIframe.src = '';
  }
  document.getElementById('intro-video-close').addEventListener('click', closeIntroVideo);
  introVideoOverlay.addEventListener('click', e => { if (e.target === introVideoOverlay) closeIntroVideo(); });
  if (!localStorage.getItem(INTRO_VIDEO_SEEN_KEY)) {
    localStorage.setItem(INTRO_VIDEO_SEEN_KEY, '1');
    setTimeout(() => {
      introVideoIframe.src = 'https://www.youtube-nocookie.com/embed/ZAFwWRxTtjs?autoplay=1&mute=1';
      openModal(introVideoOverlay);
    }, 1200);
  }

  // ── Link pending guard ─────────────────────────────────────────────────────
  // True after a link is created, false once copied or result hidden voluntarily.
  let linkPending = false;

  function setLinkPending(val) {
    linkPending = val;
    if (val) {
      window.addEventListener('beforeunload', onBeforeUnload);
    } else {
      window.removeEventListener('beforeunload', onBeforeUnload);
    }
  }

  function onBeforeUnload(e) {
    e.preventDefault();
    e.returnValue = '';
  }

  // ── Tab switching ──────────────────────────────────────────────────────────
  const tabs = [...document.querySelectorAll('.tab')];
  tabs.forEach((tab, index) => {
    tab.addEventListener('click', async () => {
      const prevIndex = tabs.indexOf(document.querySelector('.tab.active'));
      if (index === prevIndex) return;

      if (linkPending) {
        const leave = await confirmDiscard(
          'You have a secure link ready to share. Switching tabs will discard it and you will need to create a new one.',
          'Discard and switch'
        );
        if (!leave) return;
      }

      const dir = index > prevIndex ? 'slide-in-right' : 'slide-in-left';

      tabs.forEach(t => { t.classList.remove('active'); });
      document.querySelectorAll('.tab-content').forEach(c => {
        c.classList.remove('active', 'slide-in-right', 'slide-in-left');
      });

      tab.classList.add('active');
      const content = document.getElementById(`tab-${tab.dataset.tab}`);
      content.classList.add('active');
      void content.offsetWidth; // force reflow so animation starts clean
      content.classList.add(dir);
      hideResult();
      setLinkPending(false);
    });
  });

  // ── Password generator ─────────────────────────────────────────────────────
  const CHARS = {
    upper:   'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower:   'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()_+-=[]{}|;:,.?',
  };

  function buildCharset() {
    let cs = '';
    if (document.getElementById('opt-upper').checked)   cs += CHARS.upper;
    if (document.getElementById('opt-lower').checked)   cs += CHARS.lower;
    if (document.getElementById('opt-numbers').checked) cs += CHARS.numbers;
    if (document.getElementById('opt-symbols').checked) cs += CHARS.symbols;
    return cs || CHARS.lower;
  }

  // Rejection-sampling to eliminate modulo bias
  function generatePassword(length, charset) {
    const csLen  = charset.length;
    const maxVal = 256 - (256 % csLen); // largest multiple of csLen that fits in a byte
    const result = [];
    while (result.length < length) {
      const buf = new Uint8Array(length * 3);
      crypto.getRandomValues(buf);
      for (let i = 0; i < buf.length && result.length < length; i++) {
        if (buf[i] < maxVal) result.push(charset[buf[i] % csLen]);
      }
    }
    return result.join('');
  }

  function calcStrength(pwd) {
    let score = 0;
    if (pwd.length >= 10) score++;
    if (pwd.length >= 16) score++;
    if (pwd.length >= 24) score++;
    if (/[A-Z]/.test(pwd)) score++;
    if (/[a-z]/.test(pwd)) score++;
    if (/[0-9]/.test(pwd)) score++;
    if (/[^A-Za-z0-9]/.test(pwd)) score++;
    if (score <= 2) return { label: 'Weak',       pct: '20%',  color: '#ef4444' };
    if (score <= 3) return { label: 'Fair',       pct: '45%',  color: '#F5A623' };
    if (score <= 4) return { label: 'Good',       pct: '68%',  color: '#61cf5a' };
    if (score <= 5) return { label: 'Strong',     pct: '85%',  color: '#61cf5a' };
    return               { label: 'Very Strong', pct: '100%', color: '#00D4AA' };
  }

  // quick: the change comes from dragging or ticking, so the effect stays short.
  function regenerate(quick = false) {
    const length  = parseInt(document.getElementById('length-slider').value, 10);
    const charset = buildCharset();
    const pwd     = generatePassword(length, charset);
    document.getElementById('gen-preview').value = pwd;
    document.getElementById('gen-full').textContent = pwd;
    const s    = calcStrength(pwd);
    const fill = document.getElementById('strength-fill');
    fill.style.width      = s.pct;
    fill.style.background = s.color;
    document.getElementById('strength-text').textContent = s.label;
    document.getElementById('strength-text').style.color = s.color;
    document.dispatchEvent(new CustomEvent('password-generated', { detail: { quick } }));
  }

  const slider = document.getElementById('length-slider');
  slider.addEventListener('input', () => {
    document.getElementById('length-val').textContent = slider.value;
    slider.style.setProperty('--fill', `${(slider.value - slider.min) / (slider.max - slider.min) * 100}%`);
    regenerate(true);
  });
  ['opt-upper', 'opt-lower', 'opt-numbers', 'opt-symbols'].forEach(id => {
    document.getElementById(id).addEventListener('change', () => regenerate(true));
  });
  document.getElementById('gen-refresh').addEventListener('click', () => regenerate());
  for (const id of ['gen-copy', 'gen-full-copy']) {
    const btn = document.getElementById(id);
    btn.addEventListener('click', () => {
      const val = document.getElementById('gen-preview').value;
      if (val) copyText(val, btn);
    });
  }

  // ── Password options modal ──────────────────────────────────────────────
  // Length/charset/strength controls live in a popup rather than inline, so
  // switching to this tab never changes the card's height (which otherwise
  // shifted the hero column next to it, since the two sit in a centered row).
  const genOptionsOverlay = document.getElementById('gen-options-overlay');
  function openGenOptions() {
    if (!document.getElementById('gen-preview').value) regenerate();
    openModal(genOptionsOverlay);
  }
  function closeGenOptions() { genOptionsOverlay.classList.add('hidden'); }
  document.getElementById('gen-options').addEventListener('click', openGenOptions);
  document.getElementById('gen-options-link').addEventListener('click', openGenOptions);
  document.getElementById('gen-options-close').addEventListener('click', closeGenOptions);
  genOptionsOverlay.addEventListener('click', e => { if (e.target === genOptionsOverlay) closeGenOptions(); });
  document.getElementById('btn-generate').addEventListener('click', () => regenerate());

  // ── Passphrase visibility toggle ────────────────────────────────────────────
  // Swaps the icon itself (not just aria attrs) so there's a visible cue that
  // the field is showing cleartext, not just masked dots.
  const EYE_ICON_OPEN = '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>';
  const EYE_ICON_OFF  = '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>';
  function setVisibilityToggleIcon(btn, show) {
    btn.querySelector('svg').innerHTML = show ? EYE_ICON_OFF : EYE_ICON_OPEN;
    btn.setAttribute('aria-pressed', String(show));
    btn.setAttribute('aria-label', show ? 'Hide passphrase' : 'Show passphrase');
  }

  const passphraseInput  = document.getElementById('passphrase-input');
  const passphraseToggle = document.getElementById('passphrase-toggle');
  passphraseToggle.addEventListener('click', () => {
    const show = passphraseInput.type === 'password';
    passphraseInput.type = show ? 'text' : 'password';
    setVisibilityToggleIcon(passphraseToggle, show);
  });

  // ── File tab ───────────────────────────────────────────────────────────────
  // UX nudge, not a real security boundary - a file is just encrypted bytes
  // to Blink either way, and renaming the extension would bypass this
  // trivially. Blocking these up front just stops someone from accidentally
  // sharing an executable through a tool built for passwords/notes.
  const BLOCKED_EXTENSIONS = new Set([
    'exe', 'bat', 'cmd', 'com', 'msi', 'msp', 'msc', 'scr', 'pif', 'lnk',
    'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'jse', 'wsf', 'wsh', 'hta',
    'sh', 'bash', 'zsh', 'fish', 'csh', 'ksh',
    'reg', 'inf', 'cpl', 'dll', 'so', 'dylib',
    'jar', 'apk', 'ipa', 'dmg', 'pkg', 'deb', 'rpm',
  ]);
  // Mirrors server.js's MAX_FILE_CT_LEN - this is just an early, friendlier
  // rejection before spending time encrypting; the server re-checks the
  // real ciphertext size regardless and is the actual limit.
  const MAX_FILE_BYTES = 5 * 1024 * 1024;

  let _selectedFile = null;

  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function setSelectedFile(file) {
    _selectedFile = file;
    const inner = document.getElementById('file-drop-inner');
    const info  = document.getElementById('file-selected-info');
    if (file) {
      document.getElementById('file-selected-name').textContent = file.name;
      document.getElementById('file-selected-size').textContent = formatBytes(file.size);
      inner.classList.add('hidden');
      info.classList.remove('hidden');
    } else {
      inner.classList.remove('hidden');
      info.classList.add('hidden');
    }
  }

  const dropZone  = document.getElementById('file-drop-zone');
  const fileInput = document.getElementById('file-input');

  document.getElementById('btn-file-pick').addEventListener('click', () => fileInput.click());
  document.getElementById('btn-file-clear').addEventListener('click', () => {
    setSelectedFile(null);
    fileInput.value = '';
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files[0]) setSelectedFile(fileInput.files[0]);
  });

  dropZone.addEventListener('dragover', e => {
    e.preventDefault();
    dropZone.classList.add('drag-over');
  });
  dropZone.addEventListener('dragleave', e => {
    if (!dropZone.contains(e.relatedTarget)) dropZone.classList.remove('drag-over');
  });
  dropZone.addEventListener('drop', e => {
    e.preventDefault();
    dropZone.classList.remove('drag-over');
    const file = e.dataTransfer.files[0];
    if (file) setSelectedFile(file);
  });

  // ── Byte counter ───────────────────────────────────────────────────────────
  const secretInput  = document.getElementById('secret-input');
  const byteCounter  = document.getElementById('byte-counter');
  const MAX_BYTES    = 10 * 1024;
  secretInput.addEventListener('input', () => {
    const bytes = new TextEncoder().encode(secretInput.value).length;
    byteCounter.textContent = `${(bytes / 1024).toFixed(1)} / 10 KB`;
    byteCounter.classList.toggle('byte-counter-warn',   bytes > MAX_BYTES * 0.8);
    byteCounter.classList.toggle('byte-counter-danger', bytes >= MAX_BYTES);
  });

  // ── Crypto ─────────────────────────────────────────────────────────────────

  // Loop-based base64 — avoids stack overflow from spread on large arrays
  function toB64(arr) {
    let str = '';
    for (let i = 0; i < arr.length; i++) str += String.fromCharCode(arr[i]);
    return btoa(str);
  }

  // SHA-256(K1), sent to the server at creation so it can later verify a
  // reveal request holds the real K1 without ever seeing K1 itself (a hash
  // can't be reversed back into it) — see server.js's hashK1()/unmaskK2()
  // for the full reasoning. The server only ever gets this one-way hash,
  // never K1, at creation or at reveal.
  async function hashK1(k1) {
    const digest = await crypto.subtle.digest('SHA-256', k1);
    return toB64(new Uint8Array(digest));
  }

  async function encryptSecret(text) {
    const encoded = new TextEncoder().encode(text);
    if (encoded.length > MAX_SECRET_BYTES) {
      throw new RangeError('Secret is too large. Maximum size is 10 KB.');
    }
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
    );
    const iv           = crypto.getRandomValues(new Uint8Array(12));
    const ciphertextBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);
    const rawKey        = new Uint8Array(await crypto.subtle.exportKey('raw', key));

    // Split key: K = K1 XOR K2. K1 goes in URL fragment, K2 goes to server.
    // Neither half alone can decrypt — server must participate in every reveal.
    const k1 = crypto.getRandomValues(new Uint8Array(32));
    const k2 = new Uint8Array(32);
    for (let i = 0; i < 32; i++) k2[i] = rawKey[i] ^ k1[i];

    return {
      ciphertext: toB64(new Uint8Array(ciphertextBuf)),
      iv:         toB64(iv),
      k1:         toB64(k1),
      k2:         toB64(k2),
      k1Hash:     await hashK1(k1),
    };
  }

  async function encryptFile(file) {
    const encoded = new Uint8Array(await file.arrayBuffer());
    const key = await crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
    );
    const iv           = crypto.getRandomValues(new Uint8Array(12));
    const ciphertextBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);
    const rawKey        = new Uint8Array(await crypto.subtle.exportKey('raw', key));
    const k1 = crypto.getRandomValues(new Uint8Array(32));
    const k2 = new Uint8Array(32);
    for (let i = 0; i < 32; i++) k2[i] = rawKey[i] ^ k1[i];
    return {
      ciphertext: toB64(new Uint8Array(ciphertextBuf)),
      iv:         toB64(iv),
      k1:         toB64(k1),
      k2:         toB64(k2),
      k1Hash:     await hashK1(k1),
    };
  }

  // ── Create link ────────────────────────────────────────────────────────────
  const btnCreate = document.getElementById('btn-create');
  const BTN_HTML  = `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg> Encrypt &amp; Create Link`;

  // ── Email confirmation modal ───────────────────────────────────────────────
  function confirmEmail(email) {
    return new Promise(resolve => {
      document.getElementById('modal-email').textContent = email;
      const overlay = document.getElementById('email-confirm-overlay');
      openModal(overlay);
      const confirmBtn = document.getElementById('modal-confirm');
      const cancelBtn  = document.getElementById('modal-cancel');
      function close(result) {
        overlay.classList.add('hidden');
        confirmBtn.replaceWith(confirmBtn.cloneNode(true));
        cancelBtn.replaceWith(cancelBtn.cloneNode(true));
        resolve(result);
      }
      document.getElementById('modal-confirm').addEventListener('click', () => close(true));
      document.getElementById('modal-cancel').addEventListener('click',  () => close(false));
      overlay.addEventListener('click', e => { if (e.target === overlay) close(false); }, { once: true });
    });
  }

  function confirmDiscard(body, discardLabel, title = 'Your link will be lost', safeLabel = 'Copy link first') {
    return new Promise(resolve => {
      document.getElementById('tab-warn-title').textContent = title;
      document.getElementById('tab-warn-body').textContent = body;
      document.getElementById('tab-warn-leave-label').textContent = discardLabel;
      document.getElementById('tab-warn-stay-label').textContent = safeLabel;
      const overlay = document.getElementById('tab-warn-overlay');
      openModal(overlay);
      function close(result) {
        overlay.classList.add('hidden');
        document.getElementById('tab-warn-leave').replaceWith(document.getElementById('tab-warn-leave').cloneNode(true));
        document.getElementById('tab-warn-stay').replaceWith(document.getElementById('tab-warn-stay').cloneNode(true));
        resolve(result);
      }
      document.getElementById('tab-warn-leave').addEventListener('click', () => close(true));
      document.getElementById('tab-warn-stay').addEventListener('click',  () => close(false));
      overlay.addEventListener('click', e => { if (e.target === overlay) close(false); }, { once: true });
    });
  }

  // ── Rate limit modal ─────────────────────────────────────────────────────
  // A 429 is rare enough, and important enough to actually read (when the
  // daily cap resets), that it deserves a popup instead of a toast that
  // auto-dismisses after 5 seconds.
  const limitOverlay = document.getElementById('limit-overlay');
  function showLimitModal(msg) {
    document.getElementById('limit-modal-body').textContent = msg;
    openModal(limitOverlay);
  }
  document.getElementById('limit-modal-close').addEventListener('click', () => limitOverlay.classList.add('hidden'));
  limitOverlay.addEventListener('click', e => { if (e.target === limitOverlay) limitOverlay.classList.add('hidden'); });

  // ── QR code modal ──────────────────────────────────────────────────────
  const qrOverlay = document.getElementById('qr-overlay');
  function showQrModal(link) {
    const wrap = document.getElementById('qr-code-wrap');
    wrap.innerHTML = '';
    const qr = qrcode(0, 'M');
    qr.addData(link);
    qr.make();
    wrap.innerHTML = qr.createSvgTag({ cellSize: 6, margin: 2 });
    openModal(qrOverlay);
  }
  document.getElementById('btn-show-qr').addEventListener('click', () => {
    const link = document.getElementById('link-output').value;
    if (link) showQrModal(link);
  });
  document.getElementById('qr-modal-close').addEventListener('click', () => qrOverlay.classList.add('hidden'));
  qrOverlay.addEventListener('click', e => { if (e.target === qrOverlay) qrOverlay.classList.add('hidden'); });

  // ── Result modal (secure link ready) ────────────────────────────────────
  // Shown as a popup instead of growing inline in the card, so creating a
  // link never changes the card's height (which would shift the hero column
  // next to it on the homepage).
  const resultOverlay = document.getElementById('result');
  async function closeResult() {
    if (linkPending) {
      const discard = await confirmDiscard(
        'You have a secure link ready to share. Closing this without copying it means you will need to create a new one.',
        'Close without copying'
      );
      if (!discard) return;
      setLinkPending(false);
    }
    hideResult();
  }
  document.getElementById('result-close').addEventListener('click', closeResult);
  resultOverlay.addEventListener('click', e => { if (e.target === resultOverlay) closeResult(); });

  btnCreate.addEventListener('click', async () => {
    if (linkPending) {
      const discard = await confirmDiscard(
        'You already have a link ready to share. Creating a new one will discard it permanently.',
        'Discard and create new'
      );
      if (!discard) return;
      setLinkPending(false);
      hideResult();
    }

    const activeTab = document.querySelector('.tab.active').dataset.tab;
    let secret = '';
    let fileToEncrypt = null;

    if (activeTab === 'file') {
      if (!_selectedFile) {
        showError('Please select or drop a file first.');
        return;
      }
      const ext = _selectedFile.name.includes('.') ? _selectedFile.name.split('.').pop().toLowerCase() : '';
      if (BLOCKED_EXTENSIONS.has(ext)) {
        showError(`.${ext} files are not allowed for security reasons.`);
        return;
      }
      if (_selectedFile.size > MAX_FILE_BYTES) {
        showError('File is too large. Maximum size is 5 MB.');
        return;
      }
      fileToEncrypt = _selectedFile;
    } else {
      secret = activeTab === 'enter'
        ? document.getElementById('secret-input').value
        : document.getElementById('gen-preview').value.trim();
      if (!secret) {
        showError(activeTab === 'enter'
          ? 'Please enter a secret before creating a link.'
          : 'Click Generate first to create a password.');
        return;
      }
    }

    const recipientEmail = document.getElementById('recipient-email').value.trim();
    if (recipientEmail) {
      const confirmed = await confirmEmail(recipientEmail);
      if (!confirmed) return;
    }

    hideError();
    btnCreate.disabled = true;
    btnCreate.textContent = 'Encrypting…';

    try {
      const { ciphertext, iv, k1, k2, k1Hash } = fileToEncrypt
        ? await encryptFile(fileToEncrypt)
        : await encryptSecret(secret);

      const expiresIn = parseInt(document.querySelector('input[name="expiry"]:checked').value, 10);

      const payload = { ciphertext, iv, k2, k1Hash, expiresIn };
      if (recipientEmail) payload.recipientEmail = recipientEmail;
      if (fileToEncrypt) {
        payload.isFile   = true;
        payload.filename = fileToEncrypt.name;
        payload.mimetype = fileToEncrypt.type || 'application/octet-stream';
      }

      const viewsCount = parseInt(document.querySelector('input[name="views"]:checked')?.value || '1', 10);
      if (viewsCount > 1) payload.views = viewsCount;
      const passphrase = document.getElementById('passphrase-input')?.value || '';
      if (passphrase) {
        if (passphrase.length < 4 || passphrase.length > 128) {
          showError('Passphrase must be between 4 and 128 characters.');
          return;
        }
        payload.passphrase = passphrase;
      }
      const notifyEmail = document.getElementById('notify-email')?.value.trim() || '';
      if (notifyEmail) payload.notifyEmail = notifyEmail;

      const res = await fetch('/api/secret', {
        method:  'POST',
        headers: { 'Content-Type': 'application/json', 'X-Blink-Client': 'web' },
        body:    JSON.stringify(payload),
      });

      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        const message = data.error || (res.status === 429
          ? 'Too many requests. Please wait a moment and try again.'
          : 'Something went wrong. Please try again.');
        if (res.status === 429) {
          showLimitModal(message);
        } else {
          showError(message);
        }
        return;
      }

      const { id } = await res.json();

      const viewUrl = `${window.location.origin}/view/${id}#${encodeURIComponent(k1)}`;
      document.getElementById('link-output').value = viewUrl;
      openModal(resultOverlay);
      setLinkPending(true);

      const expiryLabel = expiresIn === 168 ? '7 days' : expiresIn === 1 ? '1 hour' : `${expiresIn} hours`;
      const viewsLabel = viewsCount === 1 ? 'View once only' : `Can be viewed ${viewsCount} times`;
      document.querySelector('.warn-box span').textContent = `${viewsLabel} · Expires after ${expiryLabel} if unopened · Never stored in plaintext`;

      if (!fileToEncrypt) {
        document.getElementById('secret-input').value = '';
        document.getElementById('gen-preview').value  = '';
      }
      document.getElementById('recipient-email').value = '';
      const passEl = document.getElementById('passphrase-input');
      if (passEl) passEl.value = '';
      const notifyEl = document.getElementById('notify-email');
      if (notifyEl) notifyEl.value = '';

    } catch (err) {
      if (err instanceof RangeError) {
        showError(err.message);
      } else {
        showError('Failed to create link. Please try again.');
      }
    } finally {
      btnCreate.disabled = false;
      btnCreate.innerHTML = BTN_HTML;
    }
  });

  // ── Copy link ──────────────────────────────────────────────────────────────
  document.getElementById('link-copy').addEventListener('click', () => {
    const val = document.getElementById('link-output').value;
    copyText(val, document.getElementById('link-copy'), document.querySelector('#link-copy span'));
    setLinkPending(false);
  });

  // ── Helpers ────────────────────────────────────────────────────────────────
  const TOAST_HTML = `
    <div class="toast-icon"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><line x1="12" y1="6" x2="12" y2="13"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg></div>
    <span></span>
    <button class="toast-close" type="button" aria-label="Dismiss"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/></svg></button>`;

  let _toast = null;
  let _toastTimer = null;

  function showError(msg) {
    if (_toast) { _toast.remove(); clearTimeout(_toastTimer); }
    _toast = document.createElement('div');
    _toast.className = 'toast toast-error';
    _toast.setAttribute('role', 'alert');
    _toast.innerHTML = TOAST_HTML;
    _toast.querySelector('span').textContent = msg;
    _toast.querySelector('.toast-close').addEventListener('click', hideError);
    document.body.appendChild(_toast);
    void _toast.offsetWidth;
    _toast.classList.add('toast-show');
    _toastTimer = setTimeout(hideError, 6000);
  }

  function hideError() {
    if (!_toast) return;
    clearTimeout(_toastTimer);
    _toast.classList.remove('toast-show');
    const el = _toast;
    _toast = null;
    setTimeout(() => el.remove(), 350);
  }

  function hideResult() {
    document.getElementById('result').classList.add('hidden');
  }

  function copyText(text, btn, labelEl) {
    navigator.clipboard.writeText(text).then(() => {
      btn.classList.add('copied');
      const orig = labelEl ? labelEl.textContent : '';
      if (labelEl) labelEl.textContent = 'Copied!';
      setTimeout(() => {
        btn.classList.remove('copied');
        if (labelEl) labelEl.textContent = orig;
      }, 2000);
    }).catch(() => {
      // Clipboard API unavailable (requires HTTPS or localhost)
      showError('Copy failed. Please select and copy the link manually.');
    });
  }

  // ── Secrets count ──────────────────────────────────────────────────────────
  fetch('/api/stats')
    .then(r => r.json())
    .then(({ secretsCreated }) => {
      if (secretsCreated > 0) {
        document.getElementById('stat-card').classList.remove('hidden');
        const el = document.getElementById('secrets-count');
        const duration = 1200;
        const start = performance.now();
        const from = Math.max(0, secretsCreated - Math.min(secretsCreated, 80));
        const step = ts => {
          const p = Math.min((ts - start) / duration, 1);
          const ease = 1 - (1 - p) ** 3;
          el.textContent = Math.round(from + (secretsCreated - from) * ease).toLocaleString();
          if (p < 1) requestAnimationFrame(step);
        };
        requestAnimationFrame(step);
      }
    })
    .catch(() => {});

})();
