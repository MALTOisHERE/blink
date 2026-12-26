// ── Number of secrets created ────────────────────────────────────────────────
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
