(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  // Copyright year, derived at runtime.
  const y = $('#year'); if (y) y.textContent = new Date().getFullYear();

  // Theme toggle (remembered when storage is available).
  const root = document.documentElement;
  try { const t = localStorage.getItem('nq-theme'); if (t) root.dataset.theme = t;
        else if (matchMedia('(prefers-color-scheme: light)').matches) root.dataset.theme = 'light'; } catch (e) {}
  $('#theme-toggle')?.addEventListener('click', () => {
    const next = root.dataset.theme === 'light' ? 'dark' : 'light';
    root.dataset.theme = next;
    try { localStorage.setItem('nq-theme', next); } catch (e) {}
  });

  // Pointer-follow light on glass surfaces.
  document.addEventListener('pointermove', (e) => {
    const el = e.target.closest?.('.glass'); if (!el) return;
    const r = el.getBoundingClientRect();
    el.style.setProperty('--mx', (e.clientX - r.left) + 'px');
    el.style.setProperty('--my', (e.clientY - r.top) + 'px');
  }, { passive: true });

  // Scroll reveal.
  const targets = $$('.card, .mini, .stats > div, .section-head, .open, .shot, .faq details');
  targets.forEach((el, i) => { el.classList.add('reveal'); el.style.transitionDelay = (i % 4) * 70 + 'ms'; });
  if ('IntersectionObserver' in window) {
    const io = new IntersectionObserver((es) => es.forEach((e) => {
      if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
    }), { threshold: .12 });
    targets.forEach((el) => io.observe(el));
  } else targets.forEach((el) => el.classList.add('in'));

  // Copy buttons.
  $$('.copy').forEach((b) => b.addEventListener('click', async () => {
    const el = $(b.dataset.copy); if (!el) return;
    try { await navigator.clipboard.writeText(el.textContent.replace(/\s+#.*$/, '')); b.textContent = 'Copied'; setTimeout(() => (b.textContent = 'Copy'), 1500); } catch (e) {}
  }));

  // Live GitHub star counts, cached for 30 minutes; silently skipped on failure.
  $$('[data-repo]').forEach(async (card) => {
    const repo = card.dataset.repo, key = 'nq-gh-' + repo, out = $('.stars b', card);
    try {
      const c = JSON.parse(sessionStorage.getItem(key) || 'null');
      if (c && Date.now() - c.t < 1.8e6) { out.textContent = c.s; return; }
    } catch (e) {}
    try {
      const r = await fetch('https://api.github.com/repos/' + repo);
      if (!r.ok) return;
      const j = await r.json();
      out.textContent = j.stargazers_count;
      try { sessionStorage.setItem(key, JSON.stringify({ t: Date.now(), s: j.stargazers_count })); } catch (e) {}
    } catch (e) {}
  });
})();
