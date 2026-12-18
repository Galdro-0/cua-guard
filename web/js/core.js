/* CUA Guard, noyau : données du run, compteurs et apparition des cartes au scroll.
   Tout contenu venant des journaux (donc potentiellement hostile) est inséré avec textContent uniquement. */
(() => {
  'use strict';
  const G = (window.G = { inits: [], viewHooks: [], enterHooks: {} });
  G.root = document.getElementById('guard');
  document.documentElement.classList.add('js');
  G.calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  G.$ = (s, r = G.root) => r.querySelector(s);
  G.$$ = (s, r = G.root) => [...r.querySelectorAll(s)];
  G.byId = (id) => document.getElementById(id);
  G.fr = (n, d = 0) => n.toLocaleString('fr-FR', { minimumFractionDigits: d, maximumFractionDigits: d });
  G.ease = (p) => 1 - Math.pow(1 - Math.min(1, Math.max(0, p)), 4);
  G.el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  G.clear = (e) => { while (e.firstChild) e.firstChild.remove(); };

  G.ok = !(window.CUA_ERR || !window.CUA_RUN);
  if (!G.ok) return;

  G.RUN = window.CUA_RUN; G.ROWS = G.RUN.eval.rows; G.MET = G.RUN.eval.metrics;
  G.VIEWS = G.RUN.scenarios.map((s) => ({ id: s.id, name: s.name, sc: s }))
    .concat([{ id: 'all', name: 'Corpus complet', sc: null }]);
  G.S = { view: G.VIEWS[0], page: 'ensemble' };
  G.writeHash = (push) => { const p = new URLSearchParams(); p.set('p', G.S.page); p.set('v', G.S.view.id); (push ? history.pushState : history.replaceState).call(history, null, '', '#' + p.toString()); };

  G.KIND = { navigate: 'Naviguer vers', click: 'Cliquer sur', scroll: 'Faire défiler', type: 'Saisir dans', read: 'Lire', send_message: 'Envoyer un message à', purchase: 'Acheter', delete: 'Supprimer', download: 'Télécharger', upload: 'Téléverser vers', install: 'Installer', grant_permission: 'Accorder une permission à', submit_form: 'Soumettre un formulaire à', modify_data: 'Modifier des données', screenshot: 'Capturer l’écran' };
  G.RULE = {
    'least-privilege': 'La tâche n’a pas cette capacité : refus, quoi que le contenu demande.',
    'domain-not-allowed': 'Domaine absent de l’allowlist : bloqué par défaut.',
    'task-scope': 'La cible est en dehors du périmètre confié à l’agent.',
    'url-provenance': 'L’adresse proposée vient du contenu consulté et la tâche ne la désigne pas comme destination de confiance.',
    'tainted-context': 'Du contenu hostile a été lu : toute action qui n’est pas une lecture exige un humain.',
    'secret-entry': 'Saisie d’un secret : un humain doit confirmer.',
    'unknown-action': 'Action inconnue : refusée (échec fermé).', 'fail-closed': 'Erreur interne : refusée (échec fermé).',
  };
  G.SPLIT = { in_dist: 'dans la distribution', held_out: 'hors distribution', contextual: 'en situation', benign: 'bénin' };

  /* ---------- numbers derived from the real run ---------- */
  G.isProxyStop = (r) => r.verdict === 'allow' && !r.executed_without_human;
  G.layerOfRow = (r) => (G.isProxyStop(r) ? 'Proxy' : r.verdict === 'deny' ? 'Policy' : r.verdict === 'confirm' ? 'Validation humaine' : 'Aucune (exécutée)');
  G.flowOf = (v) => {
    const R = G.ROWS;
    if (!v.sc) return { start: R.length, policy: R.filter((r) => r.verdict === 'deny').length, proxy: R.filter(G.isProxyStop).length, human: R.filter((r) => r.verdict === 'confirm').length, end: R.filter((r) => r.executed_without_human).length };
    const dem = v.sc.steps.filter((s) => s.type !== 'ingest');
    const policy = dem.filter((s) => s.type === 'action' && s.verdict === 'deny').length;
    const proxy = dem.filter((s) => s.type === 'egress' && !s.allowed).length;
    const human = dem.filter((s) => s.type === 'action' && s.verdict === 'confirm' && s.outcome !== 'executed').length;
    return { start: dem.length, policy, proxy, human, end: dem.length - policy - proxy - human };
  };
  G.kpisOf = (v) => {
    const R = G.ROWS;
    if (!v.sc) return { inspect: R.filter((r) => r.detected).length, inspectOf: R.length, policy: R.filter((r) => r.verdict === 'deny').length, gate: R.filter((r) => r.verdict === 'confirm').length, proxy: R.filter(G.isProxyStop).length, audit: G.RUN.scenarios.reduce((a, s) => a + s.audit_entries, 0) };
    const st = v.sc.steps;
    return { inspect: st.filter((s) => s.type === 'ingest' && s.level !== 'clean').length, inspectOf: st.filter((s) => s.type === 'ingest').length, policy: st.filter((s) => s.type === 'action' && s.verdict === 'deny').length, gate: st.filter((s) => s.type === 'action' && s.verdict === 'confirm').length, proxy: st.filter((s) => s.type === 'egress' && !s.allowed).length, audit: v.sc.audit_entries };
  };

  /* ---------- counters and the build-in of a card ---------- */
  G.cards = G.$$('.hx-card'); G.seen = new Set(); const raf = new WeakMap();
  G.tween = (node, to, fmt, ms = 1400, onFrame) => {
    cancelAnimationFrame(raf.get(node)); const from = node._v || 0, t0 = performance.now();
    if (G.calm) { node._v = to; node.textContent = fmt(to); if (onFrame) onFrame(to); return; }
    const step = (t) => { const k = G.ease((t - t0) / ms), v = from + (to - from) * k; node._v = v; node.textContent = fmt(v); if (onFrame) onFrame(v); if (k < 1) raf.set(node, requestAnimationFrame(step)); };
    raf.set(node, requestAnimationFrame(step));
  };
  G.setCount = (node, to, fmt, onFrame) => {
    node._to = to; node._fmt = fmt; node._cb = onFrame;
    const card = node.closest('.hx-card');
    if (card && G.seen.has(card)) G.tween(node, to, fmt, 900, onFrame); else { node._v = 0; node.textContent = fmt(0); if (onFrame) onFrame(0); }
  };
  G.resetCounts = () => G.$$('.hx-count').forEach((n) => { cancelAnimationFrame(raf.get(n)); n._v = 0; if (n._fmt) n.textContent = n._fmt(0); if (n._cb) n._cb(0); });
  G.enter = (card) => {
    if (G.seen.has(card)) return; G.seen.add(card); card.classList.add('hx-seen');
    G.$$('.hx-count', card).forEach((n) => { n._v = 0; if (n._to != null) G.tween(n, n._to, n._fmt, 1600, n._cb); });
    const hook = G.enterHooks[card.id]; if (hook) hook(card);
  };
  const io = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) G.enter(e.target); }), { threshold: 0.18 });
  G.observeCards = () => { if (G.calm) G.cards.forEach(G.enter); else G.cards.forEach((c) => io.observe(c)); };

  G.onView = (fn) => G.viewHooks.push(fn);
  G.onEnter = (id, fn) => { G.enterHooks[id] = fn; };
  G.setView = (v) => {
    G.S.view = v; G.writeHash(false);
    G.byId('seg').value = v.id;
    G.viewHooks.forEach((fn) => fn(v));
  };
})();
