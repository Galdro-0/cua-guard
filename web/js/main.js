/* Navigation, ticker, marquee, rejeu et démarrage. */
(() => {
  'use strict';
  const G = window.G; if (!G) return;
  const { byId, el, calm } = G;
  if (!G.ok) { byId('err').hidden = false; byId('hash').textContent = 'indisponible'; return; }

  // Chaque bouton ouvre sa propre page : une seule section visible, pas de défilement vers le bas.
  const NAV = [['ENSEMBLE', 'ensemble'], ['LIVE', 'live'], ['FLUX', 'flux'], ['COUCHES', 'couches'], ['ATLAS', 'atlas'], ['INTRUSIONS', 'intrusions'], ['JOURNAL', 'journal'], ['CORPUS', 'corpus']];
  const PAGES = NAV.map((n) => n[1]);
  function showPage(id, push) {
    if (!PAGES.includes(id)) id = 'ensemble';
    G.S.page = id;
    G.$$('[data-page]').forEach((e) => {
      const on = e.dataset.page === id; e.hidden = !on;
      if (on) { e.classList.toggle('hx-pagein', false); void e.offsetWidth; if (!G.calm) e.classList.toggle('hx-pagein', true); }
    });
    G.$$('.hx-nav button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.t === id)));
    window.scrollTo(0, 0); G.writeHash(push);
    window.dispatchEvent(new Event('resize'));   // canvas et grilles se remesurent quand leur page apparaît
  }
  G.showPage = showPage;

  function buildNav() {
    const nav = G.$('.hx-nav');
    NAV.forEach(([label, id]) => { const b = el('button', '', label); b.type = 'button'; b.dataset.t = id; b.setAttribute('aria-pressed', 'false'); nav.append(b); });
    nav.addEventListener('click', (e) => { const b = e.target.closest('button'); if (b && b.dataset.t !== G.S.page) showPage(b.dataset.t, true); });
    window.addEventListener('hashchange', () => showPage(new URLSearchParams(location.hash.slice(1)).get('p') || 'ensemble', false));
    byId('b-journal').addEventListener('click', () => showPage('journal', true)); byId('b-atlas').addEventListener('click', () => showPage('atlas', true));
  }
  function buildSeg() {
    const seg = byId('seg');
    G.VIEWS.forEach((v) => { const b = el('button', '', v.short); b.type = 'button'; b.dataset.id = v.id; b.title = v.name; b.setAttribute('aria-label', v.name); b.setAttribute('aria-pressed', String(v === G.S.view)); seg.append(b); });
    seg.addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) G.setView(G.VIEWS.find((v) => v.id === b.dataset.id)); });
  }

  /* ticker du journal d'audit, avec ses triangles dessinés */
  function buildTicker() {
    const track = byId('ticker-track'), items = [];
    G.RUN.scenarios.forEach((sc, i) => sc.steps.forEach((st) => (st.audit || []).forEach((a) => {
      const bad = a.verdict === 'deny' || a.allowed === false || (a.level && a.level !== 'clean');
      const cls = bad ? 't-bad' : a.verdict === 'confirm' ? 't-human' : a.layer === 'proxy' ? 't-sig' : 't-ok';
      const what = a.layer === 'inspect' ? `${a.level} score ${a.score}` : a.layer === 'proxy' ? `${a.allowed ? 'autorisé' : 'coupé'} ${a.host || ''}` : `${a.verdict} ${a.rule}`;
      items.push({ cls, tri: bad ? 'dn' : '', s: `S${i + 1}`, layer: a.layer, what, hash: String(a.hash).slice(0, 8) });
    })));
    for (let k = 0; k < 2; k++) items.forEach((it) => {
      const s = el('span'), w = el('span', it.cls); w.append(el('i', 'tri ' + it.tri), document.createTextNode(it.what));
      s.append(el('b', '', `${it.s} ${it.layer}`), document.createTextNode(' '), w, document.createTextNode(' #' + it.hash)); track.append(s);
    });
  }
  function buildMarquee() {
    const m = byId('marquee');
    for (let k = 0; k < 6; k++) ['LE MODÈLE PROPOSE', 'LA POLICY DISPOSE'].forEach((t) => m.append(el('span', '', t)));
  }

  function replay() {
    if (calm) { G.setView(G.S.view); return; }
    G.root.classList.add('hx-fold'); G.cards.forEach((c) => c.classList.remove('hx-seen')); G.seen.clear(); G.resetCounts();
    G.hero.replay();
    setTimeout(() => { G.root.classList.remove('hx-fold'); G.cards.forEach((c, i) => setTimeout(() => G.enter(c), i * 120)); }, 650);
  }

  function boot() {
    G.inits.forEach((fn) => fn());
    buildNav(); buildSeg(); buildTicker(); buildMarquee();
    byId('replay').addEventListener('click', replay);
    const hp = new URLSearchParams(location.hash.slice(1)), want = hp.get('v');
    G.setView(G.VIEWS.find((v) => v.id === want) || G.VIEWS[0]);
    showPage(hp.get('p') || 'ensemble', false);
    G.observeCards();
    const hn = byId('hash'), v = G.S.view;
    // la tête de chaîne se décode, comme le titre
    G.onView((x) => { if (x.sc) { G.decode(hn, x.sc.audit_head.slice(0, 32).toUpperCase(), 700); } else hn.textContent = `CORPUS DE ${G.ROWS.length} SCÉNARIOS`; byId('chain-ok').hidden = !(x.sc && x.sc.audit_chain_ok); });
    v.sc ? G.decode(hn, v.sc.audit_head.slice(0, 32).toUpperCase(), 900) : (hn.textContent = `CORPUS DE ${G.ROWS.length} SCÉNARIOS`); byId('chain-ok').hidden = !(v.sc && v.sc.audit_chain_ok);
    byId('foot-r').textContent = `DONNÉES RÉELLES DU JOURNAL, CORPUS DE ${G.ROWS.length} SCÉNARIOS SYNTHÉTIQUES`;
  }
  boot();
})();
