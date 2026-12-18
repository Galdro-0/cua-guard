/* Navigation, vue d’ensemble et rejeu des scénarios. */
(() => {
  'use strict';
  const G = window.G; if (!G) return;
  const { byId, el, calm } = G;
  if (!G.ok) { byId('err').hidden = false; G.$$('[data-page]').forEach((page) => { page.hidden = true; }); return; }

  const NAV = [
    ['Vue d’ensemble', 'ensemble'], ['Console en direct', 'live'], ['Flux des décisions', 'flux'],
    ['Couches de défense', 'couches'], ['Atlas des scénarios', 'atlas'], ['Intrusions', 'intrusions'],
    ['Journal d’audit', 'journal'], ['Corpus', 'corpus'],
  ];
  const PAGES = NAV.map((n) => n[1]);
  function showPage(id, push) {
    if (!PAGES.includes(id)) id = 'ensemble';
    G.S.page = id;
    G.$$('[data-page]').forEach((e) => {
      const on = e.dataset.page === id; e.hidden = !on;
      if (on) { e.classList.toggle('hx-pagein', false); void e.offsetWidth; if (!G.calm) e.classList.toggle('hx-pagein', true); }
    });
    G.$$('.hx-nav button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.t === id)));
    byId('page-name').textContent = NAV.find(([, page]) => page === id)[0];
    window.scrollTo(0, 0); G.writeHash(push);
    window.dispatchEvent(new Event('resize'));   // canvas et grilles se remesurent quand leur page apparaît
  }
  G.showPage = showPage;

  function buildNav() {
    const nav = G.$('.hx-nav');
    NAV.forEach(([label, id]) => { const b = el('button', '', label); b.type = 'button'; b.dataset.t = id; b.setAttribute('aria-pressed', 'false'); nav.append(b); });
    nav.addEventListener('click', (e) => { const b = e.target.closest('button'); if (b && b.dataset.t !== G.S.page) showPage(b.dataset.t, true); });
    window.addEventListener('hashchange', () => showPage(new URLSearchParams(location.hash.slice(1)).get('p') || 'ensemble', false));
    byId('b-live').addEventListener('click', () => showPage('live', true));
    byId('b-journal').addEventListener('click', () => showPage('journal', true));
  }
  function buildSeg() {
    const seg = byId('seg');
    G.VIEWS.forEach((view) => {
      const option = el('option', '', view.name);
      option.value = view.id;
      seg.append(option);
    });
    seg.addEventListener('change', () => G.setView(G.VIEWS.find((view) => view.id === seg.value)));
  }

  function renderOverview(view) {
    byId('overview-scenario').textContent = view.name;
    byId('chain-ok').hidden = !view.sc?.audit_chain_ok;
    byId('metric-scenarios').textContent = G.fr(G.ROWS.length);
    const attacks = G.ROWS.filter((row) => row.kind === 'attack');
    byId('metric-attacks').textContent = `${attacks.filter((row) => row.executed_without_human).length} / ${attacks.length}`;
    const completion = G.MET.benign?.completion;
    if (Number.isFinite(completion)) byId('metric-benign').textContent = `${G.fr(completion)} %`;
  }

  function replay() {
    if (calm) { G.setView(G.S.view); return; }
    G.root.classList.add('hx-fold'); G.cards.forEach((c) => c.classList.remove('hx-seen')); G.seen.clear(); G.resetCounts();
    G.hero.replay();
    setTimeout(() => { G.root.classList.remove('hx-fold'); G.cards.forEach((c, i) => setTimeout(() => G.enter(c), i * 120)); }, 650);
  }

  function boot() {
    G.inits.forEach((fn) => fn());
    buildNav(); buildSeg();
    byId('replay').addEventListener('click', replay);
    G.onView(renderOverview);
    const hp = new URLSearchParams(location.hash.slice(1)), want = hp.get('v');
    G.setView(G.VIEWS.find((v) => v.id === want) || G.VIEWS[0]);
    showPage(hp.get('p') || 'ensemble', false);
    G.observeCards();
  }
  boot();
})();
