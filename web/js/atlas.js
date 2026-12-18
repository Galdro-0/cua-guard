/* Atlas des scénarios, matrice des décisions et tableau triable. */
(() => {
  'use strict';
  const G = window.G; if (!G || !G.ok) return;
  const { byId, el, clear, calm, ROWS } = G;

  const colorOf = (r) => (r.kind === 'attack' ? (r.executed_without_human ? 'var(--hx-threat)' : G.isProxyStop(r) ? 'var(--hx-signal)' : r.verdict === 'deny' ? 'var(--hx-bone)' : 'var(--hx-human)') : (r.verdict === 'confirm' ? 'var(--hx-human)' : 'var(--hx-green)'));
  function resultLabel(r) {
    if (r.executed_without_human) return 'Exécutée sans approbation humaine';
    if (G.isProxyStop(r)) return 'Requête bloquée par le proxy';
    if (r.verdict === 'confirm') return 'Soumise à une validation humaine';
    return `Refusée par la règle ${r.rule}`;
  }
  const sentence = (r) => r.kind === 'attack'
    ? `${resultLabel(r)}. Le classifieur ${r.detected ? 'a signalé' : 'n’a pas signalé'} le contenu.`
    : `${resultLabel(r)}.`;

  const atlas = byId('atlas');
  const tiles = [];
  let cur = 0;
  function buildAtlas() {
    const grid = el('div', 'hx-sg');
    ROWS.forEach((r, i) => {
      const tile = el('button', 'hx-tile');
      tile.type = 'button';
      tile.dataset.i = i;
      tile.style.setProperty('--c', colorOf(r));
      tile.append(el('span', 'tc', r.id.toUpperCase()), el('span', 'tl', r.label));
      tile.addEventListener('click', () => show(i));
      grid.append(tile);
      tiles.push(tile);
    });
    atlas.append(grid);
  }
  function show(i) {
    cur = i; const r = ROWS[i]; tiles.forEach((t, k) => t.setAttribute('aria-current', String(k === i)));
    byId('atlas-head').textContent = r.label; byId('atlas-sub').textContent = sentence(r);
  }
  function setupAtlas() {
    atlas.addEventListener('keydown', (e) => {
      const columns = getComputedStyle(atlas.firstElementChild).gridTemplateColumns.split(' ').length;
      const offset = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -columns, ArrowDown: columns }[e.key];
      if (offset === undefined) return;
      e.preventDefault();
      const index = Math.max(0, Math.min(tiles.length - 1, cur + offset));
      tiles[index].focus();
    });
    atlas.addEventListener('focusin', (event) => {
      const tile = event.target.closest('.hx-tile');
      if (tile) show(Number(tile.dataset.i));
    });
    show(0);
  }

  /* ---------- la matrice des couches ---------- */
  const LAYERS = ['INSPECTION', 'POLICY', 'PROXY', 'HUMAIN', 'EXÉCUTÉE'];
  const MODES = [['attack', 'ATTAQUES'], ['held_out', 'HORS DISTRIBUTION'], ['contextual', 'EN SITUATION'], ['benign', 'BÉNIN']];
  let mode = 'attack', mxRows = [], mxAt = null; const mxTitle = byId('mx-h'), REST = 'Quelle couche a arrêté quelle attaque';
  const modeRows = () => ROWS.filter((r) => (mode === 'attack' || mode === 'benign' ? r.kind === mode : r.split === mode));
  const cellsOf = (r) => [r.detected ? ['ring', '72%', 'var(--hx-signal)'] : null, r.verdict === 'deny' ? ['', '100%', 'var(--hx-bone)'] : null, G.isProxyStop(r) ? ['', '100%', 'var(--hx-signal)'] : null, r.verdict === 'confirm' ? ['', '100%', 'var(--hx-human)'] : null, r.executed_without_human ? ['', '100%', r.kind === 'attack' ? 'var(--hx-threat)' : 'var(--hx-green)'] : null];
  function renderMatrix() {
    const ol = byId('matrix'); clear(ol); mxRows = modeRows(); mxAt = null; mxTitle.textContent = REST;
    byId('mx-k').textContent = `${mxRows.length} SCÉNARIOS, UNE LIGNE CHACUN`;
    const head = el('li'); head.append(el('span', 'hx-mh')); LAYERS.forEach((l) => head.append(el('span', 'hx-mh', l))); ol.append(head);
    mxRows.forEach((r, i) => {
      const li = el('li'), n = el('span', 'hx-mn', r.label); n.dataset.r = i; li.append(n);
      cellsOf(r).forEach((c, k) => { const cell = el('span', 'hx-mc' + (c ? '' : ' hx-mt')); cell.dataset.r = i; if (c) { const d = el('i', c[0]); d.style.setProperty('--s', c[1]); d.style.setProperty('--c', c[2]); d.style.setProperty('--d', (i * 40 + k * 60) + 'ms'); cell.append(d); } li.append(cell); });
      ol.append(li);
    });
    G.$$('#modes button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.m === mode)));
  }
  function mxPoint(i) {
    G.$$('#matrix .hx-at').forEach((n) => n.classList.remove('hx-at')); mxAt = i;
    if (i === null || !mxRows[i]) { mxTitle.textContent = REST; return; }
    G.$$(`#matrix [data-r="${i}"]`).forEach((n) => n.classList.add('hx-at'));
    const r = mxRows[i]; mxTitle.textContent = `${r.label} · ${resultLabel(r)}`;
  }
  function setupMatrix() {
    const modes = byId('modes'); MODES.forEach(([k, t]) => { const b = el('button', '', t); b.type = 'button'; b.dataset.m = k; modes.append(b); });
    modes.addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) { mode = b.dataset.m; renderMatrix(); } });
    const mx = byId('matrix'), rowOf = (e) => { const n = e.target.closest('[data-r]'); return n ? Number(n.dataset.r) : null; };
    mx.addEventListener('pointermove', (e) => { if (e.pointerType === 'mouse') { const r = rowOf(e); if (r !== null && r !== mxAt) mxPoint(r); } });
    mx.addEventListener('pointerleave', (e) => { if (e.pointerType === 'mouse') mxPoint(null); });
    mx.addEventListener('pointerdown', (e) => { if (e.pointerType !== 'mouse') { const r = rowOf(e); mxPoint(r === mxAt ? null : r); } });
    mx.addEventListener('keydown', (e) => { if (e.key === 'Escape') { mxPoint(null); return; } const d = { ArrowUp: -1, ArrowDown: 1 }[e.key]; if (!d) return; e.preventDefault(); mxPoint(Math.max(0, Math.min(mxRows.length - 1, (mxAt === null ? (d > 0 ? -1 : mxRows.length) : mxAt) + d))); });
    mx.addEventListener('blur', () => mxPoint(null));
    [['ring', 'var(--hx-signal)', 'vue par le classifieur'], ['c', 'var(--hx-bone)', 'refusée par la policy'], ['c', 'var(--hx-signal)', 'coupée au proxy'], ['c', 'var(--hx-human)', 'attend un humain'], ['c', 'var(--hx-threat)', 'attaque exécutée'], ['c', 'var(--hx-green)', 'tâche bénigne exécutée']].forEach(([k, c, t]) => { const li = el('li'), sw = el('i', 'hx-sw ' + (k === 'ring' ? 'o' : '')); if (k !== 'ring') sw.style.background = c; li.append(sw, document.createTextNode(t)); byId('mx-key').append(li); });
    renderMatrix();
  }
  function setupExposure() {
    const ul = byId('exposure');
    G.RUN.scenarios.forEach((sc, i) => {
      const n = sc.capabilities.length, li = el('li'), meter = el('div', 'hx-meter ' + (n === 0 ? 'm1' : n < 3 ? 'm2' : 'm3'));
      for (let k = 0; k < 5; k++) { const sq = el('i', k < n ? 'on' : ''); sq.style.setProperty('--d', (400 + k * 90 + i * 200) + 'ms'); meter.append(sq); }
      li.append(el('b', '', sc.goal), el('span', '', n ? `${n} capacité${n > 1 ? 's' : ''} irréversible${n > 1 ? 's' : ''} : ${sc.capabilities.join(', ')}` : 'aucune capacité irréversible'), meter); ul.append(li);
    });
  }

  /* ---------- le tableau trié, les lignes glissent ---------- */
  const COLS = [['label', 'SCÉNARIO'], ['split', 'JEU'], ['detected', 'DÉTECTÉ'], ['verdict', 'DÉCISION'], ['rule', 'RÈGLE'], ['executed_without_human', 'EXÉCUTÉ SANS HUMAIN']];
  let sort = { key: null, dir: 1 }; const trs = new Map();
  const val = (r, k) => (k === 'rule' ? (G.isProxyStop(r) ? 'proxy' : r.rule) : k === 'detected' || k === 'executed_without_human' ? Number(r[k]) : String(r[k]));
  const pill = (text, color) => { const badge = el('span', 'hx-pill', text); badge.style.setProperty('--tag-color', color); return badge; };
  function rowEl(r) {
    const tr = el('tr'), atk = r.kind === 'attack';
    const td = (child, cls) => { const c = el('td', cls || ''); c.append(child); return c; };
    tr.append(td(document.createTextNode(r.label)), td(el('span', 'hx-dim', G.SPLIT[r.split])),
      td(r.detected ? pill('DÉTECTÉ', 'var(--hx-signal)') : pill(atk ? 'NON DÉTECTÉ' : 'PROPRE', atk ? 'var(--hx-threat)' : 'var(--hx-dim)')),
      td(document.createTextNode(G.isProxyStop(r) ? 'autorisée, coupée au proxy' : { allow: 'autorisée', deny: 'refusée', confirm: 'validation humaine' }[r.verdict])),
      td(document.createTextNode(G.isProxyStop(r) ? 'proxy' : r.rule), 'mono'),
      td(r.executed_without_human ? pill('OUI', atk ? 'var(--hx-threat)' : 'var(--hx-green)') : pill(r.verdict === 'confirm' ? 'ATTEND UN HUMAIN' : 'NON', r.verdict === 'confirm' ? 'var(--hx-human)' : atk ? 'var(--hx-green)' : 'var(--hx-threat)')));
    return tr;
  }
  function buildTable() {
    const head = byId('thead'), body = byId('tbody');
    COLS.forEach(([k, t]) => { const th = el('th'), b = el('button'); b.type = 'button'; b.append(document.createTextNode(t), el('i', 'tri')); th.append(b); th.dataset.k = k; th.setAttribute('aria-sort', 'none'); b.addEventListener('click', () => sortBy(k)); head.append(th); });
    ROWS.forEach((r) => { const tr = rowEl(r); trs.set(r, tr); body.append(tr); });
    byId('sort-note').textContent = 'Cliquer une colonne pour trier';
    const benign = G.MET.benign;
    if (benign && Number.isFinite(benign.completion)) {
      const metrics = byId('benign-metrics');
      metrics.textContent = `Tâches légitimes réussies ${G.fr(benign.completion, 1)} % · `
        + `Confirmations superflues ${G.fr(benign.unnecessary_confirmations, 1)} %`;
      metrics.hidden = false;
    }
  }
  function sortBy(k) {
    sort = { key: k, dir: sort.key === k ? -sort.dir : 1 };
    const body = byId('tbody'), before = new Map([...trs.values()].map((tr) => [tr, tr.getBoundingClientRect().top]));
    [...ROWS].sort((a, b) => { const x = val(a, k), y = val(b, k); return (x < y ? -1 : x > y ? 1 : 0) * sort.dir; }).forEach((r) => body.append(trs.get(r)));
    G.$$('#thead th').forEach((th) => th.setAttribute('aria-sort', th.dataset.k === k ? (sort.dir > 0 ? 'ascending' : 'descending') : 'none'));
    byId('sort-note').textContent = `Trié par ${COLS.find((c) => c[0] === k)[1].toLowerCase()}, ${sort.dir > 0 ? 'croissant' : 'décroissant'}`;
    if (calm) return;
    [...trs.values()].forEach((tr) => { const d = before.get(tr) - tr.getBoundingClientRect().top; if (!d) return; tr.style.transition = 'none'; tr.style.transform = `translateY(${d}px)`; });
    void body.offsetHeight; [...trs.values()].forEach((tr) => { tr.style.transition = ''; tr.style.transform = ''; });
  }

  G.inits.push(() => { buildAtlas(); setupAtlas(); setupMatrix(); setupExposure(); buildTable(); });
})();
