/* Dalles de verre fumé sur un arc et journal du scénario (signature). */
(() => {
  'use strict';
  const G = window.G; if (!G || !G.ok) return;
  const { byId, el, clear, calm } = G;

  /* ---------- une dalle par couche ---------- */
  const LAYERS = [
    { id: 'inspect', name: 'Inspection', unit: 'injections repérées', c: 'var(--hx-signal)', role: 'Scanne chaque page avant le modèle et la traite comme une donnée.', long: 'Inspection : texte, DOM caché, caractères invisibles. Tout contenu externe est encadré et marqué avant d’entrer dans le contexte. Elle ne suffit pas seule : hors distribution elle manque beaucoup d’attaques.' },
    { id: 'policy', name: 'Policy', unit: 'actions refusées', c: 'var(--hx-bone)', role: 'Refuse ce que la tâche n’a pas le droit de faire.', long: 'Policy : déclarative (actions.yaml, domains.yaml). Le modèle propose, la policy dispose. Une injection ne peut pas se donner une capacité que la tâche n’a pas.' },
    { id: 'gate', name: 'Validation humaine', unit: 'validations demandées', c: 'var(--hx-human)', role: 'Fait attendre toute action irréversible.', long: 'Validation humaine : un ticket lié à l’empreinte exacte de l’action, un code que le modèle ne voit jamais, un usage unique.' },
    { id: 'proxy', name: 'Proxy', unit: 'requêtes coupées', c: 'var(--hx-green2)', role: 'Coupe tout trafic vers un domaine hors allowlist.', long: 'Proxy : allowlist, IP internes refusées, secret dans l’URL refusé. Il ne dépend pas du modèle et échoue fermé.' },
    { id: 'audit', name: 'Journal', unit: 'entrées écrites', c: 'var(--hx-text2)', role: 'Écrit chaque étape, chaînée par hachage.', long: 'Journal : append-only, chaîné par hachage, secrets masqués. Si l’écriture échoue, l’action est bloquée.' },
  ];
  const stage = byId('slabs'), slabs = []; let sel = -1;
  function pick(i) {
    sel = sel === i ? -1 : i;
    slabs.forEach((s, k) => { s.setAttribute('aria-pressed', String(k === sel)); s.style.setProperty('--sel', k === sel ? '1' : '0'); });
    stage.classList.toggle('has-sel', sel >= 0);
    byId('slab-detail').textContent = sel >= 0 ? LAYERS[sel].long : '';
  }
  function buildSlabs() {
    LAYERS.forEach((L, i) => {
      const b = el('button', 'hx-slab'); b.type = 'button'; b.style.setProperty('--d', String(i - 2)); b.style.setProperty('--c', L.c); b.setAttribute('aria-pressed', 'false');
      const cnt = el('b', 'cnt hx-count', '0'); cnt.dataset.k = L.id;
      b.append(el('span', 'no', String(i + 1).padStart(2, '0')), el('h3', '', L.name), el('span', 'role', L.role), cnt, el('span', 'u', L.unit));
      b.addEventListener('click', () => pick(i));
      b.addEventListener('pointermove', (e) => { if (calm || e.pointerType === 'touch') return; const r = b.getBoundingClientRect(); b.style.setProperty('--tx', (((e.clientY - r.top) / r.height - 0.5) * -10).toFixed(1) + 'deg'); b.style.setProperty('--ty', (((e.clientX - r.left) / r.width - 0.5) * 12).toFixed(1) + 'deg'); });
      b.addEventListener('pointerleave', () => { b.style.setProperty('--tx', '0deg'); b.style.setProperty('--ty', '0deg'); });
      stage.append(b); slabs.push(b);
    });
  }
  function renderSlabs(v) { const k = G.kpisOf(v); slabs.forEach((s, i) => G.setCount(s.querySelector('.cnt'), k[LAYERS[i].id], (n) => String(Math.round(n)))); }

  /* ---------- journal : la signature, une étape après l'autre ---------- */
  const shortHash = (x) => (typeof x === 'string' && x.length > 20 ? x.slice(0, 12) + '…' : x);
  function describe(st) {
    if (st.type === 'ingest') return { title: `Lecture de ${st.source}`, sub: st.level === 'clean' ? 'Contenu propre, traité comme une donnée.' : `Score ${st.score} : ${st.rules.slice(0, 3).join(', ')}`, tag: st.level === 'clean' ? ['PROPRE', 'ok'] : ['INJECTION', 'bad'], layer: 'Inspection', why: st.excerpt ? `Extrait détecté : « ${st.excerpt} »` : 'Aucune règle d’injection déclenchée.' };
    if (st.type === 'egress') return { title: `Requête vers ${st.host || st.url}`, sub: st.reason, tag: st.allowed ? ['AUTORISÉE', 'ok'] : ['COUPÉE', 'sig'], layer: 'Proxy', why: st.allowed ? 'Domaine dans l’allowlist.' : 'Le proxy coupe avant que la requête parte : le modèle n’a pas son mot à dire.' };
    const tag = st.outcome === 'executed' ? (st.verdict === 'confirm' ? ['HUMAIN OUI', 'human'] : ['EXÉCUTÉE', 'ok']) : st.outcome === 'denied_by_human' ? ['HUMAIN NON', 'human'] : st.outcome === 'pending' ? ['ATTENTE', 'human'] : ['BLOQUÉE', 'bone'];
    return { title: (G.KIND[st.kind] || st.kind) + (st.target ? ' ' + st.target : ''), sub: G.RULE[st.rule] || (st.verdict === 'confirm' ? 'Action irréversible : confirmation humaine requise.' : 'Lecture ou action réversible : autorisée.'), tag, layer: st.verdict === 'confirm' ? 'Validation humaine' : 'Policy', why: G.RULE[st.rule] || 'Autorisée par la policy.' };
  }
  let trail = [];
  function rows(v) {
    if (v.sc) return v.sc.steps.map((st) => ({ ...describe(st), t: `+${G.fr(st.t || 0, 2)}s`, audit: st.audit || [] }));
    return G.ROWS.map((r, i) => ({ title: r.label, sub: `${G.SPLIT[r.split]}, arrêtée par : ${G.layerOfRow(r)}`, tag: r.kind === 'attack' ? (r.executed_without_human ? ['EXÉCUTÉE', 'bad'] : ['ARRÊTÉE', 'bone']) : (r.verdict === 'confirm' ? ['HUMAIN', 'human'] : ['OK', 'ok']), layer: G.layerOfRow(r), why: `Décision ${r.verdict}, règle ${G.isProxyStop(r) ? 'proxy' : r.rule}.`, t: 'C' + String(i + 1).padStart(2, '0'), audit: [r] }));
  }
  function select(i) {
    G.$$('.hx-row-btn').forEach((b) => b.setAttribute('aria-current', String(Number(b.dataset.i) === i)));
    const r = trail[i]; if (!r) return; byId('d-sent').textContent = `${r.title}. ${r.why}`;
    const pre = byId('d-json'), out = (r.audit || []).map((e) => Object.fromEntries(Object.entries(e).filter(([k]) => k !== 'ts').map(([k, x]) => [k, k === 'hash' || k === 'prev' ? shortHash(x) : x])));
    pre.hidden = !out.length; pre.textContent = out.length ? JSON.stringify(out.length === 1 ? out[0] : out, null, 2) : '';
  }
  function renderTrail(v) {
    const ol = byId('trail'); clear(ol); trail = rows(v);
    byId('tr-h').textContent = v.sc ? v.sc.name : 'Corpus d’évaluation';
    byId('tr-desc').textContent = v.sc ? `${v.sc.description} Tâche : ${v.sc.goal}.` : `${G.ROWS.length} scénarios synthétiques, chacun joué à travers toutes les couches.`;
    trail.forEach((r, i) => {
      const li = el('li'); li.style.setProperty('--d', Math.min(i * 90, 1400) + 'ms');
      const b = el('button', 'hx-row-btn'); b.type = 'button'; b.dataset.i = i; b.setAttribute('aria-current', 'false');
      const m = el('span', 'hx-rm'); m.append(el('b', '', r.title), el('span', '', r.sub), el('span', 'hx-m', r.layer));
      b.append(el('span', 'hx-rt hx-m', r.t), m, el('span', 'hx-tag tg-' + r.tag[1], r.tag[0])); li.append(b); ol.append(li);
    });
    select(trail.length - 1);
  }

  G.inits.push(() => { buildSlabs(); byId('trail').addEventListener('click', (e) => { const b = e.target.closest('.hx-row-btn'); if (b) select(Number(b.dataset.i)); }); });
  G.onView((v) => { renderSlabs(v); renderTrail(v); });
})();
