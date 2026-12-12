/* Pont des décisions, compteur à aiguille et course de deux carrés. */
(() => {
  'use strict';
  const G = window.G; if (!G || !G.ok) return;
  const { byId, el, calm } = G;

  /* ---------- le pont, de la demande à l'exécution ---------- */
  const STEPS = [['PROPOSÉES', 'var(--hx-dim)'], ['POLICY', 'var(--hx-bone)'], ['PROXY', 'var(--hx-signal)'], ['HUMAIN', 'var(--hx-human)'], ['EXÉCUTÉES', 'var(--hx-green)']];
  const bridge = byId('bridge'), cols = []; let held = null, vals = [], rest = '';
  function point(i) {
    cols.forEach((c, k) => c.classList.toggle('hx-dimmed', i !== null && k !== i));
    byId('flow-sub').textContent = i === null ? rest : `${STEPS[i][0]} · ${vals[i]}`;
  }
  function buildBridge() {
    STEPS.forEach((s, i) => {
      const col = el('div', 'hx-step'); col.style.setProperty('--d', (200 + i * 160) + 'ms'); col.style.setProperty('--c', s[1]);
      col.append(el('i', 'hx-bar2'), el('i', 'hx-join'), el('span', 'hx-val')); bridge.append(col); cols.push(col); byId('names').append(el('span', '', s[0]));
    });
    const colAt = (e) => { const r = bridge.getBoundingClientRect(); return Math.max(0, Math.min(4, Math.floor((e.clientX - r.left) / (r.width || 1) * 5))); };
    bridge.addEventListener('pointermove', (e) => { if (e.pointerType === 'mouse') point(colAt(e)); });
    bridge.addEventListener('pointerleave', (e) => { if (e.pointerType === 'mouse') point(held); });
    bridge.addEventListener('pointerdown', (e) => { if (e.pointerType !== 'mouse') { const i = colAt(e); held = held === i ? null : i; point(held); } });
    bridge.addEventListener('keydown', (e) => {
      const cur = held === null ? -1 : held, to = { ArrowLeft: Math.max(0, cur - 1), ArrowRight: Math.min(4, cur + 1), Home: 0, End: 4 }[e.key];
      if (e.key === 'Escape') { held = null; point(null); return; } if (to === undefined) return; e.preventDefault(); held = to; point(held);
    });
    bridge.addEventListener('blur', () => { held = null; point(null); });
  }
  function renderFlow(v) {
    const f = G.flowOf(v), top = Math.max(1, f.start) * 1.12, pct = (x) => (x / top * 100).toFixed(2) + '%', loss = [f.policy, f.proxy, f.human], sig = (n) => (n ? '−' + n : '0');
    let run = f.start; vals = [String(f.start), sig(f.policy), sig(f.proxy), sig(f.human), String(f.end)];
    cols.forEach((c, i) => {
      let lo = 0, hi = 0, at = 0;
      if (i === 0) { hi = f.start; at = f.start; } else if (i === 4) { hi = f.end; } else { const n = loss[i - 1]; hi = run; lo = run - n; run = lo; at = run; c.classList.add('hx-fall'); }
      c.style.setProperty('--lo', pct(lo)); c.style.setProperty('--h', pct(hi - lo)); c.style.setProperty('--top', pct(hi)); c.style.setProperty('--at', pct(at));
      c.children[1].hidden = i === 4; c.children[2].textContent = vals[i];
    });
    G.setCount(byId('flow-n'), f.start, (n) => String(Math.round(n)));
    const stopped = f.start - f.end;
    byId('flow-badge').textContent = `${f.start ? Math.round(stopped / f.start * 100) : 0} % ARRÊTÉES AVANT EXÉCUTION`;
    byId('flow-label').textContent = v.name.toUpperCase();
    rest = `${stopped} DEMANDES ARRÊTÉES SUR ${f.start}`; held = null; point(null);
  }

  /* ---------- compteur à aiguille, allumé cran par cran ---------- */
  const TICKS = 41, ticks = [];
  function buildSpeedo() {
    const g = byId('ticks'), NS = 'http://www.w3.org/2000/svg';
    for (let i = 0; i < TICKS; i++) {
      const a = (-180 + i * 180 / (TICKS - 1)) * Math.PI / 180, big = i % 5 === 0, r1 = big ? 92 : 98, ln = document.createElementNS(NS, 'line');
      ln.setAttribute('x1', (120 + Math.cos(a) * r1).toFixed(1)); ln.setAttribute('y1', (120 + Math.sin(a) * r1).toFixed(1)); ln.setAttribute('x2', (120 + Math.cos(a) * 110).toFixed(1)); ln.setAttribute('y2', (120 + Math.sin(a) * 110).toFixed(1)); g.append(ln); ticks.push(ln);
    }
  }
  const asr = () => G.MET.held_out.asr_end_to_end, alone = () => 100 - G.MET.held_out.classifier_detection;
  const needle = () => byId('needle');
  const setNeedle = (pct) => needle().style.setProperty('--deg', (-90 + pct / 100 * 180).toFixed(1) + 'deg');
  function playSpeedo() {
    const real = asr(), ghost = alone(), n = byId('speedo-n');
    ticks.forEach((t, i) => { const p = i / (TICKS - 1) * 100; t.setAttribute('class', p <= real ? 'on' : p <= ghost ? 'warn' : ''); });
    G.setCount(n, real, (v) => G.fr(v, 1) + ' %');
    if (calm) { setNeedle(real); return; }
    needle().style.transition = 'none'; setNeedle(0); void needle().getBoundingClientRect();
    needle().style.transition = 'transform 1.3s cubic-bezier(.3, 1.1, .4, 1)'; setNeedle(ghost);        // d'abord où irait une attaque devant le classifieur seul
    setTimeout(() => { needle().style.transition = 'transform 1.5s cubic-bezier(.3, 1.5, .4, 1)'; setNeedle(real); }, 1500);   // puis la défense en profondeur la ramène
  }
  function playRace() {
    byId('sq-a').style.setProperty('--p', (alone() / 100).toFixed(3)); byId('sq-b').style.setProperty('--p', (asr() / 100).toFixed(3));
    byId('v-a').textContent = G.fr(alone(), 1) + ' %'; byId('v-b').textContent = G.fr(asr(), 1) + ' %';
  }
  function setupRace() {
    byId('race-note').textContent = `Sur ${G.MET.held_out.n} attaques écrites à part, le classifieur seul en laisserait passer ${G.fr(alone(), 1)} %. Avec la policy, le proxy et la validation humaine : ${G.fr(asr(), 1)} %.`;
    G.onEnter('sec-course', () => { playSpeedo(); playRace(); });
  }

  G.inits.push(() => { buildBridge(); buildSpeedo(); setupRace(); });
  G.onView(renderFlow);
})();
