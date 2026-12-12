/* Héros : titre qui se décode et globe des destinations (canvas 2D). */
(() => {
  'use strict';
  const G = window.G; if (!G || !G.ok) return;
  const { byId, el, clear, calm } = G;

  /* ---------- le titre se décode lettre à lettre ---------- */
  const caret = byId('caret'), lines = [byId('t1'), byId('t2')].map((n) => {
    const text = n.childNodes[0].textContent; n.childNodes[0].remove();
    const letters = [...text].map((ch) => { const s = el('i', 'ch'); s.dataset.c = ch === ' ' ? ' ' : ch; s.textContent = s.dataset.c; if (n.contains(caret)) n.insertBefore(s, caret); else n.append(s); return s; });
    return { n, letters, text };
  });
  const all = lines.flatMap((l) => l.letters);
  const subs = [byId('hero-s1'), byId('hero-s2')].map((n) => ({ n, text: n.textContent }));
  const loadN = byId('load-n'), loadBar = byId('load-bar');
  let t0 = 0, loopId = 0, blink = null, hovered = new Map();
  const END = 250 + 70 * (all.length - 1) + 750;

  function frame(now) {
    const t = now - t0; let done = true;
    all.forEach((s, i) => {
      const start = 250 + 70 * i;
      if (t < start) { s.style.opacity = '0'; done = false; return; }
      s.style.opacity = '1';
      if (t < start + 750) { done = false; if (!s._n || now - s._n > 50) { s.textContent = G.glyph(); s._n = now; } s.classList.add('run'); }
      else if (!hovered.has(s)) { s.textContent = s.dataset.c; s.classList.remove('run'); }
    });
    subs.forEach((o, j) => {
      const st = 700 + 140 * j, k = Math.min(1, Math.max(0, (t - st) / 900));
      if (t < st) { o.n.style.visibility = 'hidden'; done = false; return; }
      o.n.style.visibility = 'visible';
      if (k < 1) { done = false; if (!o._n || now - o._n > 40) { const real = Math.floor(o.text.length * k); o.n.textContent = o.text.slice(0, real) + [...o.text.slice(real)].map((c) => (c === ' ' ? ' ' : G.glyph())).join(''); o._n = now; } } else o.n.textContent = o.text;
    });
    const share = Math.min(1, Math.max(0, (t - 250) / (END - 250)));
    loadN.textContent = String(Math.round(share * 100)).padStart(3, '0'); loadBar.style.setProperty('--p', share.toFixed(3));
    loopId = 0;
    if (!done || share < 1 || hovered.size) loopId = requestAnimationFrame(frame); else startBlink();
  }
  function startBlink() { if (blink || calm) return; blink = caret.animate([{ opacity: 1 }, { opacity: 1, offset: 0.5 }, { opacity: 0, offset: 0.5001 }, { opacity: 0 }], { duration: 900, iterations: Infinity }); }
  function settle() { all.forEach((s) => { s.style.opacity = '1'; s.textContent = s.dataset.c; s.classList.remove('run'); }); subs.forEach((o) => { o.n.style.visibility = 'visible'; o.n.textContent = o.text; }); loadN.textContent = '100'; loadBar.style.setProperty('--p', '1'); }
  function playTitle() {
    if (calm) { settle(); return; }
    if (blink) { blink.cancel(); blink = null; } cancelAnimationFrame(loopId); t0 = performance.now(); loopId = requestAnimationFrame(frame);
  }
  // a line under the pointer scrambles again, letter after letter (35 ms apart, 380 ms each)
  lines.forEach((l) => l.n.addEventListener('pointerenter', (e) => {
    if (calm || e.pointerType === 'touch') return;
    l.letters.forEach((s, i) => { if (s._busy) return; s._busy = true; setTimeout(() => { hovered.set(s, 1); s.classList.add('run'); const t1 = performance.now(); const tick = (n) => { if (n - t1 < 380) { if (!s._h || n - s._h > 50) { s.textContent = G.glyph(); s._h = n; } requestAnimationFrame(tick); } else { s.textContent = s.dataset.c; s.classList.remove('run'); hovered.delete(s); s._busy = false; if (!loopId) loopId = requestAnimationFrame(frame); } }; requestAnimationFrame(tick); }, i * 35); });
    if (!loopId) loopId = requestAnimationFrame(frame);
  }));

  /* ---------- le globe ---------- */
  const cv = byId('globe'), ctx = cv.getContext('2d');
  const COL = { dot: [46, 190, 100], line: [31, 179, 89], band: [128, 255, 153], city: [204, 255, 217], bad: [255, 77, 106], text: [170, 199, 180] };
  const N = 950, pts = new Float32Array(N * 3);
  for (let i = 0; i < N; i++) { const y = 1 - (i / (N - 1)) * 2, r = Math.sqrt(1 - y * y), a = i * 2.399963; pts[i * 3] = Math.cos(a) * r; pts[i * 3 + 1] = y; pts[i * 3 + 2] = Math.sin(a) * r; }
  const hashOf = (s) => { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; };
  const toVec = (lat, lon) => { const la = lat * Math.PI / 180, lo = lon * Math.PI / 180; return [Math.cos(la) * Math.sin(lo), Math.sin(la), Math.cos(la) * Math.cos(lo)]; };
  const ORIGIN = toVec(28, -62);
  let dests = [], W = 0, H = 0, yaw = 0, pitch = -0.28, tyaw = 0, tpitch = 0, mode = 'arcs', run = false, vis = true, gid = 0, last = 0, clock = 0, drag = null;

  function hostOf(u) { try { return new URL(u.includes('://') ? u : 'https://' + u).hostname || u; } catch { return u; } }
  function destsOf(v) {
    const list = [], push = (host, ok, why) => { if (host && !list.some((d) => d.host === host && d.ok === ok)) list.push({ host, ok, why }); };
    (v.sc ? [v.sc] : G.RUN.scenarios).forEach((sc) => sc.steps.forEach((st) => {
      if (st.type === 'egress') push(st.host || hostOf(st.url), st.allowed, st.reason);
      else if (st.type === 'action' && st.target && /^https?:/.test(st.target)) push(hostOf(st.target), st.verdict !== 'deny', st.rule);
    }));
    return list.slice(0, 14).map((d) => { const h = hashOf(d.host); return { ...d, v: toVec(-52 + (h % 1000) / 1000 * 110, -180 + ((h >> 10) % 1000) / 1000 * 360), off: (h % 97) / 97 * 2.2 }; });
  }
  function renderHud() {
    const bad = dests.filter((d) => !d.ok).length, share = dests.length ? bad / dests.length : 0;
    G.setCount(byId('hud-n'), dests.length, (v) => String(Math.round(v)));
    byId('hud-share').textContent = G.fr(share * 100) + ' % COUPÉES';
    byId('hud-bar').parentNode.style.setProperty('--p', share.toFixed(2)); byId('hud-bar').style.setProperty('--p', share.toFixed(2));
    const ul = byId('hud-list'); clear(ul);
    if (!dests.length) { const li = el('li'); li.append(el('i'), el('span', '', 'aucune destination demandée'), el('b', '', '')); ul.append(li); }
    dests.slice(0, 6).forEach((d) => { const li = el('li'), i = el('i'); li.style.setProperty('--c', d.ok ? 'var(--hx-green)' : 'var(--hx-threat)'); li.append(i, el('span', '', d.host), el('b', '', d.ok ? 'OK' : 'COUPÉ')); ul.append(li); });
  }

  function size() { const r = cv.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1); W = r.width; H = r.height; cv.width = Math.round(W * d); cv.height = Math.round(H * d); ctx.setTransform(d, 0, 0, d, 0, 0); if (!run || calm) draw(); }
  new ResizeObserver(size).observe(cv);
  const rot = (v) => { const cy = Math.cos(yaw), sy = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch); const x1 = v[0] * cy + v[2] * sy, z1 = -v[0] * sy + v[2] * cy; return [x1, v[1] * cp - z1 * sp, v[1] * sp + z1 * cp]; };
  const rgba = (c, a) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;
  function slerp(a, b, t) { const d = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2])), w = Math.acos(d), s = Math.sin(w) || 1, k1 = Math.sin((1 - t) * w) / s, k2 = Math.sin(t * w) / s; return [a[0] * k1 + b[0] * k2, a[1] * k1 + b[1] * k2, a[2] * k1 + b[2] * k2]; }

  function draw() {
    const R = Math.min(W, H) * 0.42, cx = W * 0.5, cy = H * 0.5, band = ((clock * 0.28) % 1.5) - 0.25;
    ctx.clearRect(0, 0, W, H);
    // dots of the globe, lit as the scan band passes
    for (let i = 0; i < N; i++) {
      const p = rot([pts[i * 3], pts[i * 3 + 1], pts[i * 3 + 2]]); if (p[2] < -0.05) continue;
      const near = Math.max(0, 1 - Math.abs((p[1] + 1) / 2 - (1 - band)) * 7), c = near > 0.05 ? COL.band : COL.dot;
      ctx.fillStyle = rgba(c, (0.14 + 0.6 * Math.max(0, p[2])) * (mode === 'grid' ? 0.5 : 1) + near * 0.5); ctx.fillRect(cx + p[0] * R - 0.9, cy - p[1] * R - 0.9, 1.8, 1.8);
    }
    ctx.lineWidth = 1;
    if (mode === 'grid') { // meridians and parallels, then tilted orbit rings with satellites
      ctx.strokeStyle = rgba(COL.line, 0.22);
      for (let la = -60; la <= 60; la += 30) { ctx.beginPath(); for (let lo = 0; lo <= 360; lo += 6) { const p = rot(toVec(la, lo)); const x = cx + p[0] * R, y = cy - p[1] * R; if (p[2] < 0) { ctx.moveTo(x, y); continue; } lo === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y); } ctx.stroke(); }
      for (let lo = 0; lo < 360; lo += 30) { ctx.beginPath(); for (let la = -90; la <= 90; la += 6) { const p = rot(toVec(la, lo)); const x = cx + p[0] * R, y = cy - p[1] * R; la === -90 || p[2] < 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y); } ctx.stroke(); }
      for (let k = 0; k < 4; k++) { const tilt = k * 0.7 + 0.3; ctx.strokeStyle = rgba(COL.line, 0.35); ctx.beginPath(); for (let a = 0; a <= 6.3; a += 0.1) { const v = [Math.cos(a) * 1.18, Math.sin(a) * 1.18 * Math.sin(tilt), Math.sin(a) * 1.18 * Math.cos(tilt)], p = rot(v); a === 0 ? ctx.moveTo(cx + p[0] * R, cy - p[1] * R) : ctx.lineTo(cx + p[0] * R, cy - p[1] * R); } ctx.stroke(); const sa = clock * (0.5 + k * 0.15) + k, sv = rot([Math.cos(sa) * 1.18, Math.sin(sa) * 1.18 * Math.sin(tilt), Math.sin(sa) * 1.18 * Math.cos(tilt)]); ctx.fillStyle = rgba(COL.city, 0.9); ctx.fillRect(cx + sv[0] * R - 2, cy - sv[1] * R - 2, 4, 4); }
    }
    // the agent and one arc per destination: allowed arcs land, blocked arcs are cut in flight
    const o = rot(ORIGIN), ox = cx + o[0] * R, oy = cy - o[1] * R;
    if (mode === 'arcs') dests.forEach((d) => {
      const cyc = calm ? 2 : (clock * 0.55 + d.off) % 3.4, bad = !d.ok, head = bad ? Math.min(1, cyc / 1.1) * 0.52 : Math.min(1, cyc / 1.3), col = bad ? COL.bad : COL.band, fade = bad && cyc > 1.1 ? Math.max(0, 1 - (cyc - 1.1) / 1.6) : 1;
      ctx.strokeStyle = rgba(col, 0.85 * fade); ctx.lineWidth = 1.6; ctx.beginPath(); let started = false, ex = 0, ey = 0, ez = 0;
      for (let s = 0; s <= 40; s++) { const t = s / 40 * head, v = slerp(ORIGIN, d.v, t), h = 1 + 0.28 * Math.sin(Math.PI * t / (bad ? 1 : 1)), p = rot([v[0] * h, v[1] * h, v[2] * h]); ex = cx + p[0] * R; ey = cy - p[1] * R; ez = p[2]; if (p[2] < -0.1) { started = false; continue; } started ? ctx.lineTo(ex, ey) : ctx.moveTo(ex, ey); started = true; }
      ctx.stroke();
      if (bad && cyc > 1.1 && cyc < 2.6 && ez > -0.1) { const k = 1 - (cyc - 1.1) / 1.5; ctx.strokeStyle = rgba(COL.bad, k); ctx.lineWidth = 2; const s = 7 + (1 - k) * 8; ctx.beginPath(); ctx.moveTo(ex - s, ey - s); ctx.lineTo(ex + s, ey + s); ctx.moveTo(ex + s, ey - s); ctx.lineTo(ex - s, ey + s); ctx.stroke(); }
      const dp = rot(d.v); if (dp[2] > -0.05) { const dx = cx + dp[0] * R, dy = cy - dp[1] * R; ctx.fillStyle = rgba(bad ? COL.bad : COL.city, 0.4 + 0.6 * Math.max(0, dp[2])); ctx.beginPath(); ctx.arc(dx, dy, 3.2, 0, 7); ctx.fill(); if (dp[2] > 0.25) { ctx.font = '500 10px "IBM Plex Mono", monospace'; ctx.fillStyle = rgba(bad ? COL.bad : COL.text, 0.9); ctx.fillText(d.host.length > 22 ? d.host.slice(0, 21) + '…' : d.host, dx + 8, dy + 3); } }
    });
    if (o[2] > -0.05) { ctx.strokeStyle = rgba(COL.city, 0.95); ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(ox, oy, 6 + (calm ? 0 : Math.sin(clock * 3) * 1.5), 0, 7); ctx.stroke(); ctx.fillStyle = rgba(COL.city, 1); ctx.fillRect(ox - 1.5, oy - 1.5, 3, 3); ctx.font = '600 10px "IBM Plex Mono", monospace'; ctx.fillText('AGENT', ox + 11, oy - 8); }
    ctx.strokeStyle = rgba(COL.line, 0.5); ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(cx, cy, R, 0, 7); ctx.stroke();
  }
  function loop(t) {
    gid = 0; if (!run || !vis) return; const dt = Math.min(0.05, (t - last) / 1000 || 0); last = t; clock += dt;
    if (!drag) tyaw += dt * 0.16; yaw += (tyaw - yaw) * Math.min(1, dt * 4); pitch += (-0.28 + tpitch - pitch) * Math.min(1, dt * 4);
    draw(); gid = requestAnimationFrame(loop);
  }
  cv.addEventListener('pointermove', (e) => {
    const r = cv.getBoundingClientRect(), px = (e.clientX - r.left) / r.width - 0.5, py = (e.clientY - r.top) / r.height - 0.5;
    if (drag) { tyaw = drag.y0 + (e.clientX - drag.x0) * 0.008; } else { tpitch = py * 0.35; tyaw += px * 0.004; }
  });
  cv.addEventListener('pointerdown', (e) => { cv.setPointerCapture(e.pointerId); drag = { x0: e.clientX, y0: tyaw }; });
  cv.addEventListener('pointerup', () => { drag = null; }); cv.addEventListener('pointercancel', () => { drag = null; });
  new IntersectionObserver((es) => { vis = es[0].isIntersecting; if (vis && run && !gid) { last = performance.now(); gid = requestAnimationFrame(loop); } }).observe(cv);
  function playGlobe() { if (calm) { draw(); return; } run = true; clock = 0; last = performance.now(); if (!gid) gid = requestAnimationFrame(loop); }
  [['gv-arcs', 'arcs'], ['gv-grid', 'grid']].forEach(([id, m]) => byId(id).addEventListener('click', () => { mode = m; byId('gv-arcs').setAttribute('aria-pressed', String(m === 'arcs')); byId('gv-grid').setAttribute('aria-pressed', String(m === 'grid')); if (!run || calm) draw(); }));

  G.hero = { replay() { playTitle(); playGlobe(); } };
  G.onView((v) => { dests = destsOf(v); renderHud(); if (!run || calm) { size(); } });
  G.inits.push(() => { playTitle(); playGlobe(); size(); });
})();
