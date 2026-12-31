'use strict';
// La otra forma de ver lo mismo que la carretera: el equipo al centro, cada programa es una neurona y cada movimiento, un pulso.
// Usa lo que define road.js (cv, g, W, H, S, C, resultOf, usageOf…). Los nombres de la red solo se dibujan con fillText.
const Neural = (() => {
  const cells = new Map(), hosts = new Map(), OPEN = ['nueva', 'en_curso', 'escalada'], RECENT = 900;
  let pulses = [], look = null, time = 0;
  const core = { x: 0, y: 0, r: 26, seed: 11 };
  const now = () => Date.now() / 1000, rank = r => KINDS.indexOf(r);

  /** Una alerta cerrada o descartada deja de teñir la neurona. */
  const riskOf = m => !m.sample && m.alert && !OPEN.includes(alertOf(m)?.status) ? 'pasa' : resultOf(m);
  function worst(cell) {
    let top = 'pasa';
    for (const [k, m] of cell.marks) {
      if (m.sample ? now() - m.t > 14 : now() - Math.max(m.t, alertOf(m)?.last || 0) > RECENT) { cell.marks.delete(k); continue; }
      const r = riskOf(m);
      if (rank(r) > rank(top)) { top = r; cell.main = m; }
    }
    if (top === 'pasa') cell.main = cell.last;
    return top;
  }
  function cellOf(m) {
    const load = usageOf(m), name = (m.kind === 'camion' ? m.image : m.who) || m.src, extra = lookOf(m);
    let key = m.src + '|' + name + (extra.admin ? '|admin' : '') + (m.sample && extra.ai ? '|' + extra.ai : '');
    if (m.kind === 'moto') key = sources.map(s => s + '|' + name).find(k => cells.has(k)) || key;  // el proxy no sabe de qué sistema vino
    let c = cells.get(key);
    if (!c) cells.set(key, c = { key, name, src: m.src, seed: hash(name), look: extra, marks: new Map(), hosts: new Set(), x: core.x, y: core.y, r: 10, a: 0, up: '' });
    if (load) c.load = load;
    return c;
  }
  /** Suma un movimiento. pulse: además se ve viajar. */
  function feed(m, pulse) {
    const c = cellOf(m), t = m.sample ? now() : Math.max(m.t, m.kind === 'camion' ? m.row.last : 0);
    c.seen = Math.max(c.seen || 0, t); c.last = m; c.look = lookOf(m);
    if (m.sample || m.alert) c.marks.set(m.sample || m.alert, m);
    const parent = String(m.row?.parent || JSON.parse(m.kind === 'camion' && m.row?.evidence || '{}').ParentName || '').replace(/ \(\d+\)$/, '');
    if (parent && parent !== c.name) c.up = c.src + '|' + parent;
    let h = null;
    if (m.peer) {
      h = hosts.get(m.peer);
      if (!h) hosts.set(m.peer, h = { key: m.peer, name: m.peer, seed: hash(m.peer), cells: new Set(), x: c.x, y: c.y, r: 5, a: 0 });
      h.seen = Math.max(h.seen || 0, t); h.last = m; h.net = m.net;
      h.cells.add(c); c.hosts.add(h);
    }
    if (pulse && pulses.length < 90) pulses.push({ c, h, m, t: 0, back: m.dir === 'in', wait: Math.random() * .8 });
  }

  /* ---------- Quién se ve y dónde ---------- */
  function place(dt, snap) {
    const small = W < 620, old = now() - RECENT;
    for (const [k, h] of hosts) if (h.seen < old) { hosts.delete(k); for (const c of h.cells) c.hosts.delete(h); }
    for (const [k, c] of cells) { c.risk = worst(c); if (c.seen < old && c.risk === 'pasa') { cells.delete(k); for (const h of c.hosts) { h.cells.delete(c); if (!h.cells.size) hosts.delete(h.key); } } }
    for (const c of [...cells.values()]) if (rank(c.risk) >= 3 && c.up && !cells.has(c.up)) {  // quién abrió lo peligroso se ve aunque no haya hecho nada más
      const name = c.up.slice(c.src.length + 1);
      cells.set(c.up, { key: c.up, name, src: c.src, seed: hash(name), marks: new Map(), hosts: new Set(), x: c.x, y: c.y, r: 10, a: 0, up: '', look: lookOf({ kind: 'auto', row: { proc: name } }), seen: c.seen, last: c.main, risk: 'pasa', load: usage.get(c.up) });
    }
    const shown = [...cells.values()].sort((a, b) => rank(b.risk) - rank(a.risk) || b.seen - a.seen).slice(0, small ? 7 : 14);
    shown.sort((a, b) => a.src.localeCompare(b.src) || a.seed - b.seed);  // el orden no depende de la actividad: cada una se queda en su lugar
    const outer = new Set(), room = small ? 9 : 26, each = Math.max(1, Math.min(4, Math.floor(room / Math.max(1, shown.length))));
    core.x = W / 2; core.y = H / 2; core.r = Math.max(20, 27 * S);
    shown.forEach((c, i) => {
      const a = -Math.PI / 2 + (i + .5) / shown.length * Math.PI * 2;
      c.angle = a; c.tx = core.x + Math.cos(a) * W * .235; c.ty = core.y + Math.sin(a) * H * .275;
      c.r = ((c.look.run || c.look.ai ? 11 : 8) + Math.min(13, Math.sqrt(c.load?.mem || 0) / 3.4)) * Math.max(.75, S);
      const mine = [...c.hosts].filter(h => !outer.has(h)).sort((x, y) => rank(riskOf(y.last)) - rank(riskOf(x.last)) || y.seen - x.seen).slice(0, each);
      mine.sort((x, y) => x.seed - y.seed).forEach((h, j) => {
        const b = a + (j - (mine.length - 1) / 2) * Math.PI * 2 / shown.length / each;
        outer.add(h); h.angle = b;
        h.tx = core.x + Math.cos(b) * W * (small ? .39 : .4); h.ty = core.y + Math.sin(b) * H * .425;
      });
    });
    const move = (n, visible) => {
      n.show = visible;
      n.a = calm || snap ? +visible : Math.max(0, Math.min(1, n.a + (visible ? dt : -dt) * 2));
      if (!visible) return;
      const p = calm || snap ? 1 : Math.min(1, dt * 3);
      n.x += (n.tx - n.x) * p; n.y += (n.ty - n.y) * p;
    };
    const seen = new Set(shown);
    for (const c of cells.values()) move(c, seen.has(c));
    for (const h of hosts.values()) move(h, outer.has(h));
  }
  function step(dt, paused) {
    if (!paused) time += dt;
    place(dt, false);
    if (paused) return;
    for (const p of pulses) { if ((p.wait -= dt) < 0) p.t += dt * (calm ? 1 : .85); }
    pulses = pulses.filter(p => p.t < 2 && cells.has(p.c.key));
  }

  /* ---------- Dibujo ---------- */
  /** Una fibra curva entre dos neuronas; at(p) da el punto a esa altura, de 0 a 1. */
  function fibre(a, b) {
    const dx = b.x - a.x, dy = b.y - a.y, sway = (((a.seed ^ b.seed) % 100) / 100 - .5) * .36 + (calm ? 0 : Math.sin(time * .5 + a.seed % 7) * .025);
    const cx = (a.x + b.x) / 2 - dy * sway, cy = (a.y + b.y) / 2 + dx * sway;
    return { path: () => { g.beginPath(); g.moveTo(a.x, a.y); g.quadraticCurveTo(cx, cy, b.x, b.y); }, at: p => [(1 - p) ** 2 * a.x + 2 * p * (1 - p) * cx + p * p * b.x, (1 - p) ** 2 * a.y + 2 * p * (1 - p) * cy + p * p * b.y] };
  }
  function link(a, b, risk, alpha) {
    const f = fibre(a, b), hot = rank(risk) >= 2;
    f.path();
    g.globalAlpha = alpha * (hot ? .8 : .38); g.strokeStyle = hot ? C[risk] : look.fibre; g.lineWidth = hot ? 2.2 : 1.1;
    g.stroke();
    if (hot) {  // el peligro se propaga por las fibras
      g.setLineDash([3, 13]); g.lineDashOffset = -time * 26; g.lineWidth = 4; g.globalAlpha = alpha;
      g.stroke(); g.setLineDash([]);
    }
  }
  function glow(x, y, r, color, alpha) {
    const s = g.createRadialGradient(x, y, 0, x, y, r);
    s.addColorStop(0, color); s.addColorStop(1, 'transparent');
    g.globalAlpha = alpha; g.fillStyle = s; g.beginPath(); g.arc(x, y, r, 0, 7); g.fill();
  }
  function soma(n, color, alpha, arms) {
    g.strokeStyle = color; g.lineCap = 'round';
    for (let i = 0; i < arms; i++) {  // dendritas
      const a = i / arms * Math.PI * 2 + n.seed % 6, len = n.r * (1.45 + ((n.seed >> i) & 3) * .16), bend = a + (calm ? .2 : .2 * Math.sin(time * .8 + i + n.seed % 5));
      g.globalAlpha = alpha * .7; g.lineWidth = Math.max(1.2, n.r * .16);
      g.beginPath(); g.moveTo(n.x + Math.cos(a) * n.r * .8, n.y + Math.sin(a) * n.r * .8);
      g.quadraticCurveTo(n.x + Math.cos(a) * n.r * 1.25, n.y + Math.sin(a) * n.r * 1.25, n.x + Math.cos(bend) * len, n.y + Math.sin(bend) * len); g.stroke();
    }
    g.globalAlpha = alpha; g.fillStyle = look.bg; g.beginPath(); g.arc(n.x, n.y, n.r, 0, 7); g.fill();
    g.globalAlpha = alpha * .55; g.fillStyle = color; g.fill();
    g.globalAlpha = alpha; g.lineWidth = n.hover ? 3.5 : 1.8; g.stroke();
    g.globalAlpha = alpha * .9; g.beginPath(); g.arc(n.x, n.y, n.r * .36, 0, 7); g.fill();
  }
  function label(text, x, y, alpha, align, size, strong) {
    g.globalAlpha = alpha; g.textAlign = align; g.textBaseline = 'middle';
    g.font = `${strong ? 600 : 400} ${size}px Overpass,"Segoe UI",system-ui,sans-serif`;
    g.lineWidth = 3.5; g.lineJoin = 'round'; g.strokeStyle = look.bg; g.strokeText(text, x, y);
    g.fillStyle = strong ? look.text : look.dim; g.fillText(text, x, y);
  }
  const marks = {};
  function badge(n, risk) {  // el resultado no se dice solo con el color
    const x = n.x + n.r * .8, y = n.y - n.r * .8;
    g.globalAlpha = n.a; g.fillStyle = look.bg; g.strokeStyle = C[risk]; g.lineWidth = 1.5;
    g.beginPath(); g.arc(x, y, 9, 0, 7); g.fill(); g.stroke();
    g.save(); g.translate(x - 5, y - 5); g.scale(.83, .83); g.lineWidth = 2.2; g.stroke(marks[risk] ||= new Path2D(RESULT[risk].mark)); g.restore();
  }
  function draw() {
    const theme = document.documentElement.dataset.theme;
    if (look?.theme !== theme) look = { theme, bg: css('--bg'), text: css('--text'), dim: css('--dim'), fibre: css('--accent'), cell: css('--accent') };
    const small = W < 620, shown = [...cells.values()].filter(c => c.a > 0), rim = [...hosts.values()].filter(h => h.a > 0);
    g.save();
    g.globalAlpha = 1; g.fillStyle = look.bg; g.fillRect(0, 0, W, H);
    const top = shown.reduce((r, c) => rank(c.risk) > rank(r) ? c.risk : r, 'pasa'), alarm = rank(top) >= 3;
    glow(core.x, core.y, Math.max(W * .3, H * .55), alarm ? C[top] : look.cell, alarm ? .2 : .13);
    for (const c of shown) {
      link(c, core, c.risk, c.a);
      for (const h of c.hosts) if (h.a > 0) link(h, c, rank(riskOf(h.last)) >= 2 && cellOf(h.last) === c ? c.risk : 'pasa', Math.min(h.a, c.a));
      const up = cells.get(c.up);
      if (up?.a > 0) {  // qué programa lo abrió
        fibre(up, c).path(); g.setLineDash([2, 5]); g.globalAlpha = Math.min(c.a, up.a) * (rank(c.risk) >= 2 ? .85 : .4); g.strokeStyle = rank(c.risk) >= 2 ? C[c.risk] : look.dim; g.lineWidth = 1.4; g.stroke(); g.setLineDash([]);
      }
    }
    for (const p of pulses) {
      if (p.wait > 0 || !p.c.a) continue;
      const risk = resultOf(p.m), legs = p.h?.a > 0 ? [fibre(p.h, p.c), fibre(p.c, core)] : [fibre(p.c, core), fibre(p.c, core)];
      const along = q => { q = p.back ? q : 2 - q; const leg = Math.min(1, Math.floor(q)); return legs[leg].at(q - leg); };
      if (calm) { legs[0].path(); g.globalAlpha = (2 - p.t) / 2; g.strokeStyle = C[risk]; g.lineWidth = 3; g.stroke(); continue; }
      for (let i = 7; i >= 0; i--) {  // la cola de luz
        const q = p.t - i * .035;
        if (q < 0) continue;
        const [x, y] = along(q);
        g.globalAlpha = (1 - i / 8) * .9; g.fillStyle = C[risk]; g.beginPath(); g.arc(x, y, (rank(risk) >= 2 ? 4.6 : 3.3) * (1 - i / 11), 0, 7); g.fill();
      }
      glow(...along(p.t), 13, C[risk], .5);
    }
    for (const h of rim) {
      const risk = riskOf(h.last), hot = rank(risk) >= 2;
      soma(h, hot ? C[risk] : look.dim, h.a, 3);
      if (small && !hot && !h.hover) continue;
      label(cut(h.name, small ? 16 : 25), h.x, h.y + (Math.sin(h.angle) < 0 ? -15 : 15), h.a, 'center', 11.5);
    }
    const busiest = world.cpu;
    glow(core.x, core.y, core.r * 2.6, alarm ? C[top] : look.cell, .45 + (calm ? 0 : .12 * Math.sin(time * 2)));
    soma(core, alarm ? C[top] : look.cell, 1, 9);
    if (busiest != null) {  // anillo: CPU del equipo
      g.globalAlpha = 1; g.lineWidth = 4; g.strokeStyle = look.text;
      g.beginPath(); g.arc(core.x, core.y, core.r + 6, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * Math.min(1, busiest / 100)); g.stroke();
    }
    label(busiest == null ? 'Este equipo' : `${small ? '' : 'Este equipo: '}CPU ${es(busiest, 0)} %`, core.x, core.y + core.r * 1.75 + 8, 1, 'center', 12.5, true);
    for (const c of shown) {
      const hot = rank(c.risk) >= 2, color = hot || (c.risk !== 'pasa' && !c.look.admin) ? C[c.risk] : c.look.admin ? '#e2ab1f' : look.cell;
      glow(c.x, c.y, c.r * 2.5, color, c.a * (hot ? .6 : .16 + Math.min(.45, (c.load?.cpu || 0) / 40)));
      if (hot && !calm) for (const k of [0, .5]) {
        const p = (time * .55 + k) % 1;
        g.globalAlpha = c.a * (1 - p) * .8; g.strokeStyle = color; g.lineWidth = 2; g.beginPath(); g.arc(c.x, c.y, c.r + p * 30 * Math.max(.8, S), 0, 7); g.stroke();
      }
      soma(c, color, c.a, 6);
      if (c.look.admin) { g.globalAlpha = c.a; g.strokeStyle = '#e2ab1f'; g.lineWidth = 2.6; g.beginPath(); g.arc(c.x, c.y, c.r + 3, 0, 7); g.stroke(); }
      g.globalAlpha = c.a;
      if (c.look.run || c.look.ai) decal(g, c.look.run || c.look.ai, c.x, c.y, c.r * .72);
      if (c.look.run && c.look.ai) decal(g, c.look.ai, c.x - c.r * .85, c.y + c.r * .8, Math.max(8, c.r * .5));
      if (c.risk !== 'pasa') badge(c, c.risk);
      const above = Math.sin(c.angle) < 0 ? -1 : 1, y = c.y + above * (c.r * 1.75 + 9);
      label(cut(c.name, small ? 13 : 22) + (c.look.admin ? ', admin' : ''), c.x, y, c.a, 'center', small ? 11.5 : 12.5, true);
      if (c.load && !small) label(`${cpuText(c.load)}, ${memText(c.load)}`, c.x, y + above * 14, c.a, 'center', 11);
    }
    if (!shown.length) label('Esperando actividad…', core.x, core.y - core.r * 2.4, 1, 'center', 13);
    const hidden = [...cells.values()].filter(c => !c.show).length;
    if (hidden) label(small ? `+${hidden}` : `y ${hidden} programas más, en el registro`, 12, H - 14, 1, 'left', 11.5);
    g.restore();
  }
  function at(x, y) {
    const near = [...cells.values(), ...hosts.values()].filter(n => n.a > .5).map(n => [Math.hypot(n.x - x, n.y - y) - n.r, n]).sort((a, b) => a[0] - b[0])[0];
    for (const n of [...cells.values(), ...hosts.values()]) n.hover = near && near[0] < 12 && near[1] === n;
    if (!near || near[0] >= 12) return null;
    const n = near[1], host = !n.marks;
    return { m: host ? n.last : n.main || n.last, x: n.x, y: n.y - n.r, look: host ? {} : n.look, load: host ? null : n.load, name: n.name, risk: host ? riskOf(n.last) : n.risk,
      note: host ? `Habló con ${[...n.cells].map(c => c.name).join(', ')}` : `${n.src}${cells.has(n.up) ? `, lo abrió ${cells.get(n.up).name}` : ''}, ${n.hosts.size} ${n.hosts.size === 1 ? 'destino' : 'destinos'}` };
  }
  return { feed, step, draw, at, start: () => { pulses = []; place(0, true); }, state: () => ({ cells: [...cells.values()].map(c => [c.key, c.risk, c.hosts.size, c.up]), hosts: hosts.size, pulses: pulses.length }) };
})();
