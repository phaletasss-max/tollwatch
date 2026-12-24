'use strict';
// Cada movimiento que ve el SOC es un vehículo. El SOC observa, no bloquea: un choque significa «detectado».
// Todo dato de red es no confiable: en la página entra como texto y en la carretera se dibuja con fillText.
const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (v != null) n.setAttribute(k, v);
  }
  n.append(...kids.filter(k => k != null).map(k => k instanceof Node ? k : String(k)));
  return n;
};
const cut = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;
const clock = t => {
  const d = new Date(t * 1000), h = d.toLocaleTimeString('es', { hour12: false });
  return d.toDateString() === new Date().toDateString() ? h : d.toLocaleDateString('es', { day: '2-digit', month: '2-digit' }) + ' ' + h;
};
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;

/* ---------- Resultado de cada movimiento ---------- */
const RESULT = {
  pasa: { name: 'Pasó', plural: 'Pasaron sin alertas', what: 'El auto sigue de largo', why: 'Ninguna regla lo marcó.', mark: 'M2 6l3 3 5-6' },
  baja: { name: 'Pasó con aviso', plural: 'Con aviso', what: 'Lleva un banderín azul', why: 'Nivel 1 a 6. Conviene mirarlo, sin urgencia.', mark: 'M3 11V1l7 3-7 3' },
  media: { name: 'Sospechoso', plural: 'Sospechosos', what: 'Aparece un asaltante', why: 'Nivel 7 a 11. Hay que revisarlo.', mark: 'M6 1v6M6 9.5v1' },
  alta: { name: 'Amenaza', plural: 'Amenazas', what: 'El auto choca', why: 'Nivel 12 a 14. Revisalo pronto.', mark: 'M2 2l8 8M10 2l-8 8' },
  critica: { name: 'Crítico', plural: 'Críticos', what: 'Explota una bomba', why: 'Nivel 15. Revisalo ahora.', mark: 'M6 0v12M0 6h12M2 2l8 8M10 2l-8 8' },
};
const KINDS = Object.keys(RESULT);
const icon = r => {
  const NS = 'http://www.w3.org/2000/svg', s = document.createElementNS(NS, 'svg'), p = document.createElementNS(NS, 'path');
  for (const [k, v] of Object.entries({ width: 14, height: 14, viewBox: '-1 -1 14 14', class: 's-' + r, 'aria-hidden': 'true' })) s.setAttribute(k, v);
  for (const [k, v] of Object.entries({ d: RESULT[r].mark, fill: 'none', 'stroke-width': 2 })) p.setAttribute(k, v);
  s.append(p);
  return s;
};
const alerts = new Map(), revs = { alerts: 0, flows: 0, http: 0 };
const alertOf = m => m.alert && alerts.get(m.alert);
/** Un falso positivo ya fue revisado por una persona: circula como cualquier otro. */
function resultOf(m) {
  if (m.sample) return m.sample;
  const a = alertOf(m);
  return !a || a.status === 'falso_positivo' ? 'pasa' : a.sev;
}

/** Convierte una fila de la API en un movimiento: qué es, con quién habla y hacia dónde va. */
const MOVE = {
  flows: f => ({ key: 'f' + f.id, kind: 'auto', t: f.start, dir: f.dir, net: f.scope, who: f.proc || (f.owner === 'desconocido' ? '(ya cerrado)' : '(sistema)'),
    peer: f.host || f.ptr || f.raddr, port: f.dir === 'in' ? f.lport : f.rport, src: f.src, alert: f.alert, row: f }),
  http: h => ({ key: 'h' + h.id, kind: 'moto', t: h.ts, dir: 'out', net: 'publica', who: h.proc || h.method, peer: h.host, port: h.port, src: 'Proxy', alert: h.alert, row: h }),
  alerts: a => {  // sin conexión asociada; si el registro trae una IP de origen, viene de afuera
    const ev = JSON.parse(a.evidence || '{}'), isIp = x => /^[\d.]{7,}$|^[\da-f:]*:[\da-f:.]+$/i.test(x || '');
    const ip = [ev.SourceIp, ev.Address, ev.EventID === '1149' && ev.Param3].find(isIp) || '';  // SSH y Suricata; Escritorio remoto
    return { key: 'a' + a.id, kind: 'camion', t: a.last, dir: ip ? 'in' : 'out', net: 'equipo', who: a.title, peer: ip, port: '', src: a.src, alert: a.id, row: a };
  },
};
const KIND = { auto: 'Conexión', moto: 'Petición web', camion: 'Programa, archivo o registro' };
const peerText = m => m.peer ? m.peer + (m.port === '' ? '' : ':' + m.port) : '';
const wayText = m => m.kind === 'camion' && !m.peer ? 'en el equipo' : m.dir === 'in' ? '← entra' : '→ sale';

/* ---------- Registro ---------- */
const entries = [], known = new Map();  // known: clave del movimiento -> { move, entry }
let filter = null, chosen = null, drawTimer = 0;
function record(m) {
  if (m.sample) return;
  const result = resultOf(m), id = [m.kind, m.dir, m.who, m.peer, m.port, m.src, m.alert || ''].join('|');
  const i = entries.findIndex((x, n) => n < 60 && x.id === id && x.result === result);
  const e = i < 0 ? { id, result, n: 0, t: 0 } : entries.splice(i, 1)[0];
  e.n++; e.t = Math.max(e.t, m.t); e.move = m;
  entries.unshift(e);
  entries.length = Math.min(entries.length, 1000);
  const k = known.get(m.key);
  if (k) k.entry = e;
}
const drawLog = () => { drawTimer ||= setTimeout(() => { drawTimer = 0; renderLog(); }, 250); };
function renderLog() {
  const sums = Object.fromEntries(KINDS.map(k => [k, 0])), active = document.activeElement;
  for (const e of entries) sums[e.result] += e.n;
  const focus = active?.dataset?.result, focusRow = active?.closest?.('#log tr')?.dataset.id;
  $('counts').replaceChildren(...KINDS.map(k => el('button', { 'aria-pressed': filter === k, 'data-result': k, onclick: () => { filter = filter === k ? null : k; renderLog(); } },
    icon(k), el('strong', {}, sums[k].toLocaleString('es')), el('span', {}, RESULT[k].plural))));
  if (focus) document.querySelector(`#counts [data-result=${focus}]`)?.focus();
  const rows = entries.filter(e => !filter || e.result === filter).sort((a, b) => b.t - a.t).slice(0, 150);
  $('empty').hidden = rows.length > 0;
  document.querySelector('#log tbody').replaceChildren(...rows.map(e => {
    const m = e.move;
    return el('tr', { tabindex: 0, 'data-id': e.id, 'aria-selected': chosen === m, onclick: () => choose(m), onkeydown: ev => { if (ev.key === 'Enter') choose(m); } },
      el('td', { class: 'num' }, clock(e.t)), el('td', {}, el('span', { class: 'res' }, icon(e.result), RESULT[e.result].name)), el('td', {}, m.who),
      el('td', {}, wayText(m)), el('td', { class: 'mono' }, peerText(m) || m.src), el('td', { class: 'num' }, e.n > 1 ? `×${e.n}` : ''));
  }));
  if (focusRow) [...document.querySelectorAll('#log tbody tr')].find(r => r.dataset.id === focusRow)?.focus({ preventScroll: true });
}

/* ---------- Costado: guía o detalle ---------- */
let panelBase = '';
function choose(m) {
  chosen = m;
  document.body.classList.toggle('detail-open', !!m);
  renderSide(); renderLog();
  $('side').scrollTop = 0;
}
function renderSide() {
  const m = chosen;
  if (!m) return $('side').replaceChildren(el('h2', {}, 'Cómo leerla'),
    el('p', {}, 'Los que van a la derecha salen de tu equipo; los que van a la izquierda entran. Todos pasan por el control del SOC.'),
    el('ul', { class: 'guide' }, ...KINDS.map(k => el('li', {}, el('span', { class: 'res' }, icon(k), RESULT[k].what), el('small', {}, `${RESULT[k].name}. ${RESULT[k].why}`),
      el('button', { class: 'mini', onclick: () => sample(k), 'aria-label': 'Ver ejemplo: ' + RESULT[k].what }, 'Ver ejemplo')))),
    el('p', {}, 'Auto: conexión. Moto: petición web. Camión: algo que pasó dentro del equipo, como un programa, un archivo o un inicio de sesión.'),
    el('p', { class: 'dim' }, 'El SOC observa, no bloquea: un choque significa que lo detectó, no que lo frenó. Y «pasó» quiere decir que ninguna regla lo marcó, no que sea seguro.'));
  const r = resultOf(m), a = alertOf(m), f = m.kind === 'auto' && !m.sample ? m.row : {}, file = el('div', {}, m.sample ? '' : el('p', { class: 'dim' }, 'Buscando de dónde vino…'));
  if (!m.sample) fillFile(m, file);
  const pairs = [['Tipo', KIND[m.kind]], ['Sentido', wayText(m)], ['Con quién', peerText(m)], ['IP', f.raddr],
    ['Red', { publica: 'Internet', lan: 'Red local' }[m.net]], ['Equipo', m.src], ['Firma', f.signer], ['Ruta', f.path], ['Comando', f.cmd], ['Hora', clock(m.t)]].filter(p => p[1] && !(m.kind === 'auto' && !m.sample && ['Ruta', 'Comando', 'Firma', 'IP', 'Red'].includes(p[0])));
  $('side').replaceChildren(...[el('button', { class: 'close', onclick: () => choose(null) }, 'Volver a la guía'),
    el('h2', {}, m.who), el('p', { class: 'res' }, icon(r), RESULT[r].name + (a ? ` (nivel ${a.level} de 15)` : '')),
    m.sample && el('p', {}, 'Esto es un ejemplo. No quedó en el registro.'),
    a && m.kind !== 'camion' && el('p', {}, a.title), a && el('p', {}, a.detail), a?.status === 'falso_positivo' && el('p', { class: 'dim' }, 'Lo marcaste como falso positivo.'),
    el('dl', {}, ...pairs.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])),
    file,
    a && el('h3', {}, 'Qué revisar'), a && el('ol', {}, ...JSON.parse(a.playbook).map(s => el('li', {}, s))),
    a && el('p', {}, el('a', { class: 'btn', href: `${panelBase}/#alerta=${a.id}` }, 'Decidir en el panel'))].filter(Boolean));
}

async function fillFile(m, box) {
  const [kind, id] = m.kind === 'camion' ? ['alerts', m.alert] : m.kind === 'moto' ? ['http', m.row.id] : ['flows', m.row.id];
  const d = await loadForensics(kind, id);
  if (!d) return box.replaceChildren(el('p', { class: 'dim' }, 'Ya no hay más datos de este movimiento.'));
  const ev = m.kind === 'camion' ? JSON.parse(m.row.evidence || '{}') : {}, listening = ev.LocalPort && !ev.RemoteIp;
  box.replaceChildren(...forensicNodes(d), ...[policyButtons({
    port: listening ? ev.LocalPort : m.kind === 'auto' ? m.port : '', way: listening ? 'escucha' : m.dir === 'in' ? 'entra' : 'sale', ip: d.remote?.ip, hash: d.script?.identity || d.script?.sha256,
  })].filter(Boolean));
}

/* ---------- Carretera: movimiento ---------- */
const cv = $('road'), screen2d = cv.getContext('2d'), backdrop = document.createElement('canvas');
let g = screen2d, stale = true;  // el fondo se dibuja una sola vez: alcanza para equipos lentos
let W = 0, H = 0, S = 1, C = {}, paused = false, shake = 0, lamp = { r: 'pasa', until: 0 }, lastSpawn = 0;
let cars = [], queue = [], bits = [];
const STAY = { media: 9, alta: 11, critica: 14 };  // segundos que queda a la vista cada incidente
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
function setTheme(t) {
  document.documentElement.dataset.theme = t;
  localStorage.setItem('theme', t);
  const night = t === 'dark';
  stale = true;
  $('theme').textContent = night ? 'De día' : 'De noche';
  C = { night, pasa: css('--ok'), baja: css('--f-baja'), media: css('--f-media'), alta: css('--f-alta'), critica: css('--f-critica'), text: night ? '#eef3f4' : '#1b2529',
    sky: night ? ['#0d1a2b', '#2a3f55'] : ['#a9d3ea', '#e6f1f2'], far: night ? '#1b2c3e' : '#9db9c6', near: night ? '#142231' : '#7f9fae', window: night ? '#e9c46a' : '#d7e8ee',
    grass: night ? '#1d3329' : '#8fb582', road: night ? '#2b3137' : '#5d666d', edge: night ? '#22272c' : '#4e565c', paint: night ? '#a9b2b8' : '#f4f6f6', median: '#d9a92b',
    publica: night ? '#7fb2d9' : '#d5e6f5', lan: night ? '#c0a7dc' : '#e3d4f3', equipo: night ? '#c3ccd1' : '#f3f3ee', glass: night ? '#15202a' : '#3b4c58', steel: night ? '#75838c' : '#47555d' };
}
function resize() {
  const d = devicePixelRatio || 1;
  W = cv.clientWidth; H = cv.clientHeight; S = Math.max(.62, Math.min(1.25, H / 430, W / 900 + .25));
  for (const c of [cv, backdrop]) { c.width = W * d; c.height = H * d; c.getContext('2d').setTransform(d, 0, 0, d, 0, 0); }
  stale = true;
}
const horizon = () => H * .43, laneH = () => H * .51 / 6, laneY = i => horizon() + laneH() * (i + .78), gate = () => W / 2;
// Carriles 0 y 5: banquinas para los incidentes. 1 y 2 entran (hacia la izquierda), 3 y 4 salen.
const slots = () => Math.max(1, Math.min(5, Math.floor((W / 2 - 60 * S) / (125 * S))));
const slotX = c => gate() + c.d * (110 + c.slot * 125) * S;

function enqueue(m) {
  if (document.hidden) { record(m); return drawLog(); }  // sin animación no hay control que lo registre
  const same = queue.find(q => !q.m.sample && q.m.who === m.who && q.m.peer === m.peer && q.m.dir === m.dir && q.m.alert === m.alert);
  if (same) same.all.push(m);
  else if (resultOf(m) === 'pasa') queue.push({ m, all: [m] });
  else queue.unshift({ m, all: [m] });
  while (queue.length > 60) queue.pop().all.forEach(record);
}
const freeLanes = d => (d > 0 ? [3, 4] : [1, 2]).filter(l => !cars.some(c => c.lane === l && c.state === 'go' && (d > 0 ? c.x : W - c.x) < 70 * S));
function spawn(now) {
  if (now - lastSpawn < (queue.length > 15 ? .18 : .45)) return;
  const dirOf = q => q.m.dir === 'in' ? -1 : 1, i = queue.findIndex(q => freeLanes(dirOf(q)).length);
  if (i < 0) return;
  const q = queue.splice(i, 1)[0], d = dirOf(q), free = freeLanes(d), lane = free[Math.floor(Math.random() * free.length)];
  cars.push({ ...q, d, lane, x: d > 0 ? -40 * S : W + 40 * S, y: laneY(lane), v: (W / 9 + 60) * (.9 + Math.random() * .25), state: 'go', t: 0, a: 1, rot: 0, result: null, slot: null });
  lastSpawn = now;
}
function check(c, now) {
  c.result = resultOf(c.m);
  c.all.forEach(record);
  drawLog();
  lamp = { r: c.result, until: now + (c.result === 'pasa' ? .6 : 3) };
  if (!STAY[c.result]) return;
  const used = cars.filter(o => o.d === c.d && o.slot != null);
  c.slot = [...Array(slots()).keys()].find(k => !used.some(o => o.slot === k)) ?? null;
  if (c.slot == null) {  // sin lugar: se retira el incidente más viejo
    const old = used.sort((a, b) => b.since - a.since).pop();
    c.slot = old.slot;
    Object.assign(old, { slot: null, state: 'fade', t: 0 });
  }
  Object.assign(c, { state: 'pull', x0: c.x, y0: c.y, t: 0, since: now });
  if (!c.m.sample) announce(c);
}
let bannerTimer;
function announce(c) {
  $('banner').className = c.result;
  $('banner').textContent = `${RESULT[c.result].name}: ${cut(alertOf(c.m)?.title || c.m.who, 140)}`;
  $('banner').hidden = false;
  clearTimeout(bannerTimer);
  bannerTimer = setTimeout(() => { $('banner').hidden = true; }, 7000);
}
function puff(x, y, n, kind, power = 1) {
  for (let i = 0; i < (calm ? Math.min(n, 4) : n); i++) {
    const a = Math.random() * 7, v = Math.random() * 90 * power * S;
    bits.push({ x, y, vx: Math.cos(a) * v, vy: Math.sin(a) * v - 40 * power * S, r: (3 + Math.random() * 6) * S, life: 1, kind });
  }
}
function moveCar(c, dt, now) {
  c.t += dt;
  if (c.state === 'go') {
    const gap = Math.min(1e9, ...cars.filter(o => o !== c && o.lane === c.lane && o.state === 'go').map(o => (o.x - c.x) * c.d).filter(x => x > 0));
    const before = c.x;
    c.x += c.d * c.v * dt * Math.max(0, Math.min(1, (gap - 78 * S) / (24 * S)));
    if (!c.result && (before - gate()) * c.d < 0 && (c.x - gate()) * c.d >= 0) check(c, now);
    if (c.x < -60 * S || c.x > W + 60 * S) c.dead = true;
  } else if (c.state === 'pull') {
    const p = Math.min(1, c.t / (c.result === 'alta' ? .8 : 1.1)), e = 1 - (1 - p) ** 2;
    c.x = c.x0 + (slotX(c) - c.x0) * e;
    c.y = c.y0 + (laneY(c.d > 0 ? 5 : 0) - c.y0) * e;
    if (c.result === 'alta') c.rot = Math.sin(p * 9) * .12;
    if (p < 1) return;
    c.state = 'scene'; c.t = 0;
    if (c.result === 'alta') {
      c.rot = -.13; shake = .25;
      puff(c.x + 32 * S * c.d, c.y - 14 * S, 16, 'chispa'); puff(c.x + 30 * S * c.d, c.y - 14 * S, 8, 'humo', .4);
    }
  } else if (c.state === 'scene') {
    c.x = slotX(c); c.y = laneY(c.d > 0 ? 5 : 0);
    if (c.result === 'critica' && !c.boom && c.t > 2) {
      c.boom = true; shake = .7;
      puff(c.x, c.y - 15 * S, 34, 'fuego', 1.5); puff(c.x, c.y - 15 * S, 14, 'humo');
    }
    if ((c.result === 'alta' || c.boom) && Math.random() < dt * (calm ? 1 : 5))
      bits.push({ x: c.x + c.d * (c.boom ? Math.random() * 30 - 15 : 26) * S, y: c.y - 20 * S, vx: 6, vy: -28 * S, r: 5 * S, life: 1, kind: 'humo' });
    if (c.t > STAY[c.result]) Object.assign(c, { state: 'fade', t: 0, slot: null });
  } else {
    c.a = 1 - c.t / 1.2;
    if (c.result === 'media') c.x += c.d * c.v * .8 * dt;
    if (c.a <= 0) c.dead = true;
  }
}
function step(dt, now) {
  spawn(now);
  for (const c of cars) moveCar(c, dt, now);
  cars = cars.filter(c => !c.dead);
  for (const b of bits) {
    b.x += b.vx * dt; b.y += b.vy * dt;
    if (b.kind === 'humo') { b.life -= dt * .55; b.r += 9 * S * dt; b.vx *= .97; }
    else { b.life -= dt * 1.2; b.vy += 130 * S * dt; }
  }
  bits = bits.filter(b => b.life > 0);
  shake = Math.max(0, shake - dt);
}

/* ---------- Carretera: dibujo ---------- */
const box = (x, y, w, h, r, fill) => { g.fillStyle = fill; g.beginPath(); g.roundRect(x, y, w, h, r); g.fill(); };
const rect = (x, y, w, h, fill) => { g.fillStyle = fill; g.fillRect(x, y, w, h); };
const poly = (fill, ...p) => { g.fillStyle = fill; g.beginPath(); for (let i = 0; i < p.length; i += 2) g.lineTo(p[i], p[i + 1]); g.closePath(); g.fill(); };
const disc = (x, y, r, fill) => { g.fillStyle = fill; g.beginPath(); g.arc(x, y, Math.max(0, r), 0, 7); g.fill(); };
const stroke = (color, width, ...p) => { g.strokeStyle = color; g.lineWidth = width; g.lineCap = g.lineJoin = 'round'; g.beginPath(); for (let i = 0; i < p.length; i += 2) g.lineTo(p[i], p[i + 1]); g.stroke(); };
const font = size => `600 ${size}px "Segoe UI", system-ui, sans-serif`;
const text = (s, x, y, size, fill, align = 'center') => { g.font = font(size); g.textAlign = align; g.fillStyle = fill; g.fillText(s, x, y); };
const noise = i => { const v = Math.sin(i * 127.1) * 43758.5; return v - Math.floor(v); };

function scenery() {
  const T = horizon(), ground = T - 12 * S, sky = g.createLinearGradient(0, 0, 0, T), L = laneH();
  sky.addColorStop(0, C.sky[0]); sky.addColorStop(1, C.sky[1]);
  rect(-20, -20, W + 40, T + 40, sky);
  if (C.night) for (let i = 0; i < 46; i++) { g.globalAlpha = .25 + noise(i + 9) * .5; disc(noise(i) * W, noise(i + 50) * T * .6, .9, '#fff'); }
  g.globalAlpha = 1;
  disc(W * .3, T * .26, 15 * S, C.night ? '#e8ecef' : '#f7d774');
  // La red e Internet: una ciudad a la derecha
  for (const [layer, color, tall] of [[0, C.far, .62], [1, C.near, .42]]) {
    for (let i = layer * 40, x = W * .6 + layer * 14; x < W + 30; i++) {
      const w = (24 + noise(i) * 30) * S, h = T * tall * (.45 + noise(i + 7) * .55) * (.55 + .45 * Math.min(1, (x - W * .55) / (W * .3)));
      rect(x, ground - h, w + 1, h, color);
      if (layer) for (let wy = ground - h + 7 * S; wy < ground - 8 * S; wy += 10 * S) for (let wx = x + 5 * S; wx < x + w - 6 * S; wx += 9 * S) if (noise(Math.round(wx * 3 + wy)) > .55) rect(wx, wy, 4 * S, 5 * S, C.window);
      x += w + 2 * S;
    }
  }
  // Tu equipo: una casa a la izquierda
  const hx = Math.max(16, W * .05), hw = 96 * S, hh = 46 * S;
  for (let i = 0; i < 7; i++) {
    const x = Math.max(hx + hw + 24 * S, W * .2) + (i + noise(i + 3) * .4) * W * .05, r = (9 + noise(i) * 7) * S;
    if (x > gate() - 40 * S) break;
    rect(x - 1.5 * S, ground - r * 1.6, 3 * S, r * 1.6, C.near); disc(x, ground - r * 2, r, C.far);
  }
  rect(hx, ground - hh, hw, hh, C.near);
  poly(C.far, hx - 9 * S, ground - hh, hx + hw / 2, ground - hh - 32 * S, hx + hw + 9 * S, ground - hh);
  for (const x of [hx + 12 * S, hx + hw - 30 * S]) rect(x, ground - hh + 13 * S, 18 * S, 15 * S, C.window);
  rect(hx + hw / 2 - 8 * S, ground - 28 * S, 16 * S, 28 * S, C.far);
  rect(-20, ground, W + 40, H - ground + 20, C.grass);
  rect(-20, T, W + 40, L * 6, C.edge);
  rect(-20, T + L, W + 40, L * 4, C.road);
  for (const i of [1, 5]) rect(-20, T + L * i - 1, W + 40, 2, C.paint);
  for (const i of [2, 4]) for (let x = 0; x < W; x += 44 * S) rect(x, T + L * i - 1, 20 * S, 2, C.paint);
  for (const dy of [-3, 2]) rect(-20, T + L * 3 + dy, W + 40, 2, C.median);
  text('← ENTRA', 12, T + L * .66, 12 * S, C.paint, 'left'); text('SALE →', W - 12, T + L * 5.66, 12 * S, C.paint, 'right');
  const size = Math.max(12, 13 * S);
  text('Tu equipo', hx + hw / 2, ground - hh - 40 * S, size, C.text);
  text('Red e Internet', W - 14, ground - T * .66, size, C.text, 'right');
}
/** El control cruza la calzada en diagonal: poste del fondo detrás de los autos, poste del frente delante. */
function gatePlan(now) {
  return { xb: gate() + 26 * S, yb: horizon(), xf: gate() - 26 * S, yf: H * .94, h: 74 * S, on: now < lamp.until };
}
function gateBack(now) {
  const { xb, yb, xf, yf, h, on } = gatePlan(now);
  g.globalAlpha = !on ? .09 : lamp.r === 'pasa' ? .2 : .42;
  poly(C[lamp.r], xb, yb, xb, yb - h, xf, yf - h, xf, yf);
  g.globalAlpha = 1;
  rect(xb - 4 * S, yb - h, 8 * S, h, C.steel);
}
function gateFront(now) {
  const { xb, yb, xf, yf, h, on } = gatePlan(now), w = 118 * S;
  poly(C.steel, xf - 4 * S, yf - h, xb - 4 * S, yb - h, xb + 4 * S, yb - h, xf + 4 * S, yf - h);
  rect(xf - 5 * S, yf - h, 10 * S, h, C.steel);
  box(xb - w / 2, yb - h - 26 * S, w, 28 * S, 4 * S, C.night ? '#0e1519' : '#24333a');
  text('CONTROL SOC', xb - 9 * S, yb - h - 8 * S, 12 * S, '#eef3f4');
  disc(xb + w / 2 - 12 * S, yb - h - 12 * S, 5 * S, on ? C[lamp.r] : C.pasa);
}
/** Vehículo de costado: origen en el piso, entre las ruedas, y el frente a la derecha. */
function vehicle(kind, color, burnt) {
  const alpha = g.globalAlpha, wheel = x => { disc(x, -6, 7, '#14181b'); disc(x, -6, 3, '#99a3a9'); };
  if (burnt) color = '#55504c';
  g.globalAlpha = alpha * .3; g.fillStyle = '#000'; g.beginPath(); g.ellipse(0, 1, kind === 'moto' ? 22 : 38, 4, 0, 0, 7); g.fill(); g.globalAlpha = alpha;
  if (kind === 'moto') {
    wheel(-14); wheel(14);
    stroke(color, 5, -13, -10, 5, -11, 11, -21);
    stroke(C.glass, 6, -5, -15, -1, -26); stroke(C.glass, 3, -1, -24, 9, -20);
    disc(1, -32, 5, color);
    return;
  }
  const truck = kind === 'camion', front = truck ? 36 : 32;
  if (truck) {
    box(-38, -36, 50, 31, 2, color); box(14, -28, 23, 23, [3, 7, 2, 2], burnt ? color : C.steel); poly(C.glass, 22, -25, 31, -25, 35, -16, 22, -16);
    for (const x of [-26, -13, 0]) rect(x, -34, 1.5, 27, 'rgba(0,0,0,.14)');
    wheel(-26); wheel(-10); wheel(26);
  } else {
    poly(color, -24, -18, -14, -30, 9, -30, 21, -18); box(-34, -19, 68, 14, [6, 8, 4, 4], color);
    poly(C.glass, -19, -18.5, -12, -27.5, -3, -27.5, -3, -18.5); poly(C.glass, 0, -18.5, 0, -27.5, 8, -27.5, 16, -18.5);
    rect(-34, -10, 68, 2, 'rgba(0,0,0,.18)');
    wheel(-20); wheel(20);
  }
  if (burnt) return;
  box(front - 2, -15, 4, 4, 1, '#fff3c4'); box(truck ? -38 : -34, -15, 3, 4, 1, '#d8433b');
  if (C.night) {
    const l = g.createLinearGradient(front, 0, front + 60, 0);
    l.addColorStop(0, 'rgba(255,240,190,.32)'); l.addColorStop(1, 'rgba(255,240,190,0)');
    poly(l, front, -14, front + 60, -20, front + 60, 1, front, -10);
  }
}
function robber(x, running, t) {
  const ink = '#20262a', leg = running ? Math.sin(t * 16) * 6 : 3;
  g.beginPath(); g.ellipse(x, -21, 11, 24, 0, 0, 7); g.fillStyle = 'rgba(255,255,255,.16)'; g.fill();
  stroke(ink, 4, x - leg, 0, x, -14, x + leg, 0);
  box(x - 6, -30, 12, 18, 4, '#f1f1ec'); for (const y of [-27, -22, -17]) rect(x - 6, y, 12, 2.4, ink);
  disc(x, -36, 6, '#e0ab86'); disc(x, -41, 5.5, ink); rect(x - 6, -39, 12, 4.5, ink); rect(x - 3.5, -37.6, 2.4, 1.8, '#fff'); rect(x + 1.2, -37.6, 2.4, 1.8, '#fff');
  stroke(ink, 3.5, x - 4, -26, x - 14, -23);
  disc(x + 12, -19, 7, '#b98a4a'); text('$', x + 12, -15.5, 10, '#3d2a10');
}
function bomb(x, y, t) {
  disc(x, y, 12, 'rgba(255,255,255,.35)'); disc(x, y, 10, '#171b1e'); disc(x - 3, y - 3, 2.2, '#5a656b'); rect(x - 3, y - 13, 6, 4, '#171b1e');
  stroke('#c9a26a', 2, x, y - 13, x + 4, y - 19, x + 10, y - 19);
  disc(x + 10, y - 19, 2.5 + Math.abs(Math.sin(t * 14)) * 2.5, '#ffd24a');
}
function flames(c) {
  for (const [x, h] of [[-16, 15], [2, 22], [17, 13]]) {
    const f = h + Math.sin(c.t * 11 + x) * (calm ? 1 : 5);
    poly('#e8622a', x - 7, -17, x, -17 - f, x + 7, -17); poly('#ffc04d', x - 3.5, -17, x, -17 - f * .55, x + 3.5, -17);
  }
}
function drawCar(c) {
  const k = S * (.9 + c.lane * .03), stopped = c.state !== 'go', crashed = c.result === 'alta' && (c.state === 'scene' || c.state === 'fade');
  const alpha = Math.max(0, c.a), roof = { camion: -37, moto: -38, auto: -31 }[c.m.kind];
  g.save();
  g.globalAlpha = alpha;
  g.translate(c.x, c.y); g.scale(k, k);
  g.save(); g.scale(c.d, 1);
  if (crashed) for (let i = 0; i < 4; i++) rect(36, -26 + i * 7, 9, 7, i % 2 ? '#f4f4f0' : C.alta);  // la barrera
  g.rotate(stopped ? c.rot : 0);
  vehicle(c.m.kind, C[c.m.net] || C.lan, c.boom);
  if (crashed) { poly('#14181b', 36, -22, 24, -17, 30, -12, 23, -7, 36, -4); stroke('#dfe6e9', 1.4, 3, -26, 8, -22, 5, -21, 11, -19); }
  g.restore();
  if (c.result === 'baja') { rect(-c.d * 14 - 1, roof - 20, 2, 22, C.steel); poly(C.baja, -c.d * 14, roof - 20, -c.d * 33, roof - 13, -c.d * 14, roof - 6); }
  if (c.result === 'pasa') { disc(0, roof - 11, 7, C.pasa); stroke(C.night ? '#10201a' : '#fff', 2, -3, roof - 11, -.5, roof - 8.5, 3.5, roof - 14); }
  if (c.result === 'media' && c.state === 'scene') robber(48 + Math.max(0, 1 - c.t) * 70, c.t < 1, c.t);
  if (c.result === 'media' && c.state === 'fade') { g.translate(0, roof + 4); g.scale(.8, .8); robber(0, false, 0); }
  if (c.result === 'critica' && !c.boom) bomb(0, roof - 9, c.t);
  if (c.boom) {
    const q = (c.t - 2) / .5;
    if (q < 1 && c.state === 'scene') { g.globalAlpha = (1 - q) * (calm ? .4 : .9); disc(0, -18, 20 + q * 65, '#ffd98a'); disc(0, -18, 12 + q * 38, '#ff8a3c'); g.globalAlpha = alpha; }
    flames(c);
  }
  g.restore();
  // Nombre: siempre en los incidentes; en el tráfico normal, si hay lugar
  if (!stopped && !c.hover && cars.length > 15) return;
  const name = cut(c.m.who, 17) + (c.all.length > 1 ? ` ×${c.all.length}` : ''), size = Math.max(10.5, 11.5 * S), y = c.y + size + 1;
  g.font = font(size);
  const w = g.measureText(name).width + 8;
  g.globalAlpha = alpha;
  box(c.x - w / 2, y - size + 1, w, size + 4, 3, C.night ? 'rgba(10,15,18,.78)' : 'rgba(255,255,255,.88)');
  text(name, c.x, y + 1, size, C.text);
  if (c.m.sample && c.result) text('EJEMPLO', c.x, c.y - 66 * S, 11 * S, C.text);
  g.globalAlpha = 1;
}
function draw(now) {
  if (stale) { stale = false; g = backdrop.getContext('2d'); scenery(); g = screen2d; }
  g.save();
  g.drawImage(backdrop, 0, 0, W, H);
  if (shake && !calm) g.translate((Math.random() - .5) * shake * 14, (Math.random() - .5) * shake * 14);
  gateBack(now);
  for (const c of [...cars].sort((a, b) => a.y - b.y)) drawCar(c);
  for (const b of bits) {
    const smoke = b.kind === 'humo';
    g.globalAlpha = Math.max(0, b.life) * (smoke ? .5 : 1);
    disc(b.x, b.y, b.r * (smoke ? 1 : b.life), smoke ? '#7d8589' : b.life > .6 ? '#ffd24a' : '#f0682c');
  }
  g.globalAlpha = 1;
  gateFront(now);
  g.restore();
}
let last = 0;
function frame(ms) {
  const now = ms / 1000, dt = Math.min(.15, now - last);
  last = now;
  if (cv.clientWidth !== W || cv.clientHeight !== H) {
    const w = W, h = H; resize();
    for (const c of cars) { c.x *= W / w; c.x0 *= W / w; c.y0 *= H / h; c.y = laneY(c.state === 'go' ? c.lane : c.d > 0 ? 5 : 0); }  // cada uno sigue en su carril
  }
  if (!paused) step(dt, now);
  draw(now);
  requestAnimationFrame(frame);
}
function setPaused(p) {
  paused = p;
  $('pause').setAttribute('aria-pressed', p);
  $('pause').textContent = p ? 'Reanudar' : 'Pausar';
}
function sample(result) {
  const m = { sample: result, key: '', kind: result === 'critica' ? 'camion' : 'auto', t: Date.now() / 1000, dir: 'out', net: 'publica', who: 'ejemplo.exe', peer: 'ejemplo.test', port: 443, src: 'Ejemplo' };
  queue.unshift({ m, all: [m] });
  setPaused(false);
  if (innerWidth <= 760) $('stage').scrollIntoView({ behavior: calm ? 'auto' : 'smooth' });
}
function carAt(e) {
  const r = cv.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
  return cars.filter(c => Math.abs(c.x - x) < 44 * S && y < c.y + 16 && y > c.y - 50 * S).sort((a, b) => b.y - a.y)[0];
}
cv.addEventListener('pointermove', e => {
  const c = carAt(e), t = $('tip');
  for (const o of cars) o.hover = o === c;
  cv.classList.toggle('over', !!c);
  t.hidden = !c;
  if (!c) return;
  t.replaceChildren(el('b', {}, c.m.who), el('div', {}, c.m.peer ? `${c.m.dir === 'in' ? 'desde' : 'hacia'} ${peerText(c.m)}` : c.m.src), el('div', {}, c.result ? RESULT[c.result].name : 'Todavía no pasó el control'));
  t.style.left = Math.max(4, Math.min(W - t.offsetWidth - 6, c.x - t.offsetWidth / 2)) + 'px';
  t.style.top = Math.max(4, c.y - 62 * S - t.offsetHeight) + 'px';
});
cv.addEventListener('pointerleave', () => { $('tip').hidden = true; for (const c of cars) c.hover = false; });
cv.addEventListener('click', e => { const c = carAt(e); if (c) choose(c.m); });

/* ---------- Datos ---------- */
let boot = null, first = true;
const counted = new Map();  // alerta -> repeticiones ya mostradas
function arrive(m) {
  const k = known.get(m.key);
  if (!k) { known.set(m.key, { move: m, entry: null }); return enqueue(m); }
  const { move, entry } = k;
  Object.assign(move, { row: m.row, peer: m.peer });
  if (m.alert === move.alert) return;
  move.alert = m.alert;  // el veredicto llegó después, por ejemplo al conocerse la firma del programa
  if (!entry) return;  // todavía no cruzó el control
  if (--entry.n < 1) entries.splice(entries.indexOf(entry), 1);
  k.entry = null;
  enqueue(move);
}
function receive(s) {
  for (const t of ['alerts', 'flows', 'http']) for (const row of s[t]) revs[t] = Math.max(revs[t], row.rev);
  for (const a of s.alerts) alerts.set(a.id, a);
  const own = s.alerts.filter(a => !a.flow_id && !a.http_id);  // las demás viajan con su conexión
  if (first) {
    // Lo anterior va directo al registro; a la carretera entra lo que está abierto ahora.
    first = false;
    const old = [...s.flows.filter(f => f.end).map(MOVE.flows), ...s.http.map(MOVE.http), ...own.map(MOVE.alerts)].sort((a, b) => a.t - b.t);
    for (const m of old) {
      known.set(m.key, { move: m, entry: null });
      record(m);
      if (m.kind === 'camion') { counted.set(m.alert, m.row.count); entries[0].n = m.row.count; }
    }
    for (const f of s.flows) if (!f.end) arrive(MOVE.flows(f));
  } else {
    for (const f of s.flows) arrive(MOVE.flows(f));
    for (const h of s.http) arrive(MOVE.http(h));
    for (const a of own) if (a.count > (counted.get(a.id) || 0)) { counted.set(a.id, a.count); enqueue(MOVE.alerts(a)); }
  }
  if (known.size > 8000) for (const k of [...known.keys()].slice(0, 4000)) known.delete(k);
  for (const e of entries) e.result = resultOf(e.move);  // por si se marcó un falso positivo en el panel
  drawLog();
}
async function poll() {
  try {
    const r = await fetch(`/api/state?alerts=${revs.alerts}&flows=${revs.flows}&http=${revs.http}`);
    if (r.status === 401) return location.replace('/login');
    if (!r.ok) throw new Error(r.status);
    const s = await r.json();
    if (boot && boot !== s.boot) return location.reload();
    boot = s.boot;
    if (location.protocol === 'http:' && +location.port !== s.web_port) panelBase = `http://${location.hostname}:${s.web_port}`;
    $('to-panel').href = panelBase + '/';
    const bad = s.status.sources.filter(x => !x.ok);
    $('sources').replaceChildren(el('i', { class: bad.length ? 'bad' : 'good' }, bad.length ? 'Con problemas: ' : 'Vigilando: '),
      bad.length ? bad.map(x => `${x.name} (${cut(x.msg, 50)})`).join(', ') : s.status.sources.map(x => x.name).join(', '));
    receive(s);
  } catch (e) {
    console.error(e);
    $('sources').replaceChildren(el('i', { class: 'bad' }, 'Sin conexión con el SOC'));
  }
  setTimeout(poll, 1500);
}
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) return;
  for (const q of queue.splice(0)) q.all.forEach(record);
  drawLog();
});
$('pause').addEventListener('click', () => setPaused(!paused));
$('theme').addEventListener('click', () => setTheme(C.night ? 'light' : 'dark'));
setTheme(localStorage.getItem('theme') || 'dark');
renderSide(); resize(); requestAnimationFrame(frame); poll();
