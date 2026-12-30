'use strict';
// Cada movimiento que ve el SOC es un vehículo. Un choque significa «detectado», no «frenado».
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
const NEURON = { pasa: 'Un pulso verde recorre la fibra', baja: 'La neurona se pone azul', media: 'Neurona amarilla, con ondas', alta: 'Naranja, y se propaga', critica: 'Roja, y tiñe todo el equipo' };
let neural = localStorage.getItem('view') === 'neural';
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

/** Consumo actual del programa que maneja el vehículo, o undefined si ya terminó o no se sabe cuál es. */
let usage = new Map(), sources = [];
function usageOf(m) {
  if (m.sample) return { cpu: 3.2, mem: 420, odd: false };
  if (m.kind === 'camion' && m.image === undefined) {
    const ev = JSON.parse(m.row.evidence || '{}');
    m.image = ev.ProcessName || String(ev.Image || '').split(/[\\/]/).pop();
  }
  const name = m.kind === 'auto' ? m.row.proc : m.kind === 'moto' ? m.row.proc : m.image;
  if (!name) return;
  if (m.kind !== 'moto') return usage.get(m.src + '|' + name);
  return sources.map(s => usage.get(s + '|' + name)).find(Boolean);  // el proxy no dice de qué sistema vino
}
const es = (n, d) => n.toLocaleString('es', { maximumFractionDigits: d });
const cpuText = u => (u.cpu > 0 && u.cpu < .1 ? '<0,1' : es(u.cpu, u.cpu < 10 ? 1 : 0)) + ' %';
const memText = u => u.mem >= 1000 ? es(u.mem / 1024, 1) + ' GB' : es(u.mem, 0) + ' MB';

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
      el('td', { class: 'num' }, clock(e.t)), el('td', {}, el('span', { class: 'res' }, icon(e.result), RESULT[e.result].name)), el('td', {}, ...lookIcons(m), m.who, lookOf(m).admin ? el('span', { class: 'gold' }, ' · admin') : null),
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
  const guide = () => el('ul', { class: 'guide' }, ...KINDS.map(k => el('li', {}, el('span', { class: 'res' }, icon(k), neural ? NEURON[k] : RESULT[k].what), el('small', {}, `${RESULT[k].name}. ${RESULT[k].why}`),
    el('button', { class: 'mini', onclick: () => sample(k), 'aria-label': 'Ver ejemplo: ' + (neural ? NEURON[k] : RESULT[k].what) }, 'Ver ejemplo'))));
  const looks = [['Python', { run: 'python' }], ['PowerShell', { run: 'powershell' }], ['CMD', { run: 'cmd' }], ['Java', { run: 'java' }], ['Web', { run: 'html' }], ['Claude abrió Python', { run: 'python', ai: 'claude' }],
    ['PowerShell como admin', { run: 'powershell', admin: true }], ['Claude abrió CMD como admin', { run: 'cmd', ai: 'claude', admin: true }]];
  const drivers = () => [el('h3', {}, 'Quién lo maneja'), el('p', {}, neural ? 'El logo dice con qué se ejecutó. Si lo abrió una IA, lleva también el suyo. Dorado: corre como administrador.'
    : 'El logo de la puerta dice con qué se ejecutó. Si lo abrió una IA, el auto tiene cara y lleva también el logo de esa IA. Dorado: corre como administrador.'),
    el('div', { class: 'looks' }, ...looks.map(([name, look]) => el('button', { class: 'mini', onclick: () => sample('pasa', { run: null, ai: null, admin: false, ...look }) }, name)))];
  const caution = el('p', { class: 'dim' }, 'Detectar no es frenar: para pausar o terminar un programa, abrí su ficha y usá Responder. Y «pasó» quiere decir que ninguna regla lo marcó, no que sea seguro.');
  if (!m && neural) return $('side').replaceChildren(el('h2', {}, 'Cómo leerla'),
    el('p', {}, 'Al centro está tu equipo. Cada neurona es un programa y las de afuera son los equipos con los que habla. Tocá cualquiera para ver su ficha.'), guide(),
    el('p', {}, 'Pulsos: van hacia afuera si algo sale, y hacia el centro si entra.'),
    el('p', {}, 'Tamaño: la RAM que usa el programa. Brillo: su CPU. El anillo del centro es la CPU del equipo.'),
    el('p', {}, 'Línea de puntos: un programa abrió al otro. Se ven los últimos 15 minutos, primero lo más grave.'), ...drivers(), caution);
  if (!m) return $('side').replaceChildren(el('h2', {}, 'Cómo leerla'),
    el('p', {}, 'Los que van a la derecha salen de tu equipo; los que van a la izquierda entran. Todos pasan por el control del SOC.'),
    guide(),
    el('p', {}, 'Auto: conexión. Moto: petición web. Camión: algo que pasó dentro del equipo, como un programa, un archivo o un inicio de sesión.'),
    el('p', {}, 'Equipaje: la RAM y la CPU que usa ahora el programa. Las valijas crecen con el consumo y son rojas si está fuera de lo habitual. Va sin equipaje lo que ya terminó o no se sabe de qué programa es.'),
    ...drivers(),
    el('h3', {}, 'El paisaje'),
    el('p', {}, 'Nubes, lluvia o tormenta: en los últimos 15 minutos hubo una alerta media, alta o crítica que sigue abierta. El humo de la casa crece con la CPU, y es negro si un programa consume fuera de lo habitual. La patrulla llega a lo que conviene revisar pronto.'),
    caution);
  const r = resultOf(m), a = alertOf(m), f = m.kind === 'auto' && !m.sample ? m.row : {}, file = el('div', {}, m.sample ? '' : el('p', { class: 'dim' }, 'Buscando de dónde vino…'));
  if (!m.sample) fillFile(m, file);
  const load = usageOf(m), look = lookOf(m);
  const pairs = [['Tipo', KIND[m.kind]], ['Se ejecutó con', look.run && LOGOS[look.run].name], ['Lo abrió', look.ai && (look.ai === 'ia' ? 'Un asistente de IA' : `${LOGOS[look.ai].name} (IA)`)], ['Permisos', look.admin && el('span', { class: 'gold' }, 'Administrador')], ['Sentido', wayText(m)], ['Con quién', peerText(m)], ['IP', f.raddr],
    ['Red', { publica: 'Internet', lan: 'Red local' }[m.net]], ['Equipo', m.src], ['Consumo', load && `CPU ${cpuText(load)} · RAM ${memText(load)}${load.odd ? ', fuera de lo habitual' : ''}`], ['Firma', f.signer], ['Ruta', f.path], ['Comando', f.cmd], ['Hora', clock(m.t)]].filter(p => p[1] && !(m.kind === 'auto' && !m.sample && ['Ruta', 'Comando', 'Firma', 'IP', 'Red'].includes(p[0])));
  $('side').replaceChildren(...[el('button', { class: 'close', onclick: () => choose(null) }, 'Volver a la guía'),
    el('h2', {}, ...lookIcons(m), m.who), el('p', { class: 'res' }, icon(r), RESULT[r].name + (a ? ` (nivel ${a.level} de 15)` : '')),
    m.sample && el('p', {}, 'Esto es un ejemplo. No quedó en el registro.'),
    a && m.kind !== 'camion' && el('p', {}, a.title), a && el('p', {}, a.detail), a?.status === 'falso_positivo' && el('p', { class: 'dim' }, 'Lo marcaste como falso positivo.'),
    el('dl', {}, ...pairs.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])),
    m.sample || !a ? null : askAnalyst(a.id),
    m.sample ? null : responseBox(...rowOf(m)), file,
    a && el('h3', {}, 'Qué revisar'), a && el('ol', {}, ...JSON.parse(a.playbook).map(s => el('li', {}, s))),
    a && el('p', {}, el('a', { class: 'btn', href: `${panelBase}/#alerta=${a.id}` }, 'Decidir en el panel'))].filter(Boolean));
}

const rowOf = m => m.kind === 'camion' ? ['alerts', m.alert] : m.kind === 'moto' ? ['http', m.row.id] : ['flows', m.row.id];
async function fillFile(m, box) {
  const [kind, id] = rowOf(m);
  const d = await loadForensics(kind, id);
  if (!d) return box.replaceChildren(el('p', { class: 'dim' }, 'Ya no hay más datos de este movimiento.'));
  const ev = m.kind === 'camion' ? JSON.parse(m.row.evidence || '{}') : {}, listening = ev.LocalPort && !ev.RemoteIp;
  box.replaceChildren(...forensicNodes(d), ...[policyButtons({
    port: listening ? ev.LocalPort : m.kind === 'auto' ? m.port : '', way: listening ? 'escucha' : m.dir === 'in' ? 'entra' : 'sale', ip: d.remote?.ip, hash: d.script?.identity,
  })].filter(Boolean));
}

/* ---------- Carretera: movimiento ---------- */
const cv = $('road'), screen2d = cv.getContext('2d'), backdrop = document.createElement('canvas');
let g = screen2d, stale = true;  // el paisaje se dibuja una sola vez: alcanza para equipos lentos
let W = 0, H = 0, S = 1, C = {}, paused = false, shake = 0, lamp = { r: 'pasa', until: 0 }, lastSpawn = 0;
let cars = [], queue = [], bits = [];
const arms = [0, 0, 0, 0, 0, 0];  // barrera de cada carril: 0 baja, 1 levantada
/** Lo que el paisaje cuenta del equipo. storm: 0 despejado a 1 tormenta, según las alertas abiertas de los últimos 15 minutos. */
const world = { cpu: null, odd: 0, storm: 0, target: 0, light: 1, sun: null, flash: 0 };
const STAY = { media: 11, alta: 14, critica: 17 };  // segundos que queda a la vista cada incidente
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

const NIGHT = { sky0: '#0b1626', sky1: '#2a3f55', far: '#1b2c3e', near: '#142231', grass: '#1b3027', road: '#2b3137', edge: '#22272c', paint: '#a9b2b8', publica: '#6fa8d6', lan: '#b195d6', equipo: '#c3ccd1', glass: '#15202a', steel: '#75838c' };
const DAY = { sky0: '#5fa9d8', sky1: '#dcedf3', far: '#a3bdc9', near: '#7f9fae', grass: '#86ad78', road: '#5d666d', edge: '#4e565c', paint: '#f4f6f6', publica: '#4f93cf', lan: '#9a73c6', equipo: '#e6e7e1', glass: '#2f414e', steel: '#5a6972' };
const rgb = c => c[0] === '#' ? [1, 3, 5].map(i => parseInt(c.slice(i, i + 2), 16)) : c.match(/\d+/g).map(Number);
const mixed = new Map();
function mix(a, b, p) {
  p = Math.round(p * 50) / 50;
  const k = a + b + p;
  if (!mixed.has(k)) {
    if (mixed.size > 3000) mixed.clear();
    const x = rgb(a), y = rgb(b);
    mixed.set(k, `rgb(${x.map((v, i) => Math.round(v + (y[i] - v) * p)).join(',')})`);
  }
  return mixed.get(k);
}
const smooth = (x, a, b) => { const p = Math.max(0, Math.min(1, (x - a) / (b - a))); return p * p * (3 - 2 * p); };

const SKIES = { auto: 'Cielo: hora real', dia: 'Cielo: de día', noche: 'Cielo: de noche' };
let sky = SKIES[localStorage.getItem('sky')] ? localStorage.getItem('sky') : 'auto', skyAt = 0;
/** La hora real decide la luz, y dónde están el sol y la luna. */
function setSky() {
  const d = new Date(), h = d.getHours() + d.getMinutes() / 60;
  const light = sky === 'dia' ? 1 : sky === 'noche' ? 0 : smooth(h, 5.3, 7.3) * (1 - smooth(h, 17.6, 19.6));
  const up = h >= 6 && h < 18.6, p = up ? (h - 6) / 12.6 : ((h - 18.6 + 24) % 24) / 11.4;
  world.sun = sky === 'auto' ? { x: .06 + .88 * p, y: .8 - .66 * Math.sin(Math.PI * p), day: up } : { x: .3, y: .26, day: sky === 'dia' };
  $('sky').textContent = SKIES[sky];
  if (light === world.light && C.text) return;
  world.light = light; stale = true;
  for (const k in NIGHT) C[k] = mix(NIGHT[k], DAY[k], light);
  C.night = light < .45;
  C.text = C.night ? '#eef3f4' : '#1b2529';
  C.window = C.night ? '#e9c46a' : '#d7e8ee';
  C.median = '#d9a92b';
  Object.assign(C, { pasa: css('--ok'), baja: css('--f-baja'), media: css('--f-media'), alta: css('--f-alta'), critica: css('--f-critica') });
}
function resize() {
  const d = devicePixelRatio || 1;
  W = cv.clientWidth; H = cv.clientHeight; S = Math.max(.62, Math.min(1.25, H / 430, W / 900 + .25));
  for (const c of [cv, backdrop]) { c.width = W * d; c.height = H * d; c.getContext('2d').setTransform(d, 0, 0, d, 0, 0); }
  stale = true;
}
const horizon = () => H * .43, laneH = () => H * .51 / 6, laneY = i => horizon() + laneH() * (i + .78), gate = () => W / 2;
/** El control cruza en diagonal: cada carril lo encuentra un poco más a la izquierda que el anterior. */
const gateX = lane => gate() + (26 - 52 * (lane + .78) / 6.2) * S;
// Carriles 0 y 5: banquinas para los incidentes. 1 y 2 entran (hacia la izquierda), 3 y 4 salen.
const slots = () => Math.max(1, Math.min(5, Math.floor((W / 2 - 60 * S) / (158 * S))));
const slotX = c => gate() + c.d * Math.min(W / 2 - 50 * S, (130 + c.slot * 158) * S);

function enqueue(m) {
  Neural.feed(m, neural && !document.hidden);
  if (document.hidden || neural) {  // sin carretera no hay control que lo registre
    record(m);
    const result = resultOf(m);
    if (neural && STAY[result]) announce({ m, result });
    return drawLog();
  }
  const same = queue.find(q => !q.m.sample && q.m.who === m.who && q.m.peer === m.peer && q.m.dir === m.dir && q.m.alert === m.alert);
  if (same) same.all.push(m);
  else if (resultOf(m) === 'pasa') queue.push({ m, all: [m] });
  else queue.unshift({ m, all: [m] });
  while (queue.length > 60) queue.pop().all.forEach(record);
}
const freeLanes = d => (d > 0 ? [3, 4] : [1, 2]).filter(l => !cars.some(c => c.lane === l && c.state === 'go' && (d > 0 ? c.x : W - c.x) < 70 * S));
/** El mismo programa maneja siempre el mismo vehículo. */
const hash = s => { let h = 7; for (const ch of s) h = (h * 31 + ch.codePointAt(0)) >>> 0; return h; };
function spawn(now) {
  if (now - lastSpawn < (queue.length > 15 ? .18 : .45)) return;
  const dirOf = q => q.m.dir === 'in' ? -1 : 1, i = queue.findIndex(q => freeLanes(dirOf(q)).length);
  if (i < 0) return;
  const q = queue.splice(i, 1)[0], d = dirOf(q), free = freeLanes(d), lane = free[Math.floor(Math.random() * free.length)], v = (W / 8 + 70) * (.85 + Math.random() * .3);
  const id = hash(q.m.who);
  cars.push({ ...q, d, lane, x: d > 0 ? -40 * S : W + 40 * S, y: laneY(lane), v, s: v * .9, body: BODIES[id % BODIES.length], tone: (id >> 4) % 5 / 10 - .2, state: 'go', t: 0, a: 1, rot: 0, tilt: 0, roll: 0, wait: 0, result: null, slot: null });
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
/** Conducir: acelerar, frenar detrás de otro, detenerse en el control y cambiar de carril para pasar. */
function drive(c, dt, now) {
  const gap = Math.min(1e9, ...cars.filter(o => o !== c && o.lane === c.lane && o.state === 'go').map(o => (o.x - c.x) * c.d).filter(x => x > 0));
  let want = c.v * Math.max(0, Math.min(1, (gap - 80 * S) / (55 * S)));
  if (!c.result) {
    const dist = (gateX(c.lane) - c.x) * c.d - 50 * S;
    const line = cars.filter(o => !o.result && o.lane === c.lane).length;
    if (queue.length > 3 || line > 2) {  // con tráfico no se detienen, solo bajan la velocidad
      if (dist < 90 * S) want = Math.min(want, c.v * .6);
      if (dist < 50 * S) c.pass = true;
      if (dist <= 0) check(c, now);
    } else {
      want = Math.min(want, Math.max(0, dist * 3));
      if (dist < 4 * S) { c.wait += dt; c.pass = c.wait > .15; if (c.wait > .4) check(c, now); }
    }
    if (c.state !== 'go') return;
  } else if (gap < 120 * S && Math.abs(c.x - gate()) > 90 * S) {
    const other = { 1: 2, 2: 1, 3: 4, 4: 3 }[c.lane];
    if (!cars.some(o => o !== c && o.lane === other && o.state === 'go' && Math.abs(o.x - c.x) < 95 * S)) c.lane = other;
  }
  const change = Math.max(-c.v * 5 * dt, Math.min(c.v * 1.7 * dt, want - c.s));
  c.s = Math.max(0, c.s + change);
  c.brake = want < c.s - c.v * .04 || c.s < 2;
  if (dt) c.tilt += (change / dt / c.v * -.012 - c.tilt) * Math.min(1, dt * 8);
  c.x += c.d * c.s * dt;
  c.y += (laneY(c.lane) - c.y) * Math.min(1, dt * 3.5);
}
function moveCar(c, dt, now) {
  c.t += dt;
  const from = c.x;
  if (c.state === 'go') {
    drive(c, dt, now);
    if (c.x < -60 * S || c.x > W + 60 * S) c.dead = true;
  } else if (c.state === 'pull') {
    const p = Math.min(1, c.t / (c.result === 'alta' ? 1 : 1.5)), e = 1 - (1 - p) ** 2;
    c.x = c.x0 + (slotX(c) - c.x0) * e;
    c.y = c.y0 + (laneY(c.d > 0 ? 5 : 0) - c.y0) * smooth(p, .15, .95);
    if (c.result === 'alta') c.rot = Math.sin(p * 9) * .12;
    if (p === 1) {
      c.state = 'scene'; c.t = 0;
      if (c.result === 'alta') {
        c.rot = -.13; shake = .25;
        puff(c.x + 32 * S * c.d, c.y - 14 * S, 16, 'chispa'); puff(c.x + 30 * S * c.d, c.y - 14 * S, 8, 'humo', .4);
      }
    }
  } else if (c.state === 'scene') {
    c.x = slotX(c); c.y = laneY(c.d > 0 ? 5 : 0);
    if (c.result === 'critica' && !c.boom && c.t > 2) {
      c.boom = true; shake = .7;
      puff(c.x, c.y - 15 * S, 34, 'fuego', 1.5); puff(c.x, c.y - 15 * S, 14, 'humo');
    }
    if ((c.result === 'alta' || c.boom) && Math.random() < dt * (calm ? 1 : 5))
      bits.push({ x: c.x + c.d * (c.boom ? Math.random() * 30 - 15 : 26) * S, y: c.y - 20 * S, vx: 6, vy: -28 * S, r: 5 * S, life: 1, kind: 'humo' });
    if (c.result !== 'media' && c.t > 3) patrol(c, dt);
    if (c.t > STAY[c.result]) Object.assign(c, { state: 'fade', t: 0, slot: null });
  } else {
    c.a = 1 - c.t / 1.2;
    if (c.result === 'media') c.x += c.d * c.v * .8 * dt;
    if (c.a <= 0) c.dead = true;
  }
  c.roll += Math.abs(c.x - from) / (7 * S);
}
/** La patrulla llega a lo que hay que revisar pronto: alta y crítica. */
function patrol(c, dt) {
  const goal = c.x - c.d * 76 * S, side = laneY(c.d > 0 ? 5 : 0), road = laneY(c.d > 0 ? 4 : 1);
  c.cop ||= { x: c.d > 0 ? -50 * S : W + 50 * S, y: road, t: 0, roll: 0 };
  const p = c.cop, left = (goal - p.x) * c.d, v = Math.min(W * .5, Math.max(0, left * 2.4));
  p.t += dt; p.x += c.d * v * dt; p.roll += v * dt / (7 * S);
  p.y = side + (road - side) * smooth(left, 20 * S, 150 * S);
}
function step(dt, now) {
  spawn(now);
  for (const c of cars) moveCar(c, dt, now);
  cars = cars.filter(c => !c.dead);
  for (let i = 1; i < 5; i++) {
    const near = c => { const past = (c.x - gateX(i)) * c.d; return past > -130 * S && past < 50 * S; };
    const open = cars.some(c => c.lane === i && c.pass && (c.state === 'go' || c.state === 'pull') && near(c));
    arms[i] += ((open ? 1 : 0) - arms[i]) * Math.min(1, dt * (open ? 11 : 4));
  }
  world.storm += (world.target - world.storm) * Math.min(1, dt * .35);
  world.flash = Math.max(0, world.flash - dt * 2.5);
  if (!calm && world.storm > .85 && Math.random() < dt / 9) world.flash = .5;
  if (world.cpu != null && Math.random() < dt * (.4 + world.cpu / 11) * (calm ? .4 : 1)) {
    const [x, y] = chimney();
    bits.push({ x, y, vx: 5 + Math.random() * 6, vy: -(12 + world.cpu * .25) * S, r: (2 + world.cpu / 22) * S, life: 1, kind: world.odd ? 'hollin' : 'vapor' });
  }
  for (const b of bits) {
    b.x += b.vx * dt; b.y += b.vy * dt;
    if (SMOKE[b.kind]) { b.life -= dt * .55; b.r += 9 * S * dt; b.vx *= .97; }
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
const halo = (x, y, r, color, a) => { const l = g.createRadialGradient(x, y, 0, x, y, r); l.addColorStop(0, `rgba(${color},${a})`); l.addColorStop(1, `rgba(${color},0)`); disc(x, y, r, l); };
const stroke = (color, width, ...p) => { g.strokeStyle = color; g.lineWidth = width; g.lineCap = g.lineJoin = 'round'; g.beginPath(); for (let i = 0; i < p.length; i += 2) g.lineTo(p[i], p[i + 1]); g.stroke(); };
const font = size => `600 ${size}px "Segoe UI", system-ui, sans-serif`;
const text = (s, x, y, size, fill, align = 'center') => { g.font = font(size); g.textAlign = align; g.fillStyle = fill; g.fillText(s, x, y); };
const noise = i => { const v = Math.sin(i * 127.1) * 43758.5; return v - Math.floor(v); };
const SMOKE = { humo: '#7d8589', vapor: '#c9d2d7', hollin: '#3a3f43' };

const house = () => ({ x: Math.max(16, W * .05), w: 96 * S, h: 46 * S, ground: horizon() - 12 * S });
const chimney = () => { const q = house(); return [q.x + q.w * .77, q.ground - q.h - 31 * S]; };
/** El cielo cambia todo el tiempo, por eso va aparte del paisaje. */
function heaven(now) {
  const T = horizon(), { light, storm, sun } = world, dusk = 4 * light * (1 - light), grey = light > .4 ? '#76848e' : '#18212a';
  const l = g.createLinearGradient(0, 0, 0, T);
  l.addColorStop(0, mix(C.sky0, grey, storm * .8)); l.addColorStop(.55, mix(mix(C.sky0, C.sky1, .55), grey, storm * .7));
  l.addColorStop(1, mix(mix(C.sky1, '#ef9a5b', dusk * .75), grey, storm * .55));
  rect(-20, -20, W + 40, T + 40, l);
  for (let i = 0; i < 46 && light < .5; i++) {
    g.globalAlpha = Math.max(0, (.4 + noise(i + 9) * .4 + (calm ? 0 : Math.sin(now * 1.3 + i * 5) * .12)) * (1 - light * 2) * (1 - storm * .9));
    disc(noise(i) * W, noise(i + 50) * T * .6, .6 + noise(i + 20) * .7, '#fff');
  }
  const x = sun.x * W, y = sun.y * T, r = (sun.day ? 17 : 14) * S;
  g.globalAlpha = 1 - storm * .75; halo(x, y, r * 3, sun.day ? '255,233,168' : '207,219,230', sun.day ? .6 : .3);
  disc(x, y, r, sun.day ? '#fbdc7c' : '#e8ecef');
  if (!sun.day) for (const [dx, dy, q] of [[-4, -3, 3], [4, 2, 2.2], [-1, 6, 1.8]]) disc(x + dx * S, y + dy * S, q * S, '#cdd5db');
  const cloud = mix(mix('#33465a', '#ffffff', light), grey, storm * .85), many = 3 + Math.round(storm * 6);
  for (let i = 0; i < many; i++) {
    const span = W + 260 * S, cx = (noise(i + 31) * span + (calm ? 0 : now * (4 + noise(i) * 6))) % span - 130 * S, cy = T * (.08 + noise(i + 70) * .3), k = (14 + noise(i + 5) * 12) * S;
    g.globalAlpha = .3 + storm * .5;
    g.fillStyle = cloud; g.beginPath();
    for (const [dx, dy, q] of [[-1.5, .2, .75], [-.6, -.35, 1], [.5, -.2, 1.15], [1.6, .2, .8]]) { g.moveTo(cx + dx * k + q * k, cy + dy * k); g.arc(cx + dx * k, cy + dy * k, q * k, 0, 7); }
    g.fill();
  }
  g.globalAlpha = 1;
}
function scenery() {
  const T = horizon(), L = laneH(), { x: hx, w: hw, h: hh, ground } = house();
  g.clearRect(0, 0, W, H);
  // La red e Internet: una ciudad a la derecha
  for (const [layer, color, tall] of [[0, C.far, .62], [1, C.near, .42]]) {
    for (let i = layer * 40, x = W * .6 + layer * 14; x < W + 30; i++) {
      const w = (24 + noise(i) * 30) * S, h = T * tall * (.45 + noise(i + 7) * .55) * (.55 + .45 * Math.min(1, (x - W * .55) / (W * .3)));
      rect(x, ground - h, w + 1, h, color); rect(x, ground - h, w * .22, h, 'rgba(255,255,255,.05)');
      if (noise(i + 13) > .6) rect(x + w * .5, ground - h - 11 * S, 1.6 * S, 11 * S, color);
      if (layer) for (let wy = ground - h + 7 * S; wy < ground - 8 * S; wy += 10 * S) for (let wx = x + 5 * S; wx < x + w - 6 * S; wx += 9 * S) if (noise(Math.round(wx * 3 + wy)) > .55) rect(wx, wy, 4 * S, 5 * S, C.window);
      x += w + 2 * S;
    }
  }
  for (let i = 0; i < 7; i++) {
    const x = Math.max(hx + hw + 24 * S, W * .2) + (i + noise(i + 3) * .4) * W * .05, r = (9 + noise(i) * 7) * S, leaf = mix(C.grass, C.far, .45);
    if (x > gate() - 60 * S) break;
    rect(x - 1.5 * S, ground - r * 1.6, 3 * S, r * 1.6, C.near);
    disc(x, ground - r * 2, r, leaf); disc(x - r * .5, ground - r * 1.6, r * .7, leaf); disc(x + r * .3, ground - r * 2.3, r * .55, mix(C.grass, '#ffffff', .1));
  }
  // Tu equipo: una casa a la izquierda
  rect(hx + hw * .7, ground - hh - 31 * S, 12 * S, 30 * S, mix(C.near, '#7a4a3a', .4));
  rect(hx, ground - hh, hw, hh, mix(C.near, '#c9b79a', .25));
  poly(mix(C.far, '#7a3f35', .4), hx - 9 * S, ground - hh, hx + hw / 2, ground - hh - 32 * S, hx + hw + 9 * S, ground - hh);
  for (const x of [hx + 12 * S, hx + hw - 30 * S]) { rect(x, ground - hh + 13 * S, 18 * S, 15 * S, C.window); rect(x + 8.4 * S, ground - hh + 13 * S, 1.4 * S, 15 * S, C.near); }
  rect(hx + hw / 2 - 8 * S, ground - 28 * S, 16 * S, 28 * S, C.far); disc(hx + hw / 2 + 4 * S, ground - 13 * S, 1.3 * S, C.window);
  const grass = g.createLinearGradient(0, ground, 0, H);
  grass.addColorStop(0, C.grass); grass.addColorStop(1, mix(C.grass, '#000000', .25));
  rect(-20, ground, W + 40, H - ground + 20, grass);
  rect(-20, T, W + 40, L * 6, C.edge);
  const tar = g.createLinearGradient(0, T, 0, T + L * 6);
  tar.addColorStop(0, mix(C.road, '#ffffff', .05)); tar.addColorStop(1, mix(C.road, '#000000', .12));
  rect(-20, T + L, W + 40, L * 4, tar);
  for (const i of [1.5, 2.5, 3.5, 4.5]) rect(-20, T + L * i - L * .16, W + 40, L * .42, 'rgba(0,0,0,.05)');  // huella oscura que dejan las ruedas
  for (const i of [1, 5]) rect(-20, T + L * i - 1, W + 40, 2, C.paint);
  for (const i of [2, 4]) for (let x = 0; x < W; x += 44 * S) rect(x, T + L * i - 1, 20 * S, 2, C.paint);
  for (const dy of [-3, 2]) rect(-20, T + L * 3 + dy, W + 40, 2, C.median);
  for (const i of [1, 2, 3, 4]) rect(gateX(i) + (i < 3 ? 12 : -12) * S - 1.5 * S, T + L * i + 3, 3 * S, L - 6, C.paint);  // línea de detención
  for (let x = 90 * S; x < W; x += 190 * S) {  // alumbrado
    if (Math.abs(x - gate()) < 90 * S) continue;
    stroke(C.steel, 2.4 * S, x, T + 2, x, T - 58 * S, x + 14 * S, T - 62 * S);
    if (!C.night) continue;
    disc(x + 15 * S, T - 61 * S, 2.6 * S, '#ffe7a8');
    const glow = g.createRadialGradient(x + 15 * S, T + L * .8, 0, x + 15 * S, T + L * .8, 78 * S);
    glow.addColorStop(0, 'rgba(255,226,150,.16)'); glow.addColorStop(1, 'rgba(255,226,150,0)');
    rect(x - 65 * S, T, 160 * S, L * 2.4, glow);
  }
  text('← ENTRA', 12, T + L * .66, 12 * S, C.paint, 'left'); text('SALE →', W - 12, T + L * 5.66, 12 * S, C.paint, 'right');
}
/** Nombres del paisaje, con fondo propio para que se lean con cualquier cielo. */
function signs() {
  const q = house(), size = Math.max(12, 13 * S);
  const sign = (s, x, y, right) => {
    g.font = font(size);
    const w = g.measureText(s).width + 12, left = right ? x - w : Math.max(4, x - w / 2);
    box(left, y - size - 1, w, size + 8, 4, C.night ? 'rgba(10,15,18,.55)' : 'rgba(255,255,255,.72)');
    text(s, left + 6, y + 1, size, C.text, 'left');
  };
  sign('Tu equipo' + (world.cpu == null ? '' : ` · CPU ${Math.round(world.cpu)} %`), q.x + q.w / 2, q.ground - q.h - 58 * S);
  sign('Red e Internet', W - 10, q.ground - horizon() * .68, true);
}
/** El control cruza la calzada en diagonal: poste del fondo detrás de los autos, poste del frente delante. */
function gatePlan(now) {
  return { xb: gate() + 26 * S, yb: horizon(), xf: gate() - 26 * S, yf: H * .94, h: 74 * S, on: now < lamp.until };
}
function gateBack(now) {
  const { xb, yb, xf, yf, h, on } = gatePlan(now);
  g.globalAlpha = !on ? .06 : lamp.r === 'pasa' ? .13 : .34;
  poly(C[lamp.r], xb, yb, xb, yb - h, xf, yf - h, xf, yf);
  g.globalAlpha = 1;
  rect(xb - 4 * S, yb - h, 8 * S, h, C.steel);
}
/** Barrera de un carril. Siempre se levanta: el SOC mira, no bloquea. */
function arm(i) {
  const L = laneH(), x = gateX(i), y = horizon() + L * i - 1 * S, up = arms[i], a = (.5 - up) * Math.PI, len = L * (.92 + up * .25);
  const ex = x + Math.cos(a) * len * .5 - (1 - up) * 5 * S, ey = y + Math.sin(a) * len;
  box(x - 4 * S, y - 8 * S, 8 * S, 12 * S, 2, C.median);
  stroke('#f2f3f0', 3.6 * S, x, y - 5 * S, ex, ey - 3 * S);
  g.setLineDash([5 * S, 6 * S]); g.lineCap = 'butt'; g.strokeStyle = '#d23b33'; g.lineWidth = 3.6 * S;
  g.beginPath(); g.moveTo(x, y - 5 * S); g.lineTo(ex, ey - 3 * S); g.stroke(); g.setLineDash([]);
}
function gateFront(now) {
  const { xb, yb, xf, yf, h, on } = gatePlan(now), w = 126 * S;
  poly(C.steel, xf - 4 * S, yf - h, xb - 4 * S, yb - h, xb + 4 * S, yb - h, xf + 4 * S, yf - h);
  rect(xf - 5 * S, yf - h, 10 * S, h, C.steel); rect(xf - 5 * S, yf - h, 3 * S, h, 'rgba(255,255,255,.18)');
  box(xb - w / 2, yb - h - 26 * S, w, 28 * S, 4 * S, '#0e1519');
  text('TOLLWATCH', xb - 9 * S, yb - h - 8 * S, 12 * S, '#eef3f4');
  disc(xb + w / 2 - 12 * S, yb - h - 12 * S, 5 * S, on ? C[lamp.r] : C.pasa);
}

/* Vehículos de costado: origen en el piso, entre las ruedas, y el frente a la derecha. */
const nose = y => `L30,${y}Q34.5,${y + 1.5} 34.5,-10L34.5,-7Q34,-5 31,-5L-31,-5Q-34.5,-5 -34.5,-8Z`;
const BODIES = [  // techo, silueta y vidrios: sedán, compacto, todoterreno, furgoneta y camioneta
  { roof: -31, face: [-13, -30, 26, 10.5], body: 'M-34.5,-8L-34,-17Q-32,-19.5 -25,-20Q-16,-30.5 -7,-31L4,-31Q12,-30.5 19,-20' + nose(-17.5), glass: ['M-20,-20Q-14,-27.5 -7,-28.4L-3,-28.4L-3,-20Z', 'M0,-20L0,-28.4L4,-28.4Q10,-28 15.5,-20Z'] },
  { roof: -32, face: [-22, -30.5, 30, 11], body: 'M-32,-8L-32.5,-19Q-30,-31 -21,-32L2,-32Q10,-31.5 18,-20.5' + nose(-17.5), glass: ['M-27.5,-20Q-25.5,-28.6 -20,-29.3L-7,-29.3L-7,-20Z', 'M-4,-20L-4,-29.3L2,-29.3Q8.5,-29 14.5,-20Z'] },
  { roof: -36, face: [-25, -34.5, 32, 12], body: 'M-34.5,-8L-34.5,-21Q-33,-34.5 -29,-36L4,-36Q11,-35.5 17.5,-23.5' + nose(-20.5), glass: ['M-30,-23Q-29,-32 -26,-33L-13,-33L-13,-23Z', 'M-10,-23L-10,-33L3,-33Q8.5,-32.5 13.5,-23Z'] },
  { roof: -40, face: [-14, -37.5, 32, 14], body: 'M-35,-8L-35.5,-36Q-35.5,-40 -31,-40L11,-40Q19,-39.5 26,-23' + nose(-19), glass: ['M6,-24L6,-36L11,-36Q16,-35.5 21,-24Z'] },
  { roof: -32, face: [-4, -31.5, 21, 11], body: 'M-34.5,-8L-34.5,-20.5L-6,-20.5L-3,-31.5Q-2,-32.5 0,-32.5L9,-32.5Q14,-32 19.5,-20.5' + nose(-18.5), glass: ['M-1.5,-21L0.5,-29.6L8.5,-29.6Q12,-29 16,-21Z'] },
].map(b => ({ roof: b.roof, face: b.face, body: new Path2D(b.body), glass: b.glass.map(p => new Path2D(p)) }));
function wheel(x, roll, r = 7) {
  disc(x, 1 - r, r, '#14181b'); disc(x, 1 - r, r * .58, '#aab3b8'); disc(x, 1 - r, r * .5, '#5f696f');
  g.strokeStyle = '#c4ccd0'; g.lineWidth = 1.3; g.beginPath();
  for (let i = 0; i < 5; i++) { const a = roll + i * 1.2566; g.moveTo(x, 1 - r); g.lineTo(x + Math.cos(a) * r * .52, 1 - r + Math.sin(a) * r * .52); }
  g.stroke(); disc(x, 1 - r, 1.3, '#dfe4e6');
}
function paintOf(color, top) {
  const l = g.createLinearGradient(0, top, 0, -4);
  l.addColorStop(0, mix(color, '#ffffff', .34)); l.addColorStop(.45, color); l.addColorStop(1, mix(color, '#000000', .38));
  return l;
}
function beam(x, y) {
  if (!C.night && world.storm < .5) return;
  const l = g.createLinearGradient(x, 0, x + 74, 0);
  l.addColorStop(0, 'rgba(255,240,190,.34)'); l.addColorStop(1, 'rgba(255,240,190,0)');
  poly(l, x, y - 1.5, x + 74, y - 9, x + 74, 2, x, y + 3);
}
/** Cara de robot en lugar de vidrios: lo abrió una IA. */
function face(c, x, y, w, h) {
  const shut = !calm && (c.t + hash(c.m.who) % 5) % 3.7 < .13, ex = w * .2, ey = y + h * .4, r = Math.min(3, h * .22);
  box(x, y, w, h, Math.min(4, h * .35), '#0a1c25'); g.strokeStyle = '#5fe3f5'; g.lineWidth = 1; g.stroke();
  for (const s of [-1, 1]) { if (shut) rect(x + w / 2 + s * ex - r, ey - .5, r * 2, 1.1, '#7ff3ff'); else { halo(x + w / 2 + s * ex, ey, r * 2.2, '95,227,245', .55); disc(x + w / 2 + s * ex, ey, r, '#b9fbff'); disc(x + w / 2 + s * ex + .7, ey, r * .42, '#0a1c25'); } }
  g.strokeStyle = '#7ff3ff'; g.lineWidth = 1.2; g.lineCap = 'round'; g.beginPath(); g.arc(x + w / 2, y + h * .56, w * .13, .35, Math.PI - .35); g.stroke();
}
/** Calcomanías de la puerta o de la caja: con qué se ejecutó y qué IA lo abrió. */
function decals(c) {
  const l = c.look, list = [l.run, l.ai].filter(Boolean), at = { camion: [[-28, -25, 10], [-6, -25, 10]], moto: [[-1, -17, 7.5], [11, -14, 7]] }[c.m.kind] || (list.length > 1 ? [[-9, -12.5, 8.5], [9, -12.5, 8.5]] : [[0, -12.5, 9]]);
  if (l.ai) { if (c.m.kind === 'camion') face(c, 18, -30, 16, 11); else if (c.m.kind === 'moto') face(c, -1, -41, 11, 8.5); else face(c, ...c.body.face); }
  if (c.d < 0) list.reverse();  // leídos de izquierda a derecha, siempre primero con qué se ejecutó
  list.forEach((key, i) => decal(g, key, ...at[i], c.d));
}
/** Destello que recorre la carrocería dorada. */
function shine(c, top) {
  const q = calm ? .5 : c.t * .55 % 1.6, x = -30 + q * 60, y = top + 5 + Math.sin(q * 5) * 3, r = q > 1 ? 0 : 5 * Math.sin(q * Math.PI);
  if (r > .5) { stroke('rgba(255,252,225,.95)', 1.3, x - r, y, x + r, y); stroke('rgba(255,252,225,.95)', 1.3, x, y - r, x, y + r); }
}
function vehicle(c, color) {
  const kind = c.m?.kind || 'auto', alpha = g.globalAlpha, truck = kind === 'camion', front = truck ? 37 : 34, burnt = c.boom, roll = c.roll || 0;
  if (burnt) color = '#55504c';
  g.globalAlpha = alpha * .32; g.fillStyle = '#000'; g.beginPath(); g.ellipse(0, 1, kind === 'moto' ? 23 : 39, 4, 0, 0, 7); g.fill(); g.globalAlpha = alpha;
  if (kind === 'moto') {
    const suit = mix(color, '#000000', .45);
    wheel(-15, roll, 7.5); wheel(15, roll, 7.5);
    stroke(C.steel, 2, 15, -7, 9, -23, 13, -25); stroke('#2a3136', 4, -15, -7, -3, -9, 5, -10);
    g.fillStyle = paintOf(color, -22); g.beginPath(); g.moveTo(-17, -17); g.quadraticCurveTo(-6, -15, -2, -18); g.quadraticCurveTo(5, -24, 11, -20); g.lineTo(6, -11); g.lineTo(-6, -11); g.closePath(); g.fill();
    stroke('#2b343a', 5, -4, -17, 3, -13, 1, -7); stroke(suit, 8, -4, -20, 2, -30); stroke(suit, 3.4, 1, -28, 9, -23);
    disc(4, -36, 5.4, color); g.fillStyle = C.glass; g.beginPath(); g.ellipse(6.6, -36, 2.8, 2.4, 0, 0, 7); g.fill();
    if (c.look && !burnt) { decals(c); if (c.look.admin) shine(c, -24); }
    box(13, -23, 4, 4, 2, '#fff3c4'); box(-19, -18, 3, 3, 1, c.brake ? '#ff5a4d' : '#a8322b');
    return beam(18, -21);
  }
  g.save(); g.translate(0, calm ? 0 : Math.sin(roll * .8) * .35); g.rotate(c.tilt || 0);
  if (truck) {
    box(-39, -40, 52, 32, 2, paintOf(color, -40));
    for (const x of [-29, -19, -9, 1]) rect(x, -38, 1, 28, 'rgba(0,0,0,.16)');
    rect(-39, -11, 74, 5, '#262d32');
    g.fillStyle = burnt ? color : paintOf(c.look?.admin ? color : mix(C.steel, C.publica, .35), -31); g.beginPath();
    g.moveTo(15, -8); g.lineTo(15, -29); g.quadraticCurveTo(15, -32, 18, -32); g.lineTo(27, -32); g.quadraticCurveTo(31, -32, 33, -26); g.lineTo(37, -17); g.lineTo(37, -8); g.closePath(); g.fill();
    poly(C.glass, 22, -29, 27.5, -29, 31.5, -19, 22, -19); poly('rgba(255,255,255,.22)', 24, -29, 26, -29, 24, -19, 22, -19);
  } else {
    const b = c.body || BODIES[0];
    g.fillStyle = burnt ? color : paintOf(color, b.roof); g.fill(b.body);
    g.fillStyle = C.glass; for (const p of b.glass) g.fill(p);
    if (!burnt) {
      stroke('rgba(255,255,255,.28)', 1, -30, -17.4, 29, -15.6);
      stroke('rgba(0,0,0,.25)', .8, -2, -20, -2, -8); rect(2, -15, 4, 1.3, 'rgba(0,0,0,.35)');
      rect(-33, -7.5, 66, 2.5, 'rgba(0,0,0,.35)');
    }
    for (const x of [-20, 20]) disc(x, -6, 8.6, 'rgba(12,16,18,.85)');
  }
  if (!burnt) {
    const tail = truck ? -39 : -34.5;
    box(front - 4, -15.5, 4.5, 4, 1.5, '#fff6d2'); box(tail, -15.5, 3, 5, 1, c.brake || c.state === 'scene' ? '#ff4a3d' : '#a8322b');
    if (c.brake) { g.globalAlpha = alpha * .35; disc(tail, -13, 6, '#ff4a3d'); g.globalAlpha = alpha; }
    if (c.look) { decals(c); if (c.look.admin) shine(c, truck ? -38 : c.body.roof); }
    if (c.state === 'pull' && Math.sin(c.t * 9) > 0) { disc(front - 5, -10, 2.4, '#ffb02e'); disc(-32, -9, 2.4, '#ffb02e'); }
  }
  g.restore();
  for (const x of truck ? [-28, -13, 26] : [-20, 20]) wheel(x, roll);
  if (!burnt) beam(front, -13);
}
const topOf = c => ({ camion: -41, moto: -19 }[c.m.kind] || c.body.roof);
/** Equipaje: una valija con la RAM y otra con la CPU. Crecen con el consumo, y son rojas si el programa se sale de lo habitual. */
function bags(c) {
  const u = c.load;
  if (!u || c.boom) return [];
  const grow = (v, small, big) => Math.max(0, Math.min(1, Math.log(Math.max(v, small) / small) / Math.log(big / small)));
  return [['RAM ' + memText(u), grow(u.mem, 50, 8000), '#8a5a33'], ['CPU ' + cpuText(u), grow(u.cpu, .5, 50), '#2f6f73']]
    .map(([label, p, color]) => ({ label, w: 54 + p * 8, h: 12 + p * 4, color: u.odd ? '#b3362c' : color }));
}
const loadHeight = c => bags(c).reduce((sum, b) => sum + b.h + .8, 0) + (c.load && !c.boom ? 2 : 0);
function luggage(c) {
  const list = bags(c);
  if (!list.length) return;
  const x = { camion: -12, moto: -25 }[c.m.kind] ?? -4;
  let y = topOf(c) - 1.5;
  rect(x - 23, y, 46, 1.5, '#20272c'); for (const dx of [-17, 16]) rect(x + dx, y, 1.6, 3, '#20272c');  // portaequipaje
  for (const b of list) {
    box(x - b.w / 2, y - b.h, b.w, b.h, 2.4, b.color);
    rect(x - b.w / 2 + 1.5, y - b.h + .8, b.w - 3, 1, 'rgba(255,255,255,.28)'); rect(x - b.w / 2 + 1, y - 1.6, b.w - 2, 1.4, 'rgba(0,0,0,.28)');
    for (const s of [-1, 1]) rect(x + s * (b.w / 2 - 2.6) - .8, y - b.h, 1.6, b.h, 'rgba(0,0,0,.3)');  // correas
    g.save(); g.translate(x, y - b.h / 2 + 3); g.scale(c.d, 1); text(b.label, 0, .4, 9.8, '#ffffff'); g.restore();
    y -= b.h + .8;
  }
  g.strokeStyle = '#20272c'; g.lineWidth = 1.4; g.beginPath(); g.arc(x, y + 1, 4, Math.PI, 0); g.stroke();  // manija
}
function robber(x, running, t) {
  const ink = '#20262a', leg = running ? Math.sin(t * 16) * 6 : 3, sway = running || calm ? 0 : Math.sin(t * 3) * 1.2;
  g.beginPath(); g.ellipse(x, -21, 11, 24, 0, 0, 7); g.fillStyle = 'rgba(255,255,255,.16)'; g.fill();
  stroke(ink, 4, x - leg, 0, x + sway, -14, x + leg, 0);
  x += sway;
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
  halo(0, -20, 52 + (calm ? 0 : Math.sin(c.t * 7) * 4), '232,98,42', .55);
  for (const [x, h] of [[-19, 13], [-8, 21], [4, 26], [15, 17], [23, 10]]) {
    const f = h + Math.sin(c.t * 11 + x) * (calm ? 1 : 5), lean = calm ? 0 : Math.sin(c.t * 6 + x) * 3;
    for (const [color, q] of [['#e8622a', 1], ['#ffc04d', .58]]) {
      g.fillStyle = color; g.beginPath(); g.moveTo(x - 7 * q, -17); g.quadraticCurveTo(x - 6 * q, -17 - f * q * .5, x + lean, -17 - f * q); g.quadraticCurveTo(x + 7 * q, -17 - f * q * .45, x + 7 * q, -17); g.closePath(); g.fill();
    }
  }
}
function drawPatrol(c) {
  const p = c.cop, k = S * (.9 + (c.d > 0 ? 5 : 0) * .03), red = calm || Math.sin(p.t * 9) > 0;  // menos de 3 destellos por segundo
  const alpha = Math.max(0, c.a);
  g.save(); g.translate(p.x, p.y); g.scale(k * c.d, k);
  g.globalAlpha = alpha; halo(red ? -5 : 4, -34, 40, red ? '255,59,48' : '47,123,255', .5);
  vehicle({ body: BODIES[0], roll: p.roll }, '#eef1f3');
  box(-24, -17.5, 45, 7, 1.5, '#1d2a36'); g.save(); g.translate(-1.5, 0); g.scale(c.d, 1); text('PATRULLA', 0, -11.8, 6.4, '#fff'); g.restore();
  box(-9, -35, 8, 4, 1.5, red ? '#ff3b30' : '#6e2420'); box(-1, -35, 8, 4, 1.5, red ? '#1d3b75' : '#2f7bff');
  g.restore();
}
function drawCar(c) {
  const k = S * (.9 + c.lane * .03), stopped = c.state !== 'go', crashed = c.result === 'alta' && (c.state === 'scene' || c.state === 'fade');
  c.look ||= lookOf(c.m);
  c.load = usageOf(c.m) || c.load;  // si el programa ya terminó, queda lo último que se supo
  const alpha = Math.max(0, c.a), roof = Math.min({ camion: -41, moto: -42 }[c.m.kind] || c.body.roof, topOf(c) - loadHeight(c)), color = c.look.admin ? '#e2ab1f' : mix(C[c.m.net] || C.lan, c.tone < 0 ? '#000000' : '#ffffff', Math.abs(c.tone) * 1.6);
  g.save();
  g.globalAlpha = alpha;
  g.translate(c.x, c.y); g.scale(k, k);
  if (world.storm > .4) { g.globalAlpha = alpha * (world.storm - .3) * .3; g.fillStyle = color; g.beginPath(); g.ellipse(0, 7, 30, 5, 0, 0, 7); g.fill(); g.globalAlpha = alpha; }  // reflejo en el piso mojado
  g.save(); g.scale(c.d, 1);
  if (crashed) for (let i = 0; i < 4; i++) rect(37, -26 + i * 7, 9, 7, i % 2 ? '#f4f4f0' : C.alta);  // la barrera
  g.rotate(stopped ? c.rot : 0);
  vehicle(c, color);
  luggage(c);
  if (crashed) { poly('#14181b', 37, -22, 25, -18, 31, -13, 24, -8, 37, -4); stroke('#dfe6e9', 1.2, 4, -28, 8, -24, 6, -22, 12, -20); stroke('#20272c', 1.5, 20, -20, 26, -25, 32, -21); }
  g.restore();
  if (c.result === 'baja') { const w = calm ? 0 : Math.sin(c.t * 9) * 2; rect(-c.d * 14 - 1, roof - 20, 2, 22, C.steel); poly(C.baja, -c.d * 14, roof - 20, -c.d * 33, roof - 13 + w, -c.d * 14, roof - 6); }
  if (c.result === 'pasa') { disc(0, roof - 11, 7, C.pasa); stroke(C.night ? '#10201a' : '#fff', 2, -3, roof - 11, -.5, roof - 8.5, 3.5, roof - 14); }
  if (c.result === 'media' && c.state === 'scene') robber(50 + Math.max(0, 1 - c.t) * 70, c.t < 1, c.t);
  if (c.result === 'media' && c.state === 'fade') { g.translate(0, roof + 4); g.scale(.8, .8); robber(0, false, 0); }
  if (c.result === 'critica' && !c.boom) bomb(0, roof - 9, c.t);
  if (c.boom) {
    const q = (c.t - 2) / .5;
    if (q < 1 && c.state === 'scene') { g.globalAlpha = (1 - q) * (calm ? .4 : .9); disc(0, -18, 20 + q * 65, '#ffd98a'); disc(0, -18, 12 + q * 38, '#ff8a3c'); g.globalAlpha = alpha; }
    flames(c);
  }
  g.restore();
  // Nombre: siempre en los incidentes; en el tráfico normal, si hay lugar
  if (!stopped && !c.hover && cars.length > (W < 700 ? 4 : 15)) return;
  const name = cut(c.m.who, 17) + (c.look.admin ? ' · admin' : '') + (c.all.length > 1 ? ` ×${c.all.length}` : ''), size = Math.max(10.5, 11.5 * S), y = c.y + size + 1;
  g.font = font(size);
  const w = g.measureText(name).width + 8;
  g.globalAlpha = alpha;
  box(c.x - w / 2, y - size + 1, w, size + 4, 3, C.night ? 'rgba(10,15,18,.78)' : 'rgba(255,255,255,.88)');
  text(name, c.x, y + 1, size, C.text);
  if (c.m.sample && c.result) text('EJEMPLO', c.x, c.y + (roof - 24) * k, 11 * S, '#ffffff');
  g.globalAlpha = 1;
}
function rain(now) {
  const n = Math.round(Math.max(0, world.storm - .45) * (calm ? 60 : 260));
  if (!n) return;
  g.strokeStyle = C.night ? 'rgba(170,200,225,.35)' : 'rgba(90,115,135,.4)'; g.lineWidth = 1; g.beginPath();
  for (let i = 0; i < n; i++) {
    const v = 520 + noise(i) * 260, y = (noise(i + 300) * H + (calm ? 0 : now * v)) % (H + 30) - 15, x = noise(i + 600) * (W + 90) - y * .16;
    g.moveTo(x, y); g.lineTo(x - 2.6, y + 14 * S);
  }
  g.stroke();
}
function drawBits(chimneys) {
  for (const b of bits) {
    const smoke = SMOKE[b.kind];
    if ((b.kind === 'vapor' || b.kind === 'hollin') !== chimneys) continue;
    g.globalAlpha = Math.max(0, b.life) * (smoke ? .5 : 1);
    disc(b.x, b.y, b.r * (smoke ? 1 : b.life), smoke || (b.life > .6 ? '#ffd24a' : '#f0682c'));
  }
  g.globalAlpha = 1;
}
function draw(now) {
  if (stale) { stale = false; g = backdrop.getContext('2d'); scenery(); g = screen2d; }
  g.save();
  heaven(now);
  g.drawImage(backdrop, 0, 0, W, H);
  if (world.storm > .3) rect(0, horizon(), W, laneH() * 6, `rgba(8,14,20,${(world.storm - .3) * .3})`);  // asfalto mojado
  if (shake && !calm) g.translate((Math.random() - .5) * shake * 14, (Math.random() - .5) * shake * 14);
  drawBits(true);
  signs();
  gateBack(now);
  const layers = cars.map(c => [c.y, () => drawCar(c)]);
  for (const c of cars) if (c.cop) layers.push([c.cop.y - .5, () => drawPatrol(c)]);
  for (let i = 1; i < 5; i++) layers.push([horizon() + laneH() * i + 1, () => arm(i)]);
  for (const [, paint] of layers.sort((a, b) => a[0] - b[0])) paint();
  drawBits(false);
  gateFront(now);
  g.restore();
  rain(now);
  if (world.flash) rect(0, 0, W, H, `rgba(225,235,255,${world.flash * .35})`);
}
let last = 0;
function frame(ms) {
  const now = ms / 1000, dt = Math.min(.15, now - last);
  last = now;
  if (cv.clientWidth !== W || cv.clientHeight !== H) {
    const w = W, h = H; resize();
    for (const c of cars) { c.x *= W / w; c.x0 *= W / w; c.y0 *= H / h; c.y = laneY(c.state === 'go' ? c.lane : c.d > 0 ? 5 : 0); }  // cada uno sigue en su carril
  }
  if (now - skyAt > 20) { skyAt = now; setSky(); }
  if (neural) { Neural.step(dt, paused); Neural.draw(); } else { if (!paused) step(dt, now); draw(now); }
  requestAnimationFrame(frame);
}
function setPaused(p) {
  paused = p;
  $('pause').setAttribute('aria-pressed', p);
  $('pause').textContent = p ? 'Reanudar' : 'Pausar';
}
function sample(result, look) {
  const m = { sample: result, key: '', kind: result === 'critica' ? 'camion' : 'auto', t: Date.now() / 1000, dir: 'out', net: 'publica', who: 'ejemplo.exe', peer: 'ejemplo.test', port: 443, src: 'Ejemplo', look: look || { run: null, ai: null, admin: false } };
  if (look) m.who = (look.run ? LOGOS[look.run].name : 'ejemplo');
  if (neural) Neural.feed(m, true); else queue.unshift({ m, all: [m] });
  setPaused(false);
  if (innerWidth <= 760) $('stage').scrollIntoView({ behavior: calm ? 'auto' : 'smooth' });
}
function carAt(e) {
  const r = cv.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
  return cars.filter(c => Math.abs(c.x - x) < 44 * S && y < c.y + 16 && y > c.y - (Math.max(50, loadHeight(c) - topOf(c))) * S).sort((a, b) => b.y - a.y)[0];
}
cv.addEventListener('pointermove', e => {
  const t = $('tip');
  if (neural) {
    const r = cv.getBoundingClientRect(), n = Neural.at(e.clientX - r.left, e.clientY - r.top);
    cv.classList.toggle('over', !!n);
    t.hidden = !n;
    if (!n) return;
    t.replaceChildren(el('b', {}, n.name), lookText(n.look) ? el('div', {}, lookText(n.look)) : '', el('div', {}, n.note), n.load ? el('div', {}, `CPU ${cpuText(n.load)} · RAM ${memText(n.load)}`) : '', el('div', {}, RESULT[n.risk].name));
    t.style.left = Math.max(4, Math.min(W - t.offsetWidth - 6, n.x - t.offsetWidth / 2)) + 'px';
    t.style.top = (n.y - t.offsetHeight - 12 > 4 ? n.y - t.offsetHeight - 12 : n.y + 60) + 'px';
    return;
  }
  const c = carAt(e);
  for (const o of cars) o.hover = o === c;
  cv.classList.toggle('over', !!c);
  t.hidden = !c;
  if (!c) return;
  t.replaceChildren(el('b', {}, c.m.who), lookText(lookOf(c.m)) ? el('div', {}, lookText(lookOf(c.m))) : '', el('div', {}, c.m.peer ? `${c.m.dir === 'in' ? 'desde' : 'hacia'} ${peerText(c.m)}` : c.m.src), c.load ? el('div', {}, `CPU ${cpuText(c.load)} · RAM ${memText(c.load)}`) : '', el('div', {}, c.result ? RESULT[c.result].name : 'Todavía no pasó el control'));
  t.style.left = Math.max(4, Math.min(W - t.offsetWidth - 6, c.x - t.offsetWidth / 2)) + 'px';
  t.style.top = Math.max(4, c.y - (30 + loadHeight(c) - topOf(c)) * S - t.offsetHeight) + 'px';
});
cv.addEventListener('pointerleave', () => { $('tip').hidden = true; for (const c of cars) c.hover = false; });
cv.addEventListener('click', e => { const r = cv.getBoundingClientRect(), c = neural ? Neural.at(e.clientX - r.left, e.clientY - r.top) : carAt(e); if (c) choose(c.m); });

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
      record(m); Neural.feed(m, false);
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
/** El paisaje resume el estado del equipo: el clima sigue a la alerta abierta más grave de los últimos 15 minutos. */
function weather(s) {
  const worst = Math.max(0, ...[...alerts.values()].filter(a => a.last > s.now - 900 && ['nueva', 'en_curso', 'escalada'].includes(a.status)).map(a => a.level));
  world.target = worst >= 15 ? 1 : worst >= 12 ? .7 : worst >= 7 ? .4 : 0;
  const load = s.status.load || [];
  world.cpu = load.length ? Math.max(...load.map(x => x.cpu)) : null;  // Windows ya incluye lo que usa WSL
  world.odd = s.status.odd_usage;
  usage = new Map(load.flatMap(x => x.programs.map(([name, cpu, mem, odd]) => [x.src + '|' + name, { cpu, mem, odd }])));
  sources = load.map(x => x.src);
}
async function poll() {
  try {
    const r = await fetch(`/api/state?alerts=${revs.alerts}&flows=${revs.flows}&http=${revs.http}`);
    if (r.status === 401) return location.replace('/login' + location.hash);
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
    weather(s);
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
/** Dos vistas de lo mismo. Lo que iba en camino por la carretera pasa al registro. */
function setView(on) {
  neural = on;
  localStorage.setItem('view', on ? 'neural' : 'carretera');
  for (const q of queue.splice(0)) q.all.forEach(record);
  for (const c of cars) if (!c.result) c.all.forEach(record);
  cars = []; bits = []; $('tip').hidden = true;
  $('mode').textContent = on ? 'Ver carretera' : 'Ver red neuronal';
  $('sky').hidden = on;
  document.querySelector('.brand span').textContent = on ? 'red neuronal' : 'carretera';
  document.title = 'TollWatch: ' + (on ? 'red neuronal' : 'carretera');
  cv.setAttribute('aria-label', (on ? 'Red animada: el equipo al centro, sus programas y los equipos con los que hablan.' : 'Carretera animada: cada vehículo es un movimiento de red o del equipo.') + ' El registro de abajo tiene la misma información en texto.');
  if (on) Neural.start();
  if (!chosen) renderSide();
  drawLog();
}
$('mode').addEventListener('click', () => setView(!neural));
$('pause').addEventListener('click', () => setPaused(!paused));
$('sky').addEventListener('click', () => {
  const all = Object.keys(SKIES);
  sky = all[(all.indexOf(sky) + 1) % all.length];
  localStorage.setItem('sky', sky);
  setSky();
});
function setTheme(name) {
  document.documentElement.dataset.theme = name;
  localStorage.setItem('theme', name);
  $('theme').textContent = name === 'dark' ? 'Tema claro' : 'Tema oscuro';
  C.text = null;  // los colores de los resultados dependen del tema
  setSky();
}
$('theme').addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));
setTheme(localStorage.getItem('theme') || 'dark'); renderSide(); resize(); setView(neural); requestAnimationFrame(frame); poll();
