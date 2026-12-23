'use strict';
const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (v != null && v !== false) n.setAttribute(k, v === true ? '' : v);
  }
  n.append(...kids.filter(k => k != null && k !== false).map(k => k instanceof Node ? k : String(k)));
  return n;
};
const SEV = { baja: 'Con aviso', media: 'Sospechoso', alta: 'Amenaza', critica: 'Crítico' };
const SCENE = { baja: 'banderín', media: 'asaltante', alta: 'choque', critica: 'bomba' };
const sevOf = n => n >= 15 ? 'critica' : n >= 12 ? 'alta' : n >= 7 ? 'media' : 'baja';
const WAYS = { todas: 'Cualquiera', escucha: 'Abierto en tu equipo', entra: 'Conexión que entra', sale: 'Conexión que sale' };
const GROUPS = { RED: 'Red', IOC: 'Listas de amenazas', PROC: 'Programas de Windows', NIX: 'Programas de Linux y macOS', PY: 'Scripts de Python', POL: 'Tu configuración', PERS: 'Arranque automático y archivos', AUTH: 'Accesos', AV: 'Antivirus', SIS: 'Sistema', WEB: 'Web', IDS: 'Suricata' };
let data = null, tab = 'puerto', search = '', group = '';

async function send(path, body) {
  const r = await fetch(path, { method: 'POST', headers: { 'X-SOC': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).catch(() => null);
  const d = await r?.json().catch(() => null);
  if (r?.status === 401) location.replace('/login');
  if (!r?.ok) throw new Error(d?.error || 'El SOC no responde. ¿Sigue corriendo?');
  return d;
}
let savedTimer;
function status(text, bad) {
  $('saved').textContent = text; $('saved').className = bad ? 'bad' : '';
  clearTimeout(savedTimer);
  savedTimer = setTimeout(() => { $('saved').textContent = ''; }, bad ? 8000 : 4000);
}
/** Cada cambio se guarda y se aplica en el momento. */
async function save(change) {
  const next = structuredClone(data.policy);
  change(next);
  const d = await send('/api/policy', next);
  data = d;
  status(d.closed ? `Guardado. ${d.closed === 1 ? 'Se cerró 1 alerta que ahora está permitida' : `Se cerraron ${d.closed} alertas que ahora están permitidas`}.` : 'Guardado');
  render();
}
const attempt = change => save(change).catch(e => { status(e.message, true); render(); });

const levelText = n => `${n}: ${SEV[sevOf(n)].toLowerCase()} (${SCENE[sevOf(n)]})`;
const levelSelect = (value, props = {}) => el('select', props, ...[...Array(15).keys()].map(i => el('option', { value: i + 1, selected: i + 1 === value }, levelText(i + 1))));
const dot = n => el('i', { class: 'key f-' + sevOf(n) });
const actionCell = e => e.action === 'permitir' ? el('span', { class: 'state allow' }, '✓ Permitido') : el('span', { class: 'state' }, dot(e.level), `Avisa, nivel ${levelText(e.level)}`);

const HELP = {
  puerto: ['Puertos', 'Decidí qué puertos son normales. Permitir uno calla los avisos por usar ese puerto; si el programa hace algo peligroso, avisa igual.', 'Puerto o rango', '8080 u 8000-8100'],
  ip: ['IPs y dominios', 'Permitir una IP calla sus alertas, salvo que esté en una lista de amenazas. Para permitir conexiones usá la IP: el nombre de un equipo lo define su dueño.', 'IP, red o dominio', '192.168.1.20, 10.0.0.0/8 o ejemplo.com'],
  programa: ['Programas y scripts', 'Usá el nombre, la ruta (con * como comodín) o la huella SHA-256 de un script. La huella es lo más seguro: si el script cambia, vuelve a avisar.', 'Nombre, ruta o huella', 'python3, /home/ana/proyecto/*'],
};
function lists(kind) {
  const [title, text, name, example] = HELP[kind], ports = kind === 'puerto';
  const value = el('input', { required: true, placeholder: example, spellcheck: 'false', autocapitalize: 'none' });
  const way = el('select', {}, ...Object.entries(WAYS).map(([k, v]) => el('option', { value: k }, v)));
  const level = levelSelect(8, { disabled: true }), note = el('input', { maxlength: 200, placeholder: 'Opcional' });
  const action = el('select', { onchange: () => { level.disabled = action.value === 'permitir'; } }, el('option', { value: 'permitir' }, 'Permitir'), el('option', { value: 'avisar' }, 'Avisar'));
  const error = el('p', { class: 'error', role: 'alert' });
  const form = el('form', { class: 'add' + (ports ? '' : ' nodir'), onsubmit: async e => {
    e.preventDefault();
    const entry = { kind, value: value.value, dir: way.value, action: action.value, level: +level.value, note: note.value };
    try { await save(p => p.lists.push(entry)); } catch (x) { error.textContent = x.message[0].toUpperCase() + x.message.slice(1); }
  } }, el('label', {}, name, value), ports ? el('label', {}, 'Cuándo', way) : null, el('label', {}, 'Qué hacer', action), el('label', {}, 'Nivel del aviso', level), el('label', {}, 'Nota', note), el('button', {}, 'Agregar'), error);
  const rows = data.policy.lists.filter(e => e.kind === kind);
  return [el('h1', {}, title), el('p', {}, text), ports ? openPorts() : null, el('h2', {}, 'Agregar una regla'), form, el('h2', {}, 'Tus reglas'),
    rows.length ? el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, name), ports ? el('th', {}, 'Cuándo') : null, el('th', {}, 'Qué hace'), el('th', {}, 'Nota'), el('th', {}))),
      el('tbody', {}, ...rows.map(r => el('tr', {}, el('td', { class: 'mono' }, r.value), ports ? el('td', {}, WAYS[r.dir]) : null, el('td', {}, actionCell(r)), el('td', {}, r.note),
        el('td', {}, el('button', { onclick: () => attempt(p => { p.lists = p.lists.filter(x => !(x.kind === r.kind && x.value === r.value && x.dir === r.dir)); }) }, 'Quitar'))))))
      : el('p', { class: 'none card' }, 'Todavía no agregaste ninguna. Si dos reglas coinciden, «avisar» pesa más que «permitir».')];
}
function openPorts() {
  const add = (p, action) => attempt(pol => pol.lists.push({ kind: 'puerto', value: String(p.port), dir: 'escucha', action, level: 12, note: p.proc }));
  const box = el('div');
  box.append(el('label', { class: 'switch' }, el('input', { type: 'checkbox', checked: data.policy.strict_ports, onchange: e => attempt(p => { p.strict_ports = e.target.checked; }) }),
    el('span', {}, el('b', {}, 'Avisar de todo puerto abierto que no permití'), el('small', {}, 'Cada puerto que acepte conexiones de la red y no esté en tu lista genera una alerta. Su nivel se cambia en Niveles, regla POL-002.'))),
  el('h2', {}, 'Abiertos ahora a la red'),
  data.ports.length ? el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Puerto'), el('th', {}, 'Programa'), el('th', {}, 'Equipo'), el('th', {}, 'Estado'), el('th', {}))),
    el('tbody', {}, ...data.ports.map(p => el('tr', {}, el('td', { class: 'mono' }, p.port), el('td', {}, p.proc || '(del sistema)'), el('td', {}, p.src),
      el('td', {}, p.rule ? actionCell(p.rule) : data.policy.strict_ports ? el('span', { class: 'state' }, dot(data.strict_level), 'Sin permiso: avisa') : el('span', { class: 'dim' }, 'Sin regla propia')),
      el('td', {}, p.rule?.action !== 'permitir' ? el('button', { onclick: () => add(p, 'permitir') }, 'Permitir') : null, p.rule?.action !== 'avisar' ? el('button', { onclick: () => add(p, 'avisar') }, 'Avisar') : null)))))
    : el('p', { class: 'none card' }, 'No hay puertos TCP abiertos a la red.'));
  return box;
}

function levels() {
  const body = el('tbody'), draw = () => {
    const words = search.toLowerCase().split(/\s+/).filter(Boolean);
    const rows = data.rules.filter(r => (!group || r.key.startsWith(group + '-')) && words.every(w => `${r.key} ${r.title} ${r.description}`.toLowerCase().includes(w)));
    body.replaceChildren(...rows.map(r => el('tr', { class: r.enabled ? null : 'off' },
      el('td', {}, r.title, el('div', { class: 'was' }, r.key + (r.level !== r.default ? `, de fábrica ${r.default}` : ''))),
      el('td', {}, el('span', { class: 'lv' }, dot(r.level), levelSelect(r.level, { 'aria-label': 'Nivel de ' + r.title, disabled: !r.enabled || r.key === 'POL-001',
        onchange: e => attempt(p => { const n = +e.target.value; if (n === r.default) delete p.levels[r.key]; else p.levels[r.key] = n; }) }))),
      el('td', {}, r.level !== r.default ? el('button', { onclick: () => attempt(p => { delete p.levels[r.key]; }) }, 'Restablecer') : null,
        el('button', { 'aria-pressed': r.enabled, onclick: () => send('/api/rule', { key: r.key, enabled: !r.enabled }).then(load).then(() => status('Guardado')).catch(e => status(e.message, true)) }, r.enabled ? 'Activa' : 'Apagada')))));
    if (!rows.length) body.append(el('tr', {}, el('td', { colspan: 3 }, 'Ninguna regla coincide con la búsqueda.')));
  };
  const input = el('input', { type: 'search', placeholder: 'Buscar: consola, puerto, contraseña…', value: search, 'aria-label': 'Buscar reglas', oninput: e => { search = e.target.value; draw(); } });
  const pick = el('select', { 'aria-label': 'Grupo', onchange: e => { group = e.target.value; draw(); } }, el('option', { value: '' }, 'Todos los grupos'), ...Object.entries(GROUPS).map(([k, v]) => el('option', { value: k, selected: k === group }, v)));
  draw();
  const changed = Object.keys(data.policy.levels).length;
  return [el('h1', {}, 'Niveles de las reglas'), el('p', {}, 'El nivel decide qué le pasa al auto: 1 a 6 lleva banderín, 7 a 11 aparece un asaltante, 12 a 14 choca y 15 explota. El cambio también se aplica a las alertas abiertas.'),
    el('div', { class: 'find' }, input, pick, changed ? el('button', { onclick: () => { if (confirm(`¿Volver ${changed} reglas a su nivel de fábrica?`)) attempt(p => { p.levels = {}; }); } }, `Restablecer las ${changed} cambiadas`) : null),
    el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Regla'), el('th', {}, 'Nivel'), el('th', {}))), body)];
}

function terms() {
  const names = { critica: 'Crítica', alta: 'Alta', media: 'Media', baja: 'Baja' };
  const field = (label, value, apply, max) => el('label', {}, label, el('input', { type: 'number', min: 1, max, value, onchange: e => attempt(p => apply(p, +e.target.value)) }));
  return [el('h1', {}, 'Plazos'), el('p', {}, 'Minutos para atender una alerta nueva antes de que figure fuera de plazo.'),
    el('div', { class: 'sla' }, ...Object.entries(names).map(([k, v]) => field(`${v} (minutos)`, data.sla[k], (p, n) => { p.sla_minutes[k] = n; }, 525600))),
    el('h2', {}, 'Historial'), el('div', { class: 'sla' }, field('Días que se guardan los registros', data.retention_days, (p, n) => { p.retention_days = n; }, 3650))];
}

function render() {
  if (!data) return;
  for (const b of document.querySelectorAll('#tabs button')) b.setAttribute('aria-selected', b.dataset.tab === tab);
  const y = $('page').scrollTop, view = { niveles: levels, plazos: terms }[tab] || (() => lists(tab));
  $('page').replaceChildren(...view().filter(Boolean));
  $('page').scrollTop = y;
  if (location.protocol === 'http:' && +location.port !== data.web_port) $('to-panel').href = `http://${location.hostname}:${data.web_port}/`;
}
async function load() {
  const r = await fetch('/api/policy');
  if (r.status === 401) return location.replace('/login');
  if (!r.ok) throw new Error(r.status);
  data = await r.json();
  render();
}
function open(name) { tab = name in HELP || name === 'niveles' || name === 'plazos' ? name : 'puerto'; $('page').scrollTop = 0; render(); }
$('tabs').addEventListener('click', e => { const b = e.target.closest('button'); if (b) location.hash = b.dataset.tab; });
addEventListener('hashchange', () => open(location.hash.slice(1)));
document.documentElement.dataset.theme = localStorage.getItem('theme') || 'dark';
tab = location.hash.slice(1) || 'puerto';
load().then(() => open(tab)).catch(() => $('page').replaceChildren(el('p', { class: 'bad' }, 'El SOC no responde. Revisá que siga corriendo y recargá la página.')));
