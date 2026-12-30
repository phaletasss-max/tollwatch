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
let actions = null, data = null, tab = 'puerto', search = '', group = '';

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

const MODES = {
  apagado: ['Apagado', 'Solo avisa. Podés responder a mano desde la ficha de cada movimiento.'],
  prueba: ['Prueba', 'No corta nada: anota qué habría terminado. Miralo unos días antes de pasar al modo real.'],
  real: ['Real', 'Termina el proceso y los que abrió apenas salta una de las reglas elegidas.'],
};
const RESULTS = { manual: 'A mano', prueba: 'Prueba', auto: 'Automático', freno: 'Freno' };
const NAMES = { terminar: 'Terminar', pausar: 'Pausar', reanudar: 'Reanudar', cuarentena: 'Cuarentena' };
const when = t => new Date(t * 1000).toLocaleString('es', { hour12: false, day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
function answers() {
  if (!actions) { loadActions(); return [el('h1', {}, 'Respuesta'), el('p', {}, 'Cargando…')]; }
  const auto = data.policy.auto, ruleOf = k => data.rules.find(r => r.key === k), locked = !actions.local;
  const choose = mode => {
    if (mode === 'real' && !confirm(`TollWatch va a terminar programas sin preguntarte cuando salte alguna de estas ${auto.rules.length} reglas. Se puede perder trabajo sin guardar. ¿Activarlo?`)) return render();
    attempt(p => { p.auto.mode = mode; });
  };
  const pick = el('select', { 'aria-label': 'Regla para agregar', disabled: locked }, ...data.rules.filter(r => !auto.rules.includes(r.key)).map(r => el('option', { value: r.key }, `${r.key} ${r.title}`)));
  const held = actions.actions.filter(a => a.action === 'cuarentena' && !a.restored);
  return [el('h1', {}, 'Respuesta'), el('p', {}, 'Qué hace TollWatch cuando detecta algo grave. Solo alcanza a los programas de tu usuario; nunca a los del sistema ni a los que mantienen tu sesión.'),
    locked ? el('p', { class: 'bad' }, 'Por seguridad, esto solo se cambia desde el propio equipo.') : null,
    el('h2', {}, 'Respuesta automática'),
    el('div', { class: 'modes', role: 'radiogroup', 'aria-label': 'Respuesta automática' }, ...Object.entries(MODES).map(([k, [name, text]]) => el('label', { class: 'switch' },
      el('input', { type: 'radio', name: 'auto', value: k, checked: auto.mode === k, disabled: locked, onchange: () => choose(k) }), el('span', {}, el('b', {}, name), el('small', {}, text))))),
    el('p', {}, 'Si hace 5 cortes en 10 minutos, se frena solo y vuelve a limitarse a avisar. Lo que ya estaba abierto al iniciar el SOC se decide a mano.'),
    el('h2', {}, 'Reglas que pueden cortar'),
    auto.rules.length ? el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Regla'), el('th', {}, 'En modo prueba'), el('th', {}))), el('tbody', {}, ...auto.rules.map(k => el('tr', {},
      el('td', {}, ruleOf(k)?.title || k, el('div', { class: 'was' }, k)), el('td', {}, actions.trial[k] ? `habría cortado ${actions.trial[k]} ${actions.trial[k] === 1 ? 'vez' : 'veces'}` : 'nunca habría cortado'),
      el('td', {}, el('button', { disabled: locked, onclick: () => attempt(p => { p.auto.rules = p.auto.rules.filter(x => x !== k); }) }, 'Quitar'))))))
      : el('p', { class: 'none card' }, 'Ninguna: no va a cortar nada.'),
    el('div', { class: 'find' }, pick, el('button', { disabled: locked, onclick: () => attempt(p => { p.auto.rules.push(pick.value); }) }, 'Agregar regla')),
    el('p', {}, 'Las de fábrica casi no se equivocan. Antes de agregar otra, fijate en el panel que no salte con programas tuyos.'),
    el('h2', {}, 'Cuarentena'),
    held.length ? el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Archivo'), el('th', {}, 'Cuándo'), el('th', {}))), el('tbody', {}, ...held.map(a => el('tr', {},
      el('td', { class: 'mono' }, a.path, el('div', { class: 'was' }, 'SHA-256 ' + a.sha256)), el('td', {}, when(a.ts)),
      el('td', {}, el('button', { disabled: locked, onclick: () => { if (confirm(`¿Devolver ${a.path} a su carpeta? Va a poder ejecutarse otra vez.`)) send('/api/restore', { id: a.id }).then(() => status('Restaurado')).catch(e => status(e.message, true)).then(loadActions); } }, 'Restaurar'))))))
      : el('p', { class: 'none card' }, 'No hay archivos aislados.'),
    el('h2', {}, 'Lo que se hizo'),
    actions.actions.length ? el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Cuándo'), el('th', {}, 'Acción'), el('th', {}, 'Resultado'))), el('tbody', {}, ...actions.actions.slice(0, 100).map(a => el('tr', {},
      el('td', {}, when(a.ts)), el('td', {}, NAMES[a.action], el('div', { class: 'was' }, RESULTS[a.mode] + (a.rule ? ', ' + a.rule : ''))),
      el('td', { class: a.ok ? null : 'dim' }, a.detail, a.title ? el('div', { class: 'was' }, a.title) : null)))))
      : el('p', { class: 'none card' }, 'Todavía nada.')];
}
const FROM = { 15: ['Solo lo crítico', 'Nivel 15: lo que en la carretera explota.'], 12: ['Lo crítico y las amenazas', 'Desde nivel 12: también lo que choca.'], 7: ['También lo sospechoso', 'Desde nivel 7. Puede avisar seguido.'] };
function notices() {
  const n = data.policy.notify, last = data.notified, result = el('p', { role: 'status', class: last && !last.ok ? 'bad' : '' }, last ? `Último aviso, ${when(last.ts)}: ${last.detail}` : 'Todavía no se envió ninguno.');
  const test = el('button', { onclick: async () => {
    test.disabled = true; result.className = ''; result.textContent = 'Enviando…';
    try { data.notified = await send('/api/notify/test', {}); render(); } catch (e) { result.className = 'bad'; result.textContent = e.message; test.disabled = false; }
  } }, 'Enviar una prueba');
  return [el('h1', {}, 'Avisos'), el('p', {}, 'Una notificación del sistema cuando aparece algo grave, aunque no tengas TollWatch abierto en el navegador. El programa sí tiene que estar en marcha.'),
    el('label', { class: 'switch' }, el('input', { type: 'checkbox', checked: n.on, onchange: e => attempt(p => { p.notify.on = e.target.checked; }) }),
      el('span', {}, el('b', {}, 'Avisar con notificaciones'), el('small', {}, 'Avisa una vez por alerta nueva. Si llegan varias juntas, manda un solo aviso con la más grave.'))),
    el('h2', {}, 'Qué avisa'),
    el('div', { class: 'modes', role: 'radiogroup', 'aria-label': 'Desde qué nivel avisa' }, ...[15, 12, 7].map(k => el('label', { class: 'switch' },
      el('input', { type: 'radio', name: 'from', checked: n.level === k, disabled: !n.on, onchange: () => attempt(p => { p.notify.level = k; }) }), el('span', {}, el('b', {}, FROM[k][0]), el('small', {}, FROM[k][1]))))),
    el('label', { class: 'switch' }, el('input', { type: 'checkbox', checked: n.sound, disabled: !n.on, onchange: e => attempt(p => { p.notify.sound = e.target.checked; }) }),
      el('span', {}, el('b', {}, 'Con sonido'), el('small', {}, 'En Windows. En los demás sistemas lo decide el propio sistema.'))),
    el('h2', {}, 'Probar'), el('div', { class: 'find' }, test), result,
    el('p', {}, 'El aviso muestra el título de la alerta, así que cualquiera que vea la pantalla puede leerlo. Si activaste «No molestar», Windows lo guarda sin mostrarlo.')];
}
async function loadActions() {
  const r = await fetch('/api/actions').catch(() => null);
  if (!r?.ok) return status('No se pudo leer lo que se hizo.', true);
  actions = await r.json();
  if (tab === 'respuesta') render();
}

function render() {
  if (!data) return;
  for (const b of document.querySelectorAll('#tabs button')) { if (b.dataset.tab === tab) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); }
  const y = $('page').scrollTop, view = { niveles: levels, plazos: terms, respuesta: answers, avisos: notices }[tab] || (() => lists(tab));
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
function open(name) { tab = name in HELP || ['niveles', 'plazos', 'respuesta', 'avisos'].includes(name) ? name : 'puerto'; actions = null; $('page').scrollTop = 0; render(); }
$('tabs').addEventListener('click', e => { const b = e.target.closest('button'); if (b) location.hash = b.dataset.tab; });
addEventListener('hashchange', () => open(location.hash.slice(1)));
document.documentElement.dataset.theme = localStorage.getItem('theme') || 'dark';
tab = location.hash.slice(1) || 'puerto';
load().then(() => open(tab)).catch(() => $('page').replaceChildren(el('p', { class: 'bad' }, 'El SOC no responde. Revisá que siga corriendo y recargá la página.')));
