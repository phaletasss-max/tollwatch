'use strict';
// Todo dato de red es no confiable: se inserta siempre como texto, nunca como HTML.
const $ = id => document.getElementById(id);
const data = { alerts: new Map(), flows: new Map(), http: new Map(), ports: [], rules: [] };
const revs = { alerts: 0, flows: 0, http: 0 };
const filters = { alerts: 'abierta:si', flows: '', http: '', ports: 'scope:red', rules: '' };
const selected = { alerts: null, flows: null, http: null, ports: null, rules: null };
const MAX = 5000, SHOWN = 500;
const narrow = matchMedia('(max-width: 760px)');
let tab = 'panel', boot = null, paused = false, status = null, extra = null, polls = 0;

const STATUS = { nueva: 'Nueva', en_curso: 'En curso', escalada: 'Escalada', falso_positivo: 'Falso positivo', cerrada: 'Cerrada' };
const SEV = { critica: 'Crítica', alta: 'Alta', media: 'Media', baja: 'Baja' };
const RANK = { critica: 0, alta: 1, media: 2, baja: 3 };
const isOpen = a => ['nueva', 'en_curso', 'escalada'].includes(a.status);

function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (v != null) n.setAttribute(k, v);
  }
  n.append(...kids.filter(k => k != null).map(k => k instanceof Node ? k : String(k)));
  return n;
}
const time = t => {
  if (!t) return '';
  const d = new Date(t * 1000), h = d.toLocaleTimeString('es', { hour12: false });
  return d.toDateString() === new Date().toDateString() ? h : d.toLocaleDateString('es', { day: '2-digit', month: '2-digit' }) + ' ' + h;
};
const dur = s => s < 60 ? Math.max(0, Math.round(s)) + ' s' : s < 3600 ? Math.round(s / 60) + ' min' : (s / 3600).toFixed(1) + ' h';
const one = n => n.toLocaleString('es', { maximumFractionDigits: 1 });
const size = n => n < 1024 ? Math.round(n) + ' B' : n < 1048576 ? one(n / 1024) + ' KB' : n < 1073741824 ? one(n / 1048576) + ' MB' : one(n / 1073741824) + ' GB';
const addr = (ip, port) => (ip.includes(':') ? `[${ip}]` : ip) + ':' + port;
const age = f => dur((f.end || Date.now() / 1000) - f.start);

const VIEWS = {
  alerts: {
    main: 2,
    empty: 'No hay alertas con este filtro. Las nuevas aparecen acá solas.',
    hint: 'Filtrar: nivel:>=12  sev:alta  tier:2  rule:IN  vencida:si  !chrome',
    chips: [['Abiertas', 'abierta:si'], ['Nivel 12 o más', 'abierta:si nivel:>=12'], ['Fuera de plazo', 'vencida:si'], ['Escaladas', 'abierta:si tier:>=2'], ['Red', 'abierta:si rule:RED'], ['Procesos', 'abierta:si rule:/PROC|NIX/'], ['Persistencia', 'abierta:si rule:PERS'], ['Accesos', 'abierta:si rule:AUTH'], ['Falsos positivos', 'status:falso_positivo']],
    cols: [
      ['Nivel', a => levelMeter(a.level, a.sev)], ['Severidad', a => badge(a.sev)], ['Alerta', a => a.title], ['Equipo', a => a.src],
      ['Soporte', a => 'N' + a.tier], ['Plazo', a => slaCell(a)],
      ['Estado', a => STATUS[a.status]], ['Veces', a => a.count, 'num'], ['Última', a => time(a.last)]],
    sort: (a, b) => isOpen(b) - isOpen(a) || b.level - a.level || b.last - a.last,
    keys: { abierta: a => isOpen(a) ? 'si' : 'no', nivel: a => a.level, vencida: a => slaLeft(a) < 0 && isOpen(a) ? 'si' : 'no' },
  },
  flows: {
    main: 3,
    empty: 'No hay conexiones con este filtro.',
    hint: 'Filtrar: dir:in  proc:chrome  port:443  scope:publica  src:kali  !google',
    chips: [['Entrantes', 'dir:in'], ['Salientes', 'dir:out'], ['Activas', 'activa:si'], ['Internet', 'scope:publica'], ['Sin firma', 'signer:"sin firma"']],
    cols: [
      ['Inicio', f => time(f.start)], ['Sentido', f => f.dir === 'in' ? el('span', { class: 'in' }, '← entra') : '→ sale'],
      ['Proceso', f => f.proc || (f.owner === 'desconocido' ? '(ya cerrado)' : '(sistema)')],
      ['Remoto', f => f.host || (f.ptr ? `${f.raddr}  ${f.ptr}` : f.raddr), 'mono'], ['Puerto', f => f.dir === 'in' ? f.lport : f.rport, 'num mono'],
      ['Estado', f => f.state], ['Duración', f => age(f), 'num'], ['Origen', f => f.src]],
    sort: (a, b) => b.start - a.start,
    keys: { port: f => [f.lport, f.rport], ip: f => f.raddr, activa: f => f.end ? 'no' : 'si' },
    row: f => f.end ? 'ended' : '',
  },
  http: {
    main: 3,
    empty: 'Todavía no hay tráfico HTTP. Para verlo, activá la inspección con HTTPS-activar.cmd (ver README).',
    hint: 'Filtrar: host:ejemplo.com  method:POST  status:404  flags:credenciales',
    chips: [['POST', 'method:post'], ['Sin cifrar', 'scheme:=http'], ['Con marcas', 'marcada:si']],
    cols: [
      ['Hora', h => time(h.ts)], ['Método', h => h.method, 'mono'], ['Host', h => h.host, 'mono'], ['Ruta', h => h.path, 'mono'],
      ['Estado', h => h.status || el('span', { class: 'bad' }, 'error'), 'num'], ['Tamaño', h => size(h.size), 'num'], ['Proceso', h => h.proc]],
    sort: (a, b) => b.ts - a.ts,
    keys: { marcada: h => h.flags ? 'si' : 'no' },
  },
  ports: {
    main: 4,
    empty: 'No hay puertos con este filtro.',
    hint: 'Filtrar: scope:red  owner:usuario  proto:tcp  port:8080',
    chips: [['Expuestos a la red', 'scope:red'], ['De este usuario', 'owner:usuario'], ['TCP', 'proto:tcp']],
    cols: [
      ['Puerto', p => p.port, 'num mono'], ['Protocolo', p => p.proto], ['Dirección', p => p.addr, 'mono'],
      ['Alcance', p => p.scope === 'red' ? el('span', { class: 'media' }, 'Red') : 'Solo este equipo'],
      ['Proceso', p => p.proc || '(sin acceso)'], ['Dueño', p => p.owner], ['Origen', p => p.src]],
    sort: (a, b) => a.port - b.port,
    keys: {},
  },
  rules: {
    main: 2,
    empty: 'No hay reglas con este filtro.',
    hint: 'Filtrar: nivel:>=12  source:process_creation  techniques:T1059  activa:no  phishing',
    chips: [['Con alertas', 'hits:>0'], ['Desactivadas', 'activa:no'], ['Red', 'key:RED'], ['Windows', 'product:windows'], ['Linux', 'product:linux']],
    cols: [
      ['Nivel', r => r.level ? levelMeter(r.level, r.sev) : el('span', { class: 'dim' }, 'base')], ['Clave', r => r.key, 'mono'], ['Regla', r => r.title],
      ['Fuente', r => r.source], ['Sistema', r => r.product || 'todos'], ['ATT&CK', r => r.techniques.join(', ')], ['Alertas', r => r.hits, 'num'],
      ['Estado', r => r.enabled ? 'Activa' : el('span', { class: 'bad' }, 'Desactivada')]],
    sort: (a, b) => b.hits - a.hits || b.level - a.level || a.key.localeCompare(b.key),
    keys: { nivel: r => r.level, activa: r => r.enabled ? 'si' : 'no' },
    row: r => r.enabled ? '' : 'ended',
  },
};

function compile(text, view) {
  const tests = (text.match(/!?(?:\w+:)?(?:"[^"]*"|\S+)/g) || []).map(tok => {
    const neg = tok.startsWith('!');
    if (neg) tok = tok.slice(1);
    const m = tok.match(/^([a-z_]+):(.+)$/i);
    const key = m && m[1].toLowerCase();
    let val = (m ? m[2] : tok).replace(/"/g, '').toLowerCase();
    const cmp = key && val.match(/^([<>]=?)(\d+)$/);
    const exact = val.startsWith('=') || ['port', 'dir', 'nivel', 'tier'].includes(key);
    val = val.replace(/^=/, '');
    const rx = val.match(/^\/(.+)\/$/) && new RegExp(val.slice(1, -1), 'i');
    const get = key ? view.keys[key] || (r => r[key])
      : r => Object.entries(r).filter(([k]) => k !== 'playbook' && k !== 'fp').map(e => e[1]);
    if (cmp) return r => { const v = +get(r), n = +cmp[2]; return ({ '>': v > n, '<': v < n, '>=': v >= n, '<=': v <= n })[cmp[1]] !== neg; };
    return r => {
      const hit = [get(r)].flat().some(v => { v = String(v ?? '').toLowerCase(); return rx ? rx.test(v) : exact ? v === val : v.includes(val); });
      return hit !== neg;
    };
  });
  return r => tests.every(t => t(r));
}
const keyOf = r => tab === 'ports' ? [r.src, r.proto, r.addr, r.port, r.pid].join('|') : tab === 'rules' ? r.key : r.id;
const rowsOf = t => Array.isArray(data[t]) ? data[t] : [...data[t].values()];
let order = null;  // columna elegida para ordenar: [índice, sentido]
const current = () => tab !== 'panel' && rowsOf(tab).find(r => keyOf(r) === selected[tab]);

const badge = sev => el('span', { class: 'badge' }, el('i', { class: 'key f-' + sev }), SEV[sev]);

function renderList() {
  const v = VIEWS[tab];
  if (!v) return;
  const rows = rowsOf(tab).filter(compile(filters[tab], v)).sort(v.sort), value = order && v.cols[order[0]]?.[3];
  if (value) rows.sort((a, b) => { const x = value(a), y = value(b); return (x < y ? -1 : x > y ? 1 : 0) * order[1]; });
  document.querySelector('#list thead').replaceChildren(el('tr', {}, ...v.cols.map((c, i) => {
    if (!c[3]) return el('th', { class: c[2] }, c[0]);
    const on = order?.[0] === i, down = on && order[1] < 0;
    return el('th', { class: c[2], 'aria-sort': on ? (down ? 'descending' : 'ascending') : null }, el('button', { class: 'sort', 'data-col': i, onclick: () => {
      order = [i, on ? -order[1] : i ? -1 : 1]; renderList(); document.querySelector(`[data-col="${i}"]`)?.focus();
    } }, c[0] + (on ? (down ? ' ▼' : ' ▲') : '')));
  })));
  document.querySelector('#list tbody').replaceChildren(...rows.slice(0, SHOWN).map(r => {
    const id = keyOf(r);
    return el('tr', { class: v.row ? v.row(r) : '', 'aria-selected': id === selected[tab], onclick: () => select(id) },
      // En pantallas chicas cada fila es una tarjeta: el título va arriba y el resto lleva su etiqueta.
      ...v.cols.map((c, i) => el('td', { class: [c[2], i === v.main && 'lead'].filter(Boolean).join(' ') || null, 'data-label': c[0] }, c[1](r))));
  }));
  $('empty').hidden = rows.length > 0 && rows.length <= SHOWN;
  $('empty').textContent = rows.length ? `Se muestran ${SHOWN} de ${rows.length}. Usá el filtro para acotar.` : v.empty;
}

function renderHeader() {
  const open = [...data.alerts.values()].filter(isOpen);
  $('n-alerts').textContent = open.length || '';
  $('n-alerts').className = open.some(a => RANK[a.sev] < 2) ? 'hot' : '';
  $('n-flows').textContent = [...data.flows.values()].filter(f => !f.end).length || '';
  $('n-http').textContent = data.http.size || '';
  $('n-usage').textContent = status?.odd_usage || '';
  $('n-usage').className = 'hot';
  $('n-ports').textContent = data.ports.filter(p => p.scope === 'red').length || '';
  $('n-rules').textContent = data.rules.filter(r => r.enabled && r.level).length || '';
  document.title = (open.length ? `(${open.length}) ` : '') + 'TollWatch';
  for (const b of document.querySelectorAll('nav button')) { if (b.dataset.tab === tab) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); }
}
function renderSources(offline) {
  if (offline) return $('sources').replaceChildren(el('i', { class: 'bad' }, 'Sin conexión con el SOC'));
  const bad = s => !s.ok || (s.every && s.last && Date.now() / 1000 - s.last > 30 + 2 * s.every);
  const one = s => el('span', { title: s.msg }, s.name + ' ', el('i', { class: s.off ? '' : bad(s) ? 'bad' : s.limited ? 'media' : 'good' }, s.ok && bad(s) ? 'sin datos' : s.msg.slice(0, 70)));
  $('sources').replaceChildren(...status.sources.map(one), one(status.proxy),
    el('span', {}, status.iocs.toLocaleString('es') + ' indicadores'));
}
function renderBar() {
  const v = VIEWS[tab], panel = tab === 'panel';
  $('panel').hidden = !panel;
  renderSummary();
  document.querySelector('.split').hidden = panel;
  $('ranges').hidden = !panel;
  $('filter').hidden = $('chips').hidden = panel;
  if (panel) return $('ranges').replaceChildren(...Object.entries(RANGES).map(([k, name]) => el('button', {
    'aria-pressed': range === k, onclick: () => { range = k; renderBar(); refreshPanel(true).catch(console.error); },
  }, name)));
  $('filter').value = filters[tab];
  $('filter').placeholder = v.hint;
  $('chips').replaceChildren(...v.chips.map(([name, q]) => el('button', {
    'aria-pressed': filters[tab] === q,
    onclick: () => { filters[tab] = filters[tab] === q ? '' : q; renderBar(); renderList(); },
  }, name)));
}

const dl = pairs => el('dl', {}, ...pairs.filter(p => p[1] !== '' && p[1] != null).flatMap(([k, v, m]) => [el('dt', {}, k), el('dd', { class: m }, v)]));
const link = (href, text) => el('a', { href, target: '_blank', rel: 'noopener noreferrer' }, text);
const lookups = (ip, host) => el('div', { class: 'row' },
  ip ? link('https://www.virustotal.com/gui/ip-address/' + encodeURIComponent(ip), 'IP en VirusTotal') : null,
  ip ? link('https://www.abuseipdb.com/check/' + encodeURIComponent(ip), 'IP en AbuseIPDB') : null,
  host ? link('https://www.virustotal.com/gui/domain/' + encodeURIComponent(host), 'Dominio en VirusTotal') : null);
const flowPairs = f => [
  ['Dirección', f.dir === 'in' ? 'Entrante' : 'Saliente'], ['Remoto', addr(f.raddr, f.rport), 'mono'], ['Nombre', f.host, 'mono'], ['PTR (orientativo)', f.ptr, 'mono'],
  ['Local', addr(f.laddr, f.lport), 'mono'], ['Alcance', f.scope === 'publica' ? 'Internet' : 'Red local'],
  ['Protocolo', f.proto + ' / ' + f.state], ['Inicio', time(f.start)], ['Duración', age(f)], ['Proceso', f.proc], ['PID', f.pid > 0 ? f.pid : ''],
  ['Dueño', f.owner], ['Firma', f.signer], ['Ruta', f.path, 'mono'], ['Comando', f.cmd, 'mono'], ['Padre', f.parent], ['Origen', f.src]];
const httpPairs = h => [
  ['URL', `${h.scheme}://${h.host}${h.path}`, 'mono'], ['Método', h.method], ['Estado', h.status || 'error'], ['Tipo', h.ctype], ['Tamaño', size(h.size)],
  ['Tiempo', h.ms == null ? '' : h.ms + ' ms'], ['IP', h.ip, 'mono'], ['Proceso', h.proc], ['Marcas', h.flags], ['Hora', time(h.ts)]];
const flowEvidence = f => f ? [el('h3', {}, 'Evidencia: última conexión'), dl(flowPairs(f)), ...(f.scope === 'publica' ? [lookups(f.raddr, f.host)] : [])] : [];
const httpEvidence = h => h ? [el('h3', {}, 'Evidencia: última petición'), dl(httpPairs(h)), lookups(h.ip, h.host)] : [];

function ticket(a, ev) {
  const lines = [`# Ticket SOC #${a.id}: ${a.title}`, '', `- Severidad: ${SEV[a.sev]} (nivel ${a.level} de 15)`, `- Soporte: N${a.tier} (${TIERS[a.tier][1]})`, `- Estado: ${STATUS[a.status]}`, `- Regla: ${a.rule}`,
    `- MITRE ATT&CK: ${a.mitre}`, `- Equipo: ${a.src}`, `- Primera vez: ${new Date(a.first * 1000).toISOString()}`, `- Última vez: ${new Date(a.last * 1000).toISOString()}`,
    `- Repeticiones: ${a.count}`, '', '## Detalle', a.detail, '', '## Evidencia'];
  const pairs = Object.entries(JSON.parse(a.evidence || '{}'));
  for (const [k, v] of pairs) if (v !== '' && v != null) lines.push(`- ${k}: ${v}`);
  lines.push('', '## Notas del analista', a.note || '(sin notas)', '', '## Historial', ...(ev.history || []).map(h => `- ${new Date(h.ts * 1000).toISOString()}: ${h.action}`), '');
  const url = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/markdown' }));
  el('a', { href: url, download: `ticket-soc-${a.id}.md` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function triage(a, st, note, tier, alike) {
  const r = await fetch('/api/alert', {
    method: 'POST', headers: { 'X-SOC': '1', 'Content-Type': 'application/json' },
    body: JSON.stringify({ id: a.id, status: st, note, tier, alike }),
  }).catch(() => ({ ok: false }));
  if (!r.ok) return alert('No se pudo guardar el cambio. ¿El SOC sigue corriendo?');
  data.alerts.set(a.id, await r.json());
  select(a.id);
  renderHeader();
}
function alertDetail(r) {
  const note = el('textarea', { id: 'note', 'aria-label': 'Notas', placeholder: 'Qué revisaste y qué decidiste' });
  note.value = r.note;
  const ev = extra && extra.id === r.id ? extra : {};
  const decisions = ['en_curso', 'falso_positivo', 'cerrada'].map(k => [k, STATUS[k]]).map(([k, name]) => el('button', {
    'aria-pressed': r.status === k, title: k === 'falso_positivo' ? 'Silencia esta misma alerta en el futuro' : null,
    onclick: () => triage(r, k, note.value),
  }, name));
  const stepper = el('div', { class: 'stepper' }, ...Object.entries(TIERS).map(([t, [code, name]]) => el('button', {
    'aria-pressed': r.tier === +t, class: r.tier >= +t ? 'done' : null, disabled: isOpen(r) ? null : '',
    title: +t > r.tier ? `Escalar a ${code}` : +t < r.tier ? `Devolver a ${code}` : 'Nivel actual',
    onclick: () => { if (+t !== r.tier) triage(r, +t > 1 ? 'escalada' : 'en_curso', note.value, +t); },
  }, el('b', {}, code), name)));
  const same = [...data.alerts.values()].filter(a => a.rule === r.rule && a.id !== r.id && isOpen(a)).map(a => [a.id, a.level]), alike = same.length;
  const closeAll = !alike ? null : el('p', { class: 'row' }, el('button', { onclick: e => e.target.parentNode.replaceChildren(
    `Se cierran esta y ${alike === 1 ? 'otra' : `otras ${alike}`}. Si vuelve a pasar, avisa de nuevo.`, el('button', { onclick: () => triage(r, 'cerrada', note.value, undefined, same) }, 'Sí, cerrarlas'), el('button', { onclick: () => select(r.id) }, 'Cancelar')) },
    `Cerrar también ${alike === 1 ? 'la otra' : `las otras ${alike}`} de esta regla`));
  const event = ev.flow || ev.http ? [] : [el('h3', {}, 'Evidencia: último evento'), dl(Object.entries(JSON.parse(r.evidence || '{}')).map(([k, v]) => [k, v, 'mono']))];
  return [el('h2', {}, r.title), el('p', {}, r.detail), r.description ? el('p', { class: 'dim' }, r.description) : null, levelScale(r.level),
    dl([['Severidad', badge(r.sev)], ['Nivel', `${r.level} de 15`], ['Estado', STATUS[r.status]], ['Plazo', slaCell(r)], ['Regla', el('button', { class: 'mini', onclick: () => { selected.rules = r.rule; goTo('rules', ''); } }, r.rule)], ['Equipo', r.src], ['MITRE', r.mitre],
      ['Primera vez', time(r.first)], ['Última vez', time(r.last)], ['Repeticiones', r.count]]),
    askAnalyst(r.id),
    responseBox('alerts', r.id),
    el('h3', {}, 'Qué revisar'), el('ol', {}, ...JSON.parse(r.playbook).map(s => el('li', {}, s))),
    el('h3', {}, 'Escalamiento'), stepper,
    el('h3', {}, 'Decisión'), note,
    el('div', { class: 'row' }, ...decisions, el('button', { onclick: () => ticket({ ...r, note: note.value }, ev) }, 'Exportar ticket')), closeAll,
    ...(ev.file ? forensicNodes(ev.file) : []),
    ...flowEvidence(ev.flow), ...httpEvidence(ev.http), ...event,
    ...(ev.history ? [el('h3', {}, 'Historial'), el('ul', { class: 'history' }, ...ev.history.map(h => el('li', {}, el('time', {}, time(h.ts)), h.action)))] : [])];
}
const DETAIL = {
  alerts: alertDetail,
  flows: r => [el('h2', {}, `${r.proc || 'Conexión'} ${r.dir === 'in' ? '←' : '→'} ${r.host || r.raddr}`), dl(flowPairs(r)), responseBox('flows', r.id),
    ...(r.scope === 'publica' ? [lookups(r.raddr, r.host)] : [])],
  http: r => {
    const heads = j => dl(JSON.parse(j || '[]').map(([k, v]) => [k, v, 'mono']));
    return [el('h2', {}, `${r.method} ${r.host}`), dl(httpPairs(r)), responseBox('http', r.id), lookups(r.ip, r.host),
      el('h3', {}, 'Cabeceras de la petición'), heads(r.req_headers), el('h3', {}, 'Cabeceras de la respuesta'), heads(r.resp_headers)];
  },
  ports: r => [el('h2', {}, `${r.proc || 'Proceso sin acceso'} en ${addr(r.addr, r.port)}`),
    dl([['Protocolo', r.proto], ['Alcance', r.scope === 'red' ? 'Escucha en la red. El firewall de Windows puede bloquearlo igual.' : 'Solo este equipo'],
      ['PID', r.pid > 0 ? r.pid : ''], ['Dueño', r.owner], ['Ruta', r.path, 'mono'], ['Origen', r.src]])],
  rules: r => [el('h2', {}, r.title), r.description ? el('p', {}, r.description) : null, r.level ? levelScale(r.level) : el('p', { class: 'dim' }, 'Regla base: no alerta sola, alimenta una correlación.'),
    dl([['Clave', r.key, 'mono'], ['Fuente', r.source], ['Sistema', r.product || 'todos'], ['Archivo', r.origin, 'mono'], ['Alertas', r.hits],
      ['ATT&CK', r.techniques.map(t => `${t} ${techniques[t.split('.')[0]] || ''}`).join(', ')]]),
    r.falsepositives.length ? el('h3', {}, 'Falsos positivos conocidos') : null,
    r.falsepositives.length ? el('ul', {}, ...r.falsepositives.map(x => el('li', {}, x))) : null,
    el('div', { class: 'row' }, el('button', { onclick: () => toggleRule(r) }, r.enabled ? 'Desactivar regla' : 'Activar regla'),
      r.hits ? el('button', { onclick: () => goTo('alerts', `rule:=${r.key}`) }, 'Ver sus alertas') : null)],
};
let techniques = {};
async function loadRules() {
  const r = await fetch('/api/rules');
  if (!r.ok) throw new Error('reglas ' + r.status);
  const d = await r.json();
  data.rules = d.rules; techniques = d.techniques;
  if (tab === 'rules') { renderHeader(); renderList(); renderDetail(); }
}
async function toggleRule(rule) {
  const r = await fetch('/api/rule', { method: 'POST', headers: { 'X-SOC': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ key: rule.key, enabled: !rule.enabled }) }).catch(() => ({ ok: false }));
  if (!r.ok) return alert('No se pudo cambiar la regla. ¿El SOC sigue corriendo?');
  await loadRules();
}
function renderDetail() {
  const r = current(), d = $('detail');
  d.hidden = !r;
  if (r) d.replaceChildren(el('button', { class: 'close', onclick: () => history.state?.detail ? history.back() : select(null) }, 'Cerrar'), ...DETAIL[tab](r).filter(Boolean));
}
const getRow = (table, id) => fetch(`/api/${table}?id=${id}`).then(r => r.ok ? r.json() : null).catch(() => null);
async function select(id) {
  // En el teléfono el detalle tapa la lista: «atrás» lo cierra en vez de salir del panel.
  if (id != null && narrow.matches && !history.state?.detail) history.pushState({ detail: true }, '');
  selected[tab] = id;
  renderList(); renderDetail();
  $('detail').scrollTop = 0;
  if (tab === 'usage') { usageDetail = null; return loadUsage().catch(console.error); }
  const a = current();
  if (tab !== 'alerts' || !a) return;
  const next = { id: a.id };
  if (a.flow_id) next.flow = await getRow('flows', a.flow_id);
  if (a.http_id) next.http = await getRow('http', a.http_id);
  next.file = await loadForensics('alerts', a.id);
  next.history = await fetch('/api/history?id=' + a.id).then(r => r.ok ? r.json() : null).catch(() => null);
  if (tab !== 'alerts' || selected.alerts !== id) return;
  const draft = $('note').value, typing = document.activeElement === $('note');
  extra = next;
  renderDetail();
  $('note').value = draft;
  if (typing) $('note').focus();
}
addEventListener('popstate', () => { if (tab !== 'panel' && selected[tab] != null) select(null); });
function renderAll() { renderHeader(); renderList(); renderDetail(); renderPanel(true); }

async function poll() {
  try {
    const r = await fetch(`/api/state?alerts=${revs.alerts}&flows=${revs.flows}&http=${revs.http}`);
    if (r.status === 401) return location.replace('/login' + location.hash);
    if (!r.ok) throw new Error(r.status);
    const s = await r.json();
    if (boot && boot !== s.boot) return location.reload();
    boot = s.boot; status = s.status;
    renderSources(false);
    if (!data.rules.length) await loadRules();
    if (!paused) {
      let changed = JSON.stringify(s.ports) !== JSON.stringify(data.ports);
      data.ports = s.ports;
      for (const t of ['alerts', 'flows', 'http']) {
        for (const row of s[t]) { data[t].set(row.id, row); revs[t] = Math.max(revs[t], row.rev); changed = true; }
        if (t !== 'alerts' && data[t].size > MAX) for (const k of [...data[t].keys()].slice(0, data[t].size - MAX)) data[t].delete(k);
      }
      const asked = location.hash.match(/^#alerta=(\d+)$/);  // enlace desde la carretera
      if (asked) {
        history.replaceState(null, '', '/');
        goTo('alerts', '');
        select(+asked[1]);
      }
      renderHeader();
      if (tab === 'panel') { if (polls++ % 3 === 0 || !stats) await refreshPanel(!stats); }
      else if (tab === 'usage') await loadUsage();
      else if (changed || tab === 'flows') renderList();
      // En alertas no se redibuja el detalle: se perdería la nota que se está escribiendo.
      if (tab !== 'alerts' && tab !== 'usage' && changed && !String(getSelection())) renderDetail();
    }
  } catch (e) { console.error(e); renderSources(true); }
  setTimeout(poll, 2000);
}

$('tabs').addEventListener('click', e => {
  const b = e.target.closest('button');
  if (!b) return;
  tab = b.dataset.tab; order = null;
  renderBar(); renderAll();
  if (tab === 'rules') loadRules().catch(console.error);
  if (tab === 'usage') { usageKey = ''; loadUsage().catch(console.error); }
});
$('filter').addEventListener('input', e => {
  filters[tab] = e.target.value;
  renderList();
  [...$('chips').children].forEach((c, i) => c.setAttribute('aria-pressed', VIEWS[tab].chips[i][1] === filters[tab]));
});
$('pause').addEventListener('click', e => {
  paused = !paused;
  e.target.setAttribute('aria-pressed', paused);
  e.target.textContent = paused ? 'Reanudar' : 'Pausar';
});
$('logout').hidden = location.protocol !== 'https:' && !localStorage.getItem('page');
document.querySelector('[href="/api/export"]').addEventListener('click', async e => {
  e.preventDefault();
  const r = await fetch('/api/export').catch(() => null);
  if (!r?.ok) return;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(await r.blob());
  a.download = `soc-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});
$('logout').addEventListener('click', async () => {
  await fetch('/logout', { method: 'POST', headers: { 'X-SOC': '1' } }).catch(() => null);
  localStorage.removeItem('page');
  location.replace('/login');
});
$('list').addEventListener('keydown', e => {
  if (e.key === 'Escape') return select(null);
  const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if (!step) return;
  e.preventDefault();
  const trs = [...document.querySelectorAll('#list tbody tr')], i = trs.findIndex(t => t.getAttribute('aria-selected') === 'true');
  const next = trs[Math.max(0, Math.min(trs.length - 1, i + step))];
  if (next) { next.click(); document.querySelector('tr[aria-selected=true]')?.scrollIntoView({ block: 'nearest' }); }
});
function setTheme(t) {
  document.documentElement.dataset.theme = t;
  $('theme').textContent = t === 'dark' ? 'Tema claro' : 'Tema oscuro';
}
$('theme').addEventListener('click', () => {
  const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  localStorage.setItem('theme', t);
  setTheme(t);
});
