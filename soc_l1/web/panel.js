'use strict';
// Panel general: riesgo, indicadores, gráficos y matriz MITRE.
const BANDS = [['baja', 0, 6], ['media', 7, 11], ['alta', 12, 14], ['critica', 15, 15]];
const RISK = [[0, 20, 'baja', 'Bajo'], [20, 50, 'media', 'Moderado'], [50, 80, 'alta', 'Alto'], [80, 100, 'critica', 'Crítico']];
const RISK_WEIGHT = { baja: .02, media: .1, alta: .35, critica: .8 };
const TIERS = { 1: ['N1', 'Triaje'], 2: ['N2', 'Investigación'], 3: ['N3', 'Respuesta'] };
const TACTICS = { reconnaissance: 'Reconocimiento', 'initial-access': 'Acceso inicial', execution: 'Ejecución', persistence: 'Persistencia', 'privilege-escalation': 'Escalada de privilegios',
  'defense-evasion': 'Evasión', 'credential-access': 'Credenciales', discovery: 'Descubrimiento', 'lateral-movement': 'Mov. lateral', collection: 'Recolección',
  'command-and-control': 'Comando y control', exfiltration: 'Exfiltración', impact: 'Impacto' };
const RANGES = { '1h': 'Última hora', '24h': 'Últimas 24 horas', '7d': 'Últimos 7 días' };
let range = '1h', stats = null, statsKey = '';
const asTable = new Set();

const openAlerts = () => [...data.alerts.values()].filter(isOpen);
const riskOf = list => Math.round(100 * (1 - list.reduce((p, a) => p * (1 - RISK_WEIGHT[a.sev]), 1)));
const span = s => s == null ? '—' : dur(s);
/** Segundos que quedan para atender la alerta (negativo = vencida). null si ya fue atendida. */
const slaLeft = a => a.status === 'nueva' && status ? a.opened + status.sla[a.sev] * 60 - Date.now() / 1000 : null;
const slaCell = a => {
  const left = slaLeft(a);
  if (left == null) return el('span', { class: 'dim' }, isOpen(a) ? 'atendida' : '—');
  return left < 0 ? el('span', { class: 'bad' }, '⚠ vencida ' + dur(-left)) : 'quedan ' + dur(left);
};
/** Escala 0-15 en miniatura para la tabla. */
const levelMeter = (level, sev, named) => {
  const g = svg('svg', { width: 78, height: 10, viewBox: '0 0 78 10', 'aria-hidden': 'true' });
  for (let i = 1; i <= 15; i++) g.append(svg('rect', { x: (i - 1) * 5.2, y: 0, width: 3.6, height: 10, rx: 1, class: i <= level ? 'f-' + sev : 'track' }));
  return el('span', { class: 'level' }, g, el('b', {}, level), named ? SEV[sev] : '');
};
/** Escala completa con tramos y marcador, para el detalle. */
function levelScale(level, w = 400) {
  const h = 46, x = v => 6 + (w - 12) * v / 16, root = svg('svg', { width: w, height: h, viewBox: `0 0 ${w} ${h}`, class: 'scale', role: 'img', 'aria-label': `Nivel ${level} de 15` });
  for (const [sev, a, b] of BANDS) {
    root.append(svg('rect', { x: x(a) + 1, y: 18, width: x(b + 1) - x(a) - 2, height: 8, rx: 3, class: `f-${sev}` + (level >= a && level <= b ? '' : ' off') }));
    root.append(label((x(a) + x(b + 1)) / 2, 42, sev === 'critica' ? '15' : `${SEV[sev]} ${a}–${b}`, 'middle'));
  }
  const m = x(level + .5);
  root.append(svg('path', { d: `M${m - 6},4H${m + 6}L${m},15Z`, class: 'marker' }));
  return root;
}
function goTo(name, filter) { tab = name; order = null; filters[name] = filter; Tip.hide(); renderBar(); renderAll(); }

const legend = items => el('div', { class: 'legend' }, ...items.map(([n, cls]) => el('span', {}, el('i', { class: 'key f-' + cls }), n)));
const table = (heads, rows) => el('div', { class: 'tablebox' }, el('table', {}, el('thead', {}, el('tr', {}, ...heads.map((h, i) => el('th', { class: i ? 'num' : null }, h)))),
  el('tbody', {}, ...rows.map(r => el('tr', {}, ...r.map((c, i) => el('td', { class: i ? 'num' : null }, c)))))));
/** Tarjeta con gráfico y su tabla equivalente. draw(ancho) se llama ya montada, con el ancho real. */
function card(id, cls, title, sub, draw, tableOf, extraNode) {
  const plot = el('div', { class: 'plot' }), on = asTable.has(id);
  const button = tableOf && el('button', { class: 'mini', 'aria-pressed': on, onclick: () => { on ? asTable.delete(id) : asTable.add(id); renderPanel(true); } }, on ? 'Ver gráfico' : 'Ver tabla');
  const node = el('section', { class: 'card ' + cls }, el('div', { class: 'cardhead' }, el('div', {}, el('h2', {}, title), el('p', {}, sub)), button), on ? null : extraNode, plot);
  node.draw = () => plot.replaceChildren(on ? tableOf() : draw(Math.floor(plot.clientWidth)));
  return node;
}
const nothing = text => el('p', { class: 'none' }, text);

function riskCard(open) {
  const score = riskOf(open), band = RISK.find(b => score >= b[0] && (score < b[1] || b[1] === 100));
  const worst = [...open].sort((a, b) => b.level - a.level)[0];
  return el('section', { class: 'card risk' }, el('h2', {}, 'Índice de riesgo'),
    el('div', { class: 'gauge', role: 'img', 'aria-label': `Riesgo ${score} de 100: ${band[3]}` }, gauge(230, score, RISK, 100),
      el('div', { class: 'hero' }, el('strong', {}, score), el('span', {}, el('i', { class: 'key f-' + band[2] }), band[3]))),
    el('p', {}, worst ? `Según ${open.length} alertas abiertas. La más alta es de nivel ${worst.level}.` : 'Sin alertas abiertas.'));
}
/** Lo primero que se lee: si hay algo que hacer y por dónde empezar. */
function nowCard(open) {
  const first = [...open].sort((a, b) => (b.status === 'nueva') - (a.status === 'nueva') || b.level - a.level || b.last - a.last)[0], rest = open.length - 1;
  if (!first) return el('section', { class: 'now calm' }, el('div', {}, el('h2', {}, 'Todo tranquilo'), el('p', {}, 'No hay alertas abiertas. TollWatch sigue vigilando y avisa si aparece algo.')));
  return el('section', { class: 'now ' + first.sev }, el('div', {}, el('h2', {}, `Empezá por acá: ${first.title}`),
    el('p', {}, badge(first.sev), ` Nivel ${first.level} de 15 en ${first.src}. `, rest ? `Después ${rest === 1 ? 'queda 1 más' : `quedan ${rest} más`}.` : 'Es la única abierta.')),
  el('div', { class: 'row' }, el('button', { class: 'main', onclick: () => { goTo('alerts', 'abierta:si'); select(first.id); } }, 'Revisar esta alerta'), rest ? el('button', { onclick: () => goTo('alerts', 'abierta:si') }, 'Ver todas') : null));
}
function tiles(open) {
  const late = open.filter(a => slaLeft(a) < 0).length, sum = k => stats ? stats.buckets.reduce((s, b) => s + b[k], 0) : 0;
  const tile = (name, value, note, cls, click) => el(click ? 'button' : 'div', { class: 'card tile', onclick: click || (() => {}) },
    el('span', {}, name), el('strong', {}, value), el('small', { class: cls }, note));
  const active = [...data.flows.values()].filter(f => !f.end).length;
  return el('div', { class: 'tiles' },
    tile('Alertas abiertas', open.length, `${open.filter(a => a.status === 'nueva').length} sin atender`, '', () => goTo('alerts', 'abierta:si')),
    tile('Fuera de plazo', late, late ? '⚠ requieren atención' : '✓ todo en plazo', late ? 'bad' : 'good', () => goTo('alerts', 'vencida:si')),
    tile('Conexiones entrantes', sum('in').toLocaleString('es'), RANGES[range].toLowerCase(), '', () => goTo('flows', 'dir:in')),
    tile('Conexiones salientes', sum('out').toLocaleString('es'), `${active} activas ahora`, '', () => goTo('flows', 'dir:out')),
    tile('Tiempo de atención', span(stats?.mtta), 'promedio hasta mirarla (MTTA)', ''),
    tile('Tiempo de cierre', span(stats?.mttr), 'promedio hasta cerrarla (MTTR)', ''));
}
function tierCard(open) {
  return el('section', { class: 'card tiers' }, el('h2', {}, 'Escalamiento'), el('p', {}, 'N1 revisa, N2 investiga y N3 responde'),
    el('div', { class: 'steps' }, ...Object.entries(TIERS).map(([t, [code, name]]) => {
      const list = open.filter(a => a.tier === +t);
      return el('button', { onclick: () => goTo('alerts', `abierta:si tier:${t}`) }, el('b', {}, code), el('span', {}, name), el('strong', {}, list.length),
        el('div', { class: 'mix' }, ...['critica', 'alta', 'media', 'baja'].map(s => [s, list.filter(a => a.sev === s).length]).filter(x => x[1]).map(([s, n]) => {
          const bar = el('i', { class: 'f-' + s, title: `${SEV[s]}: ${n}` });
          bar.style.flexGrow = n;
          return bar;
        })));
    })));
}
function levelCard(all) {
  const counts = [...Array(16).keys()].map(l => all.filter(a => a.level === l).length), sevOf = l => BANDS.find(b => l >= b[1] && l <= b[2])[0];
  return card('levels', 'w5', 'Escala de severidad', 'Alertas abiertas por nivel, de 0 a 15', w => {
    const h = 210, f = frame(w, h, Math.max(1, ...counts)), slot = f.pw / 16, bw = Math.min(24, slot - 2);
    counts.forEach((n, l) => {
      const x = f.m.l + slot * l, sev = sevOf(l);
      f.root.append(svg('rect', { x: x + 1, y: h - f.m.b + 2, width: slot - 2, height: 4, rx: 1, class: 'f-' + sev }), label(x + slot / 2, h - 4, l, 'middle'));
      if (!n) return;
      f.root.append(svg('path', { d: column(x + (slot - bw) / 2, f.y(n), bw, f.y(0) - f.y(n), true), class: 'f-' + sev }),
        svg('rect', { x, y: f.m.t, width: slot, height: h - f.m.t - f.m.b, class: 'hit', ...Tip.props([`Nivel ${l}, ${SEV[sev].toLowerCase()}`, ['f-' + sev, `${n} alertas abiertas`]], () => goTo('alerts', `abierta:si nivel:${l}`)) }));
    });
    return f.root;
  }, () => table(['Nivel', 'Severidad', 'Alertas'], counts.map((n, l) => [l, SEV[sevOf(l)], n])), legend(BANDS.map(([s, a, b]) => [`${SEV[s]} ${a === b ? a : a + '–' + b}`, s])));
}
function mitreCard(all) {
  const cover = new Map(), rules = new Map(data.rules.map(r => [r.key, r]));
  for (const r of data.rules) if (r.enabled) for (const [tactic, id] of r.matrix) {
    if (!cover.has(tactic)) cover.set(tactic, new Map());
    const m = cover.get(tactic);
    if (!m.has(id)) m.set(id, 0);
  }
  for (const a of all) for (const [tactic, id] of rules.get(a.rule)?.matrix || []) {
    const m = cover.get(tactic);
    if (m?.has(id)) m.set(id, m.get(id) + 1);
  }
  const max = Math.max(1, ...[...cover.values()].flatMap(m => [...m.values()]));
  return el('section', { class: 'card w12' }, el('h2', {}, 'Matriz MITRE ATT&CK'), el('p', {}, 'Técnicas que cubren las reglas activas. El tono indica cuántas alertas abiertas hay en cada una.'),
    el('div', { class: 'mitre' }, ...Object.entries(TACTICS).filter(([k]) => cover.has(k)).map(([k, name]) => el('div', {}, el('h3', {}, name),
      ...[...cover.get(k)].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([id, n]) =>
        el('button', { class: 'heat h' + (n ? Math.max(1, Math.ceil(n / max * 4)) : 0), onclick: () => n ? goTo('alerts', `abierta:si mitre:${id}`) : goTo('rules', `techniques:${id}`), title: `${id}: ${n} alertas abiertas` },
          el('b', {}, id), el('span', {}, techniques[id] || ''), el('strong', {}, n)))))));
}
function renderPanel(force) {
  const box = $('panel');
  if (tab !== 'panel' || !stats || !status) return;
  // No redibujar bajo el puntero ni quitar el foco del teclado.
  if (!force && (!$('tip').hidden || box.contains(document.activeElement))) return;
  const open = openAlerts(), fmt = (t, full) => {
    const d = new Date(t * 1000), day = d.toLocaleDateString('es', { day: '2-digit', month: '2-digit' }), h = d.toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit', hour12: false });
    return range === '7d' ? (full ? `${day} ${h}` : day) : h;
  };
  const sevs = [['baja', 'Baja', 'baja'], ['media', 'Media', 'media'], ['alta', 'Alta', 'alta'], ['critica', 'Crítica', 'critica']];
  const dirs = [['out', 'Salientes', 'out'], ['in', 'Entrantes', 'in']], sub = RANGES[range];
  const some = keys => stats.buckets.some(b => keys.some(k => b[k[0]]));
  const cards = [
    card('events', 'w7', 'Actividad de alertas', `${sub}, por severidad`, w => some(sevs) ? stackedColumns(w, 210, stats.buckets, sevs, fmt) : nothing('Sin actividad de alertas en este período.'),
      () => table(['Hora', ...sevs.map(s => s[1])], stats.buckets.filter(b => sevs.some(s => b[s[0]])).map(b => [fmt(b.t, true), ...sevs.map(s => b[s[0]])])), legend(sevs.map(s => [s[1], s[2]]))),
    levelCard(open),
    card('links', 'w7', 'Mapa de conexiones', `${sub}. Programas a la izquierda, equipos remotos a la derecha.`,
      w => stats.links.length ? linkMap(w, stats.links, (side, n) => goTo('flows', side === 1 ? `proc:"${n}"` : `"${n}"`)) : nothing('Sin conexiones en este período.'),
      () => table(['Programa', 'Equipo remoto', 'Sentido', 'Conexiones'], stats.links.slice(0, 200).map(([d, p, r, n]) => [p, r, d === 'in' ? 'entra' : 'sale', n])), legend(dirs.map(s => [s[1], s[2]]))),
    card('traffic', 'w5', 'Conexiones nuevas', sub, w => some(dirs) ? lines(w, 260, stats.buckets, dirs, fmt) : nothing('Sin conexiones en este período.'),
      () => table(['Hora', 'Salientes', 'Entrantes'], stats.buckets.filter(b => b.in || b.out).map(b => [fmt(b.t, true), b.out, b.in])), legend(dirs.map(s => [s[1], s[2]]))),
  ];
  const y = box.scrollTop;
  box.replaceChildren(nowCard(open), el('div', { class: 'top' }, riskCard(open), tiles(open), tierCard(open)), el('div', { class: 'cards' }, ...cards, mitreCard(open)));
  cards.forEach(c => c.draw());
  box.scrollTop = y;
}
async function loadStats() {
  const asked = range, r = await fetch('/api/stats?range=' + asked);
  if (!r.ok) throw new Error('stats ' + r.status);
  const next = await r.json();
  if (asked === range) stats = next;
}
const panelKey = () => JSON.stringify([stats, openAlerts().map(a => [a.id, a.status, a.tier, a.count, slaLeft(a) < 0])]);
async function refreshPanel(force) {
  await loadStats();
  const key = panelKey();
  if (force || key !== statsKey) { statsKey = key; renderPanel(force); }
}
let resizeTimer;
addEventListener('resize', () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(() => renderPanel(true), 150); });

setTheme(localStorage.getItem('theme') || 'dark');
renderBar(); renderAll(); poll();
