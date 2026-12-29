'use strict';
// Consumo: cuánta CPU, memoria y disco usa cada programa, y si es más de lo habitual.
const USAGE_STATE = { anomalo: ['⚠ Fuera de lo habitual', 'bad'], alto: ['Alto', 'media'], aprendiendo: ['Aprendiendo', 'dim'], normal: ['Normal', 'good'] };
const USAGE_RANK = { anomalo: 0, alto: 1, aprendiendo: 2, normal: 2 };
const pct = n => n.toLocaleString('es', { maximumFractionDigits: 1 }) + ' %';
const mega = n => size(n * 1048576);
const rate = n => n < .01 ? '—' : mega(n) + '/s';
let usageSources = [], usageDetail = null, usageKey = '', usageProc = null;

const meter = (value, text, state) => {
  const g = svg('svg', { width: 60, height: 8, viewBox: '0 0 60 8', 'aria-hidden': 'true' }, svg('rect', { width: 60, height: 8, rx: 2, class: 'track' }),
    svg('rect', { width: Math.max(value > 0 ? 1.5 : 0, Math.min(60, value * .6)), height: 8, rx: 2, class: state === 'anomalo' ? 'f-critica' : 'f-out' }));
  return el('span', { class: 'level' }, g, text);
};
VIEWS.usage = {
  main: 0,
  empty: 'Todavía no hay mediciones. La primera tarda unos segundos.',
  hint: 'Filtrar: chrome  src:windows  owner:usuario  cpu:>=5  mem:>=500',
  chips: [['Fuera de lo habitual', 'state:anomalo'], ['Con actividad', 'cpu:>=1'], ['Más de 500 MB', 'mem:>=500'], ['De este usuario', 'owner:usuario'], ['Del SOC', 'soc:true']],
  cols: [
    ['Programa', u => el('span', {}, u.name, u.soc ? el('span', { class: 'dim' }, '  (TollWatch)') : null), '', u => u.name.toLowerCase()],
    ['CPU', u => meter(u.cpu, pct(u.cpu), u.state), '', u => u.cpu], ['CPU habitual', u => u.usual_cpu == null ? '—' : 'hasta ' + pct(u.usual_cpu), 'num', u => u.usual_cpu ?? -1],
    ['Memoria', u => meter(u.mem_pct, mega(u.mem)), '', u => u.mem], ['Lee', u => rate(u.read), 'num', u => u.read], ['Escribe', u => rate(u.write), 'num', u => u.write],
    ['Estado', u => el('span', { class: USAGE_STATE[u.state][1], title: u.why.join('. ') || null }, USAGE_STATE[u.state][0]), '', u => -USAGE_RANK[u.state]],
    ['Procesos', u => u.n, 'num', u => u.n], ['Origen', u => u.src, '', u => u.src]],
  sort: (a, b) => (b.state === 'anomalo') - (a.state === 'anomalo') || b.cpu - a.cpu || b.mem - a.mem,
  keys: {},
};
Object.assign(data, { usage: [] });
Object.assign(filters, { usage: '' });
Object.assign(selected, { usage: null });

const clock = t => new Date(t * 1000).toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit', hour12: false });
const usageChart = (w, h, points, key, name, options) => points.length > 1 ? lines(w, h, points, [[key, name, 'out']], clock, options) : nothing('El gráfico aparece después del primer minuto.');

DETAIL.usage = u => {
  const d = usageDetail && usageDetail.id === u.id ? usageDetail : null, w = Math.max(260, $('detail').clientWidth - 40);
  const block = (title, note, key, ref, max) => [el('h3', {}, title), usageChart(w, 150, d.history, key, title, { ref, max }), note ? el('p', { class: 'dim' }, note) : null];
  const learning = `Aprendiendo lo habitual: ${u.learned} %`;
  return [el('h2', {}, u.name), ...u.why.map(x => el('p', { class: USAGE_STATE[u.state][1] }, x)),
    dl([['Estado', USAGE_STATE[u.state][0]], ['CPU', pct(u.cpu) + ' del equipo'], ['Memoria', `${mega(u.mem)} (${pct(u.mem_pct)})`], ['Lee', rate(u.read)], ['Escribe', rate(u.write)],
      ['Dueño', u.owner === 'usuario' ? 'Este usuario' : u.owner === 'admin' ? 'Este usuario, como administrador' : 'Sistema u otro usuario'], ['Firma', u.signer], ['Ruta', u.path, 'mono'], ['Origen', u.src]]),
    ...(d ? [
      ...block('CPU en la última hora (%)', u.usual_cpu == null ? learning : `Línea punteada: hasta ${pct(u.usual_cpu)}, lo habitual.`, 'cpu', u.usual_cpu),
      ...block('Memoria en la última hora (MB)', u.usual_mem == null ? null : `Línea punteada: hasta ${mega(u.usual_mem)}, lo habitual.`, 'mem', u.usual_mem),
      el('h3', {}, u.n > d.procs.length ? `Los ${d.procs.length} procesos que más usan, de ${u.n}` : 'Procesos'),
      el('ul', { class: 'findings' }, ...d.procs.map(p => el('li', {}, el('b', {}, `PID ${p.pid}: ${pct(p.cpu)} de CPU, ${mega(p.mem)}`), p.cmd ? el('span', { class: 'mono' }, p.cmd) : null, p.parent ? el('small', {}, 'Lo inició ' + p.parent) : null,
        p.id ? usageProc === p.id ? responseBox('procs', p.id) : el('div', { class: 'row' }, el('button', { class: 'mini', onclick: () => { usageProc = p.id; renderDetail(); } }, 'Responder')) : null)))]
      : [el('p', { class: 'dim' }, 'Cargando…')]),
    el('div', { class: 'row' }, el('button', { onclick: () => goTo('flows', `proc:="${u.name}"`) }, 'Ver sus conexiones'), el('button', { onclick: () => goTo('alerts', `"${u.name}"`) }, 'Ver sus alertas'))];
};

function renderSummary() {
  const box = $('summary');
  box.hidden = tab !== 'usage';
  if (box.hidden || !$('tip').hidden) return;
  const cards = usageSources.map(s => {
    const plot = el('div', { class: 'plot' });
    const memory = s.memory ? `Memoria ${s.used == null ? '' : mega(s.used) + ' de '}${mega(s.memory)}` : '';
    return [plot, s, el('section', { class: 'card' }, el('div', { class: 'cardhead' }, el('h2', {}, s.src), el('p', {}, s.ready ? `CPU ${pct(s.cpu)}. ${memory}. ${s.cpus} núcleos` : 'Sin mediciones')), plot)];
  });
  box.replaceChildren(...cards.map(c => c[2]));
  if (!narrow.matches) for (const [plot, s] of cards) plot.append(usageChart(Math.floor(plot.clientWidth), 110, s.history, 'cpu', 'CPU (%)', { max: 100 }));
}

async function loadUsage() {
  const r = await fetch('/api/usage');
  if (!r.ok) throw new Error('consumo ' + r.status);
  const next = await r.json(), id = selected.usage;
  data.usage = next.rows; usageSources = next.sources;
  if (id) usageDetail = await fetch('/api/usage?id=' + encodeURIComponent(id)).then(x => x.ok ? x.json() : null).catch(() => null);
  if (tab !== 'usage') return;
  const key = JSON.stringify([next, id]);
  if (key === usageKey) return;
  usageKey = key;
  renderSummary(); renderList();
  if ($('tip').hidden && !String(getSelection()) && !$('detail').contains(document.activeElement)) { const y = $('detail').scrollTop; renderDetail(); $('detail').scrollTop = y; }
}
addEventListener('resize', () => renderSummary());
