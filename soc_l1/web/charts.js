'use strict';
// Gráficos SVG sin dependencias. Los colores salen de clases CSS; el texto nunca usa el color de la serie.
const NS = 'http://www.w3.org/2000/svg';
function svg(tag, props = {}, ...kids) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (v != null) n.setAttribute(k, v);
  }
  n.append(...kids.filter(k => k != null).map(k => k instanceof Node ? k : String(k)));
  return n;
}
const label = (x, y, text, anchor = 'start', cls = 'axis') => svg('text', { x, y, 'text-anchor': anchor, class: cls }, text);
const cut = (s, n) => s.length > n ? s.slice(0, n - 1) + '…' : s;

// Tooltip único. tip = función que devuelve líneas de texto; también responde al foco del teclado.
const Tip = {
  show(x, y, lines) {
    const t = $('tip');
    t.replaceChildren(...lines.map((l, i) => el(i ? 'div' : 'b', {}, ...(Array.isArray(l) ? [el('i', { class: 'key ' + l[0] }), l[1]] : [l]))));
    t.hidden = false;
    const w = t.offsetWidth, h = t.offsetHeight;
    t.style.left = Math.max(4, Math.min(innerWidth - w - 8, x + 14)) + 'px';
    t.style.top = (y + h + 20 > innerHeight ? Math.max(4, y - h - 10) : y + 14) + 'px';
  },
  hide() { $('tip').hidden = true; },
  props(lines, onclick) {
    return {
      tabindex: 0, role: onclick ? 'button' : 'img', 'aria-label': lines.map(l => Array.isArray(l) ? l[1] : l).join('. '),
      onpointermove: e => Tip.show(e.clientX, e.clientY, lines), onpointerleave: Tip.hide,
      onfocus: e => { const b = e.target.getBoundingClientRect(); Tip.show(b.right, b.top, lines); }, onblur: Tip.hide,
      ...(onclick && { onclick, onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onclick(); } } }),
    };
  },
};

function ticks(max) {
  if (max <= 4) return [...Array(Math.max(1, Math.ceil(max)) + 1).keys()];
  const raw = max / 4, mag = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, [1, 2, 5, 10].find(m => m * mag >= raw) * mag);
  const out = [];
  for (let v = 0; v < max + step; v += step) out.push(v);
  return out;
}
// Columna con punta redondeada y base recta.
const column = (x, y, w, h, round) => {
  const r = round ? Math.min(4, w / 2, h) : 0;
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
};
function frame(w, h, max) {
  const m = { l: 40, r: 10, t: 10, b: 24 }, ts = ticks(max), top = ts.at(-1);
  const y = v => m.t + (h - m.t - m.b) * (1 - v / top);
  const root = svg('svg', { width: w, height: h, viewBox: `0 0 ${w} ${h}` });
  for (const t of ts) root.append(svg('line', { x1: m.l, x2: w - m.r, y1: y(t), y2: y(t), class: t ? 'grid' : 'base' }), label(m.l - 6, y(t) + 4, t.toLocaleString('es'), 'end'));
  return { m, y, root, pw: w - m.l - m.r };
}
function timeAxis(f, h, buckets, fmt) {
  const every = Math.ceil(buckets.length / Math.max(2, Math.floor(f.pw / 90)));
  buckets.forEach((b, i) => {
    if (i % every === 0) f.root.append(label(f.m.l + f.pw * (i + .5) / buckets.length, h - 6, fmt(b.t), i ? 'middle' : 'start'));
  });
}

/** Columnas apiladas en el tiempo. series: [[clave, nombre, clase]] de abajo hacia arriba. */
function stackedColumns(w, h, buckets, series, fmt) {
  const total = b => series.reduce((s, [k]) => s + b[k], 0);
  const f = frame(w, h, Math.max(1, ...buckets.map(total))), slot = f.pw / buckets.length, bw = Math.max(2, Math.min(24, slot - 2));
  buckets.forEach((b, i) => {
    const x = f.m.l + slot * i, g = svg('g', {});
    let acc = 0;
    const used = series.filter(([k]) => b[k]);
    used.forEach(([k, , cls], j) => {
      const y1 = f.y(acc), y2 = f.y(acc += b[k]), gap = j ? 2 : 0;
      g.append(svg('path', { d: column(x + (slot - bw) / 2, y2, bw, Math.max(1, y1 - y2 - gap), j === used.length - 1), class: 'f-' + cls }));
    });
    if (used.length) g.append(svg('rect', { x, y: f.m.t, width: slot, height: h - f.m.t - f.m.b, class: 'hit',
      ...Tip.props([fmt(b.t, true), ...used.map(([k, n, cls]) => ['f-' + cls, `${n}: ${b[k]}`])]) }));
    f.root.append(g);
  });
  timeAxis(f, h, buckets, fmt);
  return f.root;
}

/** Líneas en un mismo eje, con mira vertical. ref: valor de referencia punteado. max: tope fijo del eje. */
function lines(w, h, buckets, series, fmt, { ref, max } = {}) {
  const f = frame(w, h, max || Math.max(1, ref || 0, ...buckets.flatMap(b => series.map(([k]) => b[k]))));
  const x = i => f.m.l + f.pw * (i + .5) / buckets.length;
  for (const [k, , cls] of series) {
    const pts = buckets.map((b, i) => `${x(i)},${f.y(b[k])}`).join('L');
    f.root.append(svg('path', { d: `M${x(0)},${f.y(0)}L${pts}L${x(buckets.length - 1)},${f.y(0)}Z`, class: 'area f-' + cls }),
      svg('path', { d: 'M' + pts, class: 'line s-' + cls }));
  }
  if (ref) f.root.append(svg('line', { x1: f.m.l, x2: w - f.m.r, y1: f.y(ref), y2: f.y(ref), class: 'ref' }));
  timeAxis(f, h, buckets, fmt);
  const cross = svg('line', { y1: f.m.t, y2: h - f.m.b, class: 'cross', visibility: 'hidden' });
  const dots = series.map(([, , cls]) => svg('circle', { r: 4, class: 'dot f-' + cls, visibility: 'hidden' }));
  let at = buckets.length - 1;
  const move = (i, px, py) => {
    at = Math.max(0, Math.min(buckets.length - 1, i));
    cross.setAttribute('x1', x(at)); cross.setAttribute('x2', x(at));
    dots.forEach((d, j) => { d.setAttribute('cx', x(at)); d.setAttribute('cy', f.y(buckets[at][series[j][0]])); });
    [cross, ...dots].forEach(n => n.setAttribute('visibility', 'visible'));
    Tip.show(px, py, [fmt(buckets[at].t, true), ...series.map(([k, n, cls]) => ['f-' + cls, `${n}: ${buckets[at][k].toLocaleString('es')}`])]);
  };
  const off = () => { [cross, ...dots].forEach(n => n.setAttribute('visibility', 'hidden')); Tip.hide(); };
  const byKey = i => { const b = f.root.getBoundingClientRect(); move(i, b.left + x(Math.max(0, Math.min(buckets.length - 1, i))), b.top + 20); };
  f.root.append(cross, ...dots, svg('rect', { x: f.m.l, y: f.m.t, width: f.pw, height: h - f.m.t - f.m.b, class: 'hit', tabindex: 0, role: 'img',
    'aria-label': 'Usá las flechas para recorrer los valores',
    onpointermove: e => move(Math.floor((e.clientX - f.root.getBoundingClientRect().left - f.m.l) / f.pw * buckets.length), e.clientX, e.clientY),
    onpointerleave: off, onblur: off, onfocus: () => byKey(at),
    onkeydown: e => { const d = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (d) { e.preventDefault(); byKey(at + d); } } }));
  return f.root;
}

/** Medidor semicircular por tramos. bands: [[desde, hasta, clase]] */
function gauge(w, value, bands, max) {
  const r = w / 2 - 14, cx = w / 2, cy = w / 2, h = w / 2 + 28;
  const pt = (v, rad) => { const a = Math.PI * (1 - v / max); return [cx + rad * Math.cos(a), cy - rad * Math.sin(a)]; };
  const root = svg('svg', { width: w, height: h, viewBox: `0 0 ${w} ${h}`, 'aria-hidden': 'true' });
  const gap = max * .006;
  for (const [a, b, cls] of bands) {
    const [x1, y1] = pt(a + (a ? gap : 0), r), [x2, y2] = pt(b - (b < max ? gap : 0), r);
    root.append(svg('path', { d: `M${x1},${y1}A${r},${r} 0 0 1 ${x2},${y2}`, class: `arc s-${cls}` + (value >= a && (value < b || b === max) ? ' on' : '') }));
  }
  const [mx, my] = pt(value, r);
  root.append(svg('circle', { cx: mx, cy: my, r: 9, class: 'needle' }), label(14, h - 1, '0', 'middle'), label(w - 14, h - 1, max, 'middle'));
  return root;
}

/** Mapa de enlaces: procesos a la izquierda, destinos a la derecha, grosor = conexiones. */
function linkMap(w, links, onPick) {
  const top = (idx, n) => {
    const sums = new Map();
    for (const l of links) sums.set(l[idx], (sums.get(l[idx]) || 0) + l[3]);
    // Hasta 4 lugares reservados para lo entrante: nunca debe quedar escondido en «Otros».
    const ranked = [...sums].sort((a, b) => b[1] - a[1]).map(e => e[0]), inbound = new Set(links.filter(l => l[0] === 'in').map(l => l[idx]));
    const keep = new Set([...ranked.filter(x => inbound.has(x)).slice(0, 4), ...ranked].slice(0, n + 4));
    return ranked.filter(x => keep.has(x) && (inbound.has(x) || ranked.indexOf(x) < n)).slice(0, n + 4);
  };
  const L = top(1, 7), R = top(2, 9), OTHER = 'Otros', merged = new Map();
  for (const [dir, p, r, n] of links) {
    const key = JSON.stringify([dir, L.includes(p) ? p : OTHER, R.includes(r) ? r : OTHER]);
    merged.set(key, (merged.get(key) || 0) + n);
  }
  const rows = [...merged].map(([k, n]) => [...JSON.parse(k), n]);
  const names = (i, order) => [...order, OTHER].filter(n => rows.some(r => r[i] === n));
  const left = names(1, L), right = names(2, R), total = rows.reduce((s, r) => s + r[3], 0);
  // Raíz cuadrada: un destino con miles de conexiones no debe borrar a los demás.
  const weight = n => Math.sqrt(n), gap = 12, h = Math.max(left.length, right.length) * 32 + 16;
  const place = (list, i) => {
    const sums = list.map(n => rows.filter(r => r[i] === n).reduce((s, r) => s + weight(r[3]), 0));
    return { list, sums, all: sums.reduce((a, b) => a + b, 0) };
  };
  const A = place(left, 1), B = place(right, 2);
  const scale = Math.min(...[A, B].map(s => (h - 16 - gap * s.list.length - s.list.length * 6) / s.all));
  const side = s => {
    const pos = new Map(), used = s.sums.map(v => Math.max(14, v * scale)).reduce((a, b) => a + b, 0);
    const space = (h - 16 - used) / Math.max(1, s.list.length);
    let y = 8 + space / 2;
    s.list.forEach((n, i) => { const size = Math.max(14, s.sums[i] * scale); pos.set(n, { y, size, at: y + (size - s.sums[i] * scale) / 2 }); y += size + space; });
    return pos;
  };
  const pa = side(A), pb = side(B), xl = Math.min(150, w * .27), xr = w - Math.min(210, w * .36), root = svg('svg', { width: w, height: h, viewBox: `0 0 ${w} ${h}` });
  const order = (a, b) => left.indexOf(a[1]) - left.indexOf(b[1]) || right.indexOf(a[2]) - right.indexOf(b[2]);
  for (const [dir, p, r, n] of rows.sort(order)) {
    const t = weight(n) * scale, a = pa.get(p), b = pb.get(r), y1 = a.at + t / 2, y2 = b.at + t / 2, mid = (xl + xr) / 2;
    a.at += t; b.at += t;
    root.append(svg('path', { d: `M${xl + 8},${y1}C${mid},${y1} ${mid},${y2} ${xr - 8},${y2}`, 'stroke-width': Math.max(1.5, t), class: 'link s-' + dir,
      ...Tip.props([`${p} ${dir === 'in' ? '←' : '→'} ${r}`, ['f-' + dir, `${n.toLocaleString('es')} conexiones ${dir === 'in' ? 'entrantes' : 'salientes'}`]]) }));
  }
  const node = (pos, names, idx, x, anchor, chars) => names.forEach(n => {
    const s = pos.get(n), sum = rows.filter(r => r[idx] === n).reduce((v, r) => v + r[3], 0);
    const click = n === OTHER || n.startsWith('(') ? null : () => onPick(idx, n);
    root.append(svg('g', { class: 'node', ...Tip.props([n, `${sum.toLocaleString('es')} conexiones (${Math.round(sum / total * 100)} %)`], click) },
      svg('rect', { x: anchor === 'end' ? 0 : x, y: s.y - 4, width: anchor === 'end' ? x : w - x, height: s.size + 8, class: 'hit' }),
      svg('rect', { x: x - (anchor === 'end' ? 0 : 6), y: s.y, width: 6, height: s.size, rx: 2, class: 'bar' }),
      label(anchor === 'end' ? x - 8 : x + 8, s.y + s.size / 2 + 4, cut(n, chars), anchor, 'name')));
  });
  node(pa, left, 1, xl, 'end', Math.floor((xl - 10) / 7));
  node(pb, right, 2, xr, 'start', Math.floor((w - xr - 10) / 7));
  return root;
}
