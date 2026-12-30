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
const VERDICT = { peligroso: 'Peligroso', sospechoso: 'Sospechoso', normal: 'Parece normal', faltan_datos: 'Faltan datos' };
const DO = { nota: 'Guardar como nota', en_curso: 'Marcar en curso', escalar: 'Escalar', cerrar: 'Cerrar', falso_positivo: 'Marcar falso positivo', pausar: 'Pausar el programa', terminar: 'Terminar el programa' };
const STATUS = { en_curso: 'en_curso', escalar: 'escalada', cerrar: 'cerrada', falso_positivo: 'falso_positivo' };
const NOW = { nueva: 'nueva', en_curso: 'en curso', escalada: 'escalada', cerrada: 'cerrada', falso_positivo: 'falso positivo' };
const MODES = [['apagado', 'Apagado', 'No se envía nada.'], ['consultar', 'Solo cuando le pregunto', 'Explica y propone. Vos aplicás cada cosa con un clic.'],
  ['automatico', 'Automático', 'Revisa sola cada alerta nueva. Por su cuenta solo deja notas, escala y cierra lo leve. Lo demás lo propone.']];
let data = null, picked = null, list = null;
document.documentElement.dataset.theme = localStorage.getItem('theme') || 'dark';

async function api(path, body) {
  const r = await fetch(path, body ? { method: 'POST', headers: { 'X-SOC': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {}).catch(() => null);
  const d = await r?.json().catch(() => null);
  if (r?.status === 401) location.replace('/login' + location.hash);
  if (!r?.ok) throw new Error(d?.error || 'El SOC no responde. ¿Sigue corriendo?');
  return d;
}
let timer;
function saved(text, bad) {
  $('saved').textContent = text; $('saved').className = bad ? 'bad' : '';
  clearTimeout(timer); timer = setTimeout(() => { $('saved').textContent = ''; }, bad ? 9000 : 3000);
}
const set = async change => { try { data = await api('/api/ia/config', change); saved('Guardado'); } catch (e) { saved(e.message, true); } draw(); };

function connection() {
  const p = data.providers.find(x => x.id === data.provider), key = el('input', { id: 'key', type: 'password', autocomplete: 'off', spellcheck: 'false', placeholder: p.key ? 'Pegá otra para cambiarla' : 'Pegá tu clave' });
  const radio = (name, value, title, small, on, run) => el('label', { class: 'pick' }, el('input', { type: 'radio', name, value, checked: on, onchange: run }), el('span', {}, el('b', {}, title), small ? el('small', {}, small) : null));
  const check = (title, small, on, run) => el('label', { class: 'pick' }, el('input', { type: 'checkbox', checked: on, onchange: e => run(e.target.checked) }), el('span', {}, el('b', {}, title), el('small', {}, small)));
  const store = async value => { try { data = await api('/api/ia/clave', { provider: p.id, key: value }); if (!value && data.mode !== 'apagado' && !data.providers.find(x => x.id === p.id).key) data = await api('/api/ia/config', { mode: 'apagado' }); saved(value ? 'Clave guardada' : 'Clave borrada'); } catch (e) { saved(e.message, true); } draw(); };
  const choose = m => set({ models: { ...data.models, [p.id]: m } });
  const model = list?.id === p.id
    ? el('select', { id: 'model', onchange: e => choose(e.target.value) }, ...[...new Set([p.model, ...list.models])].map(m => el('option', { value: m, selected: m === p.model }, m)))
    : el('input', { id: 'model', value: p.model, spellcheck: 'false', onchange: e => choose(e.target.value.trim() || p.default) });
  const see = async () => { try { list = { id: p.id, models: (await api('/api/ia/modelos', { provider: p.id })).models }; saved(`${list.models.length} modelos`); } catch (e) { saved(e.message, true); } draw(); };
  return [
    el('fieldset', { class: 'three' }, el('legend', {}, '1. Qué IA usar'), ...data.providers.map(x => radio('provider', x.id, x.name, x.key ? 'Con clave' : 'Sin clave', x.id === p.id, () => { list = null; set({ provider: x.id, ...(x.key ? {} : { mode: 'apagado' }) }); }))),
    el('form', { class: 'field', onsubmit: e => { e.preventDefault(); if (key.value.trim()) store(key.value); } }, el('label', { for: 'key' }, el('b', {}, '2. Clave de API')),
      el('div', { class: 'row' }, el('div', { class: 'grow' }, key), el('button', {}, 'Guardar clave'), p.key === 'guardada' ? el('button', { type: 'button', onclick: () => store('') }, 'Borrar') : null),
      el('small', { class: 'dim' }, p.key === 'guardada' ? 'Hay una guardada en esta PC. ' : p.key === 'entorno' ? 'Se usa la de una variable de entorno. ' : '', 'Queda en un archivo que solo lee tu usuario y no se vuelve a mostrar. ', el('a', { href: p.keys, target: '_blank', rel: 'noopener noreferrer' }, `Crear una en ${p.name}`))),
    el('div', { class: 'field' }, el('label', { for: 'model' }, el('b', {}, 'Modelo')), el('div', { class: 'row' }, el('div', { class: 'grow' }, model), el('button', { type: 'button', disabled: !p.key, onclick: see }, 'Ver modelos'))),
    el('fieldset', {}, el('legend', {}, '3. Cuándo consulta'), ...MODES.map(([v, t, s]) => radio('mode', v, t, s, data.mode === v, () => set({ mode: v })))),
    data.mode === 'automatico' ? el('fieldset', {}, el('legend', {}, 'En automático'),
      el('div', { class: 'field' }, el('label', { for: 'level' }, 'Revisar desde'), el('select', { id: 'level', onchange: e => set({ level: +e.target.value }) }, ...[[7, 'Sospechoso (nivel 7)'], [12, 'Amenaza (nivel 12)'], [15, 'Solo crítico (nivel 15)']].map(([v, t]) => el('option', { value: v, selected: v === data.level }, t)))),
      check('Puede pausar programas', 'Solo en alertas de nivel 12 o más que considere peligrosas con confianza alta. Se puede reanudar. Hasta 3 en 10 minutos.', data.pause, v => set({ pause: v }))) : null,
    el('fieldset', {}, el('legend', {}, 'Privacidad y gasto'),
      check('Ocultar mis datos personales', 'Cambia tu usuario, el nombre del equipo, los correos y las direcciones de tu red. Las contraseñas y tokens reconocidos se ocultan siempre.', data.hide, v => set({ hide: v })),
      el('div', { class: 'field' }, el('label', { for: 'daily' }, 'Máximo de consultas por día'), el('input', { id: 'daily', type: 'number', min: 1, max: 1000, value: data.daily, onchange: e => set({ daily: +e.target.value }) }))),
  ].filter(Boolean);
}

/** Una propuesta. Aplicarla usa los mismos permisos y confirmaciones que hacerlo a mano. */
function proposal(run, x) {
  const a = run.now[x.alerta], box = el('div', { class: 'row' }), name = data.providers.find(p => p.id === run.provider)?.name || 'IA';
  const finish = (text, bad) => box.replaceChildren(el('span', { class: bad ? 'bad' : 'done', role: 'status' }, text));
  const note = `${name}: ${x.motivo}`, already = a && (STATUS[x.tipo] === a.status || (a.note || '').includes(note));
  const apply = async () => {
    try {
      const fresh = (await api('/api/ia')).runs.find(r => r.id === run.id)?.now[x.alerta] || a;  // pudo cambiar en el panel
      await api('/api/alert', { id: x.alerta, status: STATUS[x.tipo] || fresh.status, note: [fresh.note, note].filter(Boolean).join('\n') });
      finish('Hecho. Quedó anotado en la alerta.');
    } catch (e) { finish(e.message, true); }
  };
  if (!a) finish('La alerta ya no existe.', true);
  else if (x.hecha) finish(`Hecho en automático. ${x.detalle || ''}`);
  else if (already) finish('Ya está aplicado.');
  else if (x.tipo === 'pausar' || x.tipo === 'terminar') box.append(el('button', { onclick: () => box.replaceChildren(responseBox('alerts', x.alerta)) }, 'Ver a qué afecta'));
  else if (x.tipo === 'falso_positivo') box.append(el('button', { onclick: () => box.replaceChildren(el('span', {}, 'No volverá a avisar de esto. ¿Seguro?'), el('button', { onclick: apply }, 'Sí, silenciar'), el('button', { onclick: () => box.replaceWith(proposal(run, x).lastChild) }, 'Cancelar')) }, DO[x.tipo]));
  else box.append(el('button', { onclick: apply }, DO[x.tipo]));
  return el('li', {}, el('b', {}, DO[x.tipo]), ` en «${a?.title || 'alerta ' + x.alerta}»`, el('p', {}, x.motivo), x.detalle && !x.hecha ? el('p', { class: 'dim' }, x.detalle) : null, box);
}
function report(run) {
  const p = data.providers.find(x => x.id === run.provider);
  const title = { pregunta: run.question, revisar: 'Revisión de las alertas abiertas', alerta: 'Una alerta explicada', auto: 'Revisión automática' }[run.kind];
  return el('article', { class: 'run' }, el('h2', {}, title),
    el('p', { class: 'meta' }, `${F.when(run.ts)}, ${p?.name || run.provider}, ${run.model}. Leyó ${run.sent} ${run.sent === 1 ? 'alerta' : 'alertas'} (${(run.tokens_in + run.tokens_out).toLocaleString('es')} tokens).`),
    run.error ? el('p', { class: 'bad' }, run.error) : el('p', { class: 'say' }, run.resumen),
    run.acciones.length ? el('h3', {}, 'Qué propone') : null, run.acciones.length ? el('ul', { class: 'opinions' }, ...run.acciones.map(x => proposal(run, x))) : null,
    run.alertas.length ? el('h3', {}, 'Qué piensa de cada alerta') : null,
    run.alertas.length ? el('ul', { class: 'opinions' }, ...run.alertas.map(v => { const a = run.now[v.id]; return el('li', { class: v.veredicto }, el('b', {}, VERDICT[v.veredicto]), ` (confianza ${v.confianza}): `, el('a', { href: `/#alerta=${v.id}` }, a?.title || `alerta ${v.id}`), a ? el('small', { class: 'dim' }, `  nivel ${a.level}, ${NOW[a.status]}`) : null, el('p', {}, v.explicacion)); })) : null);
}

function draw() {
  const ready = data.mode !== 'apagado', p = data.providers.find(x => x.id === data.provider);
  $('connection').replaceChildren(...connection());
  if (!ready) $('setup').open = true;
  $('ask').hidden = !ready;
  $('review').textContent = `Revisar las abiertas (${data.open})`;
  $('about').replaceChildren(`Se envía a ${p.name}: hasta 30 alertas, las más graves primero, con los comandos y las líneas de script que las causaron. No se mandan archivos completos. Hoy: ${data.today.n} de ${data.daily} consultas. La IA se puede equivocar.`);
  $('runs').replaceChildren(...data.runs.map(report));
}
const query = () => { const q = $('question').value.trim(); return picked && !q ? { kind: 'alerta', ids: [picked] } : q ? { kind: 'pregunta', question: q } : { kind: 'revisar' }; };
async function consult(body) {
  const buttons = document.querySelectorAll('#ask button');
  buttons.forEach(b => { b.disabled = true; });
  $('msg').className = 'dim'; $('msg').textContent = 'Pensando… puede tardar un minuto.'; $('sent').hidden = true;
  try { await api('/api/ia/consulta', body); $('msg').textContent = ''; $('question').value = ''; aim(null); } catch (e) { $('msg').className = 'bad'; $('msg').textContent = e.message; }
  buttons.forEach(b => { b.disabled = false; });
  data = await api('/api/ia').catch(() => data);
  draw();
}
$('form').addEventListener('submit', e => { e.preventDefault(); if (picked || $('question').value.trim()) consult(query()); else $('question').focus(); });
$('question').addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); $('form').requestSubmit(); } });
$('review').addEventListener('click', () => consult({ kind: 'revisar' }));
$('preview').addEventListener('click', async () => {
  if (!$('sent').hidden) { $('sent').hidden = true; $('preview').textContent = 'Ver qué se envía'; return; }
  try { $('sent').textContent = (await api('/api/ia/previa', query())).text; $('sent').hidden = false; $('preview').textContent = 'Ocultar'; } catch (e) { $('msg').className = 'bad'; $('msg').textContent = e.message; }
});
/** Llegar desde la ficha de una alerta deja lista la consulta, sin enviarla. */
function aim(id) {
  picked = id;
  $('send').textContent = id ? `Explicar la alerta ${id}` : 'Preguntar';
  if (!id && location.hash) history.replaceState(null, '', location.pathname);
}
const fromHash = () => aim(+(location.hash.match(/^#alerta=(\d+)$/)?.[1] || 0) || null);
addEventListener('hashchange', fromHash);
fromHash();
api('/api/ia').then(d => { data = d; draw(); }).catch(e => { $('connection').replaceChildren(el('p', { class: 'bad' }, e.message)); $('setup').open = true; });
setInterval(async () => {  // en automático llegan solas; no se redibuja mientras se usa la página
  if (data?.mode !== 'automatico' || document.hidden || $('runs').contains(document.activeElement)) return;
  const d = await api('/api/ia').catch(() => null);
  if (d && d.runs[0]?.id !== data.runs[0]?.id) { data = d; draw(); }
}, 15000);
