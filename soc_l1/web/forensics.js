'use strict';
// Ficha de un movimiento. La comparten la carretera y el panel; usa el() de la página que la carga.
const INDICATORS = {
  consola_inversa: 'Abre una consola controlada desde la red', ordenes_remotas: 'Ejecuta órdenes que recibe por la red', codigo_oculto: 'Decodifica y ejecuta código oculto',
  descarga_y_ejecuta: 'Descarga código y lo ejecuta', robo_y_envio: 'Nombra archivos con claves y envía datos', lee_credenciales: 'Nombra archivos con claves o contraseñas',
  nombra_claves: 'Compara nombres de archivos con claves', cifrado_masivo: 'Cifra archivos en masa', registra_teclas: 'Registra las teclas', espia_pantalla: 'Captura pantalla o cámara y envía datos', persistencia: 'Se instala en el arranque automático',
  inyecta_memoria: 'Carga código en memoria', escanea_red: 'Escanea puertos o equipos', fuerza_bruta: 'Prueba accesos en serie', borrado_masivo: 'Borra carpetas completas',
  sin_revisar: 'No se pudo revisar por completo', ya_no_existe: 'El archivo desapareció antes de poder leerlo', evita_analisis: 'Comprueba si lo están analizando', canal_encubierto: 'Usa un canal habitual para sacar datos',
};
const F = {
  when: t => t ? new Date(t * 1000).toLocaleString('es', { hour12: false, day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '',
  size: n => n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB',
  link: (href, text) => el('a', { href, target: '_blank', rel: 'noopener noreferrer' }, text),
  dl: pairs => el('dl', {}, ...pairs.filter(p => p && p[1]).flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])),
  /** Huella con botón para copiar. Buscarla en VirusTotal envía solo la huella, nunca el archivo, y recién al hacer clic. */
  print(value, lookup) {
    const b = el('button', { class: 'mini', onclick: async () => { await navigator.clipboard.writeText(value).catch(() => null); b.textContent = 'Copiada'; setTimeout(() => { b.textContent = 'Copiar'; }, 1500); } }, 'Copiar');
    return el('span', { class: 'print' }, el('code', {}, value), b, lookup ? F.link('https://www.virustotal.com/gui/file/' + value, 'Buscar en VirusTotal') : null);
  },
  section: (title, ...kids) => { const k = kids.filter(Boolean); return k.length ? el('section', { class: 'fx' }, el('h3', {}, title), ...k) : null; },
};

function originSteps(d) {
  const steps = [], r = d.remote, incoming = d.ssh || d.login;
  if (incoming && r) {
    steps.push(['Equipo de origen', r.ip + (d.login?.machine ? ` (${d.login.machine})` : ''), r.mac && `dirección física ${r.mac}`]);
    steps.push([d.ssh ? 'Entró por SSH' : 'Inicio de sesión', `usuario ${incoming.user || d.login?.user || 'desconocido'}`, d.ssh && `con una clave ${d.ssh.type}`]);
    steps.push(['Tu equipo', 'sesión abierta']);
    return steps;
  }
  if (d.origin) steps.push(['Origen de la sesión', d.origin]);
  const chain = [...d.chain].reverse();
  if (chain[0]?.parent && !d.origin) steps.push(['Iniciado por', chain[0].parent]);
  for (const p of chain) steps.push([`${p.name} (${p.pid})`, p.cmd || p.path, [p.admin && 'como administrador', p.tty && `terminal ${p.tty}`, p.cwd && `carpeta ${p.cwd}`, F.when(p.ts)].filter(Boolean).join(', ')]);
  if (r) steps.push(['El otro equipo', r.name ? `${r.name} (${r.ip})` : r.ip]);
  return steps;
}

function forensicNodes(d) {
  const steps = originSteps(d), s = d.script, x = d.exe, r = d.remote;
  return [
    F.section('De dónde vino', steps.length ? el('ol', { class: 'steps-from' }, ...steps.map(([a, b, c]) => el('li', {}, el('b', {}, a), el('span', {}, b), c ? el('small', {}, c) : null)))
      : el('p', { class: 'dim' }, 'No hay datos del proceso: terminó antes de poder leerlo o es de otro usuario.')),
    s && F.section('Qué hace el script', F.dl([['Archivo', s.path || 'código escrito en la línea de comandos'], ['Tamaño', s.size && F.size(s.size)], ['Se conecta a', s.hosts.join(', ')], ['Módulos propios', (s.modules || []).join(', ')]]),
      s.error ? el('p', { class: 'dim' }, s.error[0].toUpperCase() + s.error.slice(1) + '.') : null,
      s.findings.length ? el('ul', { class: 'findings' }, ...s.findings.map(f => el('li', {}, el('b', {}, INDICATORS[f.id] || f.id), f.code ? el('code', {}, `${f.file ? f.file + ' ' : ''}línea ${f.line}: ${f.code}`) : null)))
        : s.error ? null : el('p', { class: 'dim' }, s.sha256 ? 'No se encontraron comportamientos peligrosos en el código.' : 'No hay un archivo suelto que revisar.')),
    F.section('Huellas digitales',
      s?.sha256 ? el('div', {}, el('p', {}, 'Script (SHA-256, cuando se ejecutó)'), F.print(s.sha256, true)) : null,
      x?.sha256 ? el('div', {}, el('p', {}, `Programa ${x.path} (SHA-256, ahora)`), F.print(x.sha256, true)) : x?.error ? el('p', { class: 'dim' }, `Programa: ${x.error}.`) : null,
      x?.signer ? el('p', {}, `Firma digital: ${x.signer}`) : null,
      d.ssh ? el('div', {}, el('p', {}, `Clave SSH con la que entró (${d.ssh.type})`), F.print(d.ssh.print), el('p', { class: 'dim' }, 'Identifica la clave de quien entró. Comparala con: ssh-keygen -lf archivo.pub')) : null,
      d.tls ? el('div', {}, el('p', {}, `Certificado de ${d.tls.subject || d.tls.sni}, emitido por ${d.tls.issuer || '?'}, vence ${d.tls.until}, ${d.tls.version}`), F.print(d.tls.sha256)) : null),
    F.section('Tokens y contraseñas', d.tokens.length ? el('ul', { class: 'findings' }, ...d.tokens.map(t => el('li', {}, el('b', {}, t.kind + (t.sample ? `  ${t.sample}` : '')), el('span', {}, 'En ' + t.where), t.print ? el('small', {}, 'huella ' + t.print) : null)))
      : el('p', { class: 'dim' }, 'No se vio ninguno.'), d.tokens.length ? el('p', { class: 'dim' }, 'El SOC no guarda los valores. La huella sirve para saber si es el mismo token.') : null),
    r && F.section('El otro equipo', r.ioc ? el('p', { class: 'bad' }, `Está en una lista de amenazas: ${r.ioc}`) : null,
      F.dl([['IP', r.ip], ['Red', r.scope === 'publica' ? 'Internet' : r.scope === 'lan' ? 'Red local' : 'Este equipo'], ['Nombre', r.name], ['', r.hint], ['Dirección física', r.mac], ['Primera vez', F.when(r.first)], ['Última vez', F.when(r.last)],
        ['Conexiones', r.count && String(r.count)], ['Puertos', r.ports.join(', ')], ['Programas', r.programs.join(', ')]]),
      r.scope === 'publica' ? el('p', { class: 'links' }, F.link('https://www.virustotal.com/gui/ip-address/' + encodeURIComponent(r.ip), 'Ver IP en VirusTotal'), F.link('https://www.abuseipdb.com/check/' + encodeURIComponent(r.ip), 'Ver en AbuseIPDB')) : null,
      r.alerts.length ? el('p', {}, 'Otras alertas de esta IP:') : null,
      r.alerts.length ? el('ul', {}, ...r.alerts.map(a => el('li', {}, `${a.title} (nivel ${a.level}, ×${a.count})`))) : null),
    d.times.length > 1 ? F.section('Últimas veces', el('p', { class: 'times' }, d.times.map(F.when).join(' ,  '))) : null,
  ].filter(Boolean);
}
const loadForensics = (kind, id) => fetch(`/api/forensics?kind=${kind}&id=${id}`).then(r => r.ok ? r.json() : null).catch(() => null);

/** Pausar, terminar o aislar. Siempre muestra a qué procesos afecta y pide confirmación. */
let answering = { key: '', node: null };  // la ficha se redibuja seguido: la confirmación a medio dar no se pierde
function responseBox(kind, id) {
  if (!id) return null;
  const key = kind + id;
  if (answering.key === key) return answering.node;
  const box = el('div', {}), node = F.section('Responder', box);
  const button = (text, run, cls) => el('button', { class: cls || '', onclick: run }, text);
  const say = (text, bad) => el('p', { class: bad ? 'bad' : '', role: 'status' }, text);
  async function load(...before) {
    const d = await fetch(`/api/respond?kind=${kind}&id=${id}`).then(r => r.ok ? r.json() : null).catch(() => null);
    if (!d) return box.replaceChildren(...before, say('No se pudo consultar el proceso.', true));
    if (!d.local) return box.replaceChildren(...before, el('p', { class: 'dim' }, 'Por seguridad, las respuestas solo se dan desde el propio equipo.'));
    const n = d.procs.length, all = n === 1 ? 'el proceso' : `los ${n} procesos`, row = el('div', { class: 'row' });
    const ask = (action, title, note, yes, cls) => () => box.replaceChildren(el('p', {}, el('b', {}, title)),
      n && action !== 'reanudar' ? el('ul', { class: 'findings' }, ...d.procs.slice(0, 12).map(p => el('li', {}, el('b', {}, `${p.name} (${p.pid})`), p.cmd ? el('span', { class: 'mono' }, p.cmd) : ''))) : '',
      n > 12 ? el('p', {}, `y ${n - 12} más.`) : '', el('p', { class: 'dim' }, note),
      el('div', { class: 'row' }, button(yes, () => run(action), cls), button('Cancelar', () => load())));
    if (n) {
      row.append(d.paused ? button('Reanudar', () => run('reanudar'))
        : button('Pausar', ask('pausar', `¿Pausar ${all}?`, 'Queda congelado y se puede reanudar. Sirve para revisar con calma.', 'Sí, pausar')),
      button('Terminar', ask('terminar', `¿Terminar ${all}?`, 'Se pierde lo que no esté guardado. Si algo lo vuelve a abrir, avisará otra vez.', 'Sí, terminar', 'danger')));
    }
    if (d.file) row.append(button('Poner en cuarentena', ask('cuarentena', '¿Aislar este archivo?', `${d.file} sale de su carpeta y queda guardado sin poder ejecutarse.${n ? ` Antes se termina ${all}.` : ''} Se puede restaurar en Configuración, Respuesta.`, 'Sí, aislar', 'danger')));
    box.replaceChildren(...before, d.why ? el('p', { class: 'dim' }, d.why) : n > 1 ? el('p', {}, `Abarca ${n} procesos: este y los que abrió.`) : '', d.paused ? el('p', {}, el('b', {}, 'Está en pausa.')) : '', row,
      n && !d.file && d.file_why ? el('p', { class: 'dim' }, `Cuarentena: ${d.file_why}`) : '');
  }
  async function run(action) {
    box.replaceChildren(el('p', { class: 'dim', role: 'status' }, 'Un momento…'));
    const r = await fetch('/api/respond', { method: 'POST', headers: { 'X-SOC': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ action, kind, id }) }).catch(() => null);
    const d = await r?.json().catch(() => null);
    load(say(d ? d.detail || d.error : 'El SOC no responde.', !r?.ok || !d?.ok));
  }
  load(el('p', { class: 'dim' }, ''));
  answering = { key, node };
  return node;
}

/** «Vigilando 4 fuentes», con el detalle al abrirlo. Si algo falla, lo dice sin tener que abrir nada. */
let watchKey = '';
function watchStatus(box, status) {
  const stale = s => !s.ok || (s.every && s.last && Date.now() / 1000 - s.last > 30 + 2 * s.every), bad = status.sources.filter(stale);
  const line = s => [s.name, s.ok && stale(s) ? 'sin datos' : s.msg.slice(0, 90), s.off ? '' : stale(s) ? 'bad' : s.limited ? 'media' : 'good'];
  const rows = [...status.sources.map(line), line(status.proxy), ['Listas de amenazas', `${status.iocs.toLocaleString('es')} indicadores`, '']], key = JSON.stringify(rows);
  if (key === watchKey) return;  // redibujar lo cerraría mientras se lee
  watchKey = key;
  const n = status.sources.length, open = box.firstElementChild?.open;
  const node = el('details', {}, el('summary', { class: bad.length ? 'bad' : 'good' }, bad.length ? `Con problemas: ${bad.map(s => s.name).join(', ')}` : `Vigilando ${n} ${n === 1 ? 'fuente' : 'fuentes'}`),
    el('ul', {}, ...rows.map(([name, text, cls]) => el('li', {}, el('span', {}, name), el('b', { class: cls }, text)))));
  node.open = !!open;
  box.replaceChildren(node);
}
function watchLost(box) { watchKey = ''; box.replaceChildren(el('b', { class: 'bad' }, 'Sin conexión con TollWatch')); }

/** Lleva la alerta al analista. No envía nada: eso se confirma allá. */
const askAnalyst = id => id ? el('p', {}, el('a', { class: 'btn', href: '/ia#alerta=' + id }, 'Preguntarle a la IA')) : null;

/** Permitir o vigilar algo sin salir de la ficha. */
async function addToPolicy(entry) {
  const r = await fetch('/api/policy/add', { method: 'POST', headers: { 'X-SOC': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(entry) }).catch(() => null);
  return !!r?.ok;
}
function policyButtons(m) {
  const box = el('div', { class: 'row' }), note = `Desde la ficha, ${new Date().toLocaleDateString('es')}`;
  const button = (text, entry) => el('button', { onclick: async () => {
    const ok = await addToPolicy({ note, ...entry });
    box.replaceChildren(el('p', { role: 'status' }, ok ? 'Guardado. Podés cambiarlo en Configuración.' : 'No se pudo guardar.'));
  } }, text);
  if (m.port) box.append(button(`Permitir el puerto ${m.port}`, { kind: 'puerto', value: String(m.port), dir: m.way || 'todas', action: 'permitir' }));
  if (m.ip) box.append(button(`Permitir ${m.ip}`, { kind: 'ip', value: m.ip, action: 'permitir' }), button(`Avisar siempre de ${m.ip}`, { kind: 'ip', value: m.ip, action: 'avisar', level: 12 }));
  if (m.hash) box.append(button('Permitir este script', { kind: 'programa', value: m.hash, action: 'permitir' }));
  return box.children.length ? F.section('Configurar', box) : null;
}
