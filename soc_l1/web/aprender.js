'use strict';
const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else if (v != null && v !== false) n.setAttribute(k, v === true ? '' : v);
  n.append(...kids.filter(Boolean));
  return n;
};
const LANES = ['Páginas web', 'Descargas', 'Administración remota', 'Nombres (DNS)'];
const SEV = { baja: ['Con aviso', '#338ced'], media: ['Sospechoso', '#ecb51c'], alta: ['Amenaza', '#e2601f'], critica: ['Crítico', '#d62a70'] };

/* Cada lección: pasos que cuenta Claude, qué se mueve en la carretera y una pregunta. Todo ocurre en esta página: no se ataca ni se toca nada.
   go: [carril, sentido (1 sale, -1 entra), cada cuántos segundos, etiqueta, gravedad] */
const LESSONS = [
  { title: '¿Qué es un SOC?', go: [], steps: [
    ['normal', 'SOC suena complicado, pero es esto: alguien que mira quién entra y quién sale.'],
    ['normal', 'Tu equipo es la casa de la izquierda. Internet es la ciudad de la derecha. Cada auto es una conexión.'],
    ['normal', 'Cada carril es un tipo de viaje: páginas, descargas, administración y nombres. Lo normal va en gris.'],
    ['duda', 'TollWatch compara cada auto con una lista de comportamientos raros. Si coincide, le pone un color. Avisa, pero no frena el auto.']],
    ask: 'Si TollWatch no te avisa de nada, ¿tu equipo está limpio?', options: [
      ['Sí, seguro', false, 'Ningún programa puede prometer eso. Solo reconoce lo que está en sus reglas.'],
      ['Probablemente, pero no es una garantía', true, 'Exacto. Es un vigilante, no una garantía: seguí usando antivirus, actualizaciones y copias.'],
      ['No, siempre hay algo', false, 'Tampoco. Lo normal es que casi todos los autos sean tuyos y no pase nada.']] },
  { title: 'Alguien prueba tus puertas', rule: 'RED-014, nivel 12', go: [[2, -1, .28, 'puerto', 'alta']], steps: [
    ['normal', 'Un puerto es una puerta numerada de tu equipo. La 22 y la 3389, por ejemplo, sirven para manejarlo desde lejos.'],
    ['susto', '¡Mirá! Muchos autos seguidos, del mismo lugar, y cada uno prueba una puerta distinta.'],
    ['duda', 'Eso es un escaneo: alguien busca una puerta abierta. Todavía no entró.']],
    ask: '¿Qué hacés primero?', options: [
      ['Apagar el equipo', false, 'Es demasiado pronto: un escaneo es alguien probando el picaporte.'],
      ['Mirar de qué equipo viene y qué puertas tengo abiertas', true, 'Bien. Si es de tu red, buscá qué aparato es. En Configurar, Puertos, ves qué tenés abierto.'],
      ['Nada, es normal', false, 'En Internet pasa todo el tiempo, pero en tu red de casa no es normal.']] },
  { title: 'Mil contraseñas por minuto', rule: 'AUTH-002, nivel 13', go: [[2, -1, .4, 'clave mala', 'media'], [2, -1, 4, 'clave correcta', 'critica']], steps: [
    ['normal', 'Alguien encontró la puerta de administración y prueba contraseñas, una tras otra.'],
    ['duda', 'Cada intento fallido, solo, no dice mucho: vos también te equivocás. Muchos seguidos, sí.'],
    ['susto', 'Lo grave es esto: muchas fallas y de golpe una correcta. Puede que haya adivinado.']],
    ask: 'Ves muchas fallas y después un ingreso correcto que no hiciste vos. ¿Qué hacés?', options: [
      ['Desconectar la red y cambiar la contraseña desde otro equipo', true, 'Eso es. Primero cortás el acceso y después cambiás la clave, desde un equipo en el que confíes.'],
      ['Cambiar la contraseña en ese mismo equipo y seguir', false, 'Si ya entró, puede estar mirando lo que escribís.'],
      ['Esperar a ver si vuelve', false, 'Si ya entró, cada minuto cuenta.']] },
  { title: 'El archivo que no era una factura', rule: 'PROC-041, nivel 14', go: [[1, -1, 2.6, 'factura.pdf.exe', 'alta'], [0, 1, 1.6, '', '']], steps: [
    ['normal', 'Llega un correo: «Tu factura está lista». El archivo se llama factura.pdf… ¿o no?'],
    ['duda', 'Windows suele esconder el final del nombre. El nombre completo es factura.pdf.exe: es un programa, no un documento.'],
    ['susto', 'Si lo abrís, el que lo mandó ejecuta lo que quiera con tus permisos.']],
    ask: 'Ya lo abriste y TollWatch avisa. ¿Qué hacés?', options: [
      ['Borrarlo rápido', false, 'El programa puede seguir corriendo aunque borres el archivo, y perdés la evidencia.'],
      ['Terminar el programa y ponerlo en cuarentena desde su ficha', true, 'Bien. Así deja de correr y el archivo queda guardado para investigarlo. Después, pasá el antivirus.'],
      ['Abrirlo otra vez para ver qué hace', false, 'Eso le da otra oportunidad.']] },
  { title: 'El auto que sale manejado desde afuera', rule: 'PY-021, nivel 15', go: [[0, 1, 1.4, '', ''], [2, 1, 2, 'consola', 'critica']], steps: [
    ['normal', 'Las defensas miran sobre todo lo que entra. Por eso muchos ataques salen.'],
    ['susto', 'Un programa de tu equipo llama al atacante y le entrega una consola: desde lejos, escribe órdenes como si estuviera en tu silla.'],
    ['duda', 'Se llama consola inversa. Es de lo más grave que marca TollWatch.']],
    ask: '¿Por qué es peligrosa si la conexión salió de tu equipo?', options: [
      ['Porque quien recibe la llamada puede dar órdenes', true, 'Exacto. Importa quién maneja, no quién llamó primero.'],
      ['Porque gasta Internet', false, 'Casi no gasta. Por eso cuesta verla sin un vigilante.'],
      ['No es peligrosa: todo lo que sale es mío', false, 'Un programa malicioso en tu equipo también «sale».']] },
  { title: 'Tus archivos, bajo llave', rule: 'PY-007, nivel 15', go: [[1, 1, .7, '.bloqueado', 'critica']], steps: [
    ['normal', 'Un ransomware recorre tus carpetas, cifra cada archivo y borra el original.'],
    ['susto', 'Después deja una nota: pagá y te doy la llave. Muchas veces no la dan.'],
    ['normal', 'La mejor defensa se prepara antes: una copia de seguridad que no esté siempre conectada.']],
    ask: 'Ves que tus archivos cambian de nombre en este momento. ¿Qué hacés?', options: [
      ['Pausar o terminar el programa ya, y desconectar la red', true, 'Sí. Acá cada segundo son archivos. Pausar lo congela y te deja pensar.'],
      ['Copiar todo a un disco USB', false, 'Si el programa sigue corriendo, también cifra el USB.'],
      ['Reiniciar', false, 'Puede arrancar otra vez con el equipo, y perdés pistas.']] },
  { title: 'Una llave olvidada en el código', rule: 'Ficha, sección Tokens', go: [[0, 1, 2.2, 'ghp_••••', 'media']], steps: [
    ['normal', 'Un token es una llave larga que usan los programas para entrar a tus cuentas sin contraseña.'],
    ['duda', 'Si queda escrito en un archivo, cualquiera que lo lea puede usarlo. Y si lo subís a GitHub, lo encuentran en minutos.'],
    ['normal', 'TollWatch te dice dónde hay uno y muestra solo una parte, para no filtrarlo otra vez.']],
    ask: 'Subiste un token a un repositorio público. ¿Alcanza con borrar el archivo?', options: [
      ['Sí, ya no está', false, 'Git guarda la historia, y alguien pudo copiarlo.'],
      ['No: hay que anularlo y crear otro', true, 'Exacto. Un token expuesto se anula. Borrar el archivo no alcanza.'],
      ['Alcanza con hacer privado el repositorio', false, 'Lo que ya se copió, copiado está.']] },
  { title: 'La falsa alarma', rule: 'PROC-007, nivel 3', go: [[0, 1, 1.5, '', ''], [2, 1, 3, 'PowerShell', 'baja']], steps: [
    ['susto', '¡Un PowerShell con texto codificado! Así esconden órdenes los atacantes.'],
    ['duda', 'Pero esperá. Lo abrió tu asistente de programación, y al decodificarlo solo lista una carpeta.'],
    ['normal', 'La mayoría de las alertas de un SOC son falsas alarmas. El trabajo es revisar, no asustarse.']],
    ask: '¿Qué hacés con una alerta que ya revisaste y era tuya?', options: [
      ['Apagar la regla para siempre', false, 'Si después la usa un atacante, no te enterás.'],
      ['Cerrarla con una nota, o permitir solo ese caso', true, 'Muy bien. La nota le sirve a tu yo del futuro, y la regla sigue vigilando.'],
      ['Ignorarla y dejarla abierta', false, 'Si dejás cien alertas abiertas, no vas a ver la que importa.']] },
];

let done = {};
try { done = JSON.parse(localStorage.getItem('aprender') || '{}'); } catch { /* datos dañados: se empieza de nuevo */ }
let lesson = 0, step = 0, cars = [], last = 0, clock = 0, next = [];
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
const asking = () => step >= LESSONS[lesson].steps.length;

function open(n) { lesson = Math.max(0, Math.min(LESSONS.length - 1, n)); step = 0; cars = []; next = []; draw(); }
function draw() {
  const L = LESSONS[lesson], score = Object.keys(done).length;
  $('score').textContent = `${score} de ${LESSONS.length} lecciones`;
  $('list').replaceChildren(...LESSONS.map((l, i) => el('button', { 'aria-current': i === lesson ? 'step' : null, class: done[i] ? 'done' : null, onclick: () => { location.hash = i + 1; } }, `${i + 1}. ${l.title}${done[i] ? ' ✓' : ''}`)));
  const box = $('talk');
  if (!asking()) {
    box.replaceChildren(el('h1', {}, L.title), el('p', { class: 'say' }, L.steps[step][1]),
      el('div', { class: 'row' }, step ? el('button', { onclick: () => { step--; draw(); } }, 'Atrás') : null, el('button', { id: 'go', class: 'main', onclick: () => { step++; draw(); $('talk').querySelector('button')?.focus(); } }, step === L.steps.length - 1 ? 'Ahora te toca a vos' : 'Seguir')));
  } else {
    const answer = el('p', { role: 'status', class: 'answer' });
    box.replaceChildren(el('h1', {}, L.ask), el('div', { class: 'options' }, ...L.options.map(([text, ok, why]) => el('button', { onclick: e => {
      for (const b of box.querySelectorAll('.options button')) b.classList.remove('yes', 'no');
      e.target.classList.add(ok ? 'yes' : 'no');
      answer.textContent = (ok ? '✓ ' : '✗ ') + why;
      if (!ok || done[lesson]) return;
      done[lesson] = 1; localStorage.setItem('aprender', JSON.stringify(done));
      $('score').textContent = `${Object.keys(done).length} de ${LESSONS.length} lecciones`;
    } }, text))), answer, L.rule ? el('p', { class: 'rule' }, `En TollWatch: ${L.rule}`) : null,
      el('div', { class: 'row' }, el('button', { onclick: () => { step = 0; draw(); } }, 'Verla otra vez'), lesson < LESSONS.length - 1 ? el('button', { class: 'main', onclick: () => { location.hash = lesson + 2; } }, 'Siguiente lección') : el('a', { class: 'btn main', href: '/carretera' }, 'Ver mi carretera de verdad')));
  }
}

const canvas = $('scene'), o = canvas.getContext('2d');
const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
function frame(now) {
  const dt = Math.min(.05, (now - last) / 1000 || 0); last = now; clock += dt;
  const W = canvas.clientWidth, H = canvas.clientHeight, dpr = devicePixelRatio || 1;
  if (canvas.width !== Math.round(W * dpr) || canvas.height !== Math.round(H * dpr)) { canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr); }
  o.setTransform(dpr, 0, 0, dpr, 0, 0); o.clearRect(0, 0, W, H);
  const L = LESSONS[lesson], small = W < 620, left = small ? 46 : 92, right = W - left, top = 14, lane = (H - 28) / 4, line = css('--line'), text = css('--text'), dim = css('--dim');
  o.textBaseline = 'middle'; o.textAlign = 'left';
  LANES.forEach((name, i) => {
    o.fillStyle = css('--panel'); o.fillRect(left, top + i * lane + 2, right - left, lane - 4);
    o.fillStyle = dim; o.font = '14px Overpass,"Segoe UI", system-ui, sans-serif'; o.fillText(name, left + 10, top + i * lane + 14);
    o.strokeStyle = line; o.setLineDash([14, 12]); o.beginPath(); o.moveTo(left, top + i * lane); o.lineTo(right, top + i * lane); o.stroke(); o.setLineDash([]);
  });
  // casa y ciudad
  const mid = H / 2, w = small ? 30 : 56;
  o.fillStyle = css('--accent'); o.fillRect(left / 2 - w / 2, mid - 14, w, 40); o.beginPath(); o.moveTo(left / 2 - w / 2 - 7, mid - 14); o.lineTo(left / 2, mid - 44); o.lineTo(left / 2 + w / 2 + 7, mid - 14); o.fill();
  o.fillStyle = dim; for (const [dx, h] of [[-.5, 60], [-.16, 96], [.2, 74]]) o.fillRect(right + left / 2 + dx * w, mid + 26 - h, w * .3, h);
  o.textAlign = 'center'; o.fillStyle = text; if (small) o.font = '12px Overpass,"Segoe UI", system-ui, sans-serif'; o.fillText('Tu equipo', left / 2, mid + 44); o.fillText('Internet', right + left / 2, mid + 44);
  const flow = [[0, 1, 1.9, '', ''], [3, 1, 2.7, '', ''], [1, -1, 3.7, '', ''], ...(step || asking() ? L.go : L.go.filter(g => !g[4]))];
  flow.forEach(([ln, dir, every, label, sev], i) => {
    next[i] ??= clock + i * .4;
    if (clock < next[i] || cars.length > 60) return;
    next[i] = clock + every * (.85 + Math.random() * .3);
    cars.push({ ln, dir, label, sev, x: 0, v: (sev ? .2 : .26) + Math.random() * .05 });
  });
  cars = cars.filter(c => c.x <= 1);
  const shown = [];
  for (const c of cars) {
    c.x += c.v * dt;
    const x = left + (c.dir > 0 ? c.x : 1 - c.x) * (right - left), y = top + c.ln * lane + lane * .73, color = c.sev ? SEV[c.sev][1] : '#8b979d', len = 34;
    o.globalAlpha = Math.min(1, c.x * 14, (1 - c.x) * 14);
    o.fillStyle = color; o.beginPath(); o.roundRect(x - len / 2, y - 8, len, 14, 4); o.fill(); o.beginPath(); o.roundRect(x - 9, y - 15, 18, 9, 3); o.fill();
    o.fillStyle = '#20282c'; for (const wx of [-10, 10]) { o.beginPath(); o.arc(x + wx, y + 7, 4, 0, 7); o.fill(); }
    if (c.label && !shown.some(s => s[0] === c.ln && Math.abs(s[1] - x) < 90)) { shown.push([c.ln, x]); o.font = '600 13px Overpass,"Segoe UI", system-ui, sans-serif'; const tw = o.measureText(c.label).width + 12; o.fillStyle = color; o.beginPath(); o.roundRect(x - tw / 2, y - 36, tw, 17, 4); o.fill(); o.fillStyle = c.sev === 'media' ? '#1b2529' : '#fff'; o.fillText(c.label, x, y - 27); }
    o.globalAlpha = 1;
  }
  const c2 = $('claude'), g = c2.getContext('2d'), s = 190;
  if (c2.width !== s * dpr) c2.width = c2.height = s * dpr;
  g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, s, s);
  claude(g, s / 2, s - 14, 1, still ? .4 : clock, asking() || still ? 0 : Math.abs(Math.sin(clock * 9)) * .5, asking() ? 'duda' : L.steps[step][0]);
  if (!still) requestAnimationFrame(frame);
}
const go = () => open((parseInt(location.hash.slice(1), 10) || 1) - 1);
document.documentElement.dataset.theme = localStorage.getItem('theme') || 'dark';
addEventListener('hashchange', go);
go();
if (still) { for (let i = 0; i < 60; i++) frame(last + 50); addEventListener('click', () => frame(last + 50)); } else requestAnimationFrame(frame);
