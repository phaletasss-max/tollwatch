// Fotos del panel de la demo para mostrarlo en un video, y dónde está cada cosa que se va a resaltar.
//   node tools/corto/capturas.mjs CARPETA [http://127.0.0.1:8900]
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sleep, withChrome } from './chrome.mjs';

const [dir, url = 'http://127.0.0.1:8900'] = process.argv.slice(2), marks = {};
mkdirSync(join(dir, 'fotos'), { recursive: true });
await withChrome(url, { width: 1280, height: 720 }, async ({ cdp, js, go }) => {
  /** boxes: nombre -> expresión que devuelve el elemento. Se guarda como fracción de la pantalla. */
  const shot = async (name, boxes = {}) => {
    await sleep(700);
    marks[name] = {};
    for (const [k, find] of Object.entries(boxes)) {
      marks[name][k] = await js(`(() => { const r = (${find})?.getBoundingClientRect(); return r && [r.x / innerWidth, r.y / innerHeight, r.width / innerWidth, r.height / innerHeight]; })()`);
      if (!marks[name][k]) throw new Error(`${name}: no se encontró ${k}`);
    }
    writeFileSync(join(dir, 'fotos', name + '.jpg'), Buffer.from((await cdp('Page.captureScreenshot', { format: 'jpeg', quality: 93 })).result.data, 'base64'));
  };
  const tab = name => js(`document.querySelector('[data-tab=${name}]').click()`);
  const text = (sel, t) => `[...document.querySelectorAll('${sel}')].find(x => x.textContent.trim().startsWith('${t}'))`;
  await tab('panel'); await shot('panel');
  await tab('alerts'); await sleep(500);
  await shot('alertas', { lista: "document.querySelector('#list')" });
  // El archivo de raro.exe es inventado y no está en el disco: sin esto no aparecería el botón de cuarentena.
  await js(`window.fetch = (real => async (u, o) => { const r = await real(u, o); return String(u).startsWith('/api/respond?') ? Response.json({ ...await r.json(), file: 'C:/Users/x/Downloads/raro.exe' }) : r; })(window.fetch)`);
  await js(`[...document.querySelectorAll('#list tbody tr')].find(x => x.textContent.includes('203.0.113.66')).click()`);
  await sleep(1500);
  const at = async (name, h3, more = {}) => {
    await js(`${text('#detail h3', h3)}.scrollIntoView({ block: 'center' })`);
    await shot(name, { titulo: text('#detail h3', h3), detalle: "document.querySelector('#detail')", ...more });
  };
  await shot('alerta', { detalle: "document.querySelector('#detail')", fila: "document.querySelector('#list tr[aria-selected=true]')" });
  await at('revisar', 'Qué revisar', { pasos: text('#detail h3', 'Qué revisar') + '.nextElementSibling' });
  await at('origen', 'De dónde vino', { pasos: text('#detail h3', 'De dónde vino') + '.parentElement' });
  await at('otro', 'El otro equipo', { pasos: text('#detail h3', 'El otro equipo') + '.parentElement' });
  await at('ficha', 'Responder', { pausar: text('#detail button', 'Pausar'), terminar: text('#detail button', 'Terminar'), cuarentena: text('#detail button', 'Poner en cuarentena') });
  await tab('usage'); await shot('consumo');
  await tab('rules'); await shot('reglas');
  await js(`document.querySelectorAll('#list tbody tr')[2].click()`); await shot('regla', { apagar: text('#detail button', 'Desactivar regla') });
  await go(url + '/config'); await js(`${text('button', 'Niveles')}.click()`); await shot('configurar');
});
writeFileSync(join(dir, 'fotos.json'), JSON.stringify(marks));
console.log(marks);
