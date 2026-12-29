// Graba un video cuadro por cuadro con Chrome sin ventana. Necesita la demo abierta; después los cuadros se unen con ffmpeg (ver docs/USO.md).
//   node tools/corto/grabar.mjs CARPETA SEGUNDOS [http://127.0.0.1:3054]          el corto: escena.js con voz.json
//   node tools/corto/grabar.mjs CARPETA final [http://127.0.0.1:3054] [CADA]      el video final: final.js con linea.json y fotos
// El gancho del video final son los cuadros del corto, que tienen que estar en CARPETA/../corto-01. CADA=30 graba un cuadro por segundo, para revisar.
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { withChrome } from './chrome.mjs';

const [dir, what = '5', url = 'http://127.0.0.1:3054', every = '1'] = process.argv.slice(2);
if (!dir) throw new Error('Falta la carpeta');
const final = what === 'final', frames = join(dir, +every > 1 ? 'muestra' : 'cuadros'), read = f => readFileSync(join(dir, f), 'utf8');
const name = i => join(frames, String(i).padStart(4, '0') + '.jpg');
rmSync(frames, { recursive: true, force: true }); mkdirSync(frames, { recursive: true });
await withChrome(url, { width: 960, height: 540 }, async ({ js }) => {
  for (const file of ['../../soc_l1/web/claude.js', final ? 'final.js' : 'escena.js']) await js(readFileSync(new URL(file, import.meta.url), 'utf8'));
  let from = 0, to = Math.round(what * 30);
  if (final) {
    const line = JSON.parse(read('linea.json')), last = line.at(-1);
    from = Math.round(line[1].start * 30); to = Math.round((last.start + last.length) * 30);
    if (+every === 1) for (let i = 0; i < from; i++) copyFileSync(join(dir, '../corto-01/cuadros', String(i).padStart(4, '0') + '.jpg'), name(i));
    await js('window.fotos = {}');
    for (const f of readdirSync(join(dir, 'fotos'))) await js(`fotos[${JSON.stringify(f.replace('.jpg', ''))}] = '${readFileSync(join(dir, 'fotos', f)).toString('base64')}'`);
    console.log(await js(`escena(${JSON.stringify(line)}, fotos, ${read('fotos.json')})`));
  } else console.log(await js(`escena(${read('voz.json')})`));
  for (let i = from; i < to; i++) {
    const jpg = await js(i % every ? `cuadro(${i}), 0` : `cuadro(${i})`);
    if (jpg) writeFileSync(name(i), Buffer.from(jpg, 'base64'));
  }
  console.log(to, 'cuadros');
});
