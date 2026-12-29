// Graba el corto cuadro por cuadro con Chrome sin ventana. Necesita la demo abierta y voz.json (de voz.py).
//   node tools/corto/grabar.mjs CARPETA SEGUNDOS [http://127.0.0.1:3054]
// Deja CARPETA/cuadros/0000.jpg…; después los une ffmpeg (ver docs/USO.md).
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [dir, seconds = '5', url = 'http://127.0.0.1:3054'] = process.argv.slice(2), sleep = ms => new Promise(r => setTimeout(r, ms));
const exe = [process.env.CHROME, 'C:/Program Files/Google/Chrome/Application/chrome.exe', 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', '/usr/bin/google-chrome', '/usr/bin/chromium',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].find(p => p && existsSync(p));
if (!dir || !exe) throw new Error(dir ? 'No se encontró Chrome: indicá su ruta en CHROME' : 'Falta la carpeta');
let state;
for (let i = 0; i < 40 && !state; i++) { state = await fetch(url + '/api/state').then(r => r.json()).catch(() => null); if (!state) await sleep(500); }  // la demo tarda unos segundos en abrir
if (!state?.status.sources.some(s => s.name === 'Suricata') || state.flows.some(f => f.raddr && !/^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(f.raddr))) throw new Error('Ahí no está la demo. No se graba el SOC real, porque se verían tus datos.');
const profile = mkdtempSync(join(tmpdir(), 'corto-')), frames = join(dir, 'cuadros');
rmSync(frames, { recursive: true, force: true }); mkdirSync(frames, { recursive: true });
const chrome = spawn(exe, ['--headless=new', '--remote-debugging-pipe', '--user-data-dir=' + profile, '--no-first-run', '--mute-audio', 'about:blank'], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });  // por un canal interno: no abre ningún puerto
try {
  const wait = {}, [, , , input, output] = chrome.stdio;
  let n = 0, rest = Buffer.alloc(0), sessionId;
  output.on('data', chunk => {  // cada mensaje termina en un byte nulo
    rest = Buffer.concat([rest, chunk]);
    for (let end; (end = rest.indexOf(0)) >= 0; rest = rest.subarray(end + 1)) { const d = JSON.parse(rest.subarray(0, end)); if (d.id) { wait[d.id](d); delete wait[d.id]; } }
  });
  const cdp = (method, params = {}) => new Promise(r => { wait[++n] = r; input.write(JSON.stringify({ id: n, method, params, sessionId }) + '\0'); });
  const { targetId } = (await cdp('Target.createTarget', { url: 'about:blank' })).result;
  sessionId = (await cdp('Target.attachToTarget', { targetId, flatten: true })).result.sessionId;
  const js = async expression => { const { result: r } = await cdp('Runtime.evaluate', { expression, returnByValue: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text); return r.result.value; };
  await cdp('Emulation.setDeviceMetricsOverride', { width: 960, height: 540, deviceScaleFactor: 2, mobile: false });
  await cdp('Page.navigate', { url }); await sleep(2500);
  for (const file of ['../../videos/claude.js', 'escena.js']) await js(readFileSync(new URL(file, import.meta.url), 'utf8'));
  console.log(await js(`escena(${readFileSync(join(dir, 'voz.json'), 'utf8')})`));
  for (let i = 0; i < Math.round(seconds * 30); i++) writeFileSync(join(frames, String(i).padStart(4, '0') + '.jpg'), Buffer.from(await js(`cuadro(${i})`), 'base64'));
  console.log(Math.round(seconds * 30), 'cuadros');
} finally { chrome.kill(); await sleep(500); try { rmSync(profile, { recursive: true, force: true }); } catch {} }
