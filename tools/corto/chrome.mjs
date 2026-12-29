// Abre Chrome sin ventana sobre la demo. Lo usan grabar.mjs y capturas.mjs.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const sleep = ms => new Promise(r => setTimeout(r, ms));
const exe = [process.env.CHROME, 'C:/Program Files/Google/Chrome/Application/chrome.exe', 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', '/usr/bin/google-chrome', '/usr/bin/chromium',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].find(p => p && existsSync(p));

/** Nunca se graba el SOC real: se verían los datos de quien lo usa. */
async function onlyDemo(url) {
  let state;
  for (let i = 0; i < 40 && !state; i++) { state = await fetch(url + '/api/state').then(r => r.json()).catch(() => null); if (!state) await sleep(500); }  // la demo tarda unos segundos en abrir
  if (!state?.status.sources.some(s => s.name === 'Suricata') || state.flows.some(f => f.raddr && !/^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(f.raddr))) throw new Error('Ahí no está la demo. No se graba el SOC real, porque se verían tus datos.');
}

/** use recibe { cdp, js, go }: js evalúa en la página y go abre una dirección. */
export async function withChrome(url, { width, height, scale = 2 }, use) {
  if (!exe) throw new Error('No se encontró Chrome: indicá su ruta en CHROME');
  await onlyDemo(url);
  const profile = mkdtempSync(join(tmpdir(), 'corto-'));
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
    const js = async expression => {
      const { result: r } = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      return r.result.value;
    };
    const go = async to => { await cdp('Page.navigate', { url: to }); await sleep(2500); };
    await cdp('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile: false });
    await go(url);
    return await use({ cdp, js, go });
  } finally { chrome.kill(); await sleep(500); try { rmSync(profile, { recursive: true, force: true }); } catch {} }
}
