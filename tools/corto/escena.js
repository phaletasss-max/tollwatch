// Se inyecta en la carretera de la demo, después de soc_l1/web/claude.js. Detiene su reloj y dibuja cada cuadro a pedido: escena(voz) prepara y cuadro(i) devuelve un JPEG.
function escena(voz) {
  const FPS = 30, out = document.createElement('canvas');
  window.requestAnimationFrame = () => 0;
  receive = record = announce = weather = () => {};  // el tráfico de este corto lo decide el guion, no la demo
  resultOf = m => m.res; usageOf = m => m.load;
  let seed = 7;
  Math.random = () => (seed = seed * 16807 % 2147483647) / 2147483647;  // siempre sale igual
  localStorage.setItem('sky', 'dia'); sky = 'dia';
  cv.style.cssText = 'position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:9';
  if (neural) setView(false);
  resize(); C.text = null; setSky();
  cars = []; queue = []; bits = [];
  Object.assign(world, { cpu: 12, odd: 0, storm: 0, target: 0, flash: 0 });
  out.width = W * 2; out.height = H * 2;
  const o = out.getContext('2d');

  const car = (who, look, dir = 'out', extra = {}) => ({ res: 'pasa', load: { cpu: 1 + who.length % 7 * 1.3, mem: 90 + who.length * 73 % 900, odd: false }, key: '', kind: 'auto', t: 0, dir, net: 'publica', who, peer: 'ejemplo.test', port: 443, src: 'Ejemplo', look: { run: null, ai: null, admin: false, ...look }, ...extra });
  const normal = [car('chrome.exe', { run: 'html' }), car('python.exe', { run: 'python', ai: 'claude' }), car('Teams.exe', {}, 'in'), car('powershell.exe', { run: 'powershell', admin: true }),
    car('java.exe', { run: 'java' }), car('chrome.exe', { run: 'html' }, 'in'), car('node.exe', { run: 'node' }), car('cmd.exe', { run: 'cmd' }), car('git.exe', { run: 'git' }, 'in')];
  let now = 100, sent = 0, bad = null;
  const tick = () => {
    now += 1 / FPS;
    if (now > 100.2 + sent * 1.25 && !queue.length) queue.push({ m: normal[sent % normal.length], all: [] }), sent++;
    step(1 / FPS, now);
  };
  for (let i = 0; i < 7 * FPS; i++) tick();  // el video empieza con la carretera andando
  const begin = now;

  /* ---------- Subtítulos: de a una frase, con la palabra actual resaltada ---------- */
  const lines = [[]];
  for (const w of voz.words) { lines.at(-1).push(w); if (/[.!?…]$/.test(w[0])) lines.push([]); }
  if (!lines.at(-1).length) lines.pop();
  const find = rx => voz.words.find(w => rx.test(w[0]))?.[1] ?? 99, danger = find(/ataque/i), calmAt = find(/mira/i), turn = find(/^¡?eso$/i);
  function caption(t) {
    const line = lines.filter(l => l[0][1] <= t + .04).at(-1) || lines[0], hot = t >= turn;
    let size = 50;
    const width = () => { o.font = `800 ${size}px "Segoe UI",system-ui,sans-serif`; return line.reduce((s, w) => s + o.measureText(w[0]).width, 0) + (line.length - 1) * size * .28; };
    while (width() > W * .86) size -= 2;
    const total = width(), pop = 1 + .16 * Math.max(0, 1 - (t - line[0][1]) / .14);
    o.save(); o.translate(W / 2, 62); o.scale(pop, pop);
    o.fillStyle = hot ? 'rgba(120,16,16,.86)' : 'rgba(12,18,22,.8)'; o.beginPath(); o.roundRect(-total / 2 - 22, -size * .72, total + 44, size * 1.44, 16); o.fill();
    o.textAlign = 'left'; o.textBaseline = 'middle';
    let x = -total / 2;
    for (const w of line) { o.fillStyle = t >= w[1] - .03 && t < w[2] + .1 ? '#ffd166' : '#fff'; o.fillText(w[0], x, 2); x += o.measureText(w[0]).width + size * .28; }
    o.restore();
  }

  const boom = danger + .12;
  window.cuadro = i => {
    const t = i / FPS;
    if (!bad && t >= Math.max(0, boom - 3.5)) {  // cruza el control justo para que la bomba explote al decir «ataque»
      const who = car('raro.exe', {}, 'out', { res: 'critica', load: { cpu: 88, mem: 5200, odd: true } });
      bad = { m: who, all: [], d: 1, lane: 4, x: gate() - 6 * S, y: laneY(4), v: W / 8 + 70, s: 120, body: BODIES[2], tone: -.2, state: 'go', t: 0, a: 1, rot: 0, tilt: 0, roll: 0, wait: 0, result: null, slot: null, pass: true };
      cars.push(bad); check(bad, now);
    }
    while (now - begin < t) tick();
    draw(now);
    o.setTransform(1, 0, 0, 1, 0, 0);
    const zoom = 1 + .3 * smooth(t, turn, boom + .1);  // se acerca al ataque
    o.setTransform(zoom, 0, 0, zoom, -(zoom - 1) * W * 2 * .74, -(zoom - 1) * H * 2 * .92);
    o.drawImage(cv, 0, 0, W * 2, H * 2);
    o.setTransform(2, 0, 0, 2, 0, 0);
    if (t < .35) { o.fillStyle = `rgba(255,255,255,${.5 * (1 - t / .35)})`; o.fillRect(0, 0, W, H); }
    const enter = 1 - (1 - Math.min(1, (t + .12) / .45)) ** 3;  // llega saltando desde la izquierda
    claude(o, -120 + enter * 290, H - 26, 1.55, t, voz.mouth[i] || 0, t >= boom - .1 ? 'susto' : t < calmAt - .05 ? 'duda' : 'normal');
    caption(t);
    o.font = '600 13px "Segoe UI",system-ui,sans-serif'; o.textAlign = 'right'; o.textBaseline = 'alphabetic';
    o.lineWidth = 3; o.strokeStyle = 'rgba(0,0,0,.6)'; o.strokeText('TollWatch · datos simulados', W - 12, H - 10); o.fillStyle = '#fff'; o.fillText('TollWatch · datos simulados', W - 12, H - 10);
    return out.toDataURL('image/jpeg', .95).split(',')[1];
  };
  return { ancho: out.width, alto: out.height, ataque: danger };
}
