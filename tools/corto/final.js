// Escena de narracion/video-final. Se inyecta en la carretera de la demo, después de soc_l1/web/claude.js.
// escena(linea, fotos, marcas) prepara; cuadro(i) devuelve un JPEG. linea: lo que deja voces.py. fotos y marcas: lo que deja capturas.mjs.
async function escena(linea, fotos, marcas) {
  const FPS = 30, HOT = '#ffd166', ORANGE = '#d97757', FONT = '"Segoe UI",system-ui,sans-serif', out = document.createElement('canvas'), fixed = Date.now();
  window.requestAnimationFrame = () => 0;
  Date.now = () => fixed;  // grabar tarda minutos: sin esto la red neuronal olvidaría lo que vio
  receive = record = announce = weather = () => {};  // el tráfico lo decide el guion, no la demo
  let danger = false, seed = 7;
  const realResult = resultOf, realUsage = usageOf;
  resultOf = m => m.res || (danger ? realResult(m) : 'pasa');
  usageOf = m => m.load || realUsage(m);
  Math.random = () => (seed = seed * 16807 % 2147483647) / 2147483647;  // siempre sale igual
  sky = 'dia';
  cv.style.cssText = 'position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:9';
  resize(); C.text = null; setSky(); Neural.start();
  cars = []; queue = []; bits = [];
  Object.assign(world, { cpu: 12, odd: 0, storm: 0, target: 0, flash: 0 });
  out.width = W * 2; out.height = H * 2;
  const o = out.getContext('2d'), layer = () => { const c = document.createElement('canvas'); c.width = W * 2; c.height = H * 2; return c; }, roadPic = layer(), netPic = layer();
  const pics = {};
  for (const [name, data] of Object.entries(fotos)) pics[name] = await createImageBitmap(new Blob([Uint8Array.from(atob(data), c => c.charCodeAt(0))], { type: 'image/jpeg' }));
  const ease = (t, a, d = .5) => smooth(t, a, a + d);

  /* ---------- Carretera ---------- */
  const car = (who, look, dir = 'out', extra = {}) => ({ res: 'pasa', load: { cpu: 1 + who.length % 7 * 1.3, mem: 90 + who.length * 73 % 900, odd: false }, key: '', kind: 'auto', t: 0, dir, net: 'publica', who, peer: 'ejemplo.test', port: 443, src: 'Ejemplo', look: { run: null, ai: null, admin: false, ...look }, ...extra });
  const normal = [car('chrome.exe', { run: 'html' }), car('Teams.exe', {}, 'in'), car('python.exe', { run: 'python', ai: 'claude' }), car('git.exe', { run: 'git' }, 'in'), car('powershell.exe', { run: 'powershell', admin: true }),
    car('chrome.exe', { run: 'html' }, 'in'), car('java.exe', { run: 'java' }), car('node.exe', { run: 'node' }, 'in'), car('cmd.exe', { run: 'cmd' })];
  let now = 100, sent = 0;
  const tick = () => {
    now += 1 / FPS;
    if (now > 100.2 + sent * 1.2 && !queue.length) queue.push({ m: normal[sent % normal.length], all: [] }), sent++;
    step(1 / FPS, now);
  };
  for (let i = 0; i < 7 * FPS; i++) tick();
  const road = () => { tick(); draw(now); roadPic.getContext('2d').drawImage(cv, 0, 0, W * 2, H * 2); };
  /** Un incidente que cruza el control ahora mismo. */
  const incident = (who, res) => {
    const c = { m: car(who, {}, 'out', { res, load: { cpu: 88, mem: 5200, odd: true } }), all: [], d: 1, lane: 4, x: gate() - 6 * S, y: laneY(4), v: W / 8 + 70, s: 120, body: BODIES[2], tone: -.2, state: 'go', t: 0, a: 1, rot: 0, tilt: 0, roll: 0, wait: 0, result: null, slot: null, pass: true };
    cars.push(c); check(c, now);
  };

  /* ---------- Red neuronal ---------- */
  const moves = [...known.values()].map(k => k.move).filter(m => m.kind === 'auto').slice(-60);
  let beat = 0;
  const net = () => {
    if (beat++ % 9 === 0) Neural.feed(moves[beat * 7 % moves.length], true);
    Neural.step(1 / FPS, false); Neural.draw();
    netPic.getContext('2d').drawImage(cv, 0, 0, W * 2, H * 2);
  };
  for (let i = 0; i < 2 * FPS; i++) net();

  /* ---------- Piezas ---------- */
  const once = {}, first = (key, run) => { if (!once[key]) { once[key] = true; run(); } };
  /** Un marco redondeado con una de las vistas adentro. */
  function frame(pic, x, y, w, h, title) {
    o.save(); o.shadowColor = 'rgba(0,0,0,.5)'; o.shadowBlur = 40; o.fillStyle = '#0c1216'; o.beginPath(); o.roundRect(x, y, w, h, 14); o.fill(); o.restore();
    o.save(); o.beginPath(); o.roundRect(x, y, w, h, 14); o.clip(); o.drawImage(pic, x, y, w, h); o.restore();
    o.strokeStyle = 'rgba(255,255,255,.25)'; o.lineWidth = 2; o.beginPath(); o.roundRect(x, y, w, h, 14); o.stroke();
    if (title) words(title, x + w / 2, y + h + 26, 22);
  }
  function words(text, x, y, size, color = '#fff', align = 'center') {
    o.font = `800 ${size}px ${FONT}`; o.textAlign = align; o.textBaseline = 'middle'; o.lineJoin = 'round';
    o.lineWidth = size * .16; o.strokeStyle = 'rgba(8,14,18,.85)'; o.strokeText(text, x, y); o.fillStyle = color; o.fillText(text, x, y);
  }
  function pill(text, x, y, size, a, back = 'rgba(12,18,22,.86)', color = '#fff') {
    if (a <= 0) return;
    o.save(); o.globalAlpha = a; o.translate(x, y); o.scale(.8 + .2 * a, .8 + .2 * a);
    o.font = `800 ${size}px ${FONT}`; o.textAlign = 'center'; o.textBaseline = 'middle';
    const w = o.measureText(text).width + size * 1.2;
    o.fillStyle = back; o.beginPath(); o.roundRect(-w / 2, -size * .8, w, size * 1.6, size * .5); o.fill(); o.fillStyle = color; o.fillText(text, 0, 1); o.restore();
  }
  const night = () => { const b = o.createLinearGradient(0, 0, 0, H); b.addColorStop(0, '#16242c'); b.addColorStop(1, '#0a1014'); o.fillStyle = b; o.fillRect(0, 0, W, H); };
  /** Cámara sobre las fotos del panel. plan: [segundo, foto, [x, y, zoom], marca]. x e y son fracciones de la foto. */
  function panel(t, plan) {
    const k = Math.max(0, plan.findLastIndex(p => t >= p[0])), [at, name, to, mark] = plan[k], from = plan[k - 1];
    const cam = ([fx, fy, z]) => { const w = W * z, h = H * z; return [Math.min(0, Math.max(W - w, W * .5 - fx * w)), Math.min(0, Math.max(H - h, H * .56 - fy * h)), w, h]; };
    const p = from ? ease(t, at, .6) : 1, drift = 1 + Math.min(.05, (t - at) * .008);
    const goal = cam([to[0], to[1], to[2] * drift]), view = from ? cam(from[2]).map((v, i) => v + (goal[i] - v) * p) : goal;
    if (from && from[1] !== name && p < 1) o.drawImage(pics[from[1]], ...view);
    o.globalAlpha = from && from[1] !== name ? ease(t, at, .3) : 1; o.drawImage(pics[name], ...view); o.globalAlpha = 1;
    if (!mark) return;
    const [mx, my, mw, mh] = marcas[name][mark], a = ease(t, at + .25, .25), x = view[0] + mx * view[2] - 7, y = view[1] + my * view[3] - 7, w = mw * view[2] + 14, h = Math.min(mh * view[3] + 14, H - y - 8);
    o.save(); o.globalAlpha = a * .5; o.fillStyle = '#000'; o.beginPath(); o.rect(0, 0, W, H); o.roundRect(x, y, w, h, 9); o.fill('evenodd');
    o.globalAlpha = a; o.strokeStyle = HOT; o.lineWidth = 3.5; o.beginPath(); o.roundRect(x, y, w, h, 9); o.stroke(); o.restore();
  }

  /* ---------- Subtítulos ---------- */
  for (const s of linea) {
    s.lines = [[]];
    const long = l => l.reduce((n, w) => n + w[0].length + 1, 0);
    for (const w of s.words) {
      if (long(s.lines.at(-1)) + w[0].length > 34) s.lines.push([]);
      s.lines.at(-1).push(w);
      if (/[.!?…]$/.test(w[0]) || (/[,:]$/.test(w[0]) && long(s.lines.at(-1)) > 16)) s.lines.push([]);
    }
    s.lines = s.lines.filter(l => l.length);
    for (let i = 1; i < s.lines.length; i++) while (s.lines[i - 1].length > 2 && /^\p{L}{1,4}$/u.test(s.lines[i - 1].at(-1)[0])) s.lines[i].unshift(s.lines[i - 1].pop());  // «de», «una» o «para» no cierran una línea
  }
  function caption(s, t) {
    const line = s.lines.filter(l => l[0][1] <= t + .04).at(-1) || s.lines[0];
    let size = 44;
    const width = () => { o.font = `800 ${size}px ${FONT}`; return line.reduce((n, w) => n + o.measureText(w[0]).width, 0) + (line.length - 1) * size * .28; };
    while (width() > W * .86) size -= 1;
    const total = width(), pop = 1 + .12 * Math.max(0, 1 - (t - line[0][1]) / .14);
    o.save(); o.translate(W / 2, 48); o.scale(pop, pop);
    o.fillStyle = 'rgba(12,18,22,.9)'; o.beginPath(); o.roundRect(-total / 2 - 20, -size * .72, total + 40, size * 1.44, 14); o.fill();
    o.textAlign = 'left'; o.textBaseline = 'middle';
    let x = -total / 2;
    const said = line.findLast(w => t >= w[1] - .03);
    for (const w of line) { o.fillStyle = w === said && t < w[2] + .1 ? HOT : '#fff'; o.fillText(w[0], x, 2); x += o.measureText(w[0]).width + size * .28; }
    o.restore();
  }

  /* ---------- Escenas: t son los segundos desde que empieza cada una; w(/palabra/) es cuándo se dice ---------- */
  const SCENES = {
    'Qué es un SOC'(t, w, say) {
      road();
      const clear = ease(t, w(/muestra/), .8);
      o.filter = `blur(${(1 - clear) * 9}px) brightness(${.6 + clear * .4})`; o.drawImage(roadPic, -10, -10, W + 20, H + 20); o.filter = 'none';
      say(W / 2 - clear * (W / 2 - 170), H - 22, 2.1 - clear * .55, t < .9 ? 'susto' : 'normal');
    },
    'La carretera'(t, w, say) {
      const hit = w(/choca/), boom = w(/explota/);
      if (t >= boom - 3.4) first('bomba', () => incident('raro.exe', 'critica'));
      if (t >= hit - .85) first('choque', () => incident('oculto.exe', 'alta'));
      road();
      const z = 1 + .22 * ease(t, hit - .3, .7), out = w(/salen/), back = w(/entran/);
      o.drawImage(roadPic, -(z - 1) * W * .8, -(z - 1) * H * .95, W * z, H * z);
      const show = (from, to) => ease(t, from - .1, .2) * (1 - ease(t, to, .25));
      for (const [a, lanes, text] of [[show(out, back - .2), [3, 4], 'SALEN  →'], [show(back, hit - .5), [1, 2], '←  ENTRAN']]) {
        if (a <= 0) continue;
        o.fillStyle = `rgba(255,209,102,${.2 * a})`; o.fillRect(0, horizon() + laneH() * lanes[0], W, laneH() * 2);
        pill(text, W * .72, horizon() + laneH() * (lanes[0] + 1), 34, a, HOT, '#1b2529');
      }
      say(170, H - 26, 1.45, t >= boom - .1 ? 'susto' : 'normal');
      pill('Amenaza', W * .87, H * .6, 26, show(hit + .1, boom - .1), '#e0601f');
      pill('Crítico', W * .66, H * .6, 26, ease(t, boom + .1, .2), '#d62a6c');
    },
    'La red neuronal'(t, w, say) {
      if (t >= w(/enciende/) - .15) danger = true;
      net();
      o.fillStyle = css('--bg'); o.fillRect(0, 0, W, H); o.drawImage(netPic, W * .13, H * .15, W * .86, H * .86);
      const a = ease(t, w(/centro/) - .1, .25) * (1 - ease(t, w(/neurona$/) - .1, .25));
      if (a > 0) { o.strokeStyle = HOT; o.globalAlpha = a; o.lineWidth = 4; o.beginPath(); o.arc(W * .56, H * .58, 58 + Math.sin(t * 8) * 4, 0, 7); o.stroke(); o.globalAlpha = 1; pill('Tu equipo', W * .56, H * .58 - 84, 24, a, HOT, '#1b2529'); }
      say(105, H - 24, 1.12, t >= w(/enciende/) ? 'susto' : 'normal');
    },
    'Para aprender'(t, w, say) {
      road(); net(); night();
      const a = ease(t, 0, .5), b = ease(t, .25, .5), fw = 440, fh = fw * H / W;
      frame(roadPic, -fw + a * (fw + 28), 100, fw, fh, 'Carretera'); frame(netPic, W - b * (fw + 28), 100, fw, fh, 'Red neuronal');
      say(W / 2, H - 14, 1.05, 'normal');
    },
    'Algo más profesional'(t, w, say) {
      const p = ease(t, w(/Tranquilo/) + .15, .9);
      night(); o.drawImage(pics.panel, 0, 0, W, H);
      road();
      for (const side of [0, 1]) { const x = side ? W / 2 + p * W * .52 : -p * W * .52; o.drawImage(roadPic, side * W, 0, W, H * 2, x, 0, W / 2, H); if (p > 0 && p < 1) { o.fillStyle = HOT; o.fillRect(side ? x - 3 : x + W / 2 - 3, 0, 6, H); } }
      say(W / 2 - p * (W / 2 - 110), H - 22, 1.9 - p * .75, t < w(/Tranquilo/) ? 'duda' : 'normal');
    },
    'Las alertas'(t, w, say) {
      const [x, y, dw] = marcas.alerta.detalle;
      panel(t, [[0, 'panel', [.5, .5, 1]], [w(/^Ordena/) - .1, 'alertas', [.32, .5, 1.35]], [w(/muestra/) - .1, 'alerta', [x + dw / 2, y + .32, 1.7]], [w(/^dice/) - .1, 'revisar', [x + dw / 2, .7, 1.8], 'pasos']]);
      say(100, H - 20, 1.05, 'normal');
    },
    'La respuesta'(t, w, say) {
      const mid = marcas.origen.detalle[0] + marcas.origen.detalle[2] / 2, near = [mid, .68, 1.8], b = marcas.ficha.terminar, close = [mid - .03, b[1], 2.3];
      panel(t, [[0, 'origen', near, 'pasos'], [w(/habló/) - .5, 'otro', near, 'pasos'], [w(/decides/) - .2, 'ficha', close], [w(/pausarlo/) - .15, 'ficha', close, 'pausar'], [w(/terminarlo/) - .15, 'ficha', close, 'terminar'], [w(/ponerlo/) - .1, 'ficha', close, 'cuarentena']]);
      say(100, H - 20, 1.05, 'normal');
    },
    'Las reglas'(t, w, say) {
      panel(t, [[0, 'reglas', [.3, .62, 1.45]], [w(/cambia/) - .15, 'configurar', [.5, .5, 1.06]], [w(/apágalas/) - .4, 'regla', [.86, .5, 1.8], 'apagar'], [w(/agrega/) - .1, 'reglas', [.3, .62, 1.45]]]);
      pill('175 reglas', W * .74, H * .82, 36, ease(t, w(/ciento/) - .1, .25) * (1 - ease(t, w(/cambia/) - .3, .2)), HOT, '#1b2529');
      pill('+ tus reglas (.yml)', W * .7, H * .82, 32, ease(t, w(/agrega/) - .05, .25), HOT, '#1b2529');
      say(100, H - 20, 1.05, 'normal');
    },
    'Cierre'(t, w, say) {
      road(); net();
      o.filter = 'blur(8px) brightness(.38)'; o.drawImage(roadPic, -10, -10, W + 20, H + 20); o.filter = 'none';
      words('TollWatch', W * .63, H * .43, 96);
      pill('Open source · Licencia MIT', W * .63, H * .6, 26, ease(t, w(/open/i) - .1, .25), ORANGE);
      pill('Comenta «TollWatch»', W * .63, H * .76, 36, ease(t, w(/Comenta/) - .1, .25) * (1 + .03 * Math.sin(t * 9)), HOT, '#1b2529');
      say(190, H - 30, 1.7, 'normal');
    },
  };

  window.cuadro = i => {
    const all = i / FPS, s = linea.findLast(x => all >= x.start - .001), t = all - s.start, w = rx => {
      const hit = s.words.find(x => rx.test(x[0].replace(/^[¿¡]|[.,:!?]+$/g, '')));
      if (!hit) throw new Error(`«${s.name}» no dice ${rx}`);
      return hit[1];
    };
    o.setTransform(2, 0, 0, 2, 0, 0); o.globalAlpha = 1;
    SCENES[s.name](t, w, (x, y, k, mood) => claude(o, x, y, k, all, s.mouth[Math.floor(t * FPS + .001)] || 0, mood));
    caption(s, t);
    if (t < .22) { o.fillStyle = `rgba(8,14,18,${.7 * (1 - t / .22)})`; o.fillRect(0, 0, W, H); }
    o.font = `600 13px ${FONT}`; o.textAlign = 'right'; o.textBaseline = 'alphabetic'; o.lineWidth = 3; o.strokeStyle = 'rgba(0,0,0,.6)';
    o.strokeText('TollWatch · datos simulados', W - 12, H - 10); o.fillStyle = '#fff'; o.fillText('TollWatch · datos simulados', W - 12, H - 10);
    return out.toDataURL('image/jpeg', .94).split(',')[1];
  };
  return { ancho: out.width, alto: out.height, escenas: linea.length, movimientos: moves.length };
}
