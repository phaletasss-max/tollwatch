// El personaje de «Aprender» y de los videos. No depende de nada: sirve en cualquier canvas de 2D.
//   claude(o, x, y, k, t, mouth, mood)
//   o: contexto 2D. x, y: dónde apoya los pies. k: tamaño (1 = 140 px de alto). t: segundos desde el inicio, de ahí salen el salto y el parpadeo.
//   mouth: 0 cerrada a 1 abierta, según el volumen de la voz. mood: 'duda', 'normal' o 'susto'.
const CLAUDE_STAR = 'm4.7144 15.9555 4.7174-2.6471.079-.2307-.079-.1275h-.2307l-.7893-.0486-2.6956-.0729-2.3375-.0971-2.2646-.1214-.5707-.1215-.5343-.7042.0546-.3522.4797-.3218.686.0608 1.5179.1032 2.2767.1578 1.6514.0972 2.4468.255h.3886l.0546-.1579-.1336-.0971-.1032-.0972L6.973 9.8356l-2.55-1.6879-1.3356-.9714-.7225-.4918-.3643-.4614-.1578-1.0078.6557-.7225.8803.0607.2246.0607.8925.686 1.9064 1.4754 2.4893 1.8336.3643.3035.1457-.1032.0182-.0728-.164-.2733-1.3539-2.4467-1.445-2.4893-.6435-1.032-.17-.6194c-.0607-.255-.1032-.4674-.1032-.7285L6.287.1335 6.6997 0l.9957.1336.419.3642.6192 1.4147 1.0018 2.2282 1.5543 3.0296.4553.8985.2429.8318.091.255h.1579v-.1457l.1275-1.706.2368-2.0947.2307-2.6957.0789-.7589.3764-.9107.7468-.4918.5828.2793.4797.686-.0668.4433-.2853 1.8517-.5586 2.9021-.3643 1.9429h.2125l.2429-.2429.9835-1.3053 1.6514-2.0643.7286-.8196.85-.9046.5464-.4311h1.0321l.759 1.1293-.34 1.1657-1.0625 1.3478-.8804 1.1414-1.2628 1.7-.7893 1.36.0729.1093.1882-.0183 2.8535-.607 1.5421-.2794 1.8396-.3157.8318.3886.091.3946-.3278.8075-1.967.4857-2.3072.4614-3.4364.8136-.0425.0304.0486.0607 1.5482.1457.6618.0364h1.621l3.0175.2247.7892.522.4736.6376-.079.4857-1.2142.6193-1.6393-.3886-3.825-.9107-1.3113-.3279h-.1822v.1093l1.0929 1.0686 2.0035 1.8092 2.5075 2.3314.1275.5768-.3218.4554-.34-.0486-2.2039-1.6575-.85-.7468-1.9246-1.621h-.1275v.17l.4432.6496 2.3436 3.5214.1214 1.0807-.17.3521-.6071.2125-.6679-.1214-1.3721-1.9246L14.38 17.959l-1.1414-1.9428-.1397.079-.674 7.2552-.3156.3703-.7286.2793-.6071-.4614-.3218-.7468.3218-1.4753.3886-1.9246.3157-1.53.2853-1.9004.17-.6314-.0121-.0425-.1397.0182-1.4328 1.9672-2.1796 2.9446-1.7243 1.8456-.4128.164-.7164-.3704.0667-.6618.4008-.5889 2.386-3.0357 1.4389-1.882.929-1.0868-.0062-.1579h-.0546l-6.3385 4.1164-1.1293.1457-.4857-.4554.0608-.7467.2307-.2429 1.9064-1.3114Z';
function claude(o, x, y, k, t, mouth = 0, mood = 'normal') {
  const ORANGE = '#d97757', DARK = '#b85c3e', INK = '#2a1a14';
  const block = (x, y, w, h, c, r = 5) => { o.fillStyle = c; o.beginPath(); o.roundRect(x, y, w, h, r); o.fill(); };
  const beat = t * 2.1 % 1, up = Math.max(0, Math.sin(beat * Math.PI * 1.35)), jump = up * (mood === 'susto' ? 46 : 30);
  const land = beat > .74 ? Math.sin((beat - .74) / .26 * Math.PI) : 0, sx = 1 + land * .13 - up * .05, sy = 1 - land * .15 + up * .07;
  o.save(); o.translate(x, y); o.scale(k, k);
  o.fillStyle = `rgba(0,0,0,${.34 - up * .16})`; o.beginPath(); o.ellipse(0, 2, 66 - up * 18, 9 - up * 3, 0, 0, 7); o.fill();
  o.translate(0, -jump); o.scale(sx, sy); o.rotate(mood === 'duda' ? -.09 : Math.sin(t * 6) * .035);
  for (const [lx, s] of [[-44, 1], [-22, -1], [12, 1], [34, -1]]) block(lx, -26 + (up ? s * 2 * up : 0), 12, 26 - up * 5, DARK, 3);
  const wave = mood === 'susto' ? -30 - Math.sin(t * 24) * 7 : Math.sin(t * 9) * 9 - 4;
  o.save(); o.translate(-56, -66); o.rotate(mood === 'susto' ? .7 : .1); block(-26, -8, 32, 18, ORANGE); o.restore();
  o.save(); o.translate(56, -66 + (mood === 'duda' ? -4 : 0)); o.rotate(wave / 40); block(-6, -8, 34, 18, ORANGE);
  block(21, -28, 7, 32, '#30383d', 3); o.fillStyle = '#8b979d'; o.beginPath(); o.arc(24.5, -32, 9, 0, 7); o.fill(); o.restore();  // micrófono
  const body = o.createLinearGradient(0, -112, 0, -20); body.addColorStop(0, '#e58a6a'); body.addColorStop(1, ORANGE);
  block(-60, -112, 120, 90, body, 9); block(-60, -32, 120, 10, 'rgba(0,0,0,.1)', 5);
  const blink = t % 1.9 > 1.8, wide = mood === 'susto' ? 1.35 : 1;
  for (const ex of [-27, 27]) {
    if (blink) block(ex - 7, -80, 14, 3, INK, 1);
    else { block(ex - 6 * wide, -91 - (wide - 1) * 12, 12 * wide, 22 * wide, INK, 4); block(ex - 3, -87, 5, 6, '#fff', 2); }
  }
  if (mood === 'duda') { o.strokeStyle = INK; o.lineWidth = 4; o.lineCap = 'round'; o.beginPath(); o.moveTo(-37, -98); o.lineTo(-19, -102); o.moveTo(18, -106); o.lineTo(37, -100); o.stroke(); }
  const mh = 3 + mouth * (mood === 'susto' ? 21 : 15);
  block(-11 - mouth * 3, -57, 22 + mouth * 6, mh, INK, Math.min(8, mh / 2)); if (mh > 9) block(-6, -57 + mh - 5, 12, 4, '#e2574c', 2);
  o.translate(0, -124);  // la estrella, en un círculo blanco
  o.beginPath(); o.arc(0, 0, 14, 0, 7); o.fillStyle = '#fff'; o.fill(); o.lineWidth = 1.4; o.strokeStyle = ORANGE; o.stroke();
  o.scale(.735, .735); o.translate(-12, -12); o.fillStyle = ORANGE; o.fill(new Path2D(CLAUDE_STAR));
  o.restore();
}
