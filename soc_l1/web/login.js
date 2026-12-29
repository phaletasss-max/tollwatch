'use strict';
document.documentElement.dataset.theme = localStorage.getItem('theme') || 'dark';
document.getElementById('login').addEventListener('submit', async e => {
  e.preventDefault();
  const msg = document.getElementById('msg'), button = e.target.querySelector('button');
  button.disabled = true;
  msg.textContent = '';
  const r = await fetch('/login', {
    method: 'POST', headers: { 'X-SOC': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ key: document.getElementById('key').value }),
  }).catch(() => null);
  if (r?.ok) {
    const { page } = await r.json();
    if (page) localStorage.setItem('page', page);
    return location.replace('/' + location.hash);
  }
  button.disabled = false;
  msg.textContent = r ? 'Clave incorrecta.' : 'El SOC no responde.';
});
