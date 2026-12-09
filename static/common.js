// Shared helpers for every VoidBox page.
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function api(method, path, body) {
  const r = await fetch(path, {
    method, headers: { 'X-VoidBox': '1', 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (r.status === 401 && !path.startsWith('/api/auth/')) { location.href = '/login'; throw new Error('login'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

function toast(msg) {
  let t = $('#toast');
  if (!t) { t = document.createElement('div'); t.id = 'toast'; t.className = 'toast'; document.body.append(t); }
  t.textContent = msg; t.classList.add('show');
  clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove('show'), 3000);
}

function ago(sec) {
  const d = Date.now() / 1000 - sec;
  if (d < 60) return 'just now';
  if (d < 3600) return Math.floor(d / 60) + ' min ago';
  if (d < 86400) return Math.floor(d / 3600) + ' h ago';
  return new Date(sec * 1000).toLocaleDateString();
}

function device(agent) {
  const a = agent || '';
  const os = /iPhone|iPad/.test(a) ? 'iPhone/iPad' : /Android/.test(a) ? 'Android' : /Windows/.test(a) ? 'Windows'
    : /Mac OS/.test(a) ? 'Mac' : /Linux/.test(a) ? 'Linux' : 'Unknown';
  const br = /Edg\//.test(a) ? 'Edge' : /Chrome\//.test(a) ? 'Chrome' : /Firefox\//.test(a) ? 'Firefox'
    : /Safari\//.test(a) ? 'Safari' : /curl|python/i.test(a) ? 'Script' : '';
  return br ? `${br} on ${os}` : os;
}

// Draws the top bar and returns the signed-in user.
async function initNav(active) {
  const me = await api('GET', '/api/me');
  const nav = document.createElement('nav');
  nav.className = 'top';
  nav.innerHTML = `
    <a class="brand" href="/"><img src="/favicon.svg" width="26" height="26" alt=""><span>${esc(me.site)}</span></a>
    <a class="navlink ${active === 'vms' ? 'on' : ''}" href="/">VMs</a>
    ${me.can.includes('users') ? `<a class="navlink ${active === 'admin' ? 'on' : ''}" href="/admin">Admin</a>` : ''}
    <div class="spacer"></div>
    <a class="userchip ${active === 'profile' ? 'on' : ''}" href="/profile" title="Your profile">
      ${esc(me.username)} <span class="role ${me.role} hide-sm">${me.role}</span></a>
    <button class="btn sm" id="logoutBtn">Log out</button>`;
  document.body.prepend(nav);
  $('#logoutBtn').onclick = async () => { await api('POST', '/api/auth/logout').catch(() => {}); location.href = '/login'; };
  return me;
}

document.addEventListener('click', e => {
  const b = e.target.closest('[data-close]');
  if (b) b.closest('dialog').close();
});
