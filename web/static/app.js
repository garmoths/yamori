import { h, svg, fill, api, toast, count, who } from './lib.js';
import { t, lang, switchLanguage } from './i18n.js';
import { icon, iconButton, field, dialog, loading } from './ui.js';
import { overview } from './views/overview.js';
import { incidents } from './views/incidents.js';
import { alerts } from './views/alerts.js';
import { search } from './views/search.js';
import { assets } from './views/assets.js';
import { rules, coverage } from './views/rules.js';
import { sources, users, audit, account, enroll } from './views/admin.js';
import { threats, settings } from './views/settings.js';
import { connections } from './views/connect.js';

const root = document.getElementById('app');
const views = { overview, incidents, alerts, search, assets, rules, coverage, threats, sources, connections, users, audit, settings, account };
const SECTIONS = [
  ['Watch', [['overview', 'Overview'], ['incidents', 'Incidents'], ['alerts', 'Alerts']]],
  ['Investigate', [['search', 'Events'], ['assets', 'Assets']]],
  ['Defend', [['rules', 'Rules'], ['coverage', 'Coverage'], ['threats', 'Threat lists']]],
  ['Manage', [['sources', 'Log sources'], ['connections', 'Connections'], ['users', 'Users'], ['audit', 'Audit log'], ['settings', 'Settings']]],
];
const NAMES = Object.fromEntries([...SECTIONS.flatMap(([, p]) => p), ['account', 'Account']]);
const ADMIN = new Set(['sources', 'users', 'audit', 'settings']);
let user, view, stream, shell;

const go = (hash) => { if (location.hash === hash) render(); else location.hash = hash; };
const theme = (name) => { document.documentElement.dataset.theme = name; localStorage.setItem('theme', name); };
const flip = () => theme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
theme(localStorage.getItem('theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));

const brand = () => h('a', { class: 'brand', href: '#/overview' }, h('img', { src: '/mark.svg', alt: '' }), 'Nazar');

// The bead on the sign-in page looks at the pointer. Its rings are cut off by the page edge.
function eye() {
  const pupil = svg('g', { class: 'pupil' }, svg('circle', { r: 46, class: 'e3' }), svg('circle', { r: 22, class: 'e4' }));
  const el = svg('svg', { class: 'eye', viewBox: '-120 -120 240 240', 'aria-hidden': 'true' }, svg('circle', { r: 116, class: 'e1' }), svg('circle', { r: 76, class: 'e2' }), pupil);
  el.look = (e) => {
    const r = el.getBoundingClientRect(), x = e.clientX - r.left - r.width / 2, y = e.clientY - r.top - r.height / 2, d = Math.hypot(x, y) || 1, m = Math.min(22, d / 14);
    pupil.setAttribute('transform', `translate(${x / d * m} ${y / d * m})`);
  };
  return el;
}

function gate(title, sub, form) {
  stream?.close(); stream = null; user = null; shell = null; view?.close?.(); view = null;
  const bead = eye();
  document.title = 'Nazar';
  root.replaceChildren(h('div', { class: 'gate', onpointermove: (e) => bead.look(e) }, h('div', { class: 'gate-art' }, bead), h('div', { class: 'gate-form' }, brand(), h('h1', {}, title), sub && h('p', { class: 'dim' }, sub), form,
    h('button', { class: 'link', lang: lang === 'tr' ? 'en' : 'tr', onclick: switchLanguage }, lang === 'tr' ? 'English' : 'Türkçe'))));
  root.querySelector('input')?.focus();
}

const input = (props) => h('input', { class: 'field', required: true, ...props });

function login() {
  const name = input({ autocomplete: 'username' }), pw = input({ type: 'password', autocomplete: 'current-password' });
  const msg = h('div', { role: 'alert' }), btn = h('button', { class: 'btn primary' }, t('Sign in'));
  const code = input({ class: 'field mono code6', inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9]{6}', maxlength: 6, required: false });
  const second = field(t('Code from your authenticator app'), code);
  second.hidden = true;
  gate(t('Sign in'), '', h('form', { onsubmit: async (e) => {
    e.preventDefault();
    btn.disabled = true;
    try { user = await api('/login', { method: 'POST', body: { name: name.value, password: pw.value, code: code.value } }); start(); }
    catch (x) {
      const asked = x.mfa && second.hidden; // the first request for a code is not an error
      fill(msg, !asked && h('p', { class: 'error' }, x.message));
      second.hidden = !x.mfa; code.required = Boolean(x.mfa); code.value = '';
      if (x.mfa) code.focus(); else { pw.value = ''; pw.focus(); }
    }
    btn.disabled = false;
  } }, field(t('Name'), name), field(t('Password'), pw), second, msg, btn));
}

function setup() {
  const code = input({ class: 'field mono', autocomplete: 'off', placeholder: 'XXXX-XXXX-XXXX' }), name = input({ autocomplete: 'username', pattern: '[A-Za-z0-9._\\-]{1,64}' });
  const pw = input({ type: 'password', autocomplete: 'new-password', minlength: 12 }), msg = h('div', { role: 'alert' }), btn = h('button', { class: 'btn primary' }, t('Create administrator'));
  gate(t('Set up Nazar'), t('This server has no users yet. Create the first administrator.'), h('form', { onsubmit: async (e) => {
    e.preventDefault();
    btn.disabled = true;
    try {
      await api('/setup', { method: 'POST', body: { code: code.value, name: name.value, password: pw.value } });
      user = await api('/login', { method: 'POST', body: { name: name.value, password: pw.value, code: '' } });
      start(); go('#/sources?add=1');
    } catch (x) { if (x.status === 409) { login(); return; } fill(msg, h('p', { class: 'error' }, x.message)); }
    btn.disabled = false;
  } }, field(t('Setup code'), code, t('Printed in the terminal or log where the server was started.')), field(t('Name'), name), field(t('Password'), pw, t('12 or more characters')), msg, btn));
}

// Shown instead of the application while the server insists on two-step login.
async function mustEnroll() {
  const me = user, box = h('div', {}, loading());
  gate(t('Set up two-step login'), t('This server requires a second step at sign-in.'), box);
  user = me;
  await enroll(box, () => { user.must_enroll = false; user.mfa = true; start(); });
}

function start() {
  if (user.must_enroll) { mustEnroll(); return; }
  const allowed = (p) => !ADMIN.has(p) || user.role === 'admin';
  const badges = { incidents: h('span', { class: 'num badge' }), alerts: h('span', { class: 'num badge quiet' }) }, conn = h('span', { class: 'conn off' }, t('Connecting'));
  const nav = h('nav', { class: 'nav' }, SECTIONS.map(([title, pages]) => pages.some(([p]) => allowed(p)) && h('div', {}, h('h2', {}, t(title)),
    pages.filter(([p]) => allowed(p)).map(([p, label]) => h('a', { href: `#/${p}`, 'data-page': p }, icon(p), t(label), badges[p])))));
  const main = h('main', { id: 'main', tabindex: -1 }), side = h('aside', { class: 'side' });
  const signOut = async () => { await api('/logout', { method: 'POST' }).catch(() => {}); login(); };
  fill(side, h('div', { class: 'side-top' }, brand(), iconButton('close', t('Close menu'), () => side.classList.remove('open'), { class: 'btn icononly only-small' })),
    h('button', { class: 'find', onclick: menu }, icon('search'), t('Go to'), h('kbd', {}, '⌘K')), nav,
    h('div', { class: 'foot' }, conn, h('div', { class: 'me' }, h('a', { href: '#/account' }, icon('account'), user.name), iconButton('theme', t('Switch theme'), flip), h('button', { class: 'btn icononly', lang: lang === 'tr' ? 'en' : 'tr', 'aria-label': lang === 'tr' ? 'English' : 'Türkçe', onclick: switchLanguage }, lang === 'tr' ? 'EN' : 'TR')),
      h('button', { class: 'link', onclick: signOut }, t('Sign out'))));
  shell = { nav, main, side, badges, conn };
  root.replaceChildren(h('a', { class: 'skip', href: '#main', onclick: (e) => { e.preventDefault(); main.focus(); } }, t('Skip to content')),
    h('div', { class: 'shell' }, side, h('div', { class: 'body' }, h('div', { class: 'bar only-small' }, iconButton('menu', t('Menu'), () => side.classList.add('open')), brand(), iconButton('search', t('Go to'), menu)), main)));
  side.addEventListener('click', (e) => { if (e.target.closest('a')) side.classList.remove('open'); });
  connect(); refreshBadges(); render();
}

async function refreshBadges() {
  try {
    const [{ stats }, { incidents: list }] = await Promise.all([api('/stats'), api('/incidents')]);
    if (!shell) return;
    const set = (el, n) => { el.textContent = n ? count(n) : ''; };
    set(shell.badges.alerts, stats.open_by_level.filter((c) => c.key !== 'informational').reduce((n, c) => n + c.count, 0));
    set(shell.badges.incidents, list.filter((i) => i.alerts.some((a) => a.status === 'open')).length);
  } catch { /* the page itself reports errors */ }
}

// Bursts of alerts are common during an attack, so refreshes are limited to one a second.
let pending;
function changed() {
  pending ??= setTimeout(() => { pending = null; if (!shell) return; refreshBadges(); view?.onAlert?.(); }, 1000);
}

function connect() {
  stream?.close();
  stream = new EventSource('/api/v1/stream');
  const state = (ok) => { if (!shell) return; shell.conn.className = ok ? 'conn' : 'conn off'; shell.conn.textContent = t(ok ? 'Live' : 'Reconnecting'); };
  let was = false;
  stream.onopen = () => { state(true); if (was) changed(); was = true; }; // catch up on what was missed
  stream.onerror = () => { state(false); if (stream?.readyState === EventSource.CLOSED) setTimeout(() => user && connect(), 5000); };
  stream.addEventListener('alert', (e) => {
    const a = JSON.parse(e.data);
    const isNew = a.count === 1 || a.kind === 'correlation', recent = Date.now() - new Date(a.last_seen) < 300e3;
    if (a.level === 'critical' && isNew && recent) toast(t(a.title), who(a), { label: t('View'), run: () => go(`#/incidents/${a.id}`) });
    changed();
  });
}

function render() {
  if (!shell) return;
  const [p, qs] = location.hash.replace(/^#\/?/, '').split('?');
  const path = (p || 'overview').split('/').map((x) => { try { return decodeURIComponent(x); } catch { return x; } });
  const name = Object.hasOwn(views, path[0]) && (!ADMIN.has(path[0]) || user.role === 'admin') ? path[0] : 'overview';
  for (const a of shell.nav.querySelectorAll('a')) a.dataset.page === name ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
  const key = `${name}/${path.length}`, top = view?.key === key ? scrollY : 0;
  view?.close?.();
  view = { ...views[name]({ params: new URLSearchParams(qs), path, go, user, changed: refreshBadges }), key };
  fill(shell.main, view.el);
  shell.main.querySelector('[autofocus]')?.focus();
  document.title = `${t(NAMES[name])} · Nazar`;
  scrollTo(0, top);
}

function menu() {
  if (document.querySelector('dialog')) return;
  const box = h('dialog', { class: 'command', 'aria-label': t('Go to'), onclose: () => box.remove(), onclick: (e) => { if (e.target === box) box.close(); } });
  const input = h('input', { placeholder: t('Go to a page or search events'), 'aria-label': t('Go to a page or search events'), role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'command-list' }), list = h('ul', { role: 'listbox', id: 'command-list' });
  let at = 0, items = [], machines = [];
  const run = (i) => { box.close(); i?.run(); };
  const draw = () => {
    const q = input.value.trim(), low = q.toLocaleLowerCase(lang);
    const fixed = [...shell.nav.querySelectorAll('a')].map((a) => ({ name: a.dataset.page, label: t(NAMES[a.dataset.page]), run: () => go(a.getAttribute('href')) }));
    if (user.role === 'admin') fixed.push({ name: 'plus', label: t('New rule'), run: () => go('#/rules/new') }, { name: 'plus', label: t('Add a log source'), run: () => go('#/sources?add=1') });
    fixed.push({ name: 'theme', label: t('Switch theme'), run: flip }, { name: 'keyboard', label: t('Keyboard shortcuts'), run: help });
    items = fixed.filter((i) => i.label.toLocaleLowerCase(lang).includes(low));
    if (q) {
      items.push(...machines.filter((m) => m.name.toLowerCase().includes(low)).slice(0, 5).map((m) => ({ name: 'host', label: m.name, run: () => go(`#/assets/host?${new URLSearchParams({ name: m.name })}`) })));
      items.push({ name: 'search', label: `${t('Search events for')} ${q}`, run: () => go(`#/search?${new URLSearchParams({ q })}`) });
    }
    at = Math.min(at, items.length - 1);
    fill(list, items.map((i, n) => h('li', { role: 'option', 'aria-selected': String(n === at), onclick: () => run(i) }, icon(i.name), i.label)));
    list.children[at]?.scrollIntoView({ block: 'nearest' });
  };
  input.addEventListener('input', () => { at = 0; draw(); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); at = (at + (e.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length; draw(); }
    if (e.key === 'Enter') { e.preventDefault(); run(items[at]); }
  });
  box.append(input, list);
  document.body.append(box);
  draw(); box.showModal();
  api('/assets?kind=host').then((r) => { machines = r.assets; draw(); }, () => {});
}

function help() {
  const keys = [['⌘K', 'Go to'], ['j  k', 'Next or previous alert'], ['x', 'Select alert'], ['a', 'Assign to me'], ['i', 'Investigating'], ['r', 'Resolved'], ['f', 'False positive'], ['/', 'Search'], ['?', 'Keyboard shortcuts']];
  dialog(t('Keyboard shortcuts'), h('dl', { class: 'keys' }, keys.map(([k, label]) => [h('dt', {}, k.split('  ').map((x) => h('kbd', {}, x))), h('dd', {}, t(label))])));
}

addEventListener('hashchange', render);
addEventListener('must-enroll', () => { if (shell) { user.must_enroll = true; start(); } });
addEventListener('signed-out', () => { if (user) login(); });
addEventListener('keydown', (e) => {
  if (!shell) return;
  if ((e.metaKey || e.ctrlKey) && e.key === 'k') { e.preventDefault(); menu(); return; }
  if (e.metaKey || e.ctrlKey || e.altKey || e.target.closest?.('input, textarea, select, dialog')) return;
  if (e.key === '?') help();
  else if (e.key === '/') { e.preventDefault(); const f = shell.main.querySelector('input[type=search]'); f ? f.focus() : go('#/search'); }
  else view?.onKey?.(e);
});

api('/me').then((u) => { user = u; start(); }, () => api('/setup').then((s) => (s.needed ? setup() : login()), login));
