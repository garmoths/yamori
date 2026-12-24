import { h, api, toast, entity, count } from './lib.js';
import { t, lang, switchLanguage } from './i18n.js';
import * as views from './views.js';

const root = document.getElementById('app');
const PAGES = [['overview', 'Overview'], ['incidents', 'Incidents'], ['alerts', 'Alerts'], ['search', 'Search'], ['rules', 'Rules'], ['admin', 'Admin'], ['account', 'Account']];
let user, view, stream, shell;

const go = (hash) => { if (location.hash === hash) render(); else location.hash = hash; };
const theme = (name) => { document.documentElement.dataset.theme = name; localStorage.setItem('theme', name); };
theme(localStorage.getItem('theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));

function brand() { return h('div', { class: 'brand' }, h('img', { src: '/mark.svg', alt: '' }), 'Nazar'); }

function login() {
  stream?.close(); stream = null; user = null; shell = null;
  const name = h('input', { class: 'field', autocomplete: 'username', required: true, autofocus: true });
  const pw = h('input', { class: 'field', type: 'password', autocomplete: 'current-password', required: true });
  const msg = h('div', { role: 'alert' }), btn = h('button', { class: 'btn primary' }, t('Sign in'));
  const code = h('input', { class: 'field mono', inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9]{6}', maxlength: 6 });
  const second = h('label', { class: 'stack', hidden: true }, t('Code from your authenticator app'), code);
  root.replaceChildren(h('div', { class: 'login' }, h('form', { onsubmit: async (e) => {
    e.preventDefault();
    btn.disabled = true;
    try { user = await api('/login', { method: 'POST', body: { name: name.value, password: pw.value, code: code.value } }); start(); }
    catch (x) {
      const asked = x.mfa && second.hidden; // the first request for a code is not an error
      msg.replaceChildren(asked ? '' : h('p', { class: 'error' }, x.message));
      second.hidden = !x.mfa; code.required = Boolean(x.mfa); code.value = '';
      if (x.mfa) code.focus(); else { pw.value = ''; pw.focus(); }
    }
    btn.disabled = false;
  } }, brand(), h('label', { class: 'stack' }, t('Name'), name), h('label', { class: 'stack' }, t('Password'), pw), second, msg, btn)));
  name.focus();
}

function start() {
  const pages = PAGES.filter(([p]) => p !== 'account' && (p !== 'admin' || user.role === 'admin'));
  const badge = h('span', { class: 'num', 'aria-label': 'open alerts' }), conn = h('span', { class: 'conn off' }, t('Connecting'));
  const nav = h('nav', { class: 'nav' }, pages.map(([p, label]) => h('a', { href: `#/${p}`, 'data-page': p }, t(label), p === 'alerts' && badge)));
  const main = h('main');
  shell = { nav, main, badge, conn };
  root.replaceChildren(h('div', { class: 'shell' }, h('aside', { class: 'side' }, brand(),
    h('button', { class: 'btn find', onclick: menu }, t('Go to'), h('kbd', {}, '⌘K')), nav,
    h('div', { class: 'foot' }, conn, h('div', { class: 'row' }, h('a', { href: '#/account' }, user.name), h('button', { class: 'link', onclick: async () => { await api('/logout', { method: 'POST' }).catch(() => {}); login(); } }, t('Sign out'))),
      h('button', { class: 'link', onclick: () => theme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark') }, t('Switch theme')),
      h('button', { class: 'link', lang: lang === 'tr' ? 'en' : 'tr', onclick: switchLanguage }, lang === 'tr' ? 'English' : 'Türkçe'))), main));
  connect(); refreshBadge(); render();
}

async function refreshBadge() {
  try {
    const { stats } = await api('/stats');
    if (shell) shell.badge.textContent = count(stats.open_by_level.filter((c) => c.key !== 'informational').reduce((n, c) => n + c.count, 0));
  } catch { /* the page itself reports errors */ }
}

// Bursts of alerts are common during an attack, so refreshes are limited to one a second.
let pending;
function changed() {
  pending ??= setTimeout(() => { pending = null; if (!shell) return; refreshBadge(); view?.onAlert?.(); }, 1000);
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
    if (a.level === 'critical' && isNew && recent)
      toast(t(a.title), entity(a), { label: t('View'), run: () => go(`#/alerts/${a.id}`) });
    changed();
  });
}

function render() {
  if (!shell) return;
  const [p, qs] = location.hash.replace(/^#\/?/, '').split('?');
  const path = (p || 'overview').split('/');
  const name = PAGES.some(([x]) => x === path[0]) && (path[0] !== 'admin' || user.role === 'admin') ? path[0] : 'overview';
  for (const a of shell.nav.children) a.dataset.page === name ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
  const top = view?.name === name ? scrollY : 0;
  view = { ...views[name]({ params: new URLSearchParams(qs), path, go, user }), name };
  shell.main.replaceChildren(...view.el);
  shell.main.querySelector('[autofocus]')?.focus();
  document.title = `${t(PAGES.find(([x]) => x === name)[1])} · Nazar`;
  scrollTo(0, top);
}

function menu() {
  if (document.querySelector('dialog')) return;
  const input = h('input', { placeholder: t('Go to a page or search events'), 'aria-label': 'Command', role: 'combobox', 'aria-expanded': 'true' }), list = h('ul', { role: 'listbox' });
  const box = h('dialog', { onclose: () => box.remove(), onclick: (e) => { if (e.target === box) box.close(); } }, input, list);
  let at = 0, items = [];
  const run = (i) => { box.close(); i?.run(); };
  const draw = () => {
    const q = input.value.trim();
    const fixed = [...shell.nav.children].map((a) => ({ label: a.firstChild.textContent, run: () => go(a.getAttribute('href')) }));
    if (user.role !== 'viewer') fixed.push({ label: t('Test a rule'), run: () => go('#/rules/test') });
    fixed.push({ label: t('Switch theme'), run: () => theme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark') });
    items = fixed.filter((i) => i.label.toLowerCase().includes(q.toLowerCase()));
    if (q) items.push({ label: `${t('Search events for')} ${q}`, run: () => go(`#/search?${new URLSearchParams({ q })}`) });
    at = Math.min(at, items.length - 1);
    list.replaceChildren(...items.map((i, n) => h('li', { role: 'option', 'aria-selected': String(n === at), onclick: () => run(i) }, i.label)));
  };
  input.addEventListener('input', () => { at = 0; draw(); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); at = (at + (e.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length; draw(); }
    if (e.key === 'Enter') { e.preventDefault(); run(items[at]); }
  });
  document.body.append(box);
  draw(); box.showModal();
}

addEventListener('hashchange', render);
addEventListener('signed-out', () => { if (user) login(); });
addEventListener('keydown', (e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'k' && shell) { e.preventDefault(); menu(); } });

api('/me').then((u) => { user = u; start(); }, login);
