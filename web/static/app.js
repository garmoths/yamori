import { h, fill, api, toast, count, who } from './lib.js';
import { t, lang, switchLanguage } from './i18n.js';
import { NAME } from './brand.js';
import { icon, field, dialog, loading } from './ui.js';
import { word, gecko, poster } from './dots.js';
import { pulse } from './charts.js';
import { FIND, combo, pageKey, letters, local, jump, keymap, plain } from './keys.js';
import { calm, counter, glide, swap, SOFT } from './motion.js';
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
  ['Watch', [['overview', 'Overview', 'What needs you now'], ['incidents', 'Incidents', 'Alerts joined into attacks'], ['alerts', 'Alerts', 'Every single finding']]],
  ['Investigate', [['search', 'Events', 'Search all stored logs'], ['assets', 'Assets', 'Machines, accounts and addresses by risk']]],
  ['Defend', [['rules', 'Rules', 'What is looked for, and your own rules'], ['coverage', 'Coverage', 'Which attack techniques are seen'], ['threats', 'Threat lists', 'Addresses and names known to be bad']]],
  ['Manage', [['sources', 'Log sources', 'Machines that send logs'], ['connections', 'Connections', 'Other panels, programs and the terminal'], ['users', 'Users', 'Who may sign in'], ['audit', 'Audit log', 'Who changed what'], ['settings', 'Settings', 'Notifications, sign-in and storage']]],
];
const NAMES = Object.fromEntries([...SECTIONS.flatMap(([, p]) => p), ['account', 'Account']]);
const ORDER = Object.keys(NAMES), SECTION_ICONS = { Watch: 'overview', Investigate: 'search', Defend: 'rules', Manage: 'settings' };
const ADMIN = new Set(['sources', 'users', 'audit', 'settings']);
let user, view, stream, shell;

const go = (hash) => { if (location.hash === hash) render(); else location.hash = hash; };
const theme = (name) => { document.documentElement.dataset.theme = name; localStorage.setItem('theme', name); dispatchEvent(new Event('theme')); };
// The new theme opens as a circle from the button that was pressed.
async function flip(e) {
  const from = e?.currentTarget?.getBoundingClientRect?.(), x = from ? from.x + from.width / 2 : innerWidth / 2, y = from ? from.y + from.height / 2 : innerHeight / 2;
  const change = swap(() => theme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'), 'theme');
  try {
    await change?.ready;
    if (change) document.documentElement.animate({ clipPath: [`circle(0 at ${x}px ${y}px)`, `circle(${Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y))}px at ${x}px ${y}px)`] }, { duration: 520, easing: 'cubic-bezier(.4, 0, .2, 1)', pseudoElement: '::view-transition-new(root)' });
  } catch { /* the theme has changed either way */ }
}
theme(localStorage.getItem('theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));

const brand = () => h('a', { class: 'brand', href: '#/overview', 'aria-label': NAME }, gecko(), word());
const languageButton = () => h('button', { class: 'link', type: 'button', lang: lang === 'tr' ? 'en' : 'tr', onclick: switchLanguage }, lang === 'tr' ? 'English' : 'Türkçe');

let board; // the lights behind the sign-in form
// closeDialogs is for the moment a page is left: its dialogs belong to it.
function closeDialogs() { for (const d of document.querySelectorAll('dialog[open]')) d.close(); }

function gate(title, sub, form) {
  closeDialogs();
  stream?.close(); stream = null; user = null; shell = null; view?.close?.(); view = null;
  board = poster();
  document.title = NAME;
  root.replaceChildren(h('div', { class: 'gate board', onpointermove: board.look, onpointerleave: board.away, onpointerdown: (e) => { if (!e.target.closest('.gate-form')) board.tap(e); } }, board,
    h('main', { class: 'gate-form' }, h('p', { class: 'sr' }, NAME), h('h1', {}, title), sub && h('p', { class: 'dim' }, sub), form, h('footer', {}, languageButton(), h('button', { class: 'link', type: 'button', onclick: flip }, t('Switch theme'))))));
  root.querySelector('input')?.focus();
}

// submitting shows on the button what happens to the form.
function submitting(btn, on) { btn.disabled = on; btn.classList.toggle('busy', on); }
function refused(form) { board?.signal('bad'); if (!calm()) form.animate({ transform: ['none', 'translateX(-9px)', 'translateX(7px)', 'translateX(-4px)', 'none'] }, { duration: 360 }); }
// enter leaves the sign-in page once the board has answered.
async function enter() { const me = user; board?.signal('ok'); if (!calm() && !document.hidden) await new Promise((r) => setTimeout(r, 420)); user = me; swap(start, 'enter'); }

const input = (props) => h('input', { class: 'field', required: true, ...props });

function login() {
  const name = input({ autocomplete: 'username' }), pw = input({ type: 'password', autocomplete: 'current-password' });
  const msg = h('div', { role: 'alert' }), btn = h('button', { class: 'btn primary' }, h('span', {}, t('Sign in')));
  const code = input({ class: 'field mono code6', inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9]{6}', maxlength: 6, required: false });
  const second = field(t('Code from your authenticator app'), code);
  second.hidden = true;
  gate(t('Welcome back'), '', h('form', { onsubmit: async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    submitting(btn, true); fill(msg);
    try { user = await api('/login', { method: 'POST', body: { name: name.value, password: pw.value, code: code.value } }); await enter(); }
    catch (x) {
      const asked = x.mfa && second.hidden; // the first request for a code is not an error
      fill(msg, !asked && h('p', { class: 'error' }, x.message));
      if (!asked) refused(form);
      second.hidden = !x.mfa; code.required = Boolean(x.mfa); code.value = '';
      if (x.mfa) code.focus(); else { pw.value = ''; pw.focus(); }
    }
    submitting(btn, false);
  } }, field(t('Name'), name), field(t('Password'), pw), second, msg, btn));
}

function setup() {
  const code = input({ class: 'field mono', autocomplete: 'off', placeholder: 'XXXX-XXXX-XXXX' }), name = input({ autocomplete: 'username', pattern: '[A-Za-z0-9._\\-]{1,64}' });
  const pw = input({ type: 'password', autocomplete: 'new-password', minlength: 12 }), msg = h('div', { role: 'alert' }), btn = h('button', { class: 'btn primary' }, h('span', {}, t('Create administrator')));
  gate(t('Set up Yamori'), t('This server has no users yet. Create the first administrator.'), h('form', { onsubmit: async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    submitting(btn, true); fill(msg);
    try {
      await api('/setup', { method: 'POST', body: { code: code.value, name: name.value, password: pw.value } });
      user = await api('/login', { method: 'POST', body: { name: name.value, password: pw.value, code: '' } });
      await enter(); go('#/sources?add=1');
    } catch (x) { if (x.status === 409) { login(); return; } fill(msg, h('p', { class: 'error' }, x.message)); refused(form); }
    submitting(btn, false);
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
  board = null;
  const allowed = (p) => !ADMIN.has(p) || user.role === 'admin';
  const sections = SECTIONS.map(([title, pages]) => [title, pages.filter(([p]) => allowed(p))]).filter(([, pages]) => pages.length);
  const badges = { incidents: counter(), alerts: counter() }, conn = h('span', { class: 'conn off', role: 'status' }, h('i'), h('span', {}, t('Connecting')));
  const main = h('main', { id: 'main', tabindex: -1 }), sub = h('nav', { class: 'sub', 'aria-label': t('Pages') });
  const tops = sections.map(([title, pages]) => h('a', { href: `#/${pages[0][0]}`, 'data-section': title }, icon(SECTION_ICONS[title]), h('span', {}, t(title))));
  const me = accountMenu();
  const foot = h('footer', { class: 'foot' });
  const nav = glide(h('nav', { class: 'sections', 'aria-label': t('Menu') }, tops), 'sections');
  const mega = megaMenu(nav, tops, sections);
  const dock = h('nav', { class: 'dock', 'aria-label': t('Menu') }, glide(h('div', {}, tops.map((a) => a.cloneNode(true))), 'dock'));
  shell = { main, sub, sections, nav, dock: dock.firstChild, badges, conn, events: counter(), flow: pulse(), version: h('span', { class: 'dim num' }) };
  fill(foot, h('div', { class: 'foot-in' }, h('div', { class: 'flow' }, shell.flow, h('p', { class: 'dim' }, shell.events, ' ', t('events in the last hour'))),
    h('div', { class: 'foot-links' }, h('button', { class: 'link', type: 'button', onclick: help }, t('Shortcuts'), ' ', combo('?')), h('button', { class: 'link', type: 'button', onclick: flip }, t('Switch theme')), languageButton()), h('div', { class: 'foot-brand' }, gecko(), word(), shell.version)));
  root.replaceChildren(h('a', { class: 'skip', href: '#main', onclick: (e) => { e.preventDefault(); main.focus(); } }, t('Skip to content')),
    h('header', { class: 'top' }, h('div', { class: 'top-in' }, brand(), mega, h('button', { class: 'find', type: 'button', 'aria-label': t('Go to'), onclick: menu }, icon('search'), h('span', {}, t('Go to')), combo(...FIND)), conn, me), sub),
    main, foot, dock);
  connect(); refreshBadges(); render();
}

// accountMenu is a native popover, so that the browser closes it and returns the focus.
function accountMenu() {
  const box = h('div', { id: 'me', class: 'pop', popover: 'auto' }, h('p', {}, h('strong', {}, user.name), h('span', { class: 'dim' }, t({ admin: 'Administrator', analyst: 'Analyst', viewer: 'Viewer' }[user.role]))),
    h('a', { href: '#/account', onclick: () => box.hidePopover() }, icon('account'), t('Your account')),
    h('button', { type: 'button', onclick: async () => { await api('/logout', { method: 'POST' }).catch(() => {}); swap(login, 'enter'); } }, icon('out'), t('Sign out')));
  return h('div', { class: 'me' }, h('button', { type: 'button', class: 'avatar', popovertarget: 'me', 'aria-label': t('Your account'), title: user.name }, user.name.slice(0, 2).toUpperCase()), box);
}

// megaMenu shows the pages of a section under the pointer. One panel moves and changes its
// size instead of several opening and closing. It is a shortcut: the same pages stand in the
// second row, where the keyboard and touch screens reach them.
function megaMenu(nav, tops, sections) {
  const panel = h('div', { class: 'mega', 'aria-hidden': 'true' }), box = h('div', { class: 'nav-box' }, nav, panel);
  let at = -1, timer;
  const close = () => { at = -1; panel.classList.remove('open'); };
  const show = (i) => {
    clearTimeout(timer);
    if (i === at) return;
    const inner = h('div', { class: 'mega-in' }, sections[i][1].map(([p, label, about]) => h('a', { href: `#/${p}`, tabindex: -1, onclick: close }, icon(p), h('span', {}, h('strong', {}, t(label)), h('small', {}, t(about))), pageKey(p) && combo('g', pageKey(p)))));
    const from = at;
    at = i;
    fill(panel, inner);
    if (from < 0) panel.classList.add('still'); // appears in place, moves only between sections
    const a = tops[i], left = Math.min(a.offsetLeft - 8, innerWidth - inner.offsetWidth - 24);
    Object.assign(panel.style, { width: `${inner.offsetWidth}px`, height: `${inner.offsetHeight}px`, transform: `translateX(${left}px)` });
    panel.getBoundingClientRect();
    panel.classList.remove('still');
    panel.classList.add('open');
    if (from >= 0 && !calm()) inner.animate([{ opacity: 0, transform: `translateX(${i > from ? 40 : -40}px)` }, { opacity: 1, transform: 'none' }], { duration: 320, easing: SOFT });
  };
  tops.forEach((a, i) => a.addEventListener('pointerenter', (e) => { if (e.pointerType === 'mouse') { clearTimeout(timer); timer = setTimeout(() => show(i), at < 0 ? 120 : 0); } }));
  box.addEventListener('pointerleave', () => { clearTimeout(timer); timer = setTimeout(close, 160); });
  box.addEventListener('pointerenter', () => clearTimeout(timer));
  box.addEventListener('click', () => { clearTimeout(timer); close(); });
  box.close = close;
  return box;
}

async function refreshBadges() {
  try {
    const from = new Date(Date.now() - 3600e3).toISOString();
    const [{ stats, system }, { open }] = await Promise.all([api(`/stats?from=${from}`), api('/incidents?count=1')]);
    if (!shell) return;
    shell.badges.alerts.set(stats.open_by_level.filter((c) => c.key !== 'informational').reduce((n, c) => n + c.count, 0));
    shell.badges.incidents.set(open);
    shell.events.set(stats.events);
    shell.flow.set(stats.buckets, stats.alert_buckets);
    shell.version.textContent = `${t('version')} ${system.version}`;
  } catch { /* the page itself reports errors */ }
}
setInterval(() => { if (shell && !document.hidden) refreshBadges(); }, 60000);

// Bursts of alerts are common during an attack, so refreshes are limited to one a second.
let pending;
function changed() {
  pending ??= setTimeout(() => { pending = null; if (!shell) return; refreshBadges(); view?.onAlert?.(); }, 1000);
}

function connect() {
  stream?.close();
  stream = new EventSource('/api/v1/stream');
  const state = (ok) => { if (!shell) return; shell.conn.className = ok ? 'conn' : 'conn off'; shell.conn.lastChild.textContent = t(ok ? 'Live' : 'Reconnecting'); };
  let was = false;
  stream.onopen = () => { state(true); if (shell?.main.querySelector('.unreachable')) render(); if (was) changed(); was = true; }; // catch up on what was missed
  stream.onerror = () => { state(false); if (stream?.readyState === EventSource.CLOSED) setTimeout(() => user && connect(), 5000); };
  stream.addEventListener('alert', (e) => {
    const a = JSON.parse(e.data);
    const isNew = a.count === 1 || a.kind === 'correlation', recent = Date.now() - new Date(a.last_seen) < 300e3;
    if (a.level === 'critical' && isNew && recent) toast(t(a.title), who(a), { label: t('View'), run: () => go(`#/incidents/${a.id}`) });
    if (recent && shell && !calm()) shell.conn.firstChild.animate([{ boxShadow: '0 0 0 0 currentColor' }, { boxShadow: '0 0 0 9px transparent' }], { duration: 700 });
    changed();
  });
}

function parse() {
  const [p, qs] = location.hash.replace(/^#\/?/, '').split('?');
  const path = (p || 'overview').split('/').map((x) => { try { return decodeURIComponent(x); } catch { return x; } });
  const name = Object.hasOwn(views, path[0]) && (!ADMIN.has(path[0]) || user.role === 'admin') ? path[0] : 'overview';
  return { name, path, params: new URLSearchParams(qs), key: `${name}/${path.length}` };
}

// A page may take a change of its own address itself. Another page moves in from the side
// where it stands in the menu.
function navigate() {
  if (!shell) return;
  closeDialogs();
  const next = parse();
  if (view?.name === next.name && view.update?.(next)) { view.key = next.key; return; }
  if (view?.key === next.key) { render(); return; }
  const was = view?.key.split('/') ?? [], from = ORDER.indexOf(was[0]), to = ORDER.indexOf(next.name);
  swap(render, from === to ? (next.path.length > Number(was[1]) ? 'forward' : 'back') : to > from ? 'forward' : 'back');
}

function mark(name) {
  const section = shell.sections.find(([, pages]) => pages.some(([p]) => p === name));
  for (const nav of [shell.nav, shell.dock]) {
    for (const a of nav.querySelectorAll('a')) a.dataset.section === section?.[0] ? a.setAttribute('aria-current', 'true') : a.removeAttribute('aria-current');
    nav.glide();
  }
  const key = section?.[0] ?? 'account';
  if (shell.sub.dataset.key !== key) {
    shell.sub.dataset.key = key;
    const pages = section?.[1] ?? [['account', 'Account']];
    fill(shell.sub, glide(h('div', { class: 'sub-in' }, pages.map(([p, label]) => h('a', { href: `#/${p}`, 'data-page': p }, t(label), shell.badges[p] && h('span', { class: `badge${p === 'alerts' ? ' quiet' : ''}` }, shell.badges[p])))), `sub ${key}`));
  }
  for (const a of shell.sub.querySelectorAll('a')) a.dataset.page === name ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
  shell.sub.firstChild.glide();
  shell.sub.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
}

addEventListener('retry', render);
function render() {
  if (!shell) return;
  const next = parse(), { name, key, path, params } = next, same = view?.key === key, top = same ? scrollY : 0;
  mark(name);
  view?.close?.();
  view = { ...views[name]({ params, path, go, user, changed: refreshBadges }), key, name };
  if (!same) arrive(shell.main);
  fill(shell.main, view.el);
  shell.main.querySelector('[autofocus]')?.focus({ preventScroll: true });
  document.title = `${t(NAMES[name])} · ${NAME}`;
  scrollTo(0, top);
}

// arrive lets the parts of a page appear one after the other, once, when their data is there.
// Later refreshes of the same page do not move anything.
let arriving;
function arrive(main) {
  arriving?.disconnect();
  main.classList.add('arriving');
  let timer;
  const check = () => { if (!timer && !main.querySelector('.loading')) { arriving.disconnect(); timer = setTimeout(() => main.classList.remove('arriving'), 1100); } };
  const mine = arriving = new MutationObserver(() => { if (mine === arriving) check(); });
  mine.observe(main, { childList: true, subtree: true });
}

function menu() {
  if (document.querySelector('dialog')) return;
  const box = h('dialog', { class: 'command', 'aria-label': t('Go to'), onclose: () => box.remove(), onclick: (e) => { if (e.target === box) box.close(); } });
  const input = h('input', { placeholder: t('Go to a page or search events'), 'aria-label': t('Go to a page or search events'), role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'command-list' }), list = h('ul', { role: 'listbox', id: 'command-list' });
  let at = 0, items = [], machines = [];
  const run = (i) => { box.close(); i?.run(); };
  const draw = () => {
    const q = input.value.trim(), low = q.toLocaleLowerCase(lang);
    const fixed = shell.sections.flatMap(([title, pages]) => pages.map(([p, label]) => ({ name: p, label: t(label), hint: t(title), keys: ['g', pageKey(p)], run: () => go(`#/${p}`) })));
    if (user.role === 'admin') fixed.push({ name: 'plus', label: t('New rule'), run: () => go('#/rules/new') }, { name: 'plus', label: t('Add a log source'), run: () => go('#/sources?add=1') });
    fixed.push({ name: 'theme', label: t('Switch theme'), keys: ['t'], run: flip }, { name: 'keyboard', label: t('Keyboard shortcuts'), keys: ['?'], run: help }, { name: 'account', label: t('Your account'), run: () => go('#/account') });
    items = fixed.filter((i) => i.label.toLocaleLowerCase(lang).includes(low));
    if (q) {
      items.push(...machines.filter((m) => m.name.toLowerCase().includes(low)).slice(0, 5).map((m) => ({ name: 'host', label: m.name, run: () => go(`#/assets/host?${new URLSearchParams({ name: m.name })}`) })));
      items.push({ name: 'search', label: `${t('Search events for')} ${q}`, run: () => go(`#/search?${new URLSearchParams({ q })}`) });
    }
    at = Math.min(at, items.length - 1);
    fill(list, items.map((i, n) => h('li', { role: 'option', 'aria-selected': String(n === at), onclick: () => run(i), onpointermove: () => { if (at !== n) { at = n; pick(); } } }, icon(i.name), i.label, i.hint && h('small', {}, i.hint), i.keys && combo(...i.keys))));
    pick();
  };
  // The highlight is one element that moves, so the eye can follow it.
  const light = h('i', { class: 'glider', 'aria-hidden': 'true' });
  const pick = () => {
    const rows = [...list.children], on = rows[at];
    rows.forEach((r, n) => r.setAttribute('aria-selected', String(n === at)));
    light.hidden = !on;
    if (on) { Object.assign(light.style, { transform: `translateY(${on.offsetTop}px)`, height: `${on.offsetHeight}px` }); on.scrollIntoView({ block: 'nearest' }); }
  };
  input.addEventListener('input', () => { at = 0; draw(); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); at = (at + (e.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length; pick(); }
    if (e.key === 'Enter') { e.preventDefault(); run(items[at]); }
  });
  box.append(input, h('div', { class: 'command-list' }, light, list), h('footer', {}, h('span', {}, combo('↑', '↓'), t('Choose')), h('span', {}, combo('↵'), t('Open it')), h('span', {}, combo('Esc'), t('Close'))));
  document.body.append(box);
  box.showModal(); draw();
  api('/assets?kind=host').then((r) => { machines = r.assets; draw(); }, () => {});
}

function help() {
  dialog(t('Keyboard shortcuts'), keymap(), { wide: true });
}

function shortcut(e) {
  const key = plain(e.key);
  if (key === '?') help();
  else if (key === '/') { e.preventDefault(); const f = shell.main.querySelector('input[type=search]'); f ? f.select() : go('#/search'); }
  else if (key === 'g') jump(shell.sections.flatMap(([, pages]) => pages), go);
  else if (view?.onKey?.(e) || local(e, shell.main)) return;
  else if (key === 't') flip();
}

addEventListener('hashchange', navigate);
addEventListener('must-enroll', () => { if (shell) { user.must_enroll = true; start(); } });
addEventListener('signed-out', () => { if (user) login(); });
addEventListener('keydown', (e) => {
  if (!shell) return;
  if (e.key === 'Escape') root.querySelector('.nav-box')?.close();
  if ((e.metaKey || e.ctrlKey) && !e.altKey) {
    const key = plain(e.key);
    if (key === 'k') { e.preventDefault(); menu(); }
    const save = key === 's' && shell.main.querySelector('[data-save]');
    if (save) { e.preventDefault(); save.click(); }
    if (key === 'Enter') { const send = shell.main.querySelector('[data-send]'); e.target.form ? e.target.form.requestSubmit() : send?.click(); }
    return;
  }
  if (e.altKey || document.querySelector('dialog[open], :popover-open')) return;
  if (e.target.closest?.('select, textarea, input:not([type=checkbox], [type=radio])')) { if (e.key === 'Escape') e.target.blur(); return; }
  if (e.key === 'Escape' || letters()) shortcut(e);
});

api('/me').then((u) => { user = u; start(); }, () => api('/setup').then((s) => (s.needed ? setup() : login()), login));
