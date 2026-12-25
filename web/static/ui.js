import { t } from './i18n.js';
import { localInput, h, svg, fill, cap, RANGES } from './lib.js';
import { glide } from './motion.js';
import { hot, combo } from './keys.js';

// Icons are drawn on a 16 px grid with one stroke width.
const ICONS = {
  threats: 'M8 14.200a6.200 6.200 0 100-12.400 6.200 6.200 0 000 12.400zM8 10.500a2.500 2.500 0 100-5 2.500 2.500 0 000 5zM8 1.800V4M8 12v2.200M1.800 8H4M12 8h2.200', settings: 'M2.500 4.500h6M11.500 4.500h2M10 3v3M2.500 8h2M7.500 8h6M6 6.500v3M2.500 11.500h6M11.500 11.500h2M10 10v3',
  overview: 'M2 9.5V14h4V9.5zM8 2v12h4V2zM14 14v-8', incidents: 'M3 13a1.5 1.5 0 100-3 1.5 1.5 0 000 3zM13 6a1.5 1.5 0 100-3 1.5 1.5 0 000 3zM4.4 10.8L7 8l2 1.5 2.9-4',
  alerts: 'M4 7a4 4 0 018 0c0 3.5 1.5 4.5 1.5 4.5h-11S4 10.500 4 7zM6.500 13.700a1.700 1.700 0 003 0', search: 'M7 11.500a4.500 4.500 0 100-9 4.500 4.500 0 000 9zM10.300 10.300L14 14',
  assets: 'M2.500 2.500h11v4.500h-11zM2.500 9h11v4.500h-11zM5 4.800h.01M5 11.300h.01', rules: 'M8 1.800l5.200 2v4c0 3.300-2.200 5.600-5.200 6.500-3-.9-5.200-3.200-5.200-6.500v-4zM5.700 8l1.700 1.700 3-3.300',
  coverage: 'M2.500 2.500h3v3h-3zM6.500 2.500h3v3h-3zM10.500 2.500h3v3h-3zM2.500 6.500h3v3h-3zM6.500 6.500h3v3h-3zM2.500 10.500h3v3h-3z', sources: 'M8 2v7.500M5 6.700l3 3 3-3M2.500 10.500v3h11v-3',
  users: 'M6 7.500a2.500 2.500 0 100-5 2.500 2.500 0 000 5zM1.500 13.500c0-2.500 2-4 4.500-4s4.500 1.500 4.500 4M10.500 2.700a2.500 2.500 0 010 4.600M12 9.800c1.500.500 2.500 1.800 2.500 3.700', audit: 'M3.500 1.800h9v12.400h-9zM6 5h4M6 8h4M6 11h2',
  menu: 'M2.500 4.500h11M2.500 8h11M2.500 11.500h11', close: 'M4 4l8 8M12 4l-8 8', back: 'M9.500 3.500L5 8l4.500 4.500', chevron: 'M6 3.500L10.500 8 6 12.500', plus: 'M8 3v10M3 8h10', check: 'M3 8.500l3.200 3.200L13 4.800',
  play: 'M5 3l8 5-8 5z', pause: 'M5 3.500v9M11 3.500v9', download: 'M8 2v8M4.800 7L8 10.200 11.200 7M3 13.500h10', copy: 'M5.500 5.500h8v8h-8zM10.500 5.500v-3h-8v8h3', theme: 'M8 2.500v11a5.500 5.500 0 000-11zM8 13.500a5.500 5.500 0 010-11',
  host: 'M2 3h12v7.500H2zM5.500 13.500h5M8 10.500v3', account: 'M8 8a2.700 2.700 0 100-5.400A2.700 2.700 0 008 8zM3 13.800c0-2.700 2.200-4 5-4s5 1.300 5 4', address: 'M8 14.200a6.200 6.200 0 100-12.400 6.200 6.200 0 000 12.400zM1.800 8h12.400M8 1.800c2 2 2.600 4 2.600 6.200S10 12.200 8 14.200C6 12.200 5.400 10.200 5.400 8S6 3.800 8 1.800',
  connections: 'M6.500 9.500l3-3M7 4.500l1.300-1.300a2.800 2.800 0 014 4L11 8.500M9 11.500l-1.300 1.300a2.800 2.800 0 01-4-4L5 7.500',
  out: 'M6.500 2.500h-4v11h4M6.500 8h7.500M11 5l3 3-3 3', save: 'M4 2h8v12l-4-3-4 3z', keyboard: 'M1.500 4h13v8.500h-13zM4 6.800h.01M7 6.800h.01M10 6.800h.01M12.500 6.800h.01M5 9.800h6',
};
export const icon = (name) => svg('svg', { class: 'icon', viewBox: '0 0 16 16', 'aria-hidden': 'true' }, svg('path', { d: ICONS[name], pathLength: 1 }));

// problem says what went wrong. A page that could not reach the server offers another try,
// and app.js makes one by itself when the connection is back.
export const problem = (e) => e.status === 0
  ? h('div', { class: 'empty unreachable', role: 'alert' }, h('p', {}, e.message), button(t('Try again'), { onclick: () => dispatchEvent(new Event('retry')) }))
  : h('p', { class: 'error pad', role: 'alert' }, e.message);
export const empty = (title, hint, action) => h('div', { class: 'empty' }, h('p', {}, title), hint && h('p', { class: 'dim' }, hint), action);
export const loading = () => h('div', { class: 'loading', role: 'status' }, h('span', { class: 'sr' }, t('Loading')), Array.from({ length: 27 }, (_, i) => h('i', { style: { '--n': i % 9 + Math.floor(i / 9) } })));

export function button(label, props = {}, name) {
  const { class: cls = '', hotkey, keys, ...rest } = props;
  return h('button', { type: 'button', class: `btn ${cls}`, ...(hotkey && hot(hotkey)), ...rest }, name && icon(name), h('span', {}, label), hotkey && combo(hotkey), keys && combo(...keys));
}
// The browser saves these itself, so that a large file never has to fit into the page.
export const exportLinks = (path, params) => h('span', { class: 'group export' }, icon('download'), ['csv', 'json'].map((format) => h('a', { class: 'link', download: '', href: `/api/v1${path}?${new URLSearchParams({ ...params, format })}`, title: `${t('Download as')} ${format.toUpperCase()}` }, format.toUpperCase())));
export function choosePeriod(from, to, done) {
  const at = (v) => h('input', { class: 'field', type: 'datetime-local', required: true, value: localInput(v) }), x = at(from), y = at(to), msg = h('div');
  const box = dialog(t('Choose a period'), h('form', { class: 'form', onsubmit: (e) => {
    e.preventDefault();
    if (y.value <= x.value) { fill(msg, problem(new Error(t('The end must be after the beginning.')))); return; }
    box.close(); done(new Date(x.value).toISOString(), new Date(y.value).toISOString());
  } }, field(t('From'), x), field(t('Until'), y), msg, h('div', { class: 'actions' }, h('button', { class: 'btn primary' }, t('Show')))));
}
export const iconButton = (name, label, onclick, props = {}) => h('button', { type: 'button', class: 'btn icononly', 'aria-label': label, title: label, onclick, ...props }, icon(name));

export function pick(label, value, options, onchange, props = {}) {
  return h('select', { class: 'btn select', 'aria-label': label, onchange: (e) => onchange(e.target.value), ...props }, options.map(([v, text]) => h('option', { value: v, selected: v === value }, text)));
}

export const ranges = (current, choose) => tabs(Object.keys(RANGES).map((r) => [r, t(`range ${r}`).replace('range ', '')]), current, choose, t('Time range'));

// tabs is a pill switch. It is a radio group rather than ARIA tabs because the choices
// change what is loaded instead of switching between panels that exist already.
// The keys 1, 2, 3 press them in turn, unless the choices bring keys of their own.
export function tabs(items, current, choose, label) {
  const own = items.some(([, , key]) => key);
  return glide(h('div', { class: 'pills', role: 'group', 'aria-label': label, 'data-digits': !own }, items.map(([id, text, key], i) =>
    h('button', { type: 'button', 'aria-pressed': String(id === current), title: own ? null : `${text} (${i + 1})`, ...(key && hot(key)), onclick: () => id !== current && choose(id) }, text, key && combo(key)))), label);
}

export const avatar = (name) => h('span', { class: 'avatar', title: name || t('Nobody'), 'aria-label': name || t('Nobody') }, name ? name.slice(0, 2).toUpperCase() : '–');
export const statusTag = (s) => h('span', { class: `state state-${s}` }, t(cap(s)));

export function meter(score) {
  const level = score >= 70 ? 'critical' : score >= 40 ? 'high' : score >= 15 ? 'medium' : 'low';
  return h('span', { class: 'meter', role: 'img', 'aria-label': `${t('Risk')} ${score} / 100` }, h('b', { class: 'num' }, score), h('span', { class: 'track' }, h('i', { class: `bg-${level}`, style: { width: `${score}%` } })));
}

export function dialog(title, content, { wide = false, onclose } = {}) {
  const box = h('dialog', { class: wide ? 'sheet wide' : 'sheet', 'aria-label': title, onclose: () => { box.remove(); onclose?.(); }, onclick: (e) => { if (e.target === box) box.close(); } });
  box.append(h('header', {}, h('h2', {}, title), iconButton('close', t('Close'), () => box.close())), h('div', { class: 'sheet-body' }, content));
  document.body.append(box);
  box.showModal();
  return box;
}

// ask resolves to true only when the named action is confirmed.
export function ask(title, text, action) {
  return new Promise((done) => {
    let yes = false;
    const box = dialog(title, [h('p', { class: 'dim' }, text), h('div', { class: 'actions' }, button(t('Cancel'), { onclick: () => box.close() }), button(action, { class: 'primary danger', onclick: () => { yes = true; box.close(); } }))], { onclose: () => done(yes) });
  });
}

export function copyButton(text, label = t('Copy')) {
  const b = button(label, { onclick: async () => {
    try { await navigator.clipboard.writeText(text); fill(b, icon('check'), h('span', {}, t('Copied'))); b.classList.add('did'); } catch { fill(b, icon('close'), h('span', {}, t('Not copied'))); }
    setTimeout(() => { b.classList.remove('did'); fill(b, icon('copy'), h('span', {}, label)); }, 1800);
  } }, 'copy');
  return b;
}

export const page = (title, sub, ...actions) => h('header', { class: 'head' }, h('div', {}, h('h1', {}, title), sub && h('p', { class: 'dim' }, sub)), h('div', { class: 'group' }, actions));
export const panel = (title, aside, ...body) => h('section', { class: 'panel' }, title && h('header', {}, h('h2', {}, title), aside), body);
export const field = (label, el, hint) => h('label', { class: 'stack' }, label, el, hint && h('span', { class: 'hint' }, hint));

// The people an alert can be given to rarely change, so they are read once per visit.
let people;
export const assignees = (api) => (people ??= api('/people').then((r) => r.people, () => { people = undefined; return []; }));

export const STATUS_KEYS = { o: 'open', i: 'investigating', r: 'resolved', f: 'false_positive' };
export const statusTabs = (value, onchange) => tabs(Object.entries(STATUS_KEYS).map(([key, s]) => [s, t(cap(s)), key]), value, onchange, t('Set the status'));

export function assignPick(names, value, me, onchange) {
  const all = [['', t('Nobody')], ...names.map((n) => [n, n === me ? `${n} (${t('you')})` : n])];
  if (value && !names.includes(value)) all.push([value, value === '*' ? t('Mixed') : value]);
  return [pick(t('Assigned to'), value, all, onchange), value !== me && button(t('Assign to me'), { hotkey: 'a', onclick: () => onchange(me) })];
}

// history folds the entries that one bulk change wrote for many alerts.
export function history(entries, ago, stamp) {
  const rows = new Map();
  for (const e of entries) {
    const key = [e.time, e.actor, e.kind, e.text].join('\n');
    rows.has(key) ? rows.get(key).n++ : rows.set(key, { ...e, n: 1 });
  }
  if (!rows.size) return h('p', { class: 'dim' }, t('Nothing has happened here yet.'));
  const many = (n) => (n > 1 ? ` (${n} ${t('alerts')})` : '');
  return h('ol', { class: 'history' }, [...rows.values()].map((e) => h('li', { class: e.kind }, avatar(e.actor), h('div', {},
    h('p', {}, h('strong', {}, e.actor || t('Unknown')), ' ', h('span', { class: 'dim' }, e.kind === 'comment' ? t('commented') : e.kind === 'status' ? `${t('set the status to')} ${t(cap(e.text))}${many(e.n)}` : `${e.text ? `${t('assigned to')} ${e.text}` : t('removed the assignment')}${many(e.n)}`), ' ', h('time', { class: 'dim', title: stamp(e.time) }, ago(e.time))),
    e.kind === 'comment' && h('p', { class: 'raw said' }, e.text)))));
}
