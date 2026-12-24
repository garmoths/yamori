import { t, lang } from './i18n.js';

// Log content is attacker controlled. All text reaches the page through text nodes;
// nothing in this app uses innerHTML or builds markup from strings.
const present = (kids) => kids.flat(9).filter((k) => k !== null && k !== undefined && k !== false && k !== '');

// fill replaces an element's content and, unlike replaceChildren, skips empty values.
export function fill(el, ...kids) { el.replaceChildren(...present(kids)); }

export function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  apply(el, props);
  el.append(...present(kids));
  return el;
}

export function svg(tag, props = {}, ...kids) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  apply(el, props);
  el.append(...kids.flat(9).filter(Boolean));
  return el;
}

function apply(el, props) {
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value' || k === 'checked') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
}

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

export async function api(path, { method = 'GET', body, signal } = {}) {
  const res = await fetch('/api/v1' + path, {
    method, signal, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body && JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && path !== '/login') dispatchEvent(new Event('signed-out'));
    const err = new ApiError(res.status, t(data.error || `Request failed (${res.status})`));
    err.mfa = data.mfa === true;
    throw err;
  }
  return data;
}

const pad = (n) => String(n).padStart(2, '0');
export const clock = (t) => { const d = new Date(t); return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
export const hhmm = (t) => clock(t).slice(0, 5);
export const stamp = (t) => { const d = new Date(t); return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${clock(t)}`; };
export const count = (n) => n.toLocaleString(lang === 'tr' ? 'tr-TR' : 'en-US');
export function ago(when) {
  const s = Math.max(0, (Date.now() - new Date(when)) / 1000);
  if (s < 60) return t('now');
  if (s < 3600) return `${Math.floor(s / 60)}${t('m ago')}`;
  if (s < 86400) return `${Math.floor(s / 3600)}${t('h ago')}`;
  return `${Math.floor(s / 86400)}${t('d ago')}`;
}

export const LEVELS = ['informational', 'low', 'medium', 'high', 'critical'];
export const cap = (s) => s[0].toUpperCase() + s.slice(1).replaceAll('_', ' ');

export function severity(level, label = true) {
  const n = LEVELS.indexOf(level);
  const bars = [1, 2, 3, 4].map((i) => svg('rect', { x: (i - 1) * 4, y: 12 - i * 3, width: 3, height: i * 3, rx: .5, class: i <= Math.max(1, n) ? 'on' : null }));
  return h('span', { class: `sev sev-${level}` }, svg('svg', { viewBox: '0 0 15 12', 'aria-hidden': 'true' }, bars),
    h('span', { class: label ? null : 'sr' }, t(cap(level))));
}

export const entity = (a) => Object.entries(a.entity || {}).filter(([k]) => k !== 'host' || !a.entity.src_ip).map(([, v]) => v).join('  ') || a.host || '';

export function quote(v) { return `"${String(v).replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`; }

export function toast(title, detail, action) {
  const close = () => { clearTimeout(timer); el.remove(); };
  const el = h('div', { class: 'toast' }, h('strong', {}, title), h('span', { class: 'dim mono' }, detail || ''),
    action && h('button', { class: 'btn', onclick: () => { close(); action.run(); } }, action.label));
  const timer = setTimeout(close, 7000);
  const box = document.getElementById('toasts');
  box.append(el);
  const max = matchMedia('(max-width: 720px)').matches ? 1 : 3;
  while (box.children.length > max) box.firstChild.remove();
}
