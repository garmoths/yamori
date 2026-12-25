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
    else if (k === 'style') for (const [name, x] of Object.entries(v)) el.style.setProperty(name, x); // the CSP forbids the attribute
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
  }).catch((e) => { throw e.name === 'AbortError' ? e : new ApiError(0, t('The server cannot be reached.')); });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && !['/login', '/setup'].includes(path)) dispatchEvent(new Event('signed-out'));
    const err = new ApiError(res.status, t(data.error || `Request failed (${res.status})`));
    err.mfa = data.mfa === true;
    if (data.enroll) dispatchEvent(new Event('must-enroll'));
    throw err;
  }
  return data;
}

const pad = (n) => String(n).padStart(2, '0');
export const clock = (t) => { const d = new Date(t); return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
export const hhmm = (t) => clock(t).slice(0, 5);
export const day = (t) => { const d = new Date(t); return `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; };
export const stamp = (t) => { const d = new Date(t); return `${d.getFullYear() === new Date().getFullYear() ? '' : `${d.getFullYear()}-`}${day(t)} ${clock(t)}`; };
export const localInput = (t) => { const d = new Date(t); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${hhmm(t)}`; };
export const count = (n) => n.toLocaleString(lang === 'tr' ? 'tr-TR' : 'en-US');
export function ago(when) {
  const s = Math.max(0, (Date.now() - new Date(when)) / 1000);
  if (s < 60) return t('now');
  if (s < 3600) return `${Math.floor(s / 60)}${t('m ago')}`;
  if (s < 86400) return `${Math.floor(s / 3600)}${t('h ago')}`;
  return `${Math.floor(s / 86400)}${t('d ago')}`;
}

export function span(ms) {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} ${t('sec')}`;
  if (s < 3600) return `${Math.floor(s / 60)} ${t('min')}`;
  if (s < 86400) return `${Math.floor(s / 3600)} ${t('h')} ${Math.floor(s % 3600 / 60)} ${t('min')}`;
  return `${Math.floor(s / 86400)} ${t('d')} ${Math.floor(s % 86400 / 3600)} ${t('h')}`;
}

export const LEVELS = ['informational', 'low', 'medium', 'high', 'critical'];
export const STATUSES = ['open', 'investigating', 'resolved', 'false_positive'];
export const cap = (s) => s[0].toUpperCase() + s.slice(1).replaceAll('_', ' ');
export const worst = (levels) => LEVELS[Math.max(0, ...levels.map((l) => LEVELS.indexOf(l)))];
export const active = (a) => a.status === 'open' || a.status === 'investigating';

export function severity(level, label = true) {
  const n = LEVELS.indexOf(level);
  const bars = [1, 2, 3, 4].map((i) => svg('rect', { x: i * 5.2 - 5, y: 15 - i * 3.4, width: 3.6, height: 1 + i * 3.4, rx: 1.2, class: i <= Math.max(1, n) ? 'on' : null }));
  return h('span', { class: `sev sev-${level}`, title: label ? null : t(cap(level)) }, svg('svg', { viewBox: '0 0 20 16', 'aria-hidden': 'true' }, bars),
    h('span', { class: label ? null : 'sr' }, t(cap(level))));
}

export const quote = (v) => `"${String(v).replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`;
export const searchLink = (q, extra = {}) => `#/search?${new URLSearchParams({ q, ...extra })}`;
export const assetLink = (kind, name) => `#/assets/${kind}?${new URLSearchParams({ name })}`;
export const hostOf = (a) => a.entity?.host || a.host || '';
export function who(a) {
  const { src_ip: ip, user } = a.entity || {}, host = hostOf(a);
  return [ip, [user, host].filter(Boolean).join('@')].filter(Boolean).join(' → ');
}

export const RANGES = { '1h': 1, '6h': 6, '24h': 24, '7d': 168, '30d': 720 };
export const since = (range) => new Date(Date.now() - (RANGES[range] || 24) * 3600e3).toISOString();

const TECHNIQUES = {
  'T1003.001': 'LSASS memory', 'T1003.008': '/etc/shadow', T1027: 'Obfuscated files', 'T1059.001': 'PowerShell', 'T1059.004': 'Unix shell',
  T1071: 'Known bad contacts', 'T1070.001': 'Clear Windows logs', 'T1070.002': 'Clear Linux logs', T1078: 'Valid accounts', 'T1078.003': 'Local accounts', 'T1078.004': 'Cloud accounts', T1098: 'Account manipulation', 'T1098.003': 'Cloud roles', 'T1562.006': 'Block log sources', T1110: 'Brute force',
  'T1110.001': 'Password guessing', 'T1110.003': 'Password spraying', 'T1136.001': 'Create local account', T1190: 'Exploit public app',
  'T1204.002': 'Malicious file', T1490: 'Inhibit recovery', T1046: 'Network scanning', T1021: 'Remote services', 'T1595.001': 'Scanning addresses', 'T1505.003': 'Web shell', 'T1547.006': 'Kernel modules', 'T1548.003': 'Sudo abuse', T1562: 'Impair defenses',
  'T1562.001': 'Disable security tools', 'T1562.008': 'Disable cloud logs', 'T1562.012': 'Disable Linux auditing', 'T1565.001': 'Stored data manipulation', T1036: 'Masquerading',
  'T1595.002': 'Vulnerability scanning', 'T1595.003': 'Wordlist scanning',
};
export const techniquesOf = (tags) => (tags || []).filter((x) => /^attack\.t\d/i.test(x)).map((x) => x.slice(7).toUpperCase());
export const techniqueName = (id) => (TECHNIQUES[id] ? t(TECHNIQUES[id]) : '');

// undoable changes alerts and offers to take it back: a key is pressed by mistake sooner or later.
export async function undoable(alerts, body, said, detail, done) {
  const send = async (ids, change) => { for (let from = 0; from < ids.length; from += 1000) await api('/alerts', { method: 'PATCH', body: { ids: ids.slice(from, from + 1000), ...change } }); };
  const field = ['status', 'assignee'].find((k) => k in body), was = field && Map.groupBy(alerts.filter((a) => a.rule_id && a[field] !== body[field]), (a) => a[field] || '');
  try { await send(alerts.map((a) => a.id), body); } catch (e) { toast(t('Not saved'), e.message); await done(); return; }
  toast(said, detail, was?.size > 0 && { label: t('Undo'), key: 'z', run: async () => {
    try { for (const [value, list] of was) await send(list.map((a) => a.id), { [field]: value }); toast(t('Taken back'), detail); } catch (e) { toast(t('Not saved'), e.message); }
    done();
  } });
  await done();
}

export function toast(title, detail, action) {
  const box = document.getElementById('toasts');
  const close = () => { el.classList.add('leaving'); setTimeout(() => el.remove(), 220); };
  const el = h('div', { class: 'toast', onanimationend: (e) => { if (e.animationName === 'timeout') close(); } }, h('i', { class: 'time' }), h('strong', {}, title), h('span', { class: 'dim' }, detail || ''),
    action && h('button', { class: 'btn', type: 'button', ...(action.key && { 'data-hotkey': action.key, 'aria-keyshortcuts': action.key }), onclick: () => { close(); action.run(); } }, action.label, action.key && h('span', { class: 'combo', 'aria-hidden': 'true' }, h('kbd', {}, action.key))));
  // The bar runs out in seven seconds and stops while the pointer is on the message.
  if (action?.key) box.querySelectorAll(`[data-hotkey="${action.key}"]`).forEach((b) => { b.removeAttribute('data-hotkey'); b.querySelector('.combo')?.remove(); }); // the key belongs to the newest
  box.append(el);
  while (box.children.length > 3) box.firstChild.remove();
}
