import { t } from '../i18n.js';
import { h, fill, api, ago, stamp, count, severity, quote, searchLink, assetLink, who, active } from '../lib.js';
import { problem, loading, empty, page, panel, tabs, meter, icon, statusTag } from '../ui.js';

const KINDS = { host: ['Machines', 'Machine'], account: ['Accounts', 'Account'], address: ['Addresses', 'Address'] };

export function assets(ctx) { return ctx.params.get('name') ? one(ctx) : list(ctx); }

const queryFor = (kind, name) => {
  if (kind === 'host') return `host:${quote(name)}`;
  if (kind === 'address') return `src_ip:${quote(name)}`;
  const at = name.lastIndexOf('@');
  return `user:${quote(name.slice(0, at))} host:${quote(name.slice(at + 1))}`;
};

function list({ path, go }) {
  const kind = Object.hasOwn(KINDS, path[1]) ? path[1] : 'host', box = h('div', { class: 'panel scroll' }, loading());
  const find = h('input', { type: 'search', class: 'field', placeholder: t('Filter by name'), 'aria-label': t('Filter by name'), oninput: () => draw() });
  let data = { assets: [], products: {} };
  const draw = () => {
    const low = find.value.trim().toLowerCase(), rows = data.assets.filter((a) => a.name.toLowerCase().includes(low));
    if (!rows.length) { fill(box, empty(t(data.assets.length ? 'Nothing has this name.' : 'Nothing here yet.'), data.assets.length ? '' : t('Machines appear with their first log line, accounts and addresses with their first alert.'))); return; }
    fill(box, h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, [KINDS[kind][1], 'Risk', 'Why', 'Open alerts', ...(kind === 'host' ? ['Events'] : []), 'Last seen'].map((x) => h('th', {}, t(x))))),
      h('tbody', {}, rows.map((a) => h('tr', {}, h('td', {}, h('a', { class: 'mono name', href: assetLink(kind, a.name) }, icon(kind), a.name), data.products[a.name] && h('span', { class: 'tag' }, data.products[a.name])), h('td', {}, meter(a.score)),
        h('td', { class: 'dim why' }, a.reasons.slice(0, 2).map((r) => t(r.title)).join(', ') || '–', a.reasons.length > 2 && ` +${a.reasons.length - 2}`), h('td', { class: 'num' }, a.open || h('span', { class: 'dim' }, '0')), kind === 'host' && h('td', { class: 'num dim' }, count(a.events || 0)), h('td', { class: 'num dim', title: stamp(a.last_seen) }, ago(a.last_seen)))))),
    data.total > data.assets.length && h('p', { class: 'dim pad' }, `${t('Showing the riskiest')} ${count(data.assets.length)} / ${count(data.total)}`));
  };
  const load = async () => { try { data = await api(`/assets?kind=${kind}`); draw(); } catch (e) { fill(box, problem(e)); } };
  load();
  return { el: [page(t('Assets'), t('Ranked by risk: open alerts count by severity and fade over three days.'), tabs(Object.entries(KINDS).map(([k, [name]]) => [k, t(name)]), kind, (k) => go(`#/assets/${k}`), t('Kind'))), h('div', { class: 'filters' }, find), box], onAlert: load };
}

function one({ path, params }) {
  const kind = path[1], name = params.get('name'), box = h('div', {}, loading());
  const load = async () => {
    try {
      const { asset: a, product, alerts, incidents } = await api(`/assets/${encodeURIComponent(kind)}?${new URLSearchParams({ name })}`);
      const linked = new Map(); // what else appears in the alerts about this asset
      for (const x of alerts) {
        const e = x.entity || {}, host = e.host || x.host;
        for (const [k, v] of [['address', e.src_ip], ['account', e.user && host && `${e.user}@${host}`], ['host', host]]) if (v && k !== kind) { const id = `${k}\n${v}`; linked.set(id, (linked.get(id) || 0) + 1); }
      }
      fill(box, h('header', { class: 'head case' }, h('div', {}, h('a', { class: 'link crumb', href: `#/assets/${kind}` }, icon('back'), t(KINDS[kind][0])), h('div', { class: 'title' }, icon(kind), h('h1', { class: 'mono' }, a.name), product && h('span', { class: 'tag' }, product)),
        h('p', { class: 'dim num' }, `${t('First seen')} ${stamp(a.first_seen)}, ${t('last seen')} ${ago(a.last_seen)}${a.events ? `, ${count(a.events)} ${t('events')}` : ''}`)), h('div', { class: 'group' }, h('a', { class: 'btn', href: searchLink(queryFor(kind, a.name)) }, icon('search'), t('Search its events')))),
      h('div', { class: 'case-grid' }, h('div', {}, panel(t('Alerts'), h('span', { class: 'dim num' }, `${count(alerts.length)}, ${count(incidents)} ${t(incidents === 1 ? 'incident' : 'incidents')}`), alerts.length ? h('ul', { class: 'rows' }, alerts.map((x) => h('li', { class: active(x) ? null : 'done' }, h('a', { href: `#/alerts/${x.id}?status=` }, severity(x.level, false), h('span', { class: 'grow' }, h('strong', {}, t(x.title)), h('small', { class: 'mono' }, who(x))), statusTag(x.status), h('time', { class: 'dim num', title: stamp(x.last_seen) }, ago(x.last_seen)))))) : h('p', { class: 'dim pad' }, t('No alerts in the last 30 days.')))),
        h('div', {}, panel(t('Risk'), h('b', { class: 'num score' }, `${a.score} / 100`), a.reasons.length ? h('ul', { class: 'reasons' }, a.reasons.map((r) => h('li', {}, severity(r.level, false), h('span', { class: 'grow' }, t(r.title), r.alerts > 1 && h('span', { class: 'dim num' }, ` ×${r.alerts}`)), h('span', { class: 'num dim' }, `+${r.points}`)))) : h('p', { class: 'dim pad' }, t('No open alerts.'))),
          linked.size > 0 && panel(t('Seen together with'), null, h('ul', { class: 'rows tight' }, [...linked].sort((x, y) => y[1] - x[1]).slice(0, 12).map(([id, n]) => { const [k, v] = id.split('\n'); return h('li', {}, h('a', { href: assetLink(k, v) }, icon(k), h('span', { class: 'mono grow cut' }, v), h('span', { class: 'num dim' }, count(n)))); }))))));
    } catch (e) { fill(box, problem(e), h('p', {}, h('a', { class: 'link', href: '#/assets' }, t('All assets')))); }
  };
  load();
  return { el: [box], onAlert: load };
}
