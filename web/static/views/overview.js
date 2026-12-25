import { t } from '../i18n.js';
import { h, fill, api, count, severity, searchLink, assetLink, since, stamp, techniqueName, LEVELS } from '../lib.js';
import { ranges, problem, loading, panel, meter, icon } from '../ui.js';
import { activity, bars, waterfall } from '../charts.js';
import { counter } from '../motion.js';
import { headline, subtitle, needsWork, urgency } from './incidents.js';

export function overview({ params, go, user }) {
  let range = params.get('range') || '24h', chart, asked = 0;
  // The board stays while its numbers change, so that only the digits that differ roll.
  const big = counter(), title = h('span'), sub = h('p', { class: 'dim' }), pick = h('div'), chartBox = h('div', { class: 'board-chart' });
  const tally = Object.fromEntries([...LEVELS].slice(1).reverse().map((l) => [l, counter()]));
  const board = h('section', { class: 'hero panel' }, h('div', { class: 'hero-top' }, h('div', { class: 'hero-say' }, big, h('div', {}, h('h1', {}, title), sub)), pick), chartBox,
    h('div', { class: 'tally' }, Object.entries(tally).map(([l, n]) => h('a', { href: `#/alerts?status=active&level=${l}` }, severity(l), n))));
  const legend = h('p', { class: 'keyline' }, h('span', {}, h('i'), t('Events')), h('span', {}, h('i', { class: 'red' }), t('Alerts')));
  big.classList.add('big');
  const body = h('div', {}, loading());
  const drawRanges = () => fill(pick, ranges(range, (r) => go(`#/overview?range=${r}`)));

  const load = async () => {
    const mine = ++asked;
    try {
      const from = since(range);
      const [{ stats, to, system }, { incidents }, { assets }] = await Promise.all([api(`/stats?from=${from}`), api(`/incidents?from=${from}`), api('/assets?kind=host')]);
      if (mine !== asked) return; // another period was chosen meanwhile
      const waiting = incidents.filter(needsWork), fresh = waiting.filter((i) => i.alerts.some((a) => a.status === 'open'));
      const order = [...waiting].sort(urgency), worst = fresh.filter((i) => i.level === 'critical');
      const levels = Object.fromEntries(stats.open_by_level.map((c) => [c.key, c.count]));
      const risky = assets.filter((a) => a.score > 0).slice(0, 6);
      const n = worst.length || fresh.length;
      big.set(n); big.classList.toggle('some', n > 0); big.classList.toggle('alarm', worst.length > 0);
      title.textContent = worst.length ? t(n === 1 ? 'critical attack is waiting for you' : 'critical attacks are waiting for you') : n ? t(n === 1 ? 'attack is waiting for you' : 'attacks are waiting for you') : t('All clear');
      sub.textContent = worst.length && fresh.length > worst.length ? `${count(fresh.length - worst.length)} ${t('less urgent ones are open as well')}` : waiting.length > fresh.length ? `${count(waiting.length - fresh.length)} ${t('more are being investigated')}` : `${count(stats.events)} ${t('events checked in this period')}`;
      for (const [l, c] of Object.entries(tally)) c.set(levels[l] || 0);
      const data = { buckets: stats.buckets, alerts: stats.alert_buckets, from, to };
      if (chart) chart.update(data); else fill(chartBox, legend, chart = activity({ ...data, height: 132, open: (a, b) => go(searchLink('', { from: a.toISOString(), to: b.toISOString() })) }));
      fill(body,
        !stats.events && !assets.length && h('section', { class: 'panel start' }, h('h2', {}, t('No logs have arrived yet')), h('p', { class: 'dim' }, t('Connect a server and its logs show up here within seconds.')), user.role === 'admin' && h('a', { class: 'btn primary', href: '#/sources?add=1' }, t('Add a log source'))),
        order.length > 0 && panel(t('Open attacks'), h('a', { class: 'link', href: '#/incidents' }, t('All incidents')), waterfall(order.slice(0, 7).map((i) => ({
          label: h('a', { href: `#/incidents/${i.id}` }, severity(i.level, false), h('span', {}, h('strong', {}, headline(i)), h('small', { class: 'mono' }, subtitle(i)))),
          marks: [...i.alerts].sort((a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level)).map((a) => ({ from: a.first_seen, to: a.last_seen, level: a.level, href: `#/incidents/${i.id}`, title: `${stamp(a.first_seen)} ${t(a.title)}` })),
        })), from, to)),
        h('div', { class: 'cols' },
          panel(t('Machines at risk'), h('a', { class: 'link', href: '#/assets' }, t('All assets')), risky.length ? h('ul', { class: 'rows' }, risky.map((a) => h('li', {}, h('a', { href: assetLink('host', a.name) }, icon('host'), h('span', { class: 'grow' }, h('strong', { class: 'mono' }, a.name), h('small', {}, t(a.reasons[0].title))), meter(a.score))))) : h('p', { class: 'dim pad' }, t('No machine has open alerts.'))),
          panel(t('Alerts by source address'), null, bars(stats.top_sources, { mono: true, href: (k) => assetLink('address', k) })),
          panel(t('Alerts by ATT&CK technique'), h('a', { class: 'link', href: '#/coverage' }, t('Coverage')), bars(stats.techniques.slice(0, 8), { name: (k) => `${k}  ${techniqueName(k)}` }))),
        h('p', { class: 'dim status num' }, `${t('Since the last start')}: ${count(system.stored)} ${t('events stored')}, ${count(system.rejected)} ${t('refused')}, ${count(system.failed)} ${t('failed')}, ${t('queue')} ${count(system.queue)}`));
    } catch (e) { if (mine === asked) fill(body, problem(e)); }
  };
  drawRanges(); load();
  const timer = setInterval(load, 30000);
  return { el: [board, body], onAlert: load, close: () => clearInterval(timer), update: (next) => { range = next.params.get('range') || '24h'; drawRanges(); load(); return true; } };
}
