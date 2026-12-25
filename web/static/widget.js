// The page other systems show in a frame. The key stands behind the # of the address, which
// browsers never send, so it does not end up in the logs of any web server.
import { h, fill, count, ago } from './lib.js';
import { t } from './i18n.js';
import { NAME } from './brand.js';
import { word, gecko } from './dots.js';

const hash = new URLSearchParams(location.hash.slice(1)), box = document.getElementById('widget');
document.documentElement.dataset.theme = hash.get('theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');

const STATES = { ok: 'No urgent alerts', warning: 'Needs a look', critical: 'Act now' };
const head = (state, text) => h('header', {}, h('a', { class: 'mark', href: '/', target: '_blank', rel: 'noopener', 'aria-label': NAME }, gecko(), word()), h('span', { class: state }, text));

async function load() {
  try {
    const res = await fetch('/api/v1/status', { headers: { Authorization: `Bearer ${hash.get('key')}` } });
    if (!res.ok) throw new Error(res.status === 401 ? t('This key is not valid any more.') : t('No connection'));
    const s = await res.json();
    fill(box, head(s.state, t(STATES[s.state])),
      h('dl', {}, [['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']].map(([k, name]) => h('div', {}, h('dt', {}, t(name)), h('dd', { class: s.open[k] && k === 'critical' ? 'critical' : null }, count(s.open[k]))))),
      s.urgent.length > 0 && h('ul', {}, s.urgent.map((a) => h('li', {}, h('span', { title: t(a.title) }, t(a.title)), h('time', { datetime: a.time }, ago(a.time))))),
      s.sources.silent > 0 ? h('p', { class: 'warning' }, `${count(s.sources.silent)} ${t('servers stopped sending logs')}`) : h('p', { class: 'dim' }, `${count(s.sources.sending)} ${t('servers send logs')}, ${count(s.events_24h)} ${t('events in 24 hours')}`));
  } catch (e) { fill(box, head('critical', e.message)); }
}
load();
setInterval(load, 30000);
