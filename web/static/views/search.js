import { t } from '../i18n.js';
import { h, fill, api, stamp, hhmm, count, quote, searchLink, since, toast } from '../lib.js';
import { problem, loading, empty, page, button, icon, iconButton, exportLinks, choosePeriod, ranges, dialog, field, ask } from '../ui.js';
import { activity } from '../charts.js';
import { combo } from '../keys.js';

const FIELDS = { host: 'Machine', product: 'System', service: 'Service', user: 'Account', src_ip: 'Source', outcome: 'Outcome' };

export function search({ params, go, user }) {
  const q = params.get('q') || '', range = params.get('range') || '24h', from = params.get('from'), to = params.get('to');
  const input = h('input', { class: 'field mono', type: 'search', 'aria-label': t('Search query'), placeholder: 'outcome:failure src_ip:203.0.113.* -user:root', value: q, spellcheck: 'false', autocapitalize: 'none', maxlength: 2000, autofocus: matchMedia('(min-width: 900px)').matches });
  const time = from ? { from, to: to || new Date().toISOString() } : { range };
  const run = (text = input.value, over = time) => go(searchLink(text.trim(), over));
  const add = (k, v, not) => run(`${input.value} ${not ? '-' : ''}${k}:${quote(v)}`);
  const a = from || since(range), b = to || new Date(Date.now() + 600e3).toISOString();
  const chart = h('div', { class: 'pad' }, loading()), facets = h('aside', { class: 'facets' }), out = h('div', { class: 'events' }), total = h('strong', { class: 'num' });
  const more = button(t('Load more'), { hidden: true, onclick: () => load() });
  let cursor = '';
  const load = async () => {
    try {
      const { events, next } = await api(`/events?${new URLSearchParams({ q, from: a, to: b, cursor, limit: 100 })}`);
      if (!cursor) fill(out);
      out.append(...events.map((e) => eventRow(e, add)));
      if (!out.children.length) out.append(empty(t('No events match.'), t('Try a longer time range or fewer terms.')));
      cursor = next; more.hidden = !next;
    } catch (e) { fill(out, h('div', { class: 'pad' }, problem(e))); }
  };
  const summarize = async () => {
    try {
      const { summary: s, from: x, to: y } = await api(`/events/summary?${new URLSearchParams({ q, from: a, to: b })}`);
      fill(total, `${count(s.total)}${s.since ? '+' : ''} ${t('events')}`, s.since && h('small', { class: 'dim' }, ` ${t('Counted back to')} ${stamp(s.since)}`));
      fill(chart, activity({ buckets: s.buckets, from: x, to: y, height: 74, open: (m, n) => run(input.value, { from: m.toISOString(), to: n.toISOString() }) }));
      fill(facets, s.facets.map((f) => h('section', {}, h('h2', {}, t(FIELDS[f.field])), h('ul', {}, f.values.map((v) => h('li', {}, h('button', { type: 'button', title: `${f.field}: ${v.key}`, onclick: () => add(f.field, v.key) }, h('span', { class: 'mono' }, v.key), h('span', { class: 'num dim' }, count(v.count)), h('i', { style: { width: `${v.count / f.values[0].count * 100}%` } })), iconButton('close', `${t('Exclude')} ${v.key}`, () => add(f.field, v.key, true)))))),
      ), s.total > s.sampled && h('p', { class: 'hint' }, `${t('Counted on the newest')} ${count(s.sampled)}`));
    } catch (e) { fill(chart, problem(e)); }
  };
  const saved = h('div', { class: 'chips' });
  const listSaved = async () => {
    const { searches } = await api('/searches').catch(() => ({ searches: [] }));
    fill(saved, searches.length ? searches.map((s) => h('span', { class: 'chip2' }, h('button', { type: 'button', 'aria-pressed': String(s.query === q), title: s.query, onclick: () => run(s.query) }, icon('save'), s.name), user.role !== 'viewer' && s.query === q && iconButton('close', `${t('Delete')}: ${s.name}`, async () => {
      if (!await ask(`${t('Delete')}: ${s.name}`, t('The saved search disappears for everyone.'), t('Delete'))) return;
      try { await api(`/searches/${s.id}`, { method: 'DELETE' }); } catch (e) { toast(t('Not saved'), e.message); }
      listSaved();
    }))) : [h('span', { class: 'dim' }, t('Examples:')), ['outcome:failure -user_exists:true', 'sc-status>=400 cs-method:POST', 'service:sudo OR service:useradd'].map((x) => h('button', { type: 'button', class: 'mono', onclick: () => run(x) }, x))]);
  };
  const save = () => {
    const name = h('input', { class: 'field', required: true, maxlength: 80 }), msg = h('div');
    const box = dialog(t('Save this search'), h('form', { class: 'form', onsubmit: async (e) => {
      e.preventDefault();
      try { await api('/searches', { method: 'POST', body: { name: name.value, query: input.value } }); box.close(); listSaved(); } catch (x) { fill(msg, problem(x)); }
    } }, field(t('Name'), name), h('p', { class: 'mono raw dim' }, input.value), msg, h('div', { class: 'actions' }, h('button', { class: 'btn primary' }, t('Save')))));
  };
  const period = () => choosePeriod(a, to || Date.now(), (x, y) => run(input.value, { from: x, to: y }));
  load(); summarize(); listSaved();
  return { el: [page(t('Events'), null, from && button(`${stamp(from)} – ${hhmm(to || Date.now())}`, { 'aria-pressed': 'true', title: t('Remove the period'), onclick: () => run(input.value, { range }) }, 'close'), button(t('Period'), { title: t('Choose a period'), onclick: period }), ranges(from ? '' : range, (r) => run(input.value, { range: r }))),
    h('form', { class: 'query', onsubmit: (e) => { e.preventDefault(); run(); } }, icon('search'), input, combo('/'), user.role !== 'viewer' && q && iconButton('save', t('Save this search'), save), h('button', { class: 'btn primary' }, t('Find'))), saved,
    h('div', { class: 'explore' }, facets, h('div', { class: 'panel' }, h('header', {}, total, h('span', { class: 'dim' }, t('Drag over the chart to zoom in')), exportLinks('/events/export', { q, from: a, to: b })), chart, out, h('p', { class: 'pad' }, more)))] };
}

export function eventRow(e, add) {
  const fields = { host: e.host, product: e.source.product, service: e.source.service, category: e.source.category, ...e.fields };
  const row = h('details', { class: 'event mono' }, h('summary', {}, h('time', { class: 'dim' }, stamp(e.time)), h('span', { class: 'dim cut' }, e.host || '–'), h('span', { class: 'dim cut svc' }, e.source.service || e.source.category || e.source.product), h('span', { class: 'line' }, e.message)));
  row.addEventListener('toggle', () => { // build the field grid only when needed
    if (!row.open || row.children.length > 1) return;
    row.append(h('div', { class: 'event-body' }, h('p', { class: 'raw' }, e.message), h('div', { class: 'pairs' }, Object.entries(fields).filter(([, v]) => v !== '' && v !== undefined && v !== null).map(([k, v]) => {
      const text = Array.isArray(v) ? v.join(', ') : String(v);
      return h(add ? 'button' : 'div', { type: add ? 'button' : null, title: add ? t('Add to search') : null, onclick: add && (() => add(k, text)) }, h('span', { class: 'dim' }, k), h('span', {}, text));
    }))));
  });
  return row;
}
