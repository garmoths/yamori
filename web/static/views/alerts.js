import { t } from '../i18n.js';
import { h, fill, api, ago, stamp, clock, span, severity, cap, count, toast, undoable, active, who, quote, searchLink, assetLink, hostOf, techniquesOf, techniqueName, LEVELS } from '../lib.js';
import { flip } from '../motion.js';
import { hot, combo, plain } from '../keys.js';
import { problem, loading, empty, page, button, iconButton, icon, exportLinks, choosePeriod, history, statusTabs, STATUS_KEYS, assignPick, assignees, avatar, tabs, pick, field, dialog, statusTag } from '../ui.js';

export function alerts({ params, path, go, user, changed }) {
  let id = path[1];
  const may = user.role !== 'viewer';
  const filters = (p) => ({ status: p.get('status') ?? 'active', level: p.get('level') || '', assignee: p.get('assignee') || '', rule: p.get('rule') || '', q: p.get('q') || '', sort: p.get('sort') || '', from: p.get('from') || '', to: p.get('to') || '' }), f = filters(params);
  const query = (over = {}) => { const all = { ...f, ...over }, p = new URLSearchParams(); for (const [k, v] of Object.entries(all)) if (v || k === 'status') p.set(k, v); return p; };
  const open = (alert, over) => go(`#/alerts${alert ? `/${alert}` : ''}?${query(over)}`);
  const list = h('div', { class: 'list', role: 'list' }, loading()), detail = h('div', { class: 'panel detail' }), bulk = h('div', { class: 'bulk board', hidden: true });
  const chosen = new Set(), seen = new Set();
  // One noisy rule must not hide the rest, so its alerts share a row until someone looks for them.
  const fold = f.status === 'active' && !f.rule && !f.q && !f.from;
  let size = f.rule ? 1000 : 200, all = [], people = [], first = true, current = null;

  const update = async (ids, body, said) => {
    const targets = ids.map((x) => all.find((a) => a.id === x) || (current?.id === x ? current : { id: x }));
    chosen.clear();
    await undoable(targets, body, said, ids.length > 1 ? `${count(ids.length)} ${t('alerts')}` : current?.id === ids[0] ? t(current.title) : '', () => { changed(); return Promise.all([load(), show()]); });
  };
  const drawBulk = () => {
    bulk.hidden = !chosen.size;
    if (chosen.size) fill(bulk, h('strong', { class: 'num' }, `${count(chosen.size)} ${t('selected')}`),
      Object.entries(STATUS_KEYS).slice(1).map(([key, s]) => h('button', { type: 'button', class: 'btn', onclick: () => update([...chosen], { status: s }, t('Status changed')) }, t(cap(s)), combo(key))),
      pick(t('Assigned to'), '', [['', t('Assign')], ...people.map((n) => [n, n])], (v) => v && update([...chosen], { assignee: v }, t('Assigned'))),
      h('button', { type: 'button', class: 'btn', onclick: () => update([...chosen], { assignee: user.name }, t('Assigned')) }, t('Assign to me'), combo('a')),
      iconButton('close', t('Clear selection'), () => { chosen.clear(); draw(); }));
  };
  const toggle = (a) => { chosen.has(a) ? chosen.delete(a) : chosen.add(a); draw(); };
  const draw = () => {
    flip(list, () => fill(list, all.map((a) => {
      if (a.similar) return h('div', { class: 'alert many', role: 'listitem', 'data-key': a.rule_id }, h('a', { href: `#/alerts?${query({ rule: a.rule_id })}` }, severity(a.level, false), h('span', { class: 'grow' }, h('strong', {}, t(a.title)), h('small', {}, `${count(a.similar)} ${t('similar alerts, show them')}`)),
        h('span', { class: 'end' }, h('time', { class: 'dim num', title: stamp(a.last_seen) }, ago(a.last_seen)), icon('chevron'))));
      const row = h('div', { class: `alert${a.id === id ? ' on' : ''}${!first && !seen.has(a.id) ? ' fresh' : ''}${active(a) ? '' : ' done'}`, role: 'listitem', 'data-key': a.id },
        may && h('label', { class: 'tick' }, h('input', { type: 'checkbox', checked: chosen.has(a.id), 'aria-label': `${t('Select alert')}: ${t(a.title)}`, onchange: () => toggle(a.id) })),
        h('a', { href: `#/alerts/${a.id}?${query()}`, 'aria-current': a.id === id ? 'true' : null }, severity(a.level, false), h('span', { class: 'grow' }, h('strong', {}, t(a.title)), h('small', { class: 'mono' }, who(a))),
          h('span', { class: 'end' }, h('time', { class: 'dim num', title: stamp(a.last_seen) }, ago(a.last_seen)), h('span', { class: 'row' }, a.count > 1 && h('small', { class: 'num dim' }, `×${count(a.count)}`), a.status !== 'open' && h('i', { class: `dot dot-${a.status}`, title: t(cap(a.status)) }), a.assignee && avatar(a.assignee)))));
      return row;
    })));
    if (may && f.rule && all.length > 1) list.prepend(h('p', { class: 'pad all' }, button(chosen.size === all.length ? t('Clear selection') : `${t('Select all')} (${count(all.length)})`, { class: 'quiet', onclick: () => { if (chosen.size === all.length) chosen.clear(); else for (const a of all) chosen.add(a.id); draw(); } })));
    if (!all.length) fill(list, empty(t('No alerts match.'), f.status === 'active' ? t('Everything has been handled.') : '', (f.level || f.assignee || f.rule || f.q || f.from) && button(t('Clear filters'), { onclick: () => open('', { level: '', assignee: '', rule: '', q: '', from: '', to: '' }) })));
    drawBulk();
  };
  const load = async () => {
    try {
      const p = query({ sort: f.sort === 'new' ? '' : 'urgent' });
      if (fold) p.set('fold', '1');
      p.set('limit', size);
      const r = await api(`/alerts?${p}`);
      all = r.alerts;
      for (const x of chosen) if (!all.some((a) => a.id === x)) chosen.delete(x);
      draw();
      for (const a of all) seen.add(a.id);
      first = false;
      if (r.truncated) list.append(h('p', { class: 'dim pad' }, size < 5000 ? button(t('Load more'), { onclick: () => { size = Math.min(size * 3, 5000); load(); } }) : t('Not all alerts are shown. Narrow the filters to see others.')));
    } catch (e) { fill(list, problem(e)); }
  };

  const comment = h('textarea', { class: 'field', rows: 2, maxlength: 4000, ...hot('c'), placeholder: t('What did you find?'), 'aria-label': t('Comment') });
  const show = async () => {
    if (!id) { fill(detail, empty(t('Select an alert to see its evidence.'), t('Press ? to see the keyboard shortcuts.'))); return; }
    try {
      const { alert: a, events, history: notes } = await api(`/alerts/${encodeURIComponent(id)}`);
      current = a;
      const around = (at, d) => new Date(+new Date(at) + d).toISOString();
      const pivot = Object.entries(a.entity || {}).map(([k, v]) => `${k}:${quote(v)}`).join(' ');
      const e = a.entity || {}, host = hostOf(a), techniques = techniquesOf(a.tags);
      fill(detail, h('header', {}, h('div', { class: 'title' }, severity(a.level), h('span', { class: 'group' }, may && button(t('Mute'), { class: 'quiet', hotkey: 'm', onclick: () => mute(a, load) }), h('a', { class: 'btn', href: `#/incidents/${a.id}`, ...hot('w') }, icon('incidents'), t('Whole incident'), combo('w')), iconButton('close', t('Close'), () => open('')))), h('h1', {}, t(a.title)),
        may ? h('div', { class: 'triage' }, statusTabs(a.status, (v) => update([a.id], { status: v }, t('Status changed'))), assignPick(people, a.assignee, user.name, (v) => update([a.id], { assignee: v }, t('Assigned')))) : statusTag(a.status)),
      h('dl', { class: 'facts pad' },
        e.src_ip && [h('dt', {}, t('Source')), h('dd', {}, h('a', { class: 'mono', href: assetLink('address', e.src_ip) }, e.src_ip))],
        e.user && [h('dt', {}, t('Account')), h('dd', {}, h('a', { class: 'mono', href: host ? assetLink('account', `${e.user}@${host}`) : searchLink(`user:${quote(e.user)}`) }, e.user))],
        host && [h('dt', {}, t('Machine')), h('dd', {}, h('a', { class: 'mono', href: assetLink('host', host) }, host))],
        Object.entries(e).filter(([k]) => !['src_ip', 'user', 'host'].includes(k)).map(([k, v]) => [k === 'threat_indicator' ? h('dt', {}, t('On threat list')) : k === 'dst_ip' ? h('dt', {}, t('Destination')) : h('dt', { class: 'mono' }, k), h('dd', { class: 'mono' }, v)]),
        h('dt', {}, t('Seen')), h('dd', { class: 'num' }, stamp(a.first_seen), a.first_seen !== a.last_seen && ` – ${clock(a.last_seen)} (${span(new Date(a.last_seen) - new Date(a.first_seen))})`),
        h('dt', {}, t('Events')), h('dd', { class: 'num' }, count(a.count)),
        techniques.length > 0 && [h('dt', {}, t('Technique')), h('dd', {}, techniques.map((x) => h('div', {}, `${x} ${techniqueName(x)}`)))],
        h('dt', {}, t('Rule')), h('dd', {}, h('a', { class: 'link', href: `#/rules/${a.rule_id}` }, t('View definition')))),
      h('section', {}, h('h2', {}, t('Evidence')), events.length ? h('ul', { class: 'evidence mono' }, events.map((x) => h('li', {}, h('time', { class: 'dim', title: stamp(x.time) }, clock(x.time)), h('span', { class: 'raw' }, x.message)))) : h('p', { class: 'dim' }, t('The events have passed the retention period.')),
        a.count > events.length && events.length > 0 && h('p', { class: 'dim' }, `${t('The first')} ${count(events.length)} / ${count(a.count)}`),
        pivot && h('a', { class: 'link', href: searchLink(pivot, { from: around(a.first_seen, -900e3), to: around(a.last_seen, 900e3) }) }, t('Search 15 minutes before and after'))),
      h('section', {}, h('h2', {}, t('Activity')), history(notes, ago, stamp), may && h('form', { class: 'say', onsubmit: (x) => { x.preventDefault(); const text = comment.value.trim(); if (text) { comment.value = ''; update([a.id], { comment: text }, t('Comment added')); } } }, comment, h('button', { class: 'btn' }, t('Comment')))));
    } catch (e) { fill(detail, h('div', { class: 'pad' }, problem(e))); }
  };

  // Only another alert was chosen: the list stays, with its place and its selection.
  const follow = (next) => {
    if (first || JSON.stringify(filters(next.params)) !== JSON.stringify(f)) return false;
    id = next.path[1]; split.classList.toggle('picked', Boolean(id));
    draw(); show();
    list.querySelector('.on')?.scrollIntoView({ block: 'nearest' });
    return true;
  };

  const onKey = (e) => {
    const list = all.filter((a) => !a.similar), at = list.findIndex((a) => a.id === id), targets = [...chosen];
    const key = plain(e.key);
    if (key === 'j' || key === 'k') { const next = list[at < 0 ? 0 : at + (key === 'j' ? 1 : -1)]; if (next) open(next.id); return true; }
    if (key === 'Escape' && (id || chosen.size)) { if (chosen.size) { chosen.clear(); draw(); } else open(''); return true; }
    if (!may) return false;
    if (key === 'x' && id) { const a = list[at]; if (a) toggle(a.id); return true; }
    if (!chosen.size) return false; // one alert has its own buttons
    if (key === 'a') update(targets, { assignee: user.name }, t('Assigned'));
    else if (STATUS_KEYS[key]) update(targets, { status: STATUS_KEYS[key] }, t('Status changed'));
    else return false;
    return true;
  };

  const find = h('input', { type: 'search', class: 'field', placeholder: t('Filter by title, address or name'), 'aria-label': t('Filter by title, address or name'), value: f.q, maxlength: 200 });
  const split = h('div', { class: `split${id ? ' picked' : ''}` }, h('div', { class: 'panel' }, list), detail);
  load();
  assignees(api).then((p) => { people = p; show(); });
  return { el: [page(t('Alerts'), null, tabs([['active', t('Active')], ['resolved', t('Resolved')], ['false_positive', t('False positive')], ['', t('All')]], f.status, (v) => open(id, { status: v }), t('Status'))),
    h('div', { class: 'filters' }, h('form', { onsubmit: (e) => { e.preventDefault(); open(id, { q: find.value.trim() }); } }, find),
      h('div', { class: 'chips', role: 'group', 'aria-label': t('Severity') }, LEVELS.slice(1).reverse().map((l) => h('button', { type: 'button', 'aria-pressed': String(f.level === l), onclick: () => open(id, { level: f.level === l ? '' : l }) }, severity(l)))),
      h('div', { class: 'chips', role: 'group', 'aria-label': t('Assigned to') }, [[user.name, t('Mine')], ['none', t('Not assigned')]].map(([v, label]) => h('button', { type: 'button', 'aria-pressed': String(f.assignee === v), onclick: () => open(id, { assignee: f.assignee === v ? '' : v }) }, label))),
      h('div', { class: 'chips' }, h('button', { type: 'button', 'aria-pressed': String(f.sort === 'new'), onclick: () => open(id, { sort: f.sort === 'new' ? '' : 'new' }) }, t('Newest first')),
        f.from ? h('button', { type: 'button', 'aria-pressed': 'true', title: t('Remove the period'), onclick: () => open(id, { from: '', to: '' }) }, `${stamp(f.from)} – ${stamp(f.to)}`, icon('close'))
          : h('button', { type: 'button', onclick: () => choosePeriod(Date.now() - 7 * 864e5, Date.now(), (from, to) => open(id, { from, to })) }, t('Period'))),
      exportLinks('/alerts/export', Object.fromEntries(query())),
      f.rule && h('div', { class: 'chips' }, h('button', { type: 'button', 'aria-pressed': 'true', onclick: () => open(id, { rule: '' }) }, t('One rule only'), icon('close')))),
    split, bulk], onAlert: load, onKey, update: follow };
}

function mute(a, done) {
  const scope = h('select', { class: 'field' }, Object.entries(a.entity || {}).map(([k, v]) => h('option', { value: k }, `${k} = ${v}`)), h('option', { value: '' }, t('Every alert of this rule')));
  const days = h('select', { class: 'field' }, [1, 7, 30, 90].map((d) => h('option', { value: d, selected: d === 7 }, `${d} ${t(d === 1 ? 'day' : 'days')}`)));
  const reason = h('input', { class: 'field', required: true, maxlength: 500 }), msg = h('div');
  const box = dialog(t('Mute similar alerts'), h('form', { class: 'form', onsubmit: async (e) => {
    e.preventDefault();
    try { await api('/mutes', { method: 'POST', body: { alert: a.id, field: scope.value, reason: reason.value, days: Number(days.value) } }); box.close(); toast(t('Muted'), t(a.title)); done(); }
    catch (x) { fill(msg, problem(x)); }
  } }, h('p', { class: 'dim' }, t('Events are still stored and correlations still see them.')), field(t('Applies to'), scope), field(t('Duration'), days), field(t('Why is this harmless?'), reason), msg, h('div', { class: 'actions' }, h('button', { class: 'btn primary' }, t('Mute')))));
}
