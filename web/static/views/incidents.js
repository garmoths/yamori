import { t } from '../i18n.js';
import { h, fill, api, ago, stamp, clock, span, severity, cap, count, toast, worst, active, hostOf, who, assetLink, since, LEVELS } from '../lib.js';
import { ranges, problem, loading, empty, page, panel, button, iconButton, icon, history, statusPick, assignPick, assignees, avatar } from '../ui.js';
import { waterfall, graph } from '../charts.js';
import { report, advice } from '../report.js';

export const needsWork = (i) => i.alerts.some(active);
const common = (values) => (values.every((v) => v === values[0]) ? values[0] : '*');
const names = (list, n = 2) => (list.length > n ? `${list.slice(0, n).join(', ')} +${list.length - n}` : list.join(', '));

// The worst step says best what an incident is about; between equals, the latest one does.
export const headline = (i) => t([...i.alerts].sort((a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) || new Date(b.first_seen) - new Date(a.first_seen))[0].title);
export const subtitle = (i) => [names(i.addresses) || names(i.accounts), names(i.hosts)].filter(Boolean).join(' → ');
const stageName = (s) => (t(s) === s ? cap(s) : t(s));

async function download(incident) {
  const evidence = new Map(), queue = [...incident.alerts];
  try {
    // Four at a time, so a long incident does not flood the server.
    await Promise.all(Array.from({ length: 4 }, async () => {
      for (let a = queue.shift(); a; a = queue.shift()) evidence.set(a.id, (await api(`/alerts/${a.id}`)).events);
    }));
    const { history: notes } = await api(`/incidents/${incident.id}`);
    const url = URL.createObjectURL(new Blob([report(incident, evidence, (at) => `${new Date(at).getFullYear()}-${stamp(at)}`, notes)], { type: 'text/markdown' }));
    h('a', { href: url, download: `nazar-${incident.first_seen.slice(0, 10)}-${incident.id.slice(0, 8)}.md` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (e) { toast(t('Report not created'), e.message); }
}

// Many small incidents that one rule causes share a row, so that they do not hide the others.
const FOLD = 4, unfolded = new Set();
function bundle(list) {
  const kind = (i) => (new Set(i.alerts.map((a) => a.rule_id)).size === 1 ? i.alerts[0].rule_id : ''), many = Map.groupBy(list, kind);
  many.delete('');
  return [...list].sort(urgency).flatMap((i) => {
    const same = many.get(kind(i));
    if (!same || same.length < FOLD) return [i];
    if (same.shown) return unfolded.has(kind(i)) ? [i] : [];
    same.shown = true;
    return unfolded.has(kind(i)) ? [{ rule: kind(i), like: i, n: same.length }, i] : [{ rule: kind(i), like: i, n: same.length }];
  });
}
export const urgency = (a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) || new Date(b.last_seen) - new Date(a.last_seen);

export function incidents(ctx) { return ctx.path[1] ? one(ctx) : list(ctx); }

function list({ params, go }) {
  const range = params.get('range') || '24h', box = h('div', {}, loading());
  const folded = new Set(JSON.parse(sessionStorage.getItem('folded') || '["done"]'));
  const groups = [
    ['open', 'New', (i) => i.alerts.some((a) => a.status === 'open')], ['investigating', 'Investigating', needsWork], ['done', 'Handled', () => true]];
  const PAGE = 200, shown = {};
  const load = async () => {
    try {
      const r = await api(`/incidents?from=${since(range)}`);
      const rest = [...r.incidents], sorted = groups.map(([id, name, test]) => [id, name, rest.filter(test).map((i) => { rest.splice(rest.indexOf(i), 1); return i; })]);
      if (!r.incidents.length) { fill(box, h('div', { class: 'panel' }, empty(t('No incidents in this period.'), t('Alerts that belong together appear here as one incident.')))); return; }
      fill(box, sorted.filter(([, , xs]) => xs.length).map(([id, name, xs]) => {
        const rows = bundle(xs), el = h('details', { class: 'panel fold', open: !folded.has(id) }, h('summary', {}, icon('chevron'), h('i', { class: `dot dot-${id}` }), t(name), h('span', { class: 'num dim' }, count(xs.length))),
          h('ul', { class: 'incidents' }, rows.slice(0, shown[id] || PAGE).map((i) => i.rule ? h('li', {}, h('button', { class: 'many', type: 'button', 'aria-expanded': String(unfolded.has(i.rule)), onclick: () => { unfolded.has(i.rule) ? unfolded.delete(i.rule) : unfolded.add(i.rule); load(); } }, severity(i.like.level, false),
            h('span', { class: 'grow' }, h('strong', {}, headline(i.like)), h('small', {}, `${count(i.n)} ${t('similar incidents of one alert type')}`)), h('time', { class: 'dim num' }, ago(i.like.last_seen)), icon('chevron'))) : h('li', {}, h('a', { href: `#/incidents/${i.id}` }, severity(i.level, false),
            h('span', { class: 'grow' }, h('strong', {}, headline(i)), h('small', { class: 'mono' }, subtitle(i))),
            h('span', { class: 'path', title: i.stages.map(stageName).join(' → ') }, r.stages.map((s) => h('i', { class: i.stages.includes(s) ? 'on' : null })), h('span', { class: 'sr' }, i.stages.map(stageName).join(', '))),
            h('span', { class: 'dim num steps' }, `${count(i.alerts.length)} ${t(i.alerts.length === 1 ? 'alert' : 'alerts')}`), avatar(common(i.alerts.map((a) => a.assignee)) === '*' ? '' : i.alerts[0].assignee),
            h('time', { class: 'dim num', title: stamp(i.last_seen) }, ago(i.last_seen)))))),
          rows.length > (shown[id] || PAGE) && h('p', { class: 'pad' }, button(`${t('Load more')} (${count(shown[id] || PAGE)} / ${count(rows.length)})`, { onclick: () => { shown[id] = (shown[id] || PAGE) + PAGE; load(); } })));
        el.addEventListener('toggle', () => { el.open ? folded.delete(id) : folded.add(id); sessionStorage.setItem('folded', JSON.stringify([...folded])); });
        return el;
      }), r.truncated && h('p', { class: 'dim' }, t('Older alerts are not included.')));
    } catch (e) { fill(box, problem(e)); }
  };
  load();
  return { el: [page(t('Incidents'), t('Alerts that belong together, joined into one story per attacker.'), ranges(range, (r) => go(`#/incidents?range=${r}`))), box], onAlert: load };
}

// network turns alerts into the columns and edges of the attack graph.
function network(alerts) {
  const cols = { address: new Map(), account: new Map(), host: new Map() }, edges = new Map();
  const LIMIT = 7;
  const node = (kind, name, step) => {
    const c = cols[kind], id = `${kind}:${name}`;
    if (c.has(id)) return id;
    if (c.size >= LIMIT) { // the rest shares one node
      const more = `${kind}:+`, x = c.get(more) || { id: more, label: '', more: true, first: step, names: new Set() };
      x.names.add(name); x.label = `+${x.names.size} ${t('more')}`; c.set(more, x);
      return more;
    }
    c.set(id, { id, label: name, first: step });
    return id;
  };
  alerts.forEach((a, step) => {
    const { src_ip: ip, user } = a.entity || {}, host = hostOf(a);
    const chain = [ip && node('address', ip, step), user && node('account', host ? `${user}@${host}` : user, step), host && node('host', host, step)].filter(Boolean);
    for (let i = 1; i < chain.length; i++) {
      const key = `${chain[i - 1]}\n${chain[i]}`, e = edges.get(key) || { from: chain[i - 1], to: chain[i], level: a.level, first: step, steps: [], titles: new Set(), active: false };
      e.level = worst([e.level, a.level]); e.steps.push(step); e.active ||= active(a); e.titles.add(t(a.title)); e.title = [...e.titles].join('\n');
      edges.set(key, e);
    }
  });
  return [[['address', 'Source'], ['account', 'Account'], ['host', 'Machine']].map(([kind, name]) => ({ kind, name: t(name), nodes: [...cols[kind].values()] })), [...edges.values()]];
}

// involved names the first target and counts the others, so that a grouped step does not hide them.
function involved(as) {
  const names = [...new Set(as.map(who))];
  return names.length > 1 ? `${names[0]} +${names.length - 1}` : names[0];
}

function one({ path, user, changed }) {
  const box = h('div', {}, loading()), comment = h('textarea', { class: 'field', rows: 3, maxlength: 4000, placeholder: t('What did you find?'), 'aria-label': t('Comment') });
  let step = null, playing = null;
  const stop = () => { clearInterval(playing); playing = null; };
  const load = async () => {
    try {
      const [{ incident: i, history: notes, stages }, people] = await Promise.all([api(`/incidents/${encodeURIComponent(path[1])}`), assignees(api)]);
      const n = i.alerts.length, may = user.role !== 'viewer', ids = i.alerts.map((a) => a.id);
      if (step === null || step > n) step = n;
      const update = async (body, said) => {
        try { for (let from = 0; from < n; from += 1000) await api('/alerts', { method: 'PATCH', body: { ids: ids.slice(from, from + 1000), ...body } }); toast(said, headline(i)); changed(); } catch (e) { toast(t('Not saved'), e.message); }
        load();
      };
      const status = common(i.alerts.map((a) => a.status)), assignee = common(i.alerts.map((a) => a.assignee));

      // One row per rule keeps a long attack readable; the marks still show every alert.
      const byRule = new Map();
      for (const a of i.alerts) byRule.has(a.rule_id) ? byRule.get(a.rule_id).push(a) : byRule.set(a.rule_id, [a]);
      const pad = Math.max(1000, (new Date(i.last_seen) - new Date(i.first_seen)) * .02);
      const steps = waterfall([...byRule.values()].map((as) => ({
        label: h('a', { href: `#/alerts/${as[0].id}?status=` }, severity(worst(as.map((a) => a.level)), false), h('span', {}, h('strong', {}, t(as[0].title), as.length > 1 && h('span', { class: 'dim num' }, ` ×${as.length}`)), h('small', { class: 'mono' }, involved(as)))),
        marks: as.map((a) => ({ from: a.first_seen, to: a.last_seen, level: a.level, href: `#/alerts/${a.id}?status=`, title: `${stamp(a.first_seen)} ${t(a.title)}\n${who(a)}` })),
      })), new Date(new Date(i.first_seen) - pad), new Date(+new Date(i.last_seen) + pad), { heading: t('Steps') });
      const net = graph(...network(i.alerts), (kind, name) => assetLink(kind, name));

      const now = h('span', { class: 'now' }), play = iconButton('play', t('Play the attack'), () => {
        if (playing) { stop(); show(); return; }
        if (step >= n) step = 0;
        playing = setInterval(() => { step++; if (step >= n) stop(); show(); }, Math.max(120, Math.min(900, 9000 / n)));
        show();
      });
      const slider = h('input', { type: 'range', min: 0, max: n, value: step, 'aria-label': t('Step'), oninput: (e) => { stop(); step = Number(e.target.value); show(); } });
      const show = () => {
        slider.value = step; slider.style.setProperty('--done', `${step / n * 100}%`);
        const a = i.alerts[step - 1];
        fill(now, a ? [h('b', { class: 'num' }, `${step} / ${n}`), ' ', h('time', { class: 'num dim' }, clock(a.first_seen)), ' ', t(a.title)] : t('Before the attack'));
        fill(play, icon(playing ? 'pause' : 'play'));
        net.step(step >= n && !playing ? Infinity : step);
        steps.head(step >= n && !playing ? null : a ? +new Date(a.first_seen) : +new Date(i.first_seen) - pad);
      };

      const todo = advice(i.stages);
      const fact = (kind, title, list) => list.length > 0 && [h('dt', {}, title), h('dd', {}, list.slice(0, 8).map((x) => h('a', { class: 'mono', href: assetLink(kind, x) }, x)), list.length > 8 && h('span', { class: 'dim' }, `+${list.length - 8} ${t('more')}`))];
      fill(box,
        h('header', { class: 'head case' }, h('div', {}, h('a', { class: 'link crumb', href: '#/incidents' }, icon('back'), t('Incidents')), h('div', { class: 'title' }, severity(i.level), h('h1', {}, headline(i))), h('p', { class: 'dim mono' }, subtitle(i))),
          h('div', { class: 'group' }, may && [assignPick(people, assignee, user.name, (v) => update({ assignee: v }, t('Assigned'))), statusPick(status, (v) => update({ status: v }, t('Status changed')))], button(t('Report'), { onclick: () => download(i) }, 'download'))),
        h('ol', { class: 'chain', 'aria-label': t('Stages of the attack') }, stages.map((s, k) => h('li', { class: i.stages.includes(s) ? 'on' : null, style: { '--n': k } }, h('span', {}, stageName(s))))),
        h('div', { class: 'case-grid' },
          h('div', {}, panel(t('How it happened'), h('span', { class: 'dim num' }, `${stamp(i.first_seen)}, ${t('lasted')} ${span(new Date(i.last_seen) - new Date(i.first_seen))}`),
            net, h('div', { class: 'player' }, play, slider, now), steps),
          panel(t('Activity'), null, h('div', { class: 'pad' }, history(notes, ago, stamp), may && h('form', { class: 'say', onsubmit: async (e) => { e.preventDefault(); const text = comment.value.trim(); if (text) { comment.value = ''; await update({ comment: text }, t('Comment added')); } } }, comment, h('button', { class: 'btn primary' }, t('Comment')))))),
          h('div', {}, todo.length > 0 && panel(t('What to do'), null, h('ol', { class: 'todo' }, todo.map((x) => h('li', {}, x)))),
            panel(t('Involved'), null, h('dl', { class: 'facts pad' }, fact('address', t('Source'), i.addresses), fact('account', t('Accounts'), [...new Set(i.alerts.filter((a) => a.entity?.user && hostOf(a)).map((a) => `${a.entity.user}@${hostOf(a)}`))]), fact('host', t('Machines'), i.hosts))))));
      show();
    } catch (e) { fill(box, problem(e), h('p', {}, h('a', { class: 'link', href: '#/incidents' }, t('All incidents')))); }
  };
  load();
  return { el: [box], onAlert: () => { if (!playing) load(); }, close: stop };
}
