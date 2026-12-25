import { t } from '../i18n.js';
import { h, fill, api, ago, stamp, count, severity, toast, since, techniquesOf, techniqueName, cap, LEVELS, who } from '../lib.js';
import { problem, loading, empty, page, panel, tabs, button, icon, ask, copyButton, pick } from '../ui.js';
import { eventRow } from './search.js';
import { packBar } from './packs.js';
import { hot, combo, SEND, SAVE } from '../keys.js';

const about = (r) => t((r.description || '').replace(/\s+/g, ' '));
const newID = () => crypto.randomUUID?.() ?? Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
const TEMPLATES = {
  match: ['One event', () => `title: Failed login for the backup account
id: ${newID()}
description: The backup account is only used by scripts on the internal network.
level: medium
tags:
  - attack.credential_access
  - attack.t1110.001
logsource:
  product: linux
  service: sshd
detection:
  selection:
    outcome: failure
    user: backup
  internal:
    src_ip|cidr: 10.0.0.0/8
  condition: selection and not internal
`],
  count: ['Many events', () => `title: Many missing pages from one address
id: ${newID()}
level: medium
tags:
  - attack.reconnaissance
  - attack.t1595.003
correlation:
  type: event_count
  rules:
    - web_404   # name or id of another rule
  group-by:
    - src_ip
  timespan: 10m
  condition:
    gte: 100
  generate: true      # the other rule keeps its own alerts
`],
  order: ['One after the other', () => `title: Root login after password guessing
id: ${newID()}
level: critical
tags:
  - attack.initial_access
  - attack.t1078
correlation:
  type: temporal_ordered
  rules:
    - ssh_bruteforce
    - ssh_success
  group-by:
    - src_ip
  timespan: 1h
  generate: true
`],
};

const PAGE = 200; // community rule packs hold thousands

export function rules(ctx) { return ctx.path[1] ? editor(ctx) : list(ctx); }

function list({ params, user, go, changed }) {
  const show = params.get('show') || 'all', box = h('div', { class: 'panel' }, loading()), mutes = h('div'), noisy = h('p', { class: 'warn', role: 'status', hidden: true });
  const find = h('input', { type: 'search', class: 'field', placeholder: t('Filter by name or technique'), 'aria-label': t('Filter by name or technique'), oninput: () => { shown = PAGE; draw(); } });
  let all = [], shown = PAGE;
  const tests = { all: () => true, custom: (r) => r.custom, off: (r) => !r.enabled, quiet: (r) => r.enabled && !r.quiet && !r.hits, busy: (r) => r.hits > 0 };
  const draw = () => {
    const low = find.value.trim().toLowerCase();
    const rows = all.filter(tests[show]).filter((r) => `${r.title} ${t(r.title)} ${r.tags.join(' ')} ${r.logsource?.product || ''} ${r.logsource?.service || ''} ${r.logsource?.category || ''} ${r.pack || ''}`.toLowerCase().includes(low));
    if (show === 'busy') rows.sort((a, b) => b.hits - a.hits);
    if (!rows.length) { fill(box, empty(show === 'custom' ? t('You have not written any rules yet.') : t('No rules match.'), '', user.role === 'admin' && show === 'custom' && h('a', { class: 'btn primary', href: '#/rules/new' }, t('New rule')))); return; }
    fill(box, h('ul', { class: 'rows rules' }, rows.slice(0, shown).map((r) => h('li', { class: r.enabled && !r.problem ? null : 'done' },
      user.role === 'admin' && h('input', { type: 'checkbox', class: 'switch', role: 'switch', checked: r.enabled, disabled: Boolean(r.problem), 'aria-label': `${t('In use')}: ${t(r.title)}`, onchange: (e) => flip(r, e.target.checked) }),
      h('a', { href: `#/rules/${encodeURIComponent(r.id)}` }, severity(r.level, false), h('span', { class: 'grow' }, h('strong', {}, t(r.title)), h('small', {}, r.problem ? h('span', { class: 'error' }, r.problem) : about(r))),
        r.custom && h('span', { class: 'tag' }, t('Own rule')), r.correlation && h('span', { class: 'tag' }, t('correlation')), r.quiet && h('span', { class: 'tag', title: t('Raises no alert of its own, it only feeds correlations.') }, t('building block')),
        h('span', { class: 'mono dim tech' }, techniquesOf(r.tags).join(' ')), h('span', { class: `num hits${r.hits ? '' : ' dim'}`, title: t('Alerts in the last 30 days') }, count(r.hits)))))),
      rows.length > shown && h('p', { class: 'pad' }, button(`${t('Load more')} (${count(shown)} / ${count(rows.length)})`, { onclick: () => { shown += PAGE; draw(); } })));
    const total = all.reduce((n, r) => n + r.hits, 0), top = all.reduce((a, r) => (r.hits > a.hits ? r : a), { hits: 0 });
    noisy.hidden = !(top.enabled && top.hits > 100 && top.hits > total * 0.4);
    if (!noisy.hidden) fill(noisy, h('a', { class: 'link', href: `#/rules/${encodeURIComponent(top.id)}` }, t(top.title)), ` ${t('raises this share of all alerts:')} `, h('b', { class: 'num' }, `${Math.round(top.hits / total * 100)}%`), `. ${t('If they are false alarms, switch the rule off or make a narrower copy of it.')}`);
  };
  // dismiss closes what a noisy rule has already raised, since one by one that would take hours.
  const dismiss = async (r) => {
    const find = `/alerts?${new URLSearchParams({ rule: r.id, status: 'open', limit: 1000 })}`;
    let { alerts } = await api(find), n = 0;
    if (!alerts.length || !await ask(t('Mark its open alerts as false alarms?'), t('They stay in the archive and can be reopened.'), t('Mark'))) return;
    while (alerts.length) {
      await api('/alerts', { method: 'PATCH', body: { ids: alerts.map((a) => a.id), status: 'false_positive', comment: t('Rule is switched off') } });
      n += alerts.length;
      ({ alerts } = await api(find));
    }
    toast(t('Status changed'), `${count(n)} ${t('alerts')}`);
    changed();
  };
  const flip = async (r, on) => {
    if (!on && !await ask(`${t('Switch off')}: ${t(r.title)}`, t('Attacks that only this rule finds are then missed. Muting a single address is often the better choice.'), t('Switch off'))) { load(); return; }
    try { await api(`/rules/${encodeURIComponent(r.id)}/enabled`, { method: 'PUT', body: { enabled: on } }); toast(t(on ? 'Rule is in use' : 'Rule is switched off'), t(r.title)); if (!on) await dismiss(r); } catch (e) { toast(t('Not saved'), e.message); }
    load();
  };
  const load = async () => {
    try {
      const [r, m] = await Promise.all([api('/rules'), api('/mutes')]);
      all = r.rules.sort((a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) || t(a.title).localeCompare(t(b.title)));
      draw();
      fill(mutes, m.mutes.length > 0 && panel(t('Muted alerts'), h('span', { class: 'dim' }, t('Events are still stored and correlations still see them.')), h('div', { class: 'scroll' }, h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Rule', 'Applies to', 'Reason', 'Hidden', 'Until', ''].map((x) => h('th', {}, t(x))))),
        h('tbody', {}, m.mutes.map((x) => h('tr', {}, h('td', {}, t(x.rule_title)), h('td', { class: 'mono raw' }, x.field ? `${x.field} = ${x.value}` : t('Every alert of this rule')), h('td', { class: 'raw' }, x.reason, h('div', { class: 'dim' }, x.created_by)), h('td', { class: 'num' }, count(x.hits)), h('td', { class: 'dim num' }, stamp(x.expires)),
          h('td', {}, user.role !== 'viewer' && button(t('Unmute'), { class: 'quiet', onclick: async () => { try { await api(`/mutes/${x.id}`, { method: 'DELETE' }); } catch (e) { toast(t('Not saved'), e.message); } load(); } })))))))));
    } catch (e) { fill(box, problem(e)); }
  };
  load();
  return { el: [page(t('Rules'), t('What Yamori looks for in your logs.'), tabs([['all', t('All')], ['custom', t('Own')], ['off', t('Switched off')], ['busy', t('Most alerts')], ['quiet', t('Never fired')]], show, (v) => go(`#/rules?show=${v}`), t('Show')), user.role === 'admin' && h('a', { class: 'btn primary', href: '#/rules/new', ...hot('n') }, icon('plus'), t('New rule'), combo('n'))),
    packBar(user, load), noisy, mutes, h('div', { class: 'filters' }, find), box] };
}

// paint colours YAML line by line. The coloured copy lies under a transparent textarea.
function paint(text) {
  return text.split('\n').map((line) => {
    const m = line.match(/^(\s*(?:- )?)([\w.|\- ]+?)(:)(?=\s|$)(.*)$/), out = [];
    const value = (s) => { const c = s.match(/^((?:[^#'"]|'[^']*'|"[^"]*"|(?<!\s)#)*)(\s#.*|^#.*)?$/); return c ? [h('span', { class: /^\s*(\d+|true|false)\s*$/.test(c[1]) ? 'y-num' : 'y-val' }, c[1]), c[2] && h('span', { class: 'y-com' }, c[2])] : s; };
    if (/^\s*#/.test(line)) out.push(h('span', { class: 'y-com' }, line));
    else if (m) out.push(m[1], h('span', { class: 'y-key' }, m[2]), m[3], value(m[4]));
    else out.push(value(line));
    return h('div', {}, out, line === '' && '\u200b');
  });
}

function editor({ path, user, go }) {
  const fresh = path[1] === 'new', id = fresh ? '' : path[1];
  const box = h('div', {}, loading());
  let timer;
  const build = (text, info) => {
    const mine = fresh || info.custom, may = mine && user.role === 'admin';
    const shade = h('div', { class: 'shade', 'aria-hidden': 'true' }), verdict = h('p', { class: 'verdict', role: 'status' });
    const area = h('textarea', { spellcheck: 'false', autocapitalize: 'none', wrap: 'off', 'aria-label': t('Rule text'), value: text, readonly: !may && !fresh });
    const out = h('div', { class: 'panel result' }, empty(t('Test the rule before you use it'), t('Stored events are replayed through the rule to show what it would have caught. No alerts are created.')));
    const size = () => { fill(shade, paint(area.value)); area.style.height = 'auto'; area.style.height = `${area.scrollHeight}px`; area.style.width = 'auto'; area.style.width = `${area.scrollWidth}px`; };
    const body = () => ({ rule: area.value, id });
    const check = async () => { // compiles only: the period is one second long
      if (user.role === 'viewer' || !mine) return;
      const at = Date.now();
      try { await api(`/rules/test?from=${new Date(at - 1000).toISOString()}&to=${new Date(at).toISOString()}`, { method: 'POST', body: body() }); verdict.className = 'verdict ok'; fill(verdict, icon('check'), t('The rule is valid')); }
      catch (e) { verdict.className = 'verdict bad'; fill(verdict, icon('close'), e.message); }
    };
    area.addEventListener('input', () => { size(); if (fresh) sessionStorage.setItem('draft', area.value); clearTimeout(timer); timer = setTimeout(check, 500); });
    let escaped = false; // Escape, then Tab leaves the editor for people who use the keyboard
    area.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { escaped = true; return; }
      if (e.key === 'Tab' && !escaped && !e.shiftKey && !area.readOnly) { e.preventDefault(); area.setRangeText('  ', area.selectionStart, area.selectionEnd, 'end'); area.dispatchEvent(new Event('input')); }
      escaped = false;
    });
    let range = '24h';
    const run = button(t('Test'), { 'data-send': true, keys: SEND, onclick: async () => {
      run.disabled = true; fill(out, loading());
      try {
        const r = await api(`/rules/test?from=${since(range)}`, { method: 'POST', body: body() });
        fill(out, h('header', {}, h('h2', {}, r.correlation ? `${count(r.matched)} ${t('alerts would have been raised')}` : `${count(r.matched)} ${t('events match')}`), h('span', { class: 'dim num' }, `${count(r.scanned)} ${t('checked')}${r.truncated ? `, ${t('newest events only')}` : ''}`)),
          r.correlation ? h('ul', { class: 'rows' }, r.alerts.map((a) => h('li', {}, h('div', { class: 'item' }, severity(a.level, false), h('span', { class: 'grow' }, h('strong', { class: 'mono' }, Object.entries(a.entity).map(([k, v]) => `${k}=${v}`).join('  ')), h('small', {}, `${count(a.count)} ${t('events')}`)), h('time', { class: 'dim num' }, stamp(a.last_seen)))))) : h('div', { class: 'events' }, r.samples.map((e) => eventRow(e))),
          !r.matched && h('p', { class: 'dim pad' }, t('Nothing in this period would have matched.')), r.matched > 200 && !r.correlation && h('p', { class: 'warn pad' }, t('This rule matches very often. Consider a narrower condition or a correlation that counts.')));
      } catch (e) { fill(out, h('div', { class: 'pad' }, problem(e))); }
      run.disabled = false;
    } }, 'play');
    const save = button(t(fresh ? 'Create rule' : 'Save'), { class: 'primary', 'data-save': true, keys: SAVE, onclick: async () => {
      try { const r = await api('/rules', { method: 'POST', body: body() }); if (fresh) sessionStorage.removeItem('draft'); toast(t('Rule is in use'), ''); go(`#/rules/${encodeURIComponent(r.id)}`); } catch (e) { verdict.className = 'verdict bad'; fill(verdict, icon('close'), e.message); }
    } });
    const remove = async () => {
      if (!await ask(t('Delete this rule?'), t('Alerts it has raised stay. The rule text is gone.'), t('Delete'))) return;
      try { await api(`/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }); go('#/rules'); } catch (e) { toast(t('Not deleted'), e.message); }
    };
    const copy = () => { sessionStorage.setItem('draft', area.value.replace(/^id:.*$/m, `id: ${newID()}`).replace(/^name:.*\n/m, '').replace(/^title: (.*)$/m, `title: $1 (${t('own copy')})`)); go('#/rules/new'); };
    const template = h('div', { class: 'chips' }, h('span', { class: 'dim' }, t('Start from:')), Object.values(TEMPLATES).map(([name, make]) => h('button', { type: 'button', onclick: () => { area.value = make(); area.dispatchEvent(new Event('input')); } }, t(name))));
    fill(box, h('header', { class: 'head case' }, h('div', {}, h('a', { class: 'link crumb', href: '#/rules' }, icon('back'), t('Rules')), h('div', { class: 'title' }, info.level && severity(info.level), h('h1', {}, fresh ? t('New rule') : t(info.title))), info.description && h('p', { class: 'dim' }, about(info))),
      h('div', { class: 'group' }, !fresh && h('a', { class: 'btn', href: `#/alerts?status=&rule=${encodeURIComponent(id)}` }, icon('alerts'), `${count(info.hits || 0)} ${t('alerts')}`), !fresh && user.role === 'admin' && button(t('Copy as own rule'), { onclick: copy }, 'copy'), !fresh && may && button(t('Delete'), { class: 'quiet', onclick: remove }), may && save)),
    h('div', { class: 'case-grid even' }, h('div', {}, fresh && template, h('div', { class: 'panel' }, h('header', {}, h('h2', {}, t('Rule text')), info.updated_by ? h('span', { class: 'dim' }, `${info.updated_by}, ${ago(info.updated)}`) : !fresh && !mine ? h('span', { class: 'dim' }, info.pack ? `${t('From an added rule pack, read only:')} ${info.pack}` : t('Shipped with Yamori, read only')) : copyButton(area.value)), h('div', { class: 'editor mono' }, h('div', { class: 'paper' }, shade, area)), verdict)),
      h('div', {}, user.role !== 'viewer' && h('div', { class: 'group testbar' }, pick(t('Time range'), range, ['1h', '24h', '7d', '30d'].map((r) => [r, `${t('Last')} ${t(`range ${r}`).replace('range ', '')}`]), (v) => { range = v; }), run), out)));
    size(); check();
    requestAnimationFrame(size);
  };
  (async () => {
    try {
      if (fresh) { build(sessionStorage.getItem('draft') || TEMPLATES.match[1](), { custom: true }); return; }
      const [text, { rules: all }] = await Promise.all([api(`/rules/${encodeURIComponent(id)}`), api('/rules')]);
      build(text.text, { ...all.find((r) => r.id === id), ...text });
    } catch (e) { fill(box, problem(e), h('p', {}, h('a', { class: 'link', href: '#/rules' }, t('All rules')))); }
  })();
  return { el: [box], close: () => clearTimeout(timer) };
}

const TACTICS = ['reconnaissance', 'initial_access', 'execution', 'persistence', 'privilege_escalation', 'defense_evasion', 'credential_access', 'discovery', 'lateral_movement', 'collection', 'command_and_control', 'exfiltration', 'impact'];

// coverage shows which ATT&CK tactics the active rules look at, and where nothing does.
export function coverage() {
  const box = h('div', {}, loading());
  (async () => {
    try {
      const { rules: all } = await api('/rules');
      const grid = new Map(TACTICS.map((x) => [x, new Map()]));
      const many = all.length > 500; // sub-techniques would make the columns endless
      for (const r of all.filter((x) => x.enabled && !x.problem)) {
        for (const tactic of TACTICS.filter((x) => r.tags.includes(`attack.${x}`) || r.tags.includes(`attack.${x.replaceAll('_', '-')}`))) {
          const cells = grid.get(tactic), ids = [...new Set(techniquesOf(r.tags).map((id) => (many ? id.split('.')[0] : id)))];
          for (const id of ids.length ? ids : ['–']) { const c = cells.get(id) || { rules: [], hits: 0 }; c.rules.push(r); c.hits += r.hits; cells.set(id, c); }
        }
      }
      const covered = TACTICS.filter((x) => grid.get(x).size).length, techniques = new Set([...grid.values()].flatMap((m) => [...m.keys()])).size;
      const top = Math.max(1, ...[...grid.values()].flatMap((m) => [...m.values()].map((c) => c.hits)));
      const shade = (n) => (n ? 1 + Math.min(3, Math.floor(Math.log(n) / Math.log(top + 1) * 4)) : 0);
      fill(box, h('p', { class: 'lede' }, h('b', { class: 'num' }, `${covered} / ${TACTICS.length}`), ` ${t('attack stages have at least one rule. Techniques covered:')} `, h('b', { class: 'num' }, techniques)),
        h('div', { class: 'matrix-scroll', tabindex: 0, role: 'region', 'aria-label': t('Coverage') }, h('div', { class: 'matrix' }, TACTICS.map((x) => {
          const cells = [...grid.get(x)].sort((a, b) => a[0].localeCompare(b[0]));
          return h('section', { class: cells.length ? null : 'gap' }, h('h2', {}, t(x) === x ? cap(x) : t(x)), cells.length ? cells.map(([id, c]) => h('a', { class: `cell heat-${shade(c.hits)}`, href: c.rules.length === 1 ? `#/rules/${encodeURIComponent(c.rules[0].id)}` : '#/rules', title: c.rules.map((r) => t(r.title)).join('\n') },
            h('span', { class: 'mono' }, id), h('strong', {}, techniqueName(id)), h('small', { class: 'num' }, `${c.rules.length} ${t(c.rules.length === 1 ? 'rule' : 'rules')}, ${count(c.hits)} ${t('alerts')}`))) : h('p', {}, t('No rule looks here.')));
        }))),
        h('div', { class: 'legend' }, h('span', {}, t('Alerts in the last 30 days:')), [[0, t('none')], [1, t('few')], [2, ''], [3, ''], [4, t('many')]].map(([n, label]) => h('span', {}, h('i', { class: `heat-${n}` }), label))));
    } catch (e) { fill(box, problem(e)); }
  })();
  return { el: [page(t('Coverage'), t('Which steps of an attack your rules can see, by MITRE ATT&CK.')), box] };
}
