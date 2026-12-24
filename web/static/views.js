import { t } from './i18n.js';
import { report } from './report.js';
import { h, svg, fill, api, ago, stamp, clock, hhmm, count, cap, severity, entity, quote, toast, LEVELS } from './lib.js';
import { activity, bars } from './charts.js';

const TECHNIQUES = {
  'T1003.001': 'LSASS memory', 'T1003.008': '/etc/shadow', T1027: 'Obfuscated files', 'T1059.001': 'PowerShell', 'T1059.004': 'Unix shell',
  'T1070.001': 'Clear Windows logs', 'T1070.002': 'Clear Linux logs', T1078: 'Valid accounts', 'T1078.003': 'Local accounts', T1110: 'Brute force',
  'T1110.001': 'Password guessing', 'T1110.003': 'Password spraying', 'T1136.001': 'Create local account', T1190: 'Exploit public app',
  'T1204.002': 'Malicious file', T1490: 'Inhibit recovery', 'T1505.003': 'Web shell', 'T1548.003': 'Sudo abuse', T1562: 'Impair defenses',
  'T1595.002': 'Vulnerability scanning', 'T1595.003': 'Wordlist scanning',
};
const technique = (k) => (TECHNIQUES[k] ? `${k}  ${TECHNIQUES[k]}` : k);
const RANGES = { '1h': 1, '6h': 6, '24h': 24, '7d': 168, '30d': 720 };
const searchLink = (q, extra = {}) => `#/search?${new URLSearchParams({ q, ...extra })}`;
const since = (range) => new Date(Date.now() - (RANGES[range] || 24) * 3600e3).toISOString();
const STATUSES = ['open', 'investigating', 'resolved', 'false_positive'];

function ranges(current, pick) {
  return h('div', { class: 'group', role: 'group', 'aria-label': t('Time range') }, Object.keys(RANGES).map((r) =>
    h('button', { class: 'btn', 'aria-pressed': String(r === current), onclick: () => pick(r) }, r)));
}

const problem = (e) => h('p', { class: 'error', role: 'alert' }, e.message);

// A view returns { el, onAlert } and is asked to refresh when live alerts arrive.
export function overview({ params, go }) {
  const range = params.get('range') || '24h';
  const body = h('div');
  const load = async () => {
    try {
      const [{ stats, from, to, system }, { alerts }] = await Promise.all([
        api(`/stats?${new URLSearchParams({ from: since(range), to: new Date().toISOString() })}`), api('/alerts?limit=6')]);
      const open = Object.fromEntries(stats.open_by_level.map((c) => [c.key, c.count]));
      fill(body, 
        h('section', { class: 'panel levels', 'aria-label': 'Unresolved alerts by severity' }, ['critical', 'high', 'medium', 'low'].map((l) =>
          h('a', { href: `#/alerts?level=${l}` }, h('strong', { class: 'num' }, count(open[l] || 0)), h('span', { class: 'dim' }, severity(l))))),
        h('section', { class: 'panel' },
          h('header', {}, h('h2', {}, t('Events')), h('span', { class: 'dim num' }, `${t('in the last')} ${range}: ${count(stats.events)}`)),
          activity(stats, from, to, (a, b) => go(searchLink('', { from: a.toISOString(), to: b.toISOString() }))),
          h('details', { class: 'table' }, h('summary', {}, t('Show as table')), h('div', {}, h('table', {},
            h('thead', {}, h('tr', {}, ['From', 'Events', 'Alerts'].map((x) => h('th', {}, t(x))))),
            h('tbody', {}, stats.buckets.map((v, i) => h('tr', {}, h('td', {}, stamp(+new Date(from) + i * (new Date(to) - new Date(from)) / stats.buckets.length)), h('td', { class: 'num' }, count(v)), h('td', { class: 'num' }, stats.alert_buckets[i])))))))),
        h('div', { class: 'cols' },
          h('section', { class: 'panel' }, h('header', {}, h('h2', {}, t('Latest alerts')), h('a', { class: 'link', href: '#/alerts' }, t('All alerts'))), alerts.length ? h('div', { class: 'list' }, alerts.map((a) => alertRow(a))) : h('p', { class: 'empty' }, t('No alerts yet.'))),
          h('section', { class: 'panel' }, h('header', {}, h('h2', {}, t('Alerts by source address'))), bars(stats.top_sources, { mono: true, href: (k) => searchLink(`src_ip:${k}`, { range }) })),
          h('section', { class: 'panel' }, h('header', {}, h('h2', {}, t('Alerts by ATT&CK technique'))), bars(stats.techniques.slice(0, 8), { name: technique }))),
        (system.failed > 0 || system.rejected > 0) && h('p', { class: 'error' }, `${count(system.failed)} events could not be stored and ${count(system.rejected)} were refused because the queue was full.`));
    } catch (e) { fill(body, problem(e)); }
  };
  load();
  return { el: [h('div', { class: 'head' }, h('h1', {}, t('Overview')), ranges(range, (r) => go(`#/overview?range=${r}`))), body], onAlert: load };
}

function alertRow(a, current) {
  return h('a', { class: 'alert', href: `#/alerts/${a.id}`, 'data-id': a.id, 'aria-current': current ? 'true' : null },
    severity(a.level, false), h('span', { class: 'title' }, t(a.title)), h('time', { datetime: a.last_seen, title: stamp(a.last_seen) }, ago(a.last_seen)),
    h('span', { class: 'sub mono' }, entity(a)), h('span', { class: 'state num' }, a.status !== 'open' ? t(cap(a.status)) : a.count > 1 ? `×${count(a.count)}` : ''));
}

export function alerts({ params, path, go, user }) {
  const id = path[1], level = params.get('level') || '', status = params.get('status') ?? 'open';
  const list = h('div', { class: 'panel list' }), detail = h('div', { class: 'panel pad detail' });
  const seen = new Set();
  let first = true;
  const link = (over) => `#/alerts${id ? '/' + id : ''}?${new URLSearchParams({ level, status, ...over })}`;
  const load = async () => {
    try {
      const { alerts: all } = await api(`/alerts?${new URLSearchParams({ level, status, limit: 200 })}`);
      fill(list, ...all.map((a) => {
        const row = alertRow(a, a.id === id);
        row.href = `#/alerts/${a.id}?${new URLSearchParams({ level, status })}`;
        if (!first && !seen.has(a.id)) row.classList.add('fresh');
        seen.add(a.id);
        return row;
      }));
      if (!all.length) list.append(h('p', { class: 'empty' }, t(status === 'open' ? t('No open alerts match.') : t('No alerts match.'))));
      first = false;
    } catch (e) { fill(list, problem(e)); }
  };
  const show = async () => {
    if (!id) { fill(detail, h('p', { class: 'empty' }, t('Select an alert to see its evidence.'))); return; }
    try {
      const { alert: a, events } = await api(`/alerts/${encodeURIComponent(id)}`);
      const note = h('textarea', { class: 'field', 'aria-label': t('Note'), placeholder: t('What did you find?'), value: a.note, maxlength: 4000 });
      const save = async (next) => {
        try {
          await api(`/alerts/${a.id}`, { method: 'PATCH', body: { status: next, note: note.value } });
          toast(t(next === a.status ? t('Note saved') : t('Status changed')), t(a.title));
          load(); show();
        } catch (e) { toast('Could not save', e.message); }
      };
      const may = user.role !== 'viewer';
      const pivot = Object.entries(a.entity || {}).map(([k, v]) => `${k}:${quote(v)}`).join(' ');
      const pad = (at, d) => new Date(+new Date(at) + d).toISOString();
      fill(detail, 
        h('div', {}, severity(a.level), h('h1', {}, t(a.title))),
        h('dl', { class: 'facts' },
          Object.entries(a.entity || {}).map(([k, v]) => [h('dt', {}, k), h('dd', { class: 'mono' }, v)]),
          h('dt', {}, t('Seen')), h('dd', {}, a.first_seen === a.last_seen ? stamp(a.last_seen) : `${stamp(a.first_seen)} to ${clock(a.last_seen)}`),
          h('dt', {}, t('Events')), h('dd', { class: 'num' }, count(a.count)),
          h('dt', {}, t('Technique')), h('dd', {}, (a.tags || []).filter((t) => /^attack\.t\d/.test(t)).map((x) => h('div', {}, technique(x.slice(7).toUpperCase())))),
          h('dt', {}, t('Rule')), h('dd', {}, h('a', { class: 'link', href: `#/rules/${a.rule_id}` }, t('View definition')))),
        h('div', {}, h('h2', {}, t('Evidence')), events.length ? h('ul', { class: 'evidence mono' }, events.map((e) => h('li', {}, h('time', { class: 'dim', title: stamp(e.time) }, clock(e.time)), h('span', { class: 'raw' }, e.message)))) : h('p', { class: 'dim' }, t('The events have passed the retention period.')),
          pivot && h('a', { class: 'link', href: searchLink(pivot, { from: pad(a.first_seen, -900e3), to: pad(a.last_seen, 900e3) }) }, t('Search 15 minutes before and after'))),
        may ? h('div', { class: 'section' }, h('h2', {}, t('Status')), h('div', { class: 'group' }, STATUSES.map((s) => h('button', { class: 'btn', 'aria-pressed': String(a.status === s), onclick: () => save(s) }, t(cap(s))))))
          : h('p', { class: 'dim' }, `${t('Status')}: ${t(cap(a.status))}`),
        may ? h('div', {}, note, h('div', { class: 'group' }, h('button', { class: 'btn', onclick: () => save(a.status) }, t('Save note')), a.updated_by && h('span', { class: 'dim' }, `${t('Last change by')} ${a.updated_by}`))) : a.note && h('p', { class: 'raw' }, a.note),
        may && muteForm(a, () => show()));
    } catch (e) { fill(detail, problem(e)); }
  };
  const select = (label, value, options, key) => h('select', { class: 'btn', 'aria-label': label, onchange: (e) => go(link({ [key]: e.target.value })) },
    options.map(([v, text]) => h('option', { value: v, selected: v === value }, text)));
  load(); show();
  return { el: [h('div', { class: 'head' }, h('h1', {}, t('Alerts')), h('div', { class: 'group' },
    select(t('Severity'), level, [['', t('Any severity')], ...LEVELS.slice(1).reverse().map((l) => [l, t(cap(l))])], 'level'),
    select(t('Status'), status, [['', t('Any status')], ...STATUSES.map((s) => [s, t(cap(s))])], 'status'))),
  h('div', { class: 'split' }, list, detail)], onAlert: load };
}

function muteForm(a, done) {
  const scope = h('select', { class: 'field' }, Object.entries(a.entity || {}).map(([k, v]) => h('option', { value: k }, `${k} = ${v}`)), h('option', { value: '' }, t('Every alert of this rule')));
  const days = h('select', { class: 'field' }, [1, 7, 30, 90].map((d) => h('option', { value: d, selected: d === 7 }, `${d} ${t(d === 1 ? 'day' : 'days')}`)));
  const reason = h('input', { class: 'field', required: true, maxlength: 500, placeholder: t('Why is this harmless?') });
  return h('details', { class: 'mute' }, h('summary', {}, t('Mute similar alerts')), h('form', { onsubmit: async (e) => {
    e.preventDefault();
    try {
      await api('/mutes', { method: 'POST', body: { alert: a.id, field: scope.value, reason: reason.value, days: Number(days.value) } });
      toast(t('Muted'), t(a.title)); done();
    } catch (x) { toast(t('Not saved'), x.message); }
  } }, h('label', { class: 'stack' }, t('Applies to'), scope), h('label', { class: 'stack' }, t('Duration'), days), h('label', { class: 'stack' }, t('Reason'), reason), h('button', { class: 'btn' }, t('Mute')),
  h('p', { class: 'dim' }, t('Events are still stored and correlations still see them.'))));
}

export function search({ params, go }) {
  const q = params.get('q') || '', range = params.get('range') || '24h', from = params.get('from'), to = params.get('to');
  const input = h('input', { class: 'field mono', type: 'search', 'aria-label': 'Search query', placeholder: 'outcome:failure src_ip:203.0.113.* -user:root', value: q, spellcheck: 'false', autofocus: true });
  const select = h('select', { class: 'btn', 'aria-label': t('Time range') }, from && h('option', { value: '', selected: true }, `${stamp(from)} to ${hhmm(to || Date.now())}`),
    Object.keys(RANGES).map((r) => h('option', { value: r, selected: !from && r === range }, `${t('Last')} ${r}`)));
  const run = (query = input.value) => go(select.value ? searchLink(query, { range: select.value }) : searchLink(query, { from, to: to || new Date().toISOString() }));
  select.addEventListener('change', () => run());
  const out = h('div', { class: 'panel' }), more = h('button', { class: 'btn', hidden: true, onclick: () => load() }, t('Load more'));
  const fixedFrom = from || since(range), fixedTo = to || new Date(Date.now() + 600e3).toISOString();
  let cursor = '';
  const load = async () => {
    try {
      const { events, next } = await api(`/events?${new URLSearchParams({ q, from: fixedFrom, to: fixedTo, cursor, limit: 100 })}`);
      if (!cursor) fill(out);
      out.append(...events.map((e) => eventRow(e, (k, v) => run(`${input.value} ${k}:${quote(v)}`.trim()))));
      if (!out.children.length) out.append(h('p', { class: 'empty' }, t('No events match. Try a longer time range or fewer terms.')));
      cursor = next; more.hidden = !next;
    } catch (e) { fill(out, problem(e)); }
  };
  load();
  const example = (q) => h('button', { class: 'link', type: 'button', onclick: () => run(q) }, q);
  return { el: [h('div', { class: 'head' }, h('h1', {}, t('Search'))),
    h('form', { class: 'query', onsubmit: (e) => { e.preventDefault(); run(); } }, input, select, h('button', { class: 'btn primary' }, t('Search'))),
    h('p', { class: 'hint group' }, t('Examples:'), example('outcome:failure -user_exists:true'), example('sc-status>=400 cs-method:POST'), example('service:sudo OR service:useradd')), out, h('p', {}, more)] };
}

function eventRow(e, add) {
  const fields = { host: e.host, product: e.source.product, service: e.source.service, category: e.source.category, ...e.fields };
  const row = h('details', { class: 'event mono' }, h('summary', {}, h('time', { class: 'dim' }, stamp(e.time)), h('span', { class: 'dim' }, e.host || '-'), h('span', { class: 'line' }, e.message)));
  row.addEventListener('toggle', () => { // build the field grid only when needed
    if (row.open && row.children.length === 1) row.append(h('div', { class: 'pairs' }, Object.entries(fields).filter(([, v]) => v !== '' && v !== undefined && v !== null).map(([k, v]) => {
      const text = Array.isArray(v) ? v.join(', ') : String(v);
      return h('button', { title: t('Add to search'), onclick: () => add(k, text) }, h('span', { class: 'dim' }, k), h('span', {}, text));
    })));
  });
  return row;
}

const DRAFT = `title: Failed logins for the backup account
id: draft
level: medium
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
`;

export function rules({ path, user, go }) {
  const box = h('div');
  const test = () => {
    const code = h('textarea', { class: 'field code', spellcheck: 'false', 'aria-label': 'Sigma rule', value: sessionStorage.getItem('draft') || DRAFT, oninput: (e) => sessionStorage.setItem('draft', e.target.value) });
    const out = h('div', { class: 'panel' }, h('p', { class: 'empty' }, t('Run the rule against stored events to see what it would have caught. No alerts are created.')));
    const run = h('button', { class: 'btn primary', onclick: async () => {
      run.disabled = true;
      try {
        const r = await api(`/rules/test?from=${since('24h')}`, { method: 'POST', body: { rule: code.value } });
        fill(out, h('header', {}, h('h2', {}, `${count(r.matched)} / ${count(r.scanned)} ${t('events match')}`), r.truncated && h('span', { class: 'dim' }, t('newest events only'))),
          h('div', { class: 'pad' }, r.samples.length ? r.samples.map((e) => eventRow(e, () => {})) : h('p', { class: 'dim' }, t('Nothing matched in the last 24 hours.'))));
      } catch (e) { fill(out, h('div', { class: 'pad' }, problem(e))); }
      run.disabled = false;
    } }, t('Test on last 24 hours'));
    return h('div', { class: 'split' }, h('div', {}, code, h('p', {}, run)), out);
  };
  (async () => {
    if (path[1] === 'test') { fill(box, test()); return; }
    try {
      const [{ rules: rs, correlations: cs }, { mutes }] = await Promise.all([api('/rules'), api('/mutes')]);
      const muted = mutes.length > 0 && h('section', { class: 'panel section' }, h('header', {}, h('h2', {}, t('Muted alerts'))), h('div', { class: 'scroll' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Rule', 'Applies to', 'Reason', 'Hidden', 'Until', ''].map((x) => h('th', {}, t(x))))),
        h('tbody', {}, mutes.map((m) => h('tr', {}, h('td', {}, t(m.rule_title)), h('td', { class: 'mono raw' }, m.field ? `${m.field} = ${m.value}` : t('Every alert of this rule')), h('td', { class: 'raw' }, m.reason, h('div', { class: 'dim' }, m.created_by)), h('td', { class: 'num' }, count(m.hits)), h('td', { class: 'dim' }, stamp(m.expires)),
          h('td', {}, user.role !== 'viewer' && h('button', { class: 'link', onclick: async () => { try { await api(`/mutes/${m.id}`, { method: 'DELETE' }); go('#/rules'); } catch (x) { toast(t('Not saved'), x.message); } } }, t('Unmute')))))))));
      const names = Object.fromEntries([...rs, ...cs].map((r) => [r.id, r.title]));
      const used = new Set(cs.flatMap((c) => c.rule_ids));
      const all = [...cs, ...rs.filter((r) => !(used.has(r.id) && ['low', 'informational'].includes(r.level)))].sort((a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) || a.title.localeCompare(b.title));
      fill(box, muted, h('div', { class: 'panel scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['Severity', 'Rule', 'Log source', 'Technique'].map((x) => h('th', {}, t(x))))),
        h('tbody', {}, all.map((r) => h('tr', { id: r.id }, h('td', {}, severity(r.level)),
          h('td', {}, h('strong', {}, t(r.title)), h('div', { class: 'dim' }, r.description), r.type && h('div', { class: 'tag' }, `${r.type}${r.type.startsWith('temporal') ? '' : ` ≥ ${r.threshold}${r.field ? ` ${r.field}` : ''}`} in ${r.timespan / 6e10}m by ${(r.group_by || []).join(', ')}: ${r.rule_ids.map((i) => t(names[i])).join(' → ')}`)),
          h('td', { class: 'tag' }, r.logsource ? Object.values(r.logsource).filter(Boolean).join(' / ') : 'correlation'),
          h('td', { class: 'tag' }, (r.tags || []).filter((t) => /^attack\.t\d/.test(t)).map((x) => h('div', {}, x.slice(7).toUpperCase())))))))));
      if (path[1]) document.getElementById(path[1])?.scrollIntoView({ block: 'center' });
    } catch (e) { fill(box, problem(e)); }
  })();
  const testing = path[1] === 'test';
  return { el: [h('div', { class: 'head' }, h('h1', {}, t(testing ? t('Test a rule') : t('Rules'))), user.role !== 'viewer' && h('button', { class: 'btn', onclick: () => go(testing ? '#/rules' : '#/rules/test') }, t(testing ? t('All rules') : t('Test a rule')))), box] };
}

export function admin({ user }) {
  const tokens = h('section', { class: 'panel section' }), users = h('section', { class: 'panel section' }), audit = h('section', { class: 'panel section' });
  const guard = (fn) => async (e) => { e?.preventDefault(); try { await fn(e); } catch (x) { toast('Not saved', x.message); } };
  const table = (heads, rows) => h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, heads.map((x) => h('th', {}, t(x))))), h('tbody', {}, rows)));

  const loadTokens = async (secret) => {
    const { tokens: ts } = await api('/tokens');
    const name = h('input', { class: 'field', placeholder: 'web-1', required: true, pattern: '[A-Za-z0-9._\\-]{1,64}' });
    fill(tokens, h('header', {}, h('h2', {}, t('Ingest tokens'))),
      secret && h('div', { class: 'secret' }, h('strong', {}, t('Copy this token now. It is not shown again.')), h('div', { class: 'group' }, h('code', { class: 'mono raw' }, secret), h('button', { class: 'btn', onclick: async (e) => { await navigator.clipboard.writeText(secret); e.target.textContent = t('Copied'); } }, t('Copy token')))),
      ts.length ? table(['Name', 'Created', 'Last sign of life', ''], ts.map((k) => h('tr', {}, h('td', {}, k.name), h('td', { class: 'dim' }, stamp(k.created)),
        h('td', { class: k.silent && !k.revoked ? '' : 'dim' }, k.heartbeat ? ago(k.heartbeat) : '–', k.silent && !k.revoked && h('strong', {}, ` · ${t('Silent')}`)), h('td', {}, k.revoked ? h('span', { class: 'dim' }, t('Revoked')) : h('button', { class: 'link', onclick: guard(async () => { if (confirm(`${t('Revoke')}: ${k.name}? ${t('Agents that use it stop sending logs.')}`)) { await api(`/tokens/${k.id}`, { method: 'DELETE' }); await loadTokens(); loadAudit(); } }) }, t('Revoke')))))) : h('p', { class: 'empty' }, t('Create a token so that a server can send logs.')),
      h('form', { class: 'pad formrow', onsubmit: guard(async () => { const r = await api('/tokens', { method: 'POST', body: { name: name.value } }); await loadTokens(r.token); loadAudit(); }) }, h('label', { class: 'stack' }, t('Server name'), name), h('button', { class: 'btn' }, t('Create token'))));
  };
  const loadUsers = async () => {
    const { users: us } = await api('/users');
    const role = (v) => h('select', { class: 'field' }, ['viewer', 'analyst', 'admin'].map((r) => h('option', { value: r, selected: r === v }, t(r === 'admin' ? 'Administrator' : cap(r)))));
    const name = h('input', { class: 'field', required: true, autocomplete: 'off' }), pw = h('input', { class: 'field', type: 'password', required: true, minlength: 12, autocomplete: 'new-password' }), newRole = role('viewer');
    const put = (u, body) => guard(async () => { try { await api(`/users/${u.id}`, { method: 'PUT', body: { role: u.role, disabled: u.disabled, password: '', ...body } }); } finally { await loadUsers(); } loadAudit(); })();
    fill(users, h('header', {}, h('h2', {}, t('Users'))), table(['Name', 'Role', 'Two-step login', 'Access'], us.map((u) => {
      const sel = role(u.role);
      sel.disabled = u.name === user.name;
      sel.setAttribute('aria-label', `Role of ${u.name}`);
      sel.addEventListener('change', () => put(u, { role: sel.value }));
      return h('tr', {}, h('td', {}, u.name), h('td', {}, sel), h('td', { class: 'dim' }, t(u.mfa ? 'On' : 'Off'), u.mfa && u.name !== user.name && [' ', h('button', { class: 'link', onclick: guard(async () => { if (confirm(`${t('Turn off two-step login for')} ${u.name}?`)) { await api(`/users/${u.id}/mfa`, { method: 'DELETE' }); await loadUsers(); loadAudit(); } }) }, t('Reset'))]), h('td', {}, u.name === user.name ? h('span', { class: 'dim' }, t('You')) : h('button', { class: 'link', onclick: () => put(u, { disabled: !u.disabled }) }, t(u.disabled ? 'Enable' : 'Disable'))));
    })), h('form', { class: 'pad formrow', onsubmit: guard(async () => { await api('/users', { method: 'POST', body: { name: name.value, password: pw.value, role: newRole.value } }); toast(t('User added'), name.value); await loadUsers(); loadAudit(); }) },
      h('label', { class: 'stack' }, t('Name'), name), h('label', { class: 'stack' }, t('Password, 12 or more characters'), pw), h('label', { class: 'stack' }, t('Role'), newRole), h('button', { class: 'btn' }, t('Add user'))));
  };
  const loadAudit = async () => {
    const a = await api('/audit?limit=100');
    fill(audit, h('header', {}, h('h2', {}, t('Audit log')), a.intact ? h('span', { class: 'dim' }, `${count(a.verified)} ${t('entries verified')}`) : null),
      !a.intact && h('div', { class: 'pad' }, h('p', { class: 'error' }, `${t('Tampering detected:')} ${a.problem}`)),
      table(['Time', 'Who', 'Action', 'Target', 'Address'], a.entries.map((e) => h('tr', { class: 'mono' }, h('td', { class: 'dim' }, stamp(e.time)), h('td', {}, e.actor), h('td', {}, e.action), h('td', { class: 'raw' }, [e.target, e.detail].filter(Boolean).join(', ')), h('td', {}, e.ip)))));
  };
  for (const [fn, el] of [[loadTokens, tokens], [loadUsers, users], [loadAudit, audit]]) fn().catch((e) => fill(el, h('div', { class: 'pad' }, problem(e))));
  return { el: [h('div', { class: 'head' }, h('h1', {}, t('Admin'))), tokens, users, audit] };
}

const STAGE_COUNT = 12;

async function download(incident, button) {
  button.disabled = true;
  const evidence = new Map();
  try {
    const queue = [...incident.alerts];
    // Four at a time, so a long incident does not flood the server.
    await Promise.all(Array.from({ length: 4 }, async () => {
      for (let a = queue.shift(); a; a = queue.shift()) evidence.set(a.id, (await api(`/alerts/${a.id}`)).events);
    }));
    const url = URL.createObjectURL(new Blob([report(incident, evidence, (at) => `${new Date(at).getFullYear()}-${stamp(at)}`)], { type: 'text/markdown' }));
    h('a', { href: url, download: `nazar-${incident.first_seen.slice(0, 10)}-${incident.id.slice(0, 8)}.md` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (e) { toast(t('Report not created'), e.message); }
  button.disabled = false;
}

export function incidents({ params, path, go }) {
  const range = params.get('range') || '24h', box = h('div');
  const opened = new Set(path[1] ? [path[1]] : []);
  let first = true;
  const names = (list) => (list.length > 3 ? `${list.slice(0, 3).join(', ')} +${list.length - 3}` : list.join(', '));
  const card = (in_) => {
    const who = in_.addresses[0] ? names(in_.addresses) : names(in_.accounts) || names(in_.hosts);
    const facts = [in_.hosts.length > 0 && who !== names(in_.hosts) && `${t('on')} ${names(in_.hosts)}`, in_.addresses[0] && in_.accounts.length > 0 && `${t('as')} ${names(in_.accounts)}`].filter(Boolean);
    const el = h('details', { class: 'panel incident', open: opened.has(in_.id) },
      h('summary', {}, severity(in_.level, false),
        h('div', {}, h('strong', { class: 'mono who' }, who), h('span', { class: 'dim' }, facts.join('  ·  '))),
        h('span', { class: 'dim num' }, `${in_.alerts.length} ${t('steps')}, ${in_.open ? `${in_.open} ${t('open')}` : t('handled')}`),
        h('time', { class: 'dim', title: stamp(in_.last_seen) }, ago(in_.last_seen)),
        h('ol', { class: 'stages' }, in_.stages.slice(0, STAGE_COUNT).map((s) => h('li', {}, t(s) === s ? cap(s) : t(s))))),
      h('ol', { class: 'story' }, in_.alerts.map((a) => h('li', {}, h('time', { class: 'mono dim' }, clock(a.first_seen)), severity(a.level, false),
        h('a', { href: `#/alerts/${a.id}?status=` }, t(a.title)), h('span', { class: 'mono dim' }, [a.entity?.user, a.entity?.host || a.host].filter(Boolean).join('@'))))),
      h('button', { class: 'btn', onclick: (e) => download(in_, e.target) }, t('Download report')));
    el.addEventListener('toggle', () => { el.open ? opened.add(in_.id) : opened.delete(in_.id); });
    return el;
  };
  const load = async () => {
    try {
      const r = await api(`/incidents?from=${since(range)}`);
      if (first && !opened.size && r.incidents[0]) opened.add(r.incidents[0].id);
      first = false;
      fill(box, r.incidents.map(card), !r.incidents.length && h('p', { class: 'panel empty' }, t('No incidents in this period.')), r.truncated && h('p', { class: 'dim' }, t('Older alerts are not included.')));
    } catch (e) { fill(box, problem(e)); }
  };
  load();
  return { el: [h('div', { class: 'head' }, h('div', {}, h('h1', {}, t('Incidents')), h('p', { class: 'dim' }, t('Related alerts, joined into one story per attacker.'))), ranges(range, (r) => go(`#/incidents?range=${r}`))), box], onAlert: load };
}

export function account({ user }) {
  const mfa = h('section', { class: 'panel section' }), pass = h('section', { class: 'panel section' });
  const secretField = (props) => h('input', { class: 'field', type: 'password', required: true, ...props });
  const codeField = () => h('input', { class: 'field mono', required: true, inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9]{6}', maxlength: 6 });
  const label = (text, el) => h('label', { class: 'stack' }, t(text), el);
  const form = (fields, button, action) => h('form', { class: 'pad formrow', onsubmit: async (e) => {
    e.preventDefault();
    try { await action(); } catch (x) { toast(t('Not saved'), x.message); }
  } }, fields, h('button', { class: 'btn primary' }, t(button)));

  const qr = (rows) => {
    let d = '';
    rows.forEach((row, y) => [...row].forEach((c, x) => { if (c === '1') d += `M${x + 4} ${y + 4}h1v1h-1z`; }));
    const n = rows.length + 8; // scanners need four empty modules on each side
    return svg('svg', { class: 'qr', viewBox: `0 0 ${n} ${n}`, role: 'img', 'aria-label': t('QR code for your authenticator app') }, svg('rect', { width: n, height: n, fill: '#fff' }), svg('path', { d, fill: '#000' }));
  };
  const setup = async () => {
    try {
      const p = await api('/me/mfa/new', { method: 'POST' });
      const pw = secretField({ autocomplete: 'current-password' }), code = codeField();
      fill(mfa, h('header', {}, h('h2', {}, t('Two-step login'))), h('div', { class: 'pad setup' }, qr(p.qr), h('div', {},
        h('p', {}, t('Scan this with an authenticator app, then enter the code it shows.')), h('p', { class: 'dim' }, t('Or type this key into the app:')), h('code', { class: 'mono raw' }, p.secret.match(/.{4}/g).join(' ')))),
      form([label('Password', pw), label('Code', code)], 'Turn on', async () => {
        await api('/me/mfa', { method: 'POST', body: { password: pw.value, secret: p.secret, code: code.value } });
        user.mfa = true; show(); toast(t('Two-step login is on'), t('Your other sessions were signed out.'));
      }));
    } catch (e) { toast(t('Not saved'), e.message); }
  };
  const show = () => {
    const pw = secretField({ autocomplete: 'current-password' }), code = codeField();
    fill(mfa, h('header', {}, h('h2', {}, t('Two-step login')), h('span', { class: 'dim' }, t(user.mfa ? 'On' : 'Off'))),
      h('p', { class: 'pad dim' }, t('A stolen password alone is then not enough to sign in. If you lose your phone, an admin can reset it.')),
      user.mfa ? form([label('Password', pw), label('Code', code)], 'Turn off', async () => {
        await api('/me/mfa', { method: 'DELETE', body: { password: pw.value, code: code.value } });
        user.mfa = false; show(); toast(t('Two-step login is off'), user.name);
      }) : h('div', { class: 'pad' }, h('button', { class: 'btn primary', onclick: setup }, t('Set up'))));
  };
  const old = secretField({ autocomplete: 'current-password' }), next = secretField({ autocomplete: 'new-password', minlength: 12 });
  fill(pass, h('header', {}, h('h2', {}, t('Password'))), form([label('Current password', old), label('New password, 12 or more characters', next)], 'Change password', async () => {
    await api('/me/password', { method: 'POST', body: { password: old.value, new: next.value } });
    old.value = next.value = ''; toast(t('Password changed'), t('Your other sessions were signed out.'));
  }));
  show();
  return { el: [h('div', { class: 'head' }, h('div', {}, h('h1', {}, t('Account')), h('p', { class: 'dim' }, `${user.name}, ${t(user.role === 'admin' ? 'Administrator' : cap(user.role))}`))), mfa, pass] };
}
