import { h, fill, api, ago, stamp, clock, hhmm, count, cap, severity, entity, quote, toast, LEVELS } from './lib.js';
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
  return h('div', { class: 'group', role: 'group', 'aria-label': 'Time range' }, Object.keys(RANGES).map((r) =>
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
          h('header', {}, h('h2', {}, 'Events'), h('span', { class: 'dim num' }, `${count(stats.events)} in the last ${range}`)),
          activity(stats, from, to, (a, b) => go(searchLink('', { from: a.toISOString(), to: b.toISOString() }))),
          h('details', { class: 'table' }, h('summary', {}, 'Show as table'), h('div', {}, h('table', {},
            h('thead', {}, h('tr', {}, ['From', 'Events', 'Alerts'].map((t) => h('th', {}, t)))),
            h('tbody', {}, stats.buckets.map((v, i) => h('tr', {}, h('td', {}, stamp(+new Date(from) + i * (new Date(to) - new Date(from)) / stats.buckets.length)), h('td', { class: 'num' }, count(v)), h('td', { class: 'num' }, stats.alert_buckets[i])))))))),
        h('div', { class: 'cols' },
          h('section', { class: 'panel' }, h('header', {}, h('h2', {}, 'Latest alerts'), h('a', { class: 'link', href: '#/alerts' }, 'All alerts')), alerts.length ? h('div', { class: 'list' }, alerts.map((a) => alertRow(a))) : h('p', { class: 'empty' }, 'No alerts yet.')),
          h('section', { class: 'panel' }, h('header', {}, h('h2', {}, 'Alerts by source address')), bars(stats.top_sources, { mono: true, href: (k) => searchLink(`src_ip:${k}`, { range }) })),
          h('section', { class: 'panel' }, h('header', {}, h('h2', {}, 'Alerts by ATT&CK technique')), bars(stats.techniques.slice(0, 8), { name: technique }))),
        (system.failed > 0 || system.rejected > 0) && h('p', { class: 'error' }, `${count(system.failed)} events could not be stored and ${count(system.rejected)} were refused because the queue was full.`));
    } catch (e) { fill(body, problem(e)); }
  };
  load();
  return { el: [h('div', { class: 'head' }, h('h1', {}, 'Overview'), ranges(range, (r) => go(`#/overview?range=${r}`))), body], onAlert: load };
}

function alertRow(a, current) {
  return h('a', { class: 'alert', href: `#/alerts/${a.id}`, 'data-id': a.id, 'aria-current': current ? 'true' : null },
    severity(a.level, false), h('span', { class: 'title' }, a.title), h('time', { datetime: a.last_seen, title: stamp(a.last_seen) }, ago(a.last_seen)),
    h('span', { class: 'sub mono' }, entity(a)), h('span', { class: 'state num' }, a.status !== 'open' ? cap(a.status) : a.count > 1 ? `×${count(a.count)}` : ''));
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
      if (!all.length) list.append(h('p', { class: 'empty' }, status === 'open' ? 'No open alerts match.' : 'No alerts match.'));
      first = false;
    } catch (e) { fill(list, problem(e)); }
  };
  const show = async () => {
    if (!id) { fill(detail, h('p', { class: 'empty' }, 'Select an alert to see its evidence.')); return; }
    try {
      const { alert: a, events } = await api(`/alerts/${encodeURIComponent(id)}`);
      const note = h('textarea', { class: 'field', 'aria-label': 'Note', placeholder: 'What did you find?', value: a.note, maxlength: 4000 });
      const save = async (next) => {
        try {
          await api(`/alerts/${a.id}`, { method: 'PATCH', body: { status: next, note: note.value } });
          toast(next === a.status ? 'Note saved' : `Marked ${cap(next).toLowerCase()}`, a.title);
          load(); show();
        } catch (e) { toast('Could not save', e.message); }
      };
      const may = user.role !== 'viewer';
      const pivot = Object.entries(a.entity || {}).map(([k, v]) => `${k}:${quote(v)}`).join(' ');
      const pad = (t, d) => new Date(+new Date(t) + d).toISOString();
      fill(detail, 
        h('div', {}, severity(a.level), h('h1', {}, a.title)),
        h('dl', { class: 'facts' },
          Object.entries(a.entity || {}).map(([k, v]) => [h('dt', {}, k), h('dd', { class: 'mono' }, v)]),
          h('dt', {}, 'Seen'), h('dd', {}, a.first_seen === a.last_seen ? stamp(a.last_seen) : `${stamp(a.first_seen)} to ${clock(a.last_seen)}`),
          h('dt', {}, 'Events'), h('dd', { class: 'num' }, count(a.count)),
          h('dt', {}, 'Technique'), h('dd', {}, (a.tags || []).filter((t) => /^attack\.t\d/.test(t)).map((t) => h('div', {}, technique(t.slice(7).toUpperCase())))),
          h('dt', {}, 'Rule'), h('dd', {}, h('a', { class: 'link', href: `#/rules/${a.rule_id}` }, 'View definition'))),
        h('div', {}, h('h2', {}, 'Evidence'), events.length ? h('ul', { class: 'evidence mono' }, events.map((e) => h('li', {}, h('time', { class: 'dim', title: stamp(e.time) }, clock(e.time)), h('span', { class: 'raw' }, e.message)))) : h('p', { class: 'dim' }, 'The events have passed the retention period.'),
          pivot && h('a', { class: 'link', href: searchLink(pivot, { from: pad(a.first_seen, -900e3), to: pad(a.last_seen, 900e3) }) }, 'Search 15 minutes before and after')),
        may ? h('div', { class: 'section' }, h('h2', {}, 'Status'), h('div', { class: 'group' }, STATUSES.map((s) => h('button', { class: 'btn', 'aria-pressed': String(a.status === s), onclick: () => save(s) }, cap(s)))))
          : h('p', { class: 'dim' }, `Status: ${cap(a.status)}`),
        may ? h('div', {}, note, h('div', { class: 'group' }, h('button', { class: 'btn', onclick: () => save(a.status) }, 'Save note'), a.updated_by && h('span', { class: 'dim' }, `Last change by ${a.updated_by}`))) : a.note && h('p', { class: 'raw' }, a.note));
    } catch (e) { fill(detail, problem(e)); }
  };
  const select = (label, value, options, key) => h('select', { class: 'btn', 'aria-label': label, onchange: (e) => go(link({ [key]: e.target.value })) },
    options.map(([v, t]) => h('option', { value: v, selected: v === value }, t)));
  load(); show();
  return { el: [h('div', { class: 'head' }, h('h1', {}, 'Alerts'), h('div', { class: 'group' },
    select('Severity', level, [['', 'Any severity'], ...LEVELS.slice(1).reverse().map((l) => [l, cap(l)])], 'level'),
    select('Status', status, [['', 'Any status'], ...STATUSES.map((s) => [s, cap(s)])], 'status'))),
  h('div', { class: 'split' }, list, detail)], onAlert: load };
}

export function search({ params, go }) {
  const q = params.get('q') || '', range = params.get('range') || '24h', from = params.get('from'), to = params.get('to');
  const input = h('input', { class: 'field mono', type: 'search', 'aria-label': 'Search query', placeholder: 'outcome:failure src_ip:203.0.113.* -user:root', value: q, spellcheck: 'false', autofocus: true });
  const select = h('select', { class: 'btn', 'aria-label': 'Time range' }, from && h('option', { value: '', selected: true }, `${stamp(from)} to ${hhmm(to || Date.now())}`),
    Object.keys(RANGES).map((r) => h('option', { value: r, selected: !from && r === range }, `Last ${r}`)));
  const run = (query = input.value) => go(select.value ? searchLink(query, { range: select.value }) : searchLink(query, { from, to: to || new Date().toISOString() }));
  select.addEventListener('change', () => run());
  const out = h('div', { class: 'panel' }), more = h('button', { class: 'btn', hidden: true, onclick: () => load() }, 'Load more');
  const fixedFrom = from || since(range), fixedTo = to || new Date(Date.now() + 600e3).toISOString();
  let cursor = '';
  const load = async () => {
    try {
      const { events, next } = await api(`/events?${new URLSearchParams({ q, from: fixedFrom, to: fixedTo, cursor, limit: 100 })}`);
      if (!cursor) fill(out);
      out.append(...events.map((e) => eventRow(e, (k, v) => run(`${input.value} ${k}:${quote(v)}`.trim()))));
      if (!out.children.length) out.append(h('p', { class: 'empty' }, 'No events match. Try a longer time range or fewer terms.'));
      cursor = next; more.hidden = !next;
    } catch (e) { fill(out, problem(e)); }
  };
  load();
  const example = (t) => h('button', { class: 'link', type: 'button', onclick: () => run(t) }, t);
  return { el: [h('div', { class: 'head' }, h('h1', {}, 'Search')),
    h('form', { class: 'query', onsubmit: (e) => { e.preventDefault(); run(); } }, input, select, h('button', { class: 'btn primary' }, 'Search')),
    h('p', { class: 'hint group' }, 'Examples:', example('outcome:failure -user_exists:true'), example('sc-status>=400 cs-method:POST'), example('service:sudo OR service:useradd')), out, h('p', {}, more)] };
}

function eventRow(e, add) {
  const fields = { host: e.host, product: e.source.product, service: e.source.service, category: e.source.category, ...e.fields };
  const row = h('details', { class: 'event mono' }, h('summary', {}, h('time', { class: 'dim' }, stamp(e.time)), h('span', { class: 'dim' }, e.host || '-'), h('span', { class: 'line' }, e.message)));
  row.addEventListener('toggle', () => { // build the field grid only when needed
    if (row.open && row.children.length === 1) row.append(h('div', { class: 'pairs' }, Object.entries(fields).filter(([, v]) => v !== '' && v !== undefined && v !== null).map(([k, v]) => {
      const text = Array.isArray(v) ? v.join(', ') : String(v);
      return h('button', { title: 'Add to search', onclick: () => add(k, text) }, h('span', { class: 'dim' }, k), h('span', {}, text));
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
    const out = h('div', { class: 'panel' }, h('p', { class: 'empty' }, 'Run the rule against stored events to see what it would have caught. No alerts are created.'));
    const run = h('button', { class: 'btn primary', onclick: async () => {
      run.disabled = true;
      try {
        const r = await api(`/rules/test?from=${since('24h')}`, { method: 'POST', body: { rule: code.value } });
        fill(out, h('header', {}, h('h2', {}, `${count(r.matched)} of ${count(r.scanned)} events match`), r.truncated && h('span', { class: 'dim' }, 'newest events only')),
          h('div', { class: 'pad' }, r.samples.length ? r.samples.map((e) => eventRow(e, () => {})) : h('p', { class: 'dim' }, 'Nothing matched in the last 24 hours.')));
      } catch (e) { fill(out, h('div', { class: 'pad' }, problem(e))); }
      run.disabled = false;
    } }, 'Test on last 24 hours');
    return h('div', { class: 'split' }, h('div', {}, code, h('p', {}, run)), out);
  };
  (async () => {
    if (path[1] === 'test') { fill(box, test()); return; }
    try {
      const { rules: rs, correlations: cs } = await api('/rules');
      const names = Object.fromEntries([...rs, ...cs].map((r) => [r.id, r.title]));
      const used = new Set(cs.flatMap((c) => c.rule_ids));
      const all = [...cs, ...rs.filter((r) => !(used.has(r.id) && ['low', 'informational'].includes(r.level)))].sort((a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) || a.title.localeCompare(b.title));
      fill(box, h('div', { class: 'panel scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['Severity', 'Rule', 'Log source', 'Technique'].map((t) => h('th', {}, t)))),
        h('tbody', {}, all.map((r) => h('tr', { id: r.id }, h('td', {}, severity(r.level)),
          h('td', {}, h('strong', {}, r.title), h('div', { class: 'dim' }, r.description), r.type && h('div', { class: 'tag' }, `${r.type}${r.type.startsWith('temporal') ? '' : ` ≥ ${r.threshold}${r.field ? ` ${r.field}` : ''}`} in ${r.timespan / 6e10}m by ${(r.group_by || []).join(', ')}: ${r.rule_ids.map((i) => names[i]).join(' → ')}`)),
          h('td', { class: 'tag' }, r.logsource ? Object.values(r.logsource).filter(Boolean).join(' / ') : 'correlation'),
          h('td', { class: 'tag' }, (r.tags || []).filter((t) => /^attack\.t\d/.test(t)).map((t) => h('div', {}, t.slice(7).toUpperCase())))))))));
      if (path[1]) document.getElementById(path[1])?.scrollIntoView({ block: 'center' });
    } catch (e) { fill(box, problem(e)); }
  })();
  const testing = path[1] === 'test';
  return { el: [h('div', { class: 'head' }, h('h1', {}, testing ? 'Test a rule' : 'Rules'), user.role !== 'viewer' && h('button', { class: 'btn', onclick: () => go(testing ? '#/rules' : '#/rules/test') }, testing ? 'All rules' : 'Test a rule')), box] };
}

export function admin({ user }) {
  const tokens = h('section', { class: 'panel section' }), users = h('section', { class: 'panel section' }), audit = h('section', { class: 'panel section' });
  const guard = (fn) => async (e) => { e?.preventDefault(); try { await fn(e); } catch (x) { toast('Not saved', x.message); } };
  const table = (heads, rows) => h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, heads.map((t) => h('th', {}, t)))), h('tbody', {}, rows)));

  const loadTokens = async (secret) => {
    const { tokens: ts } = await api('/tokens');
    const name = h('input', { class: 'field', placeholder: 'web-1', required: true, pattern: '[A-Za-z0-9._\\-]{1,64}' });
    fill(tokens, h('header', {}, h('h2', {}, 'Ingest tokens')),
      secret && h('div', { class: 'secret' }, h('strong', {}, 'Copy this token now. It is not shown again.'), h('div', { class: 'group' }, h('code', { class: 'mono raw' }, secret), h('button', { class: 'btn', onclick: async (e) => { await navigator.clipboard.writeText(secret); e.target.textContent = 'Copied'; } }, 'Copy token'))),
      ts.length ? table(['Name', 'Created', ''], ts.map((t) => h('tr', {}, h('td', {}, t.name), h('td', { class: 'dim' }, stamp(t.created)), h('td', {}, t.revoked ? h('span', { class: 'dim' }, 'Revoked') : h('button', { class: 'link', onclick: guard(async () => { if (confirm(`Revoke ${t.name}? Agents that use it stop sending logs.`)) { await api(`/tokens/${t.id}`, { method: 'DELETE' }); await loadTokens(); loadAudit(); } }) }, 'Revoke'))))) : h('p', { class: 'empty' }, 'Create a token so that a server can send logs.'),
      h('form', { class: 'pad formrow', onsubmit: guard(async () => { const r = await api('/tokens', { method: 'POST', body: { name: name.value } }); await loadTokens(r.token); loadAudit(); }) }, h('label', { class: 'stack' }, 'Server name', name), h('button', { class: 'btn' }, 'Create token')));
  };
  const loadUsers = async () => {
    const { users: us } = await api('/users');
    const role = (v) => h('select', { class: 'field' }, ['viewer', 'analyst', 'admin'].map((r) => h('option', { value: r, selected: r === v }, cap(r))));
    const name = h('input', { class: 'field', required: true, autocomplete: 'off' }), pw = h('input', { class: 'field', type: 'password', required: true, minlength: 12, autocomplete: 'new-password' }), newRole = role('viewer');
    const put = (u, body) => guard(async () => { try { await api(`/users/${u.id}`, { method: 'PUT', body: { role: u.role, disabled: u.disabled, password: '', ...body } }); } finally { await loadUsers(); } loadAudit(); })();
    fill(users, h('header', {}, h('h2', {}, 'Users')), table(['Name', 'Role', 'Access'], us.map((u) => {
      const sel = role(u.role);
      sel.disabled = u.name === user.name;
      sel.setAttribute('aria-label', `Role of ${u.name}`);
      sel.addEventListener('change', () => put(u, { role: sel.value }));
      return h('tr', {}, h('td', {}, u.name), h('td', {}, sel), h('td', {}, u.name === user.name ? h('span', { class: 'dim' }, 'You') : h('button', { class: 'link', onclick: () => put(u, { disabled: !u.disabled }) }, u.disabled ? 'Enable' : 'Disable')));
    })), h('form', { class: 'pad formrow', onsubmit: guard(async () => { await api('/users', { method: 'POST', body: { name: name.value, password: pw.value, role: newRole.value } }); toast('User added', name.value); await loadUsers(); loadAudit(); }) },
      h('label', { class: 'stack' }, 'Name', name), h('label', { class: 'stack' }, 'Password, 12 or more characters', pw), h('label', { class: 'stack' }, 'Role', newRole), h('button', { class: 'btn' }, 'Add user')));
  };
  const loadAudit = async () => {
    const a = await api('/audit?limit=100');
    fill(audit, h('header', {}, h('h2', {}, 'Audit log'), a.intact ? h('span', { class: 'dim' }, `${count(a.verified)} entries verified`) : null),
      !a.intact && h('div', { class: 'pad' }, h('p', { class: 'error' }, `Tampering detected: ${a.problem}`)),
      table(['Time', 'Who', 'Action', 'Target', 'Address'], a.entries.map((e) => h('tr', { class: 'mono' }, h('td', { class: 'dim' }, stamp(e.time)), h('td', {}, e.actor), h('td', {}, e.action), h('td', { class: 'raw' }, [e.target, e.detail].filter(Boolean).join(', ')), h('td', {}, e.ip)))));
  };
  for (const [fn, el] of [[loadTokens, tokens], [loadUsers, users], [loadAudit, audit]]) fn().catch((e) => fill(el, h('div', { class: 'pad' }, problem(e))));
  return { el: [h('div', { class: 'head' }, h('h1', {}, 'Admin')), tokens, users, audit] };
}
