import { t } from '../i18n.js';
import { h, svg, fill, api, ago, stamp, count, toast } from '../lib.js';
import { problem, loading, empty, page, panel, button, icon, dialog, ask, field, avatar } from '../ui.js';
import { snippet } from './connect.js';

const table = (heads, rows) => h('div', { class: 'scroll' }, h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, heads.map((x) => h('th', {}, t(x))))), h('tbody', {}, rows)));
const guard = (fn) => async (e) => { e?.preventDefault?.(); try { await fn(e); } catch (x) { toast(t('Not saved'), x.message); } };

// Each kind of source knows how the agent reads it on the machine.
const KINDS = {
  auto: ['Linux server', 'Finds the system log, web server and audit logs by itself.'],
  journal: ['Linux system journal', 'Logins, sudo, services. Works on any system with systemd.', '-journal'],
  nginx: ['nginx web server', 'Access log in the usual combined format.', '-format nginx /var/log/nginx/access.log'],
  auditd: ['Linux auditing', 'Every program that is started, if auditd is set up.', '-format auditd /var/log/audit/audit.log'],
  syslog: ['syslog file', 'For systems without systemd.', '-format syslog /var/log/auth.log'],
  cloudtrail: ['AWS CloudTrail', 'Events exported as one JSON object per line.', '-format cloudtrail /var/spool/yamori/cloudtrail.json'],
  network: ['Firewall log file', 'Messages of network devices that another syslog server collects.', '-format network /var/log/firewall.log'],
  json: ['Own application', 'One JSON object per line, or send it over HTTP.', '-format json /var/log/app.json'],
};

function unit(address, args) {
  return `[Unit]
Description=Log agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/yamori ship -url ${address} -token-file \${CREDENTIALS_DIRECTORY}/token -state /var/lib/yamori-agent ${args}
LoadCredential=token:/etc/yamori/token
DynamicUser=yes
${args === '-journal' ? 'SupplementaryGroups=systemd-journal' : '# Log files belong to different users on different systems, so the agent may read any file but write none.\nAmbientCapabilities=CAP_DAC_READ_SEARCH\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH'}
StateDirectory=yamori-agent
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
`;
}

function addSource(done) {
  let kind = 'auto', timer;
  const body = h('div'), msg = h('div');
  const box = dialog(t('Add a log source'), body, { wide: true, onclose: () => { clearInterval(timer); done(); } });
  const name = h('input', { class: 'field', required: true, placeholder: 'web-1', pattern: '[A-Za-z0-9._\\-]{1,64}' });
  const steps = (n) => h('ol', { class: 'wizard' }, ['Choose', 'Install', 'Receive'].map((x, i) => h('li', { 'aria-current': i === n ? 'step' : null, class: i < n ? 'past' : null }, t(x))));
  const choose = () => fill(body, steps(0), h('form', { class: 'form', onsubmit: async (e) => {
    e.preventDefault();
    try { if (kind === 'auto') await invite(); else install((await api('/tokens', { method: 'POST', body: { name: name.value } })).token); } catch (x) { fill(msg, problem(x)); }
  } }, h('fieldset', { class: 'choices' }, h('legend', {}, t('What should it send?')), Object.entries(KINDS).map(([k, [title, text]]) => h('label', {}, h('input', { type: 'radio', name: 'kind', value: k, checked: k === kind, onchange: () => { kind = k; ask1(); } }), h('span', {}, h('strong', {}, t(title)), h('small', {}, t(text)))))),
    more, msg, h('div', { class: 'actions' }, h('button', { class: 'btn primary' }, t('Continue')))));
  const machines = h('input', { class: 'field', type: 'number', min: 1, max: 100, value: 1, required: true }), more = h('div');
  const ask1 = () => fill(more, kind === 'auto' ? field(t('How many machines?'), machines, t('One command works for all of them.')) : field(t('Name of the machine'), name, t('Alerts show this name when a log line does not name its machine.')));
  // The machine gets its token by itself, in exchange for a code that expires.
  const invite = async () => {
    const before = new Set((await api('/tokens')).tokens.map((x) => x.id));
    const { code, pin } = await api('/invites', { method: 'POST', body: { machines: Number(machines.value) } }), address = location.origin;
    const cmd = pin ? `curl -fsSk --pinnedpubkey '${pin}' ${address}/install.sh | sudo sh -s -- ${address} ${code} '${pin}'` : `curl -fsS ${address}/install.sh | sudo sh -s -- ${address} ${code}`;
    const wait = h('p', { class: 'waiting', role: 'status' }, h('i', { class: 'dot dot-open' }), t('Waiting for the machines'));
    fill(body, steps(1), h('p', {}, t('Run this on the machine. It works for one hour.')),
      ['127.0.0.1', 'localhost', '[::1]'].includes(location.hostname) && h('p', { class: 'warn' }, t('This address only works on this computer. Other machines need the https address of the server.')),
      snippet(t('One command'), cmd, t('It downloads the program from this server, checks the key of the server and starts the service.')), wait, h('div', { class: 'actions' }, button(t('Done'), { onclick: () => box.close() })));
    timer = setInterval(async () => {
      const { tokens } = await api('/tokens').catch(() => ({ tokens: [] })), sending = tokens.filter((x) => !before.has(x.id) && x.last_event);
      if (!sending.length) return;
      if (sending.length >= Number(machines.value)) clearInterval(timer);
      body.querySelector('.wizard').replaceWith(steps(3));
      fill(wait, icon('check'), t('Logs are arriving.'), ' ', sending.map((x) => x.name).join(', '));
      wait.classList.add('ok');
    }, 2000);
  };
  const install = (token) => {
    const args = KINDS[kind][2], address = location.origin, local = ['127.0.0.1', 'localhost', '[::1]'].includes(location.hostname);
    const wait = h('p', { class: 'waiting', role: 'status' }, h('i', { class: 'dot dot-open' }), t('Waiting for the first log line'));
    fill(body, steps(1), h('p', {}, t('Run these on the machine. The token is shown only now.')),
      local && h('p', { class: 'warn' }, t('This address only works on this computer. Other machines need the https address of the server.')),
      snippet(t('1. Store the token'), `sudo install -d -m 700 /etc/yamori\nsudo tee /etc/yamori/token >/dev/null <<'END'\n${token}\nEND\nsudo chmod 600 /etc/yamori/token`),
      snippet(t('2. Create the service'), `sudo tee /etc/systemd/system/yamori-agent.service >/dev/null <<'END'\n${unit(address, args)}END`, t('Copy the yamori program to /usr/local/bin first.')),
      snippet(t('3. Start it'), 'sudo systemctl daemon-reload\nsudo systemctl enable --now yamori-agent'),
      kind === 'json' && snippet(t('Or send events yourself'), `curl -H "Authorization: Bearer $(cat token)" --data-binary @app.json "${address}/api/v1/ingest?format=json"`), wait,
      h('div', { class: 'actions' }, button(t('Done'), { onclick: () => box.close() })));
    timer = setInterval(async () => {
      const { tokens } = await api('/tokens').catch(() => ({ tokens: [] }));
      const mine = tokens.filter((x) => x.name === name.value && !x.revoked).sort((a, b) => b.id - a.id)[0];
      if (!mine?.last_event) return;
      clearInterval(timer);
      body.querySelector('.wizard').replaceWith(steps(3));
      fill(wait, icon('check'), t('Logs are arriving.'), ' ', h('a', { class: 'link', href: `#/search?${new URLSearchParams({ q: `agent:"${name.value}"` })}`, onclick: () => box.close() }, t('Show them')));
      wait.classList.add('ok');
    }, 2000);
  };
  choose(); ask1();
}

// Devices that cannot run the agent and send syslog over the network.
function devices({ addresses, senders, lost }) {
  if (!addresses.length) return [h('p', { class: 'pad' }, t('Firewalls, routers and switches cannot run the agent. Start the server with these options and point their syslog output at it:')), h('div', { class: 'pad' }, h('pre', { class: 'mono code' }, 'yamori serve … -syslog-addr 0.0.0.0:5514 -syslog-allow 10.0.5.0/24'))];
  return [h('p', { class: 'pad dim' }, `${t('Listening on')} ${addresses.join(', ')}`), lost > 0 && h('p', { class: 'pad warn' }, `${count(lost)} ${t('messages were lost because they arrived too fast.')}`),
    senders.length ? table(['Address', 'Name', 'Status', 'Messages', 'Last log line'], senders.map((d) => h('tr', {}, h('td', { class: 'mono' }, d.address), h('td', { class: 'mono' }, d.host || '–'),
      h('td', {}, h('span', { class: 'state' }, h('i', { class: `dot bg-${d.allowed ? 'good' : 'critical'}` }), t(d.allowed ? 'Sending' : 'Refused, not in -syslog-allow'))), h('td', { class: 'num' }, count(d.messages)),
      h('td', { class: 'num' }, d.allowed ? h('a', { href: `#/search?${new URLSearchParams({ q: `agent:"syslog/${d.address}"` })}` }, ago(d.last)) : ago(d.last))))) : h('p', { class: 'pad' }, t('No device has sent anything since the server started.'))];
}

export function sources({ params }) {
  const box = h('div', { class: 'panel' }, loading()), net = h('div', {}, loading());
  const load = async () => {
    try {
      const { tokens, version } = await api('/tokens');
      const live = tokens.filter((k) => !k.revoked), old = tokens.filter((k) => k.revoked);
      const state = (k) => (k.silent ? ['critical', 'Silent'] : k.heartbeat || k.last_event ? ['good', 'Sending'] : ['low', 'Not connected yet']);
      fill(box, live.length ? table(['Name', 'Status', 'Last log line', 'Last sign of life', 'Version', ''], live.map((k) => { const [color, text] = state(k); return h('tr', {}, h('td', {}, h('strong', { class: 'mono' }, k.name)), h('td', {}, h('span', { class: 'state' }, h('i', { class: `dot bg-${color}` }), t(text))),
        h('td', { class: 'num' }, k.last_event ? h('a', { href: `#/search?${new URLSearchParams({ q: `agent:"${k.name}"` })}` }, ago(k.last_event)) : h('span', { class: 'dim' }, '–')), h('td', { class: 'num dim' }, k.heartbeat ? ago(k.heartbeat) : '–'), h('td', { class: 'num dim', title: k.version && k.version !== version ? t('Update it with: sudo yamori update') : null }, k.version || '–', k.version && k.version !== version && h('span', { class: 'tag' }, t('Update available'))),
        h('td', {}, button(t('Revoke'), { class: 'quiet', onclick: guard(async () => { if (await ask(`${t('Revoke')}: ${k.name}`, t('The machine can no longer send logs with this token.'), t('Revoke'))) { await api(`/tokens/${k.id}`, { method: 'DELETE' }); await load(); } }) }))); }))
        : empty(t('No machine sends logs yet.'), t('Adding one takes about two minutes.'), button(t('Add a log source'), { class: 'primary', onclick: () => addSource(load) })),
      old.length > 0 && h('p', { class: 'dim pad' }, `${t('Revoked')}: ${old.map((k) => k.name).join(', ')}`));
    } catch (e) { fill(box, problem(e)); }
  };
  const loadNet = async () => { try { fill(net, devices(await api('/syslog'))); } catch (e) { fill(net, problem(e)); } };
  const both = () => { load(); loadNet(); };
  both();
  const timer = setInterval(both, 15000);
  if (params.get('add')) queueMicrotask(() => { history.replaceState(null, '', '#/sources'); addSource(load); });
  return { el: [page(t('Log sources'), t('Machines and programs that send logs to Yamori.'), button(t('Add a log source'), { class: 'primary', hotkey: 'n', onclick: () => addSource(load) }, 'plus')), box, panel(t('Network devices'), null, net)], close: () => clearInterval(timer) };
}

const ROLES = { viewer: ['Viewer', 'sees everything, changes nothing'], analyst: ['Analyst', 'also works on alerts and mutes'], admin: ['Administrator', 'also manages rules, sources and users'] };

export function users({ user }) {
  const box = h('div', { class: 'panel' }, loading());
  const role = (v, props) => h('select', { class: 'btn select', ...props }, Object.entries(ROLES).map(([r, [name]]) => h('option', { value: r, selected: r === v }, t(name))));
  const load = async () => {
    const { users: us } = await api('/users');
    const put = (u, body) => guard(async () => { try { await api(`/users/${u.id}`, { method: 'PUT', body: { role: u.role, disabled: u.disabled, password: '', ...body } }); } finally { await load(); } })();
    fill(box, table(['Name', 'Role', 'Two-step login', 'Created', ''], us.map((u) => { const me = u.name === user.name; return h('tr', { class: u.disabled ? 'done' : null }, h('td', {}, h('span', { class: 'who' }, avatar(u.name), h('strong', {}, u.name), me && h('span', { class: 'dim' }, t('you')), u.disabled && h('span', { class: 'tag' }, t('Blocked')))),
      h('td', {}, role(u.role, { disabled: me, 'aria-label': `${t('Role')}: ${u.name}`, onchange: (e) => put(u, { role: e.target.value }) })), h('td', {}, h('span', { class: 'state' }, h('i', { class: `dot bg-${u.mfa ? 'good' : 'low'}` }), t(u.mfa ? 'On' : 'Off'))), h('td', { class: 'num dim' }, stamp(u.created)),
      h('td', {}, !me && h('div', { class: 'group end' }, u.mfa && button(t('Reset two-step login'), { class: 'quiet', onclick: guard(async () => { if (await ask(`${t('Reset two-step login')}: ${u.name}`, t('Until they set it up again, the password alone is enough.'), t('Reset'))) { await api(`/users/${u.id}/mfa`, { method: 'DELETE' }); await load(); } }) }), button(t(u.disabled ? 'Unblock' : 'Block'), { class: 'quiet', onclick: () => put(u, { disabled: !u.disabled }) })))); })));
  };
  const add = () => {
    const name = h('input', { class: 'field', required: true, autocomplete: 'off', pattern: '[A-Za-z0-9._\\-]{1,64}' }), pw = h('input', { class: 'field', type: 'password', required: true, minlength: 12, autocomplete: 'new-password' }), r = role('analyst', { class: 'field' }), msg = h('div');
    const sheet = dialog(t('Add user'), h('form', { class: 'form', onsubmit: async (e) => {
      e.preventDefault();
      try { await api('/users', { method: 'POST', body: { name: name.value, password: pw.value, role: r.value } }); sheet.close(); toast(t('User added'), name.value); await load(); } catch (x) { fill(msg, problem(x)); }
    } }, field(t('Name'), name), field(t('Password'), pw, t('12 or more characters. They can change it under Account.')), field(t('Role'), r), h('ul', { class: 'hint' }, Object.values(ROLES).map(([n, text]) => h('li', {}, h('b', {}, t(n)), ` ${t(text)}`))), msg, h('div', { class: 'actions' }, h('button', { class: 'btn primary' }, t('Add user')))));
    name.focus();
  };
  load().catch((e) => fill(box, problem(e)));
  return { el: [page(t('Users'), t('Who can sign in and what they may do.'), button(t('Add user'), { class: 'primary', hotkey: 'n', onclick: add }, 'plus')), box] };
}

const ACTIONS = { login: 'signed in', 'login.failed': 'failed to sign in', 'login.password': 'entered the password', logout: 'signed out', 'alert.update': 'worked on alert', 'alert.triage': 'worked on alert', 'mute.create': 'muted', 'mute.delete': 'ended mute', 'rule.create': 'created rule', 'rule.update': 'changed rule', 'rule.delete': 'deleted rule', 'rules.pack': 'chose the rule pack', 'rule.enable': 'switched on rule', 'rule.disable': 'switched off rule', 'token.create': 'added source', 'invite.create': 'created a join code for', 'key.create': 'created key', 'key.delete': 'deleted key', 'token.revoke': 'revoked source', 'user.create': 'added user', 'user.update': 'changed user', 'search.save': 'saved search', 'search.delete': 'deleted search', 'list.save': 'updated threat list', 'list.delete': 'deleted threat list', 'settings.change': 'changed settings', 'mfa.enable': 'turned on two-step login', 'mfa.disable': 'turned off two-step login', 'mfa.reset': 'reset two-step login', 'password.change': 'changed the password' };

export function audit() {
  const box = h('div', {}, loading());
  api('/audit?limit=500').then((a) => {
    const find = h('input', { type: 'search', class: 'field', placeholder: t('Filter by person, action or address'), 'aria-label': t('Filter by person, action or address'), oninput: () => draw() }), list = h('div', { class: 'panel' });
    const draw = () => {
      const low = find.value.trim().toLowerCase(), rows = a.entries.filter((e) => [e.actor, e.action, t(ACTIONS[e.action] || e.action), e.target, e.detail, e.ip].join(' ').toLowerCase().includes(low));
      fill(list, rows.length ? table(['Time', 'Who', 'Action', 'Target', 'Address'], rows.map((e) => h('tr', {}, h('td', { class: 'dim num' }, stamp(e.time)), h('td', {}, e.actor), h('td', { class: e.action === 'login.failed' ? 'warn' : null }, t(ACTIONS[e.action] || e.action)), h('td', { class: 'mono raw' }, [e.target, e.detail].filter(Boolean).join(', ')), h('td', { class: 'mono dim' }, e.ip)))) : empty(t('No entries match.')));
    };
    draw();
    fill(box, h('p', { class: `seal${a.intact ? '' : ' broken'}` }, icon(a.intact ? 'rules' : 'close'), a.intact ? `${count(a.verified)} ${t('entries verified. Nobody has changed or removed any.')}` : `${t('Tampering detected:')} ${a.problem}`), h('div', { class: 'filters' }, find), list);
  }, (e) => fill(box, problem(e)));
  return { el: [page(t('Audit log'), t('Everything people did in Yamori. Each entry is sealed with the one before it.')), box] };
}

const secret = (props) => h('input', { class: 'field', type: 'password', required: true, ...props });
const codeField = () => h('input', { class: 'field mono code6', required: true, inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9]{6}', maxlength: 6 });

export function form(fields, label, action, cls = 'primary') {
  const out = h('div');
  return h('form', { class: 'form pad', onsubmit: async (e) => { e.preventDefault(); fill(out); try { await action(); } catch (x) { fill(out, problem(x)); } } }, fields, out, h('div', {}, h('button', { class: `btn ${cls}` }, t(label))));
}

function qr(rows) {
  let d = '';
  rows.forEach((row, y) => [...row].forEach((c, x) => { if (c === '1') d += `M${x + 4} ${y + 4}h1v1h-1z`; }));
  const n = rows.length + 8; // scanners need four empty modules on each side
  return svg('svg', { class: 'qr', viewBox: `0 0 ${n} ${n}`, role: 'img', 'aria-label': t('QR code for your authenticator app') }, svg('rect', { width: n, height: n, fill: '#fff' }), svg('path', { d, fill: '#000' }));
}

// enroll draws the steps that connect an authenticator app.
export async function enroll(box, done) {
  try {
    const p = await api('/me/mfa/new', { method: 'POST' });
    const pw = secret({ autocomplete: 'current-password' }), code = codeField();
    fill(box, h('div', { class: 'pad mfa' }, qr(p.qr), h('div', {}, h('p', {}, t('Scan this with an authenticator app, then enter the code it shows.')), h('p', { class: 'dim' }, t('Or type this key into the app:')), h('code', { class: 'mono raw' }, p.secret.match(/.{4}/g).join(' ')))),
      form([field(t('Password'), pw), field(t('Code'), code)], 'Turn on', async () => { await api('/me/mfa', { method: 'POST', body: { password: pw.value, secret: p.secret, code: code.value } }); done(); }));
  } catch (e) { fill(box, problem(e)); }
}

export function account({ user }) {
  const mfa = h('div');
  const setup = () => {
    const box = h('div', {}, loading());
    fill(mfa, panel(t('Two-step login'), null, box));
    enroll(box, () => { user.mfa = true; show(); toast(t('Two-step login is on'), t('Your other sessions were signed out.')); });
  };
  const show = () => {
    const pw = secret({ autocomplete: 'current-password' }), code = codeField();
    fill(mfa, panel(t('Two-step login'), h('span', { class: 'state' }, h('i', { class: `dot bg-${user.mfa ? 'good' : 'low'}` }), t(user.mfa ? 'On' : 'Off')), h('p', { class: 'pad dim' }, t('A stolen password alone is then not enough to sign in. If you lose your phone, an admin can reset it.')),
      user.mfa ? form([field(t('Password'), pw), field(t('Code'), code)], 'Turn off', async () => { await api('/me/mfa', { method: 'DELETE', body: { password: pw.value, code: code.value } }); user.mfa = false; show(); toast(t('Two-step login is off'), user.name); }, '') : h('div', { class: 'pad' }, button(t('Set up'), { class: 'primary', onclick: setup }))));
  };
  const old = secret({ autocomplete: 'current-password' }), next = secret({ autocomplete: 'new-password', minlength: 12 });
  show();
  return { el: [page(t('Account'), `${user.name}, ${t(ROLES[user.role][0])}`), h('div', { class: 'narrow' }, mfa, panel(t('Password'), null, form([field(t('Current password'), old), field(t('New password'), next, t('12 or more characters'))], 'Change password', async () => {
    await api('/me/password', { method: 'POST', body: { password: old.value, new: next.value } });
    old.value = next.value = ''; toast(t('Password changed'), t('Your other sessions were signed out.'));
  })))] };
}
