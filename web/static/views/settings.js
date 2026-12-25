import { t, lang as ui } from '../i18n.js';
import { h, fill, api, ago, stamp, count, toast, searchLink, since } from '../lib.js';
import { problem, loading, empty, page, panel, button, icon, dialog, ask, copyButton, field, ranges } from '../ui.js';
import { form } from './admin.js';

function editList(name, done) {
  const title = h('input', { class: 'field', required: true, value: name, readonly: Boolean(name), pattern: '[A-Za-z0-9._\\-]{1,64}', placeholder: 'feodo' }), msg = h('div');
  const text = h('textarea', { class: 'field mono', rows: 9, required: true, spellcheck: false, placeholder: '203.0.113.0/24\nbad.example.com\nhxxp://evil[.]example/x' });
  const file = h('input', { type: 'file', accept: '.txt,.csv,.netset,.ipset,text/plain,text/csv', class: 'sr', onchange: async () => { if (file.files[0]) text.value = await file.files[0].text(); } });
  const cron = `curl -fsS https://example.com/feed.txt | yamori threat import -data /var/lib/yamori -name ${name || 'feed'}`;
  const box = dialog(name ? `${t('Replace list')}: ${name}` : t('Add a threat list'), h('form', { class: 'form', onsubmit: async (e) => {
    e.preventDefault();
    try {
      const r = await api('/lists', { method: 'POST', body: { name: title.value, text: text.value } });
      box.close(); done();
      toast(`${count(r.count)} ${t('entries in use')}`, r.skipped ? `${count(r.skipped)} ${t('lines skipped, for example')} ${r.examples[0].slice(0, 60)}` : '');
    } catch (x) { fill(msg, problem(x)); }
  } }, field(t('Name'), title), field(t('Addresses, networks, domains or file hashes'), text, t('One per line, CSV or a hosts file. Private networks are skipped.')),
    h('div', {}, h('label', { class: 'btn' }, icon('sources'), t('Choose a file'), file)), msg,
    h('details', {}, h('summary', {}, t('Update it every day')), h('p', { class: 'dim' }, t('Run this on the server from a cron job. Yamori uses the new list within a minute.')), h('div', { class: 'snippet' }, h('header', {}, h('span'), copyButton(cron)), h('pre', { class: 'mono' }, cron))),
    h('div', { class: 'actions' }, h('button', { class: 'btn primary' }, t(name ? 'Replace' : 'Add list')))), { wide: true });
  (name ? text : title).focus();
}

export function threats({ user }) {
  const box = h('div', { class: 'panel' }, loading()), admin = user.role === 'admin', found = h('div');
  let range = '7d';
  const load = async () => {
    try {
      const { lists } = await api('/lists');
      fill(box, lists.length ? h('ul', { class: 'rows' }, lists.map((l) => h('li', {}, h('div', { class: 'item' }, h('span', { class: 'grow' }, h('strong', { class: 'mono' }, l.name), h('small', { class: 'dim' }, `${l.updated_by}, ${ago(l.updated)}`)), h('span', { class: 'num' }, `${count(l.count)} ${t('entries')}`),
        h('a', { class: 'link', href: searchLink(`threat_list:"${l.name}"`) }, t('Matches')),
        admin && h('div', { class: 'group' }, button(t('Replace'), { class: 'quiet', onclick: () => editList(l.name, load) }), button(t('Delete'), { class: 'quiet', onclick: async () => {
          if (!await ask(`${t('Delete')}: ${l.name}`, t('Its addresses no longer raise alerts. Alerts already raised stay.'), t('Delete'))) return;
          try { await api(`/lists/${l.id}`, { method: 'DELETE' }); } catch (e) { toast(t('Not deleted'), e.message); }
          load();
        } })))))) : empty(t('No threat lists yet.'), t('Add a public feed of malicious addresses and every log line is checked against it.'), admin && button(t('Add a threat list'), { class: 'primary', onclick: () => editList('', load) })));
      past.hidden = !lists.length;
    } catch (e) { fill(box, problem(e)); }
  };
  const look = async () => {
    fill(found, loading());
    try {
      const r = await api(`/lists/matches?from=${encodeURIComponent(since(range))}`);
      fill(found, h('p', { class: 'pad dim' }, `${count(r.scanned)} ${t('events checked')}${r.truncated ? `. ${t('Older ones were not reached.')}` : ''}`),
        r.hits.length ? h('ul', { class: 'rows' }, r.hits.map((x) => h('li', {}, h('a', { href: searchLink(`"${x.indicator}"`, { from: x.first_seen, to: new Date(+new Date(x.last_seen) + 1000).toISOString() }) }, h('span', { class: 'grow' }, h('strong', { class: 'mono' }, x.indicator), h('small', { class: 'dim' }, x.list)), h('span', { class: 'num' }, `${count(x.count)} ${t('events')}`), h('time', { class: 'num dim' }, stamp(x.last_seen)))))) : h('p', { class: 'pad' }, t('Nothing from your lists was seen.')));
    } catch (e) { fill(found, h('div', { class: 'pad' }, problem(e))); }
  };
  const bar = h('div', { class: 'group' }), draw = () => fill(bar, ranges(range, (r) => { range = r; draw(); }), button(t('Find'), { onclick: look }, 'search'));
  const past = panel(t('Were they here before?'), bar, h('p', { class: 'pad dim' }, t('Checks stored events against the lists as they are now.')), found);
  past.hidden = true;
  draw(); load();
  return { el: [page(t('Threat lists'), t('Known malicious addresses, domains and files. An alert is raised when one shows up in any log.'), admin && button(t('Add a threat list'), { class: 'primary', hotkey: 'n', onclick: () => editList('', load) }, 'plus')), box, past] };
}

const size = (n) => (n >= 2 ** 30 ? `${(n / 2 ** 30).toFixed(1)} GB` : `${Math.round(n / 2 ** 20)} MB`);

// How the server itself is doing. Each row turns red when someone has to act.
function system(s) {
  const share = s.limit ? s.used / s.limit : 0, old = !s.backup || Date.now() - new Date(s.backup) > 7 * 864e5;
  const row = (name, value, note, bad) => h('div', { class: bad ? 'bad' : null }, h('dt', {}, t(name)), h('dd', {}, value, note && h('small', {}, note)));
  return h('dl', { class: 'sysinfo' },
    row('Version', s.version, `${s.platform}${s.commit ? `, ${s.commit}` : ''}`),
    row('Running since', ago(s.started), `${size(s.memory)} ${t('of memory')}`),
    row('Stored logs', s.limit ? `${size(s.used)} / ${size(s.limit)}` : size(s.used), [s.limit > 0 && h('progress', { max: 1, value: Math.min(share, 1), 'aria-label': t('Stored logs') }), s.oldest ? `${t('since')} ${stamp(s.oldest)}. ` : '', t('The oldest are deleted when the limit is reached.')]),
    s.disk_total > 0 && row('Disk', `${size(s.disk_free)} ${t('free')}`, s.disk_low ? t('Almost full. Make room, or no more logs can be stored.') : `${t('of')} ${size(s.disk_total)}`, s.disk_low),
    row('Events in 24 hours', count(s.events_24h), s.refused > 0 && `${count(s.refused)} ${t('were sent again because the server was busy')}`),
    s.failed > 0 && row('Not stored', count(s.failed), t('These events could not be written. The reason is in the log of the server.'), true),
    row('Last backup', s.backup ? ago(s.backup) : t('never'), old && t('Copy the data to another disk with: yamori backup'), old));
}

export function settings({ user }) {
  const box = h('div', { class: 'narrow' }, loading());
  const load = async () => {
    try {
      const [s, sys] = await Promise.all([api('/settings'), api('/system')]);
      const save = async (body) => { await api('/settings', { method: 'PATCH', body }); await load(); };
      const address = h('input', { class: 'field mono', type: 'password', autocomplete: 'off', placeholder: 'https://hooks.slack.com/services/…', required: !s.webhook });
      const lang = h('select', { class: 'field' }, [['en', 'English'], ['tr', 'Türkçe']].map(([v, label]) => h('option', { value: v, selected: v === (s.webhook_lang || (s.webhook ? 'en' : ui)) }, label)));
      const link = h('input', { class: 'field mono', type: 'url', value: s.public_url, placeholder: location.origin, maxlength: 200 });
      const d = s.delivery;
      const level = h('select', { class: 'field' }, [['critical', 'Only critical'], ['high', 'High and above'], ['medium', 'Medium and above'], ['low', 'Low and above']].map(([v, label]) => h('option', { value: v, selected: v === s.webhook_level }, t(label))));
      const force = h('input', { type: 'checkbox', class: 'switch', role: 'switch', checked: s.require_mfa, 'aria-label': t('Require two-step login'), onchange: async () => {
        try { await save({ require_mfa: force.checked }); toast(t(force.checked ? 'Two-step login is required now' : 'Two-step login is optional now'), ''); } catch (e) { toast(t('Not saved'), e.message); force.checked = s.require_mfa; }
      } });
      fill(box, panel(t('System'), null, system(sys)),
        panel(t('Chat notifications'), h('span', { class: 'state' }, h('i', { class: `dot bg-${s.webhook ? 'good' : 'low'}` }), s.webhook || t('Off')),
          h('p', { class: 'pad dim' }, t('Sends new alerts to Slack, Mattermost, Discord, Telegram or ntfy. A burst becomes one message.')),
          d?.problem ? h('p', { class: 'pad warn' }, `${t('Not delivered')}: ${t(d.problem)}`, d.waiting > 0 && `. ${count(d.waiting)} ${t('alerts are waiting and will be sent later.')}`) : d?.sent && h('p', { class: 'pad dim' }, `${t('Last message')}: ${ago(d.sent)}`),
          s.webhook_fixed && h('p', { class: 'pad warn' }, t('Another address was given when the server was started. It keeps receiving alerts too.')),
          form([field(t(s.webhook ? 'New webhook address' : 'Webhook address'), address, t('Stored encrypted and never shown again.')), h('details', { class: 'help' }, h('summary', {}, t('Address for Telegram and ntfy')), h('p', { class: 'mono raw' }, 'https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>'), h('p', { class: 'mono raw' }, 'https://ntfy.sh/<topic>'), h('p', {}, t('For an ntfy server of your own, write ntfy+ in front of the address.'))), field(t('Which alerts'), level), field(t('Language of the messages'), lang), field(t('Address of this server'), link, t('Messages link to the alert when it is set.'))], 'Save', async () => {
            await save({ webhook_level: level.value, webhook_lang: lang.value, public_url: link.value, ...(address.value && { webhook: address.value }) }); toast(t('Settings saved'), '');
          }),
          s.webhook && h('div', { class: 'pad group' }, button(t('Send a test message'), { onclick: async () => { try { await api('/settings/webhook/test', { method: 'POST' }); toast(t('Test message sent'), s.webhook); } catch (e) { toast(t('Not delivered'), e.message); } } }),
            button(t('Turn off'), { class: 'quiet', onclick: async () => { if (await ask(t('Turn off notifications?'), t('The address is deleted.'), t('Turn off'))) save({ webhook: '' }).catch((e) => toast(t('Not saved'), e.message)); } }))),
        panel(t('Sign-in'), null, h('label', { class: 'pad setting' }, h('span', {}, h('strong', {}, t('Require two-step login')), h('small', { class: 'dim' }, t(user.mfa ? 'Everyone without it has to set it up at once, before seeing anything else.' : 'Turn it on for your own account first.'))), force)));
    } catch (e) { fill(box, problem(e)); }
  };
  load();
  return { el: [page(t('Settings')), box] };
}
