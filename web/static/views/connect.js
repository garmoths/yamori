import { NAME } from '../brand.js';
import { t, lang } from '../i18n.js';
import { h, fill, api, ago, stamp, toast } from '../lib.js';
import { problem, loading, empty, page, panel, button, dialog, ask, copyButton, field } from '../ui.js';

const RIGHTS = { status: 'Only the numbers', viewer: 'Read everything', analyst: 'Read, and work on alerts' };
export const snippet = (title, text, hint) => h('div', { class: 'snippet' }, h('header', {}, h('h3', {}, title), copyButton(text)), hint && h('p', { class: 'dim' }, hint), h('pre', { class: 'mono' }, text));
const nameField = (value) => h('input', { class: 'field', required: true, value, autocomplete: 'off', pattern: '[A-Za-z0-9._\\-]{1,64}' });
const here = () => location.origin;
const LOCAL = ['127.0.0.1', 'localhost', '[::1]'].includes(location.hostname);

// Every way in follows the same two steps: name it, then copy what the other side needs.
function wizard(title, fields, make, done) {
  const body = h('div'), msg = h('div', { role: 'alert' });
  const box = dialog(title, body, { wide: true, onclose: done });
  fill(body, h('form', { class: 'form', onsubmit: async (e) => {
    e.preventDefault();
    try { fill(body, await make(), h('div', { class: 'actions' }, button(t('Done'), { onclick: () => box.close() }))); } catch (x) { fill(msg, problem(x)); }
  } }, fields, msg, h('div', { class: 'actions' }, h('button', { class: 'btn primary' }, t('Continue')))));
}

const newKey = async (name, role, days = 0) => (await api('/keys', { method: 'POST', body: { name, role, days } })).key;
const once = () => h('p', {}, t('The key is shown only now.'));

function addFrame(done) {
  const name = nameField('panel'), site = h('input', { class: 'field', required: true, type: 'url', placeholder: 'https://panel.example.com' });
  wizard(t('Show Yamori in your panel'), [field(t('Address of the panel'), site, t('Only this site may show the window.')), field(t('Name'), name)], async () => {
    const { frames } = await api('/settings'), origin = new URL(site.value).origin;
    if (!frames.split(' ').includes(origin)) await api('/settings', { method: 'PATCH', body: { frames: `${frames} ${origin}`.trim() } });
    const src = `${here()}/widget.html#${new URLSearchParams({ key: await newKey(name.value, 'status'), lang })}`;
    return [h('p', {}, t('This is how it will look:')), h('iframe', { class: 'preview', src, title: NAME }),
      snippet(t('Paste this into a page of your panel'), `<iframe src="${src}" title="${NAME}" width="360" height="340" style="border:1px solid #ddd;border-radius:8px"></iframe>`, t('Whoever sees the page can read the key. It gives only these numbers and titles: no addresses, no accounts, no log lines.'))];
  }, done);
}

function addProgram(done, role) {
  const name = nameField('program'), rights = h('select', { class: 'field' }, Object.entries(RIGHTS).filter(([r]) => r !== 'analyst' || role !== 'viewer').map(([v, text]) => h('option', { value: v }, t(text))));
  wizard(t('Read Yamori from your program'), [field(t('Name'), name), field(t('Rights'), rights)], async () => {
    const key = await newKey(name.value, rights.value), url = `${here()}/api/v1/status`;
    return [once(), snippet(t('Key'), key, t('Keep it on your server, never in a web page.')),
      snippet('curl', `curl -H "Authorization: Bearer $YAMORI_KEY" ${url}`),
      snippet('PHP', `$c = curl_init('${url}');\ncurl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5,\n    CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . getenv('YAMORI_KEY')]]);\n$yamori = json_decode(curl_exec($c), true);\necho $yamori['open']['critical'];`),
      rights.value !== 'status' && h('p', { class: 'dim' }, t('With this key, /api/v1/alerts and /api/v1/events work as well.'))];
  }, done);
}

function addLogins(done) {
  const name = nameField('panel-logins');
  wizard(t('Watch the logins of your panel'), [field(t('Name'), name, t('Alerts show this name.'))], async () => {
    const { token } = await api('/tokens', { method: 'POST', body: { name: name.value } }), url = `${here()}/api/v1/ingest?format=json`;
    return [h('p', {}, t('Call this after every login, successful or not. Yamori then reports password guessing and stolen accounts.')),
      snippet(t('Token, shown only now'), token, t('Store it as YAMORI_TOKEN on the server of your panel.')),
      snippet('PHP', `function yamori_login(string $user, bool $ok): void {\n    $event = ['logsource' => ['product' => 'app', 'service' => 'auth'], 'time' => gmdate('c'), 'action' => 'login',\n        'outcome' => $ok ? 'success' : 'failure', 'user' => $user, 'src_ip' => $_SERVER['REMOTE_ADDR'], 'message' => 'panel login'];\n    $c = curl_init('${url}');\n    curl_setopt_array($c, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($event), CURLOPT_TIMEOUT => 2, CURLOPT_RETURNTRANSFER => true,\n        CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . getenv('YAMORI_TOKEN')]]);\n    curl_exec($c);\n}`),
      snippet('Node.js', `export const yamoriLogin = (user, ok, ip) => fetch('${url}', {\n  method: 'POST', signal: AbortSignal.timeout(2000), headers: { Authorization: \`Bearer \${process.env.YAMORI_TOKEN}\` },\n  body: JSON.stringify({ logsource: { product: 'app', service: 'auth' }, time: new Date().toISOString(), action: 'login',\n    outcome: ok ? 'success' : 'failure', user, src_ip: ip, message: 'panel login' }),\n}).catch(() => {});`),
      snippet('Python', `import json, os, urllib.request\nfrom datetime import datetime, timezone\n\ndef yamori_login(user, ok, ip):\n    event = {"logsource": {"product": "app", "service": "auth"}, "time": datetime.now(timezone.utc).isoformat(), "action": "login",\n             "outcome": "success" if ok else "failure", "user": user, "src_ip": ip, "message": "panel login"}\n    req = urllib.request.Request("${url}", json.dumps(event).encode(),\n                                 {"Authorization": "Bearer " + os.environ["YAMORI_TOKEN"]})\n    try:\n        urllib.request.urlopen(req, timeout=2).close()\n    except OSError:\n        pass  # a login must work even if this server does not`)];
  }, done);
}

export function connections({ user }) {
  const list = h('div', {}, loading()), term = h('div'), sites = h('div');
  const admin = user.role === 'admin';
  const load = async () => {
    try {
      const { keys, pin } = await api('/keys');
      fill(term, h('div', { class: 'pad' }, h('p', { class: 'dim' }, t('Alerts, search and a live view, from your own computer or over SSH.')),
        snippet(t('Sign in once, then open the live view'), `yamori connect ${here()}\nyamori top`), pin && h('p', { class: 'key' }, t('Key of this server, which the terminal shows for comparison:'), ' ', h('code', { class: 'mono raw' }, pin))));
      fill(list, keys.length ? h('div', { class: 'scroll' }, h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Name', 'Rights', 'Owner', 'Last used', 'Valid until', ''].map((x) => h('th', {}, t(x))))),
        h('tbody', {}, keys.map((k) => h('tr', {}, h('td', {}, h('strong', { class: 'mono' }, k.name)), h('td', {}, t(RIGHTS[k.role])), h('td', {}, k.user), h('td', { class: 'num dim' }, k.last_used ? ago(k.last_used) : t('never')), h('td', { class: 'num dim' }, k.expires ? stamp(k.expires) : '–'),
          h('td', {}, button(t('Delete'), { class: 'quiet', onclick: async () => {
            if (!await ask(`${t('Delete')}: ${k.name}`, t('Whatever uses this key loses its access at once.'), t('Delete'))) return;
            try { await api(`/keys/${k.id}`, { method: 'DELETE' }); } catch (e) { toast(t('Not deleted'), e.message); }
            load();
          } }))))))) : empty(t('No keys yet.')));
      if (admin) {
        const { frames } = await api('/settings');
        fill(sites, frames ? h('ul', { class: 'rows' }, frames.split(' ').map((o) => h('li', {}, h('div', { class: 'row' }, h('span', { class: 'mono grow' }, o), button(t('Remove'), { class: 'quiet', onclick: async () => {
          try { await api('/settings', { method: 'PATCH', body: { frames: frames.split(' ').filter((x) => x !== o).join(' ') } }); } catch (e) { toast(t('Not saved'), e.message); }
          load();
        } }))))) : h('p', { class: 'pad dim' }, t('No other site may show Yamori.')));
      }
    } catch (e) { fill(list, problem(e)); }
  };
  const way = (title, text, action) => h('li', {}, h('div', { class: 'row' }, h('span', { class: 'grow' }, h('strong', {}, title), h('small', {}, text)), button(t('Set up'), { onclick: action })));
  load();
  return { el: [page(t('Connections'), t('Use Yamori from your admin panel, your programs and the terminal.')),
    LOCAL && h('p', { class: 'warn note' }, t('This address only works on this computer. Other machines need the https address of the server.')),
    panel(t('Your admin panel'), null, h('ul', { class: 'rows ways' },
      admin && way(t('Show Yamori in your panel'), t('A small window with the open alerts. One line of HTML.'), () => addFrame(load)),
      admin && way(t('Watch the logins of your panel'), t('Your panel reports each login, Yamori notices password guessing.'), () => addLogins(load)),
      way(t('Read Yamori from your program'), t('A key and an address that answers with JSON.'), () => addProgram(load, user.role)))),
    panel(t('Terminal'), null, term), panel(t('Keys'), null, list), admin && panel(t('Sites that may show Yamori'), null, sites)] };
}
