import { t } from '../i18n.js';
import { h, fill, api, count, severity, toast, since, stamp } from '../lib.js';
import { problem, loading, dialog, button } from '../ui.js';

const PACKS = {
  basic: ['Basic', 'Few alerts. For one or two servers and little time to watch them.'],
  balanced: ['Balanced', 'Adds the tested community rules for serious attacks. For someone who looks at the alerts every day.'],
  wide: ['Wide', 'Adds all community rules, also new and less certain ones. Expect more false alarms. For a security team or an investigation.'],
};
const AREAS = { linux: 'Linux', web: 'Web servers', windows: 'Windows', macos: 'macOS', cloud: 'Cloud', network: 'Network devices', other: 'Other programs' };
const extra = (s, pack, seen) => s.areas.filter((a) => a.seen === seen).map((a) => [t(AREAS[a.name]), a[pack] || 0]).filter(([, n]) => n);
const total = (s, pack) => extra(s, pack, true).reduce((n, [, x]) => n + x, s.own);

function choose(state, done) {
  let pack = state.pack, turn = 0, off = new Set();
  const detail = h('div', { class: 'pack-detail' }), out = h('div', { role: 'status' });
  const use = button(t('Use this pack'), { class: 'primary', onclick: async () => {
    use.disabled = attempt.disabled = true; fill(out, loading());
    try { done(await api('/packs', { method: 'PUT', body: { pack, off: [...off] } })); box.close(); toast(t('Rule pack is in use'), t(PACKS[pack][0])); } catch (e) { fill(out, problem(e)); show(false); }
  } });
  // The answer to an earlier choice may arrive late, so each attempt has a number.
  const attempt = button(t('Try it on the last 7 days'), { onclick: async () => {
    const mine = ++turn;
    attempt.disabled = true; fill(out, loading());
    try {
      const r = await api(`/packs/test?from=${since('7d')}`, { method: 'POST', body: { pack } });
      state.download = pack === 'basic' ? state.download : 0;
      if (mine !== turn) return;
      const more = r.then - r.now, left = h('b', { class: 'num' }), names = new Map(r.top.map((x) => [x.id, x]));
      // One loose rule often causes most of the noise. It starts switched off unless the reader wants it.
      off = new Set(r.top.filter((x) => x.count > 50 && x.count > more * 0.4).map((x) => x.id));
      const noisy = off.size > 0;
      const sum = () => { const n = more - [...off].reduce((a, id) => a + names.get(id).count, 0); fill(left, `${n > 0 ? '+' : ''}${count(n)}`); };
      sum(); show(false);
      fill(out, h('p', { class: 'pack-result' }, more !== 0 && [left, ' '], t(more === 0 ? 'The number of alerts would have been the same.' : 'alerts compared with now'), more !== 0 && h('span', { class: 'dim num' }, ` (${t('now')} ${count(r.now)})`)),
        noisy && h('p', { class: 'dim' }, t('One rule causes most of the noise here, so it starts switched off.')),
        r.top.length > 0 && h('ul', { class: 'rows pack-rows' }, r.top.map((x) => h('li', {}, h('label', { class: 'item' }, h('input', { type: 'checkbox', class: 'switch', role: 'switch', checked: !off.has(x.id), 'aria-label': `${t('In use')}: ${t(x.title)}`, onchange: (e) => { off[e.target.checked ? 'delete' : 'add'](x.id); sum(); } }), severity(x.level, false), h('span', { class: 'grow' }, t(x.title)), h('span', { class: 'num' }, `+${count(x.count)}`))))),
        h('p', { class: 'dim' }, r.truncated ? `${count(r.scanned)} ${t('events, back to')} ${stamp(r.from)}` : `${count(r.scanned)} ${t('checked')}`));
    } catch (e) { if (mine === turn) { fill(out, problem(e)); show(false); } }
  } }, 'play');
  const show = (clear = true) => {
    if (clear) { turn++; off = new Set(); fill(out); }
    use.disabled = attempt.disabled = pack === state.pack;
    const now = extra(state, pack, true), later = extra(state, pack, false), list = (x) => x.map(([name, n]) => `${name} ${count(n)}`).join(', ');
    fill(detail, h('dl', { class: 'facts' }, h('dt', {}, t('Bundled')), h('dd', {}, count(state.own)), now.length > 0 && [h('dt', {}, t('Added now')), h('dd', {}, list(now))], later.length > 0 && [h('dt', {}, t('Added with the first log')), h('dd', {}, list(later))]),
      pack !== 'basic' && state.download > 0 && h('p', { class: 'dim' }, `${t('The first time, this much is downloaded from GitHub:')} ${count(Math.ceil(state.download / 1e5) / 10)} MB. ${t('The rules come from the SigmaHQ project under the Detection Rule License 1.1.')}`));
  };
  const box = dialog(t('Rule pack'), [h('fieldset', { class: 'choices one' }, h('legend', { class: 'sr' }, t('Rule pack')), Object.entries(PACKS).map(([k, [name, text]]) => h('label', {}, h('input', { type: 'radio', name: 'pack', value: k, checked: k === pack, autofocus: k === pack, onchange: () => { pack = k; show(); } }),
    h('span', { class: 'grow' }, h('strong', {}, t(name), k === state.pack && h('span', { class: 'tag' }, t('In use'))), h('small', {}, t(text))), h('span', { class: 'num pack-count' }, h('b', {}, count(total(state, k))), ` ${t('rules')}`)))),
  detail, out, h('div', { class: 'actions' }, attempt, use)], { wide: true });
  show();
}

// packBar says which rules are loaded and lets an administrator choose others.
export function packBar(user, changed) {
  const bar = h('div', { class: 'pack-bar', hidden: true });
  const draw = (s) => {
    const seen = s.areas.filter((a) => a.seen && a.name !== 'other').map((a) => t(AREAS[a.name]));
    bar.hidden = false;
    fill(bar, h('p', {}, h('strong', {}, t(PACKS[s.pack][0])), ` · ${count(total(s, s.pack))} ${t('rules')}`, seen.length > 0 && h('span', { class: 'dim' }, ` · ${t('Logs arrive from:')} ${seen.join(', ')}`),
      s.pack !== 'basic' && s.download > 0 && h('span', { class: 'warn' }, ` · ${t('The community rules are not downloaded yet. Yamori tries again every hour.')}`)),
    user.role === 'admin' && button(t('Change the pack'), { hotkey: 'p', onclick: async () => { try { choose(await api('/packs'), (next) => { draw(next); changed(); }); } catch (e) { toast(t('Not saved'), e.message); } } }));
  };
  api('/packs').then(draw, () => {}); // the list below reports the same trouble
  return bar;
}
