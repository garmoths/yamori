// Keyboard shortcuts. A control says its own key with hot('n'): the key presses the control
// wherever it is on the page, and combo('n') shows it. So no key works that is not on screen.
import { t } from './i18n.js';
import { h } from './lib.js';

const MAC = /Mac|iP/.test(globalThis.navigator?.platform ?? '');
export const FIND = MAC ? ['⌘', 'K'] : ['Ctrl', 'K'];
export const SEND = MAC ? ['⌘', '↵'] : ['Ctrl', '↵'];
export const SAVE = MAC ? ['⌘', 'S'] : ['Ctrl', 'S'];

export const hot = (key) => ({ 'data-hotkey': key, 'aria-keyshortcuts': key });
export const combo = (...keys) => h('span', { class: 'combo', 'aria-hidden': 'true' }, keys.map((k) => h('kbd', {}, k)));

// After g, one letter opens a page.
export const PAGES = { o: 'overview', i: 'incidents', a: 'alerts', e: 'search', m: 'assets', r: 'rules', c: 'coverage', b: 'threats', l: 'sources', p: 'connections', u: 'users', h: 'audit', s: 'settings' };
const LETTERS = Object.fromEntries(Object.entries(PAGES).map(([k, p]) => [p, k]));
export const pageKey = (page) => LETTERS[page];

// Letters without Ctrl can be switched off: speech input and shaky hands press them by accident.
export const letters = () => localStorage.getItem('letters') !== 'off';
export const setLetters = (on) => localStorage.setItem('letters', on ? 'on' : 'off');

// plain makes the key independent of caps lock and of the two letters i of a Turkish keyboard.
export const plain = (key) => ({ ı: 'i', İ: 'i', I: 'i' }[key] ?? (key.length === 1 ? key.toLowerCase() : key));

const visible = (el) => el.getClientRects().length > 0 && !el.disabled;
const press = (el) => (el.matches('input, textarea') ? el.focus() : el.click());
// The first control of every row of a list.
const rows = (main) => [...main.querySelectorAll('.incidents > li, .rows > li, .grid tbody tr, .events > details, .wf-label')].map((r) => r.querySelector('a[href], button, summary')).filter((x) => x && visible(x));

// listen handles keys that belong to controls on the page. It returns true if one did.
export function local(e, main) {
  const key = plain(e.key);
  const own = [...document.querySelectorAll('#toasts [data-hotkey]'), ...main.querySelectorAll('[data-hotkey]')].find((x) => x.dataset.hotkey === key && visible(x));
  if (own) { e.preventDefault(); press(own); return true; }
  if (/^[1-9]$/.test(key)) { main.querySelector('.pills[data-digits]')?.querySelectorAll('button')[key - 1]?.click(); return true; }
  if (key === 'j' || key === 'k') {
    const all = rows(main), at = all.indexOf(document.activeElement);
    all[at < 0 ? 0 : Math.min(all.length - 1, Math.max(0, at + (key === 'j' ? 1 : -1)))]?.focus();
    return true;
  }
  if (key === 'Escape' && !main.querySelector('.editor textarea:not([readonly])')) { main.querySelector('.crumb')?.click(); return true; }
  return false;
}
// jump shows where g leads and waits for the letter.
export function jump(pages, go) {
  const known = pages.filter(([p]) => pageKey(p));
  const box = h('div', { class: 'jump', role: 'note' }, h('p', {}, t('Go to')), h('div', {}, known.map(([p, label]) => h('a', { href: `#/${p}`, onclick: () => end() }, combo(pageKey(p)), t(label)))));
  const end = () => { clearTimeout(timer); box.remove(); removeEventListener('keydown', next, true); removeEventListener('pointerdown', outside, true); };
  const next = (e) => {
    if (['Shift', 'CapsLock'].includes(e.key)) return;
    end();
    if (e.metaKey || e.ctrlKey || e.altKey || e.key === 'Tab') return;
    e.preventDefault(); e.stopPropagation();
    const page = PAGES[plain(e.key)];
    if (known.some(([p]) => p === page)) go(`#/${page}`);
  };
  const outside = (e) => { if (!box.contains(e.target)) end(); };
  const timer = setTimeout(end, 6000);
  addEventListener('keydown', next, true); addEventListener('pointerdown', outside, true);
  document.body.append(box);
}

const HELP = [
  ['Everywhere', [[FIND, 'Find a page, a machine or a command'], [['g'], 'Go to a page, then its letter'], [['/'], 'Search'], [['j', 'k'], 'Next or previous row'], [['↵'], 'Open it'], [['1', '–', '5'], 'Choose a tab or a period'], [['Esc'], 'Back or close'], [['t'], 'Switch theme'], [['?'], 'Keyboard shortcuts']]],
  ['Rules and sources', [[['n'], 'Add something new'], [SEND, 'Send a comment, test a rule'], [SAVE, 'Save the rule'], [['p'], 'Change the pack']]],
  ['Alerts and incidents', [[['a'], 'Assign to me'], [['i'], 'Investigating'], [['r'], 'Resolved'], [['f'], 'False positive'], [['o'], 'Open again'], [['z'], 'Undo'], [['x'], 'Select alert'], [['w'], 'Whole incident'], [['m'], 'Mute'], [['c'], 'Write a comment'], [['d'], 'Download the report'], [['p'], 'Play the attack']]],
];
export function keymap() {
  const box = h('input', { type: 'checkbox', class: 'switch', role: 'switch', checked: letters(), onchange: (e) => setLetters(e.target.checked) });
  return [h('div', { class: 'keymap' }, HELP.map(([title, list]) => h('section', {}, h('h3', {}, t(title)), h('ul', {}, list.map(([keys, label]) => h('li', {}, h('span', {}, t(label)), h('span', { class: 'combo' }, keys.map((k) => (k === '–' ? k : h('kbd', {}, k)))))))))),
    h('label', { class: 'setting' }, h('span', {}, h('strong', {}, t('Shortcuts of a single letter')), h('small', { class: 'dim' }, t('Switch them off if you use speech input.'))), box)];
}
