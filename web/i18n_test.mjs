// Run with: node --test web/i18n_test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';

globalThis.localStorage = { getItem: () => 'tr', setItem() {} };
globalThis.document = { documentElement: {} };
const i18n = await import('./static/i18n.js'), { translated, keys } = i18n;

const dir = new URL('./static/', import.meta.url);
const files = [...readdirSync(dir), ...readdirSync(new URL('views/', dir)).map((f) => `views/${f}`)].filter((f) => f.endsWith('.js') && f !== 'i18n.js');
const source = files.map((f) => readFileSync(new URL(f, dir), 'utf8')).join('\n');

test('every fixed text has a Turkish translation', () => {
  const used = [...source.matchAll(/\bt\('((?:[^'\\]|\\.)*)'\)/g)].map((m) => m[1]);
  const choices = [...source.matchAll(/\bt\([^()']*(?:'[^']*'[^()']*)?\? '([^']*)' : '([^']*)'\)/g)].flatMap((m) => [m[1], m[2]]);
  const shortcuts = [...readFileSync(new URL('keys.js', dir), 'utf8').matchAll(/\], '([^']+)'\]/g)].map((m) => m[1]);
  assert.ok(used.length > 200 && shortcuts.length > 20);
  assert.deepEqual([...new Set([...used, ...choices, ...shortcuts])].filter((k) => k && !translated(k)), []);
});

test('no translation is left over', () => {
  const rules = readdirSync(new URL('../rules/', import.meta.url), { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).flatMap((d) => { const u = new URL(`../rules/${d}/`, import.meta.url); return readdirSync(u).map((f) => readFileSync(new URL(f, u), 'utf8')); }).join('\n');
  const go = readdirSync(new URL('../internal/', import.meta.url), { recursive: true }).filter((f) => f.endsWith('.go')).map((f) => readFileSync(new URL(`../internal/${f}`, import.meta.url), 'utf8')).join('\n');
  const all = `${source}\n${rules}\n${go}`.replace(/\s+/g, ' ');
  const left = keys.filter((k) => !all.includes(k) && !/^range /.test(k) && !all.includes(k.toLowerCase().replaceAll(' ', '_')));
  assert.deepEqual(left, []);
});

test('modules import only what exists and what they use', () => {
  const text = Object.fromEntries([...files, 'i18n.js'].map((f) => [f, readFileSync(new URL(f, dir), 'utf8')]));
  for (const [file, code] of Object.entries(text)) {
    for (const [, names, from] of code.matchAll(/import \{([^}]*)\} from '([^']+)'/g)) {
      const target = new URL(from, new URL(file, dir)).pathname.split('/static/')[1];
      for (const [name, local = name] of names.split(',').map((n) => n.trim().split(' as '))) {
        assert.match(text[target], new RegExp(`export (async )?(function|const|class) ${name}\\b`), `${file}: ${name} is not in ${target}`);
        assert.ok(code.match(new RegExp(`\\b${local}\\b`, 'g')).length > 1, `${file}: ${name} is not used`);
      }
    }
  }
});

test('every module parses', () => {
  for (const f of [...files, 'i18n.js']) {
    const r = spawnSync(process.execPath, ['--input-type=module', '--check'], { input: readFileSync(new URL(f, dir)), encoding: 'utf8' });
    assert.equal(r.status, 0, `${f}: ${r.stderr}`);
  }
});

test('the name of the product can change', () => {
  // Turkish endings depend on the vowels of a word, so none may follow the name.
  const { t } = i18n;
  assert.deepEqual(keys.map(t).filter((x) => /Yamori['’]/.test(x)), []);
  const code = files.filter((f) => f !== 'brand.js').map((f) => [f, readFileSync(new URL(f, dir), 'utf8').replace(/\/\/.*$/gm, '').replace(/\bt\('(?:[^'\\]|\\.)*'\)/g, '')]);
  assert.deepEqual(code.filter(([, c]) => /Yamori/.test(c)).map(([f]) => f), []);
});
