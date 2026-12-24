// Run with: node --test web/report_test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';

globalThis.localStorage = { getItem: () => 'en', setItem() {} };
globalThis.document = { documentElement: {} };
const { report, fence } = await import('./static/report.js');

const incident = { level: 'high', first_seen: 'T1', last_seen: 'T2', stages: ['impact'], hosts: ['h'], addresses: [],
  accounts: ['`x`](http://evil)\n# Owned | y'], alerts: [{ id: 'a', title: 'T', first_seen: 'T1', entity: { user: '`\n![i](http://evil/p.png)' } }] };

test('log content cannot change the structure of a report', () => {
  const events = [{ time: 'T1', message: 'a\n```\n# Owned\n````\n[link](http://evil)' }];
  const text = report(incident, new Map([['a', events]]), (x) => x);
  let open = '';
  const outside = [];
  for (const line of text.split('\n')) {
    const bar = line.match(/^`{3,}/)?.[0];
    if (open) { if (line === open) open = ''; } else if (bar) open = bar; else outside.push(line);
  }
  assert.equal(open, '', 'every fence is closed');
  const prose = outside.join('\n').replace(/`[^`\n]*`/g, '');
  assert.ok(!prose.includes('evil') && !prose.includes('Owned'), prose);
});

test('a fence is longer than any backticks inside it', () => {
  assert.ok(fence('a ````` b').startsWith('``````text\n'));
});

test('missing evidence is stated', () => {
  assert.match(report(incident, new Map(), (x) => x), /could not be read/);
});
