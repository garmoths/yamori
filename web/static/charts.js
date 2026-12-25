import { t } from './i18n.js';
import { h, svg, hhmm, stamp, count, clock } from './lib.js';
import { canvas, css, frames } from './dots.js';
import { calm } from './motion.js';

// responsive redraws a chart when its width changes.
function responsive(box, draw) {
  let last = 0;
  new ResizeObserver(([e]) => { const w = Math.round(e.contentRect.width); if (w !== last && w >= 50) draw(last = w); }).observe(box);
  return box;
}

const label = (at, wide) => (wide ? stamp(at).slice(0, 5) : hhmm(at)); // days need a date, hours a time

// columns draws bars that grow to their value, events up and alerts down. Both return to the
// last heights, so an update moves only what changed.
function columns(box) {
  let up = [], down = [], nowUp = [], nowDown = [], geo = null, hover = -1, age = 0;
  const { el, paint } = canvas(box, (ctx) => {
    if (!geo) return;
    const { left, top, slot, base, end, n, lines = [] } = geo, gap = Math.min(4, Math.max(1, slot * .22)), wide = slot - gap;
    const rect = (x, y, w, tall, color) => { ctx.fillStyle = css(box, color); ctx.fillRect(x, y, w, tall); };
    if (hover >= 0) rect(left + hover * slot, top, slot, end - top, '--soft');
    for (const y of lines) rect(left, Math.round(base - y), slot * n, 1, '--line');
    const bars = (heights, color, from, to) => {
      const r = Math.min(3, wide / 2);
      ctx.fillStyle = css(box, color); ctx.beginPath();
      heights.forEach((v, i) => { if (v > .2) ctx.roundRect(left + i * slot + gap / 2, to < 0 ? from - v : from, wide, v, to < 0 ? [r, r, 0, 0] : [0, 0, r, r]); });
      ctx.fill();
    };
    bars(nowUp, '--bar', base, -1); bars(nowDown, '--critical', base + 3, 1);
    rect(left, base + 1, slot * n, 1, '--line2');
  });
  const run = frames(el, (ms) => {
    age += ms;
    let moving = false;
    const go = (now, goal) => goal.forEach((v, i) => {
      if (age < i * 9) { moving = true; return; } // from left to right
      now[i] += (v - now[i]) * Math.min(1, ms / 110);
      if (Math.abs(v - now[i]) > .3) moving = true; else now[i] = v;
    });
    go(nowUp, up); go(nowDown, down);
    paint();
    return moving;
  });
  return {
    el,
    set(g, a, b) {
      geo = g; up = a; down = b;
      if (nowUp.length !== a.length) { nowUp = a.map(() => 0); nowDown = b.map(() => 0); age = 0; }
      if (calm() || document.hidden) { nowUp = [...a]; nowDown = [...b]; paint(); } else run();
    },
    hover(i) { if (i !== hover) { hover = i; paint(); } },
  };
}

const tall = (v, max, room) => (v > 0 ? Math.max(2, v / max * room) : 0); // one event is still seen

// activity shows events and alerts on one time axis, each on its own scale: they differ by
// orders of magnitude, so a shared one would hide the alerts. The alerts say their highest value.
export function activity({ height = 120, open, ...first }) {
  const box = h('div', { class: 'chart' }), tip = h('div', { class: 'tip', hidden: true }), cols = columns(box), over = h('div', { class: 'over' });
  let data = first, width = 0;
  const draw = () => {
    if (!width) return;
    const { buckets, alerts, from, to } = data, w = width;
    const n = buckets.length, t0 = +new Date(from), step = (+new Date(to) - t0) / n, wide = step * n > 2 * 86400e3;
    const left = 46, top = 8, slot = (w - left) / n, room = alerts ? 36 : 0, base = top + height, end = base + room + 3, H = end + 24;
    const max = nice(Math.max(...buckets, 1)), amax = alerts ? Math.max(...alerts, 1) : 1, every = Math.ceil(n / Math.max(2, Math.floor((w - left) / 84)));
    const brush = svg('rect', { class: 'brush', y: top, height: end - top, width: 0 });
    let start = null, stop = 0;
    const at = (e) => Math.min(n - 1, Math.max(0, Math.floor((e.clientX - root.getBoundingClientRect().left - left) / slot)));
    const show = (i) => {
      tip.replaceChildren(h('strong', {}, wide ? stamp(t0 + i * step).slice(0, 11) : `${hhmm(t0 + i * step)} – ${hhmm(t0 + (i + 1) * step)}`), h('div', { class: 'num' }, `${count(buckets[i])} ${t('events')}`), alerts && h('div', { class: 'num' }, `${alerts[i]} ${t('alerts')}`) || '');
      tip.hidden = false; cols.hover(i);
      const cx = left + (i + .5) * slot, tw = tip.offsetWidth;
      tip.style.transform = `translateX(${cx + 14 + tw > w ? cx - tw - 14 : cx + 14}px)`;
    };
    const hide = () => { tip.hidden = true; cols.hover(-1); };
    const mark = () => { const a = Math.min(start, stop), b = Math.max(start, stop) + 1; brush.setAttribute('x', left + a * slot); brush.setAttribute('width', (b - a) * slot); };
    const choose = (a, b) => open(new Date(t0 + a * step), new Date(t0 + (b + 1) * step));
    const root = svg('svg', { viewBox: `0 0 ${w} ${H}`, height: H, role: 'group', 'aria-label': t('Events over time') },
      [max / 2, max].map((v) => svg('text', { x: left - 10, y: base - v / max * height + (v === max ? 9 : 5), 'text-anchor': 'end' }, short(v))),
      alerts && svg('text', { x: left - 10, y: end - 2, 'text-anchor': 'end' }, short(amax)),
      buckets.map((_, i) => i % every === 0 && i * slot < w - left - 34 && svg('text', { x: left + i * slot, y: H - 4 }, label(t0 + i * step, wide))),
      brush,
      buckets.map((v, i) => svg('rect', { class: 'band', x: left + i * slot, y: top, width: slot, height: end - top, tabindex: 0, role: 'button',
        'aria-label': `${stamp(t0 + i * step)}, ${count(v)} ${t('events')}${alerts ? `, ${alerts[i]} ${t('alerts')}` : ''}`, onfocus: () => show(i), onblur: hide, onkeydown: (e) => { if (e.key === 'Enter') choose(i, i); } })));
    // Dragging selects a period, a plain click a single column.
    root.addEventListener('pointerdown', (e) => { if (e.button) return; start = stop = at(e); root.setPointerCapture(e.pointerId); mark(); });
    root.addEventListener('pointermove', (e) => { show(at(e)); if (start !== null) { stop = at(e); mark(); } });
    root.addEventListener('pointerup', () => { if (start === null) return; const [a, b] = [Math.min(start, stop), Math.max(start, stop)]; start = null; choose(a, b); });
    root.addEventListener('pointercancel', () => { start = null; brush.setAttribute('width', 0); });
    root.addEventListener('pointerleave', hide);
    const busy = over.contains(document.activeElement); // keep the place of the keyboard
    const place = busy ? [...over.querySelectorAll('.band')].indexOf(document.activeElement) : -1;
    over.replaceChildren(root);
    if (place >= 0) over.querySelectorAll('.band')[place]?.focus();
    cols.set({ left, top, slot, base, end, n, lines: [height / 2, height] }, buckets.map((v) => tall(v, max, height)), (alerts || buckets).map((v) => (alerts ? tall(v, amax, room) : 0)));
  };
  box.append(cols.el, over, tip);
  box.update = (next) => { data = { ...data, ...next }; draw(); };
  return responsive(box, (w) => { width = w; draw(); });
}

// pulse is the small board in the footer: is anything arriving?
export function pulse(height = 36) {
  const box = h('div', { class: 'pulse', 'aria-hidden': 'true' }), cols = columns(box);
  let data = null, width = 0;
  const draw = () => {
    if (!data || !width) return;
    const n = data[0].length, slot = width / n, max = Math.max(...data[0], 1);
    cols.set({ left: 0, top: 0, slot, base: height, end: height + 10, n }, data[0].map((v) => tall(v, max, height)), data[1].map((v) => (v ? 6 : 0)));
  };
  box.append(cols.el);
  box.set = (events, alerts) => { data = [events, alerts]; draw(); };
  return responsive(box, (w) => { width = w; draw(); });
}

function nice(v) {
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 4, 6, 8, 10].map((m) => m * p).find((m) => m >= v && m % 2 === 0) ?? 10 * p;
}

const short = (v) => (v >= 10000 ? `${v / 1000}K` : count(v));

export function bars(items, { href, name = (k) => k, mono = false }) {
  const max = Math.max(...items.map((i) => i.count), 1);
  if (!items.length) return h('p', { class: 'dim pad' }, t('Nothing in this period.'));
  return h('div', { class: 'bars' }, items.map((i) => {
    const link = href?.(i.key);
    return h(link ? 'a' : 'div', { href: link, class: 'item', title: name(i.key) },
      h('span', { class: mono ? 'name mono' : 'name' }, name(i.key)), h('span', { class: 'num' }, count(i.count)), h('div', { class: 'track' }, h('i', { style: { width: `${i.count / max * 100}%` } })));
  }));
}

// waterfall puts rows of marks on one time axis. A row is { label, href, marks }, a mark
// { from, to, level, title, id }. head() moves the playhead; marks after it fade.
export function waterfall(rows, from, to, { heading = '', onpick } = {}) {
  const t0 = +new Date(from), len = Math.max(1000, +new Date(to) - t0), wide = len > 2 * 86400e3, fine = len < 600e3;
  const pos = (at) => (+new Date(at) - t0) / len * 100;
  const text = (at) => (wide ? stamp(at).slice(0, 5) : fine ? clock(at) : hhmm(at));
  const marks = [], line = h('i', { class: 'playhead', hidden: true });
  const el = h('div', { class: 'waterfall' },
    h('div', { class: 'wf-row wf-axis' }, h('span', { class: 'dim' }, heading), h('div', { class: 'wf-track' }, [0, .25, .5, .75].map((f) => h('span', { class: 'num', style: { left: `${f * 100}%` } }, text(t0 + f * len))))),
    rows.map((r, n) => h('div', { class: 'wf-row', style: { '--n': n } }, h('div', { class: 'wf-label' }, r.label), h('div', { class: 'wf-track' }, r.marks.map((m) => {
      const a = Math.max(0, pos(m.from)), b = Math.min(100, pos(m.to));
      const mark = h(r.href || m.href ? 'a' : 'button', { class: `mark bg-${m.level}`, href: m.href || r.href, type: r.href || m.href ? null : 'button', 'aria-label': m.title, title: m.title, style: { left: `${Math.min(a, 99)}%`, width: `${Math.max(0, b - a)}%` }, onclick: onpick && ((e) => { e.preventDefault(); onpick(m); }) });
      marks.push([+new Date(m.from), mark]);
      return mark;
    })))), h('div', { class: 'wf-row wf-head' }, h('span'), h('div', { class: 'wf-track' }, line)));
  el.head = (at) => {
    line.hidden = at === null;
    if (at !== null) line.style.left = `${Math.min(100, Math.max(0, pos(at)))}%`;
    for (const [when, m] of marks) m.classList.toggle('later', at !== null && when > at);
  };
  return el;
}

// graph draws who touched what: addresses, accounts, machines, left to right. step(n) shows
// only what was known after the first n alerts.
export function graph(columns, edges, href) {
  const box = h('div', { class: 'graph' });
  let shown = Infinity, paint = () => {};
  box.step = (n) => { shown = n; paint(); };
  return responsive(box, (w) => {
    const used = columns.filter((c) => c.nodes.length), rowH = 46, nodeH = 32;
    const nodeW = Math.min(210, (w - 28 * (used.length - 1)) / used.length), H = Math.max(...used.map((c) => c.nodes.length)) * rowH + 30;
    const place = new Map(), parts = [];
    used.forEach((c, ci) => c.nodes.forEach((node, i) => place.set(node.id, { x: used.length === 1 ? 0 : ci * (w - nodeW) / (used.length - 1), y: 30 + (H - 30 - c.nodes.length * rowH) / 2 + i * rowH + (rowH - nodeH) / 2, node, kind: c.kind })));
    const lines = edges.map((e) => {
      const a = place.get(e.from), b = place.get(e.to), x1 = a.x + nodeW, y1 = a.y + nodeH / 2, x2 = b.x, y2 = b.y + nodeH / 2, mid = (x2 - x1) / 2;
      const p = svg('path', { class: `edge st-${e.level}${e.active ? ' flowing' : ''}`, d: `M${x1} ${y1}C${x1 + mid} ${y1} ${x2 - mid} ${y2} ${x2} ${y2}` }, svg('title', {}, e.title));
      parts.push([e.first, e.steps, p]);
      return p;
    });
    const nodes = [...place.values()].map(({ x, y, node, kind }) => {
      const chars = Math.floor((nodeW - 22) / 8.2), name = node.label.length > chars ? `${node.label.slice(0, chars - 1)}…` : node.label;
      const g = svg(node.more ? 'g' : 'a', { class: 'node', href: node.more ? null : href(kind, node.id.slice(node.id.indexOf(':') + 1)) }, svg('title', {}, node.label),
        svg('rect', { x: x + .5, y: y + .5, width: nodeW - 1, height: nodeH - 1, rx: 10 }), svg('text', { x: x + 12, y: y + 20 }, name));
      parts.push([node.first, null, g]);
      return g;
    });
    box.replaceChildren(svg('svg', { viewBox: `0 0 ${w} ${H}`, height: H, role: 'group', 'aria-label': t('Attack graph') },
      used.map((c, ci) => svg('text', { class: 'colname', x: used.length === 1 ? 0 : ci * (w - nodeW) / (used.length - 1), y: 12 }, c.name)), lines, nodes));
    paint = () => { for (const [first, steps, el] of parts) { el.classList.toggle('later', first >= shown); el.classList.toggle('now', Boolean(steps?.includes(shown - 1))); } };
    paint();
  });
}
