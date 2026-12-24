import { t } from './i18n.js';
import { h, svg, hhmm, stamp, count, clock } from './lib.js';

// responsive redraws a chart when its width changes.
function responsive(box, draw) {
  let last = 0;
  new ResizeObserver(([e]) => { const w = Math.round(e.contentRect.width); if (w !== last && w >= 50) draw(last = w); }).observe(box);
  return box;
}

const label = (at, wide) => (wide ? stamp(at).slice(0, 5) : hhmm(at)); // days need a date, hours a time

// activity shows events and alerts as two charts on one time axis. They differ by orders of
// magnitude, so a second y axis would invite false comparisons.
export function activity({ buckets, alerts, from, to, open, height = 120 }) {
  const box = h('div', { class: 'chart' }), tip = h('div', { class: 'tip', hidden: true });
  const n = buckets.length, t0 = +new Date(from), step = (+new Date(to) - t0) / n, wide = step * n > 2 * 86400e3;
  return responsive(box, (w) => {
    const left = 40, top = 10, evBase = top + height, alH = alerts ? 30 : 0, alBase = evBase + (alerts ? 24 + alH : 0), H = alBase + 20;
    const plot = w - left, slot = plot / n, bw = Math.max(1, slot - 2);
    const max = nice(Math.max(...buckets, 1)), amax = alerts ? Math.max(...alerts, 1) : 1;
    const col = (cls, v, i, base, hgt) => v > 0 && svg('path', { class: cls, d: column(left + i * slot + 1, base, bw, Math.max(2, hgt)) });
    const every = Math.ceil(n / Math.max(2, Math.floor(plot / 84)));
    const brush = svg('rect', { class: 'brush', y: top, height: alBase - top, width: 0 });
    let start = null, end = 0;
    const at = (e) => Math.min(n - 1, Math.max(0, Math.floor((e.clientX - root.getBoundingClientRect().left - left) / slot)));
    const show = (i) => {
      tip.replaceChildren(h('strong', {}, wide ? stamp(t0 + i * step).slice(0, 11) : `${hhmm(t0 + i * step)} – ${hhmm(t0 + (i + 1) * step)}`), h('div', { class: 'num' }, `${count(buckets[i])} ${t('events')}`), alerts && h('div', { class: 'num' }, `${alerts[i]} ${t('alerts')}`) || '');
      tip.hidden = false;
      const cx = left + (i + .5) * slot, tw = tip.offsetWidth;
      tip.style.left = `${cx + 12 + tw > w ? cx - tw - 12 : cx + 12}px`;
    };
    const hide = () => { tip.hidden = true; };
    const mark = () => { const a = Math.min(start, end), b = Math.max(start, end) + 1; brush.setAttribute('x', left + a * slot); brush.setAttribute('width', (b - a) * slot); };
    const choose = (a, b) => open(new Date(t0 + a * step), new Date(t0 + (b + 1) * step));
    const root = svg('svg', { viewBox: `0 0 ${w} ${H}`, height: H, role: 'group', 'aria-label': t('Events over time') },
      [max / 2, max].map((v) => [svg('line', { class: 'grid', x1: left, x2: w, y1: evBase - v / max * height, y2: evBase - v / max * height }), svg('text', { x: left - 8, y: evBase - v / max * height + 4, 'text-anchor': 'end' }, short(v))]),
      svg('line', { class: 'axis', x1: left, x2: w, y1: evBase, y2: evBase }),
      alerts && [svg('line', { class: 'axis', x1: left, x2: w, y1: alBase, y2: alBase }), svg('text', { x: left, y: evBase + 16 }, `${t('Alerts')}, ${t('highest')} ${amax}`)],
      buckets.map((v, i) => col('ev', v, i, evBase, v / max * height)),
      alerts?.map((v, i) => col('al', v, i, alBase, v / amax * alH)),
      buckets.map((_, i) => i % every === 0 && i * slot < plot - 34 && svg('text', { x: left + i * slot, y: H - 4 }, label(t0 + i * step, wide))),
      brush,
      buckets.map((v, i) => svg('rect', { class: 'band', x: left + i * slot, y: top, width: slot, height: alBase - top, tabindex: 0, role: 'button',
        'aria-label': `${stamp(t0 + i * step)}, ${count(v)} ${t('events')}${alerts ? `, ${alerts[i]} ${t('alerts')}` : ''}`, onfocus: () => show(i), onblur: hide, onkeydown: (e) => { if (e.key === 'Enter') choose(i, i); } })));
    // Dragging selects a period, a plain click a single column.
    root.addEventListener('pointerdown', (e) => { if (e.button) return; start = end = at(e); root.setPointerCapture(e.pointerId); mark(); });
    root.addEventListener('pointermove', (e) => { show(at(e)); if (start !== null) { end = at(e); mark(); } });
    root.addEventListener('pointerup', () => { if (start === null) return; const [a, b] = [Math.min(start, end), Math.max(start, end)]; start = null; choose(a, b); });
    root.addEventListener('pointercancel', () => { start = null; brush.setAttribute('width', 0); });
    root.addEventListener('pointerleave', hide);
    box.replaceChildren(root, tip);
  });
}

function column(x, base, w, hgt) {
  const r = Math.min(3, w / 2, hgt);
  return `M${x} ${base}V${base - hgt + r}q0 ${-r} ${r} ${-r}h${w - 2 * r}q${r} 0 ${r} ${r}V${base}Z`;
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
    rows.map((r) => h('div', { class: 'wf-row' }, h('div', { class: 'wf-label' }, r.label), h('div', { class: 'wf-track' }, r.marks.map((m) => {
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
      const p = svg('path', { class: `edge st-${e.level}`, d: `M${x1} ${y1}C${x1 + mid} ${y1} ${x2 - mid} ${y2} ${x2} ${y2}` }, svg('title', {}, e.title));
      parts.push([e.first, e.steps, p]);
      return p;
    });
    const nodes = [...place.values()].map(({ x, y, node, kind }) => {
      const chars = Math.floor((nodeW - 20) / 7.3), name = node.label.length > chars ? `${node.label.slice(0, chars - 1)}…` : node.label;
      const g = svg(node.more ? 'g' : 'a', { class: 'node', href: node.more ? null : href(kind, node.id.slice(node.id.indexOf(':') + 1)) }, svg('title', {}, node.label),
        svg('rect', { x: x + .5, y: y + .5, width: nodeW - 1, height: nodeH - 1, rx: 7 }), svg('text', { x: x + 10, y: y + 20 }, name));
      parts.push([node.first, null, g]);
      return g;
    });
    box.replaceChildren(svg('svg', { viewBox: `0 0 ${w} ${H}`, height: H, role: 'group', 'aria-label': t('Attack graph') },
      used.map((c, ci) => svg('text', { class: 'colname', x: used.length === 1 ? 0 : ci * (w - nodeW) / (used.length - 1), y: 12 }, c.name)), lines, nodes));
    paint = () => { for (const [first, steps, el] of parts) { el.classList.toggle('later', first >= shown); el.classList.toggle('now', Boolean(steps?.includes(shown - 1))); } };
    paint();
  });
}
