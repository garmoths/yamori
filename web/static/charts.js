import { t } from './i18n.js';
import { h, svg, hhmm, count } from './lib.js';

// Two charts share one time axis. Events and alerts differ by orders of magnitude, so a
// second y axis would invite false comparisons.
export function activity(stats, from, to, open) {
  const box = h('div', { class: 'chart' });
  const tip = h('div', { class: 'tip', hidden: true });
  const n = stats.buckets.length;
  const t0 = +new Date(from), span = (+new Date(to) - t0) / n;
  const draw = (w) => {
    if (w < 50) return;
    const left = 44, top = 14, evH = 130, gap = 26, alH = 34, H = top + evH + gap + alH + 20;
    const plot = w - left, slot = plot / n, bw = Math.min(24, Math.max(1, slot - 2));
    const x = (i) => left + i * slot + (slot - bw) / 2;
    const max = nice(Math.max(...stats.buckets, 1)), amax = Math.max(...stats.alert_buckets, 1);
    const evBase = top + evH, alBase = evBase + gap + alH;
    const col = (cls, i, base, hgt) => hgt > 0 && svg('path', { class: cls, d: column(x(i), base, bw, Math.max(2, hgt)) });
    const every = Math.ceil(n / Math.max(2, Math.floor(plot / 90)));
    const root = svg('svg', { viewBox: `0 0 ${w} ${H}`, height: H, role: 'group', 'aria-label': 'Events and alerts over time' },
      [0, max / 2, max].map((v) => [
        svg('line', { class: 'grid', x1: left, x2: w, y1: evBase - v / max * evH, y2: evBase - v / max * evH }),
        svg('text', { x: left - 8, y: evBase - v / max * evH + 4, 'text-anchor': 'end' }, short(v))]),
      svg('line', { class: 'grid', x1: left, x2: w, y1: alBase, y2: alBase }),
      svg('text', { x: left, y: evBase + gap - 6 }, t('Alerts')),
      svg('text', { x: left - 8, y: alBase - alH + 6, 'text-anchor': 'end' }, String(amax)),
      stats.buckets.map((v, i) => col('ev', i, evBase, v / max * evH)),
      stats.alert_buckets.map((v, i) => col('al', i, alBase, v / amax * alH)),
      stats.buckets.map((_, i) => i % every === 0 && svg('text', { x: left + i * slot, y: H - 4 }, hhmm(t0 + i * span))),
      stats.buckets.map((v, i) => {
        const a = t0 + i * span, label = `${hhmm(a)} to ${hhmm(a + span)}, ${count(v)} events, ${stats.alert_buckets[i]} alerts`;
        const show = () => {
          tip.replaceChildren(h('strong', {}, `${hhmm(a)} – ${hhmm(a + span)}`), h('div', { class: 'num' }, `${count(v)} ${t('events')}`), h('div', { class: 'num' }, `${stats.alert_buckets[i]} ${t('alerts')}`));
          tip.hidden = false;
          const cx = 18 + left + i * slot + slot / 2, tw = tip.offsetWidth;
          tip.style.left = `${Math.min(Math.max(4, cx + 12 + tw > w + 18 ? cx - tw - 12 : cx + 12), w + 18)}px`;
          tip.style.top = '22px';
        };
        const hide = () => { tip.hidden = true; };
        const go = () => open(new Date(a), new Date(a + span));
        return svg('rect', { class: 'band', x: left + i * slot, y: top, width: slot, height: alBase - top, tabindex: 0, role: 'button', 'aria-label': label,
          onmouseenter: show, onfocus: show, onmouseleave: hide, onblur: hide, onclick: go, onkeydown: (e) => { if (e.key === 'Enter') go(); } });
      }));
    box.replaceChildren(root, tip);
  };
  let last = 0;
  new ResizeObserver(([e]) => { const w = Math.round(e.contentRect.width); if (w !== last) draw(last = w); }).observe(box);
  return box;
}

function column(x, base, w, hgt) {
  const r = Math.min(4, w / 2, hgt);
  return `M${x} ${base}V${base - hgt + r}q0 ${-r} ${r} ${-r}h${w - 2 * r}q${r} 0 ${r} ${r}V${base}Z`;
}

function nice(v) {
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 4, 5, 10].map((m) => m * p).find((m) => m >= v && m % 2 === 0) ?? 10 * p;
}

const short = (v) => (v >= 10000 ? `${v / 1000}K` : count(v));

export function bars(items, { href, name = (k) => k, mono = false }) {
  const max = Math.max(...items.map((i) => i.count), 1);
  if (!items.length) return h('p', { class: 'empty' }, t('Nothing in this period.'));
  return h('div', { class: 'bars' }, items.map((i) => {
    const fill = h('div', { class: 'fill' });
    fill.style.width = `${i.count / max * 100}%`;
    const link = href?.(i.key);
    return h(link ? 'a' : 'div', { href: link, class: link ? null : 'item', title: name(i.key) },
      h('span', { class: mono ? 'name mono' : 'name' }, name(i.key)), h('span', { class: 'num' }, count(i.count)), h('div', { class: 'track' }, fill));
  }));
}
