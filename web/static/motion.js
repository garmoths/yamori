// Movement that explains what changed. Everything here does nothing for people who asked
// their system for less motion.
import { h, count } from './lib.js';

const still = globalThis.matchMedia?.('(prefers-reduced-motion: reduce)');
export const calm = () => Boolean(still?.matches);

// spring samples a damped oscillation, so that CSS can use it as an easing.
function spring(damping, turns) {
  const w = turns * 2 * Math.PI, k = damping * w / Math.sqrt(1 - damping * damping);
  return `linear(${Array.from({ length: 31 }, (_, i) => { const x = i / 30; return i === 30 ? 1 : +(1 - Math.exp(-k * x) * (Math.cos(w * x) + k / w * Math.sin(w * x))).toFixed(3); }).join(', ')})`;
}
export const SPRING = spring(.62, 1.25);
export const SOFT = spring(.82, .95);
globalThis.document?.documentElement?.style?.setProperty('--spring', SPRING);
globalThis.document?.documentElement?.style?.setProperty('--soft-spring', SOFT);

// glide slides one marker between the choices of a group. The page is often built anew by a
// choice, so the last place is remembered under a key.
const places = new Map();
export function glide(group, key, find = '[aria-pressed="true"], [aria-current]') {
  const bar = h('i', { class: 'glider', 'aria-hidden': 'true' });
  group.prepend(bar);
  group.glide = () => {
    const on = group.querySelector(find);
    bar.hidden = !on;
    if (!on?.offsetWidth) return;
    const to = { transform: `translate(${on.offsetLeft}px, ${on.offsetTop}px)`, width: `${on.offsetWidth}px`, height: `${on.offsetHeight}px` }, from = places.get(key);
    places.set(key, to);
    Object.assign(bar.style, to);
    if (from && from.transform !== to.transform && !calm()) bar.animate([from, to], { duration: 460, easing: SOFT });
  };
  new ResizeObserver(() => requestAnimationFrame(group.glide)).observe(group);
  return group;
}

const FOCUS = 'a, button, input, select';
// flip redraws a list and moves its rows from where they were. Rows need a data-key.
// The keyboard stays on the control it was on.
export function flip(box, draw) {
  const old = new Map([...box.children].filter((e) => e.dataset.key).map((e) => [e.dataset.key, e.offsetTop]));
  const at = document.activeElement, row = box.contains(at) && at.closest('[data-key]'), n = row && [...row.querySelectorAll(FOCUS)].indexOf(at);
  draw();
  if (row) [...box.children].find((e) => e.dataset.key === row.dataset.key)?.querySelectorAll(FOCUS)[n]?.focus({ preventScroll: true });
  if (calm() || !old.size) return;
  for (const e of [...box.children].slice(0, 40)) {
    const was = old.get(e.dataset.key);
    if (!e.dataset.key) continue;
    if (was === undefined) e.animate([{ opacity: 0, transform: 'translateY(-14px)' }, { opacity: 1, transform: 'none' }], { duration: 380, easing: SOFT });
    else if (was !== e.offsetTop && Math.abs(was - e.offsetTop) < 900) e.animate([{ transform: `translateY(${was - e.offsetTop}px)` }, { transform: 'none' }], { duration: 420, easing: SOFT });
  }
}

// counter is a number whose digits roll to their new value.
export function counter(n = 0) {
  const face = h('span', { class: 'wheels', 'aria-hidden': 'true' }), text = h('span', { class: 'sr' }), el = h('span', { class: 'counter num' }, face, text);
  let shown = null;
  el.set = (v) => {
    if (v === shown) return;
    const next = [...count(v)], old = [...face.children];
    // Digits keep their place from the right, where the ones stand.
    face.replaceChildren(...next.map((c, i) => {
      if (!/\d/.test(c)) return h('span', {}, c);
      const was = old[old.length - next.length + i], wheel = was?.classList.contains('wheel') ? was : h('span', { class: 'wheel' }, h('i', {}, '0\n1\n2\n3\n4\n5\n6\n7\n8\n9'));
      return wheel;
    }));
    if (shown === null || old.length !== next.length) face.getBoundingClientRect();
    next.forEach((c, i) => face.children[i].style.setProperty('--v', c));
    text.textContent = count(v);
    shown = v;
  };
  el.set(n);
  return el;
}

// swap changes the page with a transition where the browser has one.
export function swap(change, kind = '') {
  if (calm() || document.hidden || !document.startViewTransition) { change(); return; }
  document.documentElement.dataset.swap = kind;
  const t = document.startViewTransition(change);
  t.ready.catch(() => {}); // a newer change took over
  t.finished.catch(() => {});
  return t;
}
