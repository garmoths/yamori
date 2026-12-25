// Text and numbers as lights on a dot matrix board.
import { NAME } from './brand.js';
import { h, svg, count } from './lib.js';
import { calm } from './motion.js';

// Five columns of seven dots for each character, the lowest bit on top.
const FONT = {
  0: '3E5149453E', 1: '00427F4000', 2: '4261514946', 3: '2241494936', 4: '1814127F10', 5: '2745454539', 6: '3C4A494930', 7: '0171090503', 8: '3649494936', 9: '064949291E',
  A: '7E1111117E', B: '7F49494936', C: '3E41414122', D: '7F4141413E', E: '7F49494941', F: '7F09090901', G: '3E4149497A', H: '7F0808087F', I: '417F41', J: '2040413F01', K: '7F08142241', L: '7F40404040', M: '7F020C027F',
  N: '7F0408107F', O: '3E4141413E', P: '7F09090906', Q: '3E4151215E', R: '7F09192946', S: '4649494931', T: '01017F0101', U: '3F4040403F', V: '1F2040201F', W: '3F4038403F', X: '6314081463', Y: '0304780403', Z: '6151494543',
  ' ': '0000', '.': '60', ',': '8060', '-': '080808', ':': '36', '!': '5F', '&': '3649552250', '+': '08083E0808', '?': '0201510906',
};
// Accents as dots around the middle of the letter below them.
const MARKS = { '\u0307': [[0, -2]], '\u0308': [[-1, -2], [1, -2]], '\u0306': [[-1, -3], [1, -3], [0, -2]], '\u0302': [[-1, -2], [1, -2], [0, -3]], '\u0301': [[0, -2], [1, -3]], '\u0327': [[0, 7], [1, 8]] };

// bitmap returns the size of a text and the positions of its lights.
export function bitmap(text) {
  const on = [];
  let x = 0, middle = 0;
  for (const c of text.toUpperCase().normalize('NFD')) {
    if (MARKS[c]) { for (const [dx, y] of MARKS[c]) on.push([middle + dx, y]); continue; }
    const cols = (FONT[c] ?? FONT['?']).match(/../g).map((b) => parseInt(b, 16));
    if (x) x++;
    middle = x + (cols.length >> 1);
    cols.forEach((bits, i) => { for (let y = 0; y < 8; y++) if (bits >> y & 1) on.push([x + i, y]); });
    x += cols.length;
  }
  const ys = on.map(([, y]) => y), top = Math.min(0, ...ys);
  return { w: x, h: Math.max(6, ...ys) - top + 1, on: on.map(([a, b]) => [a, b - top]) };
}

const light = (x, y, on, order = x) => svg('circle', { cx: x + .5, cy: y + .5, r: .41, class: on ? 'on' : null, style: { '--n': order } });

export function word(text = NAME) {
  const b = bitmap(text);
  return svg('svg', { class: 'word', viewBox: `0 0 ${b.w} ${b.h}`, 'aria-hidden': 'true' }, b.on.map(([x, y]) => light(x, y, true)));
}

// digits is a number on the board. set(n) switches only the lights that differ.
export function digits(n = 0) {
  const board = svg('svg', { 'aria-hidden': 'true' }), text = h('span', { class: 'sr' }), el = h('span', { class: 'digits' }, board, text);
  let lights = [], width = 0;
  el.set = (v) => {
    const b = bitmap(count(v)), on = new Set(b.on.map(([x, y]) => `${x},${y}`));
    text.textContent = count(v);
    if (b.w !== width) {
      width = b.w; lights = [];
      for (let x = 0; x < b.w; x++) for (let y = 0; y < 7; y++) lights.push([`${x},${y}`, light(x, y, false, x + y)]);
      board.setAttribute('viewBox', `0 0 ${b.w} 7`);
      board.style.setProperty('--w', b.w);
      board.replaceChildren(...lights.map(([, c]) => c));
      board.getBoundingClientRect(); // without this the first lights would come on without a transition
    }
    for (const [at, c] of lights) c.classList.toggle('on', on.has(at));
  };
  el.set(n);
  return el;
}

// icon shown in the browser tab: the first letter of the name
export function favicon() {
  const b = bitmap([...NAME][0]), size = Math.max(b.w, b.h) + 4, dx = (size - b.w) / 2, dy = (size - b.h) / 2;
  const dots = b.on.map(([x, y]) => `<circle cx="${x + dx + .5}" cy="${y + dy + .5}" r=".46"/>`).join('');
  document.querySelector('link[rel=icon]')?.setAttribute('href', `data:image/svg+xml,${encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}"><rect width="${size}" height="${size}" rx="${size / 4}" fill="#0a0f0e"/><g fill="#eaf1ee">${dots}</g></svg>`)}`);
}

export const css = (el, name) => getComputedStyle(el).getPropertyValue(name).trim();

// canvas keeps a drawing sharp and in the size of its box. draw(ctx, width, height) runs on demand.
export function canvas(box, draw) {
  const el = h('canvas', { 'aria-hidden': 'true' }), ctx = el.getContext('2d');
  let w = 0, H = 0;
  const paint = () => { if (!w) return; ctx.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0); ctx.clearRect(0, 0, w, H); draw(ctx, w, H); };
  new ResizeObserver(([e]) => {
    w = Math.round(e.contentRect.width); H = Math.round(e.contentRect.height);
    el.width = w * devicePixelRatio; el.height = H * devicePixelRatio;
    paint();
  }).observe(box);
  const theme = () => { if (el.isConnected) paint(); else removeEventListener('theme', theme); };
  addEventListener('theme', theme);
  return { el, paint };
}

// frames calls step(ms since the last frame) until it returns false or the element is gone.
export function frames(el, step) {
  let running = false, last = 0;
  const tick = (now) => {
    if (!el.isConnected) { running = false; return; }
    running = step(Math.min(50, now - last)) !== false;
    last = now;
    if (running) requestAnimationFrame(tick);
  };
  return () => { if (!running) { running = true; last = performance.now(); requestAnimationFrame(tick); } };
}

// poster fills its box with a board that shows a text. Lights near the pointer glow, and
// signal('ok' | 'bad') sends a wave over the board.
export function poster(text = NAME) {
  const box = h('div', { class: 'poster', 'aria-hidden': 'true' }), b = bitmap(text);
  const pointer = { x: -1e4, y: -1e4, power: 0, goal: 0 }, waves = [];
  let grid = null, boot = 0;
  const lit = new Set(b.on.map(([x, y]) => x * 100 + y));
  const layout = (w, H) => {
    const narrow = w < 860, room = narrow ? w : w - Math.min(560, w * .42);
    const pitch = Math.max(5, Math.min(24, room / (b.w + 6))), cols = Math.ceil(w / pitch), rows = Math.ceil(H / pitch);
    return { pitch, cols, rows, x: Math.round((room / pitch - b.w) / 2), y: Math.round((narrow ? H * .16 : H / 2) / pitch - b.h / 2), w, H };
  };
  const { el, paint } = canvas(box, (ctx, w, H) => {
    if (!grid || grid.w !== w || grid.H !== H) grid = layout(w, H);
    const { pitch, cols, rows } = grid, off = css(box, '--off'), on = css(box, '--on'), levels = Array.from({ length: 12 }, () => new Path2D()), bright = new Path2D(), tinted = new Path2D();
    let tint = '';
    for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) {
      const x = (c + .5) * pitch, y = (r + .5) * pitch, isOn = lit.has((c - grid.x) * 100 + r - grid.y) && c >= grid.x;
      const d = Math.hypot(x - pointer.x, y - pointer.y) / (pitch * 7);
      let glow = d < 1 ? (1 - d) ** 2 * pointer.power : 0, colored = false;
      for (const v of waves) {
        const edge = Math.abs(Math.hypot(x - v.x, y - v.y) - v.r) / (pitch * 3);
        if (edge < 1) { glow = Math.max(glow, (1 - edge) * v.power); if (v.color && isOn) { colored = true; tint = v.color; } }
        else if (v.color && isOn && Math.hypot(x - v.x, y - v.y) < v.r) { colored = true; tint = v.color; }
      }
      const reached = isOn && (c - grid.x) / b.w * .7 < boot, size = pitch * (reached ? .4 : .13 + glow * .24);
      const path = reached ? (colored ? tinted : bright) : levels[Math.min(11, Math.floor(glow * 11))];
      path.moveTo(x + size, y); path.arc(x, y, size, 0, 7);
    }
    levels.forEach((p, i) => { ctx.globalAlpha = 1; ctx.fillStyle = off; ctx.fill(p); if (i) { ctx.globalAlpha = i / 14; ctx.fillStyle = on; ctx.fill(p); } });
    ctx.globalAlpha = 1; ctx.fillStyle = on; ctx.fill(bright);
    if (tint) { ctx.fillStyle = tint; ctx.fill(tinted); }
  });
  box.append(el);
  const start = frames(el, (ms) => {
    boot = Math.min(1, boot + ms / 900);
    pointer.power += (pointer.goal - pointer.power) * Math.min(1, ms / 90);
    for (const v of waves) { v.r += ms * v.speed; v.power = Math.max(0, 1 - v.r / v.reach); }
    for (let i = waves.length - 1; i >= 0; i--) if (waves[i].r > waves[i].reach) waves.splice(i, 1);
    paint();
    return boot < 1 || waves.length > 0 || Math.abs(pointer.goal - pointer.power) > .01;
  });
  const wave = (color, x, y) => {
    if (calm() || !grid) return;
    const cx = x ?? (grid.x + b.w / 2) * grid.pitch, cy = y ?? (grid.y + 3.5) * grid.pitch;
    waves.push({ x: cx, y: cy, r: 0, power: 1, color, reach: Math.hypot(grid.w, grid.H) * .8, speed: grid.w / 900 });
    start();
  };
  box.look = (e) => { if (calm() || e.pointerType === 'touch') return; const r = el.getBoundingClientRect(); pointer.x = e.clientX - r.left; pointer.y = e.clientY - r.top; pointer.goal = 1; start(); paint(); };
  box.away = () => { pointer.goal = 0; start(); };
  box.tap = (e) => { const r = el.getBoundingClientRect(); wave('', e.clientX - r.left, e.clientY - r.top); };
  box.signal = (kind) => { waves.length = 0; wave(css(box, kind === 'bad' ? '--critical' : '--good')); };
  if (calm()) boot = 1; else queueMicrotask(start);
  return box;
}
