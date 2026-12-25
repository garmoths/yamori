// Words as lights on a dot matrix board.
import { NAME } from './brand.js';
import { h, svg } from './lib.js';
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

const light = (x, y, on, order = x) => svg('circle', { cx: x + .5, cy: y + .5, r: .45, class: on ? 'on' : null, style: { '--n': order } });

export function word(text = NAME) {
  const b = bitmap(text);
  return svg('svg', { class: 'word', viewBox: `0 0 ${b.w} ${b.h}`, 'aria-hidden': 'true' }, b.on.map(([x, y]) => light(x, y, true)));
}

// gecko is the logo. The drawing is mark.svg, which is also the icon in the browser tab.
export const gecko = () => svg('svg', { class: 'gecko', viewBox: '0 0 64 64', 'aria-hidden': 'true' }, svg('use', { href: '/mark.svg#gecko' }));

// The gecko in lights, for the board.
const GECKO = `
..............###........
.............#####.......
..#.#.#.....#######......
...###......#.###.#.#.#.#
...###......#######..###.
....###......#####...###.
.....###.....####...###..
......###########..###...
.......##############....
.........##########......
.........#######.........
.......##########........
.....#############.......
....####.#######.###.....
...###...######...###....
.####.....#####....####..
.###.......####.....###..
#.#.#......#####...#.#.#.
........#...####.........
.......##....###.........
.......##....###.........
.......###..####.........
........#######..........
.........#####...........`.trim().split('\n');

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

// poster fills its box with a board that shows a text. If there is room, the gecko climbs
// up from behind it. Lights near the pointer glow, and signal('ok' | 'bad') sends a wave over
// the board.
export function poster(text = NAME) {
  const box = h('div', { class: 'poster', 'aria-hidden': 'true' }), b = bitmap(text);
  const pointer = { x: -1e4, y: -1e4, power: 0, goal: 0 }, waves = [];
  let grid = null, boot = 0;
  const lit = new Set(b.on.map(([x, y]) => x * 100 + y)), size = { w: GECKO[0].length, h: GECKO.length };
  const layout = (w, H) => {
    const narrow = w < 860, room = narrow ? w : w - Math.min(560, w * .42);
    // In a narrow window the form stands below the board, and the space above it counts.
    const free = narrow ? box.nextElementSibling?.offsetTop ?? H : H, fit = Math.max(5, Math.min(24, room / (Math.max(b.w, size.w) + 6)));
    const both = size.h + 4 + b.h, small = Math.min(fit, free / (both + 6)), climber = small >= 7;
    const pitch = climber ? small : fit, tall = climber ? both : b.h, top = Math.round(((narrow && !climber ? H * .32 : free) / pitch - tall) / 2);
    return { pitch, cols: Math.ceil(w / pitch), rows: Math.ceil(H / pitch), x: Math.round((room / pitch - b.w) / 2), y: top + tall - b.h, climber: climber && { x: Math.round((room / pitch - size.w) / 2), y: top }, w, H };
  };
  const { el, paint } = canvas(box, (ctx, w, H) => {
    if (!grid || grid.w !== w || grid.H !== H) grid = layout(w, H);
    const { pitch, cols, rows } = grid, off = css(box, '--off'), on = css(box, '--on'), levels = Array.from({ length: 12 }, () => new Path2D()), bright = new Path2D(), tinted = new Path2D(), animal = new Path2D();
    // Each step of the climb mirrors the drawing, so the legs and the tail swing.
    const left = Math.round((1 - boot) ** 2 * (size.h + 2)), mirrored = left % 6 > 2;
    const onGecko = (c, r) => { const x = c - grid.climber.x, y = r - grid.climber.y - left; return GECKO[y]?.[mirrored ? size.w - 1 - x : x] === '#'; };
    let tint = '';
    for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) {
      const x = (c + .5) * pitch, y = (r + .5) * pitch, isWord = lit.has((c - grid.x) * 100 + r - grid.y) && c >= grid.x && r >= grid.y, isAnimal = grid.climber && r < grid.y - 2 && onGecko(c, r), isOn = isWord || isAnimal;
      const d = Math.hypot(x - pointer.x, y - pointer.y) / (pitch * 7);
      let glow = d < 1 ? (1 - d) ** 2 * pointer.power : 0, colored = false;
      for (const v of waves) {
        const edge = Math.abs(Math.hypot(x - v.x, y - v.y) - v.r) / (pitch * 3);
        if (edge < 1) { glow = Math.max(glow, (1 - edge) * v.power); if (v.color && isOn) { colored = true; tint = v.color; } }
        else if (v.color && isOn && Math.hypot(x - v.x, y - v.y) < v.r) { colored = true; tint = v.color; }
      }
      const reached = isAnimal || isWord && (c - grid.x) / b.w * .4 < boot, radius = pitch * (reached ? .4 : .13 + glow * .24);
      const path = reached ? (colored ? tinted : isAnimal ? animal : bright) : levels[Math.min(11, Math.floor(glow * 11))];
      path.moveTo(x + radius, y); path.arc(x, y, radius, 0, 7);
    }
    levels.forEach((p, i) => { ctx.globalAlpha = 1; ctx.fillStyle = off; ctx.fill(p); if (i) { ctx.globalAlpha = i / 14; ctx.fillStyle = on; ctx.fill(p); } });
    ctx.globalAlpha = 1; ctx.fillStyle = on; ctx.fill(bright);
    ctx.fillStyle = css(box, '--accent'); ctx.fill(animal);
    if (tint) { ctx.fillStyle = tint; ctx.fill(tinted); }
  });
  box.append(el);
  const start = frames(el, (ms) => {
    boot = Math.min(1, boot + ms / 1500);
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
