"""Draws the gecko at the top of the README: it walks in place, in three
dimensions, made of characters. Needs Pillow and the Menlo font of macOS.

    python3 docs/gecko.py

The gecko is a few hundred balls along its spine, legs and toes. Every frame is
lit from the upper left and turned into characters, denser where the light falls.
"""
from math import sin, cos, pi, sqrt
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

COLS, ROWS, FRAMES, SECONDS = 112, 34, 84, 7.0
STRIDES = 6                      # steps in one loop; a whole number closes it
CW, CH = 10, 18                  # pixels of one character, shown at half the size
SX, SY = 2, 4                    # samples per character
SCALE = 39.0                     # characters per unit of length
RAMP = " .:-=+*#%@"
TONE = [0, 0, 0, 1, 1, 1, 2, 2, 3, 3]   # colour of each of them
COLOURS = {"light": ("#8cc3e4", "#3f9ed6", "#0f73b3", "#074a78"), "dark": ("#2c6a94", "#3f97d0", "#74c0f0", "#dcf1ff")}
TILT = 1.02                      # the camera looks down at the back


def mix(a, b, t):
    return a + (b - a) * t


def curve(points, t):
    """Smooth value at t through (t, value) pairs."""
    for (a, x), (b, y) in zip(points, points[1:]):
        if t <= b:
            k = (t - a) / (b - a)
            return mix(x, y, k * k * (3 - 2 * k))
    return points[-1][1]


GIRTH = [(0, .012), (.12, .035), (.30, .075), (.42, .105), (.50, .150), (.62, .200), (.72, .170), (.79, .120), (.87, .190), (.93, .160), (1, .075)]


def spine(s, phase):
    """Point on the back, from the tip of the tail (0) to the snout (1)."""
    swing = curve([(0, .34), (.30, .20), (.50, .07), (.70, .05), (1, .09)], s)
    return -1.45 + 2.62 * s, swing * sin(2 * pi * (1.05 * s) - phase), .17


def limb(balls, a, b, c, r0, r1):
    """Two bones from the body over the knee to the foot."""
    for p, q, u, v in ((a, b, r0, mix(r0, r1, .5)), (b, c, mix(r0, r1, .5), r1)):
        for i in range(9):
            k = i / 8
            balls.append((*(mix(p[j], q[j], k) for j in range(3)), mix(u, v, k), 0))


def gecko(phase):
    balls = []
    for i in range(110):
        s = i / 109
        x, y, z = spine(s, phase)
        r = curve(GIRTH, s)
        balls.append((x, y, z * min(1, r * 9), r, 0))
    ahead = lambda s: [spine(s + .01, phase)[j] - spine(s - .01, phase)[j] for j in range(2)]
    for at, reach, lean, turn in ((.735, .43, .20, 0), (.515, .45, -.16, pi)):
        hx, hy, _ = spine(at, phase)
        for side in (1, -1):
            p = phase + turn + (0 if side > 0 else pi)
            stride, lift = .15 * cos(p), .13 * max(0, -sin(p))
            hip = (hx, hy + side * .10, .15)
            foot = (hx + lean + stride, hy + side * reach, .03 + lift)
            knee = (hx + lean * .1 + stride * .35, hy + side * reach * .62, .25 + lift * .6)
            limb(balls, hip, knee, foot, .082, .052)
            for n in range(5):
                a = side * (pi / 2) - side * (n - 1.7) * .70
                for k in (.45, .75, 1):
                    d = .185 * k
                    balls.append((foot[0] + cos(a) * d, foot[1] + sin(a) * d, foot[2], .044 if k == 1 else .030, 0))
    x, y, z = spine(.90, phase)
    dx, dy = ahead(.90)
    n = sqrt(dx * dx + dy * dy)
    dx, dy = dx / n, dy / n
    for side in (1, -1):
        balls.append((x - dy * side * .140, y + dx * side * .140, z + .100, .064, 1))
    return balls


def frame(t):
    yaw = .50 * sin(2 * pi * t)
    cy, sy, ct, st = cos(yaw), sin(yaw), cos(TILT), sin(TILT)
    w, h = COLS * SX, ROWS * SY
    ux, uy = SCALE * SX, SCALE * SY * CW / CH
    depth, light = [-9.0] * (w * h), [0.0] * (w * h)
    for x, y, z, r, eye in gecko(2 * pi * STRIDES * t):
        x += .13
        x, y = x * cy - y * sy, x * sy + y * cy
        px, py, pz = x, y * st + z * ct, z * st - y * ct
        cx, cyy = w / 2 + px * ux, h / 2 - (py - .07) * uy
        for j in range(max(0, int(cyy - r * uy)), min(h, int(cyy + r * uy) + 2)):
            ny = (cyy - j) / (r * uy)
            for i in range(max(0, int(cx - r * ux)), min(w, int(cx + r * ux) + 2)):
                nx = (i - cx) / (r * ux)
                q = 1 - nx * nx - ny * ny
                if q <= 0:
                    continue
                nz = sqrt(q)
                d = pz + nz * r
                if d > depth[j * w + i]:
                    depth[j * w + i] = d
                    lit = max(0, -.46 * nx + .55 * ny + .70 * nz)
                    light[j * w + i] = 1.3 if eye else .20 + .56 * lit + .26 * lit ** 7
    rows = []
    for j in range(ROWS):
        row = ""
        for i in range(COLS):
            v = sum(light[(j * SY + b) * w + i * SX + a] for a in range(SX) for b in range(SY)) / (SX * SY)
            row += RAMP[min(len(RAMP) - 1, int(v * len(RAMP)))]
        rows.append(row)
    return rows


def main():
    font = ImageFont.truetype("/System/Library/Fonts/Menlo.ttc", 17, index=1)
    frames = [frame(f / FRAMES) for f in range(FRAMES)]
    for theme, colours in COLOURS.items():
        images = []
        for rows in frames:
            image = Image.new("RGBA", (COLS * CW, ROWS * CH), colours[1] + "00")
            draw = ImageDraw.Draw(image)
            for j, row in enumerate(rows):
                for i, c in enumerate(row):
                    if c != " ":
                        draw.text((i * CW, (j + .8) * CH), c, font=font, fill=colours[TONE[RAMP.index(c)]], anchor="ls")
            images.append(image)
        images[0].save(Path(__file__).with_name(f"gecko-{theme}.webp"), save_all=True, append_images=images[1:],
                       duration=round(1000 * SECONDS / FRAMES), loop=0, lossless=True, quality=90, method=5)


if __name__ == "__main__":
    main()
