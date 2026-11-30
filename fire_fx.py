"""
NetFire DNS — Fire effects
The flame artwork (app icon and the animated header logo come from the same
renderer, so they always match) and a small ember particle strip that reflects
the connection state.

Everything here is cosmetic and cheap: frames are rendered once, the ember
strip is a plain Tk canvas with a few dozen ovals, and animation stops when
Windows animations are turned off or the window is hidden.

Run this file directly to regenerate the icon files in assets/.
"""

from __future__ import annotations

import math
import os
import random
import sys
import tkinter as tk
from typing import List, Tuple

from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageOps

# ─── Colour helpers ──────────────────────────────────────────────────────────────


def hex_to_rgb(value: str) -> Tuple[int, int, int]:
    value = value.lstrip("#")
    return tuple(int(value[i:i + 2], 16) for i in (0, 2, 4))


def blend(a: str, b: str, t: float) -> str:
    """Mix two #rrggbb colours; t=0 → a, t=1 → b."""
    t = max(0.0, min(1.0, t))
    ra, ga, ba = hex_to_rgb(a)
    rb, gb, bb = hex_to_rgb(b)
    return "#%02x%02x%02x" % (round(ra + (rb - ra) * t),
                              round(ga + (gb - ga) * t),
                              round(ba + (bb - ba) * t))


def animations_enabled() -> bool:
    """Respect Windows' 'Show animations in Windows' accessibility setting."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        value = ctypes.c_int(1)
        SPI_GETCLIENTAREAANIMATION = 0x1042
        if ctypes.windll.user32.SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0,
                                                      ctypes.byref(value), 0):
            return bool(value.value)
    except Exception:
        pass
    return True


# ─── Flame renderer ──────────────────────────────────────────────────────────────

def _gradient(size: int, top: Tuple[int, int, int], bottom: Tuple[int, int, int]) -> Image.Image:
    grad = Image.linear_gradient("L").resize((size, size))
    return ImageOps.colorize(grad, top, bottom).convert("RGBA")


def _tongue(cx: float, base: float, w: float, h: float, lean: float,
            steps: int = 160) -> List[Tuple[float, float]]:
    """One flame tongue: a teardrop whose tip bends sideways by `lean`."""
    pts = []
    for i in range(steps):
        t = 2 * math.pi * i / steps
        x = math.sin(t) * abs(math.sin(t / 2)) ** 1.6
        y = math.cos(t)                         # 1 = tip, -1 = base
        top_weight = ((y + 1) / 2) ** 2
        x += lean * top_weight
        pts.append((cx + x * w / 2, base - (y + 1) / 2 * h))
    return pts


def _mask(size: int, polygons) -> Image.Image:
    m = Image.new("L", (size, size), 0)
    d = ImageDraw.Draw(m)
    for poly in polygons:
        d.polygon(poly, fill=255)
    return m


def render_flame(size: int = 1024, phase: float = 0.0, tile: bool = True) -> Image.Image:
    """
    The NetFire flame. `phase` (radians) moves the tongues and embers; every
    motion uses whole multiples of it, so phases 0..2π loop seamlessly.
    """
    S = size * 2                                  # supersample, then shrink
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ph = phase

    if tile:
        tile_mask = Image.new("L", (S, S), 0)
        inset, radius = S * 0.094, S * 0.186
        ImageDraw.Draw(tile_mask).rounded_rectangle(
            [inset, inset, S - inset, S - inset], radius=radius, fill=255)
        img.paste(_gradient(S, (38, 24, 18), (14, 9, 8)), (0, 0), tile_mask)
        # warm light thrown on the tile by the fire
        light = Image.new("L", (S, S), 0)
        ImageDraw.Draw(light).ellipse([S * 0.16, S * 0.52, S * 0.84, S * 1.02], fill=150)
        light = light.filter(ImageFilter.GaussianBlur(S * 0.09))
        light = ImageChops.multiply(light, tile_mask)
        img.paste((232, 89, 12, 255), (0, 0), light.point(lambda v: int(v * 0.55)))
        rim = Image.new("L", (S, S), 0)
        ImageDraw.Draw(rim).rounded_rectangle(
            [inset, inset, S - inset, S - inset], radius=radius, outline=255,
            width=max(2, int(S * 0.004)))
        img.paste((96, 52, 32, 255), (0, 0), rim)
    else:
        tile_mask = Image.new("L", (S, S), 255)

    cx, base = S * 0.5, S * 0.80

    def tongues(scale_w: float, scale_h: float, lift: float):
        return [
            # main
            _tongue(cx + S * 0.01 * math.sin(ph), base - lift,
                    S * 0.50 * scale_w, S * 0.62 * scale_h * (1 + 0.05 * math.sin(2 * ph)),
                    0.16 * math.sin(ph)),
            # left
            _tongue(cx - S * 0.115, base - lift,
                    S * 0.30 * scale_w, S * 0.40 * scale_h * (1 + 0.07 * math.sin(3 * ph + 1)),
                    -0.30 + 0.10 * math.sin(2 * ph + 1)),
            # right
            _tongue(cx + S * 0.125, base - lift,
                    S * 0.28 * scale_w, S * 0.36 * scale_h * (1 + 0.08 * math.sin(2 * ph + 2)),
                    0.32 + 0.10 * math.sin(3 * ph + 2)),
        ]

    def joined(polys, depth: float):
        """
        The tongues plus the convex hull of their lower parts: the base becomes
        one solid body without bulging past the tongues' own outline.
        """
        floor = max(y for poly in polys for _, y in poly)
        low = sorted({(round(x, 1), round(y, 1)) for poly in polys for x, y in poly
                      if y > floor - depth})
        hull: list = []
        for sweep in (low, low[::-1]):
            part: list = []
            for p in sweep:
                while len(part) >= 2 and ((part[-1][0] - part[-2][0]) * (p[1] - part[-2][1])
                                          - (part[-1][1] - part[-2][1]) * (p[0] - part[-2][0])) <= 0:
                    part.pop()
                part.append(p)
            hull.extend(part[:-1])
        return polys + ([hull] if len(hull) >= 3 else [])

    outer = _mask(S, joined(tongues(1.0, 1.0, 0), S * 0.20)).filter(ImageFilter.GaussianBlur(S * 0.002))
    middle = _mask(S, joined(tongues(0.66, 0.72, S * 0.012), S * 0.14)
                   ).filter(ImageFilter.GaussianBlur(S * 0.002))
    core = _mask(S, tongues(0.40, 0.48, S * 0.03)[:1]).filter(ImageFilter.GaussianBlur(S * 0.0025))

    # Glow
    glow = outer.filter(ImageFilter.GaussianBlur(S * 0.05))
    glow = ImageChops.multiply(glow, tile_mask)
    img.paste((255, 92, 18, 255), (0, 0), glow.point(lambda v: int(v * 0.85)))

    img.paste(_gradient(S, (255, 72, 12), (178, 28, 8)), (0, 0), outer)
    img.paste(_gradient(S, (255, 150, 40), (240, 92, 14)), (0, 0), middle)
    img.paste(_gradient(S, (255, 248, 210), (255, 196, 62)), (0, 0), core)

    # Embers rising above the tip
    embers = Image.new("L", (S, S), 0)
    ember_glow = Image.new("L", (S, S), 0)
    de, dg = ImageDraw.Draw(embers), ImageDraw.Draw(ember_glow)
    rng = random.Random(7)
    for k in range(6):
        offset = rng.random()
        speed = rng.choice((1, 2))
        pos = (offset + speed * ph / (2 * math.pi)) % 1.0
        x = cx + (rng.random() - 0.5) * S * 0.36 + math.sin(pos * 6 + k) * S * 0.025
        y = base - S * 0.50 - pos * S * 0.26
        r = S * 0.011 * (1 - pos * 0.6)
        alpha = int(255 * (1 - pos) ** 1.3)
        de.ellipse([x - r, y - r, x + r, y + r], fill=alpha)
        dg.ellipse([x - r * 3, y - r * 3, x + r * 3, y + r * 3], fill=alpha // 2)
    ember_glow = ImageChops.multiply(ember_glow.filter(ImageFilter.GaussianBlur(S * 0.008)), tile_mask)
    img.paste((255, 120, 30, 255), (0, 0), ember_glow)
    img.paste((255, 214, 120, 255), (0, 0), ImageChops.multiply(embers, tile_mask))

    return img.resize((size, size), Image.Resampling.LANCZOS)


def flame_frames(size: int, count: int = 16) -> List[Image.Image]:
    return [render_flame(size, 2 * math.pi * i / count) for i in range(count)]


# ─── Ember strip ─────────────────────────────────────────────────────────────────

_MODES = {
    #               spawn/frame  ember colours (birth → end)   heat colour   heat strength
    "disconnected": (0.22, ("#FFB347", "#E8590C"), "#E8590C", 0.30),
    "connecting":   (0.90, ("#FFE08A", "#F0B132"), "#F0B132", 0.55),
    "disconnecting": (0.55, ("#FFE08A", "#F0B132"), "#F0B132", 0.40),
    "connected":    (0.65, ("#FFF1C2", "#FF6A1A"), "#FF6A1A", 0.75),
    "error":        (0.30, ("#FF8A6B", "#DA373C"), "#DA373C", 0.45),
}


class EmberStrip(tk.Canvas):
    """A thin band of rising embers with a glowing horizon along the bottom."""

    MAX_PARTICLES = 48

    def __init__(self, master, bg: str, height: int = 26, scale: float = 1.0):
        super().__init__(master, height=height, bg=bg, highlightthickness=0, bd=0)
        self._bg = bg
        self._scale = max(1.0, scale)
        self._mode = "disconnected"
        self._particles: list = []
        self._heat_item = None
        self._heat_photo = None
        self._rng = random.Random()
        self.bind("<Configure>", lambda e: self._draw_heat())

    def set_mode(self, mode: str) -> None:
        if mode in _MODES and mode != self._mode:
            self._mode = mode
            self._draw_heat()

    def _draw_heat(self) -> None:
        """
        The glowing horizon, rendered once as a single image. Drawing it as
        hundreds of canvas lines made every frame redraw all of them, which
        cost ~9 ms a frame on its own.
        """
        from PIL import ImageTk
        width, height = self.winfo_width(), self.winfo_height()
        if width < 10:
            return
        _, _, colour, strength = _MODES[self._mode]
        bg, fg = hex_to_rgb(self._bg), hex_to_rgb(colour)
        across = Image.new("L", (width, 1))
        across.putdata([int(255 * math.sin(math.pi * (x + 0.5) / width) ** 1.5) for x in range(width)])
        up = Image.new("L", (1, height))
        up.putdata([int(255 * max(0.0, 1 - (height - 1 - y) / 6) * strength) for y in range(height)])
        mask = ImageChops.multiply(across.resize((width, height)), up.resize((width, height)))
        img = Image.new("RGB", (width, height), bg)
        img.paste(Image.new("RGB", (width, height), fg), (0, 0), mask)
        self._heat_photo = ImageTk.PhotoImage(img)
        if self._heat_item is None:
            self._heat_item = self.create_image(0, 0, anchor="nw", image=self._heat_photo)
        else:
            self.itemconfigure(self._heat_item, image=self._heat_photo)
        self.tag_lower(self._heat_item)

    def step(self) -> None:
        """Advance one frame (called by the app's animation timer)."""
        width, height = self.winfo_width(), self.winfo_height()
        if width < 10:
            return
        rate, (birth, end), _, _ = _MODES[self._mode]

        spawn = int(rate) + (1 if self._rng.random() < rate - int(rate) else 0)
        for _ in range(spawn):
            if len(self._particles) >= self.MAX_PARTICLES:
                break
            # embers start near the middle more often than at the edges
            x = width * (0.5 + (self._rng.random() - 0.5) * self._rng.random() * 1.9)
            size = self._rng.uniform(1.6, 3.2) * self._scale
            life = self._rng.randint(18, 40)
            item = self.create_oval(x, height - 3, x + size, height - 3 + size,
                                    fill=birth, outline="")
            self._particles.append([item, x, height - 3.0, self._rng.uniform(0.45, 1.1),
                                    self._rng.uniform(0, 6.28), 0, life, size])

        alive = []
        for p in self._particles:
            item, x, y, speed, wobble, age, life, size = p
            age += 1
            if age >= life or y < -4:
                self.delete(item)
                continue
            t = age / life
            y -= speed * self._scale
            x += math.sin(wobble + age * 0.25) * 0.35
            colour = blend(blend(birth, end, min(1.0, t * 1.4)), self._bg, t ** 1.6)
            self.coords(item, x, y, x + size, y + size)
            self.itemconfigure(item, fill=colour)
            alive.append([item, x, y, speed, wobble, age, life, size])
        self._particles = alive


# ─── Icon export ─────────────────────────────────────────────────────────────────

def export_icons(assets_dir: str) -> None:
    big = render_flame(1024, phase=0.9)
    big.save(os.path.join(assets_dir, "app_icon.png"))
    render_flame(256, phase=0.9).save(os.path.join(assets_dir, "app_logo_mini.png"))
    big.save(os.path.join(assets_dir, "app_icon.ico"),
             sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    export_icons(os.path.join(here, "assets"))
    print("icons written to assets/")
