"""Draws the app icon: a 3x3 board grid with one highlighted cell (the human-gated action). Run: python3 scripts/make-icon.py"""
from pathlib import Path
from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "Blueboard/Resources/Assets.xcassets/AppIcon.appiconset"
S = 1024

def draw(bg, cell, accent, transparent=False):
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0) if transparent else bg)
    if not transparent:
        # Soft vertical shade, top lighter.
        top = tuple(min(255, c + 18) for c in bg[:3])
        for y in range(S):
            t = y / S
            row = tuple(int(top[i] * (1 - t) + bg[i] * t) for i in range(3)) + (255,)
            ImageDraw.Draw(img).line([(0, y), (S, y)], fill=row)
    d = ImageDraw.Draw(img)
    size, gap = 196, 44
    total = size * 3 + gap * 2
    x0 = y0 = (S - total) // 2
    for r in range(3):
        for c in range(3):
            x, y = x0 + c * (size + gap), y0 + r * (size + gap)
            fill = accent if (r, c) == (1, 2) else cell
            d.rounded_rectangle([x, y, x + size, y + size], radius=44, fill=fill)
    return img

draw((22, 72, 168, 255), (255, 255, 255, 235), (255, 196, 61, 255)).convert("RGB").save(OUT / "icon-light.png")
draw((14, 20, 34, 255), (110, 160, 255, 255), (255, 196, 61, 255), transparent=True).save(OUT / "icon-dark.png")
draw((0, 0, 0, 255), (200, 200, 200, 255), (255, 255, 255, 255), transparent=True).convert("LA").save(OUT / "icon-tinted.png")
print("wrote", OUT)
