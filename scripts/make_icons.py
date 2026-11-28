"""Génère les icônes d'Aegis (.ico multi-tailles et PNG) à partir du dessin de ui/icon.svg.

Usage : python scripts/make_icons.py   (dépend de Pillow)
Sortie : packaging/icons/aegis.ico, aegis-256.png, aegis-512.png

Le dessin est reproduit géométriquement (PIL ne rend pas le SVG) : fond arrondi sombre,
bouclier doré, coche. Garder ce script synchronisé si ui/icon.svg change.
"""

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "packaging" / "icons"
SS = 16  # supersampling : dessin 1024 px puis réduction (anticrénelage)
BASE = 64  # viewBox du SVG


def p(x, y):
    return (x * SS, y * SS)


def shield_points():
    # Contour du bouclier, courbes de Bézier du SVG approximées par des segments.
    pts = [(32, 8), (52, 16), (52, 30)]
    bez = [(52, 43.6), (43.3, 53.1), (32, 56.5)]
    start = (52, 30)
    pts += bez_points(start, bez[0], bez[1], bez[2])
    pts += bez_points((32, 56.5), (20.7, 53.1), (12, 43.6), (12, 30))
    pts += [(12, 16)]
    return [p(x, y) for x, y in pts]


def bez_points(p0, c1, c2, p1, steps=24):
    out = []
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1 - t
        x = mt**3 * p0[0] + 3 * mt * mt * t * c1[0] + 3 * mt * t * t * c2[0] + t**3 * p1[0]
        y = mt**3 * p0[1] + 3 * mt * mt * t * c1[1] + 3 * mt * t * t * c2[1] + t**3 * p1[1]
        out.append((x, y))
    return out


def render(size_px):
    canvas = Image.new("RGBA", (BASE * SS, BASE * SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(canvas)
    d.rounded_rectangle([0, 0, BASE * SS - 1, BASE * SS - 1], radius=14 * SS, fill=(18, 20, 23, 255))
    gold = (232, 178, 96, 255)
    d.line(shield_points() + [shield_points()[0]], fill=gold, width=3 * SS, joint="curve")
    d.line([p(23, 31), p(29, 37), p(42, 23)], fill=(244, 196, 120, 255), width=4 * SS, joint="curve")
    for x, y in [(23, 31), (42, 23)]:
        r = 2 * SS
        d.ellipse([x * SS - r, y * SS - r, x * SS + r, y * SS + r], fill=(244, 196, 120, 255))
    return canvas.resize((size_px, size_px), Image.LANCZOS)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    big = render(512)
    big.save(OUT / "aegis-512.png")
    render(256).save(OUT / "aegis-256.png")
    sizes = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    render(256).save(OUT / "aegis.ico", format="ICO", sizes=sizes)
    print("écrit :", ", ".join(sorted(f.name for f in OUT.iterdir())))


if __name__ == "__main__":
    main()
