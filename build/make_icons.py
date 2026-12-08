"""Значки Enigma (инструмент разработчика; готовые файлы лежат в репозитории, на сборке не запускается).

Знак — по картинке владельца: шесть изометрических полос, рёбра выровнены точно по сетке (вертикаль, ±30°).
Запуск: python3 build/make_icons.py — пишет ui/icons (monogram.svg, app.ico, enigma.svg), то же для Android
(assets/ui/monogram.svg, drawable ic_launcher_fg / ic_launcher_mono / ic_stat, цвет фона значка).
Нужны rsvg-convert и Pillow (только для app.ico)."""
import math
import os

import numpy as np
T = math.tan(math.radians(30))
# фигуры: вершины (по обводке, масштаб 1000) и тип каждого ребра i -> i+1: V — вертикаль, P — +30°, M — −30°
SHAPES = {
 "cA": ([(398,155),(545,73),(640,128),(493,210),(493,688),(398,740)], "PMPVPV"),
 "cB": ([(258,480),(345,430),(750,662),(900,578),(900,686),(760,768)], "PMPVPM"),
 "cC": ([(493,462),(800,285),(890,337),(493,566)], "PMPV"),
 "pD": ([(88,330),(240,247),(730,530),(650,600),(238,363),(88,446)], "PMPMPV"),
 "pE": ([(493,335),(597,283),(597,862),(440,945),(350,893),(493,810)], "PVPMPV"),
 "pF": ([(98,690),(190,742),(493,567),(493,462)], "MPVP"),
}
# общие линии: одинаковые x у разных фигур (колонки сетки) — склеиваем
SAME_X = [[("cA",0),("cA",5)], [("cA",3),("cA",4),("cC",0),("cC",3),("pE",0),("pE",5),("pF",2),("pF",3)],
          [("pE",1),("pE",2)], [("cB",3),("cB",4)]]
names = list(SHAPES)
idx = {}
for n in names:
    for i in range(len(SHAPES[n][0])):
        idx[(n, i)] = len(idx)
N = len(idx); rows, rhs = [], []
def add(coefs, b, w):
    r = np.zeros(2 * N)
    for k, c in coefs: r[k] = c
    rows.append(r * w); rhs.append(b * w)
W = 50.0
for n in names:
    pts, kinds = SHAPES[n]
    for i, (x, y) in enumerate(pts):
        k = idx[(n, i)]
        add([(2*k, 1)], x, 1); add([(2*k+1, 1)], y, 1)
        j = idx[(n, (i + 1) % len(pts))]
        e = kinds[i]
        if e == "V":
            add([(2*k, 1), (2*j, -1)], 0, W)
        else:  # P: y_j - y_i = -T (x_j - x_i); M: y_j - y_i = +T (x_j - x_i)
            s = -T if e == "P" else T
            add([(2*j+1, 1), (2*k+1, -1), (2*j, -s), (2*k, s)], 0, W)
for grp in SAME_X:
    a = idx[grp[0]]
    for g in grp[1:]:
        add([(2*a, 1), (2*idx[g], -1)], 0, W)
sol = np.linalg.lstsq(np.array(rows), np.array(rhs), rcond=None)[0]
P = {n: [(sol[2*idx[(n, i)]], sol[2*idx[(n, i)]+1]) for i in range(len(SHAPES[n][0]))] for n in names}
xs = [p[0] for v in P.values() for p in v]; ys = [p[1] for v in P.values() for p in v]
cx, cy = (min(xs)+max(xs))/2, (min(ys)+max(ys))/2
H = max(ys) - min(ys)

def mark(size_h, ox, oy):
    s = size_h / H
    def path(n):
        return "M" + " L".join(f"{ox+(x-cx)*s:.2f} {oy+(y-cy)*s:.2f}" for x, y in P[n]) + "Z"
    pink = "".join(path(n) for n in ("pD", "pE", "pF")); cream = "".join(path(n) for n in ("cA", "cB", "cC"))
    return pink, cream, s

def icon_svg(full_bleed=False):
    pink, cream, s = mark(292, 256, 256)
    x0 = 256 + (88 - cx) * s; x1 = 256 + (900 - cx) * s
    tile = ('<rect width="512" height="512" fill="url(#bg)"/>' if full_bleed else
            '<rect x="6" y="6" width="500" height="500" rx="112" fill="url(#bg)"/>'
            '<rect x="8" y="8" width="496" height="496" rx="110" fill="none" stroke="#51426A" stroke-opacity=".9" stroke-width="3"/>')
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
<title>Enigma</title>
<defs>
<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2E2340"/><stop offset="1" stop-color="#211A2F"/></linearGradient>
<linearGradient id="pk" gradientUnits="userSpaceOnUse" x1="{x0:.1f}" y1="200" x2="{x1:.1f}" y2="330"><stop offset="0" stop-color="#EDA9A4"/><stop offset=".55" stop-color="#D891B4"/><stop offset="1" stop-color="#C79AC6"/></linearGradient>
</defs>
{tile}
<path d="{pink}" fill="url(#pk)"/>
<path d="{cream}" fill="#F6EFE7"/>
</svg>
'''

def mark_svg():
    pink, cream, s = mark(460, 256, 256)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
<defs><linearGradient id="pk" x1="0" y1="0" x2="1" y2=".6"><stop offset="0" stop-color="#EDA9A4"/><stop offset=".55" stop-color="#D891B4"/><stop offset="1" stop-color="#C79AC6"/></linearGradient></defs>
<path d="{pink}" fill="url(#pk)"/><path d="{cream}" fill="#F6EFE7"/></svg>
'''
def mark_pts(size_h, ox, oy):
    s = size_h / H
    return {n: [(ox + (x - cx) * s, oy + (y - cy) * s) for x, y in P[n]] for n in names}


def android_path(pts_by_name, keys):
    return "".join("M" + "L".join(f"{x:.2f},{y:.2f}" for x, y in pts_by_name[n]) + "Z" for n in keys)


TILE_TOP, TILE_BOT, PINK, CREAM = "#2E2340", "#211A2F", ("#EDA9A4", "#D891B4", "#C79AC6"), "#F6EFE7"


def small_svg(mark_h=330, rx=112, border=True):
    """Значок для окна и ярлыков: плитка и знак; для мелких размеров знак крупнее, без рамки."""
    pink, cream, s = mark(mark_h, 256, 256)
    x0 = 256 + (88 - cx) * s; x1 = 256 + (900 - cx) * s
    edge = ('<rect x="8" y="8" width="496" height="496" rx="%d" fill="none" stroke="#51426A" stroke-width="3"/>' % (rx - 2)
            if border else "")
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
<defs><linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{TILE_TOP}"/><stop offset="1" stop-color="{TILE_BOT}"/></linearGradient>
<linearGradient id="pk" gradientUnits="userSpaceOnUse" x1="{x0:.1f}" y1="200" x2="{x1:.1f}" y2="330"><stop offset="0" stop-color="{PINK[0]}"/><stop offset=".55" stop-color="{PINK[1]}"/><stop offset="1" stop-color="{PINK[2]}"/></linearGradient></defs>
<rect x="6" y="6" width="500" height="500" rx="{rx}" fill="url(#bg)"/>{edge}
<path d="{pink}" fill="url(#pk)"/><path d="{cream}" fill="{CREAM}"/></svg>
'''


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def main():
    import subprocess, tempfile
    from PIL import Image
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ui = os.path.join(root, "ui", "icons")
    andr = os.path.join(root, "android", "app", "src", "main")
    big = icon_svg()
    write(os.path.join(ui, "enigma.svg"), big)
    mono = small_svg(340, 120, border=False)
    write(os.path.join(ui, "monogram.svg"), mono)
    write(os.path.join(andr, "assets", "ui", "monogram.svg"), mono)
    # app.ico: 16–32 px — знак крупнее и без рамки (иначе рамка «съедает» плитку), 48+ — как большой значок
    tmp = tempfile.mkdtemp(prefix="enigma-ico-")
    imgs = []
    for size in (16, 20, 24, 32, 40, 48, 64, 128, 256):
        src = small_svg(380, 104, border=False) if size <= 32 else big
        sp = os.path.join(tmp, f"{size}.svg"); pp = os.path.join(tmp, f"{size}.png")
        write(sp, src)
        subprocess.run(["rsvg-convert", "-w", str(size), "-h", str(size), sp, "-o", pp], check=True)
        imgs.append(Image.open(pp).convert("RGBA"))
    imgs[-1].save(os.path.join(ui, "app.ico"), format="ICO", sizes=[(i.width, i.height) for i in imgs],
                  append_images=imgs[:-1])
    # Android: знак в безопасной зоне адаптивного значка (круг 66 dp в центре 108 dp)
    fg = mark_pts(50, 54, 54)
    pk, cr = android_path(fg, ("pD", "pE", "pF")), android_path(fg, ("cA", "cB", "cC"))
    xs_ = [x for n in ("pD", "pE", "pF") for x, _ in fg[n]]
    write(os.path.join(andr, "res", "drawable", "ic_launcher_fg.xml"), f'''<?xml version="1.0" encoding="utf-8"?>
<!-- Знак Enigma (build/make_icons.py) в безопасной зоне значка 108×108 -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:aapt="http://schemas.android.com/aapt"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <path android:pathData="{pk}">
        <aapt:attr name="android:fillColor">
            <gradient android:type="linear" android:startX="{min(xs_):.2f}" android:startY="44" android:endX="{max(xs_):.2f}" android:endY="66">
                <item android:offset="0" android:color="#FF{PINK[0][1:]}" />
                <item android:offset="0.55" android:color="#FF{PINK[1][1:]}" />
                <item android:offset="1" android:color="#FF{PINK[2][1:]}" />
            </gradient>
        </aapt:attr>
    </path>
    <path android:pathData="{cr}" android:fillColor="#FF{CREAM[1:]}" />
</vector>
''')
    write(os.path.join(andr, "res", "drawable", "ic_launcher_mono.xml"), f'''<?xml version="1.0" encoding="utf-8"?>
<!-- Одноцветный вариант для тематических значков Android 13+ (build/make_icons.py) -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <path android:pathData="{pk}{cr}" android:fillColor="#FFFFFFFF" />
</vector>
''')
    st = mark_pts(21, 12, 12)
    write(os.path.join(andr, "res", "drawable", "ic_stat.xml"), f'''<?xml version="1.0" encoding="utf-8"?>
<!-- Значок в строке состояния и в шторке: знак Enigma одним цветом (build/make_icons.py) -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="24dp"
    android:height="24dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path android:pathData="{android_path(st, names)}" android:fillColor="#FFFFFFFF" />
</vector>
''')
    print("готово: ui/icons, android res и assets")


if __name__ == "__main__":
    main()
