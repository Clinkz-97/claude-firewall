"""生成托盘图标：在管（绿）、已暂停（灰）、要留意（黄）、有问题（红）。

画的是一个圆角方块里一个「盾」的简化形状——托盘只有 16px，细节多了看不清，
所以只用形状 + 颜色区分状态。跑法：
    python tools/make-tray-icons.py
输出到 ClaudeFirewall/Assets/。
"""
from PIL import Image, ImageDraw
import os

OUT = os.path.join(os.path.dirname(__file__), "..", "ClaudeFirewall", "Assets")
os.makedirs(OUT, exist_ok=True)

INK = (22, 23, 27)
WHITE = (255, 255, 255)

STATES = {
    "tray-on.ico": (61, 214, 140),       # 在管：绿
    "tray-paused.ico": (150, 152, 160),  # 已暂停 / 还没结论：灰
    "tray-warn.ico": (233, 178, 74),     # 要留意：黄（结论不是「没漏」，但也不是「没在管」）
    "tray-bad.ico": (240, 101, 94),      # 有问题：红
}


def draw(size: int, accent) -> Image.Image:
    scale = 8  # 先画大图再缩小，边缘才不毛
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    pad = int(s * 0.06)
    radius = int(s * 0.26)
    d.rounded_rectangle([pad, pad, s - pad, s - pad], radius=radius, fill=INK)

    # 中间的「盾」：上宽下窄的一块，够粗才看得见
    cx = s / 2
    top = s * 0.24
    bottom = s * 0.78
    half_top = s * 0.22
    half_bottom = s * 0.08
    d.polygon(
        [
            (cx - half_top, top),
            (cx + half_top, top),
            (cx + half_top, top + s * 0.26),
            (cx + half_bottom, bottom),
            (cx, bottom + s * 0.06),
            (cx - half_bottom, bottom),
            (cx - half_top, top + s * 0.26),
        ],
        fill=WHITE,
    )

    # 盾里点一个状态色的点
    r = s * 0.085
    d.ellipse([cx - r, s * 0.36, cx + r, s * 0.36 + 2 * r], fill=accent)

    return img.resize((size, size), Image.LANCZOS)


for name, accent in STATES.items():
    sizes = [16, 20, 24, 32, 48, 64, 256]
    frames = [draw(sz, accent) for sz in sizes]
    path = os.path.join(OUT, name)
    frames[0].save(path, format="ICO", sizes=[(x, x) for x in sizes], append_images=frames[1:])
    print("wrote", path)
