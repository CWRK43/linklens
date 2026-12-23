#!/usr/bin/env python3
"""Generate LinkLens icons (Tauri + web) with Pillow. No network."""
import io
import struct
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
BG = (15, 23, 42, 255)       # slate-900
RING = (56, 189, 248, 255)   # sky-400
DOT = (226, 232, 240, 255)   # slate-200
WARN = (249, 115, 22, 255)   # orange-500


def draw(size: int, pad_ratio: float = 0.0) -> Image.Image:
    scale = 4  # supersample
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = int(s * pad_ratio)
    radius = int(s * 0.20)
    d.rounded_rectangle([pad, pad, s - pad, s - pad], radius=radius, fill=BG)
    inner = s - 2 * pad
    cx = pad + inner * 0.42
    cy = pad + inner * 0.42
    r = inner * 0.27
    w = max(2, int(inner * 0.09))
    # handle first (under ring)
    hx = pad + inner * 0.63
    hy = pad + inner * 0.63
    d.line([hx, hy, pad + inner * 0.86, pad + inner * 0.86], fill=RING, width=int(w * 1.15))
    d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=RING, width=w)
    # link glyph inside: two small arcs approximated by a dot + warning tick
    dr = inner * 0.07
    d.ellipse([cx - dr, cy - dr, cx + dr, cy + dr], fill=DOT)
    # small orange alert dot top-right of ring
    ax, ay, ar = pad + inner * 0.68, pad + inner * 0.20, inner * 0.075
    d.ellipse([ax - ar, ay - ar, ax + ar, ay + ar], fill=WARN)
    return img.resize((size, size), Image.LANCZOS)


def png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def write_ico(path: Path, sizes=(16, 32, 48, 256)) -> None:
    images = [(size, png_bytes(draw(size))) for size in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries, blobs = b"", b""
    for size, data in images:
        entries += struct.pack(
            "<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset
        )
        blobs += data
        offset += len(data)
    path.write_bytes(header + entries + blobs)


def write_icns(path: Path) -> None:
    chunks = [(b"ic07", 128), (b"ic08", 256), (b"ic09", 512), (b"ic10", 1024)]
    body = b""
    for kind, size in chunks:
        data = png_bytes(draw(size))
        body += kind + struct.pack(">I", len(data) + 8) + data
    path.write_bytes(b"icns" + struct.pack(">I", len(body) + 8) + body)


def main() -> None:
    tauri = ROOT / "src-tauri" / "icons"
    web = ROOT / "web"
    tauri.mkdir(parents=True, exist_ok=True)
    web.mkdir(parents=True, exist_ok=True)
    draw(32).save(tauri / "32x32.png")
    draw(128).save(tauri / "128x128.png")
    draw(256).save(tauri / "128x128@2x.png")
    draw(512).save(tauri / "icon.png")
    write_ico(tauri / "icon.ico")
    write_icns(tauri / "icon.icns")
    draw(192).save(web / "icon-192.png")
    draw(512).save(web / "icon-512.png")
    draw(512, pad_ratio=0.12).save(web / "icon-maskable-512.png")
    draw(180).save(web / "apple-touch-icon.png")
    print("icons written")


if __name__ == "__main__":
    main()
