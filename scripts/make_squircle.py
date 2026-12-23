#!/usr/bin/env python3
import math
import os
import struct
import subprocess
import sys
import tempfile
import zlib

SRC = sys.argv[1] if len(sys.argv) > 1 else "assets/icon.jpeg"
DST = sys.argv[2] if len(sys.argv) > 2 else "assets/icon-squircle.png"
SIZE = 1024
INSET = 64
HALF = (SIZE - 2 * INSET) / 2.0
CENTER = (SIZE - 1) / 2.0
EXP = 4.2  # True Apple-style continuous superellipse exponent


def squircle_alpha(x: int, y: int) -> int:
    dx = abs(x - CENTER) / HALF
    dy = abs(y - CENTER) / HALF
    if dx > 1.03 or dy > 1.03:
        return 0
    d = (dx ** EXP) + (dy ** EXP)
    if d <= 0.982:
        return 255
    if d >= 1.018:
        return 0
    t = (1.018 - d) / (1.018 - 0.982)
    return int(round(max(0.0, min(1.0, t)) * 255))


def build_with_pil() -> bool:
    try:
        from PIL import Image, ImageOps
    except ImportError:
        return False

    img = Image.open(SRC).convert("RGBA")
    inner = SIZE - 2 * INSET
    fitted = ImageOps.fit(img, (inner, inner), method=Image.Resampling.LANCZOS)

    canvas = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    canvas.paste(fitted, (INSET, INSET))

    mask = Image.new("L", (SIZE, SIZE), 0)
    px = mask.load()
    for y in range(SIZE):
        for x in range(SIZE):
            a = squircle_alpha(x, y)
            if a:
                px[x, y] = a

    canvas.putalpha(mask)
    os.makedirs(os.path.dirname(DST) or ".", exist_ok=True)
    canvas.save(DST, "PNG")
    return True


def build_with_sips_stdlib() -> None:
    inner = SIZE - 2 * INSET
    with tempfile.TemporaryDirectory() as tmp:
        bmp_path = os.path.join(tmp, "scaled.bmp")
        subprocess.run(
            ["sips", "-z", str(inner), str(inner), "-s", "format", "bmp", SRC, "--out", bmp_path],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        with open(bmp_path, "rb") as f:
            bmp = f.read()

        pixel_offset = struct.unpack_from("<I", bmp, 10)[0]
        w, h = struct.unpack_from("<ii", bmp, 18)
        bpp = struct.unpack_from("<H", bmp, 28)[0]
        channels = bpp // 8
        row_stride = ((w * channels + 3) // 4) * 4

        raw_rows = bytearray()
        for y in range(SIZE):
            raw_rows.append(0)  # PNG filter None
            for x in range(SIZE):
                a = squircle_alpha(x, y)
                if a == 0 or not (INSET <= x < INSET + inner and INSET <= y < INSET + inner):
                    raw_rows.extend((0, 0, 0, 0))
                else:
                    sx = x - INSET
                    sy = (inner - 1) - (y - INSET) if h > 0 else (y - INSET)
                    off = pixel_offset + sy * row_stride + sx * channels
                    b, g, r = bmp[off], bmp[off + 1], bmp[off + 2]
                    raw_rows.extend((r, g, b, a))

        def chunk(tag: bytes, data: bytes) -> bytes:
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

        ihdr = struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0)
        png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw_rows), 6)) + chunk(b"IEND", b"")
        os.makedirs(os.path.dirname(DST) or ".", exist_ok=True)
        with open(DST, "wb") as out:
            out.write(png)


if __name__ == "__main__":
    if not build_with_pil():
        build_with_sips_stdlib()
    print(f"Generated {SIZE}x{SIZE} superellipse squircle: {DST}")
