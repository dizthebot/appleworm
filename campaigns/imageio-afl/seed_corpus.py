#!/usr/bin/env python3
import argparse
import struct
import zlib
from pathlib import Path


def png_1x1_rgba():
    def chunk(kind, data):
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    raw = b"\x00\xff\x00\x00\xff"
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def bmp_2x2_24():
    width, height = 2, 2
    row_size = ((width * 3 + 3) // 4) * 4
    pixels = (
        b"\x00\x00\xff\x00\xff\x00" + b"\x00" * (row_size - width * 3) +
        b"\xff\x00\x00\xff\xff\xff" + b"\x00" * (row_size - width * 3)
    )
    file_size = 14 + 40 + len(pixels)
    return (
        b"BM"
        + struct.pack("<IHHI", file_size, 0, 0, 54)
        + struct.pack("<IIIHHIIIIII", 40, width, height, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
        + pixels
    )


def write_corpus(out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    seeds = {
        "seed.png": png_1x1_rgba(),
        "seed.gif": (
            b"GIF89a\x01\x00\x01\x00\x80\x00\x00"
            b"\x00\x00\x00\xff\xff\xff,\x00\x00\x00\x00\x01\x00\x01\x00"
            b"\x00\x02\x02D\x01\x00;"
        ),
        "seed.bmp": bmp_2x2_24(),
        "seed.ppm": b"P6\n2 2\n255\n\xff\x00\x00\x00\xff\x00\x00\x00\xff\xff\xff\xff",
    }
    for name, data in seeds.items():
        (out_dir / name).write_bytes(data)


def main():
    ap = argparse.ArgumentParser(description="Generate tiny parseable ImageIO fuzzing seeds.")
    ap.add_argument("out_dir")
    args = ap.parse_args()
    write_corpus(Path(args.out_dir))


if __name__ == "__main__":
    main()
