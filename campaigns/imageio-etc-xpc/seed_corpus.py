#!/usr/bin/env python3
"""Generate structure-preserving seeds for the ImageIO ETC XPC campaign.

Each seed is a 32-byte little-endian mutation record. The harness keeps the
KTX source bytes and all other XPC plugin state bytes fixed; only the fields
in this record are substituted into the server-captured template.
"""
import argparse
import struct
from pathlib import Path


def seed(width, height, fmt, itype, rowBytes, off0, len0):
    return struct.pack(
        "<IIIIIIQQ",
        width,
        height,
        fmt,
        itype,
        rowBytes,
        0,  # reserved
        off0,
        len0,
    )


def generate_seeds(ktx_size, out_dir):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Fixed template parameters that reach the decoder with a 64x64 ETC2 KTX.
    width = 1024
    height = 1024
    fmt = 0x9274  # COMPRESSED_RGB8_ETC2
    itype = 3     # buffer destination (proven crash path)
    rowBytes = 0  # harness substitutes width*4
    off0 = 0x40

    # Expected ETC block decode size for 1024x1024: (1024/4)^2 * 8 = 0x80000
    blocks_x = (width + 3) // 4
    blocks_y = (height + 3) // 4
    bytes_per_block = 8
    expected = blocks_x * blocks_y * bytes_per_block

    # Source boundary for the fixed 2116-byte KTX file at offset 0x40.
    boundary = ktx_size - off0 if ktx_size > off0 else 0

    seeds = {
        # Small / zero lengths.
        "seed_len0_zero.bin":         seed(width, height, fmt, itype, rowBytes, off0, 0),
        "seed_len0_one.bin":          seed(width, height, fmt, itype, rowBytes, off0, 1),

        # Exact expected decode size (may be in-bounds or trigger a different path).
        "seed_len0_expected.bin":     seed(width, height, fmt, itype, rowBytes, off0, expected),

        # Exact source boundary and one byte past it.
        "seed_len0_boundary.bin":     seed(width, height, fmt, itype, rowBytes, off0, boundary),
        "seed_len0_boundary_p1.bin":  seed(width, height, fmt, itype, rowBytes, off0, boundary + 1),

        # Large values that exceed the source buffer.
        "seed_len0_0x1000.bin":       seed(width, height, fmt, itype, rowBytes, off0, 0x1000),
        "seed_len0_0x10000.bin":      seed(width, height, fmt, itype, rowBytes, off0, 0x10000),
        "seed_len0_0x100000.bin":     seed(width, height, fmt, itype, rowBytes, off0, 0x100000),
        "seed_len0_max32.bin":        seed(width, height, fmt, itype, rowBytes, off0, 0xFFFFFFFF),
        "seed_len0_max64.bin":        seed(width, height, fmt, itype, rowBytes, off0, 0xFFFFFFFFFFFFFFFF),

        # Vary width/height around the proven crash shape.
        "seed_wh_64x64.bin":          seed(64, 64, fmt, itype, rowBytes, off0, 0xFFFFFFFF),
        "seed_wh_256x256.bin":        seed(256, 256, fmt, itype, rowBytes, off0, 0xFFFFFFFF),
        "seed_wh_512x512.bin":        seed(512, 512, fmt, itype, rowBytes, off0, 0xFFFFFFFF),
        "seed_wh_1024x1024.bin":      seed(1024, 1024, fmt, itype, rowBytes, off0, 0xFFFFFFFF),

        # IOSurface destination path (itype == 1).
        "seed_itype1.bin":            seed(width, height, fmt, 1, rowBytes, off0, 0xFFFFFFFF),

        # Alternate ETC formats in the accepted [0x9270, 0x9279] range.
        "seed_fmt_9270.bin":          seed(width, height, 0x9270, itype, rowBytes, off0, 0xFFFFFFFF),
        "seed_fmt_9279.bin":          seed(width, height, 0x9279, itype, rowBytes, off0, 0xFFFFFFFF),
    }

    for name, data in seeds.items():
        (out_dir / name).write_bytes(data)

    print(f"Generated {len(seeds)} seeds in {out_dir}")


def main():
    ap = argparse.ArgumentParser(
        description="Generate structure-preserving ETC XPC mutation seeds."
    )
    ap.add_argument("out_dir", help="Directory to write seed files")
    ap.add_argument(
        "--ktx-size",
        type=int,
        default=2116,
        help="Size of the fixed KTX template in bytes (default 2116)",
    )
    args = ap.parse_args()
    generate_seeds(args.ktx_size, args.out_dir)


if __name__ == "__main__":
    main()
