#!/usr/bin/env python3
import argparse
import hashlib
import shutil
from pathlib import Path


FONT_DIRS = [
    Path("/System/Library/Fonts"),
    Path("/System/Library/Fonts/Supplemental"),
    Path("/Library/Fonts"),
]
FONT_EXTS = {".ttf", ".otf", ".ttc", ".otc"}
MAX_SEEDS = 16
MAX_BYTES = 4 * 1024 * 1024


def safe_name(path, idx):
    suffix = path.suffix.lower() if path.suffix.lower() in FONT_EXTS else ".font"
    digest = hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:10]
    stem = "".join(ch if ch.isalnum() else "_" for ch in path.stem)[:48] or "font"
    return f"{idx:02d}_{stem}_{digest}{suffix}"


def candidate_fonts():
    seen = set()
    for root in FONT_DIRS:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if path.suffix.lower() not in FONT_EXTS or not path.is_file():
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size <= 0 or size > MAX_BYTES:
                continue
            real = path.resolve()
            if real in seen:
                continue
            seen.add(real)
            yield path, size


def main():
    parser = argparse.ArgumentParser(description="Build CoreText font fuzz seeds from host Apple fonts.")
    parser.add_argument("out_dir")
    args = parser.parse_args()

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    selected = sorted(candidate_fonts(), key=lambda item: (item[1], str(item[0])))[:MAX_SEEDS]
    if not selected:
        raise SystemExit("no system font seeds found under /System/Library/Fonts or /Library/Fonts")

    for idx, (src, size) in enumerate(selected):
        dst = out / safe_name(src, idx)
        shutil.copyfile(src, dst)
        manifest.append(f"{dst.name}\t{size}\t{src}\n")

    (out / "seed_manifest.tsv").write_text("name\tbytes\tsource\n" + "".join(manifest), encoding="utf-8")
    print(f"wrote {len(selected)} font seeds to {out}")


if __name__ == "__main__":
    main()
