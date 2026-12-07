#!/usr/bin/env python3
from __future__ import annotations

"""
ingest-ipsw-for-appleworm.py

Ingest an Apple firmware package for APPLEWORM static variant hunting.

Given an IPSW restore bundle (or a macOS update package containing one), this
helper extracts the dyld shared cache, kernelcache, iBoot, SEP, and SPTM/TXM
artifacts to work/firmware/<build>/, then invokes
scripts/firmware-static-lead-generator.py to emit APPLEWORM lead manifests.

Usage:
  python3 scripts/ingest-ipsw-for-appleworm.py work/ipad_m4_firmware/iPad_Pro_M4_26.5.2_23F84_Restore.ipsw --platform ipados
  python3 scripts/ingest-ipsw-for-appleworm.py UniversalMac_26.6_25G70_Restore.ipsw --platform macos --build 25G70
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK_FIRMWARE = ROOT / "work" / "firmware"
LEAD_GENERATOR = ROOT / "scripts" / "firmware-static-lead-generator.py"


def log(msg: str) -> None:
    print(f"[ingest] {msg}", file=sys.stderr)


def infer_build(ipsw_path: Path) -> str | None:
    m = re.search(r"_([0-9A-Z]+)_Restore\.ipsw$", ipsw_path.name, re.I)
    return m.group(1) if m else None


def run_ipsw_extract(ipsw_path: Path, output_dir: Path) -> None:
    """Run ipsw extract for the low-level components we scan."""
    cmd = [
        "ipsw", "extract", str(ipsw_path),
        "--output", str(output_dir),
        "--kernel",
        "--dyld",
        "--iboot",
        "--sep",
        "--sptm",
    ]
    log(f"running: {' '.join(cmd)}")
    result = subprocess.run(cmd)
    if result.returncode != 0:
        raise SystemExit("ipsw extract failed")


def find_extracted_firmware_root(output_dir: Path) -> Path:
    """Return the single extracted firmware directory under output_dir/extracted."""
    extracted_dir = output_dir / "extracted"
    if not extracted_dir.is_dir():
        raise SystemExit(f"expected extraction directory missing: {extracted_dir}")
    candidates = [p for p in extracted_dir.iterdir() if p.is_dir()]
    if not candidates:
        raise SystemExit(f"no firmware root found under {extracted_dir}")
    if len(candidates) > 1:
        log(f"multiple extracted roots; choosing {candidates[0].name}")
    return candidates[0]


def _scratch_copy(src: Path) -> Path:
    """Copy a discovered IPSW to a persistent scratch dir so temp mounts can be released."""
    scratch = WORK_FIRMWARE / ".scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    dst = scratch / src.name
    if dst.exists() and dst.stat().st_size == src.stat().st_size and dst.stat().st_mtime >= src.stat().st_mtime:
        log(f"using existing scratch copy: {dst}")
        return dst
    shutil.copy2(src, dst)
    log(f"copied nested IPSW to scratch: {dst}")
    return dst


def find_ipsw_in_pkg(pkg_path: Path) -> Path | None:
    """Look for an .ipsw inside a macOS update package (.pkg or .dmg)."""
    suffix = pkg_path.suffix.lower()
    if suffix == ".pkg":
        with tempfile.TemporaryDirectory(prefix="appleworm_pkg_") as tmp:
            tmp_path = Path(tmp)
            expanded = tmp_path / "expanded"
            log(f"expanding package: {pkg_path}")
            r = subprocess.run(["pkgutil", "--expand", str(pkg_path), str(expanded)], capture_output=True, text=True)
            if r.returncode != 0:
                log(f"pkgutil expand failed: {r.stderr.strip()}")
                return None
            for p in expanded.rglob("*.ipsw"):
                return _scratch_copy(p)
            return None
    if suffix == ".dmg":
        # Best-effort: attach and search for an IPSW or Restore bundle.
        mount_point = Path("/Volumes") / f"appleworm_ingest_{pkg_path.stem}"
        r = subprocess.run(["hdiutil", "attach", str(pkg_path), "-mountpoint", str(mount_point), "-nobrowse", "-readonly"], capture_output=True, text=True)
        if r.returncode != 0:
            log(f"hdiutil attach failed: {r.stderr.strip()}")
            return None
        try:
            for p in mount_point.rglob("*.ipsw"):
                return _scratch_copy(p)
            return None
        finally:
            subprocess.run(["hdiutil", "detach", str(mount_point)], capture_output=True)
    return None


def stage_ipsw(package_path: Path, build: str | None) -> tuple[Path, str]:
    """Resolve the input package to a standard IPSW path under work/firmware/<build>/."""
    if package_path.suffix.lower() == ".ipsw":
        ipsw = package_path
    else:
        nested = find_ipsw_in_pkg(package_path)
        if nested is None:
            raise SystemExit(f"could not locate an IPSW inside {package_path}")
        ipsw = nested

    if build is None:
        build = infer_build(ipsw)
    if not build:
        raise SystemExit("could not infer build; pass --build")

    out_dir = WORK_FIRMWARE / build
    out_dir.mkdir(parents=True, exist_ok=True)

    # Place or reference the IPSW in the standard tree.
    std_ipsw = out_dir / ipsw.name
    if ipsw.parent.resolve() == out_dir.resolve() and ipsw.resolve() == std_ipsw.resolve():
        return std_ipsw, build

    if std_ipsw.exists():
        std_ipsw.unlink()
    try:
        os.link(ipsw, std_ipsw)
        log(f"hard-linked IPSW to {std_ipsw}")
    except OSError:
        shutil.copy2(ipsw, std_ipsw)
        log(f"copied IPSW to {std_ipsw}")
    return std_ipsw, build


def run_lead_generator(ipsw_path: Path, firmware_root: Path, platform: str, build: str, skip_filesystem: bool) -> int:
    cmd = [
        sys.executable, str(LEAD_GENERATOR),
        "--ipsw", str(ipsw_path),
        "--firmware-root", str(firmware_root),
        "--platform", platform,
        "--build", build,
    ]
    if skip_filesystem:
        cmd.append("--skip-filesystem")
    log(f"running: {' '.join(cmd)}")
    return subprocess.run(cmd).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Ingest an IPSW or macOS update package for APPLEWORM static lead generation.")
    parser.add_argument("package", type=Path, help="Path to .ipsw or macOS update package")
    parser.add_argument("--platform", required=True, help="Platform: ipados, ios, macos")
    parser.add_argument("--build", help="Build identifier, e.g. 23F84 (inferred from IPSW filename if omitted)")
    parser.add_argument("--skip-filesystem", action="store_true", help="Do not extract/scan the decrypted filesystem DMG")
    parser.add_argument("--dry-run", action="store_true", help="Stage the IPSW and print commands without extracting")
    args = parser.parse_args()

    if not args.package.exists():
        raise SystemExit(f"package not found: {args.package}")

    ipsw_path, build = stage_ipsw(args.package, args.build)
    output_dir = WORK_FIRMWARE / build

    if args.dry_run:
        log(f"dry-run: would extract {ipsw_path} to {output_dir}")
        log(f"dry-run: would run lead generator with --ipsw {ipsw_path} --firmware-root <extracted-root> --platform {args.platform} --build {build}")
        return 0

    run_ipsw_extract(ipsw_path, output_dir)
    firmware_root = find_extracted_firmware_root(output_dir)

    return run_lead_generator(ipsw_path, firmware_root, args.platform, build, args.skip_filesystem)


if __name__ == "__main__":
    sys.exit(main())
