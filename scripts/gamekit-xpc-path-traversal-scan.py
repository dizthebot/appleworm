#!/usr/bin/env python3
from __future__ import annotations

"""
gamekit-xpc-path-traversal-scan.py

Static-audit scanner for GameKit/GameCenterServices (gamed) XPC path-traversal
leads. Scans a dyld shared cache for GameKit* images, identifies XPC handler
methods that take caller-supplied path/URL arguments, and flags asymmetric
"../" validation (read/load checks, write/delete/cache does not).

Emits APPLEWORM lead manifests under work/leads/gamekit-xpt-<build>-<id>/.

Usage:
  python3 scripts/gamekit-xpc-path-traversal-scan.py \
      --dyld-cache /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e \
      --platform macos --build 25G72

  python3 scripts/gamekit-xpc-path-traversal-scan.py \
      --dyld-cache work/ios_firmware/extracted/23F84/dyld_shared_cache_arm64e \
      --platform ios --build 23F84 \
      --out work/leads
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable


ROOT = Path(__file__).resolve().parent.parent
LEADS_ROOT = ROOT / "work" / "leads"
SUMMARY_DIR = ROOT / "work" / "gamekit-xpc-path-traversal"

TARGET_IMAGE_PATTERNS = [
    "*GameKit*",
    "*GameCenter*",
    "*gamed*",
]

# Selectors / method substrings that suggest a path/URL argument is consumed.
PATH_SELECTOR_HINTS = [
    "Path", "URL", "File", "Cache", "Image",
    "Write", "Delete", "Remove", "Load", "Read", "Store", "Save",
]

# Strings that indicate traversal validation (read/load side).
GUARD_MARKERS = [
    r"\.\.",
    r"containsString:",
    r"rangeOfString:",
    r"realpath",
    r"O_NOFOLLOW",
    r"pathContentOf",
    r"canonicalPath",
    r"resolvingSymlinksInPath",
    r"sandbox_check",
    r"containerURL",
]

# Strings that indicate privileged file operations (write/delete/cache side).
FILE_OP_MARKERS = [
    r"NSData\s+dataWithContentsOf",
    r"writeToFile:",
    r"writeToURL:",
    r"removeItemAtPath:",
    r"removeItemAtURL:",
    r"copyItemAtPath:",
    r"copyItemAtURL:",
    r"createFileAtPath:",
    r"fileExistsAtPath:",
    r"contentsOfDirectoryAtPath:",
    r"stringByAppendingPathComponent:",
    r"URLByAppendingPathComponent:",
    r"xpc_dictionary_get_string",
    r"xpc_dictionary_get_data",
    r"xpc_dictionary_get_value",
]


def log(msg: str) -> None:
    print(f"[gkt] {msg}", file=sys.stderr)


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def short_id(data: str | bytes, length: int = 10) -> str:
    return sha256_hex(data)[:length]


def run(cmd: list[str], timeout: int = 120) -> tuple[int, str, str]:
    """Run a command and return (rc, stdout, stderr)."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as exc:
        return -1, exc.stdout or "", exc.stderr or ""


def find_target_images(cache: Path) -> list[str]:
    """Return canonical image paths in the cache matching GameKit* names."""
    rc, out, err = run(["ipsw", "dyld", "image", str(cache)])
    if rc != 0:
        log(f"ipsw dyld image failed: {err.strip() or out.strip()}")
        # Fallback: try a small set of known canonical paths.
        return list(_known_image_paths())

    images = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        # The listing may include address / path columns; keep the path-like token.
        candidate = line.split()[-1] if line.split() else line
        name = Path(candidate).name
        if any(re.match(pat.replace("*", ".*"), name) for pat in TARGET_IMAGE_PATTERNS):
            images.append(candidate)
    return images


def _known_image_paths() -> Iterable[str]:
    bases = [
        "/System/Library/Frameworks/GameKit.framework/Versions/A/GameKit",
        "/System/Library/PrivateFrameworks/GameKitServices.framework/Versions/A/GameKitServices",
        "/System/Library/PrivateFrameworks/GameCenterServices.framework/Versions/A/GameCenterServices",
        "/System/Library/PrivateFrameworks/GameCenterPrivate.framework/Versions/A/GameCenterPrivate",
        "/System/Library/PrivateFrameworks/GameCenterUI.framework/Versions/A/GameCenterUI",
        "/usr/libexec/gamed",
    ]
    return bases


def extract_or_reuse_image(cache: Path, image_path: str, out_dir: Path) -> Path | None:
    """Extract a single image from the cache to out_dir; return the on-disk path."""
    # Normalize output path to avoid deep nested directories.
    safe_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", image_path.strip("/"))
    extracted = out_dir / safe_name
    if extracted.exists() and extracted.stat().st_size > 0:
        return extracted

    tmp_dir = out_dir / f"extract_tmp_{os.getpid()}"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    rc, out, err = run(
        ["ipsw", "dyld", "extract", str(cache), image_path, "--output", str(tmp_dir)],
        timeout=300,
    )
    if rc != 0:
        log(f"ipsw dyld extract failed for {image_path}: {err.strip() or out.strip()}")
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return None

    # ipsw nests under the canonical path; find the Mach-O leaf.
    found = None
    for root, _dirs, files in os.walk(tmp_dir):
        for fn in files:
            p = Path(root) / fn
            if p.is_file() and not p.is_symlink():
                # Prefer a file whose name matches the image leaf.
                if fn == Path(image_path).name:
                    found = p
                    break
        if found:
            break
    if not found:
        # Take the first regular file found.
        for root, _dirs, files in os.walk(tmp_dir):
            for fn in files:
                p = Path(root) / fn
                if p.is_file() and not p.is_symlink():
                    found = p
                    break
            if found:
                break

    if found:
        shutil.move(str(found), str(extracted))
    shutil.rmtree(tmp_dir, ignore_errors=True)
    return extracted if extracted.exists() else None


def dump_objc_methods(cache: Path, image_path: str) -> list[dict]:
    """Return a list of {class, method, type_encoding} from --objc output."""
    rc, out, err = run(["ipsw", "dyld", "macho", str(cache), image_path, "--objc"], timeout=120)
    if rc != 0:
        log(f"ipsw dyld macho --objc failed for {image_path}: {err.strip() or out.strip()}")
        return []

    methods = []
    current_class = ""
    for line in out.splitlines():
        line = line.rstrip()
        # Look for @interface / @implementation class hints.
        m = re.match(r"@interface\s+(\w+)", line) or re.match(r"@implementation\s+(\w+)", line)
        if m:
            current_class = m.group(1)
            continue
        # Methods often look like:
        #   - (void)foo:(NSString *)arg1 bar:(NSURL *)arg2;
        m = re.match(r"\s*[-+]\s*\([^)]*\)\s*([^;]+);", line)
        if m:
            methods.append({
                "class": current_class,
                "method": m.group(1).strip(),
                "raw": line.strip(),
            })
            continue
        # Fallback: lines with explicit Method: marker.
        if "Method:" in line:
            parts = line.split("Method:", 1)
            if len(parts) == 2:
                methods.append({
                    "class": current_class,
                    "method": parts[1].strip(),
                    "raw": line.strip(),
                })
    return methods


def candidate_methods(methods: list[dict]) -> list[dict]:
    """Filter methods that look like XPC handlers consuming a path/URL."""
    out = []
    for m in methods:
        sel = m.get("method", "")
        raw = m.get("raw", "")
        text = f"{sel} {raw}".lower()
        if not any(h.lower() in text for h in PATH_SELECTOR_HINTS):
            continue
        # Require a plausible XPC or handler marker, or an explicit URL/Path arg.
        xpc_hint = any(k in text for k in [
            "xpc", "handler", "message", "connection", "listener",
            "nsurl", "nsstring", "path", "url",
        ])
        if not xpc_hint:
            continue
        out.append(m)
    return out


def image_strings(image_path: Path) -> str:
    """Best-effort strings extraction from a Mach-O or cache image."""
    if not image_path.exists():
        return ""
    rc, out, _err = run(["strings", "-a", str(image_path)], timeout=120)
    if rc != 0 or not out:
        return ""
    return out


def bounded_disasm_around_symbol(cache: Path, symbol: str, count: int = 128) -> str:
    """Resolve symbol address and disassemble a bounded window."""
    rc, out, err = run(["ipsw", "dyld", "symaddr", str(cache), symbol], timeout=60)
    if rc != 0 or not out.strip():
        return ""
    # Output may be: <addr> <symbol>
    addr = out.strip().split()[0] if out.strip().split() else ""
    if not addr:
        return ""
    rc2, out2, err2 = run(
        ["ipsw", "dsc", "disass", str(cache), "--vaddr", addr, "--count", str(count)],
        timeout=120,
    )
    if rc2 != 0:
        return ""
    return out2


def analyze_method(cache: Path, image_path: str, m: dict, extracted_path: Path | None) -> dict:
    """Return a small evidence dict for one candidate method."""
    cls = m.get("class", "")
    sel = m.get("method", "")
    symbol = f"-[{cls} {sel}]" if cls else sel
    evidence = {
        "symbol": symbol,
        "image": image_path,
        "has_guard": False,
        "has_file_op": False,
        "guard_hits": [],
        "file_op_hits": [],
        "disasm": "",
        "strings_sample": "",
    }

    # Try bounded disassembly first.
    disasm = bounded_disasm_around_symbol(cache, symbol, count=128)
    evidence["disasm"] = disasm[:4000]
    hay = disasm.lower()

    # Fall back to image strings if disasm is empty or sparse.
    if not disasm and extracted_path:
        strings = image_strings(extracted_path)
        evidence["strings_sample"] = strings[:2000]
        hay = strings.lower()

    for marker in GUARD_MARKERS:
        if marker.lower() in hay:
            evidence["has_guard"] = True
            evidence["guard_hits"].append(marker)
    for marker in FILE_OP_MARKERS:
        if marker.lower() in hay:
            evidence["has_file_op"] = True
            evidence["file_op_hits"].append(marker)
    return evidence


def group_methods_by_field(methods: list[dict]) -> dict[str, list[dict]]:
    """Group candidate methods by the path-ish argument field they appear to use."""
    groups: dict[str, list[dict]] = {}
    for m in methods:
        sel = m.get("method", "")
        # Heuristic: the first capitalized word that hints at a field name.
        key = "path"
        for hint in PATH_SELECTOR_HINTS:
            # e.g. "writeCachedImageForFileName:subdirectory:"
            idx = sel.lower().find(hint.lower())
            if idx != -1:
                tail = sel[idx:]
                # Stop at first colon.
                key = tail.split(":")[0]
                break
        groups.setdefault(key, []).append(m)
    return groups


def detect_asymmetric_groups(groups: dict[str, list[dict]], analyses: dict[str, dict]) -> list[dict]:
    """For each field group, flag if read/load has guard but write/delete/cache does not."""
    findings = []
    for field, methods in groups.items():
        read_like = []
        write_like = []
        for m in methods:
            sel = m.get("method", "").lower()
            if any(k in sel for k in ["read", "load", "get", "fetch", "contents"]):
                read_like.append(m)
            elif any(k in sel for k in ["write", "delete", "remove", "save", "store", "cache"]):
                write_like.append(m)
        if not read_like or not write_like:
            continue
        read_guarded = any(analyses.get(_method_key(m), {}).get("has_guard") for m in read_like)
        write_guarded = any(analyses.get(_method_key(m), {}).get("has_guard") for m in write_like)
        if read_guarded and not write_guarded:
            findings.append({
                "field": field,
                "read_methods": read_like,
                "write_methods": write_like,
                "read_guarded": read_guarded,
                "write_guarded": write_guarded,
            })
    return findings


def _method_key(m: dict) -> str:
    cls = m.get("class", "")
    sel = m.get("method", "")
    return f"{cls}::{sel}"


def create_lead(platform: str, build: str, image: str, finding: dict, analyses: dict[str, dict]) -> Path:
    """Create an APPLEWORM lead manifest for an asymmetric path-validation finding."""
    field = finding["field"]
    methods = finding["read_methods"] + finding["write_methods"]
    key_src = f"{platform}:{build}:{image}:{field}:" + ":".join(_method_key(m) for m in methods)
    key_id = short_id(key_src)
    lead_key = f"gamekit-xpt-{build}-{key_id}"
    lead_dir = LEADS_ROOT / lead_key
    lead_dir.mkdir(parents=True, exist_ok=True)
    (lead_dir / "evidence").mkdir(exist_ok=True)
    (lead_dir / "notes").mkdir(exist_ok=True)
    (lead_dir / "tmp").mkdir(exist_ok=True)
    (lead_dir / "runs" / "manual" / "tmp").mkdir(parents=True, exist_ok=True)

    now = int(time.time())
    read_syms = [f"-[{m.get('class','') or '?'} {m.get('method','')}]" for m in finding["read_methods"]]
    write_syms = [f"-[{m.get('class','') or '?'} {m.get('method','')}]" for m in finding["write_methods"]]
    location = f"{image}; read={', '.join(read_syms)}; write={', '.join(write_syms)}"
    location = location[:400]

    facts_text = (
        f"Asymmetric path validation for field '{field}' in {image}: "
        f"read/load methods ({', '.join(read_syms)}) reference traversal guards "
        f"while write/delete/cache methods ({', '.join(write_syms)}) do not. "
        f"Gate-0 requires real XPC delivery and captured bytes outside caller sandbox."
    )
    facts = [{
        "unix": now,
        "text": facts_text,
        "source": str((lead_dir / "notes" / "initial_evidence.md").relative_to(ROOT)),
        "run_id": "manual",
    }]

    # Attach per-method evidence snippets.
    for m in methods:
        ev = analyses.get(_method_key(m), {})
        if ev.get("disasm") or ev.get("strings_sample"):
            facts.append({
                "unix": now,
                "text": (
                    f"{_method_key(m)} guard={ev.get('has_guard')} file_op={ev.get('has_file_op')} "
                    f"guard_hits={ev.get('guard_hits', [])} file_op_hits={ev.get('file_op_hits', [])}"
                ),
                "source": str((lead_dir / "notes" / "initial_evidence.md").relative_to(ROOT)),
                "run_id": "manual",
            })

    manifest = {
        "version": 1,
        "lead_key": lead_key,
        "surface": f"{platform} {build} GameKit XPC handlers",
        "strategy": "gamekit-xpc-path-traversal",
        "class": "path-traversal-file-read",
        "method": "static-audit",
        "location": location,
        "status": "open",
        "opened_unix": now,
        "updated_unix": now,
        "current_run": "manual",
        "paths": {
            "lead_key": lead_key,
            "root": str(lead_dir.relative_to(ROOT)),
            "run_id": "manual",
            "run_root": str((lead_dir / "runs" / "manual").relative_to(ROOT)),
            "tmp_dir": str((lead_dir / "tmp").relative_to(ROOT)),
            "run_tmp_dir": str((lead_dir / "runs" / "manual" / "tmp").relative_to(ROOT)),
            "evidence_dir": str((lead_dir / "evidence").relative_to(ROOT)),
            "notes_dir": str((lead_dir / "notes").relative_to(ROOT)),
            "manifest_path": str((lead_dir / "manifest.json").relative_to(ROOT)),
        },
        "attempt_count": 0,
        "outcome_counts": {},
        "evidence": [],
        "recent": [],
        "facts": facts,
    }

    manifest_path = lead_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))

    note_lines = [
        f"# GameKit XPC path-traversal lead: {lead_key}",
        "",
        f"- **Platform:** {platform}",
        f"- **Build:** {build}",
        f"- **Image:** `{image}`",
        f"- **Field:** `{field}`",
        "",
        "## Read/load methods (guarded)",
        "",
    ]
    for s in read_syms:
        note_lines.append(f"- `{s}`")
    note_lines.extend(["", "## Write/delete/cache methods (unguarded)", ""])
    for s in write_syms:
        note_lines.append(f"- `{s}`")
    note_lines.extend([
        "",
        "## Gate-0 evidence contract",
        "",
        "A real App-Sandbox (or unprivileged) process must deliver the XPC message to "
        "`gamed` / GameKitServices with a crafted path argument. The privileged daemon "
        "must open/read/write/delete that path. For a read primitive, capture bytes from "
        "a file the caller cannot open directly and show the direct open fails with "
        "`EACCES`/`EPERM` in the same run. Static-only findings are rejected.",
        "",
        "## Disassembly / string hits",
        "",
    ])
    for m in methods:
        ev = analyses.get(_method_key(m), {})
        note_lines.append(f"### {_method_key(m)}")
        note_lines.append(f"- has_guard: {ev.get('has_guard')}")
        note_lines.append(f"- has_file_op: {ev.get('has_file_op')}")
        note_lines.append(f"- guard_hits: {ev.get('guard_hits', [])}")
        note_lines.append(f"- file_op_hits: {ev.get('file_op_hits', [])}")
        if ev.get("disasm"):
            note_lines.extend(["", "```", ev["disasm"][:2000], "```"])
        note_lines.append("")

    (lead_dir / "notes" / "initial_evidence.md").write_text("\n".join(note_lines))
    return manifest_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Static-audit GameKit XPC handlers for path-traversal leads."
    )
    parser.add_argument("--dyld-cache", type=Path, required=True,
                        help="Path to dyld_shared_cache")
    parser.add_argument("--platform", required=True,
                        help="Platform name: macos, ios, ipados")
    parser.add_argument("--build", required=True,
                        help="Build identifier, e.g. 25G72")
    parser.add_argument("--out", type=Path, default=SUMMARY_DIR,
                        help="Output directory for summary JSON")
    parser.add_argument("--extract-root", type=Path, default=None,
                        help="Directory to cache extracted images")
    args = parser.parse_args()

    cache = args.dyld_cache.resolve()
    if not cache.exists():
        raise SystemExit(f"dyld cache not found: {cache}")

    extract_root = args.extract_root or (ROOT / "work" / "gamekit-xpc-extracted")
    extract_root.mkdir(parents=True, exist_ok=True)
    LEADS_ROOT.mkdir(parents=True, exist_ok=True)
    args.out.mkdir(parents=True, exist_ok=True)

    images = find_target_images(cache)
    if not images:
        log("no GameKit* images found in cache")
        summary = {
            "platform": args.platform,
            "build": args.build,
            "dyld_cache": str(cache),
            "images_found": 0,
            "methods_scanned": 0,
            "asymmetric_findings": 0,
            "lead_manifests": [],
        }
        (args.out / f"{args.platform}_{args.build}_summary.json").write_text(
            json.dumps(summary, indent=2)
        )
        return 0

    log(f"scanning {len(images)} GameKit* images from {cache}")

    all_methods: list[tuple[str, dict]] = []
    analyses: dict[str, dict] = {}
    created_manifests: list[str] = []

    for image in images:
        log(f"image: {image}")
        methods = dump_objc_methods(cache, image)
        if not methods:
            log(f"  no ObjC methods parsed for {image}")
            continue

        extracted = extract_or_reuse_image(cache, image, extract_root)
        if not extracted:
            log(f"  could not extract {image}; continuing with --objc output only")

        candidates = candidate_methods(methods)
        log(f"  {len(candidates)} path/URL handler candidates")
        if not candidates:
            continue

        groups = group_methods_by_field(candidates)
        for m in candidates:
            ev = analyze_method(cache, image, m, extracted)
            analyses[_method_key(m)] = ev

        findings = detect_asymmetric_groups(groups, analyses)
        if not findings:
            continue

        log(f"  {len(findings)} asymmetric field group(s)")
        for finding in findings:
            manifest_path = create_lead(
                args.platform, args.build, image, finding, analyses
            )
            created_manifests.append(str(manifest_path.relative_to(ROOT)))
            log(f"  created lead: {manifest_path.name}")

    summary = {
        "platform": args.platform,
        "build": args.build,
        "dyld_cache": str(cache),
        "images_found": len(images),
        "methods_scanned": len(all_methods),
        "asymmetric_findings": 0,
        "lead_manifests": created_manifests,
    }
    summary_path = args.out / f"{args.platform}_{args.build}_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2))

    log(f"created {len(created_manifests)} lead manifests")
    log(f"summary: {summary_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
