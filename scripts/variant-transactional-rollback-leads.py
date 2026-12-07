#!/usr/bin/env python3
"""
Create APPLEWORM lead manifests from transactional rollback diff artifacts.

The detector is intentionally static-only. A generated lead is a hunting queue
item, not a finding: it must be converted through a real Apple boundary and
Gate-0 runtime artifact before submission.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent))

import apple_build_order  # noqa: E402  (path must be set first: dash-named script, not a package)


ROOT = Path(__file__).resolve().parent.parent
SUMMARY_DIRNAME = "variant-transactional-rollback"
BUILD_RE = re.compile(r"^(?P<prefix>.+)_(?P<build>[0-9]{2}[A-Z][0-9A-Za-z]+)\.symdisass$")
PAIR_RE = re.compile(r"(?P<old>[0-9]{2}[A-Z][0-9A-Za-z]+)_to_(?P<new>[0-9]{2}[A-Z][0-9A-Za-z]+)", re.IGNORECASE)
MAX_DISASSEMBLY_BYTES = 5 * 1024 * 1024


def rel(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def short_hash(text: str, length: int = 12) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:length]


def slug(text: str, fallback: str = "unknown") -> str:
    text = re.sub(r"[^A-Za-z0-9._-]+", "-", text.strip().lower()).strip("-._")
    return text or fallback


def load_detector(root: Path):
    script = root / "scripts" / "transactional-rollback-diff.py"
    spec = importlib.util.spec_from_file_location("transactional_rollback_diff", script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load detector: {script}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def build_sort_key(build: str):
    """Order builds via the canonical rule, not by sequence number.

    The local copy this replaced compared (major, train, sequence, suffix) and so ranked a
    train's prerelease seeds (reserved 5xxx band) ABOVE the shipping build that follows
    them: 26A5425a outranked 26A428. See scripts/apple_build_order.py.
    """
    return apple_build_order.manifest_sort_key(build)


def platform_build_allowed(platform: str, build: str) -> bool:
    if platform == "all":
        return True
    if platform == "macos":
        return build.startswith(("25", "26"))
    if platform in {"ios", "ipados"}:
        return build.startswith("23")
    return True


def discover_result_jsons(root: Path, explicit: list[str]) -> list[Path]:
    if explicit:
        return [Path(p) if Path(p).is_absolute() else root / p for p in explicit]
    bases = [
        root / "work" / "leads",
        root / "work" / SUMMARY_DIRNAME,
        root / "work" / "variant-diff",
        root / "work" / "variant-diff-ios",
        root / "work" / "variant-diff-ipados",
    ]
    out: list[Path] = []
    for base in bases:
        if not base.exists():
            continue
        for path in base.rglob("*transactional*rollback*.json"):
            if path.name == "manifest.json":
                continue
            if any(part.startswith("txrollback-") for part in path.parts):
                continue
            out.append(path)
    return sorted(set(out))


def discover_symdisass_pairs(root: Path, platform: str, roots: list[str]) -> list[tuple[Path, Path]]:
    bases = [root / r for r in roots] if roots else [root / "work" / "leads"]
    groups: dict[tuple[Path, str], list[tuple[str, Path]]] = {}
    for base in bases:
        if not base.exists():
            continue
        for path in base.rglob("*.symdisass"):
            try:
                if path.stat().st_size > MAX_DISASSEMBLY_BYTES:
                    continue
            except OSError:
                continue
            m = BUILD_RE.match(path.name)
            if not m:
                continue
            build = m.group("build")
            if not platform_build_allowed(platform, build):
                continue
            groups.setdefault((path.parent, m.group("prefix")), []).append((build, path))

    pairs: list[tuple[Path, Path]] = []
    for _key, rows in groups.items():
        rows = sorted(rows, key=lambda row: build_sort_key(row[0]))
        for i in range(len(rows) - 1):
            old_build, old_path = rows[i]
            new_build, new_path = rows[i + 1]
            if old_build == new_build:
                continue
            pairs.append((old_path, new_path))
    return pairs


def result_from_pair(detector, old_path: Path, new_path: Path, callee_pattern: str | None) -> dict | None:
    old_features = detector.analyze(old_path.read_text(errors="replace"), callee_pattern)
    new_features = detector.analyze(new_path.read_text(errors="replace"), callee_pattern)
    result = detector.classify(old_features, new_features)
    if result.get("classification") != "transactional-rollback-added":
        return None
    result["old"] = detector.asdict(old_features)
    result["new"] = detector.asdict(new_features)
    result["inputs"] = {
        "old": str(old_path),
        "new": str(new_path),
        "callee_pattern": callee_pattern or "",
    }
    return result


def write_pair_result(root: Path, platform: str, old_path: Path, new_path: Path, result: dict) -> Path:
    outdir = root / "work" / SUMMARY_DIRNAME / "raw"
    outdir.mkdir(parents=True, exist_ok=True)
    stem = f"{platform}_{slug(old_path.stem)}_to_{slug(new_path.stem)}_{short_hash(str(old_path) + str(new_path))}.json"
    out = outdir / stem
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return out


def load_result(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(errors="replace"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    if data.get("classification") != "transactional-rollback-added":
        return None
    if data.get("pattern") != "failed-transactional-rollback-after-partial-counted-set-insertion":
        return None
    return data


def result_identity(result: dict) -> str:
    inputs = result.get("inputs") if isinstance(result.get("inputs"), dict) else {}
    stable = {
        "pattern": result.get("pattern", ""),
        "classification": result.get("classification", ""),
        "old_state": result.get("old_state", ""),
        "new_state": result.get("new_state", ""),
        "old": str(inputs.get("old", "")),
        "new": str(inputs.get("new", "")),
        "callee_pattern": str(inputs.get("callee_pattern", "")),
        "old_loop": (result.get("old") or {}).get("loop_start_address", "") if isinstance(result.get("old"), dict) else "",
        "new_loop": (result.get("new") or {}).get("loop_start_address", "") if isinstance(result.get("new"), dict) else "",
    }
    return json.dumps(stable, sort_keys=True)


def infer_builds(result_path: Path, result: dict) -> tuple[str, str]:
    m = PAIR_RE.search(result_path.stem)
    if m:
        return m.group("old"), m.group("new")
    inputs = result.get("inputs") if isinstance(result.get("inputs"), dict) else {}
    old = infer_build_from_path(str(inputs.get("old", "")))
    new = infer_build_from_path(str(inputs.get("new", "")))
    return old, new


def infer_build_from_path(text: str) -> str:
    m = re.search(r"([0-9]{2}[A-Z][0-9A-Za-z]+)", Path(text).stem)
    return m.group(1) if m else "unknown-build"


def infer_surface(result_path: Path, result: dict, platform: str) -> tuple[str, str]:
    inputs = result.get("inputs") if isinstance(result.get("inputs"), dict) else {}
    old_path = Path(str(inputs.get("old", "")))
    stem = old_path.stem if old_path.name else result_path.stem
    stem = re.sub(r"_[0-9]{2}[A-Z][0-9A-Za-z]+$", "", stem)
    stem = stem.replace("_transactional_rollback_diff", "")
    component = "IOKit"
    if "IOGPU" in stem.upper():
        component = "IOGPUFamily"
    elif "IOSURFACE" in stem.upper():
        component = "IOSurface"
    readable = stem.replace("_", " ").strip() or "kernel function"
    return component, f"{platform} kernel {component} {readable} transactional rollback"


def manifest_paths(root: Path, lead_key: str) -> dict:
    lead_root = root / "work" / "leads" / lead_key
    return {
        "lead_key": lead_key,
        "root": rel(root, lead_root),
        "run_id": "manual",
        "run_root": rel(root, lead_root / "runs" / "manual"),
        "tmp_dir": rel(root, lead_root / "tmp"),
        "run_tmp_dir": rel(root, lead_root / "runs" / "manual" / "tmp"),
        "evidence_dir": rel(root, lead_root / "evidence"),
        "notes_dir": rel(root, lead_root / "notes"),
        "manifest_path": rel(root, lead_root / "manifest.json"),
    }


def provenance_block(root: Path, old_build: str, new_build: str, result_path: Path, result: dict) -> str:
    inputs = result.get("inputs") if isinstance(result.get("inputs"), dict) else {}
    old_path = Path(str(inputs.get("old", "")))
    new_path = Path(str(inputs.get("new", "")))
    hashes = []
    for label, path in (("old", old_path), ("new", new_path), ("result", result_path)):
        if not path.is_absolute():
            path = root / path
        if path.exists() and path.is_file():
            hashes.append(f"{label}_sha256={sha256_file(path)}")
    return "\n".join([
        "APPLEWORM_PASS_PROVENANCE",
        f"lead: transactional-rollback-{old_build}-to-{new_build}",
        f"source_root: {rel(root, result_path)}",
        f"source_rev: {';'.join(hashes) if hashes else 'sha256:PENDING'}",
        f"target_build: old={old_build};new={new_build}",
        "boundary: HOLD-static-diff-until-IOKit-userclient-delivery",
        "victim: HOLD until verify-vm proves kernel/Apple service receives attacker input",
        "input_sha256: NONE",
        f"artifact_sha256: {sha256_file(result_path) if result_path.exists() else 'PENDING'}",
        "mode: current",
    ])


def create_manifest(root: Path, platform: str, result_path: Path, result: dict) -> tuple[str, str]:
    old_build, new_build = infer_builds(result_path, result)
    component, surface = infer_surface(result_path, result, platform)
    confidence = float(result.get("confidence") or 0.0)
    lead_key = "txrollback-%s-%s-%s-to-%s-%s" % (
        slug(platform),
        slug(component),
        slug(old_build),
        slug(new_build),
        short_hash(result_identity(result)),
    )
    paths = manifest_paths(root, lead_key)
    lead_root = root / paths["root"]
    evidence_dir = root / paths["evidence_dir"]
    notes_dir = root / paths["notes_dir"]
    for d in (lead_root, evidence_dir, notes_dir, root / paths["tmp_dir"], root / paths["run_tmp_dir"]):
        d.mkdir(parents=True, exist_ok=True)

    evidence_copy = evidence_dir / result_path.name
    try:
        if result_path.resolve() != evidence_copy.resolve():
            shutil.copy2(result_path, evidence_copy)
    except FileNotFoundError:
        pass

    source_ref = rel(root, result_path)
    copied_ref = rel(root, evidence_copy)
    location = (
        f"{old_build}->{new_build}; classifier={result.get('classification')}; "
        f"old={result.get('old_state')} new={result.get('new_state')}"
    )
    fact = (
        f"Transactional rollback diff classified {old_build}->{new_build} as "
        f"{result.get('classification')} confidence={confidence:.2f}; "
        f"pattern={result.get('pattern')}; evidence={source_ref}"
    )
    prov = provenance_block(root, old_build, new_build, result_path, result)
    now = int(time.time())
    manifest = {
        "version": 1,
        "lead_key": lead_key,
        "surface": surface,
        "strategy": "variant-transactional-rollback",
        "class": "kernel-transactional-rollback",
        "method": "disasm-diff",
        "location": location,
        "status": "open",
        "opened_unix": now,
        "updated_unix": now,
        "current_run": "manual",
        "paths": paths,
        "attempt_count": 0,
        "outcome_counts": {},
        "evidence": [{"unix": now, "source": source_ref, "path": copied_ref, "note": "static classifier JSON; not Gate-0 proof"}],
        "recent": [],
        "facts": [{"unix": now, "text": fact + "\n" + prov, "source": copied_ref, "run_id": "manual"}],
    }

    manifest_path = lead_root / "manifest.json"
    if manifest_path.exists():
        return lead_key, "existing"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    note_lines = [
        f"# Transactional rollback variant lead: {lead_key}",
        "",
        "## Static Signal",
        "",
        f"- Platform: {platform}",
        f"- Component: {component}",
        f"- Build pair: {old_build} -> {new_build}",
        f"- Classification: {result.get('classification')}",
        f"- Confidence: {confidence:.2f}",
        f"- Pattern: {result.get('pattern')}",
        f"- Evidence JSON: `{copied_ref}`",
        "",
        "## Boundary Status",
        "",
        "HOLD. This is a static diff lead only. It is not submission proof until a real Apple kernel/IOKit consumer receives attacker-controlled input across a userclient boundary and a Gate-0 artifact captures the effect.",
        "",
        "## Next Steps",
        "",
        "1. Map the real userclient selector and required state setup; use `iokit-userclient-reach` before any groom work.",
        "2. Reproduce the legal setup path on the target build, preserving the structure/count fields that reach the mutating helper.",
        "3. Force the callee failure after partial insertion and capture a verify-vm panic/log/dtrace artifact from the privileged side.",
        "4. If the primitive becomes read/write/control, load `apple-target-flags` and push the real Target Flag path.",
        "",
        "## Provenance",
        "",
        "```text",
        prov,
        "```",
        "",
    ]
    (notes_dir / "initial_evidence.md").write_text("\n".join(note_lines))
    return lead_key, "created"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT), help="APPLEWORM checkout root")
    parser.add_argument("--platform", default="all", choices=["all", "macos", "ios", "ipados"])
    parser.add_argument("--result-json", action="append", default=[], help="explicit transactional rollback classifier JSON")
    parser.add_argument("--scan-root", action="append", default=[], help="relative root to scan for *.symdisass pairs")
    parser.add_argument("--callee-pattern", default=None, help="optional mutating helper regex for discovered disassembly pairs")
    parser.add_argument("--no-disassembly-scan", action="store_true", help="only ingest existing classifier JSON")
    parser.add_argument("--json", action="store_true", help="emit machine-readable summary")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    summary_dir = root / "work" / SUMMARY_DIRNAME / "leads"
    summary_dir.mkdir(parents=True, exist_ok=True)

    result_paths = discover_result_jsons(root, args.result_json)
    generated_results: list[Path] = []
    if not args.no_disassembly_scan:
        detector = load_detector(root)
        for old_path, new_path in discover_symdisass_pairs(root, args.platform, args.scan_root):
            result = result_from_pair(detector, old_path, new_path, args.callee_pattern)
            if result is None:
                continue
            generated_results.append(write_pair_result(root, args.platform, old_path, new_path, result))
        result_paths.extend(generated_results)

    created: list[str] = []
    existing: list[str] = []
    skipped = 0
    seen_identities: set[str] = set()
    for result_path in sorted(set(result_paths)):
        result = load_result(result_path)
        if result is None:
            skipped += 1
            continue
        identity = result_identity(result)
        if identity in seen_identities:
            skipped += 1
            continue
        seen_identities.add(identity)
        lead_key, status = create_manifest(root, args.platform, result_path, result)
        if status == "created":
            created.append(lead_key)
        else:
            existing.append(lead_key)

    summary = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": args.platform,
        "result_jsons_seen": len(set(result_paths)),
        "generated_result_jsons": [rel(root, p) for p in generated_results],
        "created": created,
        "existing": existing,
        "skipped": skipped,
    }
    summary_path = summary_dir / f"{args.platform}_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"transactional rollback leads: created={len(created)} existing={len(existing)} skipped={skipped} summary={rel(root, summary_path)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
