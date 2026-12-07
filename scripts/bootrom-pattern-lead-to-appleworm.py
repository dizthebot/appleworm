#!/usr/bin/env python3
"""
Convert BootROM pattern-replay matches into APPLEWORM lead manifests.

Each match becomes a lead in work/leads/<lead_key>/ with:
  - manifest.json
  - notes/initial_evidence.md
  - a summary JSON retained in work/variant-bootrom-pattern-replay/leads/
"""

import json
import hashlib
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEADS_ROOT = ROOT / "work" / "leads"
SUMMARY_DIR = ROOT / "work" / "variant-bootrom-pattern-replay" / "leads"


def lead_key(platform: str, build: str, source_dump: str, match: dict) -> str:
    vaddr = match["vaddr"].replace("0x", "")
    binary = Path(match["binary"]).name.replace(".", "_")
    base = f"brp_{platform}_{build}_{source_dump}_{binary}_{vaddr}_{match['pattern_type']}"
    # APPLEWORM lead keys are usually kebab-case / alphanumeric + underscore.
    return base[:120]


def pattern_to_class(pattern_type: str) -> str:
    if "write" in pattern_type:
        return "memory-corruption-write"
    if "read" in pattern_type:
        return "memory-corruption-read"
    return "memory-corruption"


def create_lead(platform: str, build: str, source_dump: str, match: dict) -> Path:
    key = lead_key(platform, build, source_dump, match)
    lead_dir = LEADS_ROOT / key
    lead_dir.mkdir(parents=True, exist_ok=True)
    (lead_dir / "evidence").mkdir(exist_ok=True)
    (lead_dir / "notes").mkdir(exist_ok=True)
    (lead_dir / "tmp").mkdir(exist_ok=True)
    (lead_dir / "runs" / "manual" / "tmp").mkdir(parents=True, exist_ok=True)

    now = int(time.time())
    manifest = {
        "version": 1,
        "lead_key": key,
        "surface": f"{platform} {build} firmware: iBoot/SEPOS/SPTM/TXM",
        "strategy": "bootrom-pattern-replay",
        "class": pattern_to_class(match["pattern_type"]),
        "method": "static-audit",
        "location": f"{match['binary']}:{match['vaddr']}",
        "status": "open",
        "opened_unix": now,
        "updated_unix": now,
        "current_run": "manual",
        "paths": {
            "lead_key": key,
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
        "facts": [
            {
                "unix": now,
                "text": (
                    f"BootROM {match['pattern_type']} pattern from {source_dump} matched at "
                    f"{match['vaddr']} in {match['binary']}. {match['description']} "
                    "Next: decode str/ldr, trace 2+ caller frames, confirm attacker-controlled length."
                ),
                "source": str((lead_dir / "notes" / "initial_evidence.md").relative_to(ROOT)),
                "run_id": "manual",
            }
        ],
    }

    manifest_path = lead_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))

    note_lines = [
        f"# BootROM pattern-replay lead: {key}",
        "",
        f"- **Platform:** {platform}",
        f"- **Build:** {build}",
        f"- **Pattern source (BootROM dump):** {source_dump}",
        f"- **Target binary:** {match['binary']}",
        f"- **Target vaddr:** {match['vaddr']}",
        f"- **Pattern type:** {match['pattern_type']}",
        f"- **Confidence:** {match['confidence']}",
        "",
        "## Description",
        "",
        match["description"],
        "",
        "## Disassembly context",
        "",
    ]
    for insn in match.get("instructions", [])[:20]:
        note_lines.append(f"- `{insn['vaddr']}`: {insn['mnemonic']} {insn['op_str']}")
    note_lines.extend([
        "",
        "## Next steps",
        "",
        "1. Decode the faulting instruction: `str` = write, `ldr` = read.",
        "2. Trace 2+ caller frames per `apple-verify-memsafety`.",
        "3. Confirm attacker-controlled length reaches the site across a real boundary.",
        "4. Build a Gate-0 artifact and push to Target Flag if applicable.",
        "",
    ])
    (lead_dir / "notes" / "initial_evidence.md").write_text("\n".join(note_lines))

    return manifest_path


def main() -> int:
    if len(sys.argv) != 4:
        print("Usage: bootrom-pattern-lead-to-appleworm.py <report.json> <platform> <build>", file=sys.stderr)
        return 1

    report_path = Path(sys.argv[1])
    platform = sys.argv[2]
    build = sys.argv[3]

    if not report_path.is_file():
        print(f"report not found: {report_path}", file=sys.stderr)
        return 0

    report = json.loads(report_path.read_text())
    matches = report.get("matches", [])
    if not matches:
        print("no matches; no leads created")
        return 0

    source_dump = Path(report.get("pattern_source", "unknown")).stem.replace("_ring_patterns", "")
    SUMMARY_DIR.mkdir(parents=True, exist_ok=True)

    def rel_or_abs(p: Path) -> str:
        try:
            return str(p.relative_to(ROOT))
        except ValueError:
            return str(p)

    created = []
    for match in matches:
        manifest_path = create_lead(platform, build, source_dump, match)
        created.append(rel_or_abs(manifest_path))

    summary = {
        "source": rel_or_abs(report_path),
        "platform": platform,
        "build": build,
        "pattern_source": source_dump,
        "match_count": len(matches),
        "lead_manifests": created,
    }
    summary_file = SUMMARY_DIR / f"{platform}_{build}_{source_dump}_summary.json"
    summary_file.write_text(json.dumps(summary, indent=2))

    print(f"created {len(created)} APPLEWORM lead manifests; summary: {summary_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
