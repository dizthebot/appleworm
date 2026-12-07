#!/usr/bin/env python3
"""
dfu_state_signature_scan.py

Passive usbliter8-class DFU/EP0 state-machine signature scanner.

This is static intelligence only. It does not send USB traffic, run public PoC
code, or prove a vulnerability. It turns public PoC facts and SecureROM-derived
bytes into structured APPLEWORM leads that still require disassembly, caller tracing,
and a real Apple boundary artifact before any submission decision.
"""

from __future__ import annotations

import argparse
import fnmatch
import glob
import hashlib
import json
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LEADS_ROOT = ROOT / "work" / "leads"
LEADS_ROOT = Path(os.environ.get("APPLEWORM_LEADS_ROOT", DEFAULT_LEADS_ROOT))
DEFAULT_SUMMARY_DIR = ROOT / "work" / "bootrom-dfu-state-signatures"

USBLITER8_SOURCE_REV = "afe8b5c8998fce63e76c0b2a88c606c61e2950c7"
SECUREROMS_SOURCE_REV = "6781e16d7f6010a3083f0467b2069ac03769e651"

TEXT_EXTENSIONS = {
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".m",
    ".mm",
    ".s",
    ".S",
    ".asm",
    ".py",
    ".md",
    ".txt",
}


@dataclass(frozen=True)
class ByteRule:
    name: str
    kind: str
    pattern: bytes
    confidence: str
    weight: int
    description: str
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class TextRule:
    name: str
    kind: str
    regex: str
    confidence: str
    weight: int
    description: str
    tags: tuple[str, ...] = ()


@dataclass
class Hit:
    name: str
    kind: str
    confidence: str
    weight: int
    description: str
    tags: list[str]
    offset: str | None = None
    vaddr: str | None = None
    line: int | None = None
    snippet: str | None = None


@dataclass
class FileReport:
    path: str
    sha256: str
    size: int
    input_kind: str
    hits: list[Hit] = field(default_factory=list)


@dataclass
class Cluster:
    path: str
    sha256: str
    input_kind: str
    score: int
    confidence: str
    summary: str
    hit_names: list[str]
    tags: list[str]
    lead_manifest: str | None = None


BYTE_RULES: tuple[ByteRule, ...] = (
    ByteRule(
        "dfu_abort_setup_packet",
        "setup-packet",
        bytes.fromhex("21 06 00 00 00 00 00 00"),
        "high",
        95,
        "Class OUT-to-interface bRequest 0x06 with zero-length payload: DFU_ABORT setup shape.",
        ("dfu", "setup", "abort"),
    ),
    ByteRule(
        "apple_dfu_vid_pid_adjacent",
        "device-identity",
        bytes.fromhex("ac 05 27 12"),
        "medium",
        55,
        "Apple DFU VID/PID pair 0x05ac:0x1227 stored adjacent in little-endian form.",
        ("dfu", "device-id"),
    ),
    ByteRule(
        "apple_dfu_get_device_descriptor",
        "setup-packet",
        bytes.fromhex("80 06 00 01 00 00 12 00"),
        "medium",
        45,
        "GET_DESCRIPTOR(Device) EP0 request used by Apple DFU identification.",
        ("dfu", "setup", "descriptor"),
    ),
    ByteRule(
        "dfu_serial_cpid_string",
        "serial-string",
        b"CPID:",
        "medium",
        35,
        "Apple DFU serial identity field.",
        ("dfu", "serial"),
    ),
    ByteRule(
        "dfu_pwnd_marker",
        "serial-string",
        b" PWND:[",
        "high",
        100,
        "Public usbliter8 post-exploitation marker appended to the DFU serial string.",
        ("dfu", "serial", "poc-public"),
    ),
    ByteRule(
        "usbliter8_marker",
        "serial-string",
        b"usbliter8",
        "high",
        85,
        "Public usbliter8 marker string.",
        ("dfu", "serial", "poc-public"),
    ),
    ByteRule(
        "usb_dart_string",
        "dart-dma",
        b"USB DART",
        "medium",
        50,
        "USB DART/IOMMU string near the device-side DMA surface.",
        ("usb", "dart", "dma"),
    ),
    ByteRule(
        "magic_setup_41414242",
        "payload-dword",
        (0x41414242).to_bytes(4, "little"),
        "medium",
        35,
        "usbliter8 SETUP payload dword 0x41414242.",
        ("setup", "ack-loop", "poc-public"),
    ),
    ByteRule(
        "magic_setup_41424344",
        "payload-dword",
        (0x41424344).to_bytes(4, "little"),
        "medium",
        35,
        "usbliter8 SETUP payload dword 0x41424344.",
        ("setup", "ack-loop", "poc-public"),
    ),
    ByteRule(
        "magic_setup_42424242",
        "payload-dword",
        (0x42424242).to_bytes(4, "little"),
        "medium",
        30,
        "usbliter8 lockref smash marker dword 0x42424242.",
        ("setup", "ack-loop", "poc-public"),
    ),
    ByteRule(
        "magic_setup_43434343",
        "payload-dword",
        (0x43434343).to_bytes(4, "little"),
        "medium",
        30,
        "usbliter8 lockref smash marker dword 0x43434343.",
        ("setup", "ack-loop", "poc-public"),
    ),
)

TIMING_CONSTANTS: tuple[tuple[str, int, str], ...] = (
    ("timing_sleep_us_133", 133, "usbliter8 t8030 DFU_ABORT trigger delay."),
    ("timing_sleep_us_37", 37, "usbliter8 t8030 post-reset SETUP race delay."),
    ("timing_sleep_ms_60", 60, "usbliter8 t8030 post-shellcode settle delay."),
    ("timing_sleep_ms_286", 286, "usbliter8 t8030 post-fcall settle delay."),
    ("timing_sleep_ms_486", 486, "usbliter8 t8020/t8006 final settle delay."),
)

TEXT_RULES: tuple[TextRule, ...] = (
    TextRule(
        "source_crazy_transfer",
        "source-token",
        r"\bcrazy_transfer\b",
        "high",
        70,
        "PoC ACK-counted repeated SETUP transfer loop.",
        ("setup", "ack-loop", "source"),
    ),
    TextRule(
        "source_ack_counter",
        "source-token",
        r"\bn_ack\b|USB_PID_ACK",
        "medium",
        45,
        "PoC tracks ACK count as the state-machine oracle.",
        ("setup", "ack-loop", "source"),
    ),
    TextRule(
        "source_ep0_reset_reopen",
        "source-token",
        r"RESET_OPEN_EP0|reset_ep0_reopen|bus_reset_ep0_reopen|bus_open_ep0",
        "high",
        75,
        "PoC explicitly resets/reopens EP0 as part of state shaping.",
        ("ep0", "reset", "source"),
    ),
    TextRule(
        "source_dfu_abort_symbol",
        "source-token",
        r"\bDFU_ABORT\b|dfu_abort_req",
        "high",
        85,
        "PoC triggers DFU_ABORT as the state transition.",
        ("dfu", "abort", "source"),
    ),
    TextRule(
        "source_dfu_abort_fields",
        "source-token",
        r"bmRequestType\s*=\s*0x21|bRequest\s*=\s*0x06|wLength\s*=\s*0x0000",
        "medium",
        45,
        "PoC encodes the class OUT bRequest 0x06 zero-length setup fields.",
        ("dfu", "setup", "source"),
    ),
    TextRule(
        "source_dfu_vid_pid",
        "source-token",
        r"0x5AC|0x05ac|0x1227|idVendor|idProduct",
        "medium",
        35,
        "PoC identifies Apple DFU by VID/PID 0x05ac:0x1227.",
        ("dfu", "device-id", "source"),
    ),
    TextRule(
        "source_pwnd_serial_marker",
        "source-token",
        r"PWND:\[|CPID:",
        "high",
        70,
        "PoC reads/appends Apple DFU serial status markers.",
        ("dfu", "serial", "source"),
    ),
    TextRule(
        "source_timing_constants",
        "source-token",
        r"sleep_us\((133|37)\)|sleep_ms\((60|286|486)\)|T8030_CRAZY_DELAY",
        "medium",
        35,
        "PoC timing constants for the state-machine race.",
        ("timing", "source"),
    ),
    TextRule(
        "source_magic_payloads",
        "source-token",
        r"0x41414242|0x41424344|0x42424242|0x43434343",
        "medium",
        40,
        "PoC fixed SETUP/lockref marker dwords.",
        ("setup", "ack-loop", "source"),
    ),
    TextRule(
        "source_dart_dma",
        "source-token",
        r"\bDART\b|USB DMA|IOMMU",
        "medium",
        40,
        "PoC or ROM text references the USB DMA/DART side of the primitive.",
        ("usb", "dart", "dma", "source"),
    ),
)


def log(msg: str) -> None:
    print(f"[dfu-state] {msg}", file=sys.stderr)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def short_id(data: str | bytes, length: int = 12) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()[:length]


def is_probably_text(path: Path) -> bool:
    return path.suffix in TEXT_EXTENSIONS


def iter_input_files(values: list[str], max_file_mb: int) -> Iterable[Path]:
    seen: set[Path] = set()
    max_bytes = max_file_mb * 1024 * 1024
    for value in values:
        matches = glob.glob(value)
        if not matches:
            matches = [value]
        for match in matches:
            path = Path(match)
            if path.is_dir():
                for dirpath, dirnames, filenames in os.walk(path):
                    dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__", "node_modules"}]
                    for fn in filenames:
                        child = Path(dirpath) / fn
                        yield from maybe_yield_file(child, max_bytes, seen)
            else:
                yield from maybe_yield_file(path, max_bytes, seen)


def maybe_yield_file(path: Path, max_bytes: int, seen: set[Path]) -> Iterable[Path]:
    if not path.is_file():
        return
    try:
        real = path.resolve()
    except OSError:
        return
    if real in seen:
        return
    try:
        size = path.stat().st_size
    except OSError:
        return
    if size <= 0 or size > max_bytes:
        return
    seen.add(real)
    yield path


def scan_byte_rules(data: bytes, base: int, max_hits_per_rule: int) -> list[Hit]:
    hits: list[Hit] = []
    for rule in BYTE_RULES:
        start = 0
        count = 0
        while True:
            off = data.find(rule.pattern, start)
            if off < 0:
                break
            start = off + 1
            count += 1
            if count > max_hits_per_rule:
                continue
            hits.append(
                Hit(
                    name=rule.name,
                    kind=rule.kind,
                    confidence=rule.confidence,
                    weight=rule.weight,
                    description=rule.description,
                    tags=list(rule.tags),
                    offset=f"0x{off:x}",
                    vaddr=f"0x{base + off:x}",
                )
            )

    for name, value, description in TIMING_CONSTANTS:
        # Require a dword-sized immediate byte form. These are weak on their own,
        # so cluster scoring caps their value.
        pat = value.to_bytes(4, "little")
        start = 0
        count = 0
        while True:
            off = data.find(pat, start)
            if off < 0:
                break
            start = off + 1
            count += 1
            if count > 3:
                continue
            hits.append(
                Hit(
                    name=name,
                    kind="timing-constant",
                    confidence="low",
                    weight=10,
                    description=description,
                    tags=["timing"],
                    offset=f"0x{off:x}",
                    vaddr=f"0x{base + off:x}",
                )
            )
    return hits


def line_number_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan_text_rules(text: str, max_hits_per_rule: int) -> list[Hit]:
    hits: list[Hit] = []
    for rule in TEXT_RULES:
        count = 0
        for match in re.finditer(rule.regex, text, flags=re.IGNORECASE | re.MULTILINE):
            count += 1
            if count > max_hits_per_rule:
                break
            line = line_number_for_offset(text, match.start())
            line_start = text.rfind("\n", 0, match.start()) + 1
            line_end = text.find("\n", match.end())
            if line_end < 0:
                line_end = len(text)
            snippet = text[line_start:line_end].strip()
            if len(snippet) > 180:
                snippet = snippet[:177] + "..."
            hits.append(
                Hit(
                    name=rule.name,
                    kind=rule.kind,
                    confidence=rule.confidence,
                    weight=rule.weight,
                    description=rule.description,
                    tags=list(rule.tags),
                    line=line,
                    snippet=snippet,
                )
            )
    return hits


def decode_text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return data.decode("latin-1")
        except UnicodeDecodeError:
            return ""


def classify_input(path: Path, source_roots: list[Path]) -> str:
    resolved = path.resolve()
    for root in source_roots:
        try:
            resolved.relative_to(root.resolve())
            return "source"
        except ValueError:
            continue
    name = path.name.lower()
    if "securerom" in name or "iboot-" in name and name.endswith(".bin"):
        return "bootrom-dump"
    if fnmatch.fnmatch(name, "iboot*") or "sep" in name or "sptm" in name or "txm" in name:
        return "firmware"
    return "binary"


def scan_file(path: Path, source_roots: list[Path], base: int, max_hits_per_rule: int) -> FileReport:
    data = path.read_bytes()
    input_kind = classify_input(path, source_roots)
    hits = scan_byte_rules(data, base, max_hits_per_rule)
    if input_kind == "source" or is_probably_text(path):
        text = decode_text(data)
        if text:
            hits.extend(scan_text_rules(text, max_hits_per_rule))
    return FileReport(
        path=str(path),
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        input_kind=input_kind,
        hits=hits,
    )


def confidence_for(hit_names: set[str], tags: set[str], score: int) -> str:
    if "dfu_pwnd_marker" in hit_names or "usbliter8_marker" in hit_names:
        return "high"
    if "dfu_abort_setup_packet" in hit_names and ({"ep0", "ack-loop", "dart"} & tags):
        return "high"
    if "source_dfu_abort_symbol" in hit_names and ({"ep0", "ack-loop"} & tags):
        return "high"
    if "dfu_abort_setup_packet" in hit_names:
        return "medium"
    if score >= 140:
        return "high"
    if score >= 80:
        return "medium"
    return "low"


def summarize_cluster(report: FileReport) -> Cluster | None:
    if not report.hits:
        return None

    hit_names = {hit.name for hit in report.hits}
    tags = {tag for hit in report.hits for tag in hit.tags}
    timing_score = min(30, sum(hit.weight for hit in report.hits if hit.kind == "timing-constant"))
    non_timing_names = {hit.name for hit in report.hits if hit.kind != "timing-constant"}
    name_weight = {}
    for hit in report.hits:
        if hit.kind == "timing-constant":
            continue
        name_weight[hit.name] = max(name_weight.get(hit.name, 0), hit.weight)
    score = sum(name_weight.values()) + timing_score
    confidence = confidence_for(hit_names, tags, score)

    if confidence == "low" and score < 80:
        return None

    summary_bits = []
    if "dfu_abort_setup_packet" in hit_names or "source_dfu_abort_symbol" in hit_names:
        summary_bits.append("DFU_ABORT")
    if "ep0" in tags:
        summary_bits.append("EP0 reset/reopen")
    if "ack-loop" in tags:
        summary_bits.append("ACK-counted SETUP loop")
    if "dart" in tags or "dma" in tags:
        summary_bits.append("USB DART/DMA")
    if "serial" in tags:
        summary_bits.append("DFU serial markers")
    if "timing" in tags:
        summary_bits.append("timing constants")
    if not summary_bits:
        summary_bits.append("DFU state-machine signature")

    return Cluster(
        path=report.path,
        sha256=report.sha256,
        input_kind=report.input_kind,
        score=score,
        confidence=confidence,
        summary=", ".join(summary_bits),
        hit_names=sorted(hit_names),
        tags=sorted(tags),
    )


def slugify(value: str, limit: int = 72) -> str:
    slug = re.sub(r"[^a-z0-9_-]+", "-", value.lower()).strip("-")
    return slug[:limit].strip("-") or "dfu-state"


def rel_or_abs(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def create_lead(platform: str, build: str, cluster: Cluster, hits: list[Hit]) -> Path:
    lead_id = short_id(f"{cluster.path}:{cluster.sha256}:{cluster.hit_names}")
    lead_key = f"dfu_{platform}_{build}_{lead_id}_{slugify(Path(cluster.path).name)}"
    lead_dir = LEADS_ROOT / lead_key
    lead_dir.mkdir(parents=True, exist_ok=True)
    (lead_dir / "evidence").mkdir(exist_ok=True)
    (lead_dir / "notes").mkdir(exist_ok=True)
    (lead_dir / "tmp").mkdir(exist_ok=True)
    (lead_dir / "runs" / "manual" / "tmp").mkdir(parents=True, exist_ok=True)

    now = int(time.time())
    evidence_path = lead_dir / "evidence" / "signature_cluster.json"
    evidence = {
        "cluster": asdict(cluster),
        "hits": [asdict(hit) for hit in hits[:80]],
        "provenance": {
            "input_sha256": cluster.sha256,
            "usbliter8_source_rev": USBLITER8_SOURCE_REV,
            "secureroms_source_rev": SECUREROMS_SOURCE_REV,
            "mode": "static-intel-hold",
        },
    }
    evidence_path.write_text(json.dumps(evidence, indent=2))

    fact = (
        f"usbliter8-class DFU/EP0 state-machine static signature in {cluster.path}: "
        f"{cluster.summary}; confidence={cluster.confidence}; score={cluster.score}. "
        "HOLD until disassembly proves a mutable Apple consumer parses attacker-controlled "
        "USB/DFU state across a real boundary."
    )

    manifest = {
        "version": 1,
        "lead_key": lead_key,
        "surface": f"{platform} {build} firmware/BootROM-derived USB DFU state machine",
        "strategy": "bootrom-dfu-state-signature",
        "class": "usb-dfu-state-machine-signal",
        "method": "static-audit",
        "location": cluster.path,
        "status": "open",
        "opened_unix": now,
        "updated_unix": now,
        "current_run": "manual",
        "paths": {
            "lead_key": lead_key,
            "root": rel_or_abs(lead_dir),
            "run_id": "manual",
            "run_root": rel_or_abs(lead_dir / "runs" / "manual"),
            "tmp_dir": rel_or_abs(lead_dir / "tmp"),
            "run_tmp_dir": rel_or_abs(lead_dir / "runs" / "manual" / "tmp"),
            "evidence_dir": rel_or_abs(lead_dir / "evidence"),
            "notes_dir": rel_or_abs(lead_dir / "notes"),
            "manifest_path": rel_or_abs(lead_dir / "manifest.json"),
        },
        "attempt_count": 0,
        "outcome_counts": {},
        "evidence": [rel_or_abs(evidence_path)],
        "recent": [],
        "facts": [
            {
                "unix": now,
                "text": fact,
                "source": rel_or_abs(evidence_path),
                "run_id": "manual",
            }
        ],
    }
    manifest_path = lead_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))

    note_lines = [
        f"# DFU state-machine signature lead: {lead_key}",
        "",
        f"- Platform: `{platform}`",
        f"- Build: `{build}`",
        f"- Input: `{cluster.path}`",
        f"- Input kind: `{cluster.input_kind}`",
        f"- Input SHA-256: `{cluster.sha256}`",
        f"- Confidence: `{cluster.confidence}`",
        f"- Score: `{cluster.score}`",
        f"- Summary: {cluster.summary}",
        "",
        "## Hits",
        "",
    ]
    for hit in hits[:40]:
        loc = hit.offset or (f"line {hit.line}" if hit.line else "n/a")
        note_lines.append(f"- `{hit.name}` at `{loc}`: {hit.description}")
    note_lines.extend(
        [
            "",
            "## Gate notes",
            "",
            "1. Treat this as HOLD/static-only evidence.",
            "2. Disassemble the target site and identify the trusted state/length/count/index field.",
            "3. Trace to a mutable Apple firmware or host/device delivery boundary.",
            "4. Only build a structure-preserving, coverage-guided, disasm-anchored mutation if a real boundary exists.",
            "5. Do not submit public usbliter8 or same-process/self-corruption proof.",
            "",
        ]
    )
    (lead_dir / "notes" / "initial_evidence.md").write_text("\n".join(note_lines))
    return manifest_path


def should_emit_lead(cluster: Cluster, emit_source_leads: bool) -> bool:
    if cluster.input_kind == "source" and not emit_source_leads:
        return False
    if cluster.confidence == "high":
        return True
    return cluster.confidence == "medium" and cluster.score >= 120


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan for passive usbliter8-class DFU/EP0 state-machine signatures.")
    parser.add_argument("targets", nargs="*", help="Files, directories, or globs to scan")
    parser.add_argument("--source-root", action="append", default=[], help="Optional public PoC/source root to scan as text")
    parser.add_argument("--platform", default="unknown", help="Platform label for report/lead manifests")
    parser.add_argument("--build", default="unknown", help="Build label for report/lead manifests")
    parser.add_argument("--base", type=lambda x: int(x, 0), default=0x100000000, help="Virtual base for offset display")
    parser.add_argument("--out", type=Path, default=DEFAULT_SUMMARY_DIR / "dfu_state_signatures.json", help="Output JSON report")
    parser.add_argument("--emit-leads", action="store_true", help="Create APPLEWORM lead manifests for high-signal non-source clusters")
    parser.add_argument("--emit-source-leads", action="store_true", help="Also create leads for source-only public PoC clusters")
    parser.add_argument("--max-file-mb", type=int, default=256, help="Skip files larger than N MB")
    parser.add_argument("--max-hits-per-rule", type=int, default=20, help="Per-file cap for each rule")
    args = parser.parse_args()

    source_roots = [Path(p) for p in args.source_root if Path(p).exists()]
    inputs = list(args.targets)
    inputs.extend(str(p) for p in source_roots)
    if not inputs:
        log("no inputs; no-op")
        return 0

    files = list(iter_input_files(inputs, args.max_file_mb))
    if not files:
        log("no scan files after filtering; no-op")
        return 0

    reports: list[FileReport] = []
    clusters: list[Cluster] = []
    lead_manifests: list[str] = []
    LEADS_ROOT.mkdir(parents=True, exist_ok=True)

    for path in files:
        try:
            report = scan_file(path, source_roots, args.base, args.max_hits_per_rule)
        except OSError as exc:
            log(f"skip unreadable {path}: {exc}")
            continue
        reports.append(report)
        cluster = summarize_cluster(report)
        if not cluster:
            continue
        hits = report.hits
        if args.emit_leads and should_emit_lead(cluster, args.emit_source_leads):
            manifest = create_lead(args.platform, args.build, cluster, hits)
            cluster.lead_manifest = rel_or_abs(manifest)
            lead_manifests.append(rel_or_abs(manifest))
        clusters.append(cluster)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    out = {
        "generated_unix": int(time.time()),
        "platform": args.platform,
        "build": args.build,
        "mode": "static-intel-hold",
        "source_revisions": {
            "usbliter8_mirror": USBLITER8_SOURCE_REV,
            "zzVertigo_SecureROMs": SECUREROMS_SOURCE_REV,
        },
        "input_count": len(files),
        "file_count_with_hits": sum(1 for report in reports if report.hits),
        "cluster_count": len(clusters),
        "lead_manifests": lead_manifests,
        "rules": {
            "byte_rules": [rule.name for rule in BYTE_RULES],
            "text_rules": [rule.name for rule in TEXT_RULES],
            "timing_constants": [name for name, _value, _desc in TIMING_CONSTANTS],
        },
        "files": [
            {
                **{k: v for k, v in asdict(report).items() if k != "hits"},
                "hit_count": len(report.hits),
                "hits": [asdict(hit) for hit in report.hits[:80]],
            }
            for report in reports
            if report.hits
        ],
        "clusters": [asdict(cluster) for cluster in clusters],
    }
    args.out.write_text(json.dumps(out, indent=2))
    log(
        f"scanned {len(files)} file(s), hits={out['file_count_with_hits']}, "
        f"clusters={len(clusters)}, leads={len(lead_manifests)}; report={args.out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
