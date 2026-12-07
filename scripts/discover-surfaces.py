#!/usr/bin/env python3
"""
discover-surfaces.py

Enumerate candidate attacker-reachable macOS/iOS surfaces from the local system
and cross-reference them against the APPLEWORM reachable_parsers.tsv inventory and
memory-snapshot project files.

Outputs a ranked list of unmapped surfaces with hints about reachability.

Usage:
    python3 scripts/discover-surfaces.py [--root /path/to/project] [--show all]

Safety: read-only; does not load, mount, or mutate anything. Uses subprocess
calls to kextstat/launchctl and filesystem walks under /System/Library.
"""

import argparse
import csv
import os
import plistlib
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from xml.parsers.expat import ExpatError

# Directories that commonly contain attacker-reachable parsers.
SCAN_DIRS = [
    "/System/Library/Extensions",
    "/System/Library/XPCServices",
    "/System/Library/LaunchDaemons",
    "/System/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "/Library/LaunchAgents",
    "/System/Library/QuickLook",
    "/System/Library/Spotlight",
    "/System/Library/Video/Plug-Ins",
    "/System/Library/Audio/Plug-Ins",
    "/System/Library/Filesystems",
]

# Bundle types that are commonly parsers or service endpoints.
PARSER_BUNDLE_SUFFIXES = (
    ".kext",
    ".xpc",
    ".qlgenerator",
    ".mdimporter",
    ".bundle",
    ".appex",
)

# Low-level Apple kexts that are not attacker-reachable parsers.
KEXT_SKIP_LIST = (
    "iokit", "libkern", "mach", "osbundle", "kec", "corecrypto",
    "applefscompression", "kpi.", "driverkit", "platfor",
)

# Common tokens that should not count as a surface match.
STOP_TOKENS = {
    "apple", "mac", "macos", "ios", "project", "audit", "hunt", "finding",
    "dead", "neg", "fold", "hardwall", "falsepos", "unreachable", "bydesign",
    "variant", "2026", "2025", "analysis", "surface", "parser", "kernel",
    "user", "com", "private", "framework", "service", "daemon", "agent",
    "test", "probe", "disasm", "strings", "syms", "full", "sort", "txt",
    "internal", "draft", "report", "feedback", "methodology", "progress",
    "local", "remote", "network", "client", "server", "data", "info",
}

# Generic TSV tokens (processes, classes, target flags) that should not match a candidate.
TSV_STOP_TOKENS = {
    "kernel_task", "commpage-kernel", "commpage-user", "memory-safety-codec",
    "integer-overflow", "type-confusion", "spoofed-injection", "privileged-sink-gap",
    "device-served-parser", "mig", "xpc", "runtime-trace", "disasm-diff",
    "structure-preserving-fuzz", "caller-parameter-geometry",
    "hostile-server-reply", "auth-state-machine",
    "n/a", "qlmanage", "mdworker", "mdimport", "victim", "crash", "ips",
    "log", "readback", "sandbox", "app", "file", "image", "video", "audio",
}

DEFAULT_SPOTLIGHT_ROOT = Path("/System/Library/Spotlight")
DEFAULT_QUICKLOOK_ROOT = Path("/System/Library/QuickLook")
DEFAULT_APPLICATIONS_ROOT = Path("/Applications")
DEFAULT_SPOTLIGHT_ROOTS = (
    DEFAULT_SPOTLIGHT_ROOT,
    DEFAULT_APPLICATIONS_ROOT,
)
DEFAULT_QUICKLOOK_EXTENSION_ROOTS = (
	Path("/System/Library/ExtensionKit/Extensions"),
	Path("/System/Applications"),
	Path("/System/Cryptexes/App/System"),
	Path("/System/Library/CoreServices"),
    Path("/System/Library/Frameworks"),
    Path("/System/Library/PrivateFrameworks"),
    DEFAULT_APPLICATIONS_ROOT,
)
DEFAULT_SPOTLIGHT_EXTENSION_ROOTS = DEFAULT_QUICKLOOK_EXTENSION_ROOTS


def run(cmd: List[str], timeout: int = 30) -> str:
    """Run a command and return stdout as text; swallow errors."""
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        ).stdout
    except Exception as e:
        return f"# error: {e}"


def collect_kexts() -> List[Tuple[str, str, str]]:
    """Return list of (bundle_id, name, path) for loaded kexts."""
    out = run(["/usr/sbin/kextstat", "-l"])
    kexts = []
    for line in out.splitlines():
        # kextstat -l lines look like:
        #   123    0 0xffff... 0x1234    0x1234    com.apple.driver.Example (1.0)
        parts = line.split()
        if len(parts) < 6:
            continue
        bundle = parts[5]
        # crude path guess
        path = f"/System/Library/Extensions/{bundle.rsplit('.', 1)[-1]}.kext"
        kexts.append((bundle, bundle.rsplit(".", 1)[-1], path))
    return kexts


def collect_filesystem_kexts() -> List[Tuple[str, str, str]]:
    """Return filesystem kexts specifically."""
    kexts = collect_kexts()
    return [
        (bid, name, path)
        for bid, name, path in kexts
        if any(x in bid.lower() for x in ("filesystem", "nfs", "smb", "afp", "webdav", "hfs", "msdos", "udf", "cd9660", "exfat"))
    ]


def collect_bundle_walk(root: str, suffix: str) -> List[Tuple[str, str, str]]:
    """Walk root and return (identifier_or_name, name, path) for bundles matching suffix."""
    found = []
    root_path = Path(root)
    if not root_path.exists():
        return found
    for p in root_path.rglob(f"*{suffix}"):
        name = p.stem
        # Try to read CFBundleIdentifier from Info.plist if present.
        plist = p / "Contents" / "Info.plist"
        if not plist.exists():
            plist = p / "Info.plist"
        bundle_id = name
        if plist.exists():
            try:
                with plist.open("rb") as plist_file:
                    plist_data = plistlib.load(plist_file)
                plist_bundle_id = plist_data.get("CFBundleIdentifier")
                if isinstance(plist_bundle_id, str) and plist_bundle_id:
                    bundle_id = plist_bundle_id
            except (OSError, plistlib.InvalidFileException, ValueError, ExpatError):
                pass
        found.append((bundle_id, name, str(p)))
    return found


def collect_daemons() -> List[Tuple[str, str, str]]:
    """Collect LaunchDaemon/LaunchAgent plists and infer label."""
    found = []
    for d in [
        "/System/Library/LaunchDaemons",
        "/System/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/Library/LaunchAgents",
    ]:
        dp = Path(d)
        if not dp.exists():
            continue
        for plist in dp.glob("*.plist"):
            label = plist.stem
            found.append((label, label, str(plist)))
    return found


def collect_xpc_services() -> List[Tuple[str, str, str]]:
    return collect_bundle_walk("/System/Library/XPCServices", ".xpc")


def registered_parser_coverage_key(kind: str, bundle_id: str, uti: str) -> str:
    """Return the exact inventory key prefix for one registered parser facet."""
    return f"{kind}-uti:{bundle_id.lower()}:{uti.lower()}"


def registered_parser_bundle_coverage_key(kind: str, bundle_id: str) -> str:
    """Return an exact key for a registered handler with no declared UTI facet."""
    return f"{kind}-bundle:{bundle_id.lower()}"


def quicklook_generator_coverage_key(bundle_id: str, uti: str) -> str:
    return registered_parser_coverage_key("quicklook-generator", bundle_id, uti)


def spotlight_importer_coverage_key(bundle_id: str, uti: str) -> str:
    """Return the exact inventory key for one importer UTI facet."""
    return registered_parser_coverage_key("spotlight-importer", bundle_id, uti)


def spotlight_importer_leaf_coverage_key(bundle_id: str, uti: str, leaf: str) -> str:
    """Return a bundle/UTI/leaf key so sibling parser arms cannot share walls."""
    return f"{spotlight_importer_coverage_key(bundle_id, uti)}:{leaf.lower()}"


def quicklook_extension_coverage_key(
    extension_point: str, bundle_id: str, uti: str
) -> str:
    kind = extension_point.removeprefix("com.apple.quicklook.").replace(".", "-")
    return registered_parser_coverage_key(f"quicklook-{kind}", bundle_id, uti)


def _document_type_utis(plist_data: object) -> Set[str]:
    """Extract declared LSItemContentTypes from a bundle Info.plist."""
    if not isinstance(plist_data, dict):
        return set()
    document_types = plist_data.get("CFBundleDocumentTypes", [])
    if not isinstance(document_types, list):
        return set()

    utis = set()
    for document_type in document_types:
        if not isinstance(document_type, dict):
            continue
        content_types = document_type.get("LSItemContentTypes", [])
        if isinstance(content_types, str):
            content_types = [content_types]
        if not isinstance(content_types, list):
            continue
        utis.update(
            content_type
            for content_type in content_types
            if isinstance(content_type, str) and content_type
        )
    return utis


def _spotlight_importer_utis(plist_data: object) -> Set[str]:
    """Compatibility wrapper for Spotlight importer registration tests."""
    return _document_type_utis(plist_data)


def _bundle_plist(bundle_path: Path) -> Tuple[str, object]:
    plist_path = bundle_path / "Contents" / "Info.plist"
    if not plist_path.exists():
        plist_path = bundle_path / "Info.plist"
    if not plist_path.exists():
        return bundle_path.stem, {}
    try:
        with plist_path.open("rb") as plist_file:
            plist_data = plistlib.load(plist_file)
    except (OSError, plistlib.InvalidFileException, ValueError, ExpatError):
        return bundle_path.stem, {}
    bundle_id = plist_data.get("CFBundleIdentifier")
    if not isinstance(bundle_id, str) or not bundle_id:
        bundle_id = bundle_path.stem
    return bundle_id, plist_data


def _admit_apple_parser_bundle(bundle_path: Path, bundle_id: str) -> bool:
    """Require Apple identity and platform signing under /Applications."""
    try:
        bundle_path.relative_to(DEFAULT_APPLICATIONS_ROOT)
    except ValueError:
        return True
    return bundle_id.lower().startswith("com.apple.") and _apple_signed_bundle(
        bundle_path
    )


def _apple_signed_bundle(bundle_path: Path) -> bool:
    try:
        result = subprocess.run(
            ["/usr/bin/codesign", "-dvvv", str(bundle_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0:
        return False
    authorities = {
        line.strip()
        for line in (result.stdout + result.stderr).splitlines()
        if line.startswith("Authority=")
    }
    return bool(
        authorities
        & {
            "Authority=Software Signing",
            "Authority=macOS CA",
        }
    )


def collect_quicklook_generators(
    root: Path = DEFAULT_QUICKLOOK_ROOT,
) -> List[Tuple[str, str, str, Optional[str]]]:
    """Return one candidate per UTI advertised by each legacy generator."""
    found = []
    if not root.exists():
        return found
    for bundle_path in root.rglob("*.qlgenerator"):
        name = bundle_path.stem
        bundle_id, plist_data = _bundle_plist(bundle_path)
        utis = _document_type_utis(plist_data)
        if utis:
            for uti in sorted(utis):
                found.append((
                    bundle_id,
                    f"{name} [{uti}]",
                    str(bundle_path),
                    quicklook_generator_coverage_key(bundle_id, uti),
                ))
        else:
            found.append((
                bundle_id,
                name,
                str(bundle_path),
                registered_parser_bundle_coverage_key(
                    "quicklook-generator", bundle_id
                ),
            ))
    return found


def _extension_registrations(plist_data: object) -> List[Tuple[str, Set[str]]]:
    """Extract point-scoped Quick Look and Spotlight importer registrations."""
    if not isinstance(plist_data, dict):
        return []
    registrations: List[Tuple[str, Set[str]]] = []
    extension_kit = plist_data.get("EXAppExtensionAttributes")
    if isinstance(extension_kit, dict):
        point = extension_kit.get("EXExtensionPointIdentifier")
        registrations.extend(_extension_registration(point, extension_kit))
    ns_extension = plist_data.get("NSExtension")
    if isinstance(ns_extension, dict):
        attributes = ns_extension.get("NSExtensionAttributes")
        if not isinstance(attributes, dict):
            attributes = ns_extension
        point = ns_extension.get("NSExtensionPointIdentifier")
        registrations.extend(_extension_registration(point, attributes))
    return registrations


def _extension_registration(
    point: object, attributes: object
) -> List[Tuple[str, Set[str]]]:
    if not isinstance(point, str) or not (
        point.startswith("com.apple.quicklook.") or point == "com.apple.spotlight.import"
    ):
        return []
    if not isinstance(attributes, dict):
        attributes = {}
    utis: Set[str] = set()
    for key in ("QLSupportedContentTypes", "CSSupportedContentTypes"):
        content_types = attributes.get(key, [])
        if isinstance(content_types, str):
            content_types = [content_types]
        if isinstance(content_types, list):
            utis.update(
                content_type
                for content_type in content_types
                if isinstance(content_type, str) and content_type
            )
    return [(point, utis)]


def _searchable_items_only(plist_data: object) -> bool:
    """True when a Quick Look extension declares QLSupportsSearchableItems=true."""
    if not isinstance(plist_data, dict):
        return False
    ns_extension = plist_data.get("NSExtension")
    if not isinstance(ns_extension, dict):
        return False
    attributes = ns_extension.get("NSExtensionAttributes")
    if not isinstance(attributes, dict):
        attributes = ns_extension
    return attributes.get("QLSupportsSearchableItems") is True


def _extension_coverage_kind(point: str) -> str:
    return point.removeprefix("com.apple.").replace(".", "-")


def collect_parser_extensions(
    roots: Tuple[Path, ...], point_prefix: str, searchable_only: bool = False
) -> List[Tuple[str, str, str, Optional[str]]]:
    """Return one candidate per point-scoped UTI for registered parser extensions."""
    found = []
    seen_paths: Set[str] = set()
    for root in roots:
        if not root.exists():
            continue
        for bundle_path in root.rglob("*.appex"):
            path = str(bundle_path)
            if path in seen_paths:
                continue
            seen_paths.add(path)
            bundle_id, plist_data = _bundle_plist(bundle_path)
            if not _admit_apple_parser_bundle(bundle_path, bundle_id):
                continue
            for point, utis in _extension_registrations(plist_data):
                if not point.startswith(point_prefix):
                    continue
                name = f"{bundle_path.stem} [{point}]"
                kind = _extension_coverage_kind(point)
                if utis:
                    for uti in sorted(utis):
                        found.append((
                            bundle_id,
                            f"{name} [{uti}]",
                            path,
                            registered_parser_coverage_key(kind, bundle_id, uti),
                        ))
                elif _searchable_items_only(plist_data) == searchable_only:
                    # Searchable-item-only previews take no file URL: they are
                    # kept visible under their own category, not as file parsers.
                    found.append((
                        bundle_id,
                        name,
                        path,
                        registered_parser_bundle_coverage_key(kind, bundle_id),
                    ))
    return found


def collect_quicklook_extensions(
    roots: Tuple[Path, ...] = DEFAULT_QUICKLOOK_EXTENSION_ROOTS,
) -> List[Tuple[str, str, str, Optional[str]]]:
    """Return registered modern Quick Look preview/thumbnail UTI facets."""
    return collect_parser_extensions(roots, "com.apple.quicklook.")


def collect_quicklook_searchable_item_extensions(
    roots: Tuple[Path, ...] = DEFAULT_QUICKLOOK_EXTENSION_ROOTS,
) -> List[Tuple[str, str, str, Optional[str]]]:
    """Return Quick Look extensions that only preview Spotlight searchable items."""
    return collect_parser_extensions(roots, "com.apple.quicklook.", searchable_only=True)


def collect_spotlight_extensions(
    roots: Tuple[Path, ...] = DEFAULT_SPOTLIGHT_EXTENSION_ROOTS,
) -> List[Tuple[str, str, str, Optional[str]]]:
    """Return modern CoreSpotlight import extension UTI facets."""
    return collect_parser_extensions(roots, "com.apple.spotlight.import")


def collect_spotlight_importers(
    root: object = DEFAULT_SPOTLIGHT_ROOTS,
) -> List[Tuple[str, str, str, Optional[str]]]:
    """Return one candidate per declared importer UTI, plus un-faceted fallbacks."""
    found = []
    roots = (root,) if isinstance(root, Path) else tuple(root)
    bundle_paths: List[Path] = []
    for scan_root in roots:
        if scan_root.exists():
            bundle_paths.extend(scan_root.rglob("*.mdimporter"))

    seen_paths: Set[str] = set()
    for bundle_path in bundle_paths:
        path = str(bundle_path)
        if path in seen_paths:
            continue
        seen_paths.add(path)
        name = bundle_path.stem
        plist_path = bundle_path / "Contents" / "Info.plist"
        if not plist_path.exists():
            plist_path = bundle_path / "Info.plist"

        bundle_id = name
        utis: Set[str] = set()
        if plist_path.exists():
            try:
                with plist_path.open("rb") as plist_file:
                    plist_data = plistlib.load(plist_file)
                plist_bundle_id = plist_data.get("CFBundleIdentifier")
                if isinstance(plist_bundle_id, str) and plist_bundle_id:
                    bundle_id = plist_bundle_id
                utis = _document_type_utis(plist_data)
            except (OSError, plistlib.InvalidFileException, ValueError, ExpatError):
                pass

        if not _admit_apple_parser_bundle(bundle_path, bundle_id):
            continue
        if utis:
            for uti in sorted(utis):
                coverage_key = spotlight_importer_coverage_key(bundle_id, uti)
                found.append((bundle_id, f"{name} [{uti}]", str(bundle_path), coverage_key))
        else:
            found.append((
                bundle_id,
                name,
                str(bundle_path),
                registered_parser_bundle_coverage_key(
                    "spotlight-importer", bundle_id
                ),
            ))
    return found


def collect_network_daemons() -> List[Tuple[str, str, str]]:
    """Filter LaunchDaemons that look network-facing by label."""
    network_hints = re.compile(
        r"(mDNS|dns|dhcp|ntp|vpn|ipsec|ike|racoon|ssh|ftp|telnet|smb|nfs|afp|webdav|captive|wireless|bluetooth|rapport|ids|aps|icloud|cloudkit|mail|calendar|contacts|notes|reminders|messages|facetime|screen|vnc|ard|config)"
    )
    daemons = collect_daemons()
    return [(bid, name, path) for bid, name, path in daemons if network_hints.search(bid.lower())]


def tokenize(text: str) -> Set[str]:
    """Extract lowercase alphanumeric tokens from text."""
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def load_existing_surfaces(project_root: Path) -> Dict[str, Set[str]]:
    """
    Load surfaces already tracked in reachable_parsers.tsv and memory-snapshot.
    Returns {category: set_of_tokens}.
    """
    existing: Dict[str, Set[str]] = {
        "tsv": set(),
        "memory": set(),
        "coverage_keys": set(),
    }
    tsv_path = project_root / "data" / "reachable_parsers.tsv"
    if tsv_path.exists():
        with tsv_path.open() as f:
            # Skip pure comment lines, but keep the header row even if it starts with '#'.
            lines = [
                line
                for line in f
                if line.strip() and (not line.startswith("#") or "boundary" in line)
            ]
            # Strip leading '# ' from header fieldnames so row['boundary'] works.
            if lines and lines[0].startswith("#"):
                lines[0] = lines[0].lstrip("#").lstrip()
            reader = csv.DictReader(lines, delimiter="\t")
            for row in reader:
                if not row:
                    continue
                coverage_key = (row.get("coverage_key", "") or "").strip().lower()
                if coverage_key:
                    existing["coverage_keys"].add(coverage_key)
                # index by process, parser, boundary tokens
                for key in ("process", "parser", "boundary"):
                    val = row.get(key, "") or ""
                    existing["tsv"].update(
                        {t for t in tokenize(val) - STOP_TOKENS - TSV_STOP_TOKENS if len(t) >= 3}
                    )

    mem_dir = project_root / "memory-snapshot"
    if mem_dir.exists():
        for p in mem_dir.glob("project_*.md"):
            name = p.stem.replace("project_", "").lower()
            existing["memory"].add(name)
            existing["memory"].update(
                {t for t in tokenize(name) - STOP_TOKENS if len(t) >= 3}
            )

    return existing


def match_score(
    candidate_id: str,
    candidate_name: str,
    existing: Dict[str, Set[str]],
    coverage_key: Optional[str] = None,
) -> Tuple[str, List[str]]:
    """
    Return (status, reasons) for a candidate.
    status: 'mapped' | 'maybe-mapped' | 'unmapped'
    """
    cand_tokens = (tokenize(candidate_id) | tokenize(candidate_name)) - STOP_TOKENS
    # Add last path component style names.
    cand_tokens.add(candidate_id.rsplit(".", 1)[-1].lower())
    cand_tokens.add(candidate_name.split(".")[0].lower())
    cand_tokens = cand_tokens - STOP_TOKENS

    reasons = []

    if coverage_key:
        normalized_key = coverage_key.lower()
        if any(
            key == normalized_key or key.startswith(normalized_key + ":")
            for key in existing.get("coverage_keys", set())
        ):
            reasons.append(f"coverage-key:{coverage_key}")
            return "mapped", reasons

    # Strong TSV match: candidate token appears verbatim in tsv tokens.
    tsv_hits = cand_tokens & existing["tsv"]
    if tsv_hits:
        reasons.append(f"tsv:{','.join(sorted(tsv_hits)[:3])}")
        if coverage_key:
            return "maybe-mapped", reasons
        return "mapped", reasons

    # Maybe-mapped TSV: candidate token is a substring of a tsv token or vice versa.
    for ct in cand_tokens:
        for et in existing["tsv"]:
            if len(ct) >= 4 and len(et) >= 4 and (ct in et or et in ct):
                reasons.append(f"tsv-substring:{ct}~{et}")
                return "maybe-mapped", reasons

    # Memory exact / strong word match.
    mem_hits = cand_tokens & existing["memory"]
    if mem_hits:
        reasons.append(f"memory:{','.join(sorted(mem_hits)[:3])}")
        return "maybe-mapped", reasons

    return "unmapped", reasons


def priority_for(candidate_id: str, candidate_name: str, category: str) -> str:
    """Heuristic priority label."""
    low = candidate_id.lower()
    if category == "kext":
        if any(x in low for x in ("nfs", "smb", "afp", "webdav", "filesystem")):
            return "A"
        if any(x in low for x in ("usb", "bluetooth", "80211", "thunderbolt", "gpu", "hid", "storage", "sep", "smartbattery")):
            return "A"
        return "B"
    if category == "filesystem_kext":
        return "A"
    if category == "network_daemon":
        if any(x in low for x in ("ssh", "screensharing", "vnc", "racoon", "ipsec", "vpn", "wireless", "rapport", "mdns", "configd")):
            return "A"
        return "B"
    if category == "xpc_service":
        if any(x in low for x in ("pdf", "font", "image", "media", "quicklook", "blastdoor", "imtranscoder")):
            return "A"
        return "C"
    if category in (
        "qlgenerator",
        "mdimporter",
        "quicklook_extension",
        "spotlight_extension",
    ):
        return "A"
    return "C"


def discover(
    project_root: Path,
    show: str,
    spotlight_root: object = DEFAULT_SPOTLIGHT_ROOTS,
    quicklook_root: Path = DEFAULT_QUICKLOOK_ROOT,
    quicklook_extension_roots: Tuple[Path, ...] = DEFAULT_QUICKLOOK_EXTENSION_ROOTS,
    spotlight_extension_roots: Tuple[Path, ...] = DEFAULT_SPOTLIGHT_EXTENSION_ROOTS,
) -> List[Tuple[str, str, str, str, str, str, List[str]]]:
    """
    Return list of (category, priority, status, candidate_id, name, path, reasons).
    show: 'unmapped' | 'maybe' | 'all'
    """
    existing = load_existing_surfaces(project_root)
    results: List[Tuple[str, str, str, str, str, str, List[str]]] = []

    collectors = [
        ("kext", collect_kexts),
        ("filesystem_kext", collect_filesystem_kexts),
        ("xpc_service", collect_xpc_services),
        ("qlgenerator", lambda: collect_quicklook_generators(quicklook_root)),
        ("quicklook_extension", lambda: collect_quicklook_extensions(quicklook_extension_roots)),
        ("quicklook_searchable_item", lambda: collect_quicklook_searchable_item_extensions(quicklook_extension_roots)),
        ("mdimporter", lambda: collect_spotlight_importers(spotlight_root)),
        ("spotlight_extension", lambda: collect_spotlight_extensions(spotlight_extension_roots)),
        ("network_daemon", collect_network_daemons),
    ]

    seen: Set[str] = set()
    for category, collector in collectors:
        for candidate in collector():
            candidate_id, name, path = candidate[:3]
            coverage_key = candidate[3] if len(candidate) > 3 else None
            key = f"{category}:{coverage_key or candidate_id}"
            if key in seen:
                continue
            seen.add(key)

            # Skip obvious Apple low-level / non-attackable kexts.
            if category == "kext" and any(
                x in candidate_id.lower()
                for x in KEXT_SKIP_LIST
            ):
                continue

            status, reasons = match_score(candidate_id, name, existing, coverage_key)
            if show == "unmapped" and status != "unmapped":
                continue
            if show == "maybe" and status not in ("unmapped", "maybe-mapped"):
                continue
            # 'all' keeps everything.

            prio = priority_for(candidate_id, name, category)
            results.append((category, prio, status, candidate_id, name, path, reasons))

    # Sort by priority then category then status.
    prio_order = {"S": 0, "A": 1, "B": 2, "C": 3, "D": 4}
    status_order = {"unmapped": 0, "maybe-mapped": 1, "mapped": 2}
    results.sort(key=lambda x: (prio_order.get(x[1], 9), x[0], status_order.get(x[2], 9), x[3]))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Discover unmapped macOS/iOS attack surfaces.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="APPLEWORM project root (default: parent of scripts/)",
    )
    parser.add_argument(
        "--format",
        choices=["text", "tsv"],
        default="text",
        help="Output format",
    )
    parser.add_argument(
        "--show",
        choices=["unmapped", "maybe", "all"],
        default="maybe",
        help="Show unmapped only, unmapped+maybe-mapped, or all candidates (default: maybe)",
    )
    parser.add_argument(
        "--spotlight-root",
        action="append",
        type=Path,
        default=None,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--quicklook-root",
        type=Path,
        default=DEFAULT_QUICKLOOK_ROOT,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--quicklook-extension-root",
        action="append",
        type=Path,
        default=None,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--spotlight-extension-root",
        action="append",
        type=Path,
        default=None,
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args()

    quicklook_extension_roots = tuple(
        args.quicklook_extension_root or DEFAULT_QUICKLOOK_EXTENSION_ROOTS
    )
    spotlight_roots = tuple(args.spotlight_root or DEFAULT_SPOTLIGHT_ROOTS)
    spotlight_extension_roots = tuple(
        args.spotlight_extension_root or DEFAULT_SPOTLIGHT_EXTENSION_ROOTS
    )
    results = discover(
        args.root,
        args.show,
        spotlight_roots,
        args.quicklook_root,
        quicklook_extension_roots,
        spotlight_extension_roots,
    )

    if args.format == "tsv":
        writer = csv.writer(sys.stdout, delimiter="\t")
        writer.writerow(["category", "priority", "status", "bundle_or_label", "name", "path", "reason"])
        for category, prio, status, candidate_id, name, path, reasons in results:
            writer.writerow([category, prio, status, candidate_id, name, path, ";".join(reasons)])
    else:
        print(f"# macOS/iOS attack-surface candidates ({len(results)} shown, --show={args.show})")
        print(f"# Project root: {args.root}")
        print()
        current_cat = None
        for category, prio, status, candidate_id, name, path, reasons in results:
            if category != current_cat:
                print(f"\n## {category}")
                current_cat = category
            reason_str = f"  # {', '.join(reasons)}" if reasons else ""
            print(f"[{prio}/{status}] {candidate_id:<60} {name:<40} {path}{reason_str}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
