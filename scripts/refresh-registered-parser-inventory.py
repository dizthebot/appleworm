#!/usr/bin/env python3
"""Refresh generated reachable-parser rows for registered parser UTI facets."""

import argparse
import csv
import importlib.util
import re
import sys
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple


ROOT = Path(__file__).resolve().parents[1]
DISCOVER_PATH = ROOT / "scripts" / "discover-surfaces.py"
SPEC = importlib.util.spec_from_file_location("discover_surfaces", DISCOVER_PATH)
discover_surfaces = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(discover_surfaces)

SENTINEL = (
    "# === auto-generated from registered parser facets -- "
    "refresh-registered-parser-inventory.py, do not hand-edit below ==="
)

FIELDS = [
    "boundary",
    "process",
    "parser",
    "format",
    "class",
    "method",
    "trigger",
    "note",
    "artifact_watcher",
    "target_flag_class",
    "victim_runner",
    "last_distinct_victim_result",
    "hard_wall_status",
    "coverage_key",
]


def clean_cell(value: object) -> str:
    text = "" if value is None else str(value)
    return re.sub(r"\s+", " ", text.replace("\t", " ")).strip()


def strip_generated_section(lines: Sequence[str]) -> List[str]:
    kept: List[str] = []
    skipping = False
    for line in lines:
        if line.rstrip("\n") == SENTINEL:
            skipping = True
            continue
        if skipping:
            continue
        if "registered-parser:auto" in line:
            continue
        kept.append(line)
    while kept and not kept[-1].strip():
        kept.pop()
    return kept


def exact_coverage_keys(lines: Sequence[str]) -> set:
    parse_lines = [
        line
        for line in lines
        if line.strip() and (not line.startswith("#") or "boundary" in line)
    ]
    if parse_lines and parse_lines[0].startswith("#"):
        parse_lines[0] = parse_lines[0].lstrip("#").lstrip()
    keys = set()
    for row in csv.DictReader(parse_lines, delimiter="\t"):
        key = (row.get("coverage_key") or "").strip().lower()
        if key:
            keys.add(key)
    return keys


def key_is_mapped(coverage_key: str, existing_keys: set) -> bool:
    normalized = coverage_key.lower()
    return any(
        key == normalized or key.startswith(normalized + ":")
        for key in existing_keys
    )


def bracket_format(name: str) -> str:
    match = re.search(r"\[([^\]]+)\]\s*$", name)
    if match:
        return match.group(1)
    return "registered-bundle"


def collect_registered_facets(
    spotlight_roots: Sequence[Path],
    quicklook_root: Path,
    quicklook_extension_roots: Sequence[Path],
    spotlight_extension_roots: Sequence[Path],
) -> List[Tuple[str, str, str, str, str]]:
    facets: List[Tuple[str, str, str, str, str]] = []
    for root in spotlight_roots:
        facets.extend(
            ("mdimporter", bundle, name, path, coverage_key)
            for bundle, name, path, coverage_key
            in discover_surfaces.collect_spotlight_importers(root)
        )
    facets.extend(
        ("spotlight_extension", bundle, name, path, coverage_key)
        for bundle, name, path, coverage_key
        in discover_surfaces.collect_spotlight_extensions(tuple(spotlight_extension_roots))
    )
    facets.extend(
        ("qlgenerator", bundle, name, path, coverage_key)
        for bundle, name, path, coverage_key
        in discover_surfaces.collect_quicklook_generators(quicklook_root)
    )
    facets.extend(
        ("quicklook_extension", bundle, name, path, coverage_key)
        for bundle, name, path, coverage_key
        in discover_surfaces.collect_quicklook_extensions(tuple(quicklook_extension_roots))
    )
    dedup = {}
    for category, bundle, name, path, coverage_key in facets:
        if not coverage_key:
            continue
        dedup[(category, coverage_key.lower())] = (
            category,
            clean_cell(bundle),
            clean_cell(name),
            clean_cell(path),
            clean_cell(coverage_key),
        )
    return sorted(dedup.values(), key=lambda row: (row[0], row[1].lower(), row[2].lower(), row[4].lower()))


def inventory_row(category: str, bundle: str, name: str, path: str, coverage_key: str) -> List[str]:
    fmt = bracket_format(name)
    parser_name = clean_cell(f"{bundle} {name}")
    note = clean_cell(
        f"registered-parser:auto category={category} bundle={bundle} path={path}; "
        "generated open coverage target from advertised UTI registration"
    )
    if category in ("mdimporter", "spotlight_extension"):
        return [
            "Spotlight importer",
            "mdworker,mdimport",
            parser_name,
            fmt,
            "registered-parser-facet",
            "registered-parser-inventory",
            "timeout 120 mdimport -t -d3 <sample> or drop file into indexed directory",
            note,
            "mdworker .ips or mdls/MDItem readback",
            "commpage-user",
            "attacker file -> mdworker Spotlight importer",
            "open registered facet; exact dispatch/leaf audit required",
            "open",
            coverage_key,
        ]
    return [
        "QuickLook handler",
        "qlmanage,com.apple.quicklook.ThumbnailsAgent,QuickLookUIService",
        parser_name,
        fmt,
        "registered-parser-facet",
        "registered-parser-inventory",
        "timeout 120 qlmanage -t -s 256 -o /tmp <sample>",
        note,
        "QuickLook victim .ips or render/readback",
        "commpage-user",
        "attacker file -> QuickLook thumbnail/preview handler",
        "open registered facet; exact dispatch/leaf audit required",
        "open",
        coverage_key,
    ]


def refresh_inventory(
    project_root: Path,
    output_path: Path,
    spotlight_roots: Sequence[Path],
    quicklook_root: Path,
    quicklook_extension_roots: Sequence[Path],
    spotlight_extension_roots: Sequence[Path],
) -> int:
    if not output_path.exists():
        raise FileNotFoundError(output_path)
    base_lines = strip_generated_section(output_path.read_text().splitlines(True))
    existing_keys = exact_coverage_keys(base_lines)
    facets = collect_registered_facets(
        spotlight_roots,
        quicklook_root,
        quicklook_extension_roots,
        spotlight_extension_roots,
    )
    rows = [
        inventory_row(category, bundle, name, path, coverage_key)
        for category, bundle, name, path, coverage_key in facets
        if not key_is_mapped(coverage_key, existing_keys)
    ]

    with output_path.open("w", newline="") as handle:
        handle.writelines(base_lines)
        if base_lines and not base_lines[-1].endswith("\n"):
            handle.write("\n")
        handle.write(SENTINEL + "\n")
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerows(rows)
    return len(rows)


def path_args(values: Iterable[str]) -> List[Path]:
    return [Path(value) for value in values]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Append generated reachable-parser rows for registered QuickLook/Spotlight facets."
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--spotlight-root", action="append", default=None)
    parser.add_argument("--quicklook-root", type=Path, default=discover_surfaces.DEFAULT_QUICKLOOK_ROOT)
    parser.add_argument("--quicklook-extension-root", action="append", default=None)
    parser.add_argument("--spotlight-extension-root", action="append", default=None)
    args = parser.parse_args()

    project_root = args.root.resolve()
    output = args.output or (project_root / "data" / "reachable_parsers.tsv")
    spotlight_roots = path_args(args.spotlight_root or [str(p) for p in discover_surfaces.DEFAULT_SPOTLIGHT_ROOTS])
    quicklook_extension_roots = path_args(
        args.quicklook_extension_root or [str(p) for p in discover_surfaces.DEFAULT_QUICKLOOK_EXTENSION_ROOTS]
    )
    spotlight_extension_roots = path_args(
        args.spotlight_extension_root or [str(p) for p in discover_surfaces.DEFAULT_SPOTLIGHT_EXTENSION_ROOTS]
    )
    count = refresh_inventory(
        project_root,
        output,
        spotlight_roots,
        args.quicklook_root,
        quicklook_extension_roots,
        spotlight_extension_roots,
    )
    print(f"refreshed {output}: {count} registered parser facet row(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
