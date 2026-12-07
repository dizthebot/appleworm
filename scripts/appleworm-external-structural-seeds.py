#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import struct
import subprocess
import sys
import urllib.request
import zlib
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qsl, urlparse
from uuid import UUID


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RICKMARK_ROOT = ROOT / "work" / "external" / "rickmark"
DEFAULT_OUT = ROOT / "work" / "external-structural-seeds"
DEFAULT_STATIC_SOURCE = "external-structural-seeds"

GPT_HEADER = struct.Struct("<8s4sIIIQQQQ16sQIII")
GPT_PARTITION = struct.Struct("<16s16sQQQ72s")
TE_HEADER = struct.Struct("<HHBBHIIQ")

GPT_SIGNATURE = b"EFI PART"
TE_SIGNATURE = 0x5A56

UFI_SUBSYSTEMS = {
    0x0A: "efi_application",
    0x0B: "efi_boot_service_driver",
    0x0C: "efi_runtime_driver",
    0x0D: "efi_rom",
}

MACHINES = {
    0x014C: "i386",
    0x8664: "x86_64",
    0x01C0: "arm",
    0xAA64: "arm64",
}

KEYCHAIN_FIELD_KINDS = {
    "svce": "service",
    "agrp": "access_group",
    "labl": "label",
    "pdmn": "protection_class",
    "sync": "sync_flag",
    "sdmn": "security_domain",
}

TEXT_SOURCE_SUFFIXES = {
    ".md", ".txt", ".rst", ".yaml", ".yml", ".json", ".plist", ".xml", ".log",
}

TEXT_SOURCE_NAMES = {
    "README", "BLOG", "NOTES", "TODO", "CHANGELOG",
}

SKIP_SCAN_DIRS = {
    ".git", ".hg", ".svn", ".idea", ".vscode", "node_modules", "vendor", "target",
    "build", "dist", ".build", "__pycache__",
}

APPLE_REPO_SIGNAL_TERMS = {
    "apple-platform": {
        "apple", "macos", "ios", "ipados", "tvos", "watchos", "darwin", "xnu",
        "iphone", "macbook", "t2", "apple silicon",
    },
    "firmware-boot": {
        "firmware", "efi", "smc", "iboot", "img4", "image4", "bootrom", "recovery",
        "restore", "ipsw", "apfs", "ssv",
    },
    "device-protocol": {
        "usb", "thunderbolt", "vdm", "target disk", "lockdown", "restore protocol",
        "wireless", "sdr",
    },
    "security-primitive": {
        "security", "malware", "rootkit", "keychain", "certificate", "asn.1",
        "asn1", "xpc", "sandbox", "vulnerability",
    },
}


def sha256_short(value: str | bytes, length: int = 16) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()[:length]


def read_text(path: Path) -> str:
    return path.read_text(errors="replace")


def strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def sorted_unique_dicts(rows: Iterable[dict], key_fields: tuple[str, ...]) -> list[dict]:
    seen: dict[tuple, dict] = {}
    for row in rows:
        key = tuple(row.get(field) for field in key_fields)
        seen.setdefault(key, row)
    return [seen[key] for key in sorted(seen)]


def parse_recovery_kv(text: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        colon = re.match(r"^([A-Za-z][A-Za-z0-9_]{0,31})\s*:\s*(.+)$", line)
        if colon:
            fields.setdefault(colon.group(1), []).append(colon.group(2).strip())
        for match in re.finditer(r"\b([A-Za-z][A-Za-z0-9_]{0,31})=([^\s]+)", line):
            fields.setdefault(match.group(1), []).append(match.group(2).strip())
    return fields


def parse_recovery_token(value: str) -> dict:
    parts = dict(parse_qsl(value.replace("~", "&"), keep_blank_values=True))
    return {
        "raw": value,
        "expires": parts.get("expires"),
        "access": parts.get("access"),
        "md5": parts.get("md5"),
        "fields": parts,
    }


def analyze_internet_recovery_text(text: str, source: str = "inline") -> dict:
    fields = parse_recovery_kv(text)
    first = {key: values[0] for key, values in fields.items() if values}
    assets = []
    risks = []

    for asset_name, url_key, hash_key, token_key in (
        ("base_system_dmg", "AU", "AH", "AT"),
        ("base_system_chunklist", "CU", "CH", "CT"),
    ):
        url_value = first.get(url_key, "")
        parsed = urlparse(url_value)
        token = parse_recovery_token(first[token_key]) if token_key in first else None
        asset = {
            "asset": asset_name,
            "url": url_value,
            "scheme": parsed.scheme,
            "host": parsed.netloc,
            "path": parsed.path,
            "sha256_or_hash": first.get(hash_key, ""),
            "token": token,
        }
        assets.append(asset)
        if parsed.scheme == "http":
            risks.append({
                "type": "cleartext_asset_transport",
                "asset": asset_name,
                "url_key": url_key,
                "url": url_value,
            })
        if token and token.get("md5"):
            risks.append({
                "type": "token_carries_md5_selector",
                "asset": asset_name,
                "token_key": token_key,
                "md5": token["md5"],
            })

    request_params = {key: first[key] for key in ("cid", "sn", "bid", "k", "os", "bv", "fg") if key in first}
    if request_params.get("os") in {"latest", "default"}:
        risks.append({
            "type": "server_selected_recovery_version",
            "selector": request_params.get("os"),
            "board_id": request_params.get("bid"),
        })
    if any(asset["scheme"] == "http" for asset in assets) and request_params:
        risks.append({
            "type": "network_position_recovery_downgrade_surface",
            "request_fields": sorted(request_params),
        })

    seeds = []
    for risk in risks:
        seed_key = f"internet-recovery:{risk['type']}:{sha256_short(json.dumps(risk, sort_keys=True))}"
        seeds.append({
            "seed_key": seed_key,
            "kind": "internet_recovery_protocol_seed",
            "risk_type": risk["type"],
            "source": source,
            "risk": risk,
            "next_action": "Compare current RecoveryOS/Internet Recovery client validation against this request/asset field and require signed downgrade-resistant binding before runtime work.",
        })

    return {
        "source": source,
        "fields": fields,
        "request_params": request_params,
        "assets": assets,
        "risks": risks,
        "seeds": seeds,
    }


def extract_keychain_rule_seeds(text: str, source: str = "inline") -> dict:
    rows = []
    section = ""
    current_name = ""
    current_field = ""
    current_context = ""

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped == "---":
            continue
        if stripped in {"rules:", "actions:"}:
            section = stripped[:-1]
            current_name = ""
            current_field = ""
            current_context = ""
            continue
        name_match = re.match(r'-\s+name:\s*(.+)$', stripped)
        if name_match:
            current_name = strip_quotes(name_match.group(1))
            current_field = ""
            current_context = ""
            continue
        key_match = re.match(r'-?\s*key:\s*([A-Za-z0-9_]+)\s*$', stripped)
        if key_match:
            current_field = key_match.group(1)
            current_context = "field"
            continue
        if stripped == "in:":
            current_context = "in"
            continue
        value_match = re.match(r'value:\s*(.+)$', stripped)
        if value_match and current_field:
            rows.append(keychain_seed_row(section, current_name, current_field, strip_quotes(value_match.group(1)), source))
            continue
        list_match = re.match(r'-\s+(.+)$', stripped)
        if list_match and current_field and current_context in {"in", "field"}:
            value = strip_quotes(list_match.group(1))
            if not value.startswith("key:") and not value.startswith("name:"):
                rows.append(keychain_seed_row(section, current_name, current_field, value, source))
            continue

    # Blog prose often contains useful concrete service strings even when the config is incomplete.
    for match in re.finditer(r"\b(?:com\.apple|PCS\s+com\.apple|PCS\s+SiriActions)[A-Za-z0-9_. -]*", text):
        value = match.group(0).strip().rstrip(".,;)")
        if value:
            field = "labl" if value.startswith("PCS ") else "svce"
            rows.append(keychain_seed_row("prose", "prose-extracted-keychain-token", field, value, source))

    rows = sorted_unique_dicts(rows, ("section", "source_rule", "field", "value"))
    return {
        "source": source,
        "seed_count": len(rows),
        "seeds": rows,
        "field_counts": count_by(rows, "field_kind"),
    }


def keychain_seed_row(section: str, source_rule: str, field: str, value: str, source: str) -> dict:
    field_kind = KEYCHAIN_FIELD_KINDS.get(field, "keychain_attribute")
    tags = []
    if value.startswith("PCS "):
        tags.append("pcs_cloud_secret")
    if "password-reset-token" in value:
        tags.append("apple_id_recovery_token")
    if value == "apple":
        tags.append("broad_apple_access_group")
    if value == "aku":
        tags.append("this_device_only_accessibility")
    if value in {"0", "false", "False"} and field == "sync":
        tags.append("not_synchronizable_requirement")
    if not tags:
        tags.append("keychain_review_seed")
    seed_key = f"keychain:{field_kind}:{sha256_short(section + source_rule + field + value)}"
    return {
        "seed_key": seed_key,
        "kind": "keychain_pcs_rule_seed",
        "source": source,
        "section": section,
        "source_rule": source_rule,
        "field": field,
        "field_kind": field_kind,
        "value": value,
        "tags": tags,
        "next_action": "Audit SecItem query/update paths for duplicate-match, sync/protection-class confusion, and missing access-group narrowing around this keychain facet.",
    }


def count_by(rows: Iterable[dict], key: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        value = str(row.get(key, ""))
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def slug(value: str, max_len: int = 72) -> str:
    value = re.sub(r"[^a-zA-Z0-9]+", "-", value.lower()).strip("-")
    if not value:
        value = "seed"
    return value[:max_len].strip("-") or "seed"


def run_git(repo: Path, args: list[str]) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), *args],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if result.returncode != 0:
        return ""
    return result.stdout.strip()


def discover_cached_repos(root: Path) -> list[Path]:
    if not root.exists():
        return []
    repos = []
    for child in sorted(root.iterdir()):
        if child.is_dir() and (child / ".git").exists():
            repos.append(child)
    return repos


def repo_inventory_record(repo: Path) -> dict:
    remote = run_git(repo, ["remote", "get-url", "origin"])
    head = run_git(repo, ["rev-parse", "HEAD"])
    commit = run_git(repo, ["log", "-1", "--format=%cI%x09%s"])
    pushed_or_committed = ""
    subject = ""
    if commit:
        parts = commit.split("\t", 1)
        pushed_or_committed = parts[0]
        subject = parts[1] if len(parts) > 1 else ""
    return {
        "name": repo.name,
        "path": str(repo),
        "remote_url": remote,
        "head": head,
        "last_commit": pushed_or_committed,
        "last_subject": subject,
    }


def iter_text_sources(repo: Path, max_file_kb: int = 512) -> Iterable[Path]:
    max_bytes = max_file_kb * 1024
    for path in sorted(repo.rglob("*")):
        if any(part in SKIP_SCAN_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.stat().st_size > max_bytes:
            continue
        if path.suffix.lower() not in TEXT_SOURCE_SUFFIXES and path.stem not in TEXT_SOURCE_NAMES:
            continue
        yield path


def text_has_internet_recovery_shape(text: str) -> bool:
    fields = parse_recovery_kv(text)
    if {"AU", "CU"} & set(fields):
        return True
    low = text.lower()
    return "internet recovery" in low and ("basesystem" in low or "chunklist" in low)


def text_has_keychain_shape(text: str) -> bool:
    low = text.lower()
    return any(token in low for token in (
        "secitem", "keychain", "icloud keychain", "protectedcloudstorage",
        "password-reset-token", "pcs com.apple",
    ))


def scan_repo_text_seeds(repos: list[Path]) -> dict:
    internet_sources = []
    internet_seeds = []
    keychain_sources = []
    keychain_seeds = []

    for repo in repos:
        for path in iter_text_sources(repo):
            text = read_text(path)
            if text_has_internet_recovery_shape(text):
                data = analyze_internet_recovery_text(text, source=str(path))
                if data["seeds"]:
                    internet_sources.append({
                        "path": str(path),
                        "seed_count": len(data["seeds"]),
                        "risk_count": len(data["risks"]),
                    })
                    internet_seeds.extend(data["seeds"])
            if text_has_keychain_shape(text):
                data = extract_keychain_rule_seeds(text, source=str(path))
                if data["seeds"]:
                    keychain_sources.append({
                        "path": str(path),
                        "seed_count": len(data["seeds"]),
                        "field_counts": data["field_counts"],
                    })
                    keychain_seeds.extend(data["seeds"])

    internet_seeds = sorted_unique_dicts(internet_seeds, ("seed_key",))
    keychain_seeds = sorted_unique_dicts(keychain_seeds, ("seed_key",))
    return {
        "internet_recovery": {
            "source": "cached_repo_text_scan",
            "sources": internet_sources,
            "seed_count": len(internet_seeds),
            "seeds": internet_seeds,
            "risk_counts": count_by(internet_seeds, "risk_type"),
        },
        "keychain_pcs_rules": {
            "source": "cached_repo_text_scan",
            "sources": keychain_sources,
            "seed_count": len(keychain_seeds),
            "seeds": keychain_seeds,
            "field_counts": count_by(keychain_seeds, "field_kind"),
        },
    }


def repo_metadata_text(repo: dict) -> str:
    return " ".join(str(repo.get(key, "")) for key in ("name", "description", "language", "html_url")).lower()


def classify_repo_metadata(repo: dict) -> dict:
    text = repo_metadata_text(repo)
    signals = {}
    for category, terms in APPLE_REPO_SIGNAL_TERMS.items():
        hits = sorted(term for term in terms if term in text)
        if hits:
            signals[category] = hits
    high_signal = "apple-platform" in signals and ("firmware-boot" in signals or "security-primitive" in signals or "device-protocol" in signals)
    if "firmware-boot" in signals and ("security-primitive" in signals or "device-protocol" in signals):
        high_signal = True
    return {
        "name": repo.get("name", ""),
        "html_url": repo.get("html_url", ""),
        "description": repo.get("description") or "",
        "language": repo.get("language") or "",
        "pushed_at": repo.get("pushed_at") or "",
        "signals": signals,
        "high_signal": high_signal,
    }


def github_repo_index(repos: list[dict], user: str = "rickmark") -> dict:
    records = [classify_repo_metadata(repo) for repo in repos]
    high_signal = [row for row in records if row["high_signal"]]
    return {
        "user": user,
        "repo_count": len(records),
        "high_signal_count": len(high_signal),
        "repos": records,
        "high_signal_repos": high_signal,
    }


def fetch_github_repos(user: str, timeout: int = 20) -> list[dict]:
    url = f"https://api.github.com/users/{user}/repos?sort=pushed&direction=desc&per_page=100"
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "appleworm-external-structural-seeds"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def seed_to_static_lead(seed: dict, source_build: str = "") -> dict:
    kind = seed.get("kind", "external_structural_seed")
    risk_type = seed.get("risk_type") or seed.get("field_kind") or seed.get("subsystem_name") or kind
    seed_key = seed.get("seed_key") or sha256_short(json.dumps(seed, sort_keys=True))
    source = seed.get("source", "external")
    provenance_sha = hashlib.sha256(json.dumps(seed, sort_keys=True).encode("utf-8")).hexdigest()

    boundary = "HOLD until a distinct Apple victim/consumer receives attacker-controlled input across a real delivery or privilege boundary"
    required = "Gate-0 runtime artifact from a distinct Apple victim: crash/panic IPS, privileged-side log/dtrace execution, or readback/leak/state-change output"
    trusted_field = ""
    sink = "consumer parser/policy sink"
    pattern_kind = slug(str(risk_type), 48)
    reward = 25000

    if kind == "internet_recovery_protocol_seed":
        risk = seed.get("risk", {})
        trusted_field = risk.get("url_key") or ",".join(risk.get("request_fields", [])) or risk.get("token_key", "")
        sink = "RecoveryOS Internet Recovery request/asset validation"
        boundary = "RecoveryOS/Internet Recovery client consuming network-supplied request or asset metadata"
        reward = 50000
    elif kind == "keychain_pcs_rule_seed":
        trusted_field = f"{seed.get('field_kind', '')}:{seed.get('value', '')}".strip(":")
        sink = "securityd/Keychain/iCloud Keychain rule matching"
        boundary = "securityd or iCloud Keychain consumer processing real keychain item attributes"
    elif kind == "disk_image_oracle_seed":
        event = seed.get("event", {})
        trusted_field = f"offset={event.get('offset', '')};length={event.get('length', '')}".strip(";")
        sink = "DiskImages/storage stack block I/O mapping"
        boundary = "Apple disk-image consumer mounting or probing attacker-supplied disk media"
        reward = 50000
    elif seed.get("format") == "uefi_te":
        trusted_field = f"sections={seed.get('sections')};subsystem={seed.get('subsystem_name')}"
        sink = "UEFI TE/VZ firmware parser"
        boundary = "Apple firmware/update verifier consuming a TE/VZ firmware payload"
        reward = 50000

    notes = [
        f"external_seed_kind={kind}",
        f"risk_type={risk_type}",
        f"source={source}",
        "static_only=HOLD",
    ]
    return {
        "id": f"static-lead:external-structural-{slug(str(risk_type), 40)}:{sha256_short(seed_key, 12)}",
        "source": DEFAULT_STATIC_SOURCE,
        "source_build": source_build or f"seed-sha256:{provenance_sha}",
        "target_build": "current-runtime-required",
        "image_path": f"external://{slug(str(source), 96)}",
        "function": f"external_seed:{slug(kind, 48)}",
        "pattern_kind": pattern_kind,
        "trusted_field": trusted_field or str(risk_type),
        "missing_check": seed.get("next_action", "derive exact validation check before runtime mutation"),
        "sink": sink,
        "boundary_hypothesis": boundary,
        "required_runtime_artifact": required,
        "provenance_sha256": provenance_sha,
        "witness_field_endian": "le",
        "skill": "reachability-harness-generator",
        "reward_ceiling_usd": reward,
        "notes": "; ".join(notes),
    }


def static_leads_from_seed_rows(rows: Iterable[dict], source_build: str = "") -> list[dict]:
    leads = [seed_to_static_lead(row, source_build=source_build) for row in rows]
    return sorted_unique_dicts(leads, ("id",))


def guid_from_le(data: bytes) -> str:
    return str(UUID(bytes_le=data))


def parse_gpt_image(data: bytes, lba_size: int = 512) -> dict:
    if len(data) < lba_size + GPT_HEADER.size:
        raise ValueError("image too small for GPT header")
    header_offset = lba_size
    header_values = GPT_HEADER.unpack_from(data, header_offset)
    (
        signature,
        revision,
        header_size,
        header_crc32,
        _reserved,
        current_lba,
        backup_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid_raw,
        part_entry_start_lba,
        num_part_entries,
        part_entry_size,
        part_array_crc32,
    ) = header_values
    if signature != GPT_SIGNATURE:
        raise ValueError(f"bad GPT signature: {signature!r}")
    if header_size < 92 or header_size > lba_size:
        raise ValueError(f"bad GPT header size: {header_size}")

    header_bytes = bytearray(data[header_offset:header_offset + header_size])
    header_bytes[16:20] = b"\x00\x00\x00\x00"
    computed_header_crc32 = zlib.crc32(header_bytes) & 0xFFFFFFFF

    entries_offset = part_entry_start_lba * lba_size
    entries_size = num_part_entries * part_entry_size
    entries_blob = data[entries_offset:entries_offset + entries_size]
    computed_part_array_crc32 = zlib.crc32(entries_blob) & 0xFFFFFFFF

    partitions = []
    for index in range(num_part_entries):
        start = index * part_entry_size
        entry = entries_blob[start:start + part_entry_size]
        if len(entry) < GPT_PARTITION.size:
            break
        type_guid_raw, unique_guid_raw, first_lba, last_lba, flags, name_raw = GPT_PARTITION.unpack_from(entry)
        if type_guid_raw == b"\x00" * 16:
            continue
        name = name_raw.decode("utf-16le", errors="ignore").split("\x00", 1)[0]
        partitions.append({
            "index": index + 1,
            "name": name,
            "type_guid": guid_from_le(type_guid_raw),
            "unique_guid": guid_from_le(unique_guid_raw),
            "first_lba": first_lba,
            "last_lba": last_lba,
            "first_byte": first_lba * lba_size,
            "last_byte_exclusive": (last_lba + 1) * lba_size,
            "size_bytes": (last_lba - first_lba + 1) * lba_size if last_lba >= first_lba else 0,
            "flags": flags,
        })

    return {
        "lba_size": lba_size,
        "disk_guid": guid_from_le(disk_guid_raw),
        "revision_hex": revision.hex(),
        "current_lba": current_lba,
        "backup_lba": backup_lba,
        "first_usable_lba": first_usable_lba,
        "last_usable_lba": last_usable_lba,
        "part_entry_start_lba": part_entry_start_lba,
        "num_part_entries": num_part_entries,
        "part_entry_size": part_entry_size,
        "header_crc32": header_crc32,
        "computed_header_crc32": computed_header_crc32,
        "header_crc32_valid": header_crc32 == computed_header_crc32,
        "part_array_crc32": part_array_crc32,
        "computed_part_array_crc32": computed_part_array_crc32,
        "part_array_crc32_valid": part_array_crc32 == computed_part_array_crc32,
        "partitions": partitions,
    }


def load_io_events(path: Path) -> list[dict]:
    if path.suffix.lower() in {".sqlite", ".sqlite3", ".db"}:
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        try:
            rows = []
            for table, op in (("reads", "read"), ("writes", "write")):
                exists = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
                if not exists:
                    continue
                for row in conn.execute(f"SELECT * FROM {table}"):
                    event = dict(row)
                    event.setdefault("op", op)
                    rows.append(event)
            return rows
        finally:
            conn.close()
    data = json.loads(path.read_text())
    if isinstance(data, dict):
        return data.get("events", [])
    if isinstance(data, list):
        return data
    raise ValueError("events JSON must be a list or an object with an events list")


def partition_for_range(partitions: list[dict], offset: int, length: int) -> tuple[str, list[str]]:
    end = offset + max(length, 0)
    hits = []
    for part in partitions:
        if offset < part["last_byte_exclusive"] and end > part["first_byte"]:
            hits.append(part["name"] or f"partition-{part['index']}")
    if len(hits) == 1:
        return hits[0], hits
    if not hits:
        return "UNMAPPED", hits
    return "CROSS_PARTITION", hits


def analyze_disk_io(image_data: bytes, events: list[dict] | None = None, lba_size: int = 512) -> dict:
    gpt = parse_gpt_image(image_data, lba_size)
    events = events or []
    mapped_events = []
    counts: dict[str, int] = {}
    repeats: dict[tuple, int] = {}
    out_of_bounds = 0
    cross_partition = 0
    image_size = len(image_data)

    for event in events:
        offset = int(event.get("offset", 0))
        length = int(event.get("length", event.get("buffer_length", 0)))
        op = str(event.get("op", event.get("operation", "io"))).lower()
        partition, overlaps = partition_for_range(gpt["partitions"], offset, length)
        if partition == "CROSS_PARTITION":
            cross_partition += 1
        if offset < 0 or offset + length > image_size:
            out_of_bounds += 1
        counts[f"{op}:{partition}"] = counts.get(f"{op}:{partition}", 0) + 1
        repeat_key = (op, event.get("path", ""), partition, offset, length, event.get("buffer_hash", ""))
        repeats[repeat_key] = repeats.get(repeat_key, 0) + 1
        mapped = dict(event)
        mapped.update({
            "op": op,
            "offset": offset,
            "length": length,
            "partition": partition,
            "overlaps": overlaps,
            "out_of_bounds": offset < 0 or offset + length > image_size,
        })
        mapped_events.append(mapped)

    repeated_events = [
        {
            "op": key[0],
            "path": key[1],
            "partition": key[2],
            "offset": key[3],
            "length": key[4],
            "buffer_hash": key[5],
            "count": count,
        }
        for key, count in repeats.items() if count > 1
    ]

    return {
        "gpt": gpt,
        "event_count": len(events),
        "mapped_events": mapped_events,
        "counts": dict(sorted(counts.items())),
        "repeated_events": sorted(repeated_events, key=lambda row: (-row["count"], row["partition"], row["offset"])),
        "out_of_bounds_events": out_of_bounds,
        "cross_partition_events": cross_partition,
        "seeds": disk_io_seeds(gpt, mapped_events, repeated_events, out_of_bounds, cross_partition),
    }


def disk_io_seeds(gpt: dict, mapped_events: list[dict], repeated: list[dict], out_of_bounds: int, cross_partition: int) -> list[dict]:
    seeds = []
    if not gpt["header_crc32_valid"] or not gpt["part_array_crc32_valid"]:
        seeds.append({
            "seed_key": f"disk-io:gpt-crc:{gpt['disk_guid']}",
            "kind": "disk_image_oracle_seed",
            "risk_type": "gpt_crc_mismatch",
            "next_action": "Use this image as a malformed-GPT boundary seed for disk-image consumers; require distinct Apple consumer artifact before submission.",
        })
    for row in repeated:
        seeds.append({
            "seed_key": f"disk-io:repeat:{sha256_short(json.dumps(row, sort_keys=True))}",
            "kind": "disk_image_oracle_seed",
            "risk_type": "repeat_io_pattern",
            "event": row,
            "next_action": "Use repeated block access as a deterministic cheap oracle before mutating the backing partition bytes.",
        })
    if out_of_bounds:
        seeds.append({
            "seed_key": f"disk-io:oob:{out_of_bounds}",
            "kind": "disk_image_oracle_seed",
            "risk_type": "host_or_trace_out_of_bounds_io",
            "count": out_of_bounds,
        })
    if cross_partition:
        seeds.append({
            "seed_key": f"disk-io:cross-partition:{cross_partition}",
            "kind": "disk_image_oracle_seed",
            "risk_type": "cross_partition_io",
            "count": cross_partition,
        })
    return seeds


def parse_te_header(data: bytes, source: str = "inline") -> dict | None:
    if len(data) < TE_HEADER.size:
        return None
    signature, machine, sections, subsystem, stripped_size, entry_point, code_base, image_base = TE_HEADER.unpack_from(data)
    if signature != TE_SIGNATURE:
        return None
    subsystem_name = UFI_SUBSYSTEMS.get(subsystem, f"unknown_{subsystem:#x}")
    machine_name = MACHINES.get(machine, f"unknown_{machine:#x}")
    high_signal = subsystem_name in {"efi_boot_service_driver", "efi_runtime_driver", "efi_rom"}
    return {
        "source": source,
        "format": "uefi_te",
        "signature": "VZ",
        "machine": machine,
        "machine_name": machine_name,
        "sections": sections,
        "subsystem": subsystem,
        "subsystem_name": subsystem_name,
        "stripped_size": stripped_size,
        "entry_point": entry_point,
        "base_of_code": code_base,
        "image_base": image_base,
        "high_signal": high_signal,
        "seed_key": f"te-vz:{machine_name}:{subsystem_name}:{sha256_short(data[:TE_HEADER.size])}",
        "next_action": "Route this TE/VZ firmware payload through deterministic section inventory before any LLM review.",
    }


def scan_te_path(path: Path, max_file_mb: int = 64) -> dict:
    records = []
    paths = [path]
    if path.is_dir():
        paths = [p for p in path.rglob("*") if p.is_file() and not any(part in SKIP_SCAN_DIRS for part in p.parts)]
    max_bytes = max_file_mb * 1024 * 1024
    for candidate in sorted(paths):
        try:
            if candidate.stat().st_size > max_bytes:
                continue
            data = candidate.read_bytes()
        except OSError:
            continue
        record = parse_te_header(data, source=str(candidate))
        if record:
            record["size"] = len(data)
            record["sha256"] = hashlib.sha256(data).hexdigest()
            records.append(record)
    return {
        "root": str(path),
        "records": records,
        "record_count": len(records),
        "high_signal_count": sum(1 for row in records if row.get("high_signal")),
    }


def badusb_source_review(root: Path) -> dict:
    config = root / "config.json"
    findings = []
    if config.exists():
        data = json.loads(config.read_text())
        for group, entries in data.get("db", {}).get("queries", {}).items():
            for index, entry in enumerate(entries):
                placeholders = entry.get("query", "").count("?")
                args = len(entry.get("args", []))
                if placeholders != args:
                    findings.append({
                        "type": "query_placeholder_mismatch",
                        "group": group,
                        "index": index,
                        "placeholders": placeholders,
                        "args": args,
                    })
    return {
        "source": str(root),
        "findings": findings,
        "usable_ideas": [
            "trace reads/writes with partition mapping before mutating disk-image bytes",
            "treat repeated block reads as a cheap deterministic oracle",
            "do not import the external config until placeholder mismatches are fixed",
        ],
    }


def run_from_rickmark(root: Path, out: Path, github_repos_json: Path | None = None) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"source_root": str(root), "outputs": {}, "summary": {}}
    static_seed_rows: list[dict] = []
    repos = discover_cached_repos(root)

    if repos:
        repo_inventory = {
            "source_root": str(root),
            "repo_count": len(repos),
            "repos": [repo_inventory_record(repo) for repo in repos],
        }
        write_json(out / "repo_inventory.json", repo_inventory)
        manifest["outputs"]["repo_inventory"] = str(out / "repo_inventory.json")
        manifest["summary"]["cached_repo_count"] = len(repos)

        scanned = scan_repo_text_seeds(repos)
        if scanned["internet_recovery"]["seed_count"]:
            write_json(out / "internet_recovery_repo_scan.json", scanned["internet_recovery"])
            manifest["outputs"]["internet_recovery_repo_scan"] = str(out / "internet_recovery_repo_scan.json")
            manifest["summary"]["internet_recovery_repo_scan_seeds"] = scanned["internet_recovery"]["seed_count"]
            static_seed_rows.extend(scanned["internet_recovery"]["seeds"])
        if scanned["keychain_pcs_rules"]["seed_count"]:
            write_json(out / "keychain_pcs_repo_scan.json", scanned["keychain_pcs_rules"])
            manifest["outputs"]["keychain_pcs_repo_scan"] = str(out / "keychain_pcs_repo_scan.json")
            manifest["summary"]["keychain_repo_scan_seed_count"] = scanned["keychain_pcs_rules"]["seed_count"]
            static_seed_rows.extend(scanned["keychain_pcs_rules"]["seeds"])

        te_scan = scan_te_path(root)
        if te_scan["record_count"]:
            write_json(out / "te_vz_repo_scan.json", te_scan)
            manifest["outputs"]["te_vz_repo_scan"] = str(out / "te_vz_repo_scan.json")
            manifest["summary"]["te_vz_repo_scan_records"] = te_scan["record_count"]
            static_seed_rows.extend(te_scan["records"])

    if github_repos_json and github_repos_json.exists():
        github_rows = json.loads(github_repos_json.read_text())
        if isinstance(github_rows, dict) and "repos" in github_rows:
            github_rows = github_rows["repos"]
        if isinstance(github_rows, list):
            github_data = github_repo_index(github_rows)
            write_json(out / "rickmark_github_index.json", github_data)
            manifest["outputs"]["rickmark_github_index"] = str(out / "rickmark_github_index.json")
            manifest["summary"]["github_repo_count"] = github_data["repo_count"]
            manifest["summary"]["github_high_signal_count"] = github_data["high_signal_count"]

    recovery_readme = root / "apple_net_recovery" / "README.md"
    if recovery_readme.exists():
        data = analyze_internet_recovery_text(read_text(recovery_readme), source=str(recovery_readme))
        write_json(out / "internet_recovery.json", data)
        manifest["outputs"]["internet_recovery"] = str(out / "internet_recovery.json")
        manifest["summary"]["internet_recovery_seeds"] = len(data["seeds"])
        static_seed_rows.extend(data["seeds"])

    chainfix_config = root / "chainfix" / "data" / "config.yaml"
    chainfix_blog = root / "chainfix" / "BLOG.md"
    if chainfix_config.exists():
        text = read_text(chainfix_config)
        if chainfix_blog.exists():
            text += "\n" + read_text(chainfix_blog)
        data = extract_keychain_rule_seeds(text, source=str(chainfix_config))
        write_json(out / "keychain_pcs_rules.json", data)
        manifest["outputs"]["keychain_pcs_rules"] = str(out / "keychain_pcs_rules.json")
        manifest["summary"]["keychain_seed_count"] = data["seed_count"]
        static_seed_rows.extend(data["seeds"])

    badusb_root = root / "badusb"
    if badusb_root.exists():
        data = badusb_source_review(badusb_root)
        write_json(out / "badusb_oracle_review.json", data)
        manifest["outputs"]["badusb_oracle_review"] = str(out / "badusb_oracle_review.json")
        manifest["summary"]["badusb_findings"] = len(data["findings"])

    pei_fixture_root = root / "peiutil" / "spec" / "fixtures"
    if pei_fixture_root.exists():
        data = scan_te_path(pei_fixture_root)
        write_json(out / "te_vz_firmware.json", data)
        manifest["outputs"]["te_vz_firmware"] = str(out / "te_vz_firmware.json")
        manifest["summary"]["te_vz_records"] = data["record_count"]
        static_seed_rows.extend(data["records"])

    static_leads = static_leads_from_seed_rows(static_seed_rows, source_build=f"source-root:{sha256_short(str(root.resolve()))}")
    if static_leads:
        write_json(out / "static_leads.json", static_leads)
        manifest["outputs"]["static_leads"] = str(out / "static_leads.json")
        manifest["summary"]["static_lead_count"] = len(static_leads)

    write_json(out / "manifest.json", manifest)
    return manifest


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def emit_json(data: dict, out: Path | None = None) -> None:
    if out:
        write_json(out, data)
    else:
        print(json.dumps(data, indent=2, sort_keys=True))


APPLE_RESEARCH_DEFAULT_OUT = ROOT / "work" / "apple-research-corpus"

# Build (not date) tokens. 8-digit dates like 20260823 deliberately do NOT match.
APPLE_RESEARCH_BUILD_RE = re.compile(
    r"^(?:26A5\d{3}[a-z]?|26A\d{3}[a-z]?|25[A-Z]\d{2,3}[a-z]?|24[A-Z]\d{3,4}[a-z]?|23[A-Z]\d{3,4}[a-z]?)$"
)

# Ordered longest/most-specific first; first hit wins. Derived classification, not a
# suppression whitelist: an unmatched package is still emitted with bug_class "unknown".
APPLE_RESEARCH_BUG_CLASSES = (
    ("double_release", "double-release-uaf"),
    ("double_close", "double-close-uaf"),
    ("useafterunmap", "use-after-unmap"),
    ("use_after_unmap", "use-after-unmap"),
    ("postfree_write", "post-free-write"),
    ("uaf", "uaf"),
    ("oob_write", "oob-write"),
    ("oobwrite", "oob-write"),
    ("tail_write", "oob-write"),
    ("kernel_write", "controlled-write"),
    ("oob_read", "oob-read"),
    ("oobread", "oob-read"),
    ("heap_oob", "heap-oob"),
    ("stack_oob", "stack-oob"),
    ("offbyone", "off-by-one"),
    ("off_by_one", "off-by-one"),
    ("overflow", "overflow"),
    ("underflow", "underflow"),
    ("type_confusion", "type-confusion"),
    ("typeconf", "type-confusion"),
    ("toctou", "toctou-race"),
    ("race", "race"),
    ("identity_spoof", "identity-spoof"),
    ("audit_token", "identity-spoof"),
    ("spoof", "spoof"),
    ("injection", "injection"),
    ("missingauth", "missing-auth"),
    ("missing_auth", "missing-auth"),
    ("missingentitlement", "missing-entitlement"),
    ("missing_entitlement", "missing-entitlement"),
    ("aslr_leak", "info-leak"),
    ("disclosure", "info-leak"),
    ("leak", "info-leak"),
    ("wrap", "integer-wrap"),
    ("dos", "dos"),
    ("panic", "panic"),
    ("uninit", "uninit"),
    ("oob", "oob"),
)

# Single tokens that mark the start of the bug-class suffix in a package slug.
APPLE_RESEARCH_CLASS_TOKENS = frozenset({
    "uaf", "oob", "oobread", "oobwrite", "heap", "stack", "overflow", "underflow",
    "offbyone", "race", "toctou", "panic", "leak", "disclosure", "spoof", "injection",
    "double", "useafterunmap", "wrap", "dos", "uninit", "missingauth", "missingentitlement",
    "typeconf", "confusion", "aslr", "postfree",
})

# Trailing provenance/status noise words stripped from the component span.
APPLE_RESEARCH_STOPWORDS = frozenset({
    "confirmed", "submission", "draft", "ready", "final", "deterministic", "bulk",
    "live", "valid", "stock", "exact", "attempt", "diagnostic", "uninstrumented",
    "rebuilt", "pending", "invalid", "review", "negative", "repro", "evidence",
})


def apple_research_classify_bug_class(name: str) -> str:
    norm = re.sub(r"[^a-z0-9]+", "_", name.lower())
    for token, label in APPLE_RESEARCH_BUG_CLASSES:
        if token in norm:
            return label
    return "unknown"


def apple_research_builds(name: str) -> list[str]:
    builds = []
    for tok in re.split(r"[^A-Za-z0-9]+", name):
        if tok and APPLE_RESEARCH_BUILD_RE.match(tok) and tok not in builds:
            builds.append(tok)
    return builds


def apple_research_component(name: str) -> str:
    base = name
    for suffix in (".zip", ".txt", ".sha256", ".md", ".gz"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    out: list[str] = []
    for tok in re.split(r"[^A-Za-z0-9]+", base):
        if not tok:
            continue
        low = tok.lower()
        if APPLE_RESEARCH_BUILD_RE.match(tok):
            continue
        if re.fullmatch(r"\d{6,8}", tok) or re.fullmatch(r"\d{8}T\d{6}Z", tok):
            continue
        if low in APPLE_RESEARCH_STOPWORDS:
            continue
        if low in APPLE_RESEARCH_CLASS_TOKENS:
            break
        out.append(low)
    return " ".join(out) or base.lower()


def parse_apple_research_package(name: str) -> dict:
    status = "open"
    core = name
    if core.startswith("_PENDING_"):
        status, core = "pending", core[len("_PENDING_"):]
    elif core.startswith("_INVALID_"):
        status, core = "invalid", core[len("_INVALID_"):]
    elif core.startswith("_"):
        core = core[1:]
    builds = apple_research_builds(core)
    component = apple_research_component(core)
    return {
        "package": name,
        "component": component,
        "component_slug": slug(component, 64),
        "bug_class": apple_research_classify_bug_class(core),
        "builds": builds,
        "build": builds[0] if builds else "",
        "status": status,
        "source": "dawgyg-appleresearch",
    }


def parse_apple_research_report_status(text: str) -> dict:
    """Parse report_status/README.md markdown tables into terminal-state records."""
    fixed: list[dict] = []
    declined: list[dict] = []
    section = ""
    for line in text.splitlines():
        low = line.lower()
        if low.startswith("##"):
            if "fixed" in low or "resolved" in low:
                section = "fixed"
            elif "declined" in low or "unable" in low or "closed" in low:
                section = "declined"
            else:
                section = ""
            continue
        if not line.strip().startswith("|") or not section:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not cells or set("".join(cells)) <= set("-: "):
            continue
        if cells[0].lower() in ("reported", "date"):
            continue
        title = cells[1] if len(cells) > 1 else cells[0]
        if not title or title.lower() == "title":
            continue
        cve = ""
        fixed_in = ""
        for cell in cells:
            m = re.search(r"CVE-\d{4}-\d{4,7}", cell)
            if m:
                cve = m.group(0)
        if section == "fixed":
            fixed.append({"title": title, "cve": cve, "fixed_in": cells[-1] if len(cells) > 3 else fixed_in})
        else:
            declined.append({"title": title})
    return {"fixed": fixed, "declined": declined}


def apple_research_seed(record: dict) -> dict:
    return {
        "kind": "apple_research_corpus_seed",
        "risk_type": record["bug_class"] if record["bug_class"] != "unknown" else "memory-safety",
        "seed_key": f"dawgyg-appleresearch:{record['package']}",
        "source": f"dawgyg-appleresearch:{record['component_slug']}",
        "next_action": (
            "derive the exact serializer bound (instruction+vaddr) per operand feeding the sink "
            "(RULE ZERO: verify BOTH sides); confirm the guard is present/absent on the current "
            "shipping build before any runtime mutation"
        ),
        "component": record["component"],
        "build": record["build"],
        "third_party_status": record["status"],
    }


def apple_research_suppress_proposal(entry: dict) -> dict:
    cite = entry.get("cve") or entry.get("fixed_in") or "report_status terminal"
    token = slug("dawgyg " + entry["title"], 72)
    return {
        "token": token,
        "reason": (
            f"PROPOSAL (review before applying): third-party FIXED/credited ({cite}); patched on "
            "shipping, do-not-resubmit per dawgyg/AppleResearch report_status snapshot. Keep the "
            "applied token precise so it does not scope-suppress an APPLEWORM sibling bug-class on the "
            "same component."
        ),
        "title": entry["title"],
        "cve": entry.get("cve", ""),
        "status": "proposal-not-applied",
    }


def apple_research_corpus_records(root: Path) -> dict:
    pkg_dir = root / "submission_packages"
    packages: list[dict] = []
    if pkg_dir.is_dir():
        seen: set[str] = set()
        for child in sorted(pkg_dir.iterdir()):
            name = child.name
            # Collapse sibling artifacts (.zip/.sha256/.txt) of one finding to one record.
            stem = re.sub(r"\.(zip|sha256|txt)$", "", name)
            if stem in seen:
                continue
            seen.add(stem)
            if name.endswith((".zip", ".txt")) or child.is_dir():
                packages.append(parse_apple_research_package(name))
    report_status = {"fixed": [], "declined": []}
    rs_path = root / "report_status" / "README.md"
    if rs_path.is_file():
        report_status = parse_apple_research_report_status(read_text(rs_path))
    return {"packages": packages, "report_status": report_status}


def run_apple_research_corpus(root: Path, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    parsed = apple_research_corpus_records(root)
    packages = parsed["packages"]
    report_status = parsed["report_status"]

    seed_records = [p for p in packages if p["status"] != "invalid"]
    leads = sorted_unique_dicts(
        [
            seed_to_static_lead(
                apple_research_seed(r),
                source_build=f"dawgyg-appleresearch:{r['build'] or 'unknown-build'}",
            )
            for r in seed_records
        ],
        ("id",),
    )
    suppress_proposals = sorted_unique_dicts(
        [apple_research_suppress_proposal(f) for f in report_status["fixed"] if f.get("cve")],
        ("token",),
    )
    dedup_cautions = [
        {
            "package": r["package"],
            "component": r["component"],
            "bug_class": r["bug_class"],
            "build": r["build"],
            "third_party_status": r["status"],
            "action": "DEDUP-CHECK before packaging/upload: a distinct third party may hold an open "
            "Apple ticket on this surface — confirm novelty vs dawgyg/AppleResearch before submit.",
        }
        for r in seed_records
    ]

    write_json(out / "records.json", {
        "source": "dawgyg/AppleResearch",
        "package_count": len(packages),
        "packages": packages,
        "report_status": report_status,
    })
    write_json(out / "static_leads.json", leads)
    write_json(out / "suppress_proposals.json", {"version": 1, "kind": "suppress-proposal", "entries": suppress_proposals})
    write_json(out / "dedup_cautions.json", dedup_cautions)
    write_json(out / "declined_intel.json", report_status["declined"])

    manifest = {
        "source_root": str(root),
        "outputs": {
            "records": str(out / "records.json"),
            "static_leads": str(out / "static_leads.json"),
            "suppress_proposals": str(out / "suppress_proposals.json"),
            "dedup_cautions": str(out / "dedup_cautions.json"),
            "declined_intel": str(out / "declined_intel.json"),
        },
        "summary": {
            "packages": len(packages),
            "seed_records": len(seed_records),
            "static_leads": len(leads),
            "suppress_proposals": len(suppress_proposals),
            "dedup_cautions": len(dedup_cautions),
            "fixed_terminal": len(report_status["fixed"]),
            "declined_terminal": len(report_status["declined"]),
            "bug_class_breakdown": count_by(seed_records, "bug_class"),
            "status_breakdown": count_by(packages, "status"),
        },
    }
    write_json(out / "manifest.json", manifest)
    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate deterministic APPLEWORM external structural seeds.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("internet-recovery", help="Parse Apple Internet Recovery request/response text")
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--out", type=Path)

    p = sub.add_parser("keychain-rules", help="Extract keychain/PCS seed facets from ChainFix-style config/prose")
    p.add_argument("--input", type=Path, required=True)
    p.add_argument("--out", type=Path)

    p = sub.add_parser("disk-io", help="Map disk-image I/O events onto GPT partitions")
    p.add_argument("--image", type=Path, required=True)
    p.add_argument("--events-json", type=Path)
    p.add_argument("--lba-size", type=int, default=512)
    p.add_argument("--out", type=Path)

    p = sub.add_parser("te-scan", help="Scan files or a tree for UEFI TE/VZ headers")
    p.add_argument("--path", type=Path, required=True)
    p.add_argument("--max-file-mb", type=int, default=64)
    p.add_argument("--out", type=Path)

    p = sub.add_parser("from-rickmark", help="Generate all supported seeds from cached rickmark repos")
    p.add_argument("--root", type=Path, default=DEFAULT_RICKMARK_ROOT)
    p.add_argument("--out", type=Path, default=DEFAULT_OUT)
    p.add_argument("--github-repos-json", type=Path, help="optional GitHub API repo list JSON to classify")

    p = sub.add_parser("github-index", help="Fetch and classify public GitHub repo metadata")
    p.add_argument("--user", default="rickmark")
    p.add_argument("--input", type=Path, help="read repo metadata JSON instead of fetching from GitHub")
    p.add_argument("--out", type=Path)

    p = sub.add_parser("apple-research-corpus", help="Parse an Apple-research submission-package repo (e.g. dawgyg/AppleResearch) into structured seeds, suppress proposals, and dedup cautions")
    p.add_argument("--root", type=Path, required=True, help="clone root of the submission-package repo")
    p.add_argument("--out", type=Path, default=APPLE_RESEARCH_DEFAULT_OUT)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "internet-recovery":
        emit_json(analyze_internet_recovery_text(read_text(args.input), source=str(args.input)), args.out)
    elif args.cmd == "keychain-rules":
        emit_json(extract_keychain_rule_seeds(read_text(args.input), source=str(args.input)), args.out)
    elif args.cmd == "disk-io":
        events = load_io_events(args.events_json) if args.events_json else []
        emit_json(analyze_disk_io(args.image.read_bytes(), events=events, lba_size=args.lba_size), args.out)
    elif args.cmd == "te-scan":
        emit_json(scan_te_path(args.path, max_file_mb=args.max_file_mb), args.out)
    elif args.cmd == "from-rickmark":
        emit_json(run_from_rickmark(args.root, args.out, github_repos_json=args.github_repos_json))
    elif args.cmd == "github-index":
        if args.input:
            rows = json.loads(args.input.read_text())
            if isinstance(rows, dict) and "repos" in rows:
                rows = rows["repos"]
        else:
            rows = fetch_github_repos(args.user)
        emit_json(github_repo_index(rows, user=args.user), args.out)
    elif args.cmd == "apple-research-corpus":
        emit_json(run_apple_research_corpus(args.root, args.out))
    else:
        raise SystemExit(f"unknown command: {args.cmd}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
