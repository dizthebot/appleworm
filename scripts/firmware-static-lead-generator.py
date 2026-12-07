#!/usr/bin/env python3
from __future__ import annotations

"""
firmware-static-lead-generator.py

Scan decrypted/staged Apple firmware for high-signal static artifacts:
  - hardcoded PEM private keys
  - X.509 certificates (PEM and DER), especially dev/test/local trust roots
  - trust-boundary symbols and strings (AMFDRCrypto*, BAA, FDR-LOCAL, etc.)

Emits APPLEWORM lead manifests under work/leads/fsl_<platform>_<build>_<sha>/.

Usage:
  python3 firmware-static-lead-generator.py \
      --ipsw work/ipad_m4_firmware/iPad_Pro_M4_26.5.2_23F84_Restore.ipsw \
      --platform ipados --build 23F84

  python3 firmware-static-lead-generator.py \
      --firmware-root work/ipad_m4_firmware/extracted/23F84__iPad16,3_4_5_6 \
      --platform ipados --build 23F84
"""

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.serialization import pkcs12


ROOT = Path(__file__).resolve().parent.parent
LEADS_ROOT = ROOT / "work" / "leads"
SUMMARY_DIR = ROOT / "work" / "variant-firmware-static-leads"

# PEM block regex: greedy capture between BEGIN/END lines.
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 _-]+)-----\n([A-Za-z0-9+/=\n]+?)-----END \1-----",
    re.MULTILINE,
)

LEAD_WORTHY_CERT_TOKENS = {
    "TEST",
    "DEV",
    "LOCAL",
    "UCRT",
    "VMHOST",
}

LEAD_WORTHY_CERT_PHRASES = {
    "FDR-LOCAL",
    "FDR-LOCAL-V1",
    "FDR-CA1-ROOT-LOCAL",
    "FDR-DEV",
    "FDR-DEV@GROUP.APPLE.COM",
}

HIGH_SIGNAL_CERT_PATH_TOKENS = {
    "LOCKDOWN",
    "SOFTWAREUPDATE",
    "DEVICECA",
    "DEBUG",
    "OCTANE",
    "SIGNINGKEY",
    "MOBILEPROVISION",
    "KEYCHAIN",
    "FDR",
}

LOW_LEVEL_FIRMWARE_PATTERNS = [
    "dyld_shared_cache_arm64e*",
    "dyld_shared_cache_arm64*",
    "kernelcache*",
    "iBoot*",
    "sep-firmware*",
    "sptm*",
    "txm*",
    "*.img4",
    "*.im4p",
    "*.im4m",
    "*.raw",
]

TRIGGER_SYMBOLS = {
    "AMFDRCryptoCreateLocalSignedCertificateData",
    "AMFDRCryptoCreateLocalSignedFDRCertificateData",
    "AMFDRCryptoCreateLocalSignedDataSignature",
    "AMFDRCryptoCreateFDRSignature",
    "AMFDRCryptoCreateCsr",
    "AMFDRCryptoCopyAttestation",
    "AMFDRCryptoGetPrivateKey",
    "AMFDRCryptoGetCert",
    "evaluateBAATrust",
    "evaluateBAATrustWithCerts",
    "DeviceIdentityProcessVMRequest",
    "DeviceIdentityValidateIdentity",
    "parseDERCertificatesFromChain",
    "humb.apple.com",
    "fdr-dev@group.apple.com",
    "FDR-LOCAL",
    "FDR-LOCAL-V1",
    "FDR-CA1-ROOT-LOCAL",
}


def log(msg: str) -> None:
    print(f"[fsl] {msg}", file=sys.stderr)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def short_id(data: str | bytes, length: int = 12) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()[:length]


def display_path(path: Path) -> str:
    """Return repo-relative paths when possible, otherwise an absolute path."""
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def resolve_firmware_root(args) -> Path:
    if args.firmware_root:
        path = Path(args.firmware_root)
        if not path.exists():
            raise SystemExit(f"firmware root not found: {path}")
        return path

    if args.ipsw:
        ipsw_path = Path(args.ipsw)
        if not ipsw_path.exists():
            raise SystemExit(f"IPSW not found: {ipsw_path}")
        return extract_or_reuse_ipsw(ipsw_path, args.platform, args.build)

    if args.platform and args.build:
        return resolve_platform_build(args.platform, args.build)

    raise SystemExit("need --ipsw, --firmware-root, or both --platform and --build")


def extract_or_reuse_ipsw(ipsw_path: Path, platform: str | None, build: str | None) -> Path:
    """Reuse an existing extraction next to the IPSW, or run ipsw extract."""
    ipsw_dir = ipsw_path.parent
    existing = ipsw_dir / "extracted"
    if existing.is_dir() and any(existing.rglob("dyld_shared_cache*")):
        log(f"reusing existing extraction: {existing}")
        return existing

    if not platform or not build:
        raise SystemExit("--platform and --build required when extracting an IPSW")

    out_dir = ipsw_dir / "extracted"
    tmp_dir = out_dir.with_name(out_dir.name + ".tmp")
    log(f"extracting {ipsw_path.name} to {out_dir} ...")

    # ipsw extract creates a nested directory; flatten into out_dir afterwards.
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    tmp_dir.mkdir(parents=True)

    cmd = ["ipsw", "extract", str(ipsw_path), "--output", str(tmp_dir), "--iboot", "--sep", "--sptm"]
    log(f"running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        log(f"ipsw extract failed: {result.stderr}")
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise SystemExit("IPSW extraction failed")

    # Convert im4p payloads to raw.
    for im4p in tmp_dir.rglob("*.im4p"):
        raw = im4p.with_suffix(".raw")
        if raw.exists():
            continue
        subprocess.run(
            ["ipsw", "img4", "im4p", "extract", str(im4p), "--output", str(raw)],
            capture_output=True,
        )

    # Flatten: move tmp_dir contents to out_dir.
    if out_dir.exists():
        shutil.rmtree(out_dir)
    tmp_dir.rename(out_dir)
    return out_dir


def extract_or_reuse_filesystem(ipsw_path: Path) -> Path | None:
    """Extract interesting files from the decrypted filesystem DMG next to the IPSW.

    `ipsw extract --files` can decrypt the filesystem DMG when keys are available.
    We pull crypto artifacts and suspicious filename patterns, then scan them with
    the same PEM/certificate/symbol logic used for low-level firmware binaries.
    """
    ipsw_dir = ipsw_path.parent
    out_dir = ipsw_dir / "fs_extracted"
    if out_dir.is_dir() and any(out_dir.rglob("*")):
        log(f"reusing existing filesystem extraction: {out_dir}")
        return out_dir

    log(f"extracting filesystem files from {ipsw_path.name} ...")
    out_dir.mkdir(parents=True, exist_ok=True)

    # Regex alternation is supported by Go's regexp engine used by ipsw.
    # Keep the pattern tight: crypto artifacts and a small set of high-signal
    # filenames (keychain dbs, provisioning profiles, trust-cache blobs).
    patterns = [
        r".*\.(?i)(pem|crt|cer|der|p12|pfx|mobileprovision|keychain)$",
        r"(?i).*(trustcache|anchor|asset|carrier).*\.(?i)(cer|der|crt|plist|json|xml)$",
    ]
    extracted_any = False
    for pattern in patterns:
        tmp_dir = out_dir.with_name(out_dir.name + ".tmp")
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        tmp_dir.mkdir(parents=True)
        cmd = [
            "ipsw", "extract", str(ipsw_path),
            "--files", "--pattern", pattern,
            "--output", str(tmp_dir),
        ]
        log(f"  ipsw --files pattern={pattern}")
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            log(f"  filesystem pattern {pattern} failed: {result.stderr.strip()}")
            shutil.rmtree(tmp_dir, ignore_errors=True)
            continue
        # Move extracted files into out_dir preserving relative structure.
        for src in tmp_dir.rglob("*"):
            if not src.is_file():
                continue
            rel = src.relative_to(tmp_dir)
            # ipsw nests under <build>__<device>/<path>; keep the path tail.
            parts = list(rel.parts)
            if len(parts) > 1 and parts[0].startswith("0"):
                # Looks like the DMG prefix; keep the rest.
                dst = out_dir.joinpath(*parts[1:])
            else:
                dst = out_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
            extracted_any = True
        shutil.rmtree(tmp_dir, ignore_errors=True)

    if not extracted_any:
        log("  no filesystem files extracted (DMG keys may be unavailable)")
        return None
    log(f"  filesystem extraction ready: {out_dir}")
    return out_dir


def resolve_platform_build(platform: str, build: str) -> Path:
    targets_path = ROOT / "data" / "intel" / f"{platform}_variant_targets.json"
    if not targets_path.exists():
        raise SystemExit(f"target manifest not found: {targets_path}")
    targets = json.loads(targets_path.read_text())
    for row in targets:
        if row.get("build") == build:
            url = row.get("ipsw_url", "")
            # Try known local trees.
            candidates = [
                ROOT / "work" / f"{platform}_firmware",
                ROOT / "work" / f"{platform}*_firmware",
                ROOT / "work" / "ipad_m4_firmware" if platform == "ipados" else None,
                ROOT / "work" / "ios_firmware" if platform == "ios" else None,
                ROOT / "work" / "macbook_firmware" if platform == "macos" else None,
            ]
            for base in candidates:
                if base is None:
                    continue
                if "*" in str(base):
                    for matched in ROOT.glob(str(base.relative_to(ROOT))):
                        extracted = matched / "extracted"
                        if extracted.is_dir():
                            for sub in extracted.iterdir():
                                if sub.is_dir() and build.lower() in sub.name.lower():
                                    return sub
                else:
                    extracted = base / "extracted"
                    if extracted.is_dir():
                        for sub in extracted.iterdir():
                            if sub.is_dir() and build.lower() in sub.name.lower():
                                return sub
    raise SystemExit(f"could not resolve firmware root for {platform} {build}")


def enumerate_scan_files(root: Path) -> Iterable[Path]:
    """Yield candidate firmware binaries/files under root.

    For low-level firmware roots we target the binaries that contain secrets and
    trust-boundary symbols.  Filesystem extractions are scanned file-by-file
    because the interesting artifacts live in many different directories.
    """
    seen = set()
    root_name = root.name.lower()
    is_fs_root = root_name == "fs_extracted" or "fs_extract" in root_name

    # Resolve symlinks so scans follow the real tree (stage_firmware.sh builds
    # scan_root from symlinks to lowlevel/fs_extracted).  pathlib.rglob does not
    # follow directory symlinks, so we use os.walk(followlinks=True).
    root = root.resolve()

    def should_scan_file(path: Path) -> bool:
        if not path.is_file():
            return False
        name = path.name
        if name.endswith(".dylddata") or name.endswith(".dyldreadonly") or name.endswith(".dyldlinkedit"):
            return False
        return True

    if is_fs_root:
        for dirpath, _dirnames, filenames in os.walk(root, followlinks=True):
            for fn in filenames:
                path = Path(dirpath) / fn
                if should_scan_file(path):
                    key = path.resolve()
                    if key not in seen:
                        seen.add(key)
                        yield path
        return

    for dirpath, _dirnames, filenames in os.walk(root, followlinks=True):
        for fn in filenames:
            matched = any(fnmatch.fnmatch(fn, pat) for pat in LOW_LEVEL_FIRMWARE_PATTERNS)
            if not matched:
                continue
            path = Path(dirpath) / fn
            if should_scan_file(path):
                key = path.resolve()
                if key not in seen:
                    seen.add(key)
                    yield path


def classify_firmware_artifact(path: Path) -> dict:
    """Classify a scanned firmware file into deterministic inventory signals."""
    name = path.name
    lower_name = name.lower()
    suffix = path.suffix.lower()
    flags: list[str] = []

    if lower_name.endswith(".dev.im4m") or (".dev." in lower_name and lower_name.endswith(".im4m")):
        flags.append("dev_manifest")
    if lower_name.endswith(".insecure.im4m") or (".insecure." in lower_name and lower_name.endswith(".im4m")):
        flags.append("insecure_manifest")

    if lower_name.startswith("dyld_shared_cache_arm64"):
        artifact_type = "dyld_shared_cache"
    elif lower_name.startswith("kernelcache"):
        artifact_type = "kernelcache"
    elif suffix == ".im4m":
        artifact_type = "img4_manifest"
    elif suffix == ".im4p":
        artifact_type = "img4_payload"
    elif suffix == ".img4":
        artifact_type = "img4_container"
    elif suffix == ".raw":
        artifact_type = "raw_payload"
    elif lower_name.startswith("iboot"):
        artifact_type = "bootloader"
    else:
        artifact_type = "firmware_artifact"

    component = name
    for ending in (".dev.im4m", ".insecure.im4m", ".im4m", ".im4p", ".img4", ".raw"):
        if lower_name.endswith(ending):
            component = name[: -len(ending)]
            break

    parts = [part.lower() for part in path.parts if part not in (path.anchor, "")]
    role = "low_level_firmware"
    if "fud" in parts:
        role = "firmware_update_device"
    elif "centauri" in parts:
        role = "centauri_manifest"
    elif artifact_type == "kernelcache":
        role = "kernelcache"
    elif artifact_type == "dyld_shared_cache":
        role = "dyld_shared_cache"

    return {
        "path": str(path),
        "basename": name,
        "artifact_type": artifact_type,
        "component": component,
        "role": role,
        "flags": flags,
        "high_signal": bool(flags),
    }


def artifact_inventory_record(path: Path, data: bytes, root: Path | None = None) -> dict:
    """Return a compact deterministic inventory row for a scanned artifact."""
    record = classify_firmware_artifact(path)
    record["size"] = len(data)
    record["sha256"] = sha256_hex(data)
    if root is not None:
        try:
            record["relative_path"] = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            record["relative_path"] = path.name
    return record


def extract_pem_blocks(text: str) -> list[tuple[str, str]]:
    """Return list of (label, base64-body) for PEM blocks in text."""
    out = []
    for label, body in PEM_BLOCK_RE.findall(text):
        clean = "".join(body.split())
        out.append((label.strip(), clean))
    return out


def decode_pem_text(data: bytes) -> str:
    """Best-effort text decode of binary blob; keeps PEM blocks intact."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return data.decode("latin-1")
        except UnicodeDecodeError:
            return ""


def try_load_private_key(pem_text: str):
    """Load a private key from PEM text; return key object or None."""
    try:
        return serialization.load_pem_private_key(pem_text.encode(), password=None)
    except Exception:
        return None


def try_load_cert(pem_text: str):
    """Load an X.509 cert from PEM text; return cert object or None."""
    try:
        return x509.load_pem_x509_certificate(pem_text.encode())
    except Exception:
        return None


def try_load_der_cert(data: bytes):
    """Load an X.509 cert from DER bytes; return cert object or None."""
    try:
        return x509.load_der_x509_certificate(data)
    except Exception:
        return None


def try_load_der_private_key(data: bytes):
    """Load a private key from DER bytes; return key object or None."""
    try:
        return serialization.load_der_private_key(data, password=None)
    except Exception:
        return None


def try_load_pkcs12(data: bytes):
    """Load an unencrypted PKCS#12 bundle; return (private_keys, certs) or None."""
    try:
        bundle = pkcs12.load_pkcs12(data, b"")
    except Exception:
        return None
    keys = []
    certs = []
    if bundle.cert is not None:
        certs.append(bundle.cert.certificate)
    for cert in bundle.additional_certs:
        certs.append(cert.certificate)
    if bundle.key is not None:
        keys.append(bundle.key)
    return keys, certs


def public_key_bytes(key) -> bytes:
    """Return SPKI public key bytes for a private key or certificate public key."""
    if isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        pub = key.public_key()
    else:
        pub = key
    return pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def normalized_tokens(value: str) -> set[str]:
    """Return uppercase alphanumeric tokens for bounded keyword matching."""
    return {token for token in re.split(r"[^A-Z0-9]+", value.upper()) if token}


def normalized_text(value: str) -> str:
    """Return uppercase text with punctuation collapsed to single spaces."""
    return " ".join(token for token in re.split(r"[^A-Z0-9]+", value.upper()) if token)


def classify_certificate(cert, source_path: str = "", now: datetime | None = None) -> dict:
    """Classify a certificate into structured inventory and lead-worthiness signals."""
    subj = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    hay = f"{subj} {issuer}"
    hay_upper = hay.upper()
    tokens = normalized_tokens(hay)
    path_tokens = normalized_tokens(source_path)
    collapsed = normalized_text(hay)
    classes: list[str] = []
    reasons: list[str] = []
    lead_worthy = False

    phrase_hits = sorted(phrase for phrase in LEAD_WORTHY_CERT_PHRASES if phrase in hay_upper)
    token_hits = sorted(token for token in LEAD_WORTHY_CERT_TOKENS if token in tokens)
    if phrase_hits or token_hits:
        lead_worthy = True
        classes.append("test_dev_local_material")
        if phrase_hits:
            reasons.append(f"subject_or_issuer_phrases={','.join(phrase_hits)}")
        if token_hits:
            reasons.append(f"subject_or_issuer_tokens={','.join(token_hits)}")

    filename_hits = sorted(token for token in HIGH_SIGNAL_CERT_PATH_TOKENS if token in path_tokens)
    if filename_hits:
        lead_worthy = True
        classes.append("high_signal_filename")
        reasons.append(f"path_tokens={','.join(filename_hits)}")

    if cert.not_valid_after_utc < (now or datetime.now(timezone.utc)):
        classes.append("expired_certificate")
        reasons.append(f"expired_at={cert.not_valid_after_utc.isoformat()}")

    if "ATTESTATION" in tokens:
        classes.append("attestation_certificate")

    if subj == issuer:
        classes.append("self_signed")
        if "APPLE" in tokens or "SECURE BOOT ROOT CA" in collapsed:
            classes.append("production_apple_root")
        elif "ROOT" in tokens or "CA" in tokens:
            classes.append("non_apple_root")

    if not classes:
        classes.append("ordinary_certificate")

    return {
        "classes": list(dict.fromkeys(classes)),
        "lead_worthy": lead_worthy,
        "reasons": reasons,
    }


def is_suspicious_cert(cert, source_path: str = "") -> tuple[bool, str]:
    """Compatibility wrapper: suspicious means lead-worthy, not merely inventory-worthy."""
    classification = classify_certificate(cert, source_path)
    return classification["lead_worthy"], "; ".join(classification["reasons"])


def cert_record(cert, source_pem: str | None = None, source_path: str = "") -> dict:
    classification = classify_certificate(cert, source_path)
    susp = classification["lead_worthy"]
    reason = "; ".join(classification["reasons"])
    pem = source_pem
    if not pem:
        try:
            pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        except Exception:
            pem = ""
    rec = {
        "label": "CERTIFICATE",
        "pem": pem,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "spki_sha256": sha256_hex(public_key_bytes(cert.public_key())),
        "serial": str(cert.serial_number),
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "suspicious": susp,
        "suspicious_reason": reason,
        "classification": classification["classes"],
        "classification_reasons": classification["reasons"],
        "lead_worthy": classification["lead_worthy"],
    }
    return rec


def iter_der_tlv_slices(data: bytes, max_candidates: int = 4096, max_object_size: int = 256 * 1024) -> Iterable[tuple[int, bytes]]:
    """Yield bounded ASN.1 DER SEQUENCE slices embedded inside a larger blob."""
    seen = 0
    pos = 0
    size = len(data)
    while seen < max_candidates:
        idx = data.find(b"\x30", pos)
        if idx < 0 or idx + 2 > size:
            return
        pos = idx + 1
        first_len = data[idx + 1]
        if first_len < 0x80:
            length = first_len
            header_len = 2
        else:
            length_len = first_len & 0x7F
            if length_len == 0 or length_len > 4 or idx + 2 + length_len > size:
                continue
            length = int.from_bytes(data[idx + 2:idx + 2 + length_len], "big")
            header_len = 2 + length_len
        total_len = header_len + length
        if length < 128 or total_len > max_object_size or idx + total_len > size:
            continue
        seen += 1
        yield idx, data[idx:idx + total_len]


def embedded_der_cert_records(data: bytes, source_path: str) -> list[dict]:
    """Recover DER X.509 certificates embedded in IMG4/firmware/container blobs."""
    records = []
    seen_fingerprints = set()
    for offset, blob in iter_der_tlv_slices(data):
        cert = try_load_der_cert(blob)
        if not cert:
            continue
        rec = cert_record(cert, source_path=source_path)
        fingerprint = rec.get("fingerprint_sha256", "")
        if fingerprint in seen_fingerprints:
            continue
        seen_fingerprints.add(fingerprint)
        rec["label"] = "EMBEDDED_DER_CERTIFICATE"
        rec["source"] = source_path
        rec["embedded_offset"] = offset
        rec["embedded_length"] = len(blob)
        records.append(rec)
    return records


def scan_file(path: Path) -> dict:
    """Scan a single file and return extracted artifacts."""
    data = path.read_bytes()
    text = decode_pem_text(data)

    result = {
        "path": str(path),
        "artifact": artifact_inventory_record(path, data),
        "private_keys": [],
        "encrypted_containers": [],
        "certificates": [],
        "symbol_hits": [],
    }

    der_key = try_load_der_private_key(data)
    if der_key:
        try:
            key_pem = der_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode("utf-8")
        except Exception:
            key_pem = ""
        result["private_keys"].append({
            "label": "PRIVATE KEY",
            "pem": key_pem,
            "spki_sha256": sha256_hex(public_key_bytes(der_key)),
        })

    der_cert = try_load_der_cert(data)
    if der_cert:
        result["certificates"].append(cert_record(der_cert, source_path=str(path)))
    seen_cert_fingerprints = {c.get("fingerprint_sha256", "") for c in result["certificates"]}
    for embedded in embedded_der_cert_records(data, str(path)):
        fingerprint = embedded.get("fingerprint_sha256", "")
        if fingerprint in seen_cert_fingerprints:
            continue
        seen_cert_fingerprints.add(fingerprint)
        result["certificates"].append(embedded)

    if path.suffix.lower() in (".p12", ".pfx"):
        p12_bundle = try_load_pkcs12(data)
        if p12_bundle:
            p12_keys, p12_certs = p12_bundle
            for key in p12_keys:
                try:
                    key_pem = key.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.PKCS8,
                        encryption_algorithm=serialization.NoEncryption(),
                    ).decode("utf-8")
                except Exception:
                    key_pem = ""
                result["private_keys"].append({
                    "label": "PKCS12_PRIVATE_KEY",
                    "pem": key_pem,
                    "spki_sha256": sha256_hex(public_key_bytes(key)),
                    "source": str(path),
                })
            for cert in p12_certs:
                rec = cert_record(cert, source_path=str(path))
                rec["source"] = str(path)
                result["certificates"].append(rec)
        else:
            result["encrypted_containers"].append({
                "format": "PKCS12",
                "source": str(path),
                "sha256": sha256_hex(data),
            })

    for label, b64 in extract_pem_blocks(text):
        pem_text = f"-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n"
        try:
            key = try_load_private_key(pem_text)
            if key:
                result["private_keys"].append({
                    "label": label,
                    "pem": pem_text,
                    "spki_sha256": sha256_hex(public_key_bytes(key)),
                })
                continue
        except Exception as exc:
            log(f"  warning: failed to load private key in {path.name}: {exc}")
            continue

        try:
            cert = try_load_cert(pem_text)
            if cert:
                result["certificates"].append(cert_record(cert, pem_text, source_path=str(path)))
        except Exception as exc:
            log(f"  warning: failed to load certificate in {path.name}: {exc}")

    lower_text = text.lower()
    for sym in TRIGGER_SYMBOLS:
        if sym.lower() in lower_text:
            result["symbol_hits"].append(sym)

    return result


def match_keys_to_certs(all_keys: list[dict], all_certs: list[dict]) -> list[tuple[dict, dict]]:
    """Match private keys to certificates by SPKI SHA-256."""
    by_spki = {}
    for c in all_certs:
        by_spki.setdefault(c["spki_sha256"], []).append(c)

    matches = []
    for key in all_keys:
        spki = key.get("spki_sha256")
        if not spki:
            continue
        certs = by_spki.get(spki, [])
        for cert in certs:
            matches.append((key, cert))
    return matches



def certificate_inventory_record(cert: dict) -> dict:
    """Return certificate metadata suitable for compact summaries."""
    return {key: value for key, value in cert.items() if key != "pem"}


def private_key_inventory_record(key: dict) -> dict:
    """Return private-key metadata without material bytes."""
    return {
        "label": key.get("label", ""),
        "source": key.get("source", ""),
        "spki_sha256": key.get("spki_sha256", ""),
    }


def certificate_class_counts(certs: list[dict]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for cert in certs:
        classes = cert.get("classification") or ["unclassified"]
        for cls in classes:
            counts[cls] = counts.get(cls, 0) + 1
    return dict(sorted(counts.items()))


def create_lead(platform: str, build: str, key: dict | None, cert: dict | None, symbol_hits: list[str], artifacts: list[dict]) -> Path:
    """Create an APPLEWORM lead manifest for a key/cert pair or symbol hit."""
    if key and (not key.get("pem") or not key.get("spki_sha256")):
        raise ValueError("private-key lead requires non-empty PEM and SPKI SHA-256")

    if key and cert:
        title = f"{cert['subject']} private key leaked in {platform} {build} firmware"
        key_id = short_id(key["pem"] or key.get("source", ""))
        lead_class = "key-material-leak"
    elif cert:
        title = f"{cert['subject']} certificate in {platform} {build} firmware"
        key_id = short_id(cert["pem"] or cert.get("source", ""))
        lead_class = "suspicious-certificate"
    elif symbol_hits:
        title = f"Trust-boundary symbols in {platform} {build} firmware: {symbol_hits[0]}"
        key_id = short_id(" ".join(symbol_hits))
        lead_class = "trust-boundary-signal"
    else:
        title = f"Firmware static lead in {platform} {build}"
        key_id = short_id(json.dumps(artifacts, sort_keys=True))
        lead_class = "firmware-static-signal"

    key_slug = re.sub(r"[^a-z0-9_-]+", "-", title.lower())[:80].strip("-")
    lead_key = f"fsl_{platform}_{build}_{key_id}_{key_slug}"
    lead_dir = LEADS_ROOT / lead_key
    lead_dir.mkdir(parents=True, exist_ok=True)
    (lead_dir / "evidence").mkdir(exist_ok=True)
    (lead_dir / "notes").mkdir(exist_ok=True)
    (lead_dir / "tmp").mkdir(exist_ok=True)
    (lead_dir / "runs" / "manual" / "tmp").mkdir(parents=True, exist_ok=True)

    now = int(time.time())
    # Deduplicate artifact paths for the location field.
    seen_paths = []
    for a in artifacts:
        p = a.get("path", "")
        if p and p not in seen_paths:
            seen_paths.append(p)
    location = ""
    if seen_paths:
        location = "; ".join(seen_paths)[:400]

    facts = []
    if key:
        spki_note = f" (SPKI sha256 {key.get('spki_sha256', 'n/a')})" if key.get("spki_sha256") else ""
        facts.append({
            "unix": now,
            "text": f"Extracted {key['label']} private key{spki_note}.",
            "source": display_path(lead_dir / "evidence" / "key.pem"),
            "run_id": "manual",
        })
    if cert:
        facts.append({
            "unix": now,
            "text": (
                f"Certificate: {cert['subject']} issued by {cert['issuer']}; "
                f"valid {cert['not_before']} -> {cert['not_after']}; "
                f"suspicious={cert.get('suspicious', False)} ({cert.get('suspicious_reason', '')})"
            ),
            "source": display_path(lead_dir / "evidence" / "cert.pem"),
            "run_id": "manual",
        })
    if symbol_hits:
        facts.append({
            "unix": now,
            "text": f"Trigger symbols/strings found: {', '.join(symbol_hits)}.",
            "source": display_path(lead_dir / "notes" / "initial_evidence.md"),
            "run_id": "manual",
        })

    manifest = {
        "version": 1,
        "lead_key": lead_key,
        "surface": f"{platform} {build} firmware: dyld_shared_cache / iBoot / SEP / SPTM / TXM",
        "strategy": "firmware-static-lead",
        "class": lead_class,
        "method": "static-audit",
        "location": location,
        "status": "open",
        "opened_unix": now,
        "updated_unix": now,
        "current_run": "manual",
        "paths": {
            "lead_key": lead_key,
            "root": display_path(lead_dir),
            "run_id": "manual",
            "run_root": display_path(lead_dir / "runs" / "manual"),
            "tmp_dir": display_path(lead_dir / "tmp"),
            "run_tmp_dir": display_path(lead_dir / "runs" / "manual" / "tmp"),
            "evidence_dir": display_path(lead_dir / "evidence"),
            "notes_dir": display_path(lead_dir / "notes"),
            "manifest_path": display_path(lead_dir / "manifest.json"),
        },
        "attempt_count": 0,
        "outcome_counts": {},
        "evidence": [],
        "recent": [],
        "facts": facts,
    }

    manifest_path = lead_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))

    # Write evidence PEMs.
    if key:
        (lead_dir / "evidence" / "key.pem").write_text(key["pem"])
    if cert:
        (lead_dir / "evidence" / "cert.pem").write_text(cert["pem"])

    note_lines = [
        f"# Firmware static lead: {lead_key}",
        "",
        f"- **Platform:** {platform}",
        f"- **Build:** {build}",
        f"- **Class:** {lead_class}",
        "",
        "## Artifacts",
        "",
    ]
    for p in seen_paths:
        note_lines.append(f"- `{p}`")
    note_lines.append("")
    if key:
        key_lines = [
            "## Private key",
            "",
            f"- Label: `{key['label']}`",
        ]
        if key.get("spki_sha256"):
            key_lines.append(f"- SPKI SHA-256: `{key['spki_sha256']}`")
        if key.get("source"):
            key_lines.append(f"- Source: `{key['source']}`")
        key_lines.append("")
        note_lines.extend(key_lines)
    if cert:
        note_lines.extend([
            "## Certificate",
            "",
            f"- Subject: `{cert['subject']}`",
            f"- Issuer: `{cert['issuer']}`",
            f"- Valid: `{cert['not_before']}` → `{cert['not_after']}`",
            f"- SHA-256 fingerprint: `{cert['fingerprint_sha256']}`",
            f"- Suspicious: `{cert.get('suspicious', False)}` ({cert.get('suspicious_reason', '')})",
            "",
        ])
    if symbol_hits:
        note_lines.extend([
            "## Trigger symbols",
            "",
        ] + [f"- `{s}`" for s in symbol_hits] + [""])

    note_lines.extend([
        "## Next steps",
        "",
        "1. Confirm the artifact is reachable in a production code path (symbol/string evidence).",
        "2. Build a Gate-0 artifact proving a trust path still accepts the leaked key/cert or symbol surface.",
        "3. If Apple Target Flags apply, push to real FLAG_CAPTURED before submission.",
        "",
    ])
    (lead_dir / "notes" / "initial_evidence.md").write_text("\n".join(note_lines))

    # Restrict key material.
    for ev in (lead_dir / "evidence").glob("*.pem"):
        os.chmod(ev, 0o600)

    return manifest_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate APPLEWORM leads from Apple firmware static artifacts.")
    parser.add_argument("--ipsw", type=Path, help="Path to a .ipsw restore bundle")
    parser.add_argument("--firmware-root", type=Path, help="Path to extracted firmware tree")
    parser.add_argument("--platform", required=True, help="Platform name: macos, ios, ipados")
    parser.add_argument("--build", help="Build identifier, e.g. 23F84")
    parser.add_argument("--out", type=Path, default=SUMMARY_DIR, help="Output directory for summary JSON")
    parser.add_argument("--max-file-mb", type=int, default=2048, help="Skip files larger than N MB")
    parser.add_argument("--skip-filesystem", action="store_true", help="Do not extract/scan the decrypted filesystem DMG")
    args = parser.parse_args()

    if not args.build and args.ipsw:
        m = re.search(r"_([0-9A-Z]+)_Restore\.ipsw$", args.ipsw.name, re.I)
        if m:
            args.build = m.group(1)

    if not args.build:
        raise SystemExit("--build required (or inferable from --ipsw filename)")

    firmware_root = resolve_firmware_root(args)
    scan_roots: list[Path] = [firmware_root]
    if not args.skip_filesystem and args.ipsw:
        fs_root = extract_or_reuse_filesystem(args.ipsw)
        if fs_root:
            scan_roots.append(fs_root)

    LEADS_ROOT.mkdir(parents=True, exist_ok=True)
    args.out.mkdir(parents=True, exist_ok=True)

    all_keys = []
    all_encrypted_containers = []
    all_certs = []
    all_symbol_hits = []
    file_results = []
    artifact_inventory = []
    files_scanned = 0
    files_skipped = 0

    for root in scan_roots:
        log(f"scanning root: {root}")
        for path in enumerate_scan_files(root):
            size_mb = path.stat().st_size / (1024 * 1024)
            if args.max_file_mb > 0 and size_mb > args.max_file_mb:
                files_skipped += 1
                continue
            files_scanned += 1
            if files_scanned % 1000 == 0:
                log(f"scan progress: files={files_scanned} skipped={files_skipped}")
            try:
                result = scan_file(path)
            except Exception as exc:
                log(f"  error scanning {path}: {exc}")
                continue

            artifact = result.get("artifact")
            if artifact:
                artifact = dict(artifact)
                artifact["scan_root"] = str(root)
                try:
                    artifact["relative_path"] = path.resolve().relative_to(root.resolve()).as_posix()
                except ValueError:
                    artifact["relative_path"] = path.name
                artifact_inventory.append(artifact)

            if result["private_keys"] or result["encrypted_containers"] or result["certificates"] or result["symbol_hits"]:
                file_results.append(result)
                for k in result["private_keys"]:
                    k["source"] = str(path)
                    all_keys.append(k)
                all_encrypted_containers.extend(result["encrypted_containers"])
                for c in result["certificates"]:
                    c["source"] = str(path)
                    all_certs.append(c)
                if result["symbol_hits"]:
                    all_symbol_hits.append({
                        "path": str(path),
                        "hits": result["symbol_hits"],
                    })

    log(
        f"scanned {files_scanned} files, skipped {files_skipped}; "
        f"found {len(all_keys)} private keys, {len(all_encrypted_containers)} opaque encrypted containers, "
        f"{len(all_certs)} certificates, {len(all_symbol_hits)} symbol-hit files"
    )

    created_manifests = []
    certs_by_fp = {}
    cert_sources_by_fp: dict[str, set[str]] = {}
    for c in all_certs:
        fp = c["fingerprint_sha256"]
        certs_by_fp.setdefault(fp, c)
        if c.get("source"):
            cert_sources_by_fp.setdefault(fp, set()).add(c["source"])
    unique_certs = list(certs_by_fp.values())
    for cert in unique_certs:
        sources = sorted(cert_sources_by_fp.get(cert["fingerprint_sha256"], set()))
        if sources:
            cert["sources"] = sources

    key_cert_matches = match_keys_to_certs(all_keys, unique_certs)
    matched_key_spki = set(k["spki_sha256"] for k, _ in key_cert_matches)
    matched_cert_fp = set(c["fingerprint_sha256"] for _, c in key_cert_matches)

    for key, cert in key_cert_matches:
        manifest_path = create_lead(
            args.platform, args.build,
            key=key, cert=cert,
            symbol_hits=[],
            artifacts=[{"path": key["source"]}, {"path": cert["source"]}],
        )
        created_manifests.append(display_path(manifest_path))

    for cert in unique_certs:
        if cert["fingerprint_sha256"] in matched_cert_fp:
            continue
        if not cert.get("lead_worthy", cert.get("suspicious")):
            continue
        manifest_path = create_lead(
            args.platform, args.build,
            key=None, cert=cert,
            symbol_hits=[],
            artifacts=[{"path": cert["source"]}],
        )
        created_manifests.append(display_path(manifest_path))

    for key in all_keys:
        if key.get("spki_sha256") in matched_key_spki:
            continue
        manifest_path = create_lead(
            args.platform, args.build,
            key=key, cert=None,
            symbol_hits=[],
            artifacts=[{"path": key["source"]}],
        )
        created_manifests.append(display_path(manifest_path))

    symbol_groups: dict[tuple[str, ...], list[str]] = {}
    for entry in all_symbol_hits:
        key = tuple(sorted(entry["hits"]))
        symbol_groups.setdefault(key, []).append(entry["path"])
    for hits, paths in symbol_groups.items():
        manifest_path = create_lead(
            args.platform, args.build,
            key=None, cert=None,
            symbol_hits=list(hits),
            artifacts=[{"path": p} for p in paths],
        )
        created_manifests.append(display_path(manifest_path))

    high_signal_artifacts = [row for row in artifact_inventory if row.get("high_signal")]
    inventory = {
        "platform": args.platform,
        "build": args.build,
        "firmware_root": str(firmware_root),
        "scan_roots": [str(r) for r in scan_roots],
        "files": artifact_inventory,
        "high_signal_artifacts": high_signal_artifacts,
        "certificates": [certificate_inventory_record(cert) for cert in unique_certs],
        "certificate_class_counts": certificate_class_counts(unique_certs),
        "private_keys": [private_key_inventory_record(key) for key in all_keys],
        "encrypted_containers": all_encrypted_containers,
        "symbol_hits": all_symbol_hits,
    }
    inventory_path = args.out / f"{args.platform}_{args.build}_inventory.json"
    inventory_path.write_text(json.dumps(inventory, indent=2))

    summary = {
        "platform": args.platform,
        "build": args.build,
        "firmware_root": str(firmware_root),
        "filesystem_root": str(scan_roots[1]) if len(scan_roots) > 1 else None,
        "scan_roots": [str(r) for r in scan_roots],
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "private_keys": len(all_keys),
        "encrypted_containers": len(all_encrypted_containers),
        "certificate_records_observed": len(all_certs),
        "certificates": len(unique_certs),
        "unique_certificates": len(unique_certs),
        "lead_worthy_certificates": sum(1 for cert in unique_certs if cert.get("lead_worthy")),
        "certificate_class_counts": certificate_class_counts(unique_certs),
        "high_signal_artifacts": len(high_signal_artifacts),
        "key_cert_matches": len(key_cert_matches),
        "symbol_hit_files": len(all_symbol_hits),
        "inventory_path": str(inventory_path),
        "lead_manifests": created_manifests,
    }

    summary_path = args.out / f"{args.platform}_{args.build}_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2))

    log(f"created {len(created_manifests)} lead manifests")
    log(f"inventory: {inventory_path}")
    log(f"summary: {summary_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
