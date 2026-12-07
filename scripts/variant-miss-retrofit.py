#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path

ROOT = Path(os.environ.get("APPLEWORM_ROOT", Path(__file__).resolve().parents[1])).resolve()
LEADS_DIR = Path(os.environ.get("APPLEWORM_VARIANT_DIFF_LEADS_DIR", ROOT / "work" / "variant-diff" / "leads")).resolve()
MEM = os.environ.get("APPLEWORM_MEM_BIN", str(ROOT / "bin" / "appleworm-mem"))

def default_images():
    return {
        "/System/Library/Frameworks/ImageIO.framework/ImageIO",
        "/usr/lib/libAppleEXR.dylib",
        "/System/Library/PrivateFrameworks/AudioToolboxCore.framework/Versions/A/AudioToolboxCore",
        "/System/Library/Frameworks/AudioToolbox.framework/Versions/A/AudioToolbox",
        "/usr/lib/usd/libusd_ms.dylib",
        "/System/Library/Frameworks/ModelIO.framework/Versions/A/ModelIO",
        "/System/Library/PrivateFrameworks/USDKit.framework/Versions/A/USDKit",
        "/System/Library/Frameworks/CoreText.framework/CoreText",
        "/usr/lib/system/libcorecrypto.dylib",
        "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
        "/System/Library/Frameworks/PDFKit.framework/PDFKit",
        "/System/Library/PrivateFrameworks/CorePDF.framework/CorePDF",
        "/System/Library/PrivateFrameworks/AppleJPEG.framework/AppleJPEG",
        "/System/Library/PrivateFrameworks/IMCore.framework/IMCore",
        "/usr/lib/libarchive.2.dylib",
        "/usr/lib/libxml2.2.dylib",
        "/usr/lib/system/libxpc.dylib",
        "/System/Library/Frameworks/WebKit.framework/WebKit",
        "/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
        "/System/Library/PrivateFrameworks/Sharing.framework/Sharing",
        "/System/Library/PrivateFrameworks/Rapport.framework/Rapport",
        "/System/Library/PrivateFrameworks/WirelessProximity.framework/WirelessProximity",
        "/System/Library/PrivateFrameworks/CoreWiFi.framework/CoreWiFi",
        "/System/Library/PrivateFrameworks/WiFiAnalytics.framework/WiFiAnalytics",
        "/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth",
        "/System/Library/PrivateFrameworks/NearbySessions.framework/NearbySessions",
        "/System/Library/PrivateFrameworks/Proximity.framework/Proximity",
    }

def classify(lead, default_imgs):
    tags = set(lead.get("tags") or [])
    meta = lead.get("metadata") or {}
    img = lead.get("target_binary", "")

    if img and img not in default_imgs:
        return "missing-surface", f"target image {img} was not in default variant-diff target set"

    if "codegen-jumptable-benign" in tags or "codegen-watchlist-benign" in tags:
        return None, "already classified as benign codegen; skip"

    if "machine-disasm-refined" in tags:
        if "guard-added" in tags or "sibling-lacks-added-guard" in tags:
            patterns = meta.get("guard_patterns_added", "") or meta.get("missing_guard_patterns", "")
            return "missing-guard-pattern", f"disasm refined guard patterns: {patterns or 'unknown'}"
        if "branch-changed" in tags:
            return "missing-guard-pattern", "branch-changed diff suggests unrecognised guard signature"

    return "coverage-gap", "no machine-disasm refinement on prior cycles; path was not reached"

def main(dry_run=True):
    default_imgs = default_images()
    files = sorted(LEADS_DIR.glob("*.json"))
    stats = {"processed": 0, "fixed": 0, "skipped": 0, "classes": {}}
    for path in files:
        try:
            leads = json.loads(path.read_text())
        except Exception as e:
            print(f"skip {path}: {e}", file=sys.stderr)
            continue
        if not isinstance(leads, list):
            continue
        modified = False
        for lead in leads:
            tags = lead.get("tags") or []
            if "miss-retrospective" not in tags:
                continue
            stats["processed"] += 1
            meta = lead.setdefault("metadata", {})
            if "miss_retrospective_command" not in meta:
                lead_id = lead.get("id", "unknown")
                img = lead.get("target_binary", "")
                sym = lead.get("target_function", "")
                meta["miss_retrospective_class"] = "TBD"
                meta["miss_retrospective_contract"] = "classify the miss and run the miss_retrospective_command before hunting"
                meta["miss_retrospective_command"] = f"./bin/appleworm-mem variant-miss-fix -lead {lead_id} -class <CLASS> -details \"<why missed>\" [-image {img}] [-symbol {sym}] [-keyword <keyword>] [-pattern <pattern>]"
                modified = True

            cls, reason = classify(lead, default_imgs)
            if cls is None:
                stats["skipped"] += 1
                continue
            stats["classes"][cls] = stats["classes"].get(cls, 0) + 1
            if dry_run:
                print(f"[dry-run] {path.name} {lead.get('id')} -> {cls}: {reason}")
                continue
            cmd = [
                MEM, "variant-miss-fix",
                "-lead", lead.get("id", "unknown"),
                "-class", cls,
                "-details", reason,
                "-image", lead.get("target_binary", ""),
                "-symbol", lead.get("target_function", ""),
                "-added-by", "variant-miss-retrofit",
            ]
            if cls == "missing-guard-pattern":
                patterns = (lead.get("metadata") or {}).get("guard_patterns_added", "") or (lead.get("metadata") or {}).get("missing_guard_patterns", "")
                if patterns:
                    cmd.extend(["-pattern", patterns])
            try:
                subprocess.run(cmd, check=True, capture_output=True, text=True)
                stats["fixed"] += 1
            except subprocess.CalledProcessError as e:
                print(f"fix failed for {lead.get('id')}: {e.stderr}", file=sys.stderr)
        if modified and not dry_run:
            path.write_text(json.dumps(leads, indent=2) + "\n")
    print(json.dumps(stats, indent=2))

if __name__ == "__main__":
    dry = "--apply" not in sys.argv
    main(dry_run=dry)
