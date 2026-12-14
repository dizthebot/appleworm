#!/usr/bin/env python3
"""Resolve macOS restore-image identity via AppleDB.

Three directions, one producer:
  (version, build) -> restore IPSW URL          [--build]
  version          -> the build that ships it   [--resolve-build]
  build            -> the version it ships as   [--resolve-version]

Single source of truth for the "which CDN URL serves UniversalMac_<version>_<build>_Restore.ipsw"
question. Before this, the mapping lived inline in scripts/tart-restore-stage.sh and was
reachable only for the HOST build, so every consumer that needed a NON-host build (variant
staging for an Apple-CVE fix window, a historical cve-victim base) had no route at all and
filed a prose maintenance request instead. 29 such requests accumulated under
work/overseer-source-requests/ asserting "nothing on this host maps macOS 26.0.x/26.1 to a
build offline"; that premise is false -- `ipsw download appledb --os macOS --urls --json`
enumerates every published restore image, and the version/build are carried in the filename.

The second direction is what unblocked the typed variant-demand lane. `apple-cves mark
-required-pair-old/-new` stores `<version>/<build>`, but an apple_cve_matrix row knows only the
FIXED VERSION -- it has no build column. With no version->build route on the host, no caller
could complete the typed flag, so the demand table held 1 row against 251 needs-diff/unmapped
macOS rows and the producer had nothing to stage. The prose backlog asserted this was
unresolvable ("nothing on this host maps macOS 26.0.x/26.1 to a build offline"); that premise is
false. AppleDB publishes every restore image, the build is in the filename, and Apple's own CDN
train segment separates seeds from shipping images (`.../2025FallSeed/...` vs
`.../2025FallFCS/...`). Measured against the curated manifest: 26.1->25B78, 26.2->25C56,
26.0->25A354, 15.6->24G84.

Nothing here is hardcoded: the version/build come from the caller (typed CVE demand, sw_vers,
or an operator flag), and the URL/sha256/train come from the AppleDB producer.

Exit codes:
  0  resolved (prints "<url>\t<sha256>"; sha256 may be empty)
  2  usage / manifest error
  3  AppleDB has no matching restore IPSW (another Apple producer may still serve it)
  4  no AppleDB restore IPSW or Apple full installer serves the requested version
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import apple_build_order  # noqa: E402  (path must be set first: dash-named script, not a package)

# Typed exit code for "nothing serves this version" (docstring row 4). Consumers classify on this value,
# never on the stderr wording: scripts/sync_variant_targets_from_advisories.py loads it from here.
EXIT_NO_SERVING_PRODUCER = 4


def load_manifest(path: str) -> list:
    try:
        with open(path) as fh:
            rows = json.load(fh)
    except FileNotFoundError:
        return []
    except Exception as exc:  # malformed manifest must not be silently overwritten
        print(f"appledb-resolve: cannot parse {path}: {exc}", file=sys.stderr)
        raise SystemExit(2)
    return rows if isinstance(rows, list) else []


def manifest_url(rows: list, version: str, build: str) -> tuple[str, str]:
    """Cached (url, version) for a BUILD, preferring a row that also matches `version`.

    The build is the image identity; the version string is not. A caller derives its version
    from whatever names the demand -- an Apple advisory says "macOS 26.3" while the image that
    carries build 25D2140 is "26.3.2" -- so requiring both to match made the manifest cache miss
    on exactly the rows it already held. Return the manifest's own version so the caller reports
    the image's real identity rather than the requested one.
    """
    fallback = ("", "")
    for row in rows:
        if not isinstance(row, dict) or str(row.get("build") or "").strip() != build:
            continue
        url = (row.get("ipsw_url") or "").strip()
        row_version = str(row.get("version") or "").strip()
        if not url:
            continue
        if row_version == version:
            return url, row_version
        if not fallback[0]:
            fallback = (url, row_version)
    return fallback


def normalize_appledb_payload(payload) -> list:
    """Normalize old top-level-list and new schema-versioned AppleDB JSON into link rows."""
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict) or not isinstance(payload.get("releases"), list):
        return []
    rows = []
    for release in payload.get("releases") or []:
        if not isinstance(release, dict):
            continue
        for artifact in release.get("artifacts") or []:
            if not isinstance(artifact, dict):
                continue
            source_type = str(artifact.get("source_type") or "").strip().lower()
            delivery = str(artifact.get("delivery") or "").strip().lower()
            if source_type and source_type != "ipsw":
                continue
            if delivery and delivery != "full":
                continue
            url = str(artifact.get("active_url") or artifact.get("url") or "").strip()
            if not url:
                continue
            rows.append(
                {
                    "version": str(release.get("version") or "").strip(),
                    "build": str(release.get("build") or "").strip(),
                    "hashes": {
                        "sha2-256": str(artifact.get("sha256") or "").strip(),
                        "sha1": str(artifact.get("sha1") or "").strip(),
                    },
                    "links": [{"url": url, "active": True}],
                }
            )
    return rows


def appledb_query(scope: str) -> list:
    """Return AppleDB rows for one scope, or [] when the producer is unavailable."""
    base = ["ipsw", "download", "appledb", "--os", "macOS"]
    channel_flag = {"beta": "--beta", "rc": "--rc"}.get(scope)
    if channel_flag is None:
        channel_flag = "--release"
    base.append(channel_flag)
    base += ["--urls", "--json"]
    arg_sets = [base, base + ["--no-update"]]
    for args in arg_sets:
        try:
            proc = subprocess.run(args, capture_output=True, timeout=300)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode != 0 or not proc.stdout.strip():
            continue
        try:
            rows = normalize_appledb_payload(json.loads(proc.stdout))
        except Exception:
            continue
        if rows:
            return rows
    return []


def softwareupdate_full_installers() -> str:
    """Return Apple's current full-installer catalog bytes, or empty text if unavailable."""
    fixture = os.environ.get("APPLEWORM_SOFTWAREUPDATE_INSTALLERS_FIXTURE", "").strip()
    if fixture:
        # Hermetic/offline seam: a caller that cannot (or must not) shell out to the live tool
        # -- the variant-demand-stage test harness, an airgapped producer -- points this at
        # captured `softwareupdate --list-full-installers` bytes so catalog classification stays
        # deterministic. Absent the var, behaviour is unchanged. Only ever a READ of a local
        # file; it never substitutes a build the real catalog would not serve on-host.
        try:
            with open(fixture) as fh:
                return fh.read()
        except OSError:
            return ""
    try:
        proc = subprocess.run(
            ["/usr/sbin/softwareupdate", "--list-full-installers"],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout if proc.returncode == 0 else ""


FULL_INSTALLER_RE = re.compile(
    r"(?:^|\n).*?Version:\s*([0-9][0-9.]*).*?Build:\s*([0-9A-Za-z]+)(?:,|\s|$)"
)


def full_installer_build(catalog: str, version: str) -> str:
    """Resolve an exact version from softwareupdate's published catalog bytes."""
    for published_version, build in FULL_INSTALLER_RE.findall(catalog or ""):
        if published_version == version:
            return build
    return ""


def match_build(rows: list, build: str, version: str) -> tuple[str, str, str]:
    """Resolve one BUILD to (url, sha256, published_version) from AppleDB rows.

    The build number identifies exactly one published UniversalMac restore image; the version in
    the filename is Apple's own and is derived from the same filename here. Matching on the
    caller's version string as well is what made this resolver unable to name an image it could
    see: `apple-cves variant-demand` carries the ADVISORY version of the fix window, and Apple
    ships rapid-release builds under a longer version string -- demand said 26.3/25D2140 while
    AppleDB publishes UniversalMac_26.3.2_25D2140_Restore.ipsw. That mismatch is not an error to
    refuse; it is the image's real version, and the caller wants it.

    Preference order, so the answer stays deterministic: exact requested version beats a
    different one, and an active link beats an archived one. The build itself is never fuzzy --
    a different build can never satisfy the request.
    """
    best = ("", "", "")
    best_rank = -1
    for row in rows:
        if not isinstance(row, dict):
            continue
        sha = ((row.get("hashes") or {}).get("sha2-256") or "").strip()
        for link in row.get("links") or []:
            if not isinstance(link, dict):
                continue
            url = (link.get("url") or "").strip()
            m = RESTORE_RE.search(url)
            if not m or m.group(2) != build:
                continue
            published_version = m.group(1)
            rank = (2 if published_version == version else 0) + (1 if link.get("active") else 0)
            if rank > best_rank:
                best_rank = rank
                best = (url, sha, published_version)
    return best


def persist(path: str, version: str, build: str, url: str, position: str) -> None:
    rows = load_manifest(path)
    source = (
        "ipsw download appledb --os macOS --urls --json (appledb-resolve-ipsw), %s"
        % datetime.date.today().isoformat()
    )
    # Match on the BUILD alone. A manifest keyed by (version, build) grows a second row every
    # time a caller names the same image under a different version string, and the stale row
    # keeps its empty ipsw_url -- which is how 26.3.2/25D2140 sat unstageable in the manifest
    # while the resolver appended nothing. One build is one image, so one build is one row, and
    # the version recorded is the one AppleDB published.
    for row in rows:
        if isinstance(row, dict) and str(row.get("build") or "").strip() == build:
            row["ipsw_url"] = url
            row["source"] = source
            row["source_type"] = "ipsw"
            if version and row.get("version") != version:
                row["version"] = version
                row["title"] = f"macOS {version} {build}"
            row.pop("note", None)
            row.pop("installassistant_version", None)
            break
    else:
        entry = {
            "title": f"macOS {version} {build}",
            "version": version,
            "build": build,
            "source": source,
            "source_type": "ipsw",
            "ipsw_url": url,
        }
        if position == "sorted":
            rows.insert(manifest_insert_index(rows, build), entry)
        elif position == "prepend":
            rows.insert(0, entry)
        else:
            rows.append(entry)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(rows, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def persist_full_installer(path: str, version: str, build: str, position: str) -> None:
    rows = load_manifest(path)
    source = "softwareupdate --list-full-installers (appledb-resolve-ipsw), %s" % datetime.date.today().isoformat()
    for row in rows:
        if isinstance(row, dict) and str(row.get("build") or "").strip() == build:
            row["version"] = version
            row["title"] = f"macOS {version} {build}"
            row["source"] = source
            row["source_type"] = "full-installer"
            row["installassistant_version"] = version
            row["ipsw_url"] = ""
            row.pop("note", None)
            break
    else:
        entry = {
            "title": f"macOS {version} {build}",
            "version": version,
            "build": build,
            "source": source,
            "source_type": "full-installer",
            "installassistant_version": version,
            "ipsw_url": "",
        }
        if position == "sorted":
            rows.insert(manifest_insert_index(rows, build), entry)
        elif position == "prepend":
            rows.insert(0, entry)
        else:
            rows.append(entry)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(rows, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


# --- version -> build -------------------------------------------------------
# Everything below derives from bytes AppleDB published. No build number, train name, or
# version is hardcoded; only Apple's own filename grammar and CDN train naming are read.

RESTORE_RE = re.compile(r"/UniversalMac_([0-9][0-9.]*)_([0-9A-Za-z]+)_Restore\.ipsw$")
TRAIN_RE = re.compile(r"^https?://[^/]+/([^/]+)/")
# Apple build grammar and ordering live in scripts/apple_build_order.py, the single canonical
# implementation. It knows the rule a per-producer copy kept missing: within one train Apple
# numbers prerelease SEEDS in a reserved 5xxx band, so a seed's sequence is numerically larger
# than the shipping build that follows it (26A5425a precedes 26A428). Ordering by sequence
# alone inverts exactly the seed -> release adjacency a variant diff most wants.
BUILD_RE = apple_build_order.BUILD_RE


def build_sort_key(build: str):
    """Rank candidate builds of one version. See apple_build_order.train_sort_key."""
    return apple_build_order.train_sort_key(build)


def manifest_sort_key(build: str):
    """Total order across trains, newest last. See apple_build_order.manifest_sort_key."""
    return apple_build_order.manifest_sort_key(build)


def manifest_insert_index(rows: list, build: str) -> int:
    """Index that keeps the manifest ordered newest-build-first.

    A positional prepend is wrong whenever the resolved row is NOT the newest build. Measured
    2026-09-05: the advisory sync resolved macOS 26.6.2 (25G83) while the host ran 27.0 betas
    and prepended it above them, so the pair builder in runner/pipeline-metrics.mjs -- which
    pairs adjacent manifest rows -- minted old=26A5425a -> new=25G83. That pair is inverted
    and cross-train: it can never be diffed, it pinned four readiness metrics red, and the
    only action its alerts offered was downloading a multi-GB IPSW to complete it.

    Unparseable rows are skipped as comparison anchors rather than treated as newest, so one
    malformed row cannot force every later insert to the end of the file.
    """
    key = manifest_sort_key(build)
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        other = manifest_sort_key(str(row.get("build", "") or ""))
        if other[0] == 0:
            continue
        if key > other:
            return i
    return len(rows)


def train_of(url: str) -> str:
    m = TRAIN_RE.match(url)
    return m.group(1) if m else ""


def train_rank(train: str, prefer: str) -> int:
    """Rank a CDN train by how well it matches the caller's intent. Higher wins.

    Apple names the shipping train "...FCS" and the prerelease train "...Seed". That is
    published metadata, not an inference about a specific build number.
    """
    seed = "seed" in train.lower()
    fcs = "fcs" in train.lower()
    if prefer == "beta":
        return 2 if seed else (0 if fcs else 1)
    return 2 if fcs else (0 if seed else 1)


def builds_for_version(rows: list, version: str) -> list:
    """Every published restore image for one macOS version, as (build, url, sha, train)."""
    out = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        sha = ((row.get("hashes") or {}).get("sha2-256") or "").strip()
        for link in row.get("links") or []:
            if not isinstance(link, dict):
                continue
            url = (link.get("url") or "").strip()
            m = RESTORE_RE.search(url)
            if not m or m.group(1) != version:
                continue
            out.append((m.group(2), url, sha, train_of(url)))
    return out


def select_build(candidates: list, prefer: str) -> tuple:
    """Pick one (build, url, sha) deterministically: preferred train first, then latest build."""
    if not candidates:
        return ("", "", "")
    best = max(candidates, key=lambda c: (train_rank(c[3], prefer), build_sort_key(c[0])))
    return (best[0], best[1], best[2])


def manifest_builds(rows: list, version: str) -> list:
    """Builds the curated manifest already carries for a version, latest first.

    A manifest hit is authoritative for the loop: it names an input the producer is already
    configured to stage, so it answers the caller's real question without a network query.
    """
    got = [
        (
            str(row.get("build") or "").strip(),
            (row.get("ipsw_url") or "").strip()
            or ("full-installer" if str(row.get("source_type") or "").strip().lower() == "full-installer" else ""),
        )
        for row in rows
        if isinstance(row, dict) and row.get("version") == version and str(row.get("build") or "").strip()
    ]
    got.sort(key=lambda item: build_sort_key(item[0]), reverse=True)
    return got


def resolve_build_mode(args, version: str) -> int:
    """version -> the build that ships it, printed as the typed '<version>/<build>' pair side."""
    if args.manifest:
        cached = manifest_builds(load_manifest(args.manifest), version)
        for cached_build, cached_url in cached:
            if cached_url:
                print(f"{version}/{cached_build}\t{cached_url}\t")
                return 0

    # AppleDB keeps every channel behind its own flag (--release/--beta/--rc); 2026-10-26 host 27.2/26B118 is an rc-channel image, so rc is always the last fallback rung.
    scopes = ("beta", "released", "rc") if args.prefer == "beta" else ("released", "beta", "rc")
    seen = []
    for scope in scopes:
        seen.extend(builds_for_version(appledb_query(scope), version))
        picked, url, sha = select_build(seen, args.prefer)
        if not picked:
            continue
        if args.manifest and not args.no_persist:
            persist(args.manifest, version, picked, url, args.position)
        print(f"{version}/{picked}\t{url}\t{sha}")
        return 0

    catalog_build = full_installer_build(softwareupdate_full_installers(), version)
    if catalog_build:
        # A full installer is not an IPSW, so the manifest row intentionally has an empty
        # ipsw_url and a typed source marker. That keeps the build in the same sorted demand
        # chain while routing it to an InstallAssistant producer instead of pretending AppleDB
        # published a UniversalMac restore image.
        if args.manifest and not args.no_persist:
            persist_full_installer(args.manifest, version, catalog_build, args.position)
        print(f"{version}/{catalog_build}\tfull-installer\t")
        return 0

    print(
        f"appledb-resolve: no AppleDB restore IPSW or Apple full installer serves macOS {version}",
        file=sys.stderr,
    )
    return EXIT_NO_SERVING_PRODUCER


def resolve_version_mode(args, build: str) -> int:
    """build -> the version it ships as, printed as the typed '<version>/<build>' pair side.

    A build identifies exactly one published UniversalMac restore image and Apple's own version
    is carried in the image filename, so no caller-supplied version is needed. This is the route
    for typed demand that names only an exact build (lab-base-absent): the consumer that must
    stage a guest needs the marketing version the restore train is keyed on.
    """
    if args.manifest:
        for row in load_manifest(args.manifest):
            if (
                isinstance(row, dict)
                and str(row.get("build", "")).strip().lower() == build.lower()
                and str(row.get("version", "")).strip()
            ):
                print(f"{str(row['version']).strip()}/{row['build']}\t{row.get('ipsw_url', '') or ''}\t")
                return 0
    scopes = ("beta", "released", "rc") if args.prefer == "beta" else ("released", "beta", "rc")
    for scope in scopes:
        url, sha, published_version = match_build(appledb_query(scope), build, "")
        if not url or not published_version:
            continue
        if args.manifest and not args.no_persist:
            persist(args.manifest, published_version, build, url, args.position)
        print(f"{published_version}/{build}\t{url}\t{sha}")
        return 0
    print(
        f"appledb-resolve: AppleDB publishes no macOS restore image for build {build}",
        file=sys.stderr,
    )
    return 3


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="")
    ap.add_argument(
        "--resolve-version",
        action="store_true",
        help=(
            "derive the version --build ships as from AppleDB and print "
            "'<version>/<build>\\t<url>\\t<sha256>'; --version is not needed"
        ),
    )
    ap.add_argument(
        "--build",
        default="",
        help="the build to resolve a URL for; omit it and pass --resolve-build to derive it",
    )
    ap.add_argument(
        "--resolve-build",
        action="store_true",
        help=(
            "derive the build that ships --version from AppleDB and print "
            "'<version>/<build>\\t<url>\\t<sha256>', ready to paste into "
            "'apple-cves mark -required-pair-old/-new'"
        ),
    )
    ap.add_argument("--manifest", default="")
    ap.add_argument(
        "--position",
        choices=("append", "prepend", "sorted"),
        default="append",
        help=(
            "where a NEW manifest row lands; existing rows are updated in place. "
            "'sorted' derives the position from the build (newest first) and is the only "
            "value safe for a manifest whose consumers pair adjacent rows"
        ),
    )
    ap.add_argument(
        "--prefer",
        choices=("released", "beta"),
        default="released",
        help=(
            "which AppleDB scope to query first; a caller resolving a prerelease build "
            "(e.g. the live host on a seed) skips a pointless released query with --prefer beta"
        ),
    )
    ap.add_argument("--no-persist", action="store_true", help="resolve and print only")
    args = ap.parse_args()

    version = args.version.strip()
    build = args.build.strip()
    if args.resolve_version:
        if version or args.resolve_build or not build:
            print("appledb-resolve: --resolve-version takes --build only", file=sys.stderr)
            return 2
        return resolve_version_mode(args, build)
    if not version:
        print("appledb-resolve: --version must be non-empty", file=sys.stderr)
        return 2
    if args.resolve_build and build:
        print(
            "appledb-resolve: pass either --build (resolve its URL) or --resolve-build "
            "(derive the build), not both",
            file=sys.stderr,
        )
        return 2
    if not args.resolve_build and not build:
        print(
            "appledb-resolve: --build is required unless --resolve-build is passed",
            file=sys.stderr,
        )
        return 2

    if args.resolve_build:
        return resolve_build_mode(args, version)

    # A manifest row that already carries a URL is authoritative: never spend a network
    # query, and never rewrite curated provenance, just to re-derive what is already known.
    if args.manifest:
        cached, cached_version = manifest_url(load_manifest(args.manifest), version, build)
        if cached:
            if cached_version and cached_version != version:
                print(
                    f"appledb-resolve: build {build} ships as macOS {cached_version}, "
                    f"not {version} (manifest)",
                    file=sys.stderr,
                )
            print(f"{cached}\t")
            return 0

    # AppleDB keeps every channel behind its own flag (--release/--beta/--rc); 2026-10-26 host 27.2/26B118 is an rc-channel image, so rc is always the last fallback rung.
    scopes = ("beta", "released", "rc") if args.prefer == "beta" else ("released", "beta", "rc")
    for scope in scopes:
        url, sha, published_version = match_build(appledb_query(scope), build, version)
        if not url:
            continue
        if published_version and published_version != version:
            print(
                f"appledb-resolve: build {build} ships as macOS {published_version}, "
                f"not {version} (AppleDB)",
                file=sys.stderr,
            )
        if args.manifest and not args.no_persist:
            persist(args.manifest, published_version or version, build, url, args.position)
        print(f"{url}\t{sha}")
        return 0

    print(
        f"appledb-resolve: AppleDB publishes no macOS restore image for build {build} "
        f"(requested as {version})",
        file=sys.stderr,
    )
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
