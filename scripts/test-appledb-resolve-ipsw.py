#!/usr/bin/env python3
"""Adversarial tests for scripts/appledb-resolve-ipsw.py.

The producer is stubbed, so nothing here touches the network. Each GREEN case is paired with the
opposite-edge case that must still behave, plus a must-still-fail case: a resolver that answers
when AppleDB published nothing would silently feed a wrong multi-GB build into the staging
manifest, which is worse than refusing.
"""

import importlib.util
import io
import json
import os
import sys
import tempfile
import contextlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "appledb_resolve_ipsw", os.path.join(ROOT, "scripts", "appledb-resolve-ipsw.py")
)
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

FAILED = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ok   {name}")
    else:
        print(f"  FAIL {name} {detail}")
        FAILED.append(name)


def link(url):
    return {"url": url, "active": True}


def row(*urls, sha=""):
    return {"hashes": {"sha2-256": sha}, "links": [link(u) for u in urls]}


# Shape copied from a real `ipsw download appledb --os macOS --urls --json` response: seeds and
# the shipping image live in different CDN trains under the same version.
FIXTURE = [
    row("https://updates.cdn-apple.com/2025FallSeed/x/y/UniversalMac_26.1_25B5042k_Restore.ipsw"),
    row("https://updates.cdn-apple.com/2025FallSeed/x/y/UniversalMac_26.1_25B5072a_Restore.ipsw"),
    row("https://updates.cdn-apple.com/2025FallFCS/x/y/UniversalMac_26.1_25B77_Restore.ipsw"),
    row("https://updates.cdn-apple.com/2025FallFCS/x/y/UniversalMac_26.1_25B78_Restore.ipsw", sha="abc"),
    row("https://updates.cdn-apple.com/2025FallFCS/x/y/UniversalMac_26.2_25C56_Restore.ipsw"),
]

ENVELOPE_FIXTURE = {
    "schema_version": 1,
    "releases": [
        {
            "os": "macOS",
            "version": "27.0.1",
            "build": "26A434",
            "channel": "release",
            "artifacts": [
                {
                    "source_type": "ipsw",
                    "delivery": "full",
                    "active_url": "https://updates.cdn-apple.com/2026FallFCS/x/UniversalMac_27.0.1_26A434_Restore.ipsw",
                    "sha256": "sha434",
                },
                {
                    "source_type": "ota",
                    "delivery": "delta",
                    "active_url": "https://updates.cdn-apple.com/ignored/ota.zip",
                },
            ],
        }
    ],
}


def run(argv, rows=FIXTURE, installers=""):
    calls = []

    def fake_query(scope):
        calls.append(scope)
        return rows

    def fake_installers():
        calls.append("softwareupdate")
        return installers

    real = mod.appledb_query
    real_installers = getattr(mod, "softwareupdate_full_installers", None)
    mod.appledb_query = fake_query
    mod.softwareupdate_full_installers = fake_installers
    out, err = io.StringIO(), io.StringIO()
    argv_real = sys.argv
    sys.argv = ["appledb-resolve-ipsw.py"] + argv
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = mod.main()
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else 2
    finally:
        mod.appledb_query = real
        if real_installers is None:
            delattr(mod, "softwareupdate_full_installers")
        else:
            mod.softwareupdate_full_installers = real_installers
        sys.argv = argv_real
    return rc, out.getvalue().strip(), err.getvalue().strip(), calls


print("scripts/test-appledb-resolve-ipsw.py")

# 0 GREEN: newer ipsw emits a schema-versioned envelope, not the historical top-level list.
normalized = mod.normalize_appledb_payload(ENVELOPE_FIXTURE)
url, sha, published = mod.match_build(normalized, "26A434", "27.0.1")
check("schema-versioned AppleDB envelope normalizes to UniversalMac link rows",
      url.endswith("UniversalMac_27.0.1_26A434_Restore.ipsw") and sha == "sha434" and published == "27.0.1",
      f"url={url!r} sha={sha!r} published={published!r}")
check("envelope normalization ignores non-full-IPSW artifacts",
      len(normalized) == 1, f"rows={normalized!r}")

# 1 GREEN: version alone resolves the SHIPPING build, not the highest-numbered seed.
rc, out, err, _ = run(["--version", "26.1", "--resolve-build", "--no-persist"])
check("resolve-build picks the FCS build over later-numbered seeds",
      rc == 0 and out.split("\t")[0] == "26.1/25B78", f"rc={rc} out={out!r} err={err!r}")
check("resolve-build emits the typed '<version>/<build>' pair side",
      out.startswith("26.1/25B78\thttps://"), f"out={out!r}")
check("resolve-build carries the AppleDB sha256 through", out.endswith("\tabc"), f"out={out!r}")

# 2 OPPOSITE EDGE: the neighbouring valid intent must still work and must NOT return the FCS build.
rc, out, err, _ = run(["--version", "26.1", "--resolve-build", "--prefer", "beta", "--no-persist"])
check("--prefer beta still selects a seed build",
      rc == 0 and out.split("\t")[0] == "26.1/25B5072a", f"rc={rc} out={out!r}")

# 3 MUST STILL FAIL: a version absent from every producer must refuse, not guess.
rc, out, err, _ = run(["--version", "13.7.9", "--resolve-build", "--no-persist"])
check("version absent from every producer exits 4", rc == 4, f"rc={rc}")
check("unpublished version prints nothing on stdout", out == "", f"out={out!r}")

# 4 MUST STILL FAIL: an empty producer (ipsw missing/offline) must refuse, not guess.
rc, out, err, _ = run(["--version", "26.1", "--resolve-build", "--no-persist"], rows=[])
check("unavailable producers exit 4 with no stdout", rc == 4 and out == "", f"rc={rc} out={out!r}")

# 4a REGRESSION: AppleDB omits security-only trains that Apple's full-installer catalog serves.
# This is an index gap, not producer absence, and the catalog bytes are the build authority.
CATALOG = """Finding available software
* Title: macOS Tahoe 26.7, Version: 26.7, Size: 17002879KiB, Build: 25G229, Deferred: NO
* Title: macOS Sequoia 15.8, Version: 15.8, Size: 15383947KiB, Build: 24H23, Deferred: NO
"""
rc, out, err, calls = run(
    ["--version", "26.7", "--resolve-build", "--no-persist"], rows=[], installers=CATALOG
)
check("catalog-served version resolves without a false producer-absent code",
      rc == 0 and out.startswith("26.7/25G229\tfull-installer"),
      f"rc={rc} out={out!r} err={err!r}")
check("catalog fallback runs only after every AppleDB channel misses",
      calls == ["released", "beta", "rc", "softwareupdate"], f"calls={calls}")

# 4b OPPOSITE EDGE: a neighbouring catalog entry must never satisfy the requested version.
rc, out, err, _ = run(
    ["--version", "26.7.1", "--resolve-build", "--no-persist"], rows=[], installers=CATALOG
)
check("catalog fallback matches the exact version rather than a prefix",
      rc == 4 and out == "", f"rc={rc} out={out!r} err={err!r}")

# 5 CONTRACT: the two directions are mutually exclusive, and neither may be omitted.
rc, out, err, _ = run(["--version", "26.1", "--build", "25B78", "--resolve-build", "--no-persist"])
check("--build with --resolve-build is a usage error", rc == 2, f"rc={rc}")
rc, out, err, _ = run(["--version", "26.1", "--no-persist"])
check("neither --build nor --resolve-build is a usage error", rc == 2, f"rc={rc}")

# 6 REGRESSION: the pre-existing (version, build) -> URL direction is unchanged.
rc, out, err, _ = run(["--version", "26.1", "--build", "25B78", "--no-persist"])
check("build mode still resolves its URL",
      rc == 0 and out.startswith("https://") and "25B78" in out, f"rc={rc} out={out!r}")
rc, out, err, _ = run(["--version", "26.1", "--build", "25B99", "--no-persist"])
check("build mode still refuses an unpublished build", rc == 3, f"rc={rc}")

# 7 REGRESSION: a manifest row that already answers the question spends no network query.
with tempfile.TemporaryDirectory() as tmp:
    man = os.path.join(tmp, "targets.json")
    with open(man, "w") as fh:
        json.dump([{"version": "26.1", "build": "25B78", "ipsw_url": "https://cached/x.ipsw"}], fh)
    rc, out, err, calls = run(["--version", "26.1", "--resolve-build", "--manifest", man])
    check("manifest cache answers resolve-build without querying AppleDB",
          rc == 0 and out.split("\t")[0] == "26.1/25B78" and calls == [], f"rc={rc} out={out!r} calls={calls}")

# 8 GREEN: resolve-build persists a NEW manifest row so the producer can stage it.
with tempfile.TemporaryDirectory() as tmp:
    man = os.path.join(tmp, "targets.json")
    with open(man, "w") as fh:
        json.dump([], fh)
    rc, out, err, _ = run(["--version", "26.2", "--resolve-build", "--manifest", man])
    rows_after = json.load(open(man))
    check("resolve-build persists the derived row into the manifest",
          rc == 0 and [(r["version"], r["build"]) for r in rows_after] == [("26.2", "25C56")],
          f"rc={rc} rows={rows_after}")

# 9 GREEN (regression, measured 2026-09-10): the caller's version string is a PREFERENCE, not
# part of the image identity. `apple-cves variant-demand` carries the advisory version of the
# fix window (26.3) while AppleDB publishes the build under its rapid-release version
# (UniversalMac_26.3.2_25D2140_Restore.ipsw). Requiring both to match refused an image the
# producer could see, and kept 40 CVE variant rows blocked on "producer-absent" for weeks.
RAPID_FIXTURE = FIXTURE + [
    row("https://updates.cdn-apple.com/2026WinterFCS/x/y/UniversalMac_26.3.2_25D2140_Restore.ipsw", sha="d40"),
]
rc, out, err, _ = run(["--version", "26.3", "--build", "25D2140", "--no-persist"], rows=RAPID_FIXTURE)
check("build mode resolves a build whose published version differs from the requested one",
      rc == 0 and out.startswith("https://") and "26.3.2_25D2140" in out, f"rc={rc} out={out!r}")
check("the version correction is reported on stderr, not silently swallowed",
      "26.3.2" in err and "25D2140" in err, f"err={err!r}")

# 9a MUST STILL FAIL: relaxing the VERSION must not relax the BUILD. A neighbouring build is a
# different multi-GB image and can never satisfy the request.
rc, out, err, _ = run(["--version", "26.3", "--build", "25D2141", "--no-persist"], rows=RAPID_FIXTURE)
check("a build AppleDB never published still exits 3 with no stdout",
      rc == 3 and out == "", f"rc={rc} out={out!r}")

# 9b OPPOSITE EDGE: when the same build is published under both the requested version and
# another one, the exact version still wins, and an active link still beats an archived one.
AMBIGUOUS = [
    {"hashes": {"sha2-256": "other"}, "links": [{"url": "https://cdn/x/UniversalMac_26.4.1_25X9_Restore.ipsw", "active": True}]},
    {"hashes": {"sha2-256": "exact"}, "links": [{"url": "https://cdn/y/UniversalMac_26.4_25X9_Restore.ipsw", "active": True}]},
]
rc, out, err, _ = run(["--version", "26.4", "--build", "25X9", "--no-persist"], rows=AMBIGUOUS)
check("an exact version match outranks a different published version",
      rc == 0 and "UniversalMac_26.4_25X9" in out and out.endswith("\texact"), f"rc={rc} out={out!r}")
ARCHIVED = [
    {"hashes": {"sha2-256": "dead"}, "links": [{"url": "https://cdn/a/UniversalMac_26.4_25X9_Restore.ipsw", "active": False}]},
    {"hashes": {"sha2-256": "live"}, "links": [{"url": "https://cdn/b/UniversalMac_26.4_25X9_Restore.ipsw", "active": True}]},
]
rc, out, err, _ = run(["--version", "26.4", "--build", "25X9", "--no-persist"], rows=ARCHIVED)
check("an active link still outranks an archived one", rc == 0 and out.endswith("\tlive"), f"rc={rc} out={out!r}")
rc, out, err, _ = run(["--version", "26.4", "--build", "25X9", "--no-persist"],
                      rows=[ARCHIVED[0]])
check("an archived-only link still resolves rather than refusing", rc == 0 and out.endswith("\tdead"), f"rc={rc} out={out!r}")

# 9c GREEN: one build is one manifest row. The stale version-mismatched row is FILLED in place
# (it held an empty ipsw_url, which is exactly why nothing staged it), never duplicated.
with tempfile.TemporaryDirectory() as tmp:
    man = os.path.join(tmp, "targets.json")
    with open(man, "w") as fh:
        json.dump([{"title": "macOS Tahoe", "version": "26.3.2", "build": "25D2140",
                    "source": "curated", "ipsw_url": "", "note": "predecessor"}], fh)
    rc, out, err, _ = run(["--version", "26.3", "--build", "25D2140", "--manifest", man], rows=RAPID_FIXTURE)
    rows_after = json.load(open(man))
    check("the version-mismatched manifest row is filled in place, not duplicated",
          rc == 0 and len(rows_after) == 1 and rows_after[0]["build"] == "25D2140"
          and rows_after[0]["version"] == "26.3.2"
          and "26.3.2_25D2140" in rows_after[0]["ipsw_url"]
          and "note" not in rows_after[0],
          f"rc={rc} rows={rows_after}")

# 9d GREEN: a manifest row that answers under a DIFFERENT version string is still a cache hit,
# so the producer never re-queries the network for an image it already named.
with tempfile.TemporaryDirectory() as tmp:
    man = os.path.join(tmp, "targets.json")
    with open(man, "w") as fh:
        json.dump([{"version": "26.3.2", "build": "25D2140", "ipsw_url": "https://cached/rapid.ipsw"}], fh)
    rc, out, err, calls = run(["--version", "26.3", "--build", "25D2140", "--manifest", man])
    check("manifest cache hits on the build even when the version string differs",
          rc == 0 and out.startswith("https://cached/") and calls == [], f"rc={rc} out={out!r} calls={calls}")

# 9e MUST STILL FAIL: a manifest row for a DIFFERENT build must never answer the query, and a
# row with no URL is not an answer.
with tempfile.TemporaryDirectory() as tmp:
    man = os.path.join(tmp, "targets.json")
    with open(man, "w") as fh:
        json.dump([{"version": "26.3", "build": "25D125", "ipsw_url": "https://cached/wrong.ipsw"},
                   {"version": "26.9", "build": "25Z1", "ipsw_url": ""}], fh)
    rc, out, err, calls = run(["--version", "26.9", "--build", "25Z1", "--manifest", man], rows=[])
    check("a urlless manifest row is not a cache answer and the wrong build never leaks in",
          rc == 3 and out == "" and calls != [], f"rc={rc} out={out!r} calls={calls}")

# 10 UNIT: ordering is parsed, not lexical, and the TRAIN — not the sequence number — is what
# separates a seed from a shipping build. A seed's sequence is deliberately larger (25B5042k >
# 25B78), so ranking on the number alone would always pick the seed; test 1 is the guard that
# train_rank outranks it.
check("build_sort_key orders later sequences after earlier ones in the same train",
      mod.build_sort_key("25B78") > mod.build_sort_key("25B77"))
check("build_sort_key is parsed, not lexical (string order would put sequence 9 last)",
      mod.build_sort_key("25B9") < mod.build_sort_key("25B78") and "25B9" > "25B78")
check("train_rank prefers the shipping train by default and the seed train on --prefer beta",
      mod.train_rank("2025FallFCS", "released") > mod.train_rank("2025FallSeed", "released")
      and mod.train_rank("2025FallSeed", "beta") > mod.train_rank("2025FallFCS", "beta"))
check("build_sort_key orders a malformed build last",
      mod.build_sort_key("garbage") < mod.build_sort_key("25B77"))


# 8 REGRESSION (2026-10-26 host 27.2/26B118): AppleDB publishes RC-channel restores
# under their own --rc flag; the resolver only queried released/beta, so the live
# host build was "published nowhere" and every downstream IPSW rung aborted.
RC_ROW = row("https://updates.cdn-apple.com/2026FallFCS/12a80ce1-2aac-4d92-8880-c307f01e39b5/UniversalMac_27.2_26B118_Restore.ipsw", sha="7e032d3fa3129876")
REL_ROW = row("https://updates.cdn-apple.com/2026FallFCS/c9671975-52db-4fb5-9af2-00217169ba8d/UniversalMac_27.2_26B123_Restore.ipsw", sha="6613b34e8589db22")


def run_scoped(argv, by_scope):
    """run() whose stubbed producer is SCOPE-AWARE like the real flag contract."""
    calls = []

    def fake_query(scope):
        calls.append(scope)
        return list(by_scope.get(scope, []))

    real = mod.appledb_query
    real_installers = getattr(mod, "softwareupdate_full_installers", None)
    mod.appledb_query = fake_query
    mod.softwareupdate_full_installers = lambda: ""
    out, err = io.StringIO(), io.StringIO()
    argv_real = sys.argv
    sys.argv = ["appledb-resolve-ipsw.py"] + argv
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = mod.main()
            except SystemExit as exc:
                rc = exc.code if isinstance(exc.code, int) else 2
    finally:
        mod.appledb_query = real
        if real_installers is None:
            delattr(mod, "softwareupdate_full_installers")
        else:
            mod.softwareupdate_full_installers = real_installers
        sys.argv = argv_real
    return rc, out.getvalue().strip(), err.getvalue().strip(), calls


rc, out, err, calls = run_scoped(["--version", "27.2", "--build", "26B118", "--no-persist"],
                                 {"released": [REL_ROW], "beta": [], "rc": [RC_ROW]})
check("rc-channel build resolves when only the rc channel serves it",
      rc == 0 and "26B118_Restore.ipsw" in out and out.endswith("\t7e032d3fa3129876"),
      f"rc={rc} out={out!r} err={err!r} calls={calls}")
check("rc channel is queried only after released and beta miss",
      calls[-3:] == ["released", "beta", "rc"], f"calls={calls}")
rc, out, err, calls = run_scoped(["--version", "26.1", "--build", "25B78", "--no-persist"],
                                 {"released": FIXTURE, "beta": [], "rc": [RC_ROW]})
check("an answer found in the released scope never spends the rc query",
      rc == 0 and "25B78_Restore.ipsw" in out and calls == ["released"],
      f"rc={rc} out={out!r} calls={calls}")
rc, out, err, calls = run_scoped(["--version", "13.7.9", "--build", "25A1", "--no-persist"],
                                 {"released": [], "beta": [], "rc": []})
check("build published on no channel still refuses without an rc answer",
      rc == 3 and out == "", f"rc={rc} out={out!r} calls={calls}")

# R1 build alone resolves the version Apple published it under (typed lab-base demand names only a build).
rc, out, err, _ = run(["--build", "25B78", "--resolve-version", "--no-persist"])
check("resolve-version derives the published version from the build alone",
      rc == 0 and out.startswith("26.1/25B78\thttps://"), f"rc={rc} out={out!r} err={err!r}")
rc, out, err, _ = run(["--build", "99Z999", "--resolve-version", "--no-persist"])
check("resolve-version refuses a build AppleDB never published",
      rc == 3 and out == "", f"rc={rc} out={out!r}")
rc, out, err, _ = run(["--version", "26.1", "--build", "25B78", "--resolve-version", "--no-persist"])
check("resolve-version rejects a caller-supplied version", rc == 2, f"rc={rc} out={out!r}")

print(f"{'FAIL' if FAILED else 'PASS'} scripts/test-appledb-resolve-ipsw.py ({len(FAILED)} failure(s))")
sys.exit(1 if FAILED else 0)
