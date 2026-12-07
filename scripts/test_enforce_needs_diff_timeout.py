#!/usr/bin/env python3
import datetime
import importlib.util
import json
from pathlib import Path
from unittest.mock import patch


def load_enforcer():
    path = Path(__file__).with_name("enforce_needs_diff_timeout.py")
    spec = importlib.util.spec_from_file_location("needs_diff_enforcer_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_load_needs_diff_cues_uses_include_closed_raw_status_view(tmp_path):
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)

    calls = []

    def fake_sh(cmd, timeout=30):
        calls.append((cmd, timeout))
        return json.dumps([{"id": "closed-needs-diff"}]), "", 0

    with patch.object(mod, "sh", side_effect=fake_sh):
        cues = mod.load_needs_diff_cues()

    assert cues == [{"id": "closed-needs-diff"}]
    assert calls == [("%s research-intel leads -status needs-diff -n 0 -json -include-closed" % mem, 60)]


def _fake_matrix(mod, rows_by_status):
    """sh() stub that answers research-intel with [] and apple-cves from rows_by_status."""
    calls = []

    def fake_sh(cmd, timeout=30):
        calls.append(cmd)
        if "research-intel leads" in cmd:
            return "[]", "", 0
        for status, rows in rows_by_status.items():
            if "apple-cves matrix -status %s " % status in cmd:
                return json.dumps(rows), "", 0
        return "[]", "", 0

    return fake_sh, calls


def _row(lead, priority, updated_at, status="deferred", cvss=9.8, blocker=""):
    return {
        "lead_key": lead,
        "cve_id": "CVE-TEST-" + lead,
        "component": "HFS",
        "status": status,
        "status_substatus": "blocked",
        "diff_blocker_code": blocker,
        "target_images": ["com.apple.filesystems.hfs.kext"],
        "priority": priority,
        "cvss_score": cvss,
        "updated_at": updated_at,
    }


def test_enforce_reports_stale_high_signal_apple_cve_rows(tmp_path):
    """RED before the fix: the enforcer only read research-intel, so a priority-145
    apple-cves row parked 18 days was invisible and self_audit printed OK forever."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)

    stale = datetime.date.today() - datetime.timedelta(days=18)
    fake_sh, calls = _fake_matrix(mod, {
        "needs-diff": [_row("apple-cve-cve-2026-43710-macos-15-7-8-hfs", 145, stale.isoformat(), status="needs-diff")],
        "deferred": [],
    })

    with patch.object(mod, "sh", side_effect=fake_sh):
        report = mod.enforce()

    assert report["errors"] == []
    stalled = report["apple_cves_stalled"]
    assert [r["lead"] for r in stalled] == ["apple-cve-cve-2026-43710-macos-15-7-8-hfs"]
    assert stalled[0]["priority"] == 145
    assert stalled[0]["age_days"] >= 17
    assert report["apple_cves_scanned"] == 1
    assert report["apple_cves_stall_statuses"] == ["needs-diff", "deferred"]
    # Unbounded by construction: a paged window would report a count it never measured.
    assert any("apple-cves matrix -status needs-diff -n 0 -json" in c for c in calls)
    # Per-source summaries: apple-cves prose must NOT leak into the research-intel line,
    # or self_audit's research-intel finding inherits another ledger's status.
    assert "apple-cves" not in mod.summarize(report)
    assert "1 high-signal row(s) stale past 7d" in mod.summarize_apple_cves(report)
    assert "top=apple-cve-cve-2026-43710-macos-15-7-8-hfs" in mod.summarize_apple_cves(report)


def test_enforce_promotes_stale_high_signal_apple_cve_rows_to_typed_queue(tmp_path):
    """A stale high-signal Apple-CVE row must be acted on, not merely reported
    forever.  Queuing preserves needs-diff (no proof is invented) while making
    the row explicitly schedulable by the variant lane."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)

    stale = (datetime.date.today() - datetime.timedelta(days=18)).isoformat()
    row = _row("apple-cve-hot", 145, stale, status="needs-diff")
    marks = []
    matrix_reads = 0

    def fake_sh(cmd, timeout=30):
        nonlocal matrix_reads
        if "research-intel leads" in cmd:
            return "[]", "", 0
        if "apple-cves matrix -status needs-diff" in cmd:
            matrix_reads += 1
            return json.dumps([row] if matrix_reads == 1 else []), "", 0
        if "apple-cves mark" in cmd:
            marks.append(cmd)
            return "marked 1 apple-cves row(s)", "", 0
        return "[]", "", 0

    with patch.object(mod, "sh", side_effect=fake_sh):
        report = mod.enforce()

    assert report["errors"] == []
    assert [r["lead"] for r in report["apple_cves_promoted"]] == ["apple-cve-hot"]
    assert report["apple_cves_stalled"] == []
    assert len(marks) == 1
    assert "-lead apple-cve-hot -status needs-diff" in marks[0]
    assert "-status-substatus queued-diff" in marks[0]
    assert "-blocker none" in marks[0]
    assert "-target-images com.apple.filesystems.hfs.kext" in marks[0]
    assert "target_image=com.apple.filesystems.hfs.kext" in marks[0]


def test_enforce_refuses_to_queue_apple_cve_without_concrete_carrier(tmp_path):
    """An unmapped stale row must enter mapping work, never a diff lease."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)
    row = _row("apple-cve-unmapped", 145, "2026-01-01", status="needs-diff")
    row["target_images"] = []
    marks = []

    def fake_sh(cmd, timeout=30):
        marks.append(cmd)
        return "marked 1 apple-cves row(s)", "", 0

    with patch.object(mod, "sh", side_effect=fake_sh):
        ok, detail = mod.mark_apple_cve_queued(row)

    assert ok is True
    assert len(marks) == 1
    assert "-status unmapped" in marks[0]
    assert "-status needs-diff" not in marks[0]
    assert "-target-images" not in marks[0]


def test_enforce_filters_app_wrappers_from_structured_target_images(tmp_path):
    """The live Safari rows include a producer app path before the concrete
    framework images. Passing the whole list makes the Go mark validator reject
    the row; the enforcer must forward only diffable Apple images."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)
    row = _row("apple-cve-safari", 145, "2026-01-01", status="needs-diff")
    row["target_images"] = [
        "/Applications/Safari.app/Contents/MacOS/Safari",
        "/System/Library/Frameworks/WebKit.framework/WebKit",
        "/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
    ]
    marks = []

    def fake_sh(cmd, timeout=30):
        marks.append(cmd)
        return "marked 1 apple-cves row(s)", "", 0

    with patch.object(mod, "sh", side_effect=fake_sh):
        ok, detail = mod.mark_apple_cve_queued(row)

    assert ok is True
    assert detail == "marked 1 apple-cves row(s)"
    assert "-target-images " in marks[0]
    assert "/Applications/Safari.app/Contents/MacOS/Safari" not in marks[0]
    assert "/System/Library/Frameworks/WebKit.framework/WebKit" in marks[0]
    assert "/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore" in marks[0]


def test_enforce_does_not_report_deferred_typed_blockers_as_needs_diff_rot(tmp_path):
    """A row already downgraded to a typed deferred blocker has left the active
    needs-diff lane. Reporting it as needs-diff rot makes self-audit permanently
    warn even after the prescribed re-queue/downgrade action was completed."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)

    stale = datetime.date.today() - datetime.timedelta(days=30)
    fake_sh, calls = _fake_matrix(mod, {
        "needs-diff": [],
        "deferred": [_row("apple-cve-cve-2026-64695-macos-14-8-8-apfs", 145, stale.isoformat(),
                           blocker="missing-input/cache")],
    })

    with patch.object(mod, "sh", side_effect=fake_sh):
        report = mod.enforce()

    assert report["errors"] == []
    assert report["apple_cves_stalled"] == []
    assert report["apple_cves_scanned"] == 1
    assert report["apple_cves_stall_statuses"] == ["needs-diff", "deferred"]
    assert any("apple-cves matrix -status deferred" in c for c in calls)


def test_enforce_reports_deferred_rows_with_no_recorded_blocker_as_needs_diff_rot(tmp_path):
    """A 'deferred' row with NO typed blocker code ever recorded is unexplained, not
    legitimately parked. Equating a blank blocker with a real one (e.g.
    'missing-input/cache') hides it from the timeout mechanism forever -- this is
    exactly how two App Management / Sandbox CVE rows sat at last_diffed=0 with no
    enforcement. At high signal (priority >= HIGH_SIGNAL_THRESHOLD) it must be
    treated like a stale needs-diff row and reported/promoted the same way."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)

    stale = (datetime.date.today() - datetime.timedelta(days=30)).isoformat()
    fake_sh, _ = _fake_matrix(mod, {
        "needs-diff": [],
        "deferred": [_row("apple-cve-unexplained-high", 145, stale)],  # blocker="" (default)
    })

    with patch.object(mod, "sh", side_effect=fake_sh):
        report = mod.enforce()

    assert report["errors"] == []
    assert [row["lead"] for row in report["apple_cves_stalled"]] == ["apple-cve-unexplained-high"]


def test_enforce_surfaces_low_signal_unexplained_deferred_rows_for_visibility(tmp_path):
    """Below the high-signal bar, an unexplained deferred row must still surface
    somewhere self-audit can see -- not auto-promoted (priority alone does not
    justify queueing it), but never silently invisible either."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)

    stale = (datetime.date.today() - datetime.timedelta(days=30)).isoformat()
    fake_sh, _ = _fake_matrix(mod, {
        "needs-diff": [],
        "deferred": [_row("apple-cve-unexplained-low", 60, stale)],  # blocker="" (default)
    })

    with patch.object(mod, "sh", side_effect=fake_sh):
        report = mod.enforce()

    assert report["apple_cves_stalled"] == []
    assert [row["lead"] for row in report["apple_cves_unexplained"]] == ["apple-cve-unexplained-low"]


def test_enforce_readmits_only_stale_upstream_embargoed_rows(tmp_path):
    """A public-source embargo is self-clearing and must receive a bounded re-probe;
    neighbouring deferred input blockers remain parked."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)

    stale = (datetime.date.today() - datetime.timedelta(days=30)).isoformat()
    embargoed = _row("apple-cve-embargoed", 145, stale, blocker="upstream-embargoed")
    missing = _row("apple-cve-missing", 145, stale, blocker="missing-input")
    fake_sh, _ = _fake_matrix(mod, {"needs-diff": [], "deferred": [embargoed, missing]})

    with patch.object(mod, "sh", side_effect=fake_sh):
        stalled, scanned, unexplained = mod.load_apple_cve_stalled_rows(
            int(datetime.datetime.now().timestamp()), 7 * 86400)

    assert scanned == 2
    assert [row["lead"] for row in stalled] == ["apple-cve-embargoed"]
    assert unexplained == []


def test_enforce_leaves_fresh_and_low_signal_apple_cve_rows_alone(tmp_path):
    """Opposite edge: neighbouring valid rows must NOT be flagged, or the new finding
    becomes a permanent WARN that the loop learns to ignore."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)

    fresh = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
    stale = (datetime.date.today() - datetime.timedelta(days=30)).isoformat()
    fake_sh, _ = _fake_matrix(mod, {
        "needs-diff": [_row("fresh-high-signal", 145, fresh, status="needs-diff")],
        "deferred": [_row("stale-low-signal", 40, stale)],
    })

    with patch.object(mod, "sh", side_effect=fake_sh):
        report = mod.enforce()

    assert report["errors"] == []
    assert report["apple_cves_stalled"] == []
    assert report["apple_cves_scanned"] == 2
    assert "stale high-signal" not in mod.summarize(report)
    assert "0 high-signal row(s) stale" in mod.summarize_apple_cves(report)


def test_enforce_preserves_research_intel_promotion_behaviour(tmp_path):
    """Neighbouring valid behaviour: the original research-intel promote/defer path is
    unchanged by the new ledger source."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)

    stale = (datetime.date.today() - datetime.timedelta(days=30)).isoformat()
    marks = []

    def fake_sh(cmd, timeout=30):
        if "research-intel leads" in cmd:
            return json.dumps([
                {"id": "hot-cue", "priority": 120, "updated_at": stale},
                {"id": "cold-cue", "priority": 10, "updated_at": stale},
            ]), "", 0
        if "research-intel mark" in cmd:
            marks.append(cmd)
            return "ok", "", 0
        return "[]", "", 0

    with patch.object(mod, "sh", side_effect=fake_sh):
        report = mod.enforce()

    assert [r["id"] for r in report["promoted"]] == ["hot-cue"]
    assert [r["id"] for r in report["deferred"]] == ["cold-cue"]
    assert any("-id hot-cue -status queued-diff" in c for c in marks)
    assert any("-id cold-cue -status deferred" in c for c in marks)


def test_apple_cve_loader_failure_is_a_typed_error_not_a_silent_zero(tmp_path):
    """Must-still-fail guard: a broken apple-cves read may not degrade into an empty
    'nothing stale' bucket -- that is exactly the green-dashboard defect being fixed."""
    mod = load_enforcer()
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    mod.BIN = str(mem)

    def fake_sh(cmd, timeout=30):
        if "research-intel leads" in cmd:
            return "[]", "", 0
        return "", "store locked", 1

    with patch.object(mod, "sh", side_effect=fake_sh):
        report = mod.enforce()

    assert report["apple_cves_stalled"] == []
    assert [e["id"] for e in report["errors"]] == ["apple-cves"]
    assert "store locked" in report["errors"][0]["error"]
