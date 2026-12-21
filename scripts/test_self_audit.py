#!/usr/bin/env python3
import importlib.util
import datetime
import io
import inspect
import json
import os
import plistlib
import re
import tempfile
import time
from subprocess import CompletedProcess, TimeoutExpired
from pathlib import Path
from unittest.mock import patch


def load_self_audit():
    path = Path(__file__).with_name("self_audit.py")
    spec = importlib.util.spec_from_file_location("self_audit_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # Unit tests must not read or write live runtime control artifacts from the
    # repo checkout. Individual tests can still point a path at their own
    # fixture when they need specific state.
    test_root = Path(tempfile.mkdtemp(prefix="appleworm-self-audit-test-"))
    data = test_root / "data"
    logs = test_root / "logs"
    mod.STATE = str(data / "self_audit_state.json")
    mod.STATE_LOCK = str(data / "self_audit_state.lock")
    mod.HUNT_LOG = str(data / "hunt_events.jsonl")
    mod.CODEX_CHILD_STATE = str(data / "codex_children.json")
    mod.MAINTENANCE_RESTART_MARKER = str(data / "APPLEWORM_MAINTENANCE_RESTART")
    mod.SUMMARY = str(data / "self_audit_summary.json")
    mod.FOCUS = str(data / "focus.json")
    mod.ACTIVE_METHODS = str(data / "active_methods.json")
    mod.LOG = str(logs / "self-audit.log")
    mod.RESOURCE_GUARD_STATE = str(data / "resource_guard.json")
    mod.LAUNCHD_KEEPALIVE_STATE = str(data / "launchd_keepalive_heal.json")
    mod.CAMPAIGN_METRICS = str(data / "campaign_metrics.jsonl")
    return mod


def write_summary(path, text):
    lines = [line.strip() for line in str(text or "").splitlines() if line.strip()]
    head = lines[0] if lines else ""
    health = "OK"
    if head.upper().startswith("HEALTH "):
        parts = head.split()
        if len(parts) > 1:
            health = parts[1].upper()
    path.write_text(json.dumps({
        "version": 1,
        "health": health,
        "head": head,
        "summary_text": str(text or "").strip(),
        "findings": [],
        "actions": [],
    }, indent=2) + "\n")


def test_sh_timeout_kills_process_group_with_pipe_holding_child():
    mod = load_self_audit()
    start = time.monotonic()
    out = mod.sh(
        "python3 -c 'import subprocess, sys; subprocess.Popen([\"sleep\", \"30\"], stdout=sys.stdout, stderr=sys.stderr)'",
        timeout=1,
    )
    elapsed = time.monotonic() - start
    assert out == ""
    assert elapsed < 5


def test_latest_cycle_finds_header_before_large_active_cycle_tail(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    (tmp_path / "hunt.log").write_text(
        "=== hunt cycle 12 start ===\n"
        "old output\n"
        "=== hunt cycle 13 start ===\n"
        + ("active child output\n" * 14000)
    )

    assert mod.latest_cycle() == 13


def test_hunter_active_child_work_accepts_bounded_yield_child():
    mod = load_self_audit()
    rows = [
        {"pid": 100, "ppid": 1, "pgid": 100, "age": 6000, "cmd": "node runner/hunt-orchestrator.mjs"},
        {"pid": 200, "ppid": 100, "pgid": 200, "age": 3600, "cmd": "/Users/example/appleworm/bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead x -json"},
        {"pid": 201, "ppid": 200, "pgid": 200, "age": 12, "cmd": "/opt/homebrew/bin/ipsw dsc disass work/variant-diff/old/cache --json --quiet"},
    ]

    active = mod.hunter_active_child_work(rows)

    assert [r["pid"] for r in active] == [200, 201]


def test_hunter_command_accepts_canonical_and_compatibility_entrypoints():
    mod = load_self_audit()
    assert mod.hunter_command("node runner/hunt-orchestrator.mjs")
    assert mod.hunter_command("node runner/hunt-claude.mjs")
    assert not mod.hunter_command("node runner/hunt-codex.mjs")


def test_hunter_active_child_work_rejects_stale_or_diagnostic_children():
    mod = load_self_audit()
    stale_age = mod.HUNTER_ACTIVE_WORK_MAX_SEC + 1
    rows = [
        {"pid": 100, "ppid": 1, "pgid": 100, "age": 6000, "cmd": "node runner/hunt-orchestrator.mjs"},
        {"pid": 200, "ppid": 100, "pgid": 200, "age": stale_age, "cmd": "/Users/example/appleworm/bin/appleworm-mem yield-plan execute -kind apple-cve-variant-diff -lead x -json"},
        {"pid": 201, "ppid": 100, "pgid": 201, "age": 10, "cmd": "zsh -c tail hunt.log"},
    ]

    assert mod.hunter_active_child_work(rows) == []


def test_run_appleworm_doctor_timeout_normalizes_byte_output():
    mod = load_self_audit()
    exc = TimeoutExpired("appleworm-mem doctor", 1, output=b"partial stdout\n", stderr=b"partial stderr\n")

    with patch.object(mod.subprocess, "run", side_effect=exc):
        rc, out = mod.run_appleworm_doctor(timeout=1)

    assert rc == 124
    assert out.startswith("partial stdout\npartial stderr\n")
    assert out.endswith("TIMEOUT: appleworm-mem doctor exceeded 7s including lock wait")


def test_run_appleworm_doctor_default_timeout_bounds_each_phase():
    mod = load_self_audit()
    assert 90 <= mod.DEFAULT_DOCTOR_TIMEOUT_SECONDS <= 150
    assert mod.run_appleworm_doctor.__defaults__ == (mod.DEFAULT_DOCTOR_TIMEOUT_SECONDS,)


def test_run_appleworm_doctor_preserves_text_output_on_success():
    mod = load_self_audit()
    completed = CompletedProcess(["appleworm-mem", "doctor"], 0, stdout="doctor: healthy\n", stderr="warning\n")

    with patch.object(mod.subprocess, "run", return_value=completed):
        rc, out = mod.run_appleworm_doctor(timeout=1)

    assert rc == 0
    assert out == "doctor: healthy\nwarning\n"


def test_run_audit_autoresolve_uses_each_reconcile_cli_contract(monkeypatch):
    mod = load_self_audit()
    calls = []

    def fake_run(argv, **_kwargs):
        calls.append(argv)
        if argv[1] == "ignored-audit":
            return CompletedProcess(argv, 0, "auto-resolved 2 ignored-audit row(s)\n", "")
        return CompletedProcess(argv, 0, json.dumps({"resolved": 3}), "")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    ignored = mod.run_audit_autoresolve("ignored-audit", "ignored-audit")
    crash = mod.run_audit_autoresolve("crash-audit", "crash-audit")

    assert calls[0][1:] == ["ignored-audit", "reconcile"]
    assert calls[1][1:] == ["crash-audit", "reconcile", "-json"]
    assert "auto-resolved 2 row(s)" in ignored
    assert "auto-resolved 3 row(s)" in crash


def test_frame_rotation_covers_every_non_dropped_win_class():
    # Structural invariant: every high-payout WIN_CLASS that is not deliberately dropped must appear
    # in at least one FRAME_FOCUS_SEQUENCE frame, otherwise the round-robin can never steer the fleet
    # to that payout class (the auth-bypass / mie-bypass starvation that kept CRIT:frame firing).
    mod = load_self_audit()
    covered = set()
    for frame in mod.FRAME_FOCUS_SEQUENCE:
        for tok in str(frame).split(","):
            covered.add(tok.strip())
    expected = set(mod.FRAME_ROTATION_WIN_CLASSES) - set(mod.FRAME_ROTATION_DROPPED)
    missing = sorted(expected - covered)
    assert not missing, "WIN_CLASSES absent from frame rotation (starved): %s" % missing
    # Adversarial companion: the deliberately-dropped classes must stay OUT of the rotation so this
    # test cannot be trivially satisfied by re-adding the rejected C/D lanes.
    wrongly_present = sorted(set(mod.FRAME_ROTATION_DROPPED) & covered)
    assert not wrongly_present, "deliberately-dropped classes leaked back into rotation: %s" % wrongly_present
    # auth-bypass and mie-bypass are the two classes the fix restored; assert them explicitly.
    assert "auth-bypass" in covered
    assert "mie-bypass" in covered
    # crit-steer 2026-11-11: the flag-capable crit-tier classes must stay steerable. They were
    # absent from the vocabulary entirely (same defect as auth-bypass/mie-bypass pre-2026-10-02),
    # so the hunter could never be steered onto kernel/sandbox/UAF/0-click — the structural reason
    # the loop never worked crit classes. Dropping them from the rotation makes them unsteerable
    # again. Mirror of runner/hunt-orchestrator.mjs WIN_CLASSES + Go learning.FlagCapableClasses().
    for flag_capable in (
        "kernel-memory-corruption",
        "sandbox-escape",
        "lifetime-uaf",
        "browser-sandbox-escape",
        "wireless-proximity-0click",
    ):
        assert flag_capable in mod.FRAME_ROTATION_WIN_CLASSES, (
            "flag-capable crit class dropped from rotation set: %s" % flag_capable
        )
        assert flag_capable in covered, (
            "flag-capable crit class dropped from every frame (unsteerable): %s" % flag_capable
        )


def test_run_appleworm_doctor_gives_lock_and_probe_separate_windows():
    mod = load_self_audit()
    healthy = CompletedProcess(["appleworm-mem", "doctor", "-wait-lock", "10"], 0, stdout="doctor: healthy\n", stderr="")

    with patch.object(mod.subprocess, "run", return_value=healthy) as run_mock:
        rc, out = mod.run_appleworm_doctor(timeout=10)

    assert rc == 0
    assert out == "doctor: healthy\n"
    assert run_mock.call_count == 1
    assert run_mock.call_args.args[0][-3:] == ["doctor", "-wait-lock", "10"]
    assert run_mock.call_args.kwargs["timeout"] == 25


def test_run_appleworm_doctor_preserves_unresolved_lock_skip():
    mod = load_self_audit()
    skip = CompletedProcess(["appleworm-mem", "doctor", "-wait-lock", "10"], 75,
                            stdout="[SKIP] doctor lock held by process 9769\n", stderr="")
    with patch.object(mod.subprocess, "run", return_value=skip) as run_mock:
        rc, out = mod.run_appleworm_doctor(timeout=10)
    assert rc == 124
    assert "lock wait exceeded 10s" in out
    assert run_mock.call_count == 1


def test_apple_cve_miss_review_health_warns_until_required_rows_are_closed(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")

    def fake_run(argv, **_kwargs):
        if argv[1:4] == ["apple-cves", "summary", "-json"]:
            return CompletedProcess(argv, 0, stdout=json.dumps({
                "rows": 3539,
                "miss_review_statuses": {"required": 3539},
            }), stderr="")
        if argv[1:4] == ["apple-cves", "miss-reviews", "-status"]:
            assert "-grouped" in argv
            return CompletedProcess(argv, 0, stdout=json.dumps([
                {"group_key": "missgrp-test", "rows": 7, "lead_keys": ["apple-cve-cve-2026-43655-macos-26-5-iosurfaceaccelerator"]},
            ]), stderr="")
        raise AssertionError(f"unexpected argv: {argv}")

    with patch.object(mod.subprocess, "run", side_effect=fake_run):
        level, key, detail = mod.apple_cve_miss_review_health(timeout=1)

    assert level == "WARN"
    assert key == "apple-cve-miss-review"
    assert "debt unresolved" in detail
    assert "visible_groups=1" in detail
    assert "visible_rows=7" in detail
    assert "mark-miss-review -group-key" in detail


def test_apple_cve_miss_review_health_warns_when_required_rows_are_hidden(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")

    def fake_run(argv, **_kwargs):
        if argv[1:4] == ["apple-cves", "summary", "-json"]:
            return CompletedProcess(argv, 0, stdout=json.dumps({
                "rows": 3539,
                "miss_review_statuses": {"required": 3539},
            }), stderr="")
        if argv[1:4] == ["apple-cves", "miss-reviews", "-status"]:
            assert "-grouped" in argv
            return CompletedProcess(argv, 0, stdout=json.dumps([]), stderr="")
        raise AssertionError(f"unexpected argv: {argv}")

    with patch.object(mod.subprocess, "run", side_effect=fake_run):
        level, key, detail = mod.apple_cve_miss_review_health(timeout=1)

    assert level == "WARN"
    assert key == "apple-cve-miss-review"
    assert "no required groups are visible" in detail


def test_apple_cve_miss_review_health_allows_in_progress_without_required(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")

    def fake_run(argv, **_kwargs):
        if argv[1:4] == ["apple-cves", "summary", "-json"]:
            return CompletedProcess(argv, 0, stdout=json.dumps({
                "rows": 5605,
                "miss_review_statuses": {"in-progress": 63},
            }), stderr="")
        raise AssertionError(f"unexpected argv: {argv}")

    with patch.object(mod.subprocess, "run", side_effect=fake_run):
        level, key, detail = mod.apple_cve_miss_review_health(timeout=1)

    assert level == "OK"
    assert key == "apple-cve-miss-review"
    assert "no required backlog" in detail


def test_obsolete_skill_command_findings_rejects_add_and_allows_workspace_fact():
    mod = load_self_audit()
    with tempfile.TemporaryDirectory() as tmp:
        skills = Path(tmp) / "skills"
        broken = skills / "broken" / "SKILL.md"
        valid = skills / "valid" / "SKILL.md"
        broken.parent.mkdir(parents=True)
        valid.parent.mkdir(parents=True)
        broken.write_text('appleworm-mem add privileged-sink-gap "result"\n')
        valid.write_text('appleworm-mem workspace -lead privileged-sink-gap -fact "result"\n')
        findings = mod.obsolete_skill_command_findings(Path(tmp))
    assert findings == ["skills/broken/SKILL.md:1 uses removed command 'appleworm-mem add'"]


def test_known_walls_record_findings_flags_refuted_bullet_missing_fields_b_and_d():
    """A '... REFUTED <date>' heading is a terminal verdict (AGENTS.md 'Required wall
    record'): every bullet under it must carry field (b) bug-classes-NOT-attempted
    and field (d) why-no-other-class, or it is a build-bounded HOLD, not dead. This
    is exactly the shape of the plug-in-host bullet that sat unaudited in
    known-walls/SKILL.md."""
    mod = load_self_audit()
    with tempfile.TemporaryDirectory() as tmp:
        skills = Path(tmp) / "skills" / "known-walls"
        skills.mkdir(parents=True)
        (skills / "SKILL.md").write_text(
            "## TCC Target-Flag conversion routes — REFUTED 2026-08-07 (26A5388g)\n\n"
            "- **TCC-entitled plug-in host:** enumerated 2830 executables, 0 carry "
            "the entitlement. No pivot target exists.\n"
        )
        findings = mod.known_walls_record_findings(Path(tmp))
    assert findings == [
        "skills/known-walls/SKILL.md:1 'REFUTED' verdict bullet at line 3 is missing "
        "wall-record field (b) bug-classes-not-attempted and field (d) why-no-other-class"
    ]


def test_known_walls_record_findings_allows_bullet_with_fields_b_and_d():
    mod = load_self_audit()
    with tempfile.TemporaryDirectory() as tmp:
        skills = Path(tmp) / "skills" / "known-walls"
        skills.mkdir(parents=True)
        (skills / "SKILL.md").write_text(
            "## TCC Target-Flag conversion routes — REFUTED 2026-08-07 (26A5388g)\n\n"
            "- **Planted Spotlight importer:** bug class attempted: user-domain plug-in "
            "planting. Classes NOT attempted: importer-parser memory safety in the "
            "shipping importers. Why no other class: the loader path is dynamic-UTI "
            "gated before any parser code runs, so no parser is reachable here.\n"
        )
        findings = mod.known_walls_record_findings(Path(tmp))
    assert findings == []


def test_known_walls_record_findings_ignores_non_terminal_hard_wall_procedure_headings():
    """'## 5. Hard Wall' style headings are process documentation (how to write a
    wall), not a recorded verdict, and must not be flagged -- skills/*/SKILL.md use
    this heading shape routinely for the generic procedure."""
    mod = load_self_audit()
    with tempfile.TemporaryDirectory() as tmp:
        skills = Path(tmp) / "skills" / "some-skill"
        skills.mkdir(parents=True)
        (skills / "SKILL.md").write_text(
            "## 5. Hard Wall\n\n"
            "- If the flag never fires, record the exact primitive and stop.\n"
        )
        findings = mod.known_walls_record_findings(Path(tmp))
    assert findings == []


def test_hardcoded_submission_path_findings_rejects_control_plane_literals(tmp_path):
    mod = load_self_audit()
    src = tmp_path / "runner" / "bad.mjs"
    src.parent.mkdir(parents=True)
    src.write_text(
        'const selected = "submissions/1787619656-MTLCompilerService-static-lead";\n'
        'const bare = "1790297205-com-apple-filesystems-udf";\n'
    )

    findings = mod.hardcoded_submission_path_findings(tmp_path)

    assert findings == [
        "runner/bad.mjs:1 hardcodes concrete submission id/path",
        "runner/bad.mjs:2 hardcodes concrete submission id/path",
    ]


def test_hardcoded_submission_path_findings_allows_tests_comments_and_data(tmp_path):
    mod = load_self_audit()
    src = tmp_path / "runner" / "ok.mjs"
    test_src = tmp_path / "runner" / "test-ok.mjs"
    data = tmp_path / "submissions" / "1787619656-real-package" / "PACKAGE_STATUS.json"
    src.parent.mkdir(parents=True)
    data.parent.mkdir(parents=True)
    src.write_text(
        "// historical package submissions/1787619656-MTLCompilerService-static-lead\n"
        'const derived = packageFromQueue(row);\n'
    )
    test_src.write_text('const fixture = "submissions/1784000001-fixture";\n')
    data.write_text('{"status":"hold"}\n')

    assert mod.hardcoded_submission_path_findings(tmp_path) == []


def test_hardcoded_submission_path_findings_ignores_backup_files(tmp_path):
    mod = load_self_audit()
    backup = tmp_path / "runner" / "hunt-orchestrator.mjs.prev"
    active = tmp_path / "runner" / "bad.mjs"
    backup.parent.mkdir(parents=True)
    backup.write_text('const stale = "submissions/1787619656-MTLCompilerService-static-lead";\n')
    active.write_text('const selected = "submissions/1787619656-MTLCompilerService-static-lead";\n')

    findings = mod.hardcoded_submission_path_findings(tmp_path)

    assert findings == ["runner/bad.mjs:1 hardcodes concrete submission id/path"]


def test_repo_root_vaddr_file_pollution_warns_over_cap(tmp_path):
    mod = load_self_audit()
    for i in range(101):
        (tmp_path / f"0x1800{i:04X}").write_bytes(b"")
    (tmp_path / "0x1800BEEF").write_bytes(b"not empty")
    (tmp_path / "0xnothex").write_bytes(b"")

    findings = mod.repo_root_vaddr_file_pollution_findings(tmp_path, cap=100)

    assert len(findings) == 1
    assert "101 ignored zero-byte repo-root vaddr file(s)" in findings[0]
    assert "0x18000000" in findings[0]


def test_repo_root_vaddr_file_pollution_ignores_cap_boundary_and_non_regular_files(tmp_path):
    mod = load_self_audit()
    for i in range(2):
        (tmp_path / f"0x1900{i:04X}").write_bytes(b"")
    (tmp_path / "0x1900BEEF").mkdir()
    target = tmp_path / "target"
    target.write_bytes(b"")
    (tmp_path / "0x1900FEED").symlink_to(target)

    findings = mod.repo_root_vaddr_file_pollution_findings(tmp_path, cap=2)

    assert findings == []


def test_repo_root_vaddr_file_pollution_scan_failure_is_not_pollution(tmp_path, monkeypatch):
    mod = load_self_audit()

    class BrokenPath:
        def __init__(self, _root):
            pass

        def iterdir(self):
            raise OSError("permission denied")

    monkeypatch.setattr(mod, "Path", BrokenPath)

    assert mod.repo_root_vaddr_file_pollution_findings(tmp_path, cap=0) == []


def minimal_audit_summary_for_repo_vaddr(
    mod, tmp_path, monkeypatch, repo_vaddr_findings, extra_patches=None
):
    now_ts = 200000
    captured_state = {}
    logs = tmp_path / "logs"
    logs.mkdir()
    (tmp_path / "hunt.log").write_text("hunt cycle 7\n")
    (logs / "host-reaper.log").write_text("ok\n")
    mod.ROOT = str(tmp_path)
    mod.SUMMARY = str(tmp_path / "data" / "self_audit_summary.json")
    mod.LOG = str(logs / "self-audit.log")
    mod.SLACK_ENABLED = False
    mod.CODEX_CHILD_AUTOFIX = False
    mod.JACKALOPE_AUTOFIX = False
    mod.NEEDS_DIFF_ENFORCER_INTERVAL_SEC = 10**9

    monkeypatch.setattr(mod, "now", lambda: now_ts)
    monkeypatch.setattr(mod, "load_state", lambda: {"cycle": 7, "cycle_stall": 0})
    monkeypatch.setattr(mod, "save_state", lambda st: captured_state.update(st))
    monkeypatch.setattr(mod, "maintenance_restart_marker", lambda: (False, ""))
    monkeypatch.setattr(mod, "maintenance_recent_from_state", lambda *a, **k: (False, ""))
    monkeypatch.setattr(mod, "maintenance_recent_from_log", lambda *a, **k: (False, ""))
    monkeypatch.setattr(mod, "local_appleworm_disabled", lambda: False)
    monkeypatch.setattr(mod, "critical_proc_alive", lambda pat: False if pat == mod.HUNTER_ENTRYPOINT_RE else True)
    monkeypatch.setattr(mod, "hunt_launchd_running", lambda: True)
    monkeypatch.setattr(mod, "hunt_lock_held", lambda: True)
    monkeypatch.setattr(mod, "overseer_process_live", lambda: True)
    monkeypatch.setattr(mod, "proc_alive", lambda *a, **k: True)
    monkeypatch.setattr(mod, "launchd_running", lambda *a, **k: True)
    monkeypatch.setattr(mod, "latest_cycle", lambda: 7)
    monkeypatch.setattr(mod, "mtime_age_min", lambda p: 0)
    monkeypatch.setattr(mod, "stale_hunter_codex_children", lambda: [])
    monkeypatch.setattr(mod, "disk_free_gb", lambda: 160)
    monkeypatch.setattr(mod, "run_appleworm_doctor", lambda: (0, "doctor: healthy\n"))
    monkeypatch.setattr(mod, "obsolete_skill_command_findings", lambda *a, **k: [])
    monkeypatch.setattr(mod, "hardcoded_submission_path_findings", lambda *a, **k: [])
    monkeypatch.setattr(mod, "repo_root_vaddr_file_pollution_findings", lambda *a, **k: list(repo_vaddr_findings))
    monkeypatch.setattr(mod, "check_markdown_links", lambda *a, **k: [])
    monkeypatch.setattr(mod, "shell_script_exec_bit_findings", lambda *a, **k: [])
    monkeypatch.setattr(mod, "parser_audit_completeness_findings", lambda *a, **k: [])
    monkeypatch.setattr(mod, "parser_coverage_audit_findings", lambda *a, **k: [])
    monkeypatch.setattr(mod, "parser_audit_backlog_health", lambda *a, **k: ("OK", "parser-audit-backlog", "ok"))
    monkeypatch.setattr(mod, "spotlight_importer_coverage_health", lambda *a, **k: ("OK", "spotlight-importer-coverage", "ok"))
    monkeypatch.setattr(mod, "quicklook_handler_coverage_health", lambda *a, **k: ("OK", "quicklook-handler-coverage", "ok"))
    monkeypatch.setattr(mod, "apple_cve_miss_review_health", lambda: ("OK", "apple-cve-miss-review", "ok"))
    monkeypatch.setattr(mod, "recent_overseer_report_health", lambda: ("OK", "overseer-report", "ok"))
    monkeypatch.setattr(mod, "phantom_finding_rows", lambda: 0)
    monkeypatch.setattr(mod, "classify_push_health", lambda *a, **k: ("OK", "push", "ok"))
    monkeypatch.setattr(mod, "coverage_count", lambda: 5)
    monkeypatch.setattr(mod, "coverage_activity_unix", lambda: now_ts)
    monkeypatch.setattr(mod, "recent_hunt_digest_status", lambda: {})
    monkeypatch.setattr(mod, "coverage_recovery_available", lambda: False)
    monkeypatch.setattr(mod, "classify_exploration_health", lambda *a, **k: (0, "OK", "coverage ok"))
    monkeypatch.setattr(mod, "exploration_finding_code", lambda *a, **k: "")
    monkeypatch.setattr(mod, "last_finding_unix", lambda: now_ts - 3600)
    monkeypatch.setattr(mod, "read_focus", lambda: "prefer-memory")
    monkeypatch.setattr(mod, "frame_is_stale", lambda *a, **k: False)
    monkeypatch.setattr(mod, "focus_covers_memory_corruption", lambda *a, **k: True)
    monkeypatch.setattr(mod, "memcorrupt_last_hunted_unix", lambda: now_ts - 3600)
    monkeypatch.setattr(mod, "managed_campaign_health", lambda: ("OK", "jackalope-managed", "ok", False))
    monkeypatch.setattr(mod, "resource_guard_health", lambda: ("OK", "resource-guard", "ok"))
    monkeypatch.setattr(mod, "read_json_file", lambda *a, **k: {})
    monkeypatch.setattr(mod, "managed_campaign_active", lambda *a, **k: False)
    monkeypatch.setattr(mod, "campaign_metrics_health", lambda *a, **k: ("OK", "campaign-metrics", "ok"))
    monkeypatch.setattr(mod, "campaign_hygiene_health", lambda *a, **k: ("OK", "campaign-hygiene", "ok"))
    monkeypatch.setattr(mod, "active_method_keys", lambda: ([], []))
    monkeypatch.setattr(mod, "method_health_rows", lambda *a, **k: [])
    monkeypatch.setattr(mod, "jackalope_stats", lambda: {"execs": 0})
    monkeypatch.setattr(mod, "proc_running_re", lambda *a, **k: False)
    monkeypatch.setattr(mod, "jackalope_campaign_retired", lambda: True)
    monkeypatch.setattr(mod, "run_quarantine_reconcile", lambda: "")
    monkeypatch.setattr(mod, "run_audit_autoresolve", lambda *a, **k: "")
    monkeypatch.setattr(mod, "apple_advisory_ingest_freshness", lambda: ("OK", "apple-advisory-ingest", "ok", ""))
    monkeypatch.setattr(mod, "variant_target_coverage", lambda: ("OK", "variant-target-coverage", "ok", ""))
    monkeypatch.setattr(mod, "variant_stage_blocked", lambda *a, **k: ("OK", "variant-stage-blocked", "ok", "", {}))
    monkeypatch.setattr(mod, "run_needs_diff_timeout_enforcer", lambda: [("OK", "research-intel-needs-diff", "ok", "")])
    monkeypatch.setattr(mod, "run_research_intel_feed_ingest", lambda: ("OK", "research-intel-feed", "ok", ""))
    monkeypatch.setattr(mod, "host_seed_freshness", lambda *a, **k: ("OK", "host-seed", "ok", "", {}))
    monkeypatch.setattr(mod, "package_status_context", lambda: "")
    monkeypatch.setattr(mod, "self_audit_due_alerts", lambda alerts, posted, ts: ([], posted))
    monkeypatch.setattr(mod, "self_audit_seed_seen_alerts", lambda alerts, posted, ts: posted)
    monkeypatch.setattr(mod, "self_audit_recovery_active_records", lambda *a, **k: {})
    monkeypatch.setattr(mod, "self_audit_due_recoveries", lambda *a, **k: ([], {}))
    monkeypatch.setattr(mod, "self_audit_flap_lines", lambda *a, **k: ([], {}, {}))
    for name, value in (extra_patches or {}).items():
        monkeypatch.setattr(mod, name, value)

    def fake_sh(cmd, *args, **kwargs):
        if "git remote get-url" in cmd:
            return "git@github.com:hazcod/appleworm.git\n"
        if "git remote" in cmd:
            return "origin\n"
        if "git ls-remote" in cmd or "git fetch" in cmd:
            return "OK\n"
        if "rev-parse --abbrev-ref" in cmd:
            return "main\n"
        if "git rev-parse HEAD" in cmd:
            return "deadbeef\n"
        if "git rev-parse --verify" in cmd:
            return "deadbeef\n"
        if "rev-list --count" in cmd:
            return "0\n"
        return ""

    monkeypatch.setattr(mod, "sh", fake_sh)

    mod.audit()
    return json.loads(Path(mod.SUMMARY).read_text())


def test_audit_reports_repo_root_vaddr_pollution_ok_when_absent(tmp_path, monkeypatch):
    mod = load_self_audit()

    summary = minimal_audit_summary_for_repo_vaddr(mod, tmp_path, monkeypatch, [])

    rows = [row for row in summary["findings"] if row["key"] == "repo-root-vaddr-file-pollution"]
    assert rows == [{
        "level": "OK",
        "key": "repo-root-vaddr-file-pollution",
        "detail": "no excessive zero-byte repo-root vaddr files",
    }]


def test_audit_reports_repo_root_vaddr_pollution_warn_when_excessive(tmp_path, monkeypatch):
    mod = load_self_audit()

    summary = minimal_audit_summary_for_repo_vaddr(
        mod,
        tmp_path,
        monkeypatch,
        ["101 ignored zero-byte repo-root vaddr file(s) exceed cap 100; examples=0x18000000"],
    )

    rows = [row for row in summary["findings"] if row["key"] == "repo-root-vaddr-file-pollution"]
    assert rows == [{
        "level": "WARN",
        "key": "repo-root-vaddr-file-pollution",
        "detail": "101 ignored zero-byte repo-root vaddr file(s) exceed cap 100; examples=0x18000000",
    }]


def write_parser_switch_audit_fixture(root, arms_text):
    mem = root / "memory-snapshot"
    disasm = root / "scratch"
    mem.mkdir(parents=True)
    disasm.mkdir(parents=True)
    (disasm / "parser.objdump.txt").write_text(
        "_SetRData:\n"
        "1000: mov w8, #0xff2b\n"
        "1004: cmp w26, w8\n"
        "1008: b.ne 0x2000\n"
        "100c: ldr w8, [x21]\n"
        "1010: str w8, [x20]\n"
    )
    (mem / "parser_audit.md").write_text(
        "```text\n"
        "PARSER_SWITCH_AUDIT\n"
        "target: testd:_SetRData\n"
        "source: test-source\n"
        "disasm: scratch/parser.objdump.txt\n"
        "selector_field: w26\n"
        "length_field: w23\n"
        "arms:\n"
        + arms_text +
        "```\n"
    )


def test_parser_audit_completeness_warns_on_omitted_fixed_width_arm(tmp_path):
    mod = load_self_audit()
    write_parser_switch_audit_fixture(tmp_path, (
        "  - selector: 0x0001\n"
        "    fixed_read: 4\n"
        "    guard: present\n"
        "    status: neg\n"
    ))

    findings = mod.parser_audit_completeness_findings(tmp_path)

    assert len(findings) == 1
    assert "omits fixed-width selector 0xff2b" in findings[0]
    assert "parser.objdump.txt" in findings[0]


def test_parser_audit_completeness_accepts_enumerated_candidate_arm(tmp_path):
    mod = load_self_audit()
    write_parser_switch_audit_fixture(tmp_path, (
        "  - selector: 0xff2b\n"
        "    fixed_read: 4\n"
        "    guard: missing\n"
        "    guard_evidence: 0x100c has ldr before any length compare\n"
        "    status: candidate\n"
    ))

    assert mod.parser_audit_completeness_findings(tmp_path) == []


def test_parser_audit_completeness_rejects_guard_present_contradiction(tmp_path):
    mod = load_self_audit()
    write_parser_switch_audit_fixture(tmp_path, (
        "  - selector: 0xff2b\n"
        "    fixed_read: 4\n"
        "    guard: present\n"
        "    status: neg\n"
    ))

    findings = mod.parser_audit_completeness_findings(tmp_path)

    assert any("claims guard=present" in finding for finding in findings)
    assert any("status=neg" in finding for finding in findings)


def write_parser_audit_backlog(root, rows):
    data = root / "data"
    data.mkdir(parents=True)
    (data / "parser_audit_backlog.json").write_text(json.dumps({
        "version": 1,
        "inventory": {
            "confirmed_same_family_misses": 2,
            "adjacent_recovered_concrete_primitives": 4,
        },
        "rows": rows,
    }))


def write_parser_coverage_audit_fixture(root, body):
    mem = root / "memory-snapshot"
    mem.mkdir(parents=True)
    (mem / "coverage_audit.md").write_text("```text\nPARSER_COVERAGE_AUDIT\n" + body + "```\n")


def test_parser_coverage_audit_accepts_structured_entries(tmp_path):
    mod = load_self_audit()
    write_parser_coverage_audit_fixture(tmp_path,
        "target: AppleJPEG marker dispatch\n"
        "source: AppleJPEG 25G72 sha256:test\n"
        "status: hold-neg\n"
        "entries:\n"
        "  - name: DHT\n"
        "    trusted_field: segment_length/counts\n"
        "    bounds: count sum <= 256 and remaining bytes >= sum\n"
        "    status: neg\n")

    assert mod.parser_coverage_audit_findings(tmp_path) == []


def test_parser_coverage_audit_rejects_missing_entry_bounds(tmp_path):
    mod = load_self_audit()
    write_parser_coverage_audit_fixture(tmp_path,
        "target: AppleJPEG marker dispatch\nsource: AppleJPEG\nstatus: hold-neg\nentries:\n  - name: DHT\n    trusted_field: segment_length/counts\n    status: neg\n")

    assert any("entry[1] missing bounds" in finding for finding in mod.parser_coverage_audit_findings(tmp_path))


def test_parser_audit_backlog_health_warns_on_open_rows(tmp_path):
    mod = load_self_audit()
    artifact = tmp_path / "memory-snapshot" / "legacy_parser.md"
    artifact.parent.mkdir(parents=True)
    artifact.write_text("legacy")
    write_parser_audit_backlog(tmp_path, [{
        "id": "legacy-parser-neg",
        "class": "legacy_unstructured_parser_neg",
        "artifact": "memory-snapshot/legacy_parser.md",
        "status": "open",
        "required_action": "add structured audit block",
    }])

    level, key, detail = mod.parser_audit_backlog_health(tmp_path)

    assert level == "WARN"
    assert key == "parser-audit-backlog"
    assert "open=1" in detail
    assert "confirmed_misses=2" in detail
    assert "legacy-parser-neg" in detail


def test_parser_audit_backlog_health_ok_when_rows_closed(tmp_path):
    mod = load_self_audit()
    artifact = tmp_path / "memory-snapshot" / "legacy_parser.md"
    artifact.parent.mkdir(parents=True)
    artifact.write_text("```text\nPARSER_COVERAGE_AUDIT\ntarget: parser\nsource: sample\nstatus: resolved\nentries:\n  - name: arm\n    trusted_field: length\n    bounds: checked\n    status: neg\n```\n")
    write_parser_audit_backlog(tmp_path, [{
        "id": "legacy-parser-neg",
        "class": "legacy_unstructured_parser_neg",
        "artifact": "memory-snapshot/legacy_parser.md",
        "status": "resolved",
        "resolution": "converted",
    }])

    level, key, detail = mod.parser_audit_backlog_health(tmp_path)

    assert level == "OK"
    assert key == "parser-audit-backlog"


def test_spotlight_importer_coverage_health_warns_on_uncovered_facets(tmp_path, monkeypatch):
    mod = load_self_audit()
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "discover-surfaces.py").write_text("# fixture\n")
    spotlight = tmp_path / "Spotlight"
    spotlight.mkdir()
    output = (
        "category\tpriority\tstatus\tbundle_or_label\tname\tpath\treason\n"
        "mdimporter\tA\tmaybe-mapped\tcom.apple.MDImporter.Font\tFont [com.adobe.postscript-lwfn-font]\t/font\ttsv:font\n"
        "mdimporter\tA\tunmapped\tcom.apple.MDImporter.Audio\tAudio [public.aiff-audio]\t/audio\t\n"
    )
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return CompletedProcess(args, 0, stdout=output, stderr="")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    level, key, detail = mod.spotlight_importer_coverage_health(tmp_path, str(spotlight))

    assert level == "WARN"
    assert key == "spotlight-importer-coverage"
    assert "2 uncovered/partial UTI facet(s)" in detail
    assert "2 Spotlight importer bundle(s)" in detail
    spotlight_args = [
        captured["args"][index + 1]
        for index, value in enumerate(captured["args"][:-1])
        if value == "--spotlight-root"
    ]
    assert "/Applications" not in spotlight_args


def test_spotlight_importer_coverage_health_ok_when_all_facets_mapped(tmp_path, monkeypatch):
    mod = load_self_audit()
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "discover-surfaces.py").write_text("# fixture\n")
    spotlight = tmp_path / "Spotlight"
    spotlight.mkdir()
    write_parser_audit_backlog(tmp_path, [])
    output = "category\tpriority\tstatus\tbundle_or_label\tname\tpath\treason\n"
    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda *args, **kwargs: CompletedProcess(args[0], 0, stdout=output, stderr=""),
    )

    level, key, detail = mod.spotlight_importer_coverage_health(tmp_path, str(spotlight))

    assert level == "OK"
    assert key == "spotlight-importer-coverage"
    assert "all advertised" in detail


def test_parser_audit_backlog_health_rejects_resolved_legacy_row_without_structured_block(tmp_path):
    mod = load_self_audit()
    artifact = tmp_path / "memory-snapshot" / "legacy_parser.md"
    artifact.parent.mkdir(parents=True)
    artifact.write_text("legacy prose only")
    write_parser_audit_backlog(tmp_path, [{
        "id": "legacy-parser-neg",
        "class": "legacy_unstructured_parser_neg",
        "artifact": "memory-snapshot/legacy_parser.md",
        "status": "resolved",
        "resolution": "converted",
    }])

    level, key, detail = mod.parser_audit_backlog_health(tmp_path)

    assert level == "WARN"
    assert key == "parser-audit-backlog"
    assert "resolved without structured parser audit block" in detail


def test_parser_audit_backlog_health_warns_on_missing_artifact(tmp_path):
    mod = load_self_audit()
    write_parser_audit_backlog(tmp_path, [{
        "id": "legacy-parser-neg",
        "class": "legacy_unstructured_parser_neg",
        "artifact": "memory-snapshot/missing.md",
        "status": "resolved",
        "resolution": "converted",
    }])

    level, key, detail = mod.parser_audit_backlog_health(tmp_path)

    assert level == "WARN"
    assert key == "parser-audit-backlog"
    assert "artifact missing" in detail


def write_campaign_spec(root):
    spec_dir = root / "config" / "campaigns"
    spec_dir.mkdir(parents=True)
    spec = {
        "id": "imageio-afl",
        "work_dir": "work/coverage-fuzz/imageio",
        "harness": "work/coverage-fuzz/imageio/harness",
        "seeds_dir": "work/coverage-fuzz/imageio/seeds",
        "tier_policy": {
            "stage": {},
            "smoke": {"seed_timeout_sec": 5},
            "micro": {"duration_sec": 1, "min_execs": 1, "min_edges": 1},
            "sustained": {},
        },
        "steering": {
            "coverage_guided": True,
            "structure_preserving": True,
            "disasm_anchored": True,
            "framework": "ImageIO.framework",
            "target_symbols": ["CGImageSourceCreateWithURL"],
            "reach_evidence": "unit test reach",
            "runtime_reach": "unit test runtime reach",
            "mutation_fields": ["length"],
            "mutation_scope": "unit test scope",
        },
        "llm_disasm_steering": {
            "required": True,
            "analysis_artifact": "campaigns/imageio-afl/LLM_DISASM_STEERING.md",
            "model_policy": {
                "planning": {"profile": "heavy", "purpose": "unit planning"},
                "monitoring": {"profile": "light", "purpose": "unit monitoring"},
                "refresh": {"profile": "heavy", "purpose": "unit refresh"},
            },
            "decision_challenge": {
                "required": True,
                "reviewer_profile": "heavy",
                "challenged_decisions": ["unit stop decision"],
                "evidence_required": ["unit evidence"],
                "push_triggers": ["unit push trigger"],
                "rejection_rules": ["unit rejection rule"],
                "escalation_actions": ["unit escalation action"],
            },
            "llm_role": "unit steering",
            "disassembly_sources": ["unit disassembly"],
            "target_functions": ["CGImageSourceCreateWithURL"],
            "input_grammar": "unit grammar",
            "mutation_hypotheses": ["mutate length"],
            "coverage_objectives": ["edge growth"],
            "stop_or_rotate": ["rotate on no novelty"],
            "refresh_triggers": ["new build"],
        },
    }
    (spec_dir / "imageio-afl.json").write_text(json.dumps(spec))
    return spec


def test_managed_campaign_health_warns_when_scratch_missing(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    write_campaign_spec(tmp_path)

    level, key, detail, restage = mod.managed_campaign_health("imageio-afl")

    assert level == "WARN"
    assert key == "jackalope-managed"
    assert restage
    assert "scratch incomplete" in detail


def test_managed_campaign_health_warns_without_llm_disasm_steering(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    spec = write_campaign_spec(tmp_path)
    spec.pop("llm_disasm_steering")
    (tmp_path / "config" / "campaigns" / "imageio-afl.json").write_text(json.dumps(spec))

    level, key, detail, restage = mod.managed_campaign_health("imageio-afl")

    assert level == "WARN"
    assert key == "jackalope-managed"
    assert restage
    assert "LLM/disasm" in detail


def test_managed_campaign_health_ok_when_staged(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    write_campaign_spec(tmp_path)
    work = tmp_path / "work" / "coverage-fuzz" / "imageio"
    seeds = work / "seeds"
    seeds.mkdir(parents=True)
    (work / "STRUCTURE.md").write_text("structure")
    harness = work / "harness"
    harness.write_text("#!/bin/sh\nexit 0\n")
    harness.chmod(0o755)
    (seeds / "seed").write_bytes(b"seed")
    (work / ".campaign-state.json").write_text("{}")

    level, key, detail, restage = mod.managed_campaign_health("imageio-afl")

    assert level == "OK"
    assert key == "jackalope-managed"
    assert not restage
    assert "seeds=1" in detail


def test_managed_campaign_health_warns_on_missing_steering(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    spec = write_campaign_spec(tmp_path)
    spec["steering"].pop("target_symbols")
    (tmp_path / "config" / "campaigns" / "imageio-afl.json").write_text(json.dumps(spec))

    level, key, detail, restage = mod.managed_campaign_health("imageio-afl")

    assert level == "WARN"
    assert key == "jackalope-managed"
    assert restage
    assert "steering" in detail


def test_resource_guard_health_reports_recent_termination(tmp_path):
    mod = load_self_audit()
    mod.RESOURCE_GUARD_STATE = str(tmp_path / "resource_guard.json")
    (tmp_path / "resource_guard.json").write_text(json.dumps({
        "ts": mod.now(),
        "free_disk_gb": 10,
        "free_memory_gb": 1,
        "load_per_core": 5,
        "path_gb": 13,
        "action": "terminate",
        "violations": ["disk 10GB < 30GB"],
    }))

    level, key, detail = mod.resource_guard_health()

    assert level == "CRIT"
    assert key == "resource-guard"
    assert "terminated" in detail


def test_resource_guard_health_reports_cooldown(tmp_path):
    mod = load_self_audit()
    mod.RESOURCE_GUARD_STATE = str(tmp_path / "resource_guard.json")
    (tmp_path / "resource_guard.json").write_text(json.dumps({
        "ts": mod.now(),
        "action": "cooldown",
        "cooldown_until": mod.now() + 900,
        "violations": ["disk 10GB < 25GB"],
    }))

    level, key, detail = mod.resource_guard_health()

    assert level == "WARN"
    assert key == "resource-guard"
    assert "cooldown" in detail


def test_hunt_launchd_running_falls_back_to_gui_label():
    mod = load_self_audit()
    calls = []

    def fake_launchd_running(label):
        calls.append(label)
        return label == f"gui/{os.getuid()}/com.appleworm.hunt"

    mod.launchd_running = fake_launchd_running

    assert mod.hunt_launchd_running()
    assert calls == ["system/com.appleworm.hunt", f"gui/{os.getuid()}/com.appleworm.hunt"]


def test_push_health_accepts_clean_relay_managed_m2():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "git@github.com:hazcod/appleworm.git",
        "origin",
        "main",
        "FAIL",
        "FAIL",
        "",
        "git@github.com:hazcod/appleworm.git",
        relay_synced=True,
        dirty=False,
    )
    assert got[0] == "OK"
    assert "relay-managed" in got[2]


def test_push_health_accepts_clean_relay_managed_m2_when_fetch_fails():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "git@github.com:hazcod/appleworm.git",
        "origin",
        "main",
        "OK",
        "FAIL",
        "",
        "git@github.com:hazcod/appleworm.git",
        relay_synced=True,
        dirty=False,
    )

    assert got[0] == "OK"
    assert "relay-managed" in got[2]


def test_push_health_force_refreshes_audit_ref():
    source = Path(__file__).with_name("self_audit.py").read_text()
    assert "git fetch -q %s +%s:%s" in source


def test_push_relay_normalizes_detached_head_branch(tmp_path):
    mod = load_self_audit()
    log = tmp_path / "relay-env.txt"
    relay = tmp_path / "relay.sh"
    relay.write_text(
        "#!/bin/bash\n"
        "printf '%s\\n' \"$APPLEWORM_GIT_PUSH_REMOTE\" \"$APPLEWORM_GIT_PUSH_BRANCH\" > \"$APPLEWORM_TEST_RELAY_LOG\"\n"
    )
    relay.chmod(0o755)
    mod.GIT_PUSH_RELAY = str(relay)
    mod.ROOT = str(tmp_path)
    mod.PUSH_AUTORELAY = True
    os.environ["APPLEWORM_TEST_RELAY_LOG"] = str(log)
    try:
        assert mod.run_git_push_relay("origin", "HEAD") == "OK"
        assert log.read_text().splitlines() == ["origin", "main"]
    finally:
        os.environ.pop("APPLEWORM_TEST_RELAY_LOG", None)


def test_push_health_uses_shared_git_push_relay():
    self_audit = Path(__file__).with_name("self_audit.py").read_text()
    deploy = Path(__file__).with_name("deploy-m2.sh").read_text()
    relay = Path(__file__).with_name("appleworm-source-relay.sh").read_text()
    assert "appleworm-git-push-relay.sh" in self_audit
    assert "git branch --show-current" in self_audit
    assert "appleworm-git-push-relay.sh" in deploy
    assert "git push origin HEAD:main >/dev/null 2>&1 || true" not in deploy
    assert "appleworm-git-push-relay.sh" in relay


def test_normalize_probe_branch_always_probes_the_autonomous_main_line():
    """RED/GREEN: a work branch parked on the runtime tree must not steer the divergence probe.

    Regression for 2026-10-27: the tree was checked out on research-webkit-CVE-2026-86922
    (no such ref exists on GitHub), so `git fetch +branch:audit_ref` FAILED every cycle
    AND `rev-list origin/<branch>..HEAD` silently resolved to empty -- the push finding
    reported "branch ... could not be refreshed" while the autonomous main line was fully
    synced (main == origin/main == HEAD).
    """
    mod = load_self_audit()
    assert mod.normalize_probe_branch("") == "main"
    assert mod.normalize_probe_branch("HEAD") == "main"
    assert mod.normalize_probe_branch("main") == "main"
    assert mod.normalize_probe_branch("research-webkit-CVE-2026-86922") == "main"
    assert mod.normalize_probe_branch("photos-storage-variant") == "main"


def test_probe_branch_is_not_the_local_checkout_branch():
    """Must-still-fail anchor: the probe must use normalize_probe_branch, not the raw local name."""
    source = Path(__file__).with_name("self_audit.py").read_text()
    assert "normalize_probe_branch(sh(" in source


def test_push_health_graces_fresh_unpushed_commit():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "git@github.com:hazcod/appleworm.git",
        "origin",
        "main",
        "OK",
        "OK",
        "1",
        "git@github.com:hazcod/appleworm.git",
        push_dry_run="FAIL",
        push_grace_sec=300,
        unpushed_age_sec=42,
    )
    assert got[0] == "OK"
    assert "grace" in got[2]


def test_push_health_warns_after_unpushed_grace():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "git@github.com:hazcod/appleworm.git",
        "origin",
        "main",
        "OK",
        "OK",
        "1",
        "git@github.com:hazcod/appleworm.git",
        push_dry_run="FAIL",
        push_grace_sec=300,
        unpushed_age_sec=301,
    )
    assert got[0] == "WARN"
    assert "dry-run push failed" in got[2]


def test_push_unpushed_state_uses_first_observed_signature():
    mod = load_self_audit()
    state, age = mod.update_push_unpushed_state({}, "main", "1", "abc1234", 1000)
    assert age == 0
    assert state["first_seen"] == 1000
    state2, age2 = mod.update_push_unpushed_state(state, "main", "1", "abc1234", 1300)
    assert state2["first_seen"] == 1000
    assert age2 == 300
    state3, age3 = mod.update_push_unpushed_state(state2, "main", "1", "def5678", 1400)
    assert state3["first_seen"] == 1400
    assert age3 == 0


def test_push_health_warns_when_relay_managed_tree_is_dirty():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "git@github.com:hazcod/appleworm.git",
        "origin",
        "main",
        "FAIL",
        "FAIL",
        "",
        "git@github.com:hazcod/appleworm.git",
        relay_synced=True,
        dirty=True,
    )
    assert got[0] == "WARN"
    assert "unrelayed local edits" in got[2]


def test_push_health_accepts_m2_ssh_origin():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "git@github.com:hazcod/appleworm.git",
        "origin",
        "main",
        "OK",
        "OK",
        "0",
        "git@github.com:hazcod/appleworm.git",
        relay_synced=False,
        dirty=False,
    )
    assert got[0] == "OK"
    assert "GitHub SSH" in got[2]


def test_push_health_warns_on_https_origin():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "https://github.com/hazcod/appleworm.git",
        "origin",
        "main",
        "OK",
        "OK",
        "0",
        "https://github.com/hazcod/appleworm.git",
        relay_synced=False,
        dirty=False,
    )
    assert got[0] == "WARN"
    assert "not GitHub SSH" in got[2]


def test_push_health_marks_disabled_local_https_origin_ok_non_authoritative():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "https://github.com/hazcod/appleworm.git",
        "origin",
        "main",
        "OK",
        "OK",
        "0",
        "https://github.com/hazcod/appleworm.git",
        relay_synced=False,
        dirty=False,
        local_disabled=True,
    )
    assert got[0] == "OK"
    assert "local disabled checkout origin is non-authoritative" in got[2]
    assert "M2 runtime origin is authoritative" in got[2]


def test_focus_covers_memory_corruption_frames():
    mod = load_self_audit()
    assert mod.focus_covers_memory_corruption("prefer-memory")
    assert mod.focus_covers_memory_corruption("memory-safety-codec,type-confusion,integer-overflow")
    assert not mod.focus_covers_memory_corruption("tcc/sandbox-data,privileged-sink")


def test_save_state_appends_with_go_contract_and_agent_status(tmp_path, monkeypatch):
    mod = load_self_audit()
    mod.APPLEWORM_MEM = "/tmp/fake-appleworm-mem"
    mod.HUNT_LOG = str(tmp_path / "data" / "hunt_events.jsonl")
    calls = []
    payloads = []

    def fake_run(cmd, **_kwargs):
        calls.append(cmd)
        if "--payload-file" in cmd:
            with open(cmd[cmd.index("--payload-file") + 1]) as fh:
                payloads.append(json.load(fh))
        return CompletedProcess(cmd, 0)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    # Big enough to exceed macOS ARG_MAX (1 MiB) if it were passed on argv.
    big = {"fp%05d" % i: {"detail": "x" * 200} for i in range(8000)}
    mod.save_state({"cycle": 7, "alert_fingerprint_slack_ts": big})

    assert calls
    cmd = calls[0]
    assert cmd[:3] == ["/tmp/fake-appleworm-mem", "hunt-log", "append"]
    assert cmd[cmd.index("--type") + 1] == "audit/tick"
    assert cmd[cmd.index("--project") + 1] == "self_audit_state,agent_status"
    assert "--payload" not in cmd, "payload must not travel on argv"
    assert sum(len(a) for a in cmd) < 4096, "argv must stay small regardless of state size"
    assert not os.path.exists(cmd[cmd.index("--payload-file") + 1]), "payload temp file must be removed"
    payload = payloads[0]
    assert payload["cycle"] == 7
    assert len(payload["alert_fingerprint_slack_ts"]) == 8000
    assert "raw_state" not in payload, "state must be carried once, not duplicated"


def test_write_focus_projects_through_hunt_log(tmp_path, monkeypatch):
    mod = load_self_audit()
    data = tmp_path / "data"
    mod.HUNT_LOG = str(data / "hunt_events.jsonl")
    mod.FOCUS = str(data / "focus.json")

    def fake_append(event_type, payload, projections):
        assert event_type == "focus/rotate"
        assert projections == ["focus", "agent_status"]
        data.mkdir(parents=True, exist_ok=True)
        (data / "hunt_events.jsonl").write_text(json.dumps({"type": event_type, "payload": payload}) + "\n", encoding="utf-8")
        (data / "focus.json").write_text(json.dumps(payload) + "\n", encoding="utf-8")
        (data / "agent_status.json").write_text(json.dumps({"schema": "appleworm.agent_status/v1"}) + "\n", encoding="utf-8")

    monkeypatch.setattr(mod, "append_hunt_log_go", fake_append)

    mod.write_focus("prefer-memory", "self-audit frame rotation")

    doc = json.loads((data / "focus.json").read_text(encoding="utf-8"))
    assert doc["focus"] == "prefer-memory"
    assert doc["reason"] == "self-audit frame rotation"
    assert json.loads((data / "hunt_events.jsonl").read_text(encoding="utf-8").splitlines()[0])["type"] == "focus/rotate"
    assert json.loads((data / "agent_status.json").read_text(encoding="utf-8"))["schema"] == "appleworm.agent_status/v1"


def test_overseer_report_health_ok_on_clean_report():
    mod = load_self_audit()
    got = mod.classify_overseer_report_health(":wrench: APPLEWORM overseer change:\nVerification passed.\n")
    assert got[0] == "OK"


def test_overseer_report_health_ok_when_stale_doctor_warn_but_live_doctor_healthy():
    # A doctor WARN preserved in an older overseer report must not block deploy if the live
    # doctor is healthy now. Observed 2026-07-31: the unbanked-finding WARN kept the deploy gate
    # at EXIT=1 even after the fix was deployed and M2 doctor passed.
    mod = load_self_audit()
    mod.live_doctor_healthy = lambda: True
    text = (
        ":wrench: APPLEWORM overseer change:\n"
        "doctor WARN: [WARN] unbanked asserted findings — 4 observation(s) asserting a finding\n"
    )
    got = mod.classify_overseer_report_health(text)
    assert got[0] == "OK", got


def test_overseer_report_health_warn_when_doctor_warn_and_live_doctor_unhealthy():
    # If the live doctor is still unhealthy, the preserved WARN stays blocking.
    mod = load_self_audit()
    mod.live_doctor_healthy = lambda: False
    text = (
        ":wrench: APPLEWORM overseer change:\n"
        "doctor WARN: [WARN] unbanked asserted findings — 4 observation(s) asserting a finding\n"
    )
    got = mod.classify_overseer_report_health(text)
    assert got[0] == "WARN", got


def test_self_audit_posts_doctor_recovery_once_per_failure_occurrence():
    mod = load_self_audit()
    prev_alert = (
        "WARN",
        "appleworm-mem",
        "doctor WARN: [WARN] Tart VM health — missing SIP-on smoke; "
        "[WARN] runtime source dirty — 1 dirty row",
    )
    cur_alert = (
        "WARN",
        "appleworm-mem",
        "doctor WARN: [WARN] runtime source dirty — 1 dirty row",
    )

    prev = mod.self_audit_recovery_active_records([prev_alert], 100)
    cur = mod.self_audit_recovery_active_records([cur_alert], 200)

    due, posted = mod.self_audit_due_recoveries(prev, cur, {}, 210)
    assert len(due) == 1
    assert "tart vm health" in due[0][1]
    assert "runtime source dirty" not in due[0][1]
    posted = mod.self_audit_mark_recoveries_posted(due, posted, 210)

    due, posted = mod.self_audit_due_recoveries(prev, cur, posted, 220)
    assert due == []

    regressed = mod.self_audit_recovery_active_records([prev_alert], 300)
    recovered_again = mod.self_audit_recovery_active_records([cur_alert], 400)
    due, _ = mod.self_audit_due_recoveries(regressed, recovered_again, posted, 410)
    assert len(due) == 1
    assert "tart vm health" in due[0][1]


def test_self_audit_does_not_recover_doctor_fail_when_check_label_persists():
    mod = load_self_audit()
    prev_alert = (
        "CRIT",
        "appleworm-mem",
        "doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
        "routed blocker=sipon-ipsw-packer-failed: inspect Packer log",
    )
    cur_alert = (
        "CRIT",
        "appleworm-mem",
        "doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
        "routed blocker=ipsw-created-guest-agent-verify-failed: Guest Agent unavailable",
    )

    prev = mod.self_audit_recovery_active_records([prev_alert], 100)
    cur = mod.self_audit_recovery_active_records([cur_alert], 200)
    due, _ = mod.self_audit_due_recoveries(prev, cur, {}, 210)

    assert due == []


def test_self_audit_does_not_recover_legacy_doctor_text_when_check_label_persists():
    mod = load_self_audit()
    legacy_identity = (
        "CRIT:appleworm-mem:doctor FAIL: [FAIL] Tart VM health — "
        "host=27.0/26A5421a | routed blocker=sipon-ipsw-packer-failed"
    )
    prev = {
        mod.self_audit_recovery_identity_fingerprint(legacy_identity): {
            "identity": legacy_identity,
            "identities": [legacy_identity],
            "key": "appleworm-mem",
            "detail": (
                "doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
                "routed blocker=sipon-ipsw-packer-failed"
            ),
            "last_seen_unix": 100,
        }
    }
    cur = mod.self_audit_recovery_active_records([
        (
            "CRIT",
            "appleworm-mem",
            "doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
            "routed blocker=sipon-ipsw-packer-interrupted",
        )
    ], 200)

    due, _ = mod.self_audit_due_recoveries(prev, cur, {}, 210)

    assert due == []


def test_self_audit_does_not_recover_generic_doctor_while_any_doctor_check_persists():
    mod = load_self_audit()
    prev = {
        mod.self_audit_recovery_identity_fingerprint("CRIT:appleworm-mem:doctor FAIL"): {
            "identity": "CRIT:appleworm-mem:doctor FAIL",
            "key": "appleworm-mem",
            "detail": "doctor FAIL",
            "last_seen_unix": 100,
        }
    }
    cur = mod.self_audit_recovery_active_records([
        (
            "CRIT",
            "appleworm-mem",
            "doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
            "routed blocker=ipsw-created-guest-agent-verify-failed",
        )
    ], 200)

    due, _ = mod.self_audit_due_recoveries(prev, cur, {}, 210)

    assert due == []


def test_self_audit_recovers_generic_doctor_when_current_same_key_is_not_doctor():
    mod = load_self_audit()
    prev = {
        mod.self_audit_recovery_identity_fingerprint("CRIT:appleworm-mem:doctor FAIL"): {
            "identity": "CRIT:appleworm-mem:doctor FAIL",
            "key": "appleworm-mem",
            "detail": "doctor FAIL",
            "last_seen_unix": 100,
        }
    }
    cur = {
        mod.self_audit_recovery_identity_fingerprint("WARN:appleworm-mem:manual maintenance window active"): {
            "identity": "WARN:appleworm-mem:manual maintenance window active",
            "key": "appleworm-mem",
            "detail": "manual maintenance window active",
            "last_seen_unix": 200,
        }
    }

    due, _ = mod.self_audit_due_recoveries(prev, cur, {}, 210)

    assert len(due) == 1
    assert "Resolved: appleworm-mem doctor" in due[0][1]


def test_self_audit_recovery_line_labels_legacy_doctor_text():
    mod = load_self_audit()
    legacy_identity = (
        "CRIT:appleworm-mem:doctor FAIL: [FAIL] Tart VM health — "
        "host=27.0/26A5421a | routed blocker=sipon-ipsw-packer-failed"
    )
    line = mod.self_audit_recovery_line({
        "identity": legacy_identity,
        "key": "appleworm-mem",
        "detail": "doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a",
    })

    assert "Resolved: appleworm-mem doctor: tart vm health" in line


def test_self_audit_recovery_suppresses_maintenance_runtime_keys():
    mod = load_self_audit()
    prev = mod.self_audit_recovery_active_records([
        ("CRIT", "appleworm-mem", "doctor FAIL: [FAIL] live overseer singleton — 0 pid(s)"),
    ], 100)

    due, _ = mod.self_audit_due_recoveries(prev, {}, {}, 120, {"appleworm-mem"})

    assert due == []


def test_self_audit_cli_health_checks_disable_slack_by_default():
    source = Path(__file__).with_name("self_audit.py").read_text()
    assert "--no-slack" in source
    assert 'os.environ.get("APPLEWORM_SELF_AUDIT_SLACK", "0")' in source
    assert 'SLACK_ENABLED = True' in source
    assert "((args.strict or args.deploy_gate) and not args.slack)" in source
    assert "SLACK_ENABLED = False" in source
    assert "audit_locked(ingest_logs=not args.deploy_gate)" in source


def test_deploy_gate_runs_self_audit_without_slack():
    source = Path(__file__).with_name("deploy-m2.sh").read_text()
    assert re.search(
        r"env APPLEWORM_SELF_AUDIT_SLACK=0 APPLEWORM_JACKALOPE_AUTOFIX=0(?: APPLEWORM_DEPLOY_ALLOW_DIRTY=\"\$\{APPLEWORM_DEPLOY_ALLOW_DIRTY:-0\}\")?"
        r"(?: APPLEWORM_DEPLOY_GATE_BASELINE=\"\$\{APPLEWORM_DEPLOY_GATE_BASELINE:-data/self_audit_summary\.pre-deploy\.json\}\")? python3 scripts/self_audit\.py --deploy-gate",
        source,
    )


def test_self_audit_slack_respects_disabled_flag():
    mod = load_self_audit()
    called = []
    mod.SLACK_ENABLED = False
    mod.webhook = lambda: called.append("webhook") or "http://127.0.0.1/never"

    assert mod.slack(":warning: should not send") is False

    assert called == []


def test_self_audit_alert_reminder_env_cannot_shorten_below_24h():
    old = os.environ.get("APPLEWORM_SELF_AUDIT_ALERT_REMINDER_SEC")
    os.environ["APPLEWORM_SELF_AUDIT_ALERT_REMINDER_SEC"] = "3600"
    try:
        mod = load_self_audit()
    finally:
        if old is None:
            os.environ.pop("APPLEWORM_SELF_AUDIT_ALERT_REMINDER_SEC", None)
        else:
            os.environ["APPLEWORM_SELF_AUDIT_ALERT_REMINDER_SEC"] = old

    assert mod.SELF_AUDIT_ALERT_REMINDER_SEC == 24 * 3600

    alert = ("WARN", "appleworm-mem", "doctor WARN: [WARN] payout loop open — 29 confirmed finding artifact(s)")
    due, posted = mod.self_audit_due_alerts([alert], {}, 100)
    assert due == [alert]
    posted = mod.self_audit_mark_alerts_posted(due, posted, 100)
    due, posted = mod.self_audit_due_alerts([alert], posted, 100 + 3600)
    assert due == []


def test_local_disabled_ignores_only_tart_doctor_failures():
    mod = load_self_audit()
    tart = "[FAIL] Tart VM health - host=26.5.2/25F84 configured bases missing"
    other = "[FAIL] lease store round-trips"

    rc, kept, ignored = mod.filter_local_disabled_doctor_failures(1, [tart], True)
    assert rc == 0
    assert kept == []
    assert ignored == [tart]

    rc, kept, ignored = mod.filter_local_disabled_doctor_failures(1, [tart, other], True)
    assert rc == 1
    assert kept == [other]
    assert ignored == [tart]

    rc, kept, ignored = mod.filter_local_disabled_doctor_failures(1, [tart], False)
    assert rc == 1
    assert kept == [tart]
    assert ignored == []


def test_audit_locked_serializes_audit_state(tmp_path):
    mod = load_self_audit()
    mod.STATE_LOCK = str(tmp_path / "data" / "self_audit_state.lock")
    calls = []
    mod.ingest_feedback_logs = lambda: calls.append("ingest")
    mod.audit = lambda: calls.append("audit")

    assert mod.audit_locked(ingest_logs=True)

    assert calls == ["ingest", "audit"]


def test_audit_locked_bounds_concurrent_lock_wait(tmp_path, monkeypatch):
    mod = load_self_audit()
    mod.STATE_LOCK = str(tmp_path / "data" / "self_audit_state.lock")
    mod.SELF_AUDIT_LOCK_TIMEOUT_SEC = 0.01
    calls = []
    mod.audit = lambda: calls.append("audit")

    def always_busy(_lock, _flags):
        raise BlockingIOError()

    monkeypatch.setattr(mod.fcntl, "flock", always_busy)

    started = time.monotonic()
    assert not mod.audit_locked()
    assert time.monotonic() - started < 0.5
    assert calls == []


def test_self_audit_flapping_alerts_after_repeated_transitions():
    mod = load_self_audit()
    st = {}
    lines, events, last = mod.self_audit_flap_lines(st, [("CRIT", "runner", "dead")], [], 100)
    assert lines == []
    st = {"flap_events": events, "flap_slack_ts": last}
    lines, events, last = mod.self_audit_flap_lines(st, [], ["runner"], 200)
    assert lines == []
    st = {"flap_events": events, "flap_slack_ts": last}
    lines, events, last = mod.self_audit_flap_lines(st, [("CRIT", "runner", "dead")], [], 300)
    assert lines == []
    st = {"flap_events": events, "flap_slack_ts": last}
    lines, events, last = mod.self_audit_flap_lines(st, [], ["runner"], 400)
    assert len(lines) == 1
    assert "flapping" in lines[0]
    assert "Hunter process" in lines[0]
    assert last["runner"] == 400


def test_self_audit_flapping_respects_cooldown():
    mod = load_self_audit()
    st = {
        "flap_events": {"runner": [100, 200, 300]},
        "flap_slack_ts": {"runner": 350},
    }
    lines, events, last = mod.self_audit_flap_lines(st, [], ["runner"], 400)
    assert lines == []
    assert last["runner"] == 350
    assert events["runner"] == [100, 200, 300, 400]


def test_self_audit_slack_plan_suppresses_maintenance_liveness_only():
    mod = load_self_audit()
    findings = [
        ("CRIT", "runner", "hunt-orchestrator.mjs DEAD"),
        ("CRIT", "overseer", "overseer DEAD"),
        ("CRIT", "appleworm-mem", "doctor FAIL"),
        ("WARN", "disk", "1GB free"),
    ]

    new_alerts, _, _, effective = mod.self_audit_slack_plan(
        set(), findings, [], 0, {"runner", "overseer", "appleworm-mem"}
    )

    assert [(lvl, key) for (lvl, key, _) in new_alerts] == [("WARN", "disk")]
    assert effective == {"disk"}

    _, _, recovered, effective = mod.self_audit_slack_plan(
        {"runner", "overseer", "appleworm-mem"}, findings, [], 0, {"runner", "overseer", "appleworm-mem"}
    )
    assert recovered == []
    assert effective == {"disk"}


def test_self_audit_suppresses_runtime_health_just_after_maintenance_marker():
    mod = load_self_audit()
    mod.MAINTENANCE_RESTART_GRACE_SEC = 300

    active, detail = mod.maintenance_recent_from_state(
        {"maintenance_active_ts": 100, "maintenance_detail": "deploy-m2 runtime restart"},
        360,
    )
    assert active
    assert "260s/300s" in detail

    active, _ = mod.maintenance_recent_from_state(
        {"maintenance_active_ts": 100, "maintenance_detail": "deploy-m2 runtime restart"},
        401,
    )
    assert not active

    findings = [
        ("CRIT", "overseer", "overseer DEAD"),
        ("CRIT", "appleworm-mem", "doctor FAIL"),
        ("WARN", "disk", "1GB free"),
    ]
    new_alerts, _, _, effective = mod.self_audit_slack_plan(
        set(), findings, [], 0, {"runner", "overseer", "appleworm-mem"}
    )
    assert [(lvl, key) for (lvl, key, _) in new_alerts] == [("WARN", "disk")]
    assert effective == {"disk"}


def test_self_audit_suppresses_runtime_health_from_recent_marker_log(tmp_path):
    mod = load_self_audit()
    mod.MAINTENANCE_RESTART_GRACE_SEC = 300
    mod.LOG = str(tmp_path / "self-audit.log")
    ts = int(time.time())
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts - 180))
    # The restart origin is what the window ages against, so the fixture derives it from
    # the run clock instead of freezing a literal that is permanently expired.
    origin = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts - 180))
    Path(mod.LOG).write_text(
        f"{stamp} HEALTH CRIT || CRIT:runner hunt-orchestrator.mjs DEAD | "
        "WARN:appleworm-mem doctor WARN: [WARN] live overseer singleton -- 0 runner pid(s); "
        f"deploy maintenance restart marker age=35s deploy-m2 runtime restart {origin}\n"
    )

    active, detail = mod.maintenance_recent_from_log(ts)
    assert active
    assert "180s/300s" in detail
    assert "marker age" not in detail

    findings = [
        ("CRIT", "overseer", "overseer DEAD"),
        ("CRIT", "appleworm-mem", "doctor FAIL"),
    ]
    new_alerts, _, _, effective = mod.self_audit_slack_plan(
        set(), findings, [], 0, {"overseer", "appleworm-mem"} if active else set()
    )
    assert new_alerts == []
    assert effective == set()


def test_liveness_finding_treats_active_maintenance_restart_as_expected():
    mod = load_self_audit()

    level, detail = mod.probe_liveness_finding(
        "hunt-orchestrator.mjs",
        False,
        maintenance_active=True,
        maintenance_detail="deploy-m2 runtime restart marker age 35s/300s",
    )
    assert level == "OK"
    assert "restart in progress" in detail
    assert "deploy-m2 runtime restart" in detail

    # Opposite edge: without an active maintenance marker, a completed negative
    # probe remains a hard health failure.
    level, detail = mod.probe_liveness_finding("hunt-orchestrator.mjs", False)
    assert level == "CRIT"
    assert detail == "hunt-orchestrator.mjs DEAD"


def test_maintenance_window_is_one_authority_for_findings_and_slack():
    """A run may not classify a process DEAD while suppressing that same alert."""
    mod = load_self_audit()
    mod.MAINTENANCE_RESTART_GRACE_SEC = 300
    st = {"maintenance_active_ts": 100, "maintenance_detail": "deploy-m2 runtime restart"}

    # Marker file already expired, but this run still knows a deploy restart is settling.
    active, detail = mod.maintenance_window(st, 231, marker=(False, ""))
    assert active
    assert "131s/300s" in detail
    level, liveness_detail = mod.probe_liveness_finding(
        "overseer", False, maintenance_active=active, maintenance_detail=detail
    )
    assert level == "OK"
    assert "restart in progress" in liveness_detail

    # Opposite edge: no marker, no recent state, no log evidence -> a completed negative
    # probe is still a hard CRIT and must reach both the summary and Slack.
    mod.LOG = "/nonexistent/self-audit.log"
    active, detail = mod.maintenance_window({}, 231, marker=(False, ""))
    assert not active
    assert detail == ""
    level, liveness_detail = mod.probe_liveness_finding(
        "overseer", False, maintenance_active=active, maintenance_detail=detail
    )
    assert level == "CRIT"
    assert liveness_detail == "overseer DEAD"


def test_maintenance_log_evidence_ages_against_restart_origin(tmp_path):
    """A re-echoed suppression line cannot extend its own maintenance window."""
    mod = load_self_audit()
    mod.MAINTENANCE_RESTART_GRACE_SEC = 300
    mod.LOG = str(tmp_path / "self-audit.log")
    ts = int(time.time())
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts - 10))
    stale_origin = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts - 2000))
    Path(mod.LOG).write_text(
        f"{stamp} suppressing runtime-health Slack during maintenance restart: "
        f"deploy-m2 runtime restart {stale_origin} marker age 177s/300s last seen 9s/300s ago\n"
    )

    # Line is 10s old, but the restart it announces happened 2000s ago -> expired.
    active, _ = mod.maintenance_recent_from_log(ts)
    assert not active

    # Opposite edge: the same shape with a fresh restart origin still suppresses.
    fresh_origin = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts - 120))
    Path(mod.LOG).write_text(
        f"{stamp} suppressing runtime-health Slack during maintenance restart: "
        f"deploy-m2 runtime restart {fresh_origin} marker age 100s/300s\n"
    )
    active, detail = mod.maintenance_recent_from_log(ts)
    assert active
    assert "120s/300s" in detail


def test_audit_does_not_report_overseer_dead_in_deploy_restart_tail(tmp_path, monkeypatch):
    mod = load_self_audit()

    summary = minimal_audit_summary_for_repo_vaddr(
        mod,
        tmp_path,
        monkeypatch,
        [],
        extra_patches={
            "overseer_process_live": lambda: False,
            "maintenance_recent_from_state": lambda *a, **k: (
                True,
                "deploy-m2 runtime restart 2026-09-10T15:33:50Z last seen 131s/300s ago",
            ),
        },
    )

    rows = [row for row in summary["findings"] if row["key"] == "overseer"]
    assert len(rows) == 1
    assert rows[0]["level"] == "OK"
    assert "restart in progress" in rows[0]["detail"]


def test_audit_still_reports_overseer_dead_without_maintenance_evidence(tmp_path, monkeypatch):
    mod = load_self_audit()

    summary = minimal_audit_summary_for_repo_vaddr(
        mod,
        tmp_path,
        monkeypatch,
        [],
        extra_patches={
            "overseer_process_live": lambda: False,
            "load_state": lambda: {
                "cycle": 7,
                "cycle_stall": 0,
                "liveness_absent_since": {"overseer": 199000},
            },
        },
    )

    rows = [row for row in summary["findings"] if row["key"] == "overseer"]
    assert len(rows) == 1
    assert rows[0]["level"] == "CRIT"
    assert "overseer DEAD" in rows[0]["detail"]


def test_self_audit_recent_marker_log_suppression_does_not_self_refresh(tmp_path):
    mod = load_self_audit()
    mod.MAINTENANCE_RESTART_GRACE_SEC = 300
    mod.LOG = str(tmp_path / "self-audit.log")
    ts = int(time.time())
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts - 10))
    Path(mod.LOG).write_text(
        f"{stamp} suppressing runtime-health Slack during maintenance restart: "
        f"deploy restart evidence in self-audit log at {stamp}, 10s/300s ago\n"
    )

    active, detail = mod.maintenance_recent_from_log(ts)
    assert not active
    assert detail == ""


def test_self_audit_finding_json_preserves_coverage_flat_metadata():
    mod = load_self_audit()
    row = mod.self_audit_finding_to_json((
        "WARN",
        "exploration",
        "coverage cells flat at 5246 16 ticks",
        "coverage-flat",
        {"coverage_cells": 5246, "flat_ticks": 16},
    ))
    assert row["level"] == "WARN"
    assert row["key"] == "exploration"
    assert row["code"] == "coverage-flat"
    assert row["coverage_cells"] == 5246
    assert row["flat_ticks"] == 16


def test_self_audit_slack_plan_pages_after_maintenance_expires():
    mod = load_self_audit()
    findings = [
        ("CRIT", "runner", "hunt-orchestrator.mjs DEAD"),
        ("CRIT", "appleworm-mem", "doctor FAIL"),
    ]

    new_alerts, _, _, effective = mod.self_audit_slack_plan(set(), findings, [], 0)

    assert {(lvl, key) for (lvl, key, _) in new_alerts} == {
        ("CRIT", "appleworm-mem"),
        ("CRIT", "runner"),
    }
    assert effective == {"appleworm-mem", "runner"}


def test_self_audit_due_alerts_rate_limits_identical_doctor_warn():
    mod = load_self_audit()
    alert = ("WARN", "appleworm-mem", "doctor WARN: [WARN] payout loop open — 29 confirmed finding artifact(s)")
    variant = (
        "WARN",
        "appleworm-mem",
        "doctor WARN: [WARN] payout loop open — 29 confirmed finding(s) but 2 Apple verdict(s) recorded",
    )

    due, posted = mod.self_audit_due_alerts([alert], {}, 100)
    assert due == [alert]
    posted = mod.self_audit_mark_alerts_posted(due, posted, 100)

    due, posted = mod.self_audit_due_alerts([alert], posted, 100 + 3600)
    assert due == []

    due, posted = mod.self_audit_due_alerts([variant], posted, 100 + 3600)
    assert due == []

    changed = ("WARN", "appleworm-mem", "doctor WARN: [WARN] runtime source dirty — 1 dirty row")
    due, posted = mod.self_audit_due_alerts([changed], posted, 100 + 3600)
    assert due == [changed]

    due, posted = mod.self_audit_due_alerts([variant], posted, 100 + mod.SELF_AUDIT_ALERT_REMINDER_SEC)
    assert due == [variant]


def test_self_audit_due_alerts_rate_limits_doctor_warn_count_and_order_drift():
    mod = load_self_audit()
    alert = (
        "WARN",
        "appleworm-mem",
        "doctor WARN: [WARN] payout loop open — 29 confirmed finding(s) but 2 Apple verdict(s) recorded; "
        "[WARN] memory anomaly watch — 29 findings, hottest lead appleworm-issue_doctor-payout_loop_open=3",
    )
    reordered = (
        "WARN",
        "appleworm-mem",
        "doctor WARN: [WARN] memory anomaly watch — 45 findings, hottest lead appleworm-issue_doctor-payout_loop_open=6; "
        "[WARN] payout loop open — 45 confirmed finding(s) but 0 Apple verdict(s) recorded",
    )

    due, posted = mod.self_audit_due_alerts([alert], {}, 100)
    assert due == [alert]
    posted = mod.self_audit_mark_alerts_posted(due, posted, 100)

    due, posted = mod.self_audit_due_alerts([reordered], posted, 100 + 3600)
    assert due == []


def test_self_audit_due_alerts_rate_limits_doctor_fail_tart_age_and_blocker_drift():
    mod = load_self_audit()
    alert = (
        "CRIT",
        "appleworm-mem",
        "doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
        "blockers=macos-27.0-26a5416b-sipoff latest verify-vm smoke is stale age=45h36m4s max=24h0m0s | "
        "routed blocker=sipon-ipsw-packer-verify-failed",
    )
    same_check_new_detail = (
        "CRIT",
        "appleworm-mem",
        "doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
        "blockers=macos-27.0-26a5416b-sipoff latest verify-vm smoke is stale age=46h2m11s max=24h0m0s | "
        "routed blocker=sipon-ipsw-packer-failed",
    )

    due, posted = mod.self_audit_due_alerts([alert], {}, 100)
    assert due == [alert]
    posted = mod.self_audit_mark_alerts_posted(due, posted, 100)

    due, posted = mod.self_audit_due_alerts([same_check_new_detail], posted, 100 + 3600)
    assert due == []

    old_full_detail_posted = {
        mod.self_audit_legacy_alert_fingerprint(alert): {
            "last_unix": 100,
            "level": alert[0],
            "key": alert[1],
            "detail": alert[2],
            "identity": "%s:%s:%s" % (alert[0], alert[1], mod.self_audit_alert_detail(alert[2])),
        }
    }
    due, migrated = mod.self_audit_due_alerts([same_check_new_detail], old_full_detail_posted, 100 + 3600)
    assert due == []
    assert mod.self_audit_alert_fingerprint(same_check_new_detail) in migrated

    different_check = (
        "CRIT",
        "appleworm-mem",
        "doctor FAIL: [FAIL] live hunter singleton — 0 pid(s):",
    )
    due, posted = mod.self_audit_due_alerts([different_check], posted, 100 + 3600)
    assert due == [different_check]

    due, posted = mod.self_audit_due_alerts([same_check_new_detail], posted, 100 + mod.SELF_AUDIT_ALERT_REMINDER_SEC)
    assert due == [same_check_new_detail]


def test_self_audit_due_alerts_migrates_old_doctor_warn_hashes():
    mod = load_self_audit()
    old = ("WARN", "appleworm-mem", "doctor WARN: [WARN] payout loop open — 29 confirmed finding artifact(s)")
    current = (
        "WARN",
        "appleworm-mem",
        "doctor WARN: [WARN] payout loop open — 29 confirmed finding artifact(s) await Apple outcome feedback",
    )
    posted = {
        "old-full-detail-hash": {
            "last_unix": 100,
            "level": old[0],
            "key": old[1],
            "detail": old[2],
        }
    }

    due, posted = mod.self_audit_due_alerts([current], posted, 100 + 3600)
    assert due == []
    fp = mod.self_audit_alert_fingerprint(current)
    assert fp in posted
    assert posted[fp]["last_unix"] == 100
    assert posted[fp]["migrated"] is True


def test_self_audit_due_alerts_migrates_single_label_doctor_warn_to_aggregate():
    mod = load_self_audit()
    old = ("WARN", "appleworm-mem", "doctor WARN: [WARN] payout loop open — 29 confirmed finding artifact(s)")
    current = (
        "WARN",
        "appleworm-mem",
        "doctor WARN: [WARN] payout loop open — 45 confirmed finding(s) but 0 Apple verdict(s) recorded; "
        "[WARN] memory anomaly watch — 45 findings, hottest lead appleworm-issue_doctor-payout_loop_open=6",
    )
    posted = {
        mod.self_audit_alert_fingerprint(old): {
            "last_unix": 100,
            "level": old[0],
            "key": old[1],
            "detail": old[2],
            "identity": mod.self_audit_alert_identity(old),
        }
    }

    due, posted = mod.self_audit_due_alerts([current], posted, 100 + 3600)
    assert due == []
    fp = mod.self_audit_alert_fingerprint(current)
    assert fp in posted
    assert posted[fp]["last_unix"] == 100
    assert posted[fp]["migrated"] is True


def test_self_audit_due_alerts_migrates_legacy_timestamp_hashes():
    mod = load_self_audit()
    alert = ("WARN", "appleworm-mem", "doctor WARN: [WARN] payout loop open — 29 confirmed finding artifact(s)")
    legacy_fp = mod.self_audit_legacy_alert_fingerprint(alert)
    posted = {legacy_fp: 100}

    due, posted = mod.self_audit_due_alerts([alert], posted, 100 + 3600)

    assert due == []
    fp = mod.self_audit_alert_fingerprint(alert)
    assert fp in posted
    assert posted[fp]["last_unix"] == 100
    assert posted[fp]["migrated"] is True


def test_self_audit_seed_seen_alerts_does_not_count_as_posted():
    mod = load_self_audit()
    alert = ("WARN", "appleworm-mem", "doctor WARN: [WARN] payout loop open — 29 confirmed finding artifact(s)")

    posted = mod.self_audit_seed_seen_alerts([alert], {}, 100)

    due, posted = mod.self_audit_due_alerts([alert], posted, 100 + 3600)
    assert due == [alert]
    posted = mod.self_audit_mark_alerts_posted(due, posted, 100 + 3600)

    due, posted = mod.self_audit_due_alerts([alert], posted, 100 + 7200)
    assert due == []


def test_maintenance_restart_marker_fresh_and_stale(tmp_path):
    mod = load_self_audit()
    marker = tmp_path / "APPLEWORM_MAINTENANCE_RESTART"
    marker.write_text("deploy-m2 runtime restart\n")
    mod.MAINTENANCE_RESTART_MARKER = str(marker)
    mod.MAINTENANCE_RESTART_GRACE_SEC = 60
    mod.now = lambda: 1000

    os.utime(marker, (995, 995))
    active, detail = mod.maintenance_restart_marker()
    assert active
    assert "deploy-m2 runtime restart" in detail

    os.utime(marker, (900, 900))
    active, detail = mod.maintenance_restart_marker()
    assert not active
    assert detail == ""


def test_deploy_gate_warn_maintenance_restart_atoms_nonblocking_only_when_fresh():
    mod = load_self_audit()
    line = (
        "WARN:appleworm-mem doctor WARN: "
        "[WARN] payout loop open — 67 confirmed finding artifact(s) await Apple outcome feedback; "
        "[WARN] live hunter singleton — 0 pid(s): ; deploy maintenance restart marker age=36s deploy-m2 runtime restart 2026-07-18T12:47:48Z"
    )
    assert mod.deploy_gate_warn_is_nonblocking(line, maintenance_active=True)
    assert not mod.deploy_gate_warn_is_nonblocking(line, maintenance_active=False)

    mixed = line + "; [WARN] runtime source dirty — 1 dirty/untracked row(s): M runner/overseer.mjs"
    assert not mod.deploy_gate_warn_is_nonblocking(mixed, maintenance_active=True)


def test_deploy_gate_warn_allows_pinned_host_exact_exemption():
    mod = load_self_audit()
    line = (
        "WARN:appleworm-mem doctor WARN: "
        "[WARN] Tart VM health — host=27.0/26A5388g | verification-target=26.6/25G72 (pinned) "
        "reason=host staged on 27.0/26A5388g beta; configured=macos-26.6-25g72-sipon present; "
        "warnings=host-exact exempt: bases pinned to 25G72"
    )
    assert mod.deploy_gate_warn_is_nonblocking(line, maintenance_active=False)


def test_deploy_gate_exempts_only_pre_existing_state_warn_keys(tmp_path):
    # 2026-10-17: a verified deploy was refused after a 20 min hunter drain because variant-stage-blocked and
    # shipping-blockers (queue/data state that existed hours before the deploy) were not on the exemption lists.
    mod = load_self_audit()
    mod.now = lambda: 100000
    mod.MAINTENANCE_RESTART_MARKER = str(tmp_path / "absent-marker")
    summary = tmp_path / "self_audit_summary.json"
    mod.SUMMARY = str(summary)
    write_summary(summary,
        "HEALTH WARN | cyc 1 | cov 5214\n"
        "WARN:variant-stage-blocked 1 variant staging lane(s) refused stage on host resource floor\n"
        "WARN:shipping-blockers 7 held: 1 held with UNCLASSIFIED blocker_class (typing gap)\n"
    )
    baseline = tmp_path / "self_audit_summary.pre-deploy.json"

    def write_baseline(rows, updated=100000 - 600):
        baseline.write_text(json.dumps({"updated_unix": updated, "findings": [{"level": lvl, "key": key, "detail": "d"} for lvl, key in rows]}))

    saved = os.environ.pop("APPLEWORM_DEPLOY_GATE_BASELINE", None)
    try:
        assert mod.summary_blocks_deploy()                                   # no baseline: unchanged behavior
        os.environ["APPLEWORM_DEPLOY_GATE_BASELINE"] = str(baseline)
        _deploy_gate_baseline_cases(mod, summary, baseline, write_baseline)
    finally:
        os.environ.pop("APPLEWORM_DEPLOY_GATE_BASELINE", None)
        if saved is not None:
            os.environ["APPLEWORM_DEPLOY_GATE_BASELINE"] = saved


def _deploy_gate_baseline_cases(mod, summary, baseline, write_baseline):
    write_baseline([("WARN", "variant-stage-blocked"), ("WARN", "shipping-blockers"), ("OK", "push")])
    assert not mod.summary_blocks_deploy()
    assert mod.summary_blocking_lines() == ["HEALTH WARN | cyc 1 | cov 5214"]

    write_baseline([("WARN", "variant-stage-blocked")])                      # shipping-blockers is new: it blocks
    assert mod.summary_blocks_deploy()
    assert any(line.startswith("WARN:shipping-blockers") for line in mod.summary_blocking_lines())

    write_baseline([("WARN", "variant-stage-blocked"), ("WARN", "shipping-blockers")], updated=100000 - 4 * 3600)
    assert mod.summary_blocks_deploy()                                       # stale baseline exempts nothing

    write_summary(summary, "HEALTH WARN | cyc 1 | cov 5214\nWARN:appleworm-mem doctor WARN: [WARN] runtime source dirty — 1 row\n")
    write_baseline([("WARN", "appleworm-mem")])                                   # code-health keys never take the exemption
    assert mod.summary_blocks_deploy()

    baseline.write_text("{not json")
    write_summary(summary, "HEALTH WARN | cyc 1 | cov 5214\nWARN:shipping-blockers 7 held\n")
    assert mod.summary_blocks_deploy()                                       # unreadable baseline exempts nothing


def test_summary_blocks_deploy_ignores_fresh_maintenance_liveness_atoms(tmp_path):
    mod = load_self_audit()
    marker = tmp_path / "APPLEWORM_MAINTENANCE_RESTART"
    marker.write_text("deploy-m2 runtime restart\n")
    mod.MAINTENANCE_RESTART_MARKER = str(marker)
    mod.MAINTENANCE_RESTART_GRACE_SEC = 300
    mod.now = lambda: 1000
    os.utime(marker, (970, 970))

    summary = tmp_path / "self_audit_summary.json"
    mod.SUMMARY = str(summary)
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 5214\n"
        "WARN:appleworm-mem doctor WARN: [WARN] payout loop open — 67 confirmed finding artifact(s); "
        "[WARN] live hunter singleton — 0 pid(s): ; deploy maintenance restart marker age=30s deploy-m2 runtime restart 2026-07-18T12:47:48Z\n"
    )
    assert not mod.summary_blocks_deploy()

    write_summary(summary,
        "HEALTH WARN | cyc 1 | cov 5214\n"
        "WARN:appleworm-mem doctor WARN: [WARN] payout loop open — 67 confirmed finding artifact(s); "
        "[WARN] live hunter singleton — 0 pid(s): ; deploy maintenance restart marker age=30s "
        "deploy-m2 runtime restart 2026-07-18T12:47:48Z; "
        "[WARN] live hunter workers — process probe unavailable\n"
    )
    assert not mod.summary_blocks_deploy()
    assert mod.summary_blocking_lines() == ["HEALTH WARN | cyc 1 | cov 5214"]

    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 5214\n"
        "WARN:appleworm-mem doctor WARN: [WARN] payout loop open — 67 confirmed finding artifact(s); "
        "[WARN] live hunter singleton — 0 pid(s): ; deploy maintenance restart marker age=30s deploy-m2 runtime restart 2026-07-18T12:47:48Z; "
        "[WARN] runtime source dirty — 1 dirty/untracked row(s): M runner/overseer.mjs\n"
    )
    assert mod.summary_blocks_deploy()
    assert any("runtime source dirty" in line for line in mod.summary_blocking_lines())

    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 5214\n"
        "WARN:appleworm-mem doctor WARN: [WARN] payout loop open — 67 confirmed finding artifact(s); "
        "[WARN] live hunter singleton — 0 pid(s): ; deploy maintenance restart marker age=301s deploy-m2 runtime restart 2026-07-18T12:47:48Z\n"
    )
    os.utime(marker, (600, 600))
    assert mod.summary_blocks_deploy()


def test_overseer_report_health_clears_stale_doctor_fail_when_live_doctor_healthy():
    mod = load_self_audit()
    mod.live_doctor_healthy = lambda: True
    got = mod.classify_overseer_report_health(
        ":stethoscope: APPLEWORM self-audit\n"
        ":rotating_light: appleworm-mem doctor\n"
        "Observed: doctor FAIL\n"
    )
    assert got[0] == "OK"


def test_package_status_context_uses_status_files_only():
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp())
    mod.ROOT = str(root)
    ready = root / "submissions" / "backupd-ready"
    sent = root / "submissions" / "already-sent"
    duplicate_submitted = root / "submissions" / "duplicate-submitted"
    suppressed = root / "submissions" / "suppressed-one"
    json_ready = root / "submissions" / "json-ready"
    followup_ready = root / "submissions" / "followup-ready"
    malformed_status = root / "submissions" / "malformed-status"
    prose_only = root / "submissions" / "prose-only"
    for d in (ready, sent, duplicate_submitted, suppressed, json_ready, followup_ready, malformed_status, prose_only):
        d.mkdir(parents=True)
    (ready / "PACKAGE_STATUS.json").write_text(json.dumps({"status": "submit-ready", "note": "package-lint OK; pending upload"}) + "\n")
    (sent / "PACKAGE_STATUS.json").write_text(json.dumps({"status": "sent", "note": "OE110..."}) + "\n")
    (duplicate_submitted / "PACKAGE_STATUS.json").write_text(json.dumps({"status": "duplicate-submitted"}) + "\n")
    (suppressed / "PACKAGE_STATUS.json").write_text(json.dumps({"status": "suppressed"}) + "\n")
    (json_ready / "PACKAGE_STATUS.json").write_text(json.dumps({"status": "submit-ready", "note": "json sidecar wins"}) + "\n")
    (followup_ready / "PACKAGE_STATUS.json").write_text(json.dumps({"status": "submit-ready-followup", "note": "latest OS follow-up"}) + "\n")
    (malformed_status / "PACKAGE_STATUS.json").write_text("Status: sent\n")
    (prose_only / "report.txt").write_text("Status: submit-ready\n")

    ctx = mod.package_status_context()
    assert "submit-ready=3" in ctx
    assert "sent=1" in ctx
    assert "duplicate-sent=1" in ctx
    assert "suppressed=1" in ctx
    assert "backupd-ready" in ctx
    assert "json-ready" in ctx
    assert "followup-ready" in ctx
    assert "malformed-status" not in ctx
    assert "prose-only" not in ctx


def test_doctor_output_healthy_accepts_pass_lines_and_rejects_warns():
    mod = load_self_audit()
    assert mod.doctor_output_healthy("[PASS] runtime source dirty — clean\n[PASS] disk free 665GB\n")
    assert mod.doctor_output_healthy(
        "[PASS] push health — dry-run push failed but relay is healthy\n"
        "doctor: healthy\n"
    )
    assert mod.doctor_fail_lines("[PASS] push health — dry-run push failed but relay is healthy\n") == []
    assert not mod.doctor_output_healthy("[PASS] runtime source dirty — clean\n[WARN] feedback pairing debt — 1 row\n")
    assert not mod.doctor_output_healthy("[FAIL] live hunter singleton — 0 pid(s)\n")


def test_self_audit_surfaces_overlapping_doctor_lock_as_warning():
    mod = load_self_audit()
    out = "[SKIP] doctor lock held by process 9769; skipping overlapping run\n"

    assert mod.doctor_warn_lines(out) == [out.strip()]
    assert not mod.doctor_output_healthy(out)


def test_self_audit_doctor_probe_ignores_previous_summary_freshness_failure():
    mod = load_self_audit()
    rc, fails = mod.filter_self_audit_doctor_probe_failures(
        1,
        [
            "[FAIL] self-audit summary fresh — mtime=2026-08-11T01:54:06+02:00 age=30m35s max=30m0s",
        ],
    )

    assert rc == 0
    assert fails == []


def test_self_audit_launchd_interval_leaves_doctor_freshness_margin():
    plist_path = Path(__file__).with_name("com.appleworm.selfaudit.plist")
    with plist_path.open("rb") as f:
        plist = plistlib.load(f)

    assert plist["StartInterval"] <= 1500
    assert plist.get("EnvironmentVariables", {}).get("APPLEWORM_SELF_AUDIT_SLACK") == "0"


def test_overseer_report_health_clears_stale_overseer_dead_when_overseer_live():
    # Observed 2026-08-22: logs/overseer.out echoes every pipeline alert verbatim
    # ("[overseer] pipeline alerts: self-audit CRIT [overseer]: overseer DEAD"), so the
    # report classifier re-detected its own prior finding and pinned CRIT forever while
    # critical_proc_alive/launchd/lock all proved the overseer alive.
    mod = load_self_audit()
    mod.overseer_process_live = lambda: True
    got = mod.classify_overseer_report_health(
        "overseer change summary\n"
        "self-audit CRIT [overseer]: overseer DEAD\n"
    )
    assert got[0] == "OK", got
    assert got[1] == "overseer-report"


def test_overseer_report_health_keeps_overseer_dead_crit_when_overseer_absent():
    # Opposite edge: a genuinely dead overseer must still block.
    mod = load_self_audit()
    mod.overseer_process_live = lambda: False
    got = mod.classify_overseer_report_health(
        "overseer change summary\n"
        "self-audit CRIT [overseer]: overseer DEAD\n"
    )
    assert got[0] == "CRIT", got
    assert got[1] == "overseer-report"


def test_overseer_report_health_ignores_runner_alert_echo_lines():
    # The runner's own alert echo is telemetry, not a fresh overseer report. Without this
    # the classifier feeds on its own output and no alert class can ever clear.
    mod = load_self_audit()
    mod.overseer_process_live = lambda: False
    mod.live_doctor_healthy = lambda: False
    got = mod.classify_overseer_report_health(
        "[overseer] pipeline alerts: self-audit CRIT [overseer]: overseer DEAD\n"
        "[overseer] pipeline alerts: doctor FAIL: [FAIL] victim launch environment\n"
    )
    assert got[0] == "OK", got


def test_overseer_report_health_still_reads_non_echo_report_lines():
    # Opposite edge: stripping echo lines must not blind the classifier to real report text.
    mod = load_self_audit()
    mod.live_doctor_healthy = lambda: False
    got = mod.classify_overseer_report_health(
        "[overseer] pipeline alerts: something advisory\n"
        "Observed: doctor FAIL: [FAIL] victim launch environment\n"
    )
    assert got[0] == "CRIT", got


def test_overseer_report_health_warns_on_deploy_blocked():
    mod = load_self_audit()
    mod.git_deploy_block_clearance_clean = lambda: False
    got = mod.classify_overseer_report_health(
        "LOOP change + intervene recorded.\nDEPLOY_BLOCKED: scripts/deploy-m2.sh failed at SSH to 192.0.2.10:22 with Operation not permitted\n"
    )
    assert got[0] == "WARN"
    assert got[1] == "overseer-report"
    assert "local-only" in got[2]


def test_overseer_report_health_clears_deploy_blocked_after_m2_verify():
    mod = load_self_audit()
    got = mod.classify_overseer_report_health(
        "DEPLOY_BLOCKED: scripts/deploy-m2.sh failed at SSH to 192.0.2.10:22 with Operation not permitted\n"
        "observation: local make verify passed; M2 runner tests and go tests passed; self_audit strict rc=0\n"
    )
    assert got[0] == "OK"


def test_overseer_report_health_clears_deploy_blocked_after_clean_noop_pass():
	mod = load_self_audit()
	got = mod.classify_overseer_report_health(
		"- `scripts/deploy-m2.sh`: `DEPLOY_BLOCKED` by SSH sandbox: `192.0.2.10 port 22: Operation not permitted`\n"
		"Verification: package-lint/audit found HOLD warnings but no RoE quarantine trigger; "
		"`go test ./cmd/appleworm-mem`, doctor, strict self-audit passed. "
		"Final state: worktree clean, `main` remains ahead `origin/main` by 1 existing commit. "
		"Deploy not attempted because no committed change remained.\n"
	)
	assert got[0] == "OK"


def test_overseer_report_health_clears_stale_deploy_block_when_clean_and_pushed():
    mod = load_self_audit()
    mod.git_worktree_clean = lambda: True
    mod.git_unpushed_count = lambda: 0
    got = mod.classify_overseer_report_health(
        "old report\nDEPLOY_BLOCKED: scripts/deploy-m2.sh failed at SSH to 192.0.2.10:22 with Operation not permitted\n"
    )
    assert got[0] == "OK"


def test_overseer_report_health_clears_stale_transport_deploy_block_when_runtime_clean_but_unpushed():
    mod = load_self_audit()
    mod.git_worktree_clean = lambda: True
    mod.git_unpushed_count = lambda: 25
    got = mod.classify_overseer_report_health(
        "old report\nDEPLOY_BLOCKED: scripts/deploy-m2.sh failed at SSH to 192.0.2.10:22 with Operation not permitted\n"
    )
    assert got[0] == "OK"


def test_overseer_report_health_clears_deploy_blocked_when_runtime_head_now_contains_reported_head():
    mod = load_self_audit()
    mod.git_worktree_clean = lambda: True
    mod.git_commit_is_current_or_ancestor = lambda ref: ref == "22a8089fabd9"
    stale_echo = "\n".join("self-audit echo line %03d" % i for i in range(220))

    got = mod.classify_overseer_report_health(
        ":wrench: APPLEWORM overseer change:\n"
        "DEPLOY_BLOCKED: managed local-only/restricted network context, no M2 SSH deploy attempted.\n"
        "Runtime provenance:\n"
        "- head: 22a8089fabd9\n"
        + stale_echo
        + "\nWARN:overseer-report recent overseer change was local-only: deploy blocked in recent overseer change report\n"
    )

    assert got[0] == "OK"


def test_overseer_report_health_clears_deploy_blocked_when_reported_commit_is_now_ancestor():
    mod = load_self_audit()
    mod.git_worktree_clean = lambda: True
    mod.git_commit_is_current_or_ancestor = lambda ref: ref == "3148db82"

    got = mod.classify_overseer_report_health(
        "AUTO-REPAIR committed as `3148db82`.\n"
        "DEPLOY_BLOCKED: `scripts/deploy-m2.sh` safely refused deployment because a live Claude hunter child is mid-cycle. "
        "Commit `3148db82` is one commit ahead of `origin/main`; retry deployment at the next cycle boundary without interrupting active research.\n"
    )

    assert got[0] == "OK"


def test_overseer_report_health_clears_stale_deploy_block_with_only_generated_learning_dirty():
    mod = load_self_audit()

    def fake_sh(cmd, *args, **kwargs):
        if "status --short" in cmd:
            return (
                " M data/learning/coverage.json\n"
                " M data/learning/knowledge.json\n"
                " M data/learning/strategy.json\n"
            )
        if "rev-list --count" in cmd:
            return "25\n"
        return ""

    mod.sh = fake_sh
    mod.git_commit_is_current_or_ancestor = lambda ref: ref == "3148db82"

    got = mod.classify_overseer_report_health(
        "AUTO-REPAIR committed as `3148db82`.\n"
        "DEPLOY_BLOCKED: `scripts/deploy-m2.sh` safely refused deployment because a live Claude hunter child is mid-cycle. "
        "Commit `3148db82` is one commit ahead of `origin/main`; retry deployment at the next cycle boundary without interrupting active research.\n"
    )

    assert got[0] == "OK"


def test_overseer_report_health_clears_dirty_deploy_block_when_clean_and_pushed():
    mod = load_self_audit()
    mod.git_worktree_clean = lambda: True
    mod.git_unpushed_count = lambda: 0
    got = mod.classify_overseer_report_health(
        "DEPLOY_BLOCKED: scripts/deploy-m2.sh is DEPLOY_BLOCKED due to DIRTY_SOURCE_REFUSED\n"
        "?? scripts/test_self_audit_deploy_recovery.py\n"
    )

    assert got[0] == "OK"


def test_overseer_report_health_keeps_dirty_deploy_block_when_unpushed():
    mod = load_self_audit()
    mod.git_worktree_clean = lambda: True
    mod.git_unpushed_count = lambda: 1
    got = mod.classify_overseer_report_health(
        "DEPLOY_BLOCKED: pre-existing dirty skills/kernel-groom-matrix/SKILL.md\n"
    )

    assert got[0] == "WARN"
    assert got[1] == "overseer-report"


def test_overseer_report_health_keeps_dirty_deploy_block_when_tree_dirty():
    mod = load_self_audit()
    mod.git_worktree_clean = lambda: False
    mod.sh = lambda cmd, *args, **kwargs: " M runner/overseer.mjs\n" if "status --short" in cmd else ""
    mod.git_unpushed_count = lambda: 0
    got = mod.classify_overseer_report_health(
        "DEPLOY_BLOCKED: pre-existing dirty skills/kernel-groom-matrix/SKILL.md\n"
    )

    assert got[0] == "WARN"
    assert got[1] == "overseer-report"


def test_overseer_report_health_crits_on_failed_regression_test():
    mod = load_self_audit()
    got = mod.classify_overseer_report_health(
        "node runner/test-overseer-source-reload.mjs\nAssertionError [ERR_ASSERTION]: could not locate sourceReloadNeeded() in overseer.mjs\n"
    )
    assert got[0] == "CRIT"
    assert got[1] == "overseer-report"


def test_overseer_report_health_ignores_stale_assertion_after_later_validation():
    mod = load_self_audit()
    got = mod.classify_overseer_report_health(
        "node runner/test-overseer-source-reload.mjs\n"
        "AssertionError [ERR_ASSERTION]: could not locate sourceReloadNeeded() in overseer.mjs\n"
        "[overseer] POST-CHANGE-VALIDATED: runner/overseer.mjs, runner/test-overseer-source-reload.mjs passed 13 self-change check(s).\n"
    )
    assert got[0] == "OK"


def test_overseer_report_health_ignores_green_test_with_later_failed_word():
    mod = load_self_audit()
    got = mod.classify_overseer_report_health(
        "node runner/test-cap-health.mjs passed\n"
        "oracle_result: M2 runner tests and go tests passed; later HOLD observation mentions failed conversion path\n"
    )
    assert got[0] == "OK"


def test_overseer_report_health_ignores_expected_red_then_green_text():
    mod = load_self_audit()
    got = mod.classify_overseer_report_health(
        "Verification: RED node runner/test-cap-health.mjs failed before the fix; passed after implementation.\n"
    )
    assert got[0] == "OK"


def test_overseer_report_health_crits_on_line_scoped_failed_test():
    mod = load_self_audit()
    got = mod.classify_overseer_report_health("node runner/test-cap-health.mjs failed with status 1\n")
    assert got[0] == "CRIT"


def test_push_health_still_warns_for_real_unpushed_commits():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "git@github.com:hazcod/appleworm.git",
        "origin",
        "main",
        "OK",
        "OK",
        "2",
        "git@github.com:hazcod/appleworm.git",
        relay_synced=True,
        dirty=False,
    )
    assert got[0] == "WARN"
    assert "run git push --dry-run" in got[2]


def test_push_health_routes_unpushed_commits_to_push_when_dry_run_ok():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "git@github.com:hazcod/appleworm.git",
        "origin",
        "main",
        "OK",
        "OK",
        "2",
        "git@github.com:hazcod/appleworm.git",
        relay_synced=True,
        dirty=False,
        push_dry_run="OK",
    )
    assert got[0] == "WARN"
    assert "ready to push" in got[2]
    assert "dry-run OK" in got[2]


def test_push_health_routes_unpushed_commits_to_auth_when_dry_run_fails():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "git@github.com:hazcod/appleworm.git",
        "origin",
        "main",
        "OK",
        "OK",
        "2",
        "git@github.com:hazcod/appleworm.git",
        relay_synced=True,
        dirty=False,
        push_dry_run="FAIL",
    )
    assert got[0] == "WARN"
    assert "dry-run push failed" in got[2]
    assert "fix remote write auth" in got[2]


def test_push_health_routes_failed_autorelay_to_manual_reconcile():
    mod = load_self_audit()
    got = mod.classify_push_health(
        "git@github.com:hazcod/appleworm.git",
        "origin",
        "main",
        "OK",
        "OK",
        "2",
        "git@github.com:hazcod/appleworm.git",
        relay_synced=True,
        dirty=False,
        push_dry_run="RELAY_FAIL",
        push_grace_sec=300,
        unpushed_age_sec=0,
    )
    assert got[0] == "WARN"
    assert "auto-relay failed" in got[2]
    assert "manual" in got[2]


def test_parse_hunt_digest_status_uses_latest_provider_state():
    mod = load_self_audit()
    got = mod.parse_hunt_digest_status(
        "[digest 5m run=a uptime=5m] 1 completed cycles, active=1, launched=3, providers=claude:ok/codex:ok\n"
        "[digest 6m run=a uptime=11m] 0 completed cycles, active=0, launched=3, providers=claude:capped/codex:auth-dead\n"
    )
    assert got["completed"] == 0
    assert got["active"] == 0
    assert got["launched"] == 3
    assert got["claude"] == "capped"
    assert got["codex"] == "auth-dead"


def test_proc_running_re_ignores_appleworm_prompt_carrier():
    mod = load_self_audit()
    ps = "123 /Users/example/.local/bin/claude -p You are APPLEWORM and must mention jackalope/build/fuzzer in the prompt\n"
    assert not mod.proc_running_re_from_output(r"jackalope/build/fuzzer|TinyInst|afl-fuzz.* -O", ps, me=999)


def test_proc_running_re_detects_real_jackalope_driver():
    mod = load_self_audit()
    ps = "123 /Users/example/jackalope-m2/jackalope/build/fuzzer -in corpus -out findings\n"
    assert mod.proc_running_re_from_output(r"jackalope/build/fuzzer|TinyInst|afl-fuzz.* -O", ps, me=999)


def test_proc_alive_uses_pgrep_command_rows_without_ps_fallback():
    mod = load_self_audit()
    pgrep = "51636 node runner/overseer.mjs\n"
    assert mod.proc_alive_from_output("overseer.mjs", pgrep, "", me=999)


def test_proc_alive_ignores_pgrep_prompt_carrier():
    mod = load_self_audit()
    pgrep = "60000 /bin/zsh -c pgrep -fl overseer.mjs\n"
    assert not mod.proc_alive_from_output("overseer.mjs", pgrep, "", me=999)


def test_self_audit_ps_probes_disabled_by_default(monkeypatch):
    mod = load_self_audit()
    monkeypatch.setattr(mod, "SELF_AUDIT_PS_PROBES", False)
    monkeypatch.setattr(mod, "launchd_running", lambda label: False)
    monkeypatch.setattr(mod, "sh", lambda *args, **kwargs: "")
    assert not mod.proc_alive("overseer.mjs")
    assert not mod.proc_running_re("jackalope/build/fuzzer")
    assert mod.process_table() == []


def test_managed_campaign_active_skips_ps_by_default(monkeypatch):
    mod = load_self_audit()
    monkeypatch.setattr(mod, "SELF_AUDIT_PS_PROBES", False)
    monkeypatch.setattr(mod, "launchd_running", lambda label: False)
    monkeypatch.setattr(
        mod,
        "bounded_command_output",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("ps fallback should be opt-in")),
    )
    assert not mod.managed_campaign_active({"out_dir": "/tmp/appleworm-campaign/out"})


def test_managed_campaign_active_detects_afl_when_ps_opted_in(monkeypatch):
    mod = load_self_audit()
    monkeypatch.setattr(mod, "SELF_AUDIT_PS_PROBES", True)
    monkeypatch.setattr(
        mod,
        "bounded_command_output",
        lambda *args, **kwargs: "123 afl-fuzz -o /tmp/appleworm-campaign/out/default\n",
    )
    assert mod.managed_campaign_active({"out_dir": "/tmp/appleworm-campaign/out"})


def test_proc_alive_from_output_falls_back_to_live_process_row():
    mod = load_self_audit()
    ps = "51636 node runner/overseer.mjs\n"
    assert mod.proc_alive_from_output("overseer.mjs", "", ps, me=999)


def test_critical_proc_alive_uses_bounded_ps_when_pgrep_omits_execed_runner(monkeypatch):
    mod = load_self_audit()
    monkeypatch.setattr(mod, "sh", lambda *args, **kwargs: "")
    monkeypatch.setattr(
        mod,
        "bounded_command_output",
        lambda *args, **kwargs: "51636 node runner/overseer.mjs\n",
    )
    assert mod.critical_proc_alive("overseer.mjs")


def test_proc_alive_from_output_ignores_shell_prompt_carrier():
    mod = load_self_audit()
    ps = "60000 /bin/zsh -c echo overseer.mjs && python3 scripts/self_audit.py\n"
    assert not mod.proc_alive_from_output("overseer.mjs", "", ps, me=999)


def test_strict_summary_treats_warn_as_health_issue():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, "HEALTH WARN | cyc 1\nWARN:appleworm-mem doctor WARN: feedback debt\n")
    mod.SUMMARY = str(summary)
    assert mod.summary_has_health_issue()


def test_strict_summary_accepts_clean_health():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, "HEALTH OK | cyc 1\n")
    mod.SUMMARY = str(summary)
    assert not mod.summary_has_health_issue()


def test_strict_summary_crit_blocks():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH CRIT | cyc 1 | cov 5 | focus all | last-find 3h\n"
        "CRIT:runner hunt-orchestrator.mjs DEAD\n"
    )
    mod.SUMMARY = str(summary)
    assert mod.summary_has_health_issue()


def test_strict_summary_machine_doctor_warn_blocks():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    # A machine-actionable doctor WARN with no CRIT must still block the gate.
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 5 | focus all | last-find 3h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] runtime source dirty — 1 dirty/untracked row(s): M runner/overseer.mjs\n"
    )
    mod.SUMMARY = str(summary)
    assert mod.summary_has_health_issue()


def test_strict_summary_human_gated_only_passes():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    # Only human-gated WARNs (manual-check backlog + unpushed commits + unreachable SSH remote)
    # => not deploy-blocking, so --strict passes even though the head line says HEALTH WARN.
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 5 | focus all | last-find 3h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] manual-check handoff backlog — 3 pending finding row(s)\n"
        "WARN:appleworm-mem doctor WARN: [WARN] findings Slack handoff backlog — 32 pending row(s); [WARN] ignored-submission handoff backlog — 1 pending row(s)\n"
        "WARN:push 2 commit(s) unpushed to GitHub main\n"
        "WARN:push 2 commit(s) ready to push to GitHub main (dry-run OK); push origin HEAD:main or relay deploy now\n"
        "WARN:push M2 cannot read/push remote git@github.com:hazcod/appleworm.git (broken SSH key or missing private-repo HTTPS auth); relay push/deploy required, and any autonomous M2-only commits could fork\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_has_health_issue()


def test_strict_summary_productivity_warnings_pass():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 1432 | focus file-read/traversal | last-find 49h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] memory anomaly watch — recent hottest lead x=32/40\n"
        "WARN:exploration coverage cells flat 1432 7 ticks (loop re-treading, not new code)\n"
        "WARN:push local disabled checkout origin is not GitHub SSH (https://github.com/hazcod/appleworm.git); M2 runtime origin is authoritative for autonomous pushes\n"
        "WARN:class-coverage memory-corruption category not hunted in 187h (>36h) -- the highest payout tier is starving\n"
        "WARN:intervene-scope 12/14 recent interventions are global-scoped -> effect uncomputable\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_has_health_issue()
    assert not mod.summary_blocks_deploy()


def test_importer_coverage_warns_do_not_deadlock_source_deploy():
    mod = load_self_audit()
    summary = Path(tempfile.mkdtemp()) / "self_audit_summary.json"
    mod.SUMMARY = str(summary)
    coverage = (
        "HEALTH WARN | cyc 49 | cov 4399 | focus all | last-find 12h\n"
        "WARN:spotlight-importer-coverage 117 uncovered/partial UTI facets\n"
        "WARN:quicklook-handler-coverage 188 uncovered/partial UTI facets\n"
    )
    write_summary(summary, coverage)
    assert not mod.summary_blocks_deploy()
    assert len(mod.strict_blocking_lines()) == 2, "strict audit must retain both coverage warnings"

    # Opposite edge: an unrelated infrastructure failure must still stop deploy.
    write_summary(summary, coverage + "WARN:appleworm-mem doctor WARN: [WARN] runtime source dirty — source changed\n")
    assert mod.summary_blocks_deploy()


def test_deploy_gate_ignores_actionable_cve_variant_warns():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH WARN | cyc 4 | cov 6033 | focus all | last-find 101h\n"
        "WARN:apple-cve-miss-review Apple CVE miss-review debt unresolved: required=5034 in-progress=19\n"
        "WARN:variant-stage-blocked 1 variant source/materialization lane(s) blocked without a host resource floor: variant-full-installer-stage/macos\n"
        "WARN:variant-demand-missing-builds variant demand missing 48 staged build(s), blocking 2147 CVE row(s)\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    strict = "\n".join(mod.strict_blocking_lines())
    assert "apple-cve-miss-review" in strict
    assert "variant-stage-blocked" in strict
    assert "variant-demand-missing-builds" in strict


def test_strict_summary_mixed_doctor_bundle_blocks():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    # A doctor line bundling the human-gated backlog WITH a machine-actionable warn must block:
    # the human-gated sub-entry must not mask the machine-actionable one.
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 5 | focus all | last-find 3h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] manual-check handoff backlog — 3 pending finding row(s); "
        "[WARN] runtime source dirty — 1 dirty/untracked row(s): M runner/overseer.mjs\n"
    )
    mod.SUMMARY = str(summary)
    assert mod.summary_has_health_issue()


def test_deploy_gate_ignores_frame_stale_crit():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    # A frame-stale CRIT (hunting-productivity alarm) must NOT block a code deploy or strict health
    # gate — deploying the improved code is often the fix. Slack still carries the operator alarm.
    write_summary(summary, 
        "HEALTH CRIT | cyc 1 | cov 5 | focus all | last-find 94h\n"
        "CRIT:frame no new finding in 94h => QUESTION THE FRAME (approach/target/methodology)\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert not mod.summary_has_health_issue()


def test_deploy_gate_lock_skip_uses_nonblocking_summary():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH CRIT | cyc 2 | cov 5413 | focus tcc/sandbox-data | last-find 231h\n"
        "CRIT:frame no new finding in 231h => QUESTION THE FRAME (approach/target/methodology)\n"
    )
    mod.SUMMARY = str(summary)
    assert mod.lock_skip_exit_code(deploy_gate=True) == 0


def test_deploy_gate_lock_skip_still_waits_on_code_health_crit():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH CRIT | cyc 2 | cov 5413 | focus all | last-find 3h\n"
        "CRIT:runner hunt-orchestrator.mjs DEAD\n"
    )
    mod.SUMMARY = str(summary)
    assert mod.lock_skip_exit_code(deploy_gate=True) == 75


def test_deploy_gate_blocks_on_code_health_crit():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    # A real code/infra-health CRIT (a dead loop) MUST block the deploy.
    write_summary(summary, 
        "HEALTH CRIT | cyc 1 | cov 5 | focus all | last-find 3h\n"
        "CRIT:runner hunt-orchestrator.mjs DEAD\n"
    )
    mod.SUMMARY = str(summary)
    assert mod.summary_blocks_deploy()
    assert mod.summary_blocking_lines() == [
        "HEALTH CRIT | cyc 1 | cov 5 | focus all | last-find 3h",
        "CRIT:runner hunt-orchestrator.mjs DEAD",
    ]


def test_deploy_gate_suppresses_runtime_health_during_maintenance_only():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    marker = tmp_path / "APPLEWORM_MAINTENANCE_RESTART"
    write_summary(summary, 
        "HEALTH CRIT | cyc 2 | cov 3866 | focus all | last-find 30h\n"
        "CRIT:runner hunt-orchestrator.mjs DEAD\n"
        "CRIT:overseer overseer DEAD\n"
        "CRIT:appleworm-mem doctor FAIL\n"
        "CRIT:disk 1GB free\n"
    )
    marker.write_text("deploy-m2 runtime restart\n")
    mod.SUMMARY = str(summary)
    mod.MAINTENANCE_RESTART_MARKER = str(marker)
    mod.MAINTENANCE_RESTART_GRACE_SEC = 60
    mod.now = lambda: 1000
    os.utime(marker, (995, 995))

    assert mod.summary_blocks_deploy()
    assert mod.summary_blocking_lines() == [
        "HEALTH CRIT | cyc 2 | cov 3866 | focus all | last-find 30h",
        "CRIT:disk 1GB free",
    ]

    os.utime(marker, (900, 900))
    assert mod.summary_blocks_deploy()
    assert mod.summary_blocking_lines() == [
        "HEALTH CRIT | cyc 2 | cov 3866 | focus all | last-find 30h",
        "CRIT:runner hunt-orchestrator.mjs DEAD",
        "CRIT:overseer overseer DEAD",
        "CRIT:appleworm-mem doctor FAIL",
        "CRIT:disk 1GB free",
    ]


def test_deploy_gate_ignores_self_healing_feedback_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    # Feedback-ledger / pairing-debt WARNs age out on their own; they must not block a deploy.
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 5 | focus all | last-find 3h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] feedback loop ledger — 250 records, 14 unpaired actions; [WARN] feedback pairing debt — 15 unpaired action/observation row(s)\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()


def test_deploy_gate_ignores_ignored_submission_audit_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 5359 | focus prefer-memory | last-find 30h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] ignored-submission suspicious rows — 4 suspicious ignored row(s): "
        "nehelper(evidence-present+no-runtime-artifact), hydra(evidence-present+no-runtime-artifact)\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()


def test_deploy_gate_ignores_crash_corpus_audit_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 2 | cov 5368 | focus memory-safety-codec | last-find 31h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] crash corpus suspicious signatures — 3 suspicious crash signature(s): "
        "usdcat(apple-victim+pac-control-flow-crash+pac-hold x17), systemstats(apple-victim+pac-control-flow-crash+pac-hold x1)\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()


def test_deploy_gate_ignores_submitted_surface_scope_audit_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 4101 | focus prefer-memory | last-find 54h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] submitted-surface tokens scoped — "
        "34 unscoped whole-surface token(s) blanket-block entire surface; "
        "18 REDUNDANT; 16 ORPHAN\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_ignores_tart_inventory_reconciliation_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 4101 | focus prefer-memory | last-find 54h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] Tart inventory reconciliation — "
        "host_guests=3 typed_bases=2 ephemeral_clones=0 | "
        "unregistered_retained=apfs-kinst-probe-85243(size=28GB,idle=8d)\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_blocks_tart_vm_drift_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 4711 | focus file-read | last-find 5h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | configured=macos-26.5-25f71-sipon present sip=on macOS=26.5 build=25F71\n"
    )
    mod.SUMMARY = str(summary)
    assert mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_allows_tart_fleet_contention_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 4711 | focus file-read | last-find 5h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | configured=macos-26.5.2-25f84-sipon present sip=on macOS=26.5.2 build=25F84 | warnings=macos-26.5.2-25f84-sipon latest verify-vm smoke resource contention failure_subtype=tart-vm outcome=error id=verify-vm_macos-26_5_2-25f84-sipon-test evidence=verify-vm status=error evidence=verify-vm run-slot contention: tart fleet full: running_vms=2 cap=2\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_allows_tart_no_host_exact_source_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 4711 | focus file-read | last-find 5h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | configured=macos-26.5-25f71-sipon present sip=on macOS=26.5 build=25F71 | routed blocker=no-host-exact-guest-agent-source: no host-exact guest-agent Tart registry source resolved 26.5.2/25F84; vanilla IPSW-created VMs not headless tart-exec verifiable softwareupdate fallback unavailable fallback=macos-26.5-25f71-sipon; next=publish or configure host-exact guest-agent Tart source\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_allows_tart_no_sfr_softwareupdate_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 4711 | focus file-read | last-find 5h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | configured=macos-26.5-25f71-sipon present sip=on macOS=26.5 build=25F71 | routed blocker=softwareupdate-host-refresh-failed: candidate cloned from fallback guest-agent base macos-26.5-25f71-sipon did not softwareupdate to 26.5.2/25F84: MobileSoftwareUpdateErrorDomain 1256 Failed to find SFR recovery volume; next=inspect logs/tart-base-refresh.log; PreflightPersonalize failed because the fallback VM has no SFR recovery volume, so publish a host-exact guest-agent source or implement first-boot IPSW Guest Agent provisioning\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_allows_tart_host_exact_guest_agent_source_verify_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 4711 | focus file-read | last-find 5h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | configured=macos-26.5-25f71-sipon present sip=on macOS=26.5 build=25F71 | routed blocker=host-exact-guest-agent-source-verify-failed: candidate cloned from configured Tart source did not verify as 26.5.2/25F84 with SIP on; source=ghcr.io/cirruslabs/macos-tahoe-base:latest; next=do not retry this source for 26.5.2/25F84; publish or configure a source that verifies sw_vers build 25F84 and Tart Guest Agent, or implement first-boot IPSW guest-agent provisioning\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_allows_huntlog_quiet_productivity_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 4711 | focus file-read | last-find 5h\n"
        "WARN:cycle-progress hunt.log quiet 41m (cycle 1, 2 quiet ticks)\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert not mod.summary_has_health_issue()


def test_deploy_gate_ignores_escalation_resource_rot_warn_by_finding_key():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    # Parked-escalation rot is hunting-queue state the overseer re-probes per lead; it blocked
    # an unrelated code deploy (71fcb2cc, 2026-10-15) and must stay visible without deadlocking deploys.
    write_summary(summary,
        "HEALTH WARN | cyc 24 | cov 7366 | focus prefer-memory | last-find 20h\n"
        "WARN:escalation-resource-rot 564 App-Sandbox-producer parked escalation(s) rotting past 7d while the "
        "ad-hoc producer launches on this host (producer-absent=436, consumer-absent=71, session-absent=57)\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert [line for line in mod.summary_blocking_lines() if line.startswith("WARN:")] == []
    # The exemption keys off the finding key, never off text that merely names it.
    write_summary(summary,
        "HEALTH WARN | cyc 24 | cov 7366 | focus prefer-memory | last-find 20h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] escalation-resource-rot ledger — unreadable escalations.json\n"
    )
    assert mod.summary_blocks_deploy()


def test_deploy_gate_ignores_escalation_capability_stale_warn_by_finding_key():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    # Same non-fix-by-deploy reasoning as escalation-resource-rot: deploying code never
    # repairs a stuck Tart Aqua session, so this must stay visible without deadlocking deploys.
    write_summary(summary,
        "HEALTH WARN | cyc 24 | cov 7366 | focus prefer-memory | last-find 20h\n"
        "WARN:escalation-capability-stale 1 resource-blocker subtype(s) stuck past 21d: gui-session stuck 65d (n=23, oldest=yield:apple-cve-cve-2026-43652-macos-26-5-sandbox)\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert [line for line in mod.summary_blocking_lines() if line.startswith("WARN:")] == []
    # The exemption keys off the finding key, never off text that merely names it.
    write_summary(summary,
        "HEALTH WARN | cyc 24 | cov 7366 | focus prefer-memory | last-find 20h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] escalation-capability-stale ledger — unreadable escalations.json\n"
    )
    assert mod.summary_blocks_deploy()


def test_deploy_gate_allows_tart_sipoff_guest_agent_manual_repair_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 4711 | focus file-read | last-find 5h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | configured=macos-26.5.2-25f84-sipoff present sip=off macOS=26.5.2 build=25F84 | routed blocker=sipoff-guest-agent-verify-failed: SIP-off candidate cloned from verified SIP-on base macos-26.5.2-25f84-sipon with NVRAM seed macos-26.5.2-25f84-sipoff did not verify as 26.5.2/25F84 with SIP off or did not expose Tart Guest Agent; next=repair SIP-off derivation so the guest preserves Tart Guest Agent while csrutil reports SIP disabled; then verify sw_vers/csrutil before promotion\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_allows_truncated_tart_no_sfr_softwareupdate_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH WARN | cyc 1 | cov 4711 | focus file-read | last-find 5h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | configured=macos-26.5-25f71-sipon present sip=on macOS=26.5 build=25F71 | routed blocker=softwareupdate-host-refresh-failed: candidate cloned from fallback guest-agent base macos-26.5-25f71-sipon did not softwareupdate to 26.5.2/25F84: MobileSoftwareUpdateErrorDomain 1256 Failed to find SFR recovery volume; next=inspect logs/tart-base-refresh.log; PreflightPersonalize failed because the fallback VM has no SFR recovery volume, so publish a host-exact guest-agent source or implement first-boot IPSW G\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_allows_tart_ipsw_guest_agent_provisioning_crit():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH CRIT | cyc 5 | cov 391 | focus memory-safety-codec | last-find 18h\n"
        "CRIT:appleworm-mem doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
        "configured=macos-27.0-26a5416b-sipon present sip=on macOS=27.0 build=26A5416b | "
        "routed blocker=ipsw-created-guest-agent-verify-failed: candidate created staged IPSW "
        "did not verify 27.0/26A5421a with SIP on or did not expose Tart Guest Agent; "
        "next=implement automated first-boot IPSW provisioning installs Tart Guest Agent and "
        "verifies sw_vers/csrutil before promotion\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_allows_tart_packer_verify_failed_crit():
    # The packer rung's verify failure is the same base-builder gap: its fix is a
    # source change to scripts/tart-guest-bootstrap.sh, which can only reach the
    # runtime through a deploy. Blocking the deploy on it deadlocks the fix.
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH CRIT | cyc 5 | cov 391 | focus memory-safety-codec | last-find 18h\n"
        "CRIT:appleworm-mem doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
        "routed blocker=sipon-ipsw-packer-verify-failed: SIP-on IPSW Packer build completed "
        "but the candidate did not verify as 27.0/26A5421a with SIP on; "
        "next=repair scripts/tart-guest-bootstrap.sh\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_deploy_gate_blocks_unrouted_tart_refresh_blocker_crit():
    # Opposite edge: only the typed base-builder gap classes are exempt. A Tart
    # VM health CRIT carrying any other routed blocker must still abort a deploy.
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH CRIT | cyc 5 | cov 391 | focus memory-safety-codec | last-find 18h\n"
        "CRIT:appleworm-mem doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
        "routed blocker=disk-expand-failed: APFS container could not grow; "
        "next=ensure sgdisk is installed\n"
    )
    mod.SUMMARY = str(summary)
    assert mod.summary_blocks_deploy()


def test_deploy_gate_blocks_generic_tart_vm_health_crit():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH CRIT | cyc 5 | cov 391 | focus memory-safety-codec | last-find 18h\n"
        "CRIT:appleworm-mem doctor FAIL: [FAIL] Tart VM health — host=27.0/26A5421a | "
        "configured=old present sip=on macOS=27.0 build=26A5416b\n"
    )
    mod.SUMMARY = str(summary)
    assert mod.summary_blocks_deploy()


def test_deploy_gate_blocks_tart_generic_softwareupdate_warn():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, 
        "HEALTH WARN | cyc 1 | cov 4711 | focus file-read | last-find 5h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | configured=macos-26.5-25f71-sipon present sip=on macOS=26.5 build=25F71 | routed blocker=softwareupdate-host-refresh-failed: candidate cloned from fallback guest-agent base macos-26.5-25f71-sipon did not softwareupdate to 26.5.2/25F84: network timeout; next=retry softwareupdate refresh\n"
    )
    mod.SUMMARY = str(summary)
    assert mod.summary_blocks_deploy()
    assert mod.summary_has_health_issue()


def test_doctor_fail_includes_structured_tart_blocker():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    work = tmp_path / "work"
    work.mkdir()
    blocker = work / "tart-base-refresh.blocker.json"
    blocker.write_text(json.dumps({
        "class": "host-exact-guest-agent-source-verify-failed",
        "host_version": "26.5.2",
        "host_build": "25F84",
        "reason": "candidate cloned from configured source did not verify",
        "next_action": "implement first-boot IPSW guest-agent provisioning",
    }))
    old_root = mod.ROOT
    old_sh = mod.sh
    try:
        mod.ROOT = str(tmp_path)
        mod.sh = lambda cmd: "26.5.2" if "productVersion" in cmd else ("25F84" if "buildVersion" in cmd else "")
        lines = mod.augment_doctor_health_lines([
            "[FAIL] Tart VM health — host=26.5.2/25F84 | configured=old",
        ])
    finally:
        mod.ROOT = old_root
        mod.sh = old_sh
    assert "routed blocker=host-exact-guest-agent-source-verify-failed" in lines[0]
    assert "implement first-boot IPSW guest-agent provisioning" in lines[0]


def test_tart_vm_warn_includes_structured_refresh_blocker():
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    blocker = tmp_path / "work" / "tart-base-refresh.blocker.json"
    blocker.parent.mkdir(parents=True)
    blocker.write_text(json.dumps({
        "class": "no-host-exact-guest-agent-source",
        "host_version": "26.5.2",
        "host_build": "25F84",
        "reason": "no host-exact guest-agent Tart registry source resolved for 26.5.2/25F84",
        "next_action": "publish or configure a host-exact guest-agent Tart source",
    }))
    old_root = mod.ROOT
    old_sh = mod.sh
    try:
        mod.ROOT = str(tmp_path)
        mod.sh = lambda cmd, *a, **kw: "26.5.2" if "productVersion" in cmd else ("25F84" if "buildVersion" in cmd else "")
        lines = mod.augment_doctor_warn_lines([
            "[WARN] Tart VM health — host=26.5.2/25F84 | configured=old",
        ])
    finally:
        mod.ROOT = old_root
        mod.sh = old_sh
    assert "routed blocker=no-host-exact-guest-agent-source" in lines[0]
    assert "publish or configure a host-exact guest-agent Tart source" in lines[0]


def test_frame_is_stale_fires_on_finding_age_alone():
    mod = load_self_audit()
    # Coverage growing (cov_flat resets to 0 each tick, so cov_flat < COVERAGE_FLAT_TICKS) can no
    # longer keep this from firing: frame_is_stale ignores coverage and keys on finding-age.
    assert mod.frame_is_stale(mod.FRAME_STALE_H + 100.0, False)
    assert not mod.frame_is_stale(mod.FRAME_STALE_H - 1.0, False)
    # An in-progress focus rotation still suppresses the CRIT.
    assert not mod.frame_is_stale(mod.FRAME_STALE_H + 100.0, True)


def test_coverage_flat_stall_rotates_before_max_hold():
    mod = load_self_audit()
    assert mod.should_rotate_frame_focus(False, True, 60, 6 * 3600)


def test_growing_or_subthreshold_coverage_preserves_focus_before_max_hold():
    mod = load_self_audit()
    assert not mod.should_rotate_frame_focus(False, False, 60, 6 * 3600)


def test_frame_stale_and_max_hold_backstops_still_rotate():
    mod = load_self_audit()
    assert mod.should_rotate_frame_focus(True, False, 60, 6 * 3600)
    assert mod.should_rotate_frame_focus(False, False, 6 * 3600, 6 * 3600)


def test_frame_stale_slack_plan_does_not_flap_during_focus_cooldown():
    mod = load_self_audit()
    rotate_action = "frame-stale => rotated data/focus.json to file-read/traversal,spoofed-injection,race-toctou for high-payout frame reset"

    new_alerts, slack_actions, recovered, effective = mod.self_audit_slack_plan(
        set(),
        [("CRIT", "frame", "no new finding in 97h => QUESTION THE FRAME")],
        [rotate_action],
        mod.FRAME_STALE_H + 49.0,
    )
    assert new_alerts == []
    assert slack_actions == []
    assert recovered == []
    assert effective == {"frame"}

    new_alerts, slack_actions, recovered, effective = mod.self_audit_slack_plan(
        {"frame"},
        [("OK", "frame", "frame focus rotated 15m ago; watching new coverage before paging again")],
        [],
        mod.FRAME_STALE_H + 49.0,
    )
    assert new_alerts == []
    assert slack_actions == []
    assert recovered == []
    assert effective == {"frame"}

    new_alerts, slack_actions, recovered, effective = mod.self_audit_slack_plan(
        {"frame"},
        [("CRIT", "frame", "no new finding in 98h => QUESTION THE FRAME")],
        [rotate_action],
        mod.FRAME_STALE_H + 50.0,
    )
    assert new_alerts == []
    assert slack_actions == []
    assert recovered == []
    assert effective == {"frame"}

    new_alerts, slack_actions, recovered, effective = mod.self_audit_slack_plan(
        {"frame"},
        [("OK", "frame", "last finding 1h ago")],
        [],
        1.0,
    )
    assert new_alerts == []
    assert slack_actions == []
    assert recovered == []
    assert effective == set()


def test_self_audit_slack_suppresses_non_operator_health_signals():
    mod = load_self_audit()
    findings = [
        ("WARN", "exploration", "coverage cells flat 3093 7 ticks"),
        ("WARN", "focus", "data/focus.json pinned"),
        ("WARN", "jackalope-progress", "coverage stalled"),
    ]
    new_alerts, slack_actions, recovered, effective = mod.self_audit_slack_plan(set(), findings, ["frame-stale rotated data/focus.json x"], 1.0)
    assert new_alerts == []
    assert slack_actions == []
    assert recovered == []
    assert effective == {"exploration", "focus", "jackalope-progress"}


def test_self_audit_slack_reports_managed_jackalope_autofix_action():
    mod = load_self_audit()
    new_alerts, slack_actions, recovered, effective = mod.self_audit_slack_plan(
        {"jackalope-managed"},
        [("WARN", "jackalope-managed", "imageio-afl scratch incomplete")],
        ["managed jackalope restaged/restarted staged micro campaign"],
        1.0,
    )
    assert new_alerts == []
    assert slack_actions == ["managed jackalope restaged/restarted staged micro campaign"]
    assert recovered == []
    assert effective == {"jackalope-managed"}


def test_self_audit_slack_plan_confirms_two_consecutive_passes():
    mod = load_self_audit()
    findings = [("WARN", "appleworm-mem", "doctor WARN: [WARN] structured control state")]
    # First pass: key appears but is not confirmed -> no Slack alert.
    new_alerts, _, recovered, effective = mod.self_audit_slack_plan(
        set(), findings, [], 1.0, prev2_alert=set()
    )
    assert new_alerts == []
    assert recovered == []
    assert effective == {"appleworm-mem"}
    # Second pass: key persists -> now confirmed, Slack alert.
    new_alerts, _, recovered, effective = mod.self_audit_slack_plan(
        {"appleworm-mem"}, findings, [], 1.0, prev2_alert=set()
    )
    assert [(lvl, key) for (lvl, key, _) in new_alerts] == [("WARN", "appleworm-mem")]
    assert recovered == []
    assert effective == {"appleworm-mem"}
    # Third pass: key recovers after being confirmed -> Slack recovery.
    new_alerts, _, recovered, effective = mod.self_audit_slack_plan(
        {"appleworm-mem"}, [], [], 1.0, prev2_alert={"appleworm-mem"}
    )
    assert new_alerts == []
    assert recovered == ["appleworm-mem"]
    assert effective == set()
    # Transient one-pass flap: appears then recovers immediately -> no recovery message.
    new_alerts, _, recovered, effective = mod.self_audit_slack_plan(
        {"appleworm-mem"}, [], [], 1.0, prev2_alert=set()
    )
    assert new_alerts == []
    assert recovered == []
    assert effective == set()


def test_self_audit_slack_plan_routes_fail_level():
    mod = load_self_audit()
    findings = [("FAIL", "variant-demand-missing-builds", "full-installer materializer blocked")]
    new_alerts, _, recovered, effective = mod.self_audit_slack_plan(
        {"variant-demand-missing-builds"}, findings, [], 1.0, prev2_alert=set()
    )
    assert new_alerts == [("FAIL", "variant-demand-missing-builds", "full-installer materializer blocked")]
    assert recovered == []
    assert effective == {"variant-demand-missing-builds"}


def test_managed_jackalope_restage_retries_micro_failure(tmp_path):
    mod = load_self_audit()
    stage = tmp_path / "stage-campaign.py"
    stage.write_text("#!/usr/bin/env python3\n")
    stage.write_text("#!/usr/bin/env python3\n")
    mod.JACKALOPE_STAGE = str(stage)
    mod.JACKALOPE_CAMPAIGN_ID = "imageio-afl"

    class Proc:
        def __init__(self, returncode, stdout="", stderr=""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        if args and args[0] == "launchctl":
            return Proc(0, "kicked")
        if len(calls) == 1:
            return Proc(1, "", "Traceback (most recent call last):\nRuntimeError: micro tier insufficient progress")
        return Proc(0, "staged imageio-afl tier=micro work_dir=work/coverage-fuzz/imageio seeds=4")

    original_run = mod.subprocess.run
    original_sleep = mod.time.sleep
    try:
        mod.subprocess.run = fake_run
        mod.time.sleep = lambda _seconds: None
        ok, detail = mod.restage_managed_jackalope("micro")
    finally:
        mod.subprocess.run = original_run
        mod.time.sleep = original_sleep
    assert ok
    assert "after retry" in detail
    assert "Traceback (most recent call last)" not in detail
    assert len([c for c in calls if c and c[0] == "python3"]) == 2
    assert any(c and c[0] == "launchctl" for c in calls)


def test_frame_stale_threshold_env_override():
    os.environ["APPLEWORM_FRAME_STALE_H"] = "72"
    try:
        mod = load_self_audit()
        assert mod.FRAME_STALE_H == 72
        assert not mod.frame_is_stale(60.0, False)  # 60h < 72h threshold
        assert mod.frame_is_stale(80.0, False)      # 80h > 72h threshold
    finally:
        del os.environ["APPLEWORM_FRAME_STALE_H"]


def test_exploration_flat_both_providers_blocked_is_not_retread():
    mod = load_self_audit()
    cov_flat, level, detail = mod.classify_exploration_health(
        682,
        682,
        9,
        True,
        {"completed": 0, "active": 0, "launched": 7, "claude": "capped", "codex": "capped"},
    )
    assert cov_flat == 0
    assert level == "OK"
    assert "provider blocker" in detail


def test_exploration_existing_cell_evidence_progress_resets_flat_ticks():
    mod = load_self_audit()
    cov_flat, level, detail = mod.classify_exploration_health(
        843,
        843,
        9,
        True,
        {"completed": 1, "active": 0, "launched": 1, "claude": "ok", "codex": "ok"},
        previous_activity_unix=100,
        activity_unix=200,
    )
    assert cov_flat == 0
    assert level == "OK"
    assert "evidence advanced" in detail


def test_exploration_finding_code_marks_coverage_flat_only_at_warn_threshold():
    mod = load_self_audit()
    assert mod.exploration_finding_code("WARN", mod.COVERAGE_FLAT_TICKS) == "coverage-flat"
    assert mod.exploration_finding_code("OK", mod.COVERAGE_FLAT_TICKS) == ""
    assert mod.exploration_finding_code("WARN", mod.COVERAGE_FLAT_TICKS - 1) == ""


def test_exploration_flat_active_cycle_waits_for_result():
    mod = load_self_audit()
    cov_flat, level, detail = mod.classify_exploration_health(
        682,
        682,
        6,
        True,
        {"completed": 0, "active": 1, "launched": 8, "claude": "capped", "codex": "ok"},
    )
    assert cov_flat == 6
    assert level == "OK"
    assert "cycle still active" in detail


def test_exploration_flat_completed_cycles_still_warns():
    mod = load_self_audit()
    cov_flat, level, detail = mod.classify_exploration_health(
        682,
        682,
        mod.COVERAGE_FLAT_TICKS - 1,
        True,
        {"completed": 2, "active": 0, "launched": 9, "claude": "ok", "codex": "ok"},
    )
    assert cov_flat == mod.COVERAGE_FLAT_TICKS
    assert level == "WARN"
    assert "re-treading" in detail
    assert "ready needs-diff pairs" in detail


def test_exploration_flat_without_concrete_recovery_is_not_actionable():
    mod = load_self_audit()
    cov_flat, level, detail = mod.classify_exploration_health(
        682,
        682,
        mod.COVERAGE_FLAT_TICKS + 4,
        True,
        {"completed": 2, "active": 0, "launched": 9, "claude": "ok", "codex": "ok"},
        recovery_available=False,
    )
    assert cov_flat == 0
    assert level == "OK"
    assert "no concrete recovery cell" in detail


def test_coverage_recovery_available_rejects_terminal_only_gaps(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mod.LEARN = str(tmp_path / "data" / "learning")
    evidence = tmp_path / "work" / "evidence" / "actionable.txt"
    evidence.parent.mkdir(parents=True)
    evidence.write_text("coverage evidence\n")
    empty_tier = json.dumps([
        {"class": "kernel-memory-corruption", "method": "exploit-escalation", "location": "IOKit:no-result", "outcome_tier": "", "walled": False},
    ])
    terminal = json.dumps([
        {"class": "memory-safety-codec", "method": "static-audit", "location": "ImageIO:x", "outcome_tier": "rejected", "walled": False},
        {"class": "kernel-memory-corruption", "method": "runtime-trace", "location": "IOKit:y", "outcome_tier": "parsed", "walled": True},
    ])
    missing_evidence = json.dumps([
        {"class": "kernel-memory-corruption", "method": "runtime-trace", "location": "IOKit:z", "outcome_tier": "parsed", "walled": False, "evidence": "work/evidence/missing.txt"},
    ])
    actionable = json.dumps([
        {"class": "kernel-memory-corruption", "method": "runtime-trace", "location": "IOKit:z", "outcome_tier": "parsed", "walled": False, "evidence": "work/evidence/actionable.txt"},
    ])
    with patch.object(mod, "sh", return_value="null"):
        assert mod.coverage_recovery_available() is False
    with patch.object(mod, "sh", return_value=empty_tier):
        assert not mod.coverage_recovery_available()
    with patch.object(mod, "sh", return_value=terminal):
        assert not mod.coverage_recovery_available()
    with patch.object(mod, "sh", return_value=missing_evidence):
        assert not mod.coverage_recovery_available()
    with patch.object(mod, "sh", return_value=actionable):
        assert mod.coverage_recovery_available()


def test_coverage_recovery_available_rejects_mismatched_feedback_provenance(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mod.LEARN = str(tmp_path / "custom-learning")
    evidence = tmp_path / "work" / "evidence" / "mapping.md"
    evidence.parent.mkdir(parents=True)
    evidence.write_text("coverage evidence\n")
    feedback = Path(mod.LEARN) / "feedback.jsonl"
    feedback.parent.mkdir(parents=True)
    feedback.write_text(json.dumps({
        "kind": "observation",
        "artifact": "work/evidence/mapping.md",
        "provenance": "source_rev=old;target_build=25F80-victim/25F84-fixed;input_sha256=NONE",
    }) + "\n")
    stale_cell = json.dumps([{
        "class": "integer-overflow",
        "method": "disasm-diff",
        "location": "JavaScriptCore:FunctionParser",
        "build": "25F84",
        "outcome_tier": "clean-parse",
        "walled": False,
        "evidence": "work/evidence/mapping.md",
    }])

    with patch.object(mod, "sh", return_value=stale_cell):
        assert not mod.coverage_recovery_available()

    feedback.write_text(json.dumps({
        "kind": "observation",
        "artifact": "work/evidence/mapping.md",
        "provenance": "source_rev=old;target_build=25F84;input_sha256=NONE",
    }) + "\n")
    with patch.object(mod, "sh", return_value=stale_cell):
        assert mod.coverage_recovery_available()


def test_campaign_metrics_warns_stale_active(tmp_path):
    mod = load_self_audit()
    mod.CAMPAIGN_METRICS = str(tmp_path / "campaign_metrics.jsonl")
    mod.CAMPAIGN_METRICS_MAX_AGE_SEC = 60
    (tmp_path / "campaign_metrics.jsonl").write_text(json.dumps({
        "ts": mod.now() - 600,
        "label": "parser-jackalope",
        "action": "ok",
        "free_disk_gb": 50,
        "free_memory_gb": 10,
        "load_per_core": 1,
        "path_gb": 2,
        "process_tree_rss_gb": 0.5,
    }) + "\n")

    level, key, detail = mod.campaign_metrics_health(
        "imageio-afl", {"method": "parser-jackalope"}, active=True)

    assert level == "WARN"
    assert key == "campaign-metrics"
    assert "stale" in detail


def _write_hygiene_campaign(root, max_queue_files=10):
    spec_dir = root / "config" / "campaigns"
    spec_dir.mkdir(parents=True)
    work = root / "work" / "coverage-fuzz" / "imageio"
    queue = work / "out" / "default" / "queue"
    queue.mkdir(parents=True)
    (queue / "id:000000,orig:seed").write_bytes(b"seed")
    (work / "out" / "default" / "fuzzer_stats").write_text("execs_done : 1\n")
    spec = {
        "id": "imageio-afl",
        "method": "parser-jackalope",
        "work_dir": "work/coverage-fuzz/imageio",
        "out_dir": "work/coverage-fuzz/imageio/out",
        "harness": "work/coverage-fuzz/imageio/harness",
        "cleanup_policy": {
            "archive_dir": "work/campaign-archives/imageio-afl",
            "keep_archives": 2,
            "max_queue_files": max_queue_files,
            "max_queue_gb": 1,
            "max_out_gb": 1,
            "preserve_globs": ["out/default/fuzzer_stats"],
        },
    }
    (spec_dir / "imageio-afl.json").write_text(json.dumps(spec))
    return spec


def test_campaign_hygiene_health_status_does_not_archive(tmp_path):
    mod = load_self_audit()
    spec = _write_hygiene_campaign(tmp_path, max_queue_files=10)
    mod.ROOT = str(tmp_path)
    mod.CAMPAIGN_HYGIENE = str(Path(__file__).with_name("campaign-hygiene.py"))

    actions = []
    level, key, detail = mod.campaign_hygiene_health("imageio-afl", spec, False, {}, actions)

    assert level == "OK"
    assert key == "campaign-hygiene"
    assert "queue=1" in detail
    assert actions == []
    assert not (tmp_path / "work" / "campaign-archives").exists()


def test_campaign_hygiene_health_schedules_inactive_over_cap(tmp_path):
    mod = load_self_audit()
    spec = _write_hygiene_campaign(tmp_path, max_queue_files=0)
    mod.ROOT = str(tmp_path)
    mod.CAMPAIGN_HYGIENE = str(Path(__file__).with_name("campaign-hygiene.py"))
    mod.CAMPAIGN_HYGIENE_COOLDOWN_SEC = 0
    mod.campaign_hygiene_process_active = lambda campaign_id: False

    scheduled = []

    def fake_schedule(campaign_id, st):
        scheduled.append(campaign_id)
        st["campaign_hygiene_last_schedule_ts"] = mod.now()
        return 1234

    mod.schedule_campaign_hygiene = fake_schedule
    actions = []
    st = {}
    level, key, detail = mod.campaign_hygiene_health("imageio-afl", spec, False, st, actions)

    assert level == "WARN"
    assert key == "campaign-hygiene"
    assert "scheduled" in detail
    assert scheduled == ["imageio-afl"]
    assert actions == ["scheduled campaign hygiene imageio-afl pid=1234"]
    assert st["campaign_hygiene_last_schedule_ts"] > 0


def test_active_method_marker_requires_mapped_leaf_contract(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    marker = data / "active_methods.json"
    mod.ACTIVE_METHODS = str(marker)
    pid = os.getpid()
    old_pid_alive = mod.pid_alive
    old_pid_command = mod.pid_command
    try:
        mod.pid_alive = lambda _pid: True
        mod.pid_command = lambda _pid: "FuzzilliCli --profile=jsc"
        marker.write_text(json.dumps({
            "version": 1,
            "entries": [{
                "method": "webkit-fuzzilli",
                "ts": mod.now(),
                "pid": pid,
            }],
        }) + "\n")
        active, stale = mod.active_method_keys()
        assert "webkit-fuzzilli" not in active
        assert "webkit-fuzzilli" in stale
        assert not marker.exists()

        marker.write_text(json.dumps({
            "version": 1,
            "entries": [{
                "method": "webkit-fuzzilli",
                "ts": mod.now(),
                "pid": pid,
                "mapped_leaf": "JavaScriptCore:DFGClobberize",
                "seed_contract": "structure-preserving",
                "coverage_target": "Fuzzilli_edges",
            }],
        }) + "\n")
        active, stale = mod.active_method_keys()
        assert "webkit-fuzzilli" in active
        assert "webkit-fuzzilli" not in stale
    finally:
        mod.pid_alive = old_pid_alive
        mod.pid_command = old_pid_command


def test_unmapped_method_quarantine_persists_after_process_stops():
    mod = load_self_audit()
    old_autostop = mod.UNMAPPED_METHOD_AUTOSTOP
    old_window = mod.UNMAPPED_METHOD_QUARANTINE_SEC
    try:
        mod.UNMAPPED_METHOD_AUTOSTOP = False
        mod.UNMAPPED_METHOD_QUARANTINE_SEC = 3600
        st, actions = {}, []

        def matcher(pattern):
            if "FuzzilliCli" in pattern:
                return [{"pid": 1234, "pgid": 1234, "cmd": "FuzzilliCli --profile=jsc"}]
            return []

        rows = mod.method_health_rows(set(), st, actions, process_matcher=matcher, launchd_checker=lambda _label: False)
        assert any(row[0] == "CRIT" and row[1] == "method:webkit-fuzzilli" and "quarantine active" in row[2] for row in rows)
        assert "webkit-fuzzilli" in st["unmapped_method_quarantine"]

        rows = mod.method_health_rows(set(), st, [], process_matcher=lambda _pattern: [], launchd_checker=lambda _label: False)
        assert any(row[0] == "WARN" and row[1] == "method:webkit-fuzzilli" and "now stopped" in row[2] for row in rows)

        mod.method_health_rows({"webkit-fuzzilli"}, st, [], process_matcher=lambda _pattern: [], launchd_checker=lambda _label: False)
        assert "webkit-fuzzilli" not in st["unmapped_method_quarantine"]
    finally:
        mod.UNMAPPED_METHOD_AUTOSTOP = old_autostop
        mod.UNMAPPED_METHOD_QUARANTINE_SEC = old_window


class DirectMonkeyPatch:
    def __init__(self):
        self._changes = []

    def setattr(self, target, name, value):
        self._changes.append((target, name, getattr(target, name)))
        setattr(target, name, value)

    def undo(self):
        for target, name, value in reversed(self._changes):
            setattr(target, name, value)


def test_recent_overseer_report_ignores_human_gated_payout_doctor_warn():
    mod = load_self_audit()
    # Pin the live probe: this assertion is about human-gating precedence, and must
    # not depend on whether this host's doctor happens to be lock-skipped right now.
    mod.live_doctor_healthy = lambda: False
    tmp_path = Path(tempfile.mkdtemp())
    report = tmp_path / "overseer.log"
    report.write_text(
        "WARN:appleworm-mem doctor WARN: [WARN] payout loop open — 29 confirmed finding(s) but 2 Apple verdict(s) recorded\n"
    )
    mod.OVERSEER_REPORT_LOGS = [str(report)]
    got = mod.recent_overseer_report_health()
    assert got[0] == "OK", got


def test_recent_overseer_report_preserves_machine_doctor_warn_when_live_still_unhealthy():
    # A historical doctor WARN in the overseer log stays blocking only while the live doctor
    # is still unhealthy. If live doctor is healthy the stale WARN is cleared (see
    # test_overseer_report_health_ok_when_stale_doctor_warn_but_live_doctor_healthy).
    mod = load_self_audit()
    mod.live_doctor_healthy = lambda: False
    tmp_path = Path(tempfile.mkdtemp())
    report = tmp_path / "overseer.log"
    report.write_text(
        "WARN:appleworm-mem doctor WARN: [WARN] runtime source dirty — 1 dirty/untracked row(s): M runner/overseer.mjs\n"
    )
    mod.OVERSEER_REPORT_LOGS = [str(report)]
    got = mod.recent_overseer_report_health()
    assert got[0] == "WARN", got


def test_self_audit_doctor_warn_atom_identities_throttle_changed_bundles():
    mod = load_self_audit()
    ts = 100000
    payout_only = (
        "WARN",
        "appleworm-mem",
        "doctor WARN: [WARN] payout loop open - 29 confirmed finding(s) but 2 Apple verdict(s) recorded",
    )
    bundled = (
        "WARN",
        "appleworm-mem",
        "doctor WARN: [WARN] payout loop open - 29 confirmed finding(s) but 2 Apple verdict(s) recorded; "
        "[WARN] live hunter singleton - 0 pid(s)",
    )

    posted = mod.self_audit_mark_alerts_posted([bundled], {}, ts)
    due, _ = mod.self_audit_due_alerts([payout_only], posted, ts + 3600)
    assert due == []
    due, _ = mod.self_audit_due_alerts([payout_only], posted, ts + 25 * 3600)
    assert due == [payout_only]

    posted = mod.self_audit_mark_alerts_posted([payout_only], {}, ts)
    due, _ = mod.self_audit_due_alerts([bundled], posted, ts + 3600)
    assert due == []


def test_self_audit_push_health_identity_ignores_unpushed_count_changes():
    mod = load_self_audit()
    ts = 100000
    push_27 = (
        "WARN",
        "push",
        "27 commit(s) unpushed to GitHub main and dry-run push failed; fix remote write auth or relay deploy so M2-only changes do not fork silently",
    )
    push_28 = (
        "WARN",
        "push",
        "28 commit(s) unpushed to GitHub main and dry-run push failed; fix remote write auth or relay deploy so M2-only changes do not fork silently",
    )
    push_ok = (
        "WARN",
        "push",
        "28 commit(s) ready to push to GitHub main (dry-run OK); push origin HEAD:main or relay deploy now",
    )

    assert mod.self_audit_alert_identity(push_27) == mod.self_audit_alert_identity(push_28)
    posted = mod.self_audit_mark_alerts_posted([push_27], {}, ts)
    due, _ = mod.self_audit_due_alerts([push_28], posted, ts + 3600)
    assert due == []
    due, _ = mod.self_audit_due_alerts([push_28], posted, ts + 25 * 3600)
    assert due == [push_28]

    legacy = {
        mod.self_audit_legacy_alert_fingerprint(push_27): {
            "last_unix": ts,
            "level": "WARN",
            "key": "push",
            "detail": push_27[2],
        }
    }
    due, _ = mod.self_audit_due_alerts([push_28], legacy, ts + 3600)
    assert due == []
    due, _ = mod.self_audit_due_alerts([push_ok], posted, ts + 3600)
    assert due == [push_ok]


def test_strict_gate_prints_every_blocking_line_before_failing():
    # RED case: the exact failure this test was written for — `self_audit.py --strict`
    # exited 1 with zero output, so no caller (overseer, launchd, operator) could tell
    # a real health failure from a crashed run.
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH WARN | cyc 1\n"
        "WARN:appleworm-mem doctor WARN: runtime source dirty - 2 dirty/untracked row(s): M runner/overseer.mjs\n"
        "CRIT:runner hunt-orchestrator.mjs DEAD\n"
    )
    mod.SUMMARY = str(summary)
    buf = io.StringIO()
    rc = mod.run_strict_gate(stream=buf)
    out = buf.getvalue()
    assert rc == 1
    assert "self_audit strict blockers:" in out
    assert "runtime source dirty" in out
    assert "hunt-orchestrator.mjs DEAD" in out
    # exit code and explanation come from one list; they cannot disagree
    assert mod.summary_has_health_issue() == bool(mod.strict_blocking_lines())


def test_strict_gate_stays_silent_and_passes_on_healthy_summary():
    # Opposite edge: a clean summary must still exit 0 and print nothing, so the
    # new printing cannot turn a healthy run into log noise or a false blocker.
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary, "HEALTH OK | cyc 1\n")
    mod.SUMMARY = str(summary)
    buf = io.StringIO()
    assert mod.run_strict_gate(stream=buf) == 0
    assert buf.getvalue() == ""


def test_strict_gate_stays_silent_for_nonblocking_and_human_gated_warns():
    # Opposite edge 2: WARNs that strict deliberately tolerates must neither print
    # nor fail — the printing must mirror the predicate exactly, not every WARN line.
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH WARN | cyc 1\n"
        "WARN:coverage coverage cells flat\n"
        "WARN:feedback feedback pairing debt 3 unpaired action rows\n"
    )
    mod.SUMMARY = str(summary)
    buf = io.StringIO()
    assert mod.run_strict_gate(stream=buf) == 0
    assert buf.getvalue() == ""
    assert not mod.summary_has_health_issue()


def test_strict_gate_reports_unreadable_summary_instead_of_silent_exit():
    # A missing/corrupt summary previously produced the same silent exit 1.
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    mod.SUMMARY = str(tmp_path / "does_not_exist.json")
    buf = io.StringIO()
    assert mod.run_strict_gate(stream=buf) == 1
    assert "SUMMARY_UNREADABLE" in buf.getvalue()



# --- probe completeness: an unfinished probe is UNKNOWN, never DEAD/FAIL -----
# Regression for the 2026-08-22 phantom-CRIT pair. Under host load (15.3 on 12
# cores) the 5s launchctl/lockf probes and the 120s doctor probe were starved in
# one tick, and self-audit emitted "overseer DEAD" + "doctor FAIL: doctor exit
# 124" while both targets were healthy. Each RED case below is paired with an
# opposite-edge case proving a genuinely dead/failing target still CRITs.

def test_probe_any_preserves_unknown_when_no_probe_observed_target():
    mod = load_self_audit()
    assert mod.probe_incomplete(mod.probe_any(False, mod.PROBE_INCOMPLETE))
    assert mod.probe_incomplete(mod.probe_any(mod.PROBE_INCOMPLETE))


def test_probe_any_reports_true_when_any_probe_observed_target():
    mod = load_self_audit()
    assert mod.probe_any(mod.PROBE_INCOMPLETE, True) is True
    assert mod.probe_any(True, mod.PROBE_INCOMPLETE) is True


def test_probe_any_still_reports_false_when_every_probe_completed():
    # Opposite edge: without a killed probe, absence must stay a definite negative.
    mod = load_self_audit()
    assert mod.probe_any(False, False) is False
    assert not mod.probe_incomplete(mod.probe_any(False, False))


def test_probe_incomplete_sentinel_is_falsy_for_legacy_truth_tests():
    mod = load_self_audit()
    assert not mod.PROBE_INCOMPLETE
    assert not mod.probe_incomplete(False)


def test_launchd_running_reports_unknown_when_probe_is_killed(monkeypatch):
    mod = load_self_audit()

    def killed(cmd, timeout=15, status=None):
        if isinstance(status, dict):
            status["completed"] = False
        return ""

    monkeypatch.setattr(mod, "sh", killed)
    assert mod.probe_incomplete(mod.launchd_running("system/com.appleworm.overseer"))


def test_launchd_running_still_false_when_job_absent_and_probe_completed(monkeypatch):
    # Opposite edge: launchctl ran and the job is genuinely not loaded.
    mod = load_self_audit()

    def completed_empty(cmd, timeout=15, status=None):
        if isinstance(status, dict):
            status["completed"] = True
        return ""

    monkeypatch.setattr(mod, "sh", completed_empty)
    result = mod.launchd_running("system/com.appleworm.overseer")
    assert result is False and not mod.probe_incomplete(result)


def test_launchd_running_true_when_state_running(monkeypatch):
    mod = load_self_audit()
    monkeypatch.setattr(
        mod, "sh", lambda *a, **k: "system/com.appleworm.overseer = {\n\tstate = running\n}"
    )
    assert mod.launchd_running("system/com.appleworm.overseer") is True


def test_critical_proc_alive_reports_unknown_when_both_scans_are_killed(monkeypatch):
    mod = load_self_audit()

    def killed_sh(cmd, timeout=15, status=None):
        if isinstance(status, dict):
            status["completed"] = False
        return ""

    def killed_ps(argv, timeout=5, status=None):
        if isinstance(status, dict):
            status["completed"] = False
        return ""

    monkeypatch.setattr(mod, "sh", killed_sh)
    monkeypatch.setattr(mod, "bounded_command_output", killed_ps)
    assert mod.probe_incomplete(mod.critical_proc_alive("overseer.mjs"))


def test_critical_proc_alive_still_false_when_scans_complete_without_match(monkeypatch):
    # Opposite edge: both scans ran, nothing matched -> genuinely DEAD.
    mod = load_self_audit()
    monkeypatch.setattr(mod, "sh", lambda *a, **k: "")
    monkeypatch.setattr(mod, "bounded_command_output", lambda *a, **k: "")
    result = mod.critical_proc_alive("overseer.mjs")
    assert result is False and not mod.probe_incomplete(result)


def test_hunt_lock_held_reports_unknown_on_probe_timeout(monkeypatch):
    mod = load_self_audit()

    def timed_out(*args, **kwargs):
        raise TimeoutExpired(cmd="lockf", timeout=5)

    monkeypatch.setattr(mod.subprocess, "run", timed_out)
    assert mod.probe_incomplete(mod.hunt_lock_held())
    assert mod.probe_incomplete(mod.overseer_lock_held())


def test_lock_held_still_false_when_lock_probe_completes_unheld(monkeypatch):
    # Opposite edge: lockf ran and acquired the lock -> nothing holds it.
    mod = load_self_audit()
    monkeypatch.setattr(
        mod.subprocess, "run",
        lambda *a, **k: CompletedProcess(args=a, returncode=0, stdout="", stderr=""),
    )
    result = mod.hunt_lock_held()
    assert result is False and not mod.probe_incomplete(result)


def test_liveness_finding_warns_instead_of_crit_when_probe_incomplete():
    mod = load_self_audit()
    level, detail = mod.probe_liveness_finding("overseer", mod.PROBE_INCOMPLETE)
    assert level == "WARN"
    assert "UNKNOWN" in detail and "DEAD" not in detail.replace("not reported DEAD", "")


def test_liveness_finding_still_crits_when_target_is_definitely_dead():
    # Must-still-fail: a completed probe that saw nothing keeps the CRIT.
    mod = load_self_audit()
    level, detail = mod.probe_liveness_finding("overseer", False)
    assert level == "CRIT" and detail.endswith("DEAD")
    assert mod.probe_liveness_finding("overseer", True)[0] == "OK"


def test_confirmed_absence_debounce_suppresses_supervisor_restart_window():
    """RED/GREEN: one completed-negative sample of a restart-capable process is WARN, not CRIT.

    Measured motivation: 268 of 362 historical `hunt-orchestrator.mjs DEAD` CRITs in
    logs/self-audit.log were already alive again on the next audit tick, yet each one
    latched into pipeline_latest.json as the top blocking alert.
    """
    mod = load_self_audit()
    t0 = 1_000_000

    level, detail, absent = mod.classify_liveness(
        "hunt-orchestrator.mjs", False, absent_since=None, now_unix=t0, confirm_sec=300
    )
    assert level == "WARN", level
    assert "restart window" in detail
    assert "DEAD only after 300s" in detail
    assert absent == t0

    # Still inside the confirmation window on a later tick -> still WARN, clock preserved.
    level, detail, absent2 = mod.classify_liveness(
        "hunt-orchestrator.mjs", False, absent_since=absent, now_unix=t0 + 120, confirm_sec=300
    )
    assert level == "WARN", level
    assert "absent 120s" in detail
    assert absent2 == t0

    # Process came back -> OK and the clock is cleared, so the next blip restarts debounce.
    level, detail, absent3 = mod.classify_liveness(
        "hunt-orchestrator.mjs", True, absent_since=absent2, now_unix=t0 + 180, confirm_sec=300
    )
    assert level == "OK" and detail == "hunt-orchestrator.mjs alive"
    assert absent3 is None


def test_confirmed_absence_debounce_still_crits_on_sustained_outage():
    """Must-still-fail edge: a real outage past the confirmation window still CRITs."""
    mod = load_self_audit()
    t0 = 1_000_000

    _, _, absent = mod.classify_liveness(
        "overseer", False, absent_since=None, now_unix=t0, confirm_sec=300
    )
    level, detail, absent2 = mod.classify_liveness(
        "overseer", False, absent_since=absent, now_unix=t0 + 300, confirm_sec=300
    )
    assert level == "CRIT", level
    assert "DEAD" in detail and "absent 300s" in detail and "confirmed across ticks" in detail
    assert absent2 == t0

    # And it stays CRIT on every later tick of the same outage.
    level, _, _ = mod.classify_liveness(
        "overseer", False, absent_since=absent2, now_unix=t0 + 4000, confirm_sec=300
    )
    assert level == "CRIT"


def test_confirmed_absence_debounce_ignores_incomplete_probe_for_the_clock():
    """An UNKNOWN probe neither starts, advances, nor clears the confirmation clock."""
    mod = load_self_audit()
    t0 = 1_000_000

    # UNKNOWN with no prior absence must not start the clock (else a starved probe would
    # manufacture a DEAD verdict a few ticks later).
    level, detail, absent = mod.classify_liveness(
        "hunt-orchestrator.mjs", mod.PROBE_INCOMPLETE, absent_since=None, now_unix=t0, confirm_sec=300
    )
    assert level == "WARN" and "UNKNOWN" in detail and absent is None

    # UNKNOWN mid-outage must not clear an already-running clock either.
    _, _, started = mod.classify_liveness(
        "hunt-orchestrator.mjs", False, absent_since=None, now_unix=t0, confirm_sec=300
    )
    level, _, kept = mod.classify_liveness(
        "hunt-orchestrator.mjs", mod.PROBE_INCOMPLETE, absent_since=started, now_unix=t0 + 100,
        confirm_sec=300,
    )
    assert level == "WARN" and kept == started
    level, _, _ = mod.classify_liveness(
        "hunt-orchestrator.mjs", False, absent_since=kept, now_unix=t0 + 300, confirm_sec=300
    )
    assert level == "CRIT"


def test_confirmed_absence_debounce_defers_to_maintenance_and_undebounced_wrapper():
    """Neighboring valid behavior: maintenance still OK; the no-state wrapper still CRITs."""
    mod = load_self_audit()

    level, detail, absent = mod.classify_liveness(
        "hunt-orchestrator.mjs",
        False,
        absent_since=1_000_000,
        now_unix=1_000_999,
        confirm_sec=300,
        maintenance_active=True,
        maintenance_detail="deploy-m2 runtime restart marker age 35s/300s",
    )
    assert level == "OK" and "restart in progress" in detail and absent is None

    # probe_liveness_finding keeps its undebounced contract for every existing caller.
    assert mod.probe_liveness_finding("hunt-orchestrator.mjs", False) == (
        "CRIT", "hunt-orchestrator.mjs DEAD",
    )


def test_liveness_finding_keeps_suffix_on_every_branch():
    mod = load_self_audit()
    for state in (True, False, mod.PROBE_INCOMPLETE):
        assert "(log 3m old)" in mod.probe_liveness_finding("host-reaper", state, suffix=" (log 3m old)")[1]


def test_cycle_progress_requires_hunter_process_not_launchd_or_lock_fallback(tmp_path, monkeypatch):
    """Stale launchd/lock state must not manufacture a hunt.log stall."""
    mod = load_self_audit()
    now_ts = 200000
    captured_state = {}
    logs = tmp_path / "logs"
    logs.mkdir()
    (tmp_path / "hunt.log").write_text("hunt cycle 7\n")
    (logs / "host-reaper.log").write_text("ok\n")
    mod.ROOT = str(tmp_path)
    mod.SUMMARY = str(tmp_path / "data" / "self_audit_summary.json")
    mod.LOG = str(logs / "self-audit.log")
    mod.SLACK_ENABLED = False
    mod.CODEX_CHILD_AUTOFIX = False
    mod.JACKALOPE_AUTOFIX = False
    mod.NEEDS_DIFF_ENFORCER_INTERVAL_SEC = 10**9

    monkeypatch.setattr(mod, "now", lambda: now_ts)
    monkeypatch.setattr(mod, "load_state", lambda: {"cycle": 7, "cycle_stall": 14})
    monkeypatch.setattr(mod, "save_state", lambda st: captured_state.update(st))
    monkeypatch.setattr(mod, "maintenance_restart_marker", lambda: (False, ""))
    monkeypatch.setattr(mod, "maintenance_recent_from_state", lambda *a, **k: (False, ""))
    monkeypatch.setattr(mod, "maintenance_recent_from_log", lambda *a, **k: (False, ""))
    monkeypatch.setattr(mod, "local_appleworm_disabled", lambda: False)
    monkeypatch.setattr(mod, "critical_proc_alive", lambda pat: False if pat == mod.HUNTER_ENTRYPOINT_RE else True)
    monkeypatch.setattr(mod, "hunt_launchd_running", lambda: True)
    monkeypatch.setattr(mod, "hunt_lock_held", lambda: True)
    monkeypatch.setattr(mod, "overseer_process_live", lambda: True)
    monkeypatch.setattr(mod, "proc_alive", lambda *a, **k: True)
    monkeypatch.setattr(mod, "launchd_running", lambda *a, **k: True)
    monkeypatch.setattr(mod, "latest_cycle", lambda: 7)
    monkeypatch.setattr(mod, "mtime_age_min", lambda p: 60 if str(p).endswith("hunt.log") else 0)
    monkeypatch.setattr(mod, "stale_hunter_codex_children", lambda: [])
    monkeypatch.setattr(mod, "disk_free_gb", lambda: 160)
    monkeypatch.setattr(mod, "run_appleworm_doctor", lambda: (0, "doctor: healthy\n"))
    monkeypatch.setattr(mod, "obsolete_skill_command_findings", lambda *a, **k: [])
    monkeypatch.setattr(mod, "hardcoded_submission_path_findings", lambda *a, **k: [])
    monkeypatch.setattr(mod, "check_markdown_links", lambda *a, **k: [])
    monkeypatch.setattr(mod, "parser_audit_completeness_findings", lambda *a, **k: [])
    monkeypatch.setattr(mod, "parser_coverage_audit_findings", lambda *a, **k: [])
    monkeypatch.setattr(mod, "parser_audit_backlog_health", lambda *a, **k: ("OK", "parser-audit-backlog", "ok"))
    monkeypatch.setattr(mod, "phantom_finding_rows", lambda: 0)
    monkeypatch.setattr(mod, "classify_push_health", lambda *a, **k: ("OK", "push", "ok"))
    monkeypatch.setattr(mod, "coverage_count", lambda: 5)
    monkeypatch.setattr(mod, "coverage_activity_unix", lambda: now_ts)
    monkeypatch.setattr(mod, "recent_hunt_digest_status", lambda: {})
    monkeypatch.setattr(mod, "coverage_recovery_available", lambda: False)
    monkeypatch.setattr(mod, "classify_exploration_health", lambda *a, **k: (0, "OK", "coverage ok"))
    monkeypatch.setattr(mod, "exploration_finding_code", lambda *a, **k: "")
    monkeypatch.setattr(mod, "last_finding_unix", lambda: now_ts - 3600)
    monkeypatch.setattr(mod, "read_focus", lambda: "prefer-memory")
    monkeypatch.setattr(mod, "frame_is_stale", lambda *a, **k: False)
    monkeypatch.setattr(mod, "focus_covers_memory_corruption", lambda *a, **k: True)
    monkeypatch.setattr(mod, "memcorrupt_last_hunted_unix", lambda: now_ts - 3600)
    monkeypatch.setattr(mod, "recent_overseer_report_health", lambda: ("OK", "overseer-report", "ok"))
    monkeypatch.setattr(mod, "apple_cve_miss_review_health", lambda: ("OK", "apple-cve-miss-review", "ok"))
    monkeypatch.setattr(mod, "managed_campaign_health", lambda: ("OK", "jackalope-managed", "ok", False))
    monkeypatch.setattr(mod, "resource_guard_health", lambda: ("OK", "resource-guard", "ok"))
    monkeypatch.setattr(mod, "read_json_file", lambda *a, **k: {})
    monkeypatch.setattr(mod, "managed_campaign_active", lambda *a, **k: False)
    monkeypatch.setattr(mod, "campaign_metrics_health", lambda *a, **k: ("OK", "campaign-metrics", "ok"))
    monkeypatch.setattr(mod, "campaign_hygiene_health", lambda *a, **k: ("OK", "campaign-hygiene", "ok"))
    monkeypatch.setattr(mod, "active_method_keys", lambda: ([], []))
    monkeypatch.setattr(mod, "method_health_rows", lambda *a, **k: [])
    monkeypatch.setattr(mod, "jackalope_stats", lambda: {"execs": 0})
    monkeypatch.setattr(mod, "proc_running_re", lambda *a, **k: False)
    monkeypatch.setattr(mod, "jackalope_campaign_retired", lambda: True)
    monkeypatch.setattr(mod, "run_quarantine_reconcile", lambda: "")
    monkeypatch.setattr(mod, "run_audit_autoresolve", lambda *a, **k: "")
    monkeypatch.setattr(mod, "run_needs_diff_timeout_enforcer", lambda: [("OK", "research-intel-needs-diff", "ok", "")])
    monkeypatch.setattr(mod, "run_research_intel_feed_ingest", lambda: ("OK", "research-intel-feed", "ok", ""))
    monkeypatch.setattr(mod, "host_seed_freshness", lambda *a, **k: ("OK", "host-seed", "ok", "", {}))
    monkeypatch.setattr(mod, "package_status_context", lambda: "")
    monkeypatch.setattr(mod, "self_audit_due_alerts", lambda alerts, posted, ts: ([], posted))
    monkeypatch.setattr(mod, "self_audit_seed_seen_alerts", lambda alerts, posted, ts: posted)
    monkeypatch.setattr(mod, "self_audit_recovery_active_records", lambda *a, **k: {})
    monkeypatch.setattr(mod, "self_audit_due_recoveries", lambda *a, **k: ([], {}))
    monkeypatch.setattr(mod, "self_audit_flap_lines", lambda *a, **k: ([], {}, {}))

    def fake_sh(cmd, *args, **kwargs):
        if "git remote get-url" in cmd:
            return "git@github.com:hazcod/appleworm.git\n"
        if "git remote" in cmd:
            return "origin\n"
        if "git ls-remote" in cmd or "git fetch" in cmd:
            return "OK\n"
        if "rev-parse --abbrev-ref" in cmd:
            return "main\n"
        if "rev-list --count" in cmd:
            return "0\n"
        return ""

    monkeypatch.setattr(mod, "sh", fake_sh)

    mod.audit()

    summary = json.loads(Path(mod.SUMMARY).read_text())
    cycle_rows = [row for row in summary["findings"] if row["key"] == "cycle-progress"]
    assert cycle_rows == [{
        "level": "OK",
        "key": "cycle-progress",
        "detail": "hunter process not observed; cycle progress handled by runner liveness",
    }]
    assert captured_state["cycle_stall"] == 0
    assert Path(mod.FOCUS).exists()


def test_doctor_probe_incomplete_only_for_timeout_without_fail_lines():
    mod = load_self_audit()
    assert mod.doctor_probe_incomplete(124, [])
    # Opposite edges: a real failure, and a timeout that still surfaced a FAIL line.
    assert not mod.doctor_probe_incomplete(1, [])
    assert not mod.doctor_probe_incomplete(0, [])
    assert not mod.doctor_probe_incomplete(124, ["[FAIL] Tart VM health — base missing"])


def test_live_doctor_healthy_reports_unknown_when_doctor_probe_times_out(monkeypatch):
    mod = load_self_audit()
    monkeypatch.setattr(
        mod, "run_appleworm_doctor",
        lambda *a, **k: (124, "TIMEOUT: appleworm-mem doctor exceeded 120s"),
    )
    assert mod.probe_incomplete(mod.live_doctor_healthy())


def test_live_doctor_healthy_still_false_when_doctor_reports_a_failed_check(monkeypatch):
    # Must-still-fail: a real [FAIL] must not be laundered into UNKNOWN.
    mod = load_self_audit()
    monkeypatch.setattr(
        mod, "run_appleworm_doctor",
        lambda *a, **k: (1, "[FAIL] Tart VM health — base missing"),
    )
    result = mod.live_doctor_healthy()
    assert result is False and not mod.probe_incomplete(result)


def test_overseer_report_health_warns_when_liveness_probe_incomplete(monkeypatch):
    mod = load_self_audit()
    monkeypatch.setattr(mod, "overseer_process_live", lambda: mod.PROBE_INCOMPLETE)
    level, key, detail = mod.classify_overseer_report_health(
        "[overseer] change report\nHEALTH CRIT overseer DEAD"
    )
    assert (level, key) == ("WARN", "overseer-report")
    assert "did not complete" in detail


def test_overseer_report_health_still_crits_when_overseer_definitely_dead(monkeypatch):
    # Must-still-fail: a completed probe that saw no overseer keeps the restart CRIT.
    mod = load_self_audit()
    monkeypatch.setattr(mod, "overseer_process_live", lambda: False)
    level, key, detail = mod.classify_overseer_report_health(
        "[overseer] change report\nHEALTH CRIT overseer DEAD"
    )
    assert (level, key) == ("CRIT", "overseer-report")
    assert "restart com.appleworm.overseer" in detail


def test_overseer_report_health_warns_when_live_doctor_probe_incomplete(monkeypatch):
    mod = load_self_audit()
    monkeypatch.setattr(mod, "overseer_process_live", lambda: True)
    monkeypatch.setattr(mod, "live_doctor_healthy", lambda: mod.PROBE_INCOMPLETE)
    level, key, detail = mod.classify_overseer_report_health(
        "[overseer] change report\nObserved: doctor FAIL: doctor exit 124"
    )
    assert (level, key) == ("WARN", "overseer-report")
    assert "did not complete" in detail


def test_overseer_report_health_still_crits_when_live_doctor_unhealthy(monkeypatch):
    # Must-still-fail: a live doctor that actually fails keeps the CRIT.
    mod = load_self_audit()
    monkeypatch.setattr(mod, "overseer_process_live", lambda: True)
    monkeypatch.setattr(mod, "live_doctor_healthy", lambda: False)
    level, key, _ = mod.classify_overseer_report_health(
        "[overseer] change report\nObserved: doctor FAIL: [FAIL] disk free"
    )
    assert (level, key) == ("CRIT", "overseer-report")


def test_doctor_probe_incomplete_covers_overlapping_lock_skip():
    """A skipped doctor run reached no verdict, exactly like a killed probe.

    cmd/appleworm-mem/main.go cmdDoctor prints '[SKIP] doctor lock held ...' and
    os.Exit(0) BEFORE running a single check, so rc=0 carries zero verdicts.
    Treating that as a completed probe lets an unrelated concurrent doctor run
    decide self-audit health.
    """
    mod = load_self_audit()
    skip = "[SKIP] doctor lock held by process 9769; skipping overlapping run\n"

    assert mod.doctor_probe_incomplete(0, [], skip)
    assert mod.doctor_probe_reason(0, [], skip).startswith("another doctor run held the lock")
    # timeout channel still detected, and still named distinctly
    assert mod.doctor_probe_incomplete(124, [], "")
    assert "did not complete within" in mod.doctor_probe_reason(124, [], "")


def test_doctor_probe_incomplete_does_not_swallow_real_failures():
    """Opposite edge: a probe that DID observe a failed check stays a failure."""
    mod = load_self_audit()
    skip = "[SKIP] doctor lock held by process 9769; skipping overlapping run\n"

    # real verdicts present -> never 'incomplete', on either channel
    assert not mod.doctor_probe_incomplete(1, ["[FAIL] live hunter singleton — 0 pid(s)"], skip)
    assert not mod.doctor_probe_incomplete(124, ["[FAIL] disk — 1GB free"], "")
    # an ordinary healthy run is complete, not incomplete
    assert not mod.doctor_probe_incomplete(0, [], "[PASS] disk — 90GB free\n")
    # an ordinary failing run is complete, not incomplete
    assert not mod.doctor_probe_incomplete(1, [], "[PASS] disk — 90GB free\n")


def test_live_doctor_healthy_reports_unknown_when_doctor_lock_is_held(monkeypatch):
    mod = load_self_audit()
    skip = "[SKIP] doctor lock held by process 9769; skipping overlapping run\n"
    monkeypatch.setattr(mod, "run_appleworm_doctor", lambda *a, **k: (0, skip))

    assert mod.probe_incomplete(mod.live_doctor_healthy())


def test_live_doctor_healthy_still_false_when_lock_free_probe_fails(monkeypatch):
    """Opposite edge: a real completed unhealthy doctor must stay hard-False."""
    mod = load_self_audit()
    monkeypatch.setattr(
        mod, "run_appleworm_doctor", lambda *a, **k: (1, "[FAIL] live hunter singleton — 0 pid(s)\n")
    )

    result = mod.live_doctor_healthy()
    assert result is False
    assert not mod.probe_incomplete(result)


def test_stale_doctor_fail_log_is_not_crit_when_live_probe_was_lock_skipped(monkeypatch):
    """Regression: an unrelated concurrent doctor run must not manufacture CRIT."""
    mod = load_self_audit()
    skip = "[SKIP] doctor lock held by process 9769; skipping overlapping run\n"
    monkeypatch.setattr(mod, "run_appleworm_doctor", lambda *a, **k: (0, skip))

    level, key, detail = mod.classify_overseer_report_health("Observed: doctor FAIL: [FAIL] old\n")
    assert level == "WARN"
    assert key == "overseer-report"
    assert "did not complete" in detail

    # a stale WARN must likewise not be preserved on the strength of a skipped probe
    level2, _, detail2 = mod.classify_overseer_report_health("doctor WARN: feedback pairing debt\n")
    assert level2 == "WARN"
    assert "did not complete" in detail2


def test_stale_doctor_fail_log_stays_crit_when_live_probe_completes_unhealthy(monkeypatch):
    """Opposite edge: the CRIT path must still fire on a completed failing probe."""
    mod = load_self_audit()
    monkeypatch.setattr(
        mod, "run_appleworm_doctor", lambda *a, **k: (1, "[FAIL] live hunter singleton — 0 pid(s)\n")
    )

    level, _, detail = mod.classify_overseer_report_health("Observed: doctor FAIL: [FAIL] old\n")
    assert level == "CRIT"
    assert "doctor FAIL" in detail


def test_human_gated_doctor_warn_clears_even_when_live_probe_was_lock_skipped(monkeypatch):
    """Precedence: human-gated WARNs are never machine blockers, verdict or not."""
    mod = load_self_audit()
    skip = "[SKIP] doctor lock held by process 9769; skipping overlapping run\n"
    monkeypatch.setattr(mod, "run_appleworm_doctor", lambda *a, **k: (0, skip))

    level, _, detail = mod.classify_overseer_report_health(
        "WARN:appleworm-mem doctor WARN: [WARN] payout loop open — 29 confirmed finding(s) but 2 Apple verdict(s) recorded\n"
    )
    assert level == "OK"
    assert "human-gated" in detail




def test_deploy_gate_ignores_abandoned_cycle_reconciliation_warn():
    """The stale-action reconciliation WARN is a rolling-window loop-health rate that ages out on
    its own, so it must not deadlock a code deploy or strict health gate."""
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    warn = (
        "WARN:appleworm-mem doctor WARN: [WARN] feedback stale-action reconciliation — "
        "16/123 action(s) auto-closed by the stale-action watchdog (13%); warn at 10% over >=40 actions\n"
    )
    write_summary(summary, "HEALTH WARN | cyc 1 | cov 5 | focus all | last-find 3h\n" + warn)
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    # It remains operator-visible in the summary and is not mislabeled as human-gated, while the
    # existing rolling-window feedback-warning contract keeps it out of strict blockers.
    assert not mod.warn_line_is_human_gated(warn.strip())
    assert "feedback stale-action reconciliation" in summary.read_text()
    assert not mod.strict_blocking_lines()
    # Must-still-block edge: a genuine source-health WARN bundled alongside still blocks the deploy.
    write_summary(
        summary,
        "HEALTH WARN | cyc 1 | cov 5 | focus all | last-find 3h\n"
        + warn.rstrip("\n")
        + "; [WARN] runtime source dirty — 1 dirty/untracked row(s): M runner/overseer.mjs\n",
    )
    mod.SUMMARY = str(summary)
    assert mod.summary_blocks_deploy()


def test_deploy_gate_ignores_package_hold_timeout_backlog():
    """Stale package-hold backlog is operator work; it must not deadlock source deploy."""
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    warn = (
        "WARN:package-hold-timeout package-hold timeout: 21 package hold(s) stale past 7d; "
        "10 match submitted-surfaces ledger and need duplicate check first\n"
    )
    write_summary(summary, "HEALTH WARN | cyc 1 | cov 5 | focus all | last-find 53h\n" + warn)
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    assert not mod.warn_line_is_human_gated(warn.strip())
    assert not mod.strict_blocking_lines()

    # Must-still-block edge: enforcer failure is code/infra health, not operator backlog.
    write_summary(
        summary,
        "HEALTH WARN | cyc 1 | cov 5 | focus all | last-find 53h\n"
        "WARN:package-hold-timeout package-hold enforcer errors: 1 row(s)\n",
    )
    assert mod.summary_blocks_deploy()


def test_shell_script_exec_bit_guard_flags_only_nonexecutable_shebang_scripts(tmp_path):
    """Paired adversarial guard for the `exit 126` class.

    RED half: a tracked shell script that declares a shebang but is indexed 100644 is reported —
    that is the exact state `scripts/variant-stage.sh` was in when a hunt cycle recorded
    `zsh exit 126: scripts/variant-stage.sh is not executable; target not reached`.

    Opposite-edge halves that must STILL pass: an executable shebang script is silent, and a
    tracked `.sh` with no shebang claims nothing and is silent too, so the guard cannot be
    satisfied by blanket-chmodding every file in the repo.
    """
    sa = load_self_audit()
    import subprocess as sp

    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    sp.run(["git", "init", "-q"], cwd=root, check=True)

    broken = root / "scripts" / "producer.sh"
    broken.write_text("#!/bin/bash\necho produce\n")
    ok = root / "scripts" / "runnable.sh"
    ok.write_text("#!/bin/bash\necho ok\n")
    ok.chmod(0o755)
    fragment = root / "scripts" / "fragment.sh"
    fragment.write_text("# sourced fragment, declares no interpreter\nAPPLEWORM_X=1\n")

    sp.run(["git", "add", "-A"], cwd=root, check=True)

    findings = sa.shell_script_exec_bit_findings(str(root))
    joined = " ".join(findings)
    if "scripts/producer.sh" not in joined:
        raise AssertionError("non-executable shebang script not reported: %r" % (findings,))
    if "scripts/runnable.sh" in joined:
        raise AssertionError("executable shebang script wrongly reported: %r" % (findings,))
    if "scripts/fragment.sh" in joined:
        raise AssertionError("shebang-less script wrongly reported: %r" % (findings,))

    # GREEN: fixing the index mode clears the finding, so the guard is drainable, not permanent noise.
    broken.chmod(0o755)
    sp.run(["git", "update-index", "--chmod=+x", "scripts/producer.sh"], cwd=root, check=True)
    if sa.shell_script_exec_bit_findings(str(root)):
        raise AssertionError("guard still fires after the mode was repaired: %r" % (
            sa.shell_script_exec_bit_findings(str(root)),))


def test_shell_script_exec_bit_guard_reports_producer_failure_instead_of_silence(tmp_path):
    """An unobservable oracle must FAIL OPEN. If git cannot answer, the guard says so rather than
    reporting a clean repo — otherwise a host without git history would silently retire the whole
    class."""
    sa = load_self_audit()
    plain = tmp_path / "not-a-repo"
    plain.mkdir()
    findings = sa.shell_script_exec_bit_findings(str(plain))
    if not findings:
        raise AssertionError("guard reported clean on a directory git cannot enumerate")
    if "git ls-files" not in " ".join(findings):
        raise AssertionError("producer failure not named: %r" % (findings,))


def _declared_test_names():
    """Every module-level `def test_*` in THIS file, read from source.

    The runner below collects tests out of `globals()`, which only contains the definitions the
    interpreter has already executed. When the runner sat in the middle of the file, every test
    appended after it was collected as zero tests and the Makefile still printed
    "python tests: N passed" — a false green. `test_deploy_gate_ignores_abandoned_cycle_reconciliation_warn`
    lived in that dead zone. Comparing the SOURCE declarations against the collected callables makes
    that class fail loudly no matter where a future test is appended.
    """
    import ast as _ast

    tree = _ast.parse(Path(__file__).read_text(encoding="utf-8"))
    return {
        node.name
        for node in tree.body
        if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)) and node.name.startswith("test_")
    }


def test_apple_cves_needs_diff_finding_warns_on_stale_high_signal_rows():
    """The apple-cves ledger source must reach self_audit as its own structured finding.
    Before the fix the enforcer returned one tuple keyed research-intel-needs-diff, so
    apple-cves rot had no finding key and could never be surfaced or actioned."""
    mod = load_self_audit()
    finding = mod.apple_cves_needs_diff_finding({
        "timeout_days": 7,
        "apple_cves_scanned": 3273,
        "apple_cves_stall_statuses": ["needs-diff", "deferred"],
        "apple_cves_stalled": [
            {"lead": "apple-cve-cve-2026-43710-macos-15-7-8-hfs", "priority": 145,
             "cvss": 9.8, "status": "deferred", "age_days": 18.0},
        ],
    })
    level, key, detail, action = finding
    assert level == "WARN"
    assert key == "apple-cves-needs-diff"
    assert "apple-cve-cve-2026-43710-macos-15-7-8-hfs" in detail
    assert "1 high-signal apple-cves row(s) stale past 7d" in detail
    assert action
    assert key in mod.SELF_AUDIT_LABELS


def test_apple_cves_needs_diff_finding_stays_ok_and_absent_when_clean():
    """Opposite edge: an empty bucket is OK (not WARN), and an enforcer report that never
    ran the apple-cves source emits NO finding rather than a fabricated green one."""
    mod = load_self_audit()
    ok = mod.apple_cves_needs_diff_finding({
        "timeout_days": 7,
        "apple_cves_scanned": 10,
        "apple_cves_stall_statuses": ["needs-diff", "deferred"],
        "apple_cves_stalled": [],
    })
    assert ok[0] == "OK" and ok[1] == "apple-cves-needs-diff" and ok[3] == ""
    assert mod.apple_cves_needs_diff_finding({"timeout_days": 7}) is None



def test_apple_cves_uncertified_diff_full_drain_is_routine_ok():
    """A diffed cert legitimately ages out when its artifact/differ scope changes on a
    build bump; the write path gates on the same predicate, so rows are never spuriously
    re-promoted. When the actuator demotes EVERY detected row (fixed == found), that is
    self-healing completing, not a health regression. Emitting a WARN here that then
    "resolves" next pass manufactured the flapping cert-rot green, so full drain reads OK
    with the drained count visible in the detail, and posts no action."""
    mod = load_self_audit()
    level, key, detail, action = mod.apple_cves_uncertified_diff_finding(
        {"rows": 3631, "uncertified_diffs": 38, "fixed_uncertified": 38})
    assert level == "OK"
    assert key == "apple-cves-uncertified-diff"
    assert "38" in detail
    assert action == ""
    assert key in mod.SELF_AUDIT_LABELS


def test_apple_cves_uncertified_diff_partial_drain_still_warns():
    """Actionable edge: the actuator demoted some but not all detected rows, so the
    remainder still read COVERED on a certification their artifact no longer backs. A
    partial drain (0 < fixed < found) must WARN, not silently pass as routine."""
    mod = load_self_audit()
    level, key, detail, action = mod.apple_cves_uncertified_diff_finding(
        {"rows": 3631, "uncertified_diffs": 5, "fixed_uncertified": 2})
    assert level == "WARN"
    assert key == "apple-cves-uncertified-diff"
    assert "3" in detail
    assert action


def test_apple_cves_uncertified_diff_actuator_stays_ok_on_a_clean_ledger():
    """Opposite edge: a fully certified ledger must stay OK and emit NO action, so the
    actuator cannot fabricate re-diff work for rows whose certification is intact."""
    mod = load_self_audit()
    level, key, detail, action = mod.apple_cves_uncertified_diff_finding(
        {"rows": 3631, "uncertified_diffs": 0, "fixed_uncertified": 0})
    assert level == "OK"
    assert key == "apple-cves-uncertified-diff"
    assert action == ""


def test_apple_cves_uncertified_diff_actuator_crits_when_the_repair_changed_nothing():
    """MUST-STILL-FAIL: detected-but-unrepaired is strictly worse than the manual state,
    because a serviced-looking alert hides rows that still read COVERED. It must CRIT,
    never OK/WARN."""
    mod = load_self_audit()
    level, _key, detail, action = mod.apple_cves_uncertified_diff_finding(
        {"rows": 3631, "uncertified_diffs": 5, "fixed_uncertified": 0})
    assert level == "CRIT"
    assert "repaired 0" in detail
    assert action


def test_apple_cves_uncertified_diff_actuator_crits_on_producer_failure_or_untyped_payload():
    """A failed/untyped producer is UNKNOWN, never a green certification: an empty payload
    must not read as 'no uncertified rows'."""
    mod = load_self_audit()
    failed = mod.apple_cves_uncertified_diff_finding(None, ok=False, error="exit 1")
    assert failed[0] == "CRIT" and "exit 1" in failed[2]
    untyped = mod.apple_cves_uncertified_diff_finding({})
    assert untyped[0] == "CRIT"
    assert untyped[1] == "apple-cves-uncertified-diff"


def test_quicklook_handler_coverage_health_warns_on_legacy_and_extension_facets(
    tmp_path, monkeypatch
):
    mod = load_self_audit()
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "discover-surfaces.py").write_text("# fixture\n")
    quicklook = tmp_path / "QuickLook"
    extensions = tmp_path / "Extensions"
    quicklook.mkdir()
    extensions.mkdir()
    output = (
        "category\tpriority\tstatus\tbundle_or_label\tname\tpath\treason\n"
        "qlgenerator\tA\tmaybe-mapped\tcom.apple.qlgenerator.office\tOffice [com.microsoft.word.doc]\t/quicklook\ttsv:office\n"
        "quicklook_extension\tA\tunmapped\tcom.apple.quicklook.thumbnail.FontExtension\tFontThumbnailExtension [public.font]\t/extension\t\n"
    )
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return CompletedProcess(args, 0, stdout=output, stderr="")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    level, key, detail = mod.quicklook_handler_coverage_health(
        tmp_path, str(quicklook), [str(extensions)]
    )

    assert level == "WARN"
    assert key == "quicklook-handler-coverage"
    assert "2 uncovered/partial UTI facet(s)" in detail
    assert "2 Quick Look handler bundle(s)" in detail
    extension_args = [
        captured["args"][index + 1]
        for index, value in enumerate(captured["args"][:-1])
        if value == "--quicklook-extension-root"
    ]
    assert "/Applications" not in extension_args


def test_quicklook_handler_coverage_health_ok_when_all_facets_mapped(
    tmp_path, monkeypatch
):
    mod = load_self_audit()
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "discover-surfaces.py").write_text("# fixture\n")
    quicklook = tmp_path / "QuickLook"
    quicklook.mkdir()
    output = "category\tpriority\tstatus\tbundle_or_label\tname\tpath\treason\n"
    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda *args, **kwargs: CompletedProcess(args[0], 0, stdout=output, stderr=""),
    )

    level, key, detail = mod.quicklook_handler_coverage_health(
        tmp_path, str(quicklook), []
    )

    assert level == "OK"
    assert key == "quicklook-handler-coverage"


def _write_blocked_marker(work, lane, platform, **over):
    doc = {
        "schema_version": 1,
        "lane": lane,
        "platform": platform,
        "generated_unix": int(time.time()),
        "generated_at": "2026-09-10T06:04:53",
        "free_gb": 88,
        "floor_gb": 140,
        "deficit_gb": 52,
        "reasons": ["disk-floor"],
        "blocked_count": 2,
        "blocked_builds": [
            {"version": "26.3.2", "build": "25D2140", "reason": "disk-floor"},
            {"version": "26.3", "build": "25D125", "reason": "disk-floor"},
        ],
        "log": "logs/macos-variant-stage.log",
    }
    doc.update(over)
    path = Path(work) / ("%s-blocked-%s.json" % (lane, platform))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc))
    return path


def test_variant_stage_blocked_is_ok_without_markers(monkeypatch):
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-none-"))
    (root / "work").mkdir()
    monkeypatch.setattr(mod, "ROOT", str(root))
    level, key, detail, action, meta = mod.variant_stage_blocked()
    assert level == "OK"
    assert key == "variant-stage-blocked"
    assert action == ""
    assert meta == {}


def test_variant_stage_blocked_ignores_a_retracted_marker(monkeypatch):
    """blocked_count=0 is a lane that recovered; it must not hold the audit red forever."""
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-zero-"))
    _write_blocked_marker(root / "work", "variant-stage", "macos",
                           blocked_count=0, blocked_builds=[])
    monkeypatch.setattr(mod, "ROOT", str(root))
    level, _key, _detail, _action, _meta = mod.variant_stage_blocked()
    assert level == "OK"


def test_variant_stage_blocked_retracts_recovered_disk_floor_marker(monkeypatch):
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-disk-recovered-"))
    marker = _write_blocked_marker(root / "work", "variant-stage", "macos",
                                   free_gb=41, floor_gb=50, deficit_gb=9)
    monkeypatch.setattr(mod, "ROOT", str(root))
    monkeypatch.setattr(mod, "disk_free_gb", lambda: 55)
    level, key, detail, action, meta = mod.variant_stage_blocked()
    assert level == "OK"
    assert key == "variant-stage-blocked"
    assert "no variant staging/source lane blocked" in detail
    assert action == ""
    assert meta == {}
    assert not marker.exists()


def test_variant_stage_blocked_keeps_unrecovered_disk_floor_marker(monkeypatch):
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-disk-low-"))
    marker = _write_blocked_marker(root / "work", "variant-stage", "macos",
                                   free_gb=41, floor_gb=50, deficit_gb=9)
    monkeypatch.setattr(mod, "ROOT", str(root))
    monkeypatch.setattr(mod, "disk_free_gb", lambda: 42)
    level, _key, detail, _action, meta = mod.variant_stage_blocked()
    assert level == "WARN"
    assert "short 9GB" in detail
    assert marker.exists()
    assert meta["lanes"][0]["reasons"] == ["disk-floor"]


def test_variant_stage_blocked_preserves_package_scratch_floor_marker(monkeypatch):
    """The package+expand floor stays active when free space exceeds only the base floor."""
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-package-scratch-"))
    marker = _write_blocked_marker(
        root / "work", "variant-full-installer-stage", "macos",
        free_gb=69, floor_gb=86, deficit_gb=17,
        blocked_count=1,
        blocked_builds=[{"version": "26.7.2", "build": "25G332", "reason": "disk-floor"}],
    )
    monkeypatch.setattr(mod, "ROOT", str(root))
    monkeypatch.setattr(mod, "disk_free_gb", lambda: 69)
    level, _key, detail, _action, meta = mod.variant_stage_blocked()
    assert level == "WARN"
    assert "floor 86GB" in detail and "short 17GB" in detail
    assert marker.exists()
    assert meta["lanes"][0]["floor_gb"] == 86


def test_variant_stage_blocked_warns_and_names_the_builds(monkeypatch):
    """The exact condition that hid for 49 days: staged nothing, reported OK."""
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-warn-"))
    _write_blocked_marker(root / "work", "variant-stage", "macos")
    monkeypatch.setattr(mod, "ROOT", str(root))
    monkeypatch.setattr(mod, "disk_free_gb", lambda: 88)
    level, key, detail, action, meta = mod.variant_stage_blocked()
    assert level == "WARN"
    assert key == "variant-stage-blocked"
    assert "25D2140" in detail and "25D125" in detail
    assert "short 52GB" in detail
    assert "disk prune" in action
    lanes = meta["lanes"]
    assert len(lanes) == 1
    assert lanes[0]["platform"] == "macos"
    assert lanes[0]["deficit_gb"] == 52
    assert lanes[0]["builds"] == ["25D2140", "25D125"]


def test_variant_stage_blocked_escalates_after_a_day(monkeypatch):
    """A lane blocked for over a day is not a transient dip; the variant arm is dark."""
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-crit-"))
    _write_blocked_marker(root / "work", "variant-stage", "macos",
                          generated_unix=int(time.time()) - 49 * 86400)
    _write_blocked_marker(root / "work", "variant-kernel-stage", "ios",
                           free_gb=88, floor_gb=80, deficit_gb=0,
                           reasons=["memory-pressure"], blocked_count=1,
                           blocked_builds=[{"version": "26.6", "build": "23G71",
                                            "reason": "memory-pressure"}])
    monkeypatch.setattr(mod, "ROOT", str(root))
    monkeypatch.setattr(mod, "disk_free_gb", lambda: 88)
    level, _key, detail, _action, meta = mod.variant_stage_blocked()
    assert level == "CRIT"
    assert "2 variant staging lane(s)" in detail
    assert {row["lane"] for row in meta["lanes"]} == {"variant-stage", "variant-kernel-stage"}


def test_variant_stage_blocked_keeps_memory_pressure_when_disk_recovered(monkeypatch):
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-memory-"))
    marker = _write_blocked_marker(root / "work", "variant-kernel-stage", "ios",
                                   free_gb=20, floor_gb=50, deficit_gb=30,
                                   reasons=["memory-pressure"], blocked_count=1,
                                   blocked_builds=[{"version": "26.6", "build": "23G71",
                                                    "reason": "memory-pressure"}])
    monkeypatch.setattr(mod, "ROOT", str(root))
    monkeypatch.setattr(mod, "disk_free_gb", lambda: 200)
    level, _key, detail, _action, meta = mod.variant_stage_blocked()
    assert level == "WARN"
    assert "memory-pressure" in detail
    assert marker.exists()
    assert meta["lanes"][0]["reasons"] == ["memory-pressure"]


def test_variant_stage_blocked_tracks_external_source_blockers_without_warn(monkeypatch):
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-source-"))
    _write_blocked_marker(
        root / "work",
        "variant-full-installer-stage",
        "macos",
        free_gb=65,
        floor_gb=50,
        deficit_gb=0,
        reasons=["catalog-miss"],
        blocked_count=1,
        blocked_builds=[
            {"version": "15.8", "build": "24H23", "reason": "catalog-miss"},
        ],
    )
    monkeypatch.setattr(mod, "ROOT", str(root))

    level, key, detail, action, meta = mod.variant_stage_blocked()

    assert level == "OK"
    assert key == "variant-stage-blocked"
    assert "without host degradation" in detail
    assert "catalog-miss" in detail
    assert action == ""
    assert "disk prune" not in action
    assert meta["lanes"][0]["reasons"] == ["catalog-miss"]


def test_variant_stage_blocked_warns_on_tool_source_blocker(monkeypatch):
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-tool-source-"))
    _write_blocked_marker(
        root / "work",
        "variant-full-installer-stage",
        "macos",
        free_gb=65,
        floor_gb=50,
        deficit_gb=0,
        reasons=["package-expand-failed"],
        blocked_count=1,
        blocked_builds=[
            {"version": "15.8", "build": "24H23", "reason": "package-expand-failed"},
        ],
    )
    monkeypatch.setattr(mod, "ROOT", str(root))

    level, key, detail, action, meta = mod.variant_stage_blocked()

    assert level == "WARN"
    assert key == "variant-stage-blocked"
    assert "package-expand-failed" in detail
    assert "catalog-miss/package/extract" in action
    assert meta["lanes"][0]["reasons"] == ["package-expand-failed"]


def test_variant_demand_missing_builds_warns_on_unstaged_high_priority_build(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    payload = {
        "manifest_readable": True,
        "demand_rows": 7,
        "missing_builds": [{
            "version": "26.6.2",
            "build": "25G83",
            "rows": 99,
            "max_priority": 135,
        }],
    }

    with patch.object(mod.subprocess, "run", return_value=CompletedProcess(["appleworm-mem"], 0, stdout=json.dumps(payload), stderr="")):
        level, key, detail, action, meta = mod.variant_demand_missing_builds(timeout=1)

    assert level == "WARN"
    assert key == "variant-demand-missing-builds"
    assert "25G83" in detail
    assert "99 unique CVE row" in detail
    assert "99 build-row dependencies" in detail
    assert "restore_ipsw=1" in detail
    assert "full_installer=0" in detail
    assert "source=ipsw" in detail
    assert "variant-autostage.sh --force" in action
    assert meta["resource_delta_kind"] == "variant-demand-missing-builds"
    assert meta["resource_delta_status"] == "staging-required"
    assert meta["missing_build_count"] == 1
    assert meta["blocked_cve_rows"] == 99
    assert meta["build_row_dependencies"] == 99
    assert meta["restore_ipsw_count"] == 1
    row = mod.self_audit_finding_to_json((level, key, detail, action, meta))
    assert row["code"] == action
    assert row["top_missing_builds"][0]["build"] == "25G83"
    assert "actionable queue work" in action


def test_variant_demand_missing_builds_counts_shared_leads_once(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    payload = {
        "manifest_readable": True,
        "demand_rows": 3,
        "missing_builds": [
            {
                "version": "27.2", "build": "26B118", "rows": 3,
                "max_priority": 138, "source_kind": "full-installer",
                "lead_keys": ["lead-a", "lead-b", "lead-c"],
            },
            {
                "version": "27.2.1", "build": "26B123", "rows": 2,
                "max_priority": 138, "source_kind": "full-installer",
                "lead_keys": ["lead-a", "lead-b"],
            },
        ],
    }
    with patch.object(
        mod.subprocess, "run",
        return_value=CompletedProcess(["appleworm-mem"], 0, stdout=json.dumps(payload), stderr=""),
    ):
        level, key, detail, action, meta = mod.variant_demand_missing_builds(timeout=1)

    assert level == "WARN"
    assert key == "variant-demand-missing-builds"
    assert "blocking 3 unique CVE row(s) across 5 build-row dependencies" in detail
    assert meta["blocked_cve_rows"] == 3
    assert meta["build_row_dependencies"] == 5


def test_variant_demand_missing_builds_ok_when_complete(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    payload = {"manifest_readable": True, "demand_rows": 7, "missing_builds": []}

    with patch.object(mod.subprocess, "run", return_value=CompletedProcess(["appleworm-mem"], 0, stdout=json.dumps(payload), stderr="")):
        level, key, detail, action, meta = mod.variant_demand_missing_builds(timeout=1)

    assert level == "OK"
    assert key == "variant-demand-missing-builds"
    assert "all demanded" in detail
    assert action == ""


def test_variant_demand_missing_builds_full_installer_action(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    payload = {
        "manifest_readable": True,
        "demand_rows": 1,
        "missing_builds": [
            {"version": "26.7", "build": "25G229", "rows": 4, "max_priority": 118, "source_kind": "full-installer"}
        ],
    }
    with patch.object(mod.subprocess, "run", return_value=CompletedProcess(["appleworm-mem"], 0, stdout=json.dumps(payload), stderr="")):
        level, key, detail, action, meta = mod.variant_demand_missing_builds(timeout=1)
    assert level == "WARN"
    assert key == "variant-demand-missing-builds"
    assert "restore_ipsw=0" in detail
    assert "full_installer=1" in detail
    assert "source=full-installer" in detail
    assert "variant-autostage.sh --force" not in action
    assert "full-installer-only" in action
    assert meta["full_installer_count"] == 1
    assert meta["resource_delta_status"] == "staging-required"


def test_variant_demand_missing_builds_ok_when_autostage_active(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    (tmp_path / "work" / "variant-autostage.lock").mkdir(parents=True)
    log = tmp_path / "logs" / "variant-autostage.log"
    log.parent.mkdir(parents=True)
    log.write_text("RUN: ipados-variant-refresh\n")
    payload = {
        "manifest_readable": True,
        "demand_rows": 1,
        "missing_builds": [
            {"version": "26.6", "build": "23G71", "rows": 24, "max_priority": 125, "source_kind": "ipsw"}
        ],
    }

    with patch.object(mod.subprocess, "run", return_value=CompletedProcess(["appleworm-mem"], 0, stdout=json.dumps(payload), stderr="")):
        level, key, detail, action, meta = mod.variant_demand_missing_builds(timeout=1)

    assert level == "OK"
    assert key == "variant-demand-missing-builds"
    assert "lock held" in detail
    assert action == ""


def _variant_demand_lock_case(tmp_path, owner_pid):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    lock = tmp_path / "work" / "variant-autostage.lock"
    lock.mkdir(parents=True)
    (lock / "owner.pid").write_text("%d\n" % owner_pid)
    log = tmp_path / "logs" / "variant-autostage.log"
    log.parent.mkdir(parents=True)
    log.write_text("another variant-autostage owns lock; no-op.\n")
    payload = {"manifest_readable": True, "demand_rows": 1, "missing_builds": [
        {"version": "27.0", "build": "26A428", "rows": 28, "max_priority": 135, "source_kind": "ipsw"}
    ]}
    with patch.object(mod.subprocess, "run", return_value=CompletedProcess(["appleworm-mem"], 0, stdout=json.dumps(payload), stderr="")):
        return mod.variant_demand_missing_builds(timeout=1)


def test_variant_demand_dead_lock_owner_is_not_active_despite_fresh_log(tmp_path):
    import subprocess as _sp
    dead = _sp.Popen(["/usr/bin/true"])
    dead.wait()
    level, key, detail, action, meta = _variant_demand_lock_case(tmp_path, dead.pid)
    assert level == "WARN", detail
    assert key == "variant-demand-missing-builds"


def test_variant_demand_live_lock_owner_with_fresh_log_stays_ok(tmp_path):
    level, key, detail, action, meta = _variant_demand_lock_case(tmp_path, os.getpid())
    assert level == "OK", detail
    assert "lock held" in detail


def test_variant_demand_stale_supervision_overrides_recent_log(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    (tmp_path / "work" / "variant-autostage.lock").mkdir(parents=True)
    log = tmp_path / "logs" / "variant-autostage.log"
    log.parent.mkdir(parents=True)
    log.write_text("RUN: ipados-variant-refresh\n")
    supervision = tmp_path / "data" / "learning" / "variant_autostage_supervision.json"
    supervision.parent.mkdir(parents=True)
    supervision.write_text(json.dumps({"active": True, "stale": True, "snapshot": {"missing_count": 1}}))
    payload = {"manifest_readable": True, "demand_rows": 1, "missing_builds": [
        {"version": "26.6", "build": "23G71", "rows": 24, "max_priority": 125, "source_kind": "ipsw"}
    ]}
    with patch.object(mod.subprocess, "run", return_value=CompletedProcess(["appleworm-mem"], 0, stdout=json.dumps(payload), stderr="")):
        level, key, detail, action, meta = mod.variant_demand_missing_builds(timeout=1)
    assert level == "WARN"
    assert key == "variant-demand-missing-builds"
    assert meta["resource_delta_status"] == "staging-required"


def test_variant_demand_missing_builds_ok_for_external_source_marker(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    mem = tmp_path / "bin" / "appleworm-mem"
    mem.parent.mkdir(parents=True)
    mem.write_text("#!/bin/sh\n")
    _write_blocked_marker(
        tmp_path / "work",
        "variant-full-installer-stage",
        "macos",
        reasons=["softwareupdate-fetch"],
        blocked_count=1,
        blocked_builds=[
            {"version": "15.8", "build": "24H23", "reason": "softwareupdate-fetch"},
        ],
    )
    payload = {
        "manifest_readable": True,
        "demand_rows": 1,
        "missing_builds": [
            {"version": "15.8", "build": "24H23", "rows": 12, "max_priority": 135, "source_kind": "full-installer"}
        ],
    }

    with patch.object(mod.subprocess, "run", return_value=CompletedProcess(["appleworm-mem"], 0, stdout=json.dumps(payload), stderr="")):
        level, key, detail, action, meta = mod.variant_demand_missing_builds(timeout=1)

    assert level == "OK"
    assert key == "variant-demand-missing-builds"
    assert "external source blockers" in detail
    assert action == ""


def test_variant_demand_external_source_marker_expires_per_build(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    now_unix = int(time.time())
    _write_blocked_marker(
        tmp_path / "work",
        "variant-full-installer-stage",
        "macos",
        generated_unix=now_unix,
        reasons=["softwareupdate-fetch"],
        blocked_count=2,
        blocked_builds=[
            {"build": "expired", "reason": "softwareupdate-fetch", "observed_unix": now_unix - 7 * 3600},
            {"build": "fresh", "reason": "softwareupdate-fetch", "observed_unix": now_unix - 60},
        ],
    )
    missing = [{"build": "expired"}, {"build": "fresh"}]
    assert mod._filter_variant_demand_external_source_markers(missing) == [{"build": "expired"}]


def _write_escalations_fixture(mod, tmp_path, rows):
    import json as _json
    ledger = tmp_path / "escalations.json"
    ledger.write_text(_json.dumps(rows))
    mod.ESCALATIONS_LEDGER = str(ledger)
    return ledger


def _rotting_rows(mod, n, subtype="producer-absent"):
    old = mod.now() - 30 * 86400
    return {
        "lead-%d" % i: {
            "status": "open",
            "pre_target_blocked": True,
            "resource_blocker_subtype": subtype,
            "last_attempt_unix": old,
            "opened_unix": old,
        }
        for i in range(n)
    }


def test_escalation_rot_warns_when_producer_launches(monkeypatch, tmp_path):
    """Leads parked on producer-absent while the ad-hoc producer launches = visible rot."""
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5))
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: True)
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", lambda timeout=60: None)
    level, key, detail, action = mod.run_escalation_resource_rot_audit()
    assert level == "WARN"
    assert key == "escalation-resource-rot"
    assert "producer-absent=5" in detail
    assert "fleet-clear" in action  # must warn against the 2026-08-22 incident mode


def test_escalation_rot_ok_while_reprobe_actuator_drains(monkeypatch, tmp_path):
    """Actuator re-admitted a bounded batch: the item is processing, not limbo."""
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5))
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: True)
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", lambda timeout=60: {
        "eligible": 5, "reprobed": [{"lead_key": "lead-0"}, {"lead_key": "lead-1"}],
        "excluded_build_pair": 0, "excluded_out_of_scope": 0, "excluded_young": 0})
    level, _key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert level == "OK", detail
    assert "re-admitted 2 of 5" in detail


def test_escalation_rot_warns_when_actuator_stuck(monkeypatch, tmp_path):
    """Eligible App-Sandbox leads but zero re-admitted = actuator defect, stays WARN."""
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5))
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: True)
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", lambda timeout=60: {
        "eligible": 5, "reprobed": [], "excluded_build_pair": 0})
    level, _key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert level == "WARN"
    assert "no progress" in detail


def test_escalation_rot_ok_when_only_build_pair_rows_remain(monkeypatch, tmp_path):
    """Rotting rows that producer launch cannot refute (build-pair) are not this WARN's debt."""
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5))
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: True)
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", lambda timeout=60: {
        "eligible": 0, "reprobed": [], "excluded_build_pair": 5})
    level, _key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert level == "OK", detail
    assert "build-pair=5" in detail


def test_escalation_rot_ok_when_producer_absent_on_host(monkeypatch, tmp_path):
    """Same parked leads are CORRECTLY parked when the producer genuinely cannot launch."""
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5))
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: False)
    level, key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert level == "OK"
    assert "correctly parked" in detail


def test_escalation_rot_actuates_below_warn_threshold(monkeypatch, tmp_path):
    """2026-12-13: ESCALATION_ROT_MIN=20 gated the actuator, so 17 eligible parks (9 tart-vm) with capability=1
    were never re-probed. The actuator runs for ANY eligible rotting park; ROT_MIN is only the WARN threshold."""
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 20
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5))
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: True)
    called = []
    def _act(timeout=60):
        called.append(1)
        return {"eligible": 5, "reprobed": [{"lead_key": "lead-0"}], "excluded_build_pair": 0,
                "excluded_out_of_scope": 0, "excluded_young": 0}
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", _act)
    level, _key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert called, "actuator must run below the WARN visibility threshold"
    assert level == "OK", detail
    assert "re-admitted 1 of 5" in detail


def test_escalation_rot_ok_below_threshold(monkeypatch, tmp_path):
    mod = load_self_audit()
    mod.ESCALATION_REPROBE_MIN = 20
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5))
    # Oracle must not even be consulted below threshold.
    called = []
    def _oracle(timeout=60):
        called.append(1)
        return True
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", _oracle)
    level, _key, _detail, _action = mod.run_escalation_resource_rot_audit()
    assert level == "OK"
    assert not called, "oracle must not run below the rot threshold"


def test_escalation_rot_excludes_fresh_and_unrelated(monkeypatch, tmp_path):
    """Fresh parks and non-App-Sandbox subtypes (tart-vm) do not count toward producer rot."""
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    mod.ESCALATION_REPROBE_MIN = 3  # isolate exclusion counting from the (min-1) actuator gate
    rows = _rotting_rows(mod, 2)  # only 2 old producer-absent -> below MIN alone
    fresh = mod.now()
    rows["fresh-1"] = {"status": "open", "pre_target_blocked": True,
                       "resource_blocker_subtype": "producer-absent", "last_attempt_unix": fresh}
    rows["tart-1"] = {"status": "open", "pre_target_blocked": True,
                      "resource_blocker_subtype": "device-absent", "last_attempt_unix": mod.now() - 30 * 86400}
    _write_escalations_fixture(mod, tmp_path, rows)
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: True)
    level, _key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert level == "OK", detail  # 2 old producer-absent < MIN; fresh excluded; 1 device-absent < MIN


def test_escalation_rot_warns_when_oracle_unavailable(monkeypatch, tmp_path):
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5))
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: None)
    level, _key, detail, action = mod.run_escalation_resource_rot_audit()
    assert level == "WARN"
    assert "oracle unavailable" in detail
    assert "admission-scan" in action


def test_escalation_rot_calls_actuator_for_gui_session_despite_producer_cannot_launch(monkeypatch, tmp_path):
    """gui-session parks (e.g. CVE-2026-43652) need a SIP-on Tart Aqua session,
    not a bare-metal ad-hoc App-Sandbox launch. The bare-metal oracle reporting
    False must not short-circuit the actuator call the way it correctly does
    for the producer-absent family -- the Go side gates gui-session on its own
    independent capability regardless of this oracle."""
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5, subtype="gui-session"))
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: False)
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", lambda timeout=60: {
        "eligible": 5, "reprobed": [{"lead_key": "lead-0"}, {"lead_key": "lead-1"}],
        "excluded_build_pair": 0, "excluded_out_of_scope": 0, "excluded_young": 0})
    level, key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert level == "OK", detail
    assert key == "escalation-resource-rot"
    assert "re-admitted 2 of 5" in detail


def test_escalation_rot_calls_actuator_for_gui_session_despite_oracle_unavailable(monkeypatch, tmp_path):
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5, subtype="gui-session"))
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: None)
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", lambda timeout=60: {
        "eligible": 0, "reprobed": [], "excluded_build_pair": 0, "excluded_out_of_scope": 0, "excluded_young": 0})
    level, _key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert level == "OK", detail
    assert "0 lead(s) eligible" in detail


def test_escalation_rot_still_skips_actuator_for_producer_absent_when_oracle_false(monkeypatch, tmp_path):
    """OPPOSITE EDGE: adding gui-session must not weaken the historical
    producer-absent short-circuit -- it stays a cheap, correct OK with no
    actuator call when there are zero gui-session rows in the ledger."""
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 5))
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: False)
    called = []
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", lambda timeout=60: called.append(1))
    level, _key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert level == "OK"
    assert "correctly parked" in detail
    assert not called, "actuator must not run when producer-absent is genuinely correctly parked"


def _aged_rows(mod, n, subtype, age_days, prefix="lead"):
    ts = mod.now() - int(age_days * 86400)
    return {
        "%s-%s-%d" % (prefix, subtype, i): {
            "lead_key": "%s-%s-%d" % (prefix, subtype, i),
            "status": "open",
            "pre_target_blocked": True,
            "resource_blocker_subtype": subtype,
            "last_attempt_unix": ts,
            "opened_unix": ts,
        }
        for i in range(n)
    }


def test_escalation_capability_stale_warns_past_threshold(monkeypatch, tmp_path):
    """run_escalation_resource_rot_audit reports 'correctly parked' identically whether a
    capability has been negative for 1 day or 100 -- gated_noop is a snapshot, not a
    duration. This sibling check is the duration signal: a subtype stuck well past the
    normal rot window gets a distinct WARN naming it, instead of staying invisible OK
    forever."""
    mod = load_self_audit()
    mod.ESCALATION_CAPABILITY_STALE_DAYS = 21
    rows = _aged_rows(mod, 3, "gui-session", 65)
    _write_escalations_fixture(mod, tmp_path, rows)
    # This fixture owns the eligibility oracle; the live appleworm-mem reads a different ledger.
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", lambda **_: {"eligible": 2})
    level, key, detail, action = mod.run_escalation_capability_stale_audit()
    assert level == "WARN"
    assert key == "escalation-capability-stale"
    assert "gui-session" in detail
    assert "65d" in detail or "64d" in detail  # integer-day rounding
    assert "n=3" in detail
    assert "investigate" in action.lower()
    assert key in mod.SELF_AUDIT_LABELS


def test_escalation_capability_stale_ok_within_threshold(monkeypatch, tmp_path):
    mod = load_self_audit()
    mod.ESCALATION_CAPABILITY_STALE_DAYS = 21
    rows = _aged_rows(mod, 5, "gui-session", 3)
    _write_escalations_fixture(mod, tmp_path, rows)
    level, _key, detail, _action = mod.run_escalation_capability_stale_audit()
    assert level == "OK", detail


def test_escalation_capability_stale_ignores_non_reprobe_subtypes(monkeypatch, tmp_path):
    """hardware-absent/tart-vm/etc. have no measured refuting capability at all (see
    capability_refutation.go); an old park there says nothing about a stuck capability
    and must not trigger this check."""
    mod = load_self_audit()
    mod.ESCALATION_CAPABILITY_STALE_DAYS = 21
    rows = _aged_rows(mod, 3, "hardware-absent", 90)
    rows.update(_aged_rows(mod, 2, "device-absent", 90))
    _write_escalations_fixture(mod, tmp_path, rows)
    level, _key, detail, _action = mod.run_escalation_capability_stale_audit()
    assert level == "OK", detail


def test_resource_reprobe_subtypes_derived_from_go_binary(monkeypatch):
    mod = load_self_audit()
    mod._RESOURCE_REPROBE_SUBTYPES_CACHE = None
    monkeypatch.setattr(mod.os.path, "exists", lambda p: True)
    seen = []
    def fake_run(cmd, **kw):
        seen.append(cmd)
        return CompletedProcess(cmd, 0, stdout=json.dumps({"subtypes": {"Tart-VM": "m", "gui-session": "g", "novel-subtype": "x"}}), stderr="")
    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    subs = mod.resource_reprobe_subtypes()
    assert subs == frozenset({"tart-vm", "gui-session", "novel-subtype"})
    assert seen[0][1:] == ["escalate-reprobe", "-print-subtypes", "-json"]
    mod.resource_reprobe_subtypes()
    assert len(seen) == 1  # cached


def test_resource_reprobe_subtypes_falls_back_and_logs(monkeypatch):
    mod = load_self_audit()
    mod._RESOURCE_REPROBE_SUBTYPES_CACHE = None
    monkeypatch.setattr(mod.os.path, "exists", lambda p: True)
    monkeypatch.setattr(mod.subprocess, "run", lambda cmd, **kw: CompletedProcess(cmd, 2, stdout="", stderr="bad flag"))
    logged = []
    monkeypatch.setattr(mod, "log", lambda m: logged.append(m))
    assert mod.resource_reprobe_subtypes() == frozenset(mod.RESOURCE_REPROBE_SUBTYPES_FALLBACK)
    assert mod.resource_reprobe_metric_map()["tart-vm"] == "tart_sipon_guest_exec"
    assert any("falling back" in m for m in logged)


def test_escalation_rot_surfaces_non_reprobe_rot_default_open(monkeypatch, tmp_path):
    """hardware-absent / prerequisite-missing / untyped rot must be visible, by subtype,
    with the oldest lead -- not hidden by a hand-kept whitelist."""
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    monkeypatch.setattr(mod, "resource_reprobe_subtypes", lambda timeout=30: frozenset({"producer-absent", "tart-vm"}))
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", lambda **kw: None)
    rows = {}
    for sub, n, base in (("hardware-absent", 2, 40), ("prerequisite-missing", 1, 20), ("", 2, 30)):
        for i in range(n):
            rows["%s-%d" % (sub or "untyped", i)] = {
                "lead_key": "%s-%d" % (sub or "untyped", i), "status": "open", "pre_target_blocked": True,
                "resource_blocker_subtype": sub, "last_attempt_unix": mod.now() - (base + i) * 86400,
            }
    rows["young"] = {"lead_key": "young", "status": "open", "pre_target_blocked": True,
                     "resource_blocker_subtype": "hardware-absent", "last_attempt_unix": mod.now() - 3600}
    rows["not-blocked"] = {"lead_key": "nb", "status": "open", "pre_target_blocked": False,
                           "resource_blocker_subtype": "hardware-absent", "last_attempt_unix": 1}
    _write_escalations_fixture(mod, tmp_path, rows)
    level, key, detail, action = mod.run_escalation_resource_rot_audit()
    assert key == "escalation-resource-rot"
    assert level == "WARN"
    assert "hardware-absent=2 (oldest 41d: hardware-absent-1)" in detail
    assert "prerequisite-missing=1" in detail
    assert "untyped=2" in detail
    assert "young" not in detail
    assert "no measured refuting capability" in action


def test_escalation_rot_non_reprobe_rot_below_threshold_stays_ok_but_visible(monkeypatch, tmp_path):
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 20
    monkeypatch.setattr(mod, "resource_reprobe_subtypes", lambda timeout=30: frozenset({"tart-vm"}))
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 2, "hardware-absent"))
    level, _key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert level == "OK"
    assert "hardware-absent=2" in detail


def test_escalation_rot_tart_vm_is_actuated_when_go_declares_it_eligible(monkeypatch, tmp_path):
    mod = load_self_audit()
    mod.ESCALATION_ROT_MIN = 3
    monkeypatch.setattr(mod, "resource_reprobe_metric_map", lambda timeout=30: {"tart-vm": "tart_sipon_guest_exec"})
    monkeypatch.setattr(mod, "adhoc_app_sandbox_producer_launches", lambda timeout=60: False)
    called = []
    def reprobe(**kw):
        called.append(kw)
        return {"eligible": 4, "reprobed": [{"lead_key": "a"}], "excluded_build_pair": 0}
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", reprobe)
    _write_escalations_fixture(mod, tmp_path, _rotting_rows(mod, 4, "tart-vm"))
    level, _key, detail, _action = mod.run_escalation_resource_rot_audit()
    assert called and level == "OK" and "re-admitted 1 of 4" in detail


def test_escalation_capability_stale_ignores_actuator_excluded_rows(monkeypatch, tmp_path):
    mod = load_self_audit()
    mod.ESCALATION_CAPABILITY_STALE_DAYS = 21
    rows = _aged_rows(mod, 1, "producer-absent", 86, prefix="ipsw-cross-version-diff:ios")
    rows.update(_aged_rows(mod, 1, "consumer-absent", 86, prefix="chain-synthesis:fsl_"))
    rows.update(_aged_rows(mod, 1, "session-absent", 71, prefix="blocker-unlock:"))
    _write_escalations_fixture(mod, tmp_path, rows)
    calls = []
    def reprobe(**kwargs):
        calls.append(kwargs)
        return {"eligible": 0, "excluded_build_pair": 1, "excluded_out_of_scope": 2,
                "excluded_capability_gated": 0}
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", reprobe)
    level, _key, detail, _action = mod.run_escalation_capability_stale_audit()
    assert level == "OK", detail
    assert calls == [{"dry_run": True, "rot_days": 21}]


def test_escalation_capability_stale_reports_each_stuck_subtype_independently(monkeypatch, tmp_path):
    mod = load_self_audit()
    mod.ESCALATION_CAPABILITY_STALE_DAYS = 21
    rows = _aged_rows(mod, 2, "gui-session", 40)
    rows.update(_aged_rows(mod, 4, "producer-absent", 5))  # fresh, must not appear
    _write_escalations_fixture(mod, tmp_path, rows)
    # This fixture owns the eligibility oracle; the live appleworm-mem reads a different ledger.
    monkeypatch.setattr(mod, "run_escalation_reprobe_actuator", lambda **_: {"eligible": 2})
    level, _key, detail, _action = mod.run_escalation_capability_stale_audit()
    assert level == "WARN"
    assert "gui-session" in detail
    assert "producer-absent" not in detail


def test_escalation_capability_stale_ignores_rows_with_no_timestamp(monkeypatch, tmp_path):
    """A row with no last_attempt_unix/opened_unix at all must not be treated as
    infinitely stale (age 0 looks like 'the beginning of time', not 'unknown') -- the
    exact blank-timestamp miscalculation class fixed in enforce_needs_diff_timeout.py."""
    mod = load_self_audit()
    mod.ESCALATION_CAPABILITY_STALE_DAYS = 21
    rows = {
        "no-ts": {
            "lead_key": "no-ts",
            "status": "open",
            "pre_target_blocked": True,
            "resource_blocker_subtype": "gui-session",
        }
    }
    _write_escalations_fixture(mod, tmp_path, rows)
    level, _key, detail, _action = mod.run_escalation_capability_stale_audit()
    assert level == "OK", detail


def test_package_hold_enforcer_duplicate_match_is_not_ship_action(monkeypatch):
    """A submitted-surface match can be evidence-complete but must not become a ship prompt."""
    mod = load_self_audit()
    mod.PACKAGE_HOLD_ENFORCER = __file__
    report = {
        "expired": [{
            "package": "1788888087-AppleRAID-lvg-volume-array-sipon-uid501",
            "shippable": True,
            "decision_required": "verify-already-submitted",
            "possibly_submitted": "appleraid lvg volume count",
        }],
        "errors": [],
    }

    def fake_run(*_args, **_kwargs):
        return CompletedProcess(_args[0], 0, json.dumps(report), "duplicate check first\n")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    level, key, detail, action = mod.run_package_hold_timeout_enforcer()
    assert level == "WARN"
    assert key == "package-hold-timeout"
    assert "duplicate check" in detail
    assert "verify duplicate state" in action
    assert "ship-or-close" not in action


def test_package_hold_enforcer_ship_action_still_fires(monkeypatch):
    mod = load_self_audit()
    mod.PACKAGE_HOLD_ENFORCER = __file__
    report = {
        "expired": [{
            "package": "1799999999-new-evidence-complete-package",
            "shippable": True,
            "decision_required": "ship-or-close",
            "possibly_submitted": "",
        }],
        "errors": [],
    }

    def fake_run(*_args, **_kwargs):
        return CompletedProcess(_args[0], 0, json.dumps(report), "ship-or-close\n")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    level, _key, _detail, action = mod.run_package_hold_timeout_enforcer()
    assert level == "WARN"
    assert "ship-or-close decision" in action
    assert "1799999999-new-evidence-complete-package" in action


def test_package_hold_enforcer_keeps_routed_hold_visible_until_shipped(monkeypatch):
    """Routing to the package-upgrade queue is not a resolution.

    An expired hold that is merely "routed" is still an un-shipped, un-closed
    package rotting past the window -- exactly the silent rot this enforcer exists
    to surface. Returning OK when every expired hold is routed re-hid the backlog
    and produced the flapping green (routed->OK->resolved, new hold->WARN, ...).
    A routed-but-unshipped hold must keep a sustained WARN until it is actually
    gone (shipped or closed), so it pages once and holds instead of flapping.
    """
    mod = load_self_audit()
    mod.PACKAGE_HOLD_ENFORCER = __file__
    report = {
        "expired": [{
            "package": "1799999999-routed-package",
            "decision_required": "complete-or-close",
            "routed": True,
        }],
        "routed_expired": 1,
        "unrouted_expired": 0,
        "errors": [],
    }

    def fake_run(*_args, **_kwargs):
        return CompletedProcess(_args[0], 0, json.dumps(report), "1 stale hold routed\n")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    level, key, _detail, action = mod.run_package_hold_timeout_enforcer()
    assert level == "WARN"
    assert key == "package-hold-timeout"
    assert action
    assert "1" in action


def test_package_hold_enforcer_keeps_unrouted_hold_visible(monkeypatch):
    """Must-still-fail edge: one missing actuator keeps the warning active."""
    mod = load_self_audit()
    mod.PACKAGE_HOLD_ENFORCER = __file__
    report = {
        "expired": [{
            "package": "1799999999-unrouted-package",
            "decision_required": "complete-or-close",
            "routed": False,
        }],
        "routed_expired": 0,
        "unrouted_expired": 1,
        "errors": [],
    }

    def fake_run(*_args, **_kwargs):
        return CompletedProcess(_args[0], 0, json.dumps(report), "1 stale hold unrouted\n")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    level, key, _detail, action = mod.run_package_hold_timeout_enforcer()
    assert level == "WARN"
    assert key == "package-hold-timeout"
    assert "1 stale hold(s) need completion or closure" in action


def test_package_hold_enforcer_operator_untyped_action_is_explicit(monkeypatch):
    mod = load_self_audit()
    mod.PACKAGE_HOLD_ENFORCER = __file__
    report = {
        "expired": [{
            "package": "1787983357-operator-owned-manual-hold",
            "decision_required": "complete-or-close",
            "routed": False,
            "actionability": "operator-expired-untyped",
        }],
        "expired_by_actionability": {"operator-expired-untyped": 1},
        "routed_expired": 0,
        "unrouted_expired": 1,
        "errors": [],
    }

    def fake_run(*_args, **_kwargs):
        return CompletedProcess(_args[0], 0, json.dumps(report), "operator-owned stale hold(s) missing blocker_class/next_action\n")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    level, key, _detail, action = mod.run_package_hold_timeout_enforcer()
    assert level == "WARN"
    assert key == "package-hold-timeout"
    assert "operator-owned stale hold(s) missing blocker_class/next_action" in action
    assert "stale hold(s) need completion or closure" not in action


def test_needs_diff_enforcer_timeout_is_warn_not_crit():
    # A killed run under host-load/CLI-lock contention is transient (the enforcer
    # finishes well under budget when idle and reruns hourly), so it must WARN and
    # retry, matching the sibling package-hold enforcer -- not fire a rot CRIT.
    mod = load_self_audit()
    exc = TimeoutExpired([mod.sys.executable, mod.NEEDS_DIFF_ENFORCER], 180)
    with patch.object(mod.os.path, "exists", return_value=True):
        with patch.object(mod.subprocess, "run", side_effect=exc):
            out = mod.run_needs_diff_timeout_enforcer(timeout=180)
    assert isinstance(out, list) and len(out) == 1
    level, key, detail, _action = out[0]
    assert level == "WARN"
    assert key == "research-intel-needs-diff"
    assert "timed out" in detail and "transient" in detail


def test_needs_diff_enforcer_genuine_failure_stays_crit():
    # Opposite edge: a real enforcer failure (nonzero exit) must still CRIT so a
    # transient-timeout downgrade never masks actual needs-diff rot.
    mod = load_self_audit()
    failed = CompletedProcess([mod.sys.executable, mod.NEEDS_DIFF_ENFORCER], 1,
                              stdout="", stderr="mark failed on cue X\n")
    with patch.object(mod.os.path, "exists", return_value=True):
        with patch.object(mod.subprocess, "run", return_value=failed):
            out = mod.run_needs_diff_timeout_enforcer(timeout=180)
    assert isinstance(out, list) and len(out) == 1
    level, key, _detail, _action = out[0]
    assert level == "CRIT"
    assert key == "research-intel-needs-diff"


def test_self_audit_coverage_identity_ignores_facet_count_changes():
    # UTI-facet coverage findings embed a live count + a rotating example list in
    # their detail. When only that count/sample moves (nothing was actually
    # covered), the recovery fingerprint must NOT churn -- otherwise the old
    # fingerprint "recovers" (green check) and a new one opens every pass, a
    # resolve stream manufactured by noise rather than by any real repair.
    mod = load_self_audit()
    a = (
        "WARN",
        "quicklook-handler-coverage",
        "188 uncovered/partial UTI facet(s) across 55 Quick Look handler bundle(s): "
        "Security [com.rsa.pkcs-12]; Clippings [com.apple.pict]; confirmed_misses=3 adjacent_recovered=4",
    )
    b = (
        "WARN",
        "quicklook-handler-coverage",
        "187 uncovered/partial UTI facet(s) across 55 Quick Look handler bundle(s): "
        "Clippings [com.apple.pict]; Contact [public.vcard]; confirmed_misses=3 adjacent_recovered=5",
    )
    assert mod.self_audit_alert_identity(a) == mod.self_audit_alert_identity(b)

    prev = mod.self_audit_recovery_active_records([a], 100)
    cur = mod.self_audit_recovery_active_records([b], 200)
    due, _ = mod.self_audit_due_recoveries(prev, cur, {}, 210)
    assert due == []


def test_self_audit_coverage_recovery_fires_only_when_coverage_clears():
    # The stable identity must still let a genuine recovery through: when the
    # coverage finding actually goes away (all facets covered -> OK, absent from
    # the active set), exactly one health-resolved must post.
    mod = load_self_audit()
    a = (
        "WARN",
        "spotlight-importer-coverage",
        "117 uncovered/partial UTI facet(s) across 21 Spotlight importer bundle(s): "
        "Application [com.apple.application-bundle]; confirmed_misses=3 adjacent_recovered=4",
    )
    prev = mod.self_audit_recovery_active_records([a], 100)
    cur = mod.self_audit_recovery_active_records([], 200)
    due, _ = mod.self_audit_due_recoveries(prev, cur, {}, 210)
    assert len(due) == 1
    assert "spotlight" in due[0][1].lower()


def test_self_audit_package_hold_identity_ignores_count_changes():
    # package-hold-timeout is a sustained operator queue; its detail carries the
    # live hold/routed counts. A count wiggle (22->21) must not churn the
    # fingerprint, or the queue flaps green/warn while the backlog just shifts.
    mod = load_self_audit()
    a = (
        "WARN",
        "package-hold-timeout",
        "package-hold timeout: 22 package hold(s) stale past 7d; 20 already routed to typed package-upgrade work",
    )
    b = (
        "WARN",
        "package-hold-timeout",
        "package-hold timeout: 21 package hold(s) stale past 7d; 19 already routed to typed package-upgrade work",
    )
    assert mod.self_audit_alert_identity(a) == mod.self_audit_alert_identity(b)

    prev = mod.self_audit_recovery_active_records([a], 100)
    cur = mod.self_audit_recovery_active_records([b], 200)
    due, _ = mod.self_audit_due_recoveries(prev, cur, {}, 210)
    assert due == []




def _write_fp_ledger(tmp_path, rows):
    learn = tmp_path / "learning"
    learn.mkdir(parents=True, exist_ok=True)
    p = learn / "false_positives.jsonl"
    with open(p, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return str(learn)


def _ccp_row(unix, location=None):
    r = {"unix": unix, "lead": "ipsw-cross-version-diff:x", "surface": "USDKit",
         "strategy": "variant-diff", "disproof_class": "compiler-codegen-phantom",
         "artifact": "13 BL immediate diffs only", "disproof": "relocated BL calls"}
    if location is not None:
        r["location"] = location
    return r


def test_fp_suppression_health_legacy_preguard_backlog_is_ok(tmp_path):
    # The regression this fixes: pre-guard unanchored rows must NOT raise an
    # actionable WARN telling the overseer to chase a producer bypass that the
    # data-layer guard already made impossible.
    mod = load_self_audit()
    guard_epoch = time.time() - 2 * 86400
    rows = [_ccp_row(guard_epoch - 3600), _ccp_row(guard_epoch - 7200)]
    mod.LEARN = _write_fp_ledger(tmp_path, rows)
    with patch.object(mod, "_codegen_phantom_guard_epoch", lambda: (True, guard_epoch)):
        level, key, detail, _action = mod.check_false_positive_suppression_health()
    assert level == "OK", (level, detail)
    assert key == "fp-suppression-health"
    assert "legacy pre-guard" in detail


def test_fp_suppression_health_post_guard_row_is_warn(tmp_path):
    # A row minted AFTER the guard landed proves a writer bypassing the
    # chokepoint; that must still WARN.
    mod = load_self_audit()
    guard_epoch = time.time() - 2 * 86400
    rows = [_ccp_row(guard_epoch - 3600),            # legacy
            _ccp_row(guard_epoch + 3600)]            # post-guard bypass
    mod.LEARN = _write_fp_ledger(tmp_path, rows)
    with patch.object(mod, "_codegen_phantom_guard_epoch", lambda: (True, guard_epoch)):
        level, key, detail, action = mod.check_false_positive_suppression_health()
    assert level == "WARN", (level, detail)
    assert "AFTER the data-layer guard" in detail
    assert "bypassing RecordFalsePositiveClassified" in action


def test_fp_suppression_health_missing_guard_is_warn(tmp_path):
    # If the guard is absent from source, recent unanchored rows mean an
    # unguarded producer -> WARN to restore the guard.
    mod = load_self_audit()
    rows = [_ccp_row(time.time() - 3600)]
    mod.LEARN = _write_fp_ledger(tmp_path, rows)
    with patch.object(mod, "_codegen_phantom_guard_epoch", lambda: (False, None)):
        level, key, detail, action = mod.check_false_positive_suppression_health()
    assert level == "WARN", (level, detail)
    assert "guard is MISSING" in detail
    assert "false_positives.go" in action


def test_fp_suppression_health_anchored_only_is_ok(tmp_path):
    # Neighbor still passes: anchored rows are healthy.
    mod = load_self_audit()
    rows = [_ccp_row(time.time() - 3600, location="USDKit:addBufferAsZip"),
            _ccp_row(time.time() - 7200, location="USDKit:writeZip")]
    mod.LEARN = _write_fp_ledger(tmp_path, rows)
    with patch.object(mod, "_codegen_phantom_guard_epoch", lambda: (True, time.time())):
        level, key, detail, _action = mod.check_false_positive_suppression_health()
    assert level == "OK", (level, detail)
    assert "healthy" in detail


def test_fp_suppression_health_address_placeholder_rows_are_ok(tmp_path):
    # The regression this fixes: a sub_<hex> address-placeholder symbol carries a
    # binary:function location but is renamed every rebase, so the same churn
    # recurs across leads. The old check counted it as "anchored" and raised a
    # misleading "suppressor not catching" WARN telling a maintainer to debug key
    # matching. It must instead report OK, naming the address-placeholder cause.
    mod = load_self_audit()
    now = time.time()
    rows = [_ccp_row(now - 3600, location="CoreText:sub_18e352fd0"),
            _ccp_row(now - 3700, location="/System/Library/Frameworks/CoreText.framework/CoreText:sub_18e352fd0"),
            _ccp_row(now - 3800, location="/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText:sub_18e352fd0"),
            _ccp_row(now - 3900, location="CoreSpotlight:FUN_18ecf5510"),
            _ccp_row(now - 4000, location="img:loc_1000a2b3c")]
    mod.LEARN = _write_fp_ledger(tmp_path, rows)
    with patch.object(mod, "_codegen_phantom_guard_epoch", lambda: (True, now)):
        level, key, detail, action = mod.check_false_positive_suppression_health()
    assert level == "OK", (level, detail)
    assert "address-placeholder" in detail
    assert "disasm glob" in action
    # The misleading recurring-WARN phrasing must be gone.
    assert "re-killed despite suppression" not in detail


def test_fp_suppression_health_real_symbol_recurrence_still_warns(tmp_path):
    # Guard against over-suppression: a DURABLE symbol that recurs 3+ times is a
    # genuine suppressor gap and must still WARN. A short sub_f that is not an
    # address placeholder also counts as a real symbol.
    mod = load_self_audit()
    now = time.time()
    sym = "CoreText:TJustEngine::GenerateMaximaList"
    rows = [_ccp_row(now - 3600, location=sym),
            _ccp_row(now - 3700, location=sym),
            _ccp_row(now - 3800, location=sym)]
    mod.LEARN = _write_fp_ledger(tmp_path, rows)
    with patch.object(mod, "_codegen_phantom_guard_epoch", lambda: (True, now)):
        level, key, detail, action = mod.check_false_positive_suppression_health()
    assert level == "WARN", (level, detail)
    assert "re-killed despite suppression" in detail


def test_doctor_probe_signal_kill_is_incomplete_not_fail():
    mod = load_self_audit()
    # subprocess.run reports -9 when an external guard SIGKILLs the doctor child:
    # no check ran to a verdict, so it must not surface as "doctor FAIL".
    assert mod.doctor_probe_incomplete(-9, [], "")
    assert mod.doctor_probe_incomplete(-15, [], "[PASS] disk — 90GB free\n")
    assert "SIGKILL" in mod.doctor_probe_reason(-9, [], "")
    assert mod.doctor_probe_signal(0) == ""
    assert mod.doctor_probe_signal(1) == ""


def test_doctor_probe_signal_kill_with_fail_lines_stays_fail():
    mod = load_self_audit()
    # Opposite edge: a doctor that already printed a failed check before dying
    # keeps that verdict; real failures are never swallowed by the signal path.
    assert not mod.doctor_probe_incomplete(-9, ["[FAIL] disk — 1GB free"], "")
    assert not mod.doctor_probe_incomplete(1, [], "")


def _lead_selection_fixture(tmp_path, cycles, open_escalations=2):
    now_unix = 1_800_000_000
    events = tmp_path / "hunt_events.jsonl"
    lines = []
    for i, (mode, lanes) in enumerate(cycles):
        lines.append(json.dumps({
            "type": "provider_call/completed",
            "unix": now_unix - 60 * (i + 1),
            "payload": {"role": "hunter", "prompt_mode": mode, "selection_lanes": lanes},
        }))
    lines.append(json.dumps({"type": "provider_call/completed", "unix": now_unix - 60,
                             "payload": {"role": "hunter", "prompt_mode": "breadth"}}))
    events.write_text("\n".join(lines) + "\n")
    escalations = tmp_path / "escalations.json"
    escalations.write_text(json.dumps({
        "lead-%d" % i: {"status": "open" if i < open_escalations else "closed"} for i in range(4)
    }))
    return now_unix, str(events), str(escalations)


def _mk_sub(root, name, status, blocker_class="", owner="", reason="", next_action=""):
    import json as _json
    d = root / "submissions" / name
    d.mkdir(parents=True, exist_ok=True)
    rec = {"status": status}
    if blocker_class:
        rec["blocker_class"] = blocker_class
    if owner:
        rec["owner"] = owner
    if reason:
        rec["reason"] = reason
    if next_action:
        rec["next_action"] = next_action
    (d / "PACKAGE_STATUS.json").write_text(_json.dumps(rec))


def _review_time(unix):
    return datetime.datetime.fromtimestamp(unix, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_operator_review_completion_warns_after_24h_without_success(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    state_dir = tmp_path / "data" / "operator_review"
    state_dir.mkdir(parents=True)
    (state_dir / "latest.json").write_text(json.dumps({
        "status": "skipped", "detail": "provider-contention", "started_at": _review_time(now_unix - 3600),
    }))
    (state_dir / "history.jsonl").write_text(json.dumps({
        "status": "complete", "completed_at": _review_time(now_unix - 25 * 3600),
    }) + "\n")
    level, key, detail, action = mod.check_operator_review_completion(root=str(tmp_path), now_unix=now_unix)
    assert (level, key) == ("WARN", "operator-review-completion")
    assert "25h" in detail and "provider-contention" in detail
    assert "provider" in action


def test_operator_review_completion_recent_success_survives_latest_skip(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    state_dir = tmp_path / "data" / "operator_review"
    state_dir.mkdir(parents=True)
    (state_dir / "latest.json").write_text(json.dumps({
        "status": "skipped", "detail": "provider-contention", "started_at": _review_time(now_unix - 3600),
    }))
    (state_dir / "history.jsonl").write_text("invalid json\n" + json.dumps({
        "status": "complete", "completed_at": _review_time(now_unix - 23 * 3600),
    }) + "\n")
    level, key, detail, action = mod.check_operator_review_completion(root=str(tmp_path), now_unix=now_unix)
    assert (level, key) == ("OK", "operator-review-completion"), detail
    assert action == ""


def test_operator_review_completion_hourly_skips_do_not_reset_never_completed_clock(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    state_dir = tmp_path / "data" / "operator_review"
    state_dir.mkdir(parents=True)
    (state_dir / "latest.json").write_text(json.dumps({
        "status": "skipped", "detail": "provider-contention", "started_at": _review_time(now_unix - 3600),
    }))
    (state_dir / "history.jsonl").write_text(json.dumps({
        "status": "skipped", "started_at": _review_time(now_unix - 26 * 3600),
    }) + "\n" + json.dumps({
        "status": "skipped", "started_at": _review_time(now_unix - 3600),
    }) + "\n")
    level, key, detail, action = mod.check_operator_review_completion(root=str(tmp_path), now_unix=now_unix)
    assert (level, key) == ("WARN", "operator-review-completion")
    assert "26h" in detail and "provider-contention" in detail


def test_operator_review_completion_warns_if_first_run_never_completes(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    state_dir = tmp_path / "data" / "operator_review"
    state_dir.mkdir(parents=True)
    (state_dir / "latest.json").write_text(json.dumps({
        "status": "running", "detail": "waiting for overseer quiet", "started_at": _review_time(now_unix - 26 * 3600),
    }))
    level, key, detail, action = mod.check_operator_review_completion(root=str(tmp_path), now_unix=now_unix)
    assert (level, key) == ("WARN", "operator-review-completion")
    assert "26h" in detail and "running" in detail
    assert "review" in action


def test_shipping_blockers_routes_vm_actionable(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    _mk_sub(tmp_path, "s1-sipon", "hold", blocker_class="sip-on-proof", owner="autonomous", next_action="clone SIP-on base and replay PoC")
    _mk_sub(tmp_path, "s2-chain", "hold", blocker_class="chain-only", owner="autonomous")
    _mk_sub(tmp_path, "s3-hw", "hold", blocker_class="kernel-debug-hardware-absent", owner="autonomous")
    _mk_sub(tmp_path, "s4-op", "hold", blocker_class="no-distinct-victim", owner="operator", reason="operator-set")
    op_status = tmp_path / "submissions" / "s4-op" / "PACKAGE_STATUS.json"
    op_info = json.loads(op_status.read_text())
    op_info.update(owner_reason="operator-claimed", owner_set_by="operator", owner_set_unix=1792490000)
    op_status.write_text(json.dumps(op_info))
    _mk_sub(tmp_path, "s5-dead", "hold", blocker_class="reach-only-no-exploitable-routine", owner="autonomous")
    _mk_sub(tmp_path, "s6-sent", "sent")  # terminal, ignored
    level, key, detail, action = mod.check_shipping_blockers()
    assert (level, key) == ("WARN", "shipping-blockers"), (level, detail)
    assert "1 autonomously-actionable" in detail and "s1-sipon" in detail
    assert "exploit-dev=1" in detail and "hardware-gated=1" in detail and "operator-gated=1" in detail and "dead=1" in detail
    assert "clone SIP-on base" in action
    # an operator-owned non-actionable hold must NOT be counted actionable
    assert "s4-op" not in action


def test_shipping_blockers_flags_unclassified(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    _mk_sub(tmp_path, "s1-mystery", "hold", blocker_class="brand-new-thing", owner="autonomous")
    level, key, detail, action = mod.check_shipping_blockers()
    assert (level, key) == ("WARN", "shipping-blockers")
    assert "UNCLASSIFIED" in detail and "s1-mystery" in detail
    assert "typed blocker_class" in action


def test_shipping_blockers_sip_on_leak_content_is_exploit_dev(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    _mk_sub(tmp_path, "s1-leak", "hold", blocker_class="sip-on-leak-content",
            owner="autonomous", next_action="groom heap for pointer leak")
    _mk_sub(tmp_path, "s2-unknown", "hold", blocker_class="new-leak-class",
            owner="autonomous")
    level, key, detail, action = mod.check_shipping_blockers()
    assert (level, key) == ("WARN", "shipping-blockers")
    assert "exploit-dev=1" in detail, detail
    assert "unclassified=1" in detail and "s2-unknown" in detail, detail
    assert "s1-leak[" not in detail, detail


def test_shipping_blockers_ok_when_all_gated_or_dead(tmp_path):
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    _mk_sub(tmp_path, "s1-chain", "hold", blocker_class="chain-only", owner="autonomous")
    _mk_sub(tmp_path, "s2-op", "hold", blocker_class="external-admission", owner="operator")
    level, key, detail, action = mod.check_shipping_blockers()
    assert level == "OK", detail
    assert "none autonomously-actionable" in detail
    assert action == ""


def test_shipping_blockers_operator_owned_vm_actionable_still_routed(tmp_path):
    # An operator-owned hold whose blocker is a headless run the loop CAN do stays actionable.
    mod = load_self_audit()
    mod.ROOT = str(tmp_path)
    _mk_sub(tmp_path, "s1", "hold", blocker_class="sip-on-proof", owner="operator", next_action="headless mdimport run")
    level, key, detail, action = mod.check_shipping_blockers()
    assert level == "WARN" and "1 autonomously-actionable" in detail and "s1" in action


def test_lead_selection_flags_escalate_lane_never_reached(tmp_path):
    mod = load_self_audit()
    skipped = ["mode:full", "critical-output", "cap-safe"]
    now_unix, events, escalations = _lead_selection_fixture(
        tmp_path, [("breadth", skipped)] * 4 + [("yield-escalation", ["mode:full", "high-reward"])] * 3)
    level, key, detail, action = mod.check_lead_selection(now_unix, events, escalations)
    assert (level, key) == ("WARN", "lead-selection")
    assert detail.startswith("escalate-next lane unreachable")
    assert "reached 0/4" in detail and action


def test_lead_selection_ok_when_escalate_lane_is_consulted(tmp_path):
    mod = load_self_audit()
    consulted = ["mode:full", "cap-safe", "escalate-next", "escalate-next:empty"]
    now_unix, events, escalations = _lead_selection_fixture(
        tmp_path, [("breadth", consulted)] * 2 + [("yield-escalation", ["mode:full", "high-reward"])] * 5)
    level, _key, detail, action = mod.check_lead_selection(now_unix, events, escalations)
    assert level == "OK", detail
    assert "reached 2/2 (empty=2" in detail and not action


def test_lead_selection_ignores_cap_safe_only_and_untraced_cycles(tmp_path):
    mod = load_self_audit()
    cap_safe_only = ["mode:cap-safe-only", "direct-execute", "critical-output", "cap-safe"]
    now_unix, events, escalations = _lead_selection_fixture(
        tmp_path, [("breadth", cap_safe_only)] * 3 + [("yield-escalation", ["mode:full"])] * 3)
    level, _key, detail, _action = mod.check_lead_selection(now_unix, events, escalations)
    assert level == "OK", detail
    assert "3/6 traced" in detail


def test_lead_selection_flags_supply_mismatch(tmp_path):
    mod = load_self_audit()
    empty = ["mode:full", "escalate-next", "escalate-next:empty"]
    now_unix, events, escalations = _lead_selection_fixture(
        tmp_path, [("breadth", empty)] * 8 + [("yield-escalation", ["mode:full"])] * 4)
    level, _key, detail, _action = mod.check_lead_selection(now_unix, events, escalations)
    assert level == "WARN" and detail.startswith("queue supply mismatch"), detail



def _git(cwd, *a):
    import subprocess as _sp
    _sp.run(["git", "-C", str(cwd)] + list(a), check=True, capture_output=True)


def test_overseer_stranded_commits_warns_then_clears_when_landed(tmp_path):
    mod = load_self_audit()
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "config", "user.email", "t@t"); _git(tmp_path, "config", "user.name", "t")
    (tmp_path / "a.txt").write_text("one\n"); _git(tmp_path, "add", "a.txt"); _git(tmp_path, "commit", "-qm", "base")
    level, _, detail, _ = mod.check_overseer_stranded_commits(root=str(tmp_path))
    assert level == "OK", detail
    _git(tmp_path, "checkout", "-qb", "overseer/fix")
    (tmp_path / "a.txt").write_text("two\n"); _git(tmp_path, "commit", "-qam", "fix")
    _git(tmp_path, "checkout", "-q", "main")
    # non-overseer branches are ignored
    _git(tmp_path, "branch", "feature/x", "overseer/fix")
    level, key, detail, action = mod.check_overseer_stranded_commits(root=str(tmp_path))
    assert (level, key) == ("WARN", "overseer-stranded-commits"), detail
    assert "overseer/fix" in detail and "feature/x" not in detail and "land" in action
    # landing the same content via a different commit (path-scoped apply) clears it
    (tmp_path / "a.txt").write_text("two\n"); _git(tmp_path, "commit", "-qam", "landed")
    level, _, detail, _ = mod.check_overseer_stranded_commits(root=str(tmp_path))
    assert level == "OK", detail


def test_overseer_stranded_commits_clears_on_patch_equivalence_after_later_edit(tmp_path):
    # The fix is re-landed on main under a new sha (patch-identical) and main then edits the same line again, so merging the
    # branch no longer yields main's tree (merge-tree conflicts). Nothing is stranded: every commit has a patch twin on main.
    mod = load_self_audit()
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "config", "user.email", "t@t"); _git(tmp_path, "config", "user.name", "t")
    (tmp_path / "a.txt").write_text("one\n"); _git(tmp_path, "add", "a.txt"); _git(tmp_path, "commit", "-qm", "base")
    _git(tmp_path, "checkout", "-qb", "overseer/fix")
    (tmp_path / "a.txt").write_text("two\n"); _git(tmp_path, "commit", "-qam", "fix")
    _git(tmp_path, "checkout", "-q", "main")
    level, _, detail, _ = mod.check_overseer_stranded_commits(root=str(tmp_path))
    assert level == "WARN" and "overseer/fix" in detail, detail
    (tmp_path / "a.txt").write_text("two\n"); _git(tmp_path, "commit", "-qam", "re-landed fix")
    (tmp_path / "a.txt").write_text("three\n"); _git(tmp_path, "commit", "-qam", "later edit")
    level, _, detail, _ = mod.check_overseer_stranded_commits(root=str(tmp_path))
    assert level == "OK", detail
    # Opposite edge: a branch whose patch main does NOT carry stays stranded even though main moved on.
    _git(tmp_path, "checkout", "-qb", "overseer/other", "main~2")
    (tmp_path / "b.txt").write_text("new\n"); _git(tmp_path, "add", "b.txt"); _git(tmp_path, "commit", "-qm", "unrelated fix")
    _git(tmp_path, "checkout", "-q", "main")
    level, _, detail, _ = mod.check_overseer_stranded_commits(root=str(tmp_path))
    assert level == "WARN" and "overseer/other" in detail and "overseer/fix" not in detail, detail

_CENSUS_NOW = 1_800_000_000
_CENSUS_GIB = 1024 ** 3


def _census_row(cls, path, gb, outcome, pending=False, **extra):
    row = {"reclaim_class": cls, "path": path, "bytes": int(gb * _CENSUS_GIB), "reclaim_bytes": int(gb * _CENSUS_GIB) if pending else 0,
           "outcome": outcome, "pending": pending, "action": "none"}
    row.update(extra)
    return row


def _census_snapshot(tmp_path, rows, floor_gb=50, generated=_CENSUS_NOW):
    """The shape scripts/host_reaper.py run_host_census publishes: producer-set `pending`, by-class totals."""
    by_class = {}
    for r in rows:
        d = by_class.setdefault(r["reclaim_class"], {"count": 0, "bytes": 0})
        d["count"] += 1
        d["bytes"] += r["bytes"]
    path = Path(tmp_path) / "host_disk_census.json"
    path.write_text(json.dumps({"version": 1, "generated_unix": generated, "interval_s": 900, "floor_gb": floor_gb, "rows": rows,
                                "totals": {"waste_pending_bytes": sum(r["reclaim_bytes"] for r in rows if r["pending"]), "by_class": by_class}}))
    return str(path)


def _census_check(mod, tmp_path, rows, free_gb=500, **kw):
    return mod.check_host_disk_census(now_unix=_CENSUS_NOW + 60, snapshot_path=_census_snapshot(tmp_path, rows, **kw), free_gb=free_gb)


def test_host_disk_census_ok_without_snapshot_and_info_rows_never_warn(tmp_path):
    mod = load_self_audit()
    level, key, detail, action = mod.check_host_disk_census(now_unix=_CENSUS_NOW, snapshot_path=str(tmp_path / "missing.json"), free_gb=500)
    assert (level, key, action) == ("OK", "host-disk-census", "") and "no census snapshot" in detail
    # The 2026-10-17 M2 shape: 83 GB Trash holding a Tart VM, a 2.2 GB ledger, a 48 GB IPSW cache, a kept irreversible guest, and a
    # go-build cache the reaper already cleaned. Operator-owned or reader-owned data is INFO: never touched, so never a WARN.
    rows = [_census_row("trash-pending", "/Users/x/.Trash", 83, "info"), _census_row("tart-vm-in-trash", "/Users/x/.Trash/vm", 31, "info"),
            _census_row("ledger-bloat", "/r/data/hunt_events.jsonl", 2.2, "report-only"), _census_row("ipsw-cache", "/Users/x/ipsw*", 48, "info"),
            _census_row("regenerable-cache", "/Users/x/Library/Caches/go-build", 23, "reclaimed", reclaim_bytes=23 * _CENSUS_GIB),
            _census_row("tart-unleased-base", "/Users/x/.tart/vms/macos-27.2", 30, "irreversible-keep", vm="macos-27.2", ipsw_cached=False)]
    level, _, detail, action = _census_check(mod, tmp_path, rows)
    assert (level, action) == ("OK", "")
    assert "trash-pending(operator-owned; APPLEWORM must never delete or empty) 83.0GB" in detail and "tart-vm-in-trash x1" in detail and "ipsw-cache 48.0GB" in detail
    assert "irreversible-keep macos-27.2(ipsw_cached=False)" in detail and "acted: regenerable-cache" in detail


def test_host_disk_census_warns_on_pending_waste_by_typed_flag_not_prose(tmp_path):
    mod = load_self_audit()
    rows = [_census_row("regenerable-cache", "/Users/x/Library/Caches/go-build", 23, "would-act", pending=True),
            _census_row("orphan-installer", "/Applications/Install macOS Sequoia 15.7.9 staged.app.bak", 15, "would-act", pending=True)]
    level, key, detail, action = _census_check(mod, tmp_path, rows)
    assert (level, key) == ("WARN", "host-disk-census") and "38.0GB APPLEWORM-owned waste unreclaimed" in detail
    assert "kill switch" in action
    small = [_census_row("regenerable-cache", "/Users/x/Library/Caches/go-build", 5, "would-act", pending=True)]
    assert _census_check(mod, tmp_path, small)[0] == "OK"
    # prose naming pending/failed cannot raise a WARN; only the typed flag and outcome do
    prose = [_census_row("orphan-installer", "/Applications/Install macOS A.app.bak", 30, "quarantined", reason="pending waste needs-privilege failed 30GB")]
    assert _census_check(mod, tmp_path, prose)[0] == "OK"


def test_host_disk_census_claim_idle_routes_the_package_vm_step(tmp_path):
    mod = load_self_audit()
    claim = {"package": "1790297205-udf-race", "status": "hold", "blocker_class": "sip-on-proof", "owner": "autonomous",
             "next_action": "clone the victim guest and replay the PoC"}
    row = _census_row("tart-unleased-base", "/Users/x/.tart/vms/macos-27.2-26b5101f-sipon", 30, "claim-idle", vm="macos-27.2-26b5101f-sipon",
                      idle_hours=61.5, claims=[claim])
    level, key, detail, action = _census_check(mod, tmp_path, [row])
    assert (level, key) == ("WARN", "host-disk-census")
    assert "1790297205-udf-race pins idle Tart guest macos-27.2-26b5101f-sipon" in detail and "vm-actionable" in detail
    assert "run the VM step for held package 1790297205-udf-race now" in action and "replay the PoC" in action
    # a hold the loop cannot run (hardware-gated) is still surfaced, with the decision it needs
    gated = dict(claim, blocker_class="kernel-debug-hardware-absent")
    level, _, detail, action = _census_check(mod, tmp_path, [dict(row, claims=[gated])])
    assert level == "WARN" and "hardware-gated" in detail and "cannot use guest" in action


def test_host_disk_census_warns_on_blocked_action_free_below_floor_and_stale_snapshot(tmp_path):
    mod = load_self_audit()
    blocked = [_census_row("orphan-installer", "/Applications/Install macOS A.app.bak", 15, "needs-privilege", pending=True)]
    level, _, detail, action = _census_check(mod, tmp_path, blocked)
    assert level == "WARN" and "1 reclaim action(s) blocked" in detail and "sudo -n" in action
    assert _census_check(mod, tmp_path, [_census_row("rotated-log", "/r/logs/x.log.1", 0.01, "failed", pending=True)])[0] == "OK"
    shortage = [_census_row("trash-pending", "/Users/x/.Trash", 83, "info")]
    level, _, detail, action = _census_check(mod, tmp_path, shortage, free_gb=26)
    assert level == "WARN" and "free 26GB < stage floor 50GB after reclaim" in detail and "outside APPLEWORM ownership" in action
    assert _census_check(mod, tmp_path, shortage, free_gb=60)[0] == "OK"
    path = _census_snapshot(tmp_path, [])
    assert mod.check_host_disk_census(now_unix=_CENSUS_NOW + 3 * 900, snapshot_path=path, free_gb=500)[0] == "OK"
    level, _, detail, action = mod.check_host_disk_census(now_unix=_CENSUS_NOW + 3 * 3600, snapshot_path=path, free_gb=500)
    assert level == "WARN" and "stopped publishing" in detail and "host-reaper" in action
    assert "none recorded" in detail and "kickstart" in action
    Path(path).parent.joinpath(".host_census.phase").write_text("1792291100 census_trash\n")
    level, _, detail, _ = mod.check_host_disk_census(now_unix=_CENSUS_NOW + 3 * 3600, snapshot_path=path, free_gb=500)
    assert level == "WARN" and "last census phase: 1792291100 census_trash" in detail
    assert mod.check_host_disk_census(now_unix=_CENSUS_NOW + 3 * 900, snapshot_path=path, free_gb=500)[0] == "OK"


def test_host_disk_census_backoff_still_reports_unresolved_failure(tmp_path):
    mod = load_self_audit()
    row = {"reclaim_class": "regenerable-cache", "path": "/cache", "bytes": 1024 ** 3,
           "reclaim_bytes": 1024 ** 3, "outcome": "blocked-backoff", "pending": True,
           "reason": "permission denied", "retry_after_unix": _CENSUS_NOW + 86400}
    level, key, detail, action = _census_check(mod, tmp_path, [row])
    assert (level, key) == ("WARN", "host-disk-census")
    assert "1 reclaim action(s) blocked" in detail
    assert "blocked-backoff" in detail


def test_host_disk_census_is_labelled_and_never_blocks_a_deploy():
    mod = load_self_audit()
    assert mod.SELF_AUDIT_LABELS["host-disk-census"][0] == "Host disk census"
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    # Reclaim runs inside the host-reaper; withholding a code deploy cannot free disk, so it must not deadlock deploys.
    write_summary(summary,
        "HEALTH WARN | cyc 24 | cov 7366 | focus prefer-memory | last-find 20h\n"
        "WARN:host-disk-census free 26GB < stage floor 50GB after reclaim | free 26GB (stage floor 50GB)\n")
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    # the exemption keys off the finding key, never off text that merely names it
    write_summary(summary,
        "HEALTH WARN | cyc 24 | cov 7366 | focus prefer-memory | last-find 20h\n"
        "WARN:appleworm-mem doctor WARN: [WARN] host-disk-census ledger \u2014 unreadable\n")
    assert mod.summary_blocks_deploy()


def test_shipping_blocker_vocabulary_shared_with_go_producer(tmp_path):
    mod = load_self_audit()
    # Go-emitted package-lint/infer classes classify (target-flag was UNCLASSIFIED with the old inline enum).
    assert mod.classify_shipping_blocker({"blocker_class": "target-flag"}) == "exploit-dev"
    assert mod.classify_shipping_blocker({"blocker_class": "report-structure"}) == "code-actionable"
    assert mod.classify_shipping_blocker({"blocker_class": "sip-on-proof"}) == "vm-actionable"
    # opposite edge: a free-form hunter class is still surfaced as a typing gap, never bucketed.
    assert mod.classify_shipping_blocker({"blocker_class": "impact-upgrade-pointer-leak-boundary-null"}) == "unclassified"
    # must-still-fail: a missing vocabulary file degrades loudly (empty map => unclassified), not to a stale copy.
    assert mod.load_shipping_blocker_categories(str(tmp_path / "absent.json")) == {}
    goenum = json.loads(Path(mod.SHIPPING_BLOCKER_CLASSES_FILE).read_text())["classes"]
    assert mod.SHIPPING_BLOCKER_CATEGORY == goenum


def test_unattributed_operator_hold_is_not_human_gated(tmp_path):
    mod = load_self_audit()
    assert mod.classify_shipping_blocker({"status": "hold", "blocker_class": "impact-evidence-absent", "owner": "operator"}) == "exploit-dev"
    assert mod.classify_shipping_blocker({"status": "hold", "blocker_class": "redteam-unclosed", "owner": "operator"}) == "exploit-dev"
    assert mod.classify_shipping_blocker({"status": "hold", "blocker_class": "needs-heap-groom-readback", "owner": "autonomous"}) == "exploit-dev"
    assert mod.classify_shipping_blocker({"status": "hold", "blocker_class": "analyst-review", "owner": "operator"}) == "exploit-dev"
    assert mod.classify_shipping_blocker({"status": "hold", "blocker_class": "operator", "owner": "operator"}) == "exploit-dev"
    assert mod.classify_shipping_blocker({"status": "hold", "blocker_class": "impact-evidence-absent", "owner": "operator", "owner_reason": "gui-seat", "owner_set_by": "operator", "owner_set_unix": 1792490000}) == "operator-gated"
    assert mod.classify_shipping_blocker({"status": "hold", "blocker_class": "impact-evidence-absent", "owner": "operator", "owner_reason": "gui-seat", "owner_set_by": "operator", "owner_set_unix": "bad"}) == "exploit-dev"
    _mk_sub(tmp_path, "stale-owner", "hold", blocker_class="impact-evidence-absent", owner="operator")
    attributed = tmp_path / "submissions" / "attributed" / "PACKAGE_STATUS.json"
    attributed.parent.mkdir(parents=True)
    attributed.write_text(json.dumps({"status": "hold", "blocker_class": "impact-evidence-absent", "owner": "operator", "owner_reason": "gui-seat", "owner_set_by": "operator", "owner_set_unix": 1792490000}))
    level, key, detail, _action = mod.check_operator_owned_hold_untyped(str(tmp_path))
    assert (level, key) == ("WARN", "operator-owned-hold-untyped")
    assert detail.endswith("stale-owner"), detail
    (tmp_path / "submissions" / "stale-owner" / "PACKAGE_STATUS.json").unlink()
    assert mod.check_operator_owned_hold_untyped(str(tmp_path))[0] == "OK"



def test_variant_stage_blocked_unstamped_marker_uses_generated_at_not_epoch(monkeypatch):
    """A hand-written marker without generated_unix read as 497866h old and fired a false CRIT."""
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-unstamped-"))
    marker = _write_blocked_marker(
        root / "work", "variant-full-installer-stage", "macos",
        reasons=[], blocked_count=1,
        blocked_builds=[{"version": "15.7.7", "build": "24G720", "reason": "materializer-stalled"}])
    doc = json.loads(marker.read_text())
    del doc["generated_unix"]
    now = time.time()
    doc["generated_at"] = datetime.datetime.fromtimestamp(
        now - 3 * 3600, datetime.timezone.utc).isoformat()
    marker.write_text(json.dumps(doc))
    monkeypatch.setattr(mod, "ROOT", str(root))
    level, _key, detail, action, meta = mod.variant_stage_blocked(now_ts=now)
    assert level == "WARN"
    assert "3h ago" in detail
    assert meta["lanes"][0]["timestamp_source"] == "generated_at"
    assert meta["lanes"][0]["producer_stamped"] is False
    assert "lack producer generated_unix" in action


def test_variant_stage_blocked_unstamped_marker_falls_back_to_mtime_and_still_escalates(monkeypatch):
    """Opposite edge: an old unstamped marker must still go CRIT from its real (mtime) age."""
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-unstamped-old-"))
    marker = _write_blocked_marker(
        root / "work", "variant-full-installer-stage", "macos",
        reasons=[], blocked_count=1,
        blocked_builds=[{"version": "15.7.7", "build": "24G720", "reason": "materializer-stalled"}])
    doc = json.loads(marker.read_text())
    del doc["generated_unix"]
    del doc["generated_at"]
    marker.write_text(json.dumps(doc))
    old = time.time() - 30 * 3600
    os.utime(marker, (old, old))
    monkeypatch.setattr(mod, "ROOT", str(root))
    level, _key, detail, _action, meta = mod.variant_stage_blocked()
    assert level == "CRIT"
    assert "30h ago" in detail
    assert meta["lanes"][0]["timestamp_source"] == "mtime"


def test_variant_stage_blocked_stamped_marker_is_producer_stamped(monkeypatch):
    mod = load_self_audit()
    root = Path(tempfile.mkdtemp(prefix="appleworm-blocked-stamped-"))
    _write_blocked_marker(root / "work", "variant-stage", "macos")
    monkeypatch.setattr(mod, "ROOT", str(root))
    monkeypatch.setattr(mod, "disk_free_gb", lambda: 88)
    _level, _key, _detail, action, meta = mod.variant_stage_blocked()
    assert meta["lanes"][0]["producer_stamped"] is True
    assert "lack producer generated_unix" not in action


def test_research_intel_feed_ingest_runs_merge_and_reports_counts():
    # The discovery lane: the scheduled job must run the merging ingest (not a dry run) and
    # surface what it added, so a silent never-run lane cannot recur.
    mod = load_self_audit()
    done = CompletedProcess([mod.APPLEWORM_MEM], 0, stdout=json.dumps({
        "sources_fetched": 19, "items_seen": 40, "sources_added": 3, "cues_added": 2, "errors": []}), stderr="")
    with patch.object(mod.subprocess, "run", return_value=done) as run:
        level, key, detail, action = mod.run_research_intel_feed_ingest(timeout=300)
    assert run.call_args[0][0] == [mod.APPLEWORM_MEM, "research-intel", "feed", "-merge", "-json"]
    assert (level, key) == ("OK", "research-intel-feed")
    assert "cues_added=2" in detail and "sources_fetched=19" in detail
    assert action


def test_research_intel_feed_ingest_all_sources_failed_is_warn_with_error():
    mod = load_self_audit()
    failed = CompletedProcess([mod.APPLEWORM_MEM], 1, stdout=json.dumps({
        "sources_fetched": 0, "items_seen": 0, "sources_added": 0, "cues_added": 0,
        "errors": ['source "github-search-monitors": HTTP 403']}), stderr="")
    with patch.object(mod.subprocess, "run", return_value=failed):
        level, key, detail, _action = mod.run_research_intel_feed_ingest(timeout=300)
    assert (level, key) == ("WARN", "research-intel-feed")
    assert "HTTP 403" in detail


def test_research_intel_feed_ingest_partial_source_errors_warn():
    mod = load_self_audit()
    partial = CompletedProcess([mod.APPLEWORM_MEM], 0, stdout=json.dumps({
        "sources_fetched": 18, "items_seen": 30, "sources_added": 0, "cues_added": 1,
        "errors": ['source "specterops-blog": HTTP 503']}), stderr="")
    with patch.object(mod.subprocess, "run", return_value=partial):
        level, _key, detail, _action = mod.run_research_intel_feed_ingest(timeout=300)
    assert level == "WARN"
    assert "1 source error" in detail and "specterops-blog" in detail


def test_research_intel_feed_ingest_timeout_is_warn():
    mod = load_self_audit()
    with patch.object(mod.subprocess, "run", side_effect=TimeoutExpired([mod.APPLEWORM_MEM], 300)):
        level, key, detail, _action = mod.run_research_intel_feed_ingest(timeout=300)
    assert (level, key) == ("WARN", "research-intel-feed")
    assert "timed out" in detail


def test_audit_schedules_research_intel_feed_ingest_when_due(tmp_path, monkeypatch):
    mod = load_self_audit()
    calls = []

    def fake_ingest():
        calls.append(1)
        return ("OK", "research-intel-feed", "sources_fetched=19 cues_added=2", "")

    summary = minimal_audit_summary_for_repo_vaddr(
        mod, tmp_path, monkeypatch, [],
        extra_patches={"run_research_intel_feed_ingest": fake_ingest},
    )
    assert calls == [1]
    rows = [row for row in summary["findings"] if row["key"] == "research-intel-feed"]
    assert rows and rows[0]["level"] == "OK"


def test_research_intel_apple_cves_projection_runs_on_its_own_lane():
    # `apple_research_intel.json` is a DERIVED CACHE of cve.db, and the only thing that ever
    # reprojected it was the `apple-cves sync` feed branch -- which the overseer's
    # advisoryIngestAutoSync gates on missing_count/stale_count, i.e. on whether a NEW Apple
    # advisory appeared. A store whose rows keep CHANGING status while no new advisory lands
    # (the normal case: diffed / needs-diff enrichment) left the manifest frozen. On M2 that
    # gate was closed (missing=0 stale=0) while cve.db kept advancing, so 179 cues sat at the
    # old generator status `new` after their rows had moved to `diffed`. This lane reprojects
    # on its own cadence, independent of the advisory gate.
    mod = load_self_audit()
    done = CompletedProcess([mod.APPLEWORM_MEM], 0, stdout=json.dumps({
        "rows_seen": 4209, "cues_added": 0, "cues_updated": 179, "cues_retired": 4, "errors": []}), stderr="")
    with patch.object(mod.subprocess, "run", return_value=done) as run:
        level, key, detail, action = mod.run_research_intel_apple_cves_projection(timeout=300)
    assert run.call_args[0][0] == [mod.APPLEWORM_MEM, "research-intel", "feed", "-source", "apple-cves", "-json"]
    assert (level, key) == ("OK", "research-intel-apple-cves-projection")
    assert "cues_updated=179" in detail and "rows_seen=4209" in detail
    assert action


def test_research_intel_apple_cves_projection_failure_is_warn():
    mod = load_self_audit()
    failed = CompletedProcess([mod.APPLEWORM_MEM], 1, stdout="", stderr="research intel cue x references unknown source y")
    with patch.object(mod.subprocess, "run", return_value=failed):
        level, key, detail, _action = mod.run_research_intel_apple_cves_projection(timeout=300)
    assert (level, key) == ("WARN", "research-intel-apple-cves-projection")
    assert "unknown source" in detail


def test_audit_schedules_apple_cves_projection_when_due(tmp_path, monkeypatch):
    # Separate cadence from the external feed lane: the projection is local, cheap (~0.5s on
    # the full 4.2k-row store) and must run more often than the 6h network feed poll, because
    # it is the only thing that keeps the manifest honest against the store.
    mod = load_self_audit()
    calls = []

    def fake_projection():
        calls.append(1)
        return ("OK", "research-intel-apple-cves-projection", "rows_seen=4209 cues_updated=179", "")

    summary = minimal_audit_summary_for_repo_vaddr(
        mod, tmp_path, monkeypatch, [],
        extra_patches={"run_research_intel_apple_cves_projection": fake_projection},
    )
    assert calls == [1]
    rows = [row for row in summary["findings"] if row["key"] == "research-intel-apple-cves-projection"]
    assert rows and rows[0]["level"] == "OK"


def _fake_mem(tmp_path, payload, exit_code=0, stderr=""):
    """Stage a fake appleworm-mem binary whose `audit -strict -json` prints payload."""
    bin_path = tmp_path / "appleworm-mem"
    bin_path.write_text(
        "#!/usr/bin/env python3\n"
        "import sys, json\n"
        "print(%r)\n"
        "sys.stderr.write(%r)\n"
        "sys.exit(%d)\n" % (json.dumps(payload), stderr, exit_code),
        encoding="utf-8",
    )
    bin_path.chmod(0o755)
    return str(bin_path)


def test_miss_review_obligation_check_flags_false_green_with_typed_breakdown(tmp_path, monkeypatch):
    mod = load_self_audit()
    mod.APPLEWORM_MEM = _fake_mem(tmp_path, {
        "rows": 2942,
        "miss_review_obligation_unmet": 2,
        "issues": [
            {"kind": "obligation-missing", "lead_key": "apple-cve-a", "cve_id": "CVE-A"},
            {"kind": "source-change-unbound", "lead_key": "apple-cve-b", "cve_id": "CVE-B"},
            # A generic audit kind (empty-location) must NOT be counted as false-green.
            {"kind": "empty-location", "lead_key": "apple-cve-c", "cve_id": "CVE-C"},
        ],
    }, exit_code=1, stderr="audit -strict: 2 completed miss review(s) are false-green\n")
    monkeypatch.setattr(mod.os.path, "exists", lambda p: True)

    level, key, detail, action = mod.apple_cve_miss_review_obligation_findings()
    assert level == "WARN"
    assert key == "apple-cve-miss-review-obligation"
    assert "unmet=2" in detail
    assert "obligation-missing=1" in detail and "source-change-unbound=1" in detail
    assert "empty-location" not in detail
    assert action


def test_miss_review_obligation_check_ok_when_no_false_green(tmp_path, monkeypatch):
    mod = load_self_audit()
    # -strict exits 0 on a clean matrix; the check must not alarm on that.
    mod.APPLEWORM_MEM = _fake_mem(tmp_path, {
        "rows": 53, "miss_review_obligation_unmet": 0, "issues": [{"kind": "empty-location"}],
    }, exit_code=0)
    monkeypatch.setattr(mod.os.path, "exists", lambda p: True)

    level, key, detail, _ = mod.apple_cve_miss_review_obligation_findings()
    assert level == "OK"
    assert key == "apple-cve-miss-review-obligation"
    assert "53" in detail


def test_miss_review_obligation_check_warns_on_missing_typed_field(tmp_path, monkeypatch):
    mod = load_self_audit()
    # A binary predating the fix emits no typed field; the check must say so rather
    # than reading `complete` rows as healthy.
    mod.APPLEWORM_MEM = _fake_mem(tmp_path, {"rows": 2942}, exit_code=0)
    monkeypatch.setattr(mod.os.path, "exists", lambda p: True)

    level, key, detail, _ = mod.apple_cve_miss_review_obligation_findings()
    assert level == "WARN"
    assert "miss_review_obligation_unmet" in detail


def test_miss_review_obligation_label_and_alert_line_are_registered():
    mod = load_self_audit()
    title, next_action = mod.self_audit_label("apple-cve-miss-review-obligation")
    # A missing label falls back to the raw key; assert it is registered.
    assert title != "apple-cve-miss-review-obligation"
    assert "strict" in next_action
    line = mod.self_audit_alert_line("WARN", "apple-cve-miss-review-obligation", "unmet=1")
    assert title in line and "unmet=1" in line


def test_deploy_gate_ignores_false_green_obligation_warn_but_strict_keeps_it():
    # Sibling of test_deploy_gate_ignores_actionable_cve_variant_warns. The false-green
    # obligation WARN is queue/data state like the miss-review debt WARN next to it: clearing
    # it needs row resets + a durable ledger edit, not a source push, so gating the deploy on
    # it would deadlock the only channel that ships the checker that produced it. It must stay
    # visible to --strict so the overseer routes it.
    #
    # FAILING SCENARIO (before the key is registered): without an exemption the new WARN is a
    # plain non-human-gated WARN, so summary_blocks_deploy() returns True and refuses a deploy.
    mod = load_self_audit()
    tmp_path = Path(tempfile.mkdtemp())
    summary = tmp_path / "self_audit_summary.json"
    write_summary(summary,
        "HEALTH WARN | cyc 4 | cov 6033 | focus all | last-find 101h\n"
        "WARN:apple-cve-miss-review-obligation completed miss reviews are false-green "
        "(lifecycle complete without a current, machine-checkable obligation): unmet=2889 [source-change-unbound=2889]\n"
    )
    mod.SUMMARY = str(summary)
    assert not mod.summary_blocks_deploy()
    # No WARN line survives the deploy gate (only the always-present HEALTH head remains).
    assert mod.summary_blocking_lines() == ["HEALTH WARN | cyc 4 | cov 6033 | focus all | last-find 101h"]
    strict = "\n".join(mod.strict_blocking_lines())
    assert "apple-cve-miss-review-obligation" in strict


def test_save_state_persists_every_interval_gated_actuator_stamp():
    """Regression (2026-10-28): save_state() wrote a HAND-MAINTAINED allowlist of keys.

    Every interval-gated actuator `st["<name>_ts"] = now()` stamp that was not also
    listed in the allowlist was dropped on persist, so on reload it read as 0 and the
    gate `now() - 0 >= interval` was permanently TRUE. The actuator re-ran every tick
    (instead of hourly) and -- when its work item was slow -- every run timed out,
    so the miss-review obligation PRODUCER never landed a single derived obligation
    (1420 of 4209 rows carried none; CVE-2026-86950 was one).

    Derive the expectation from source so a future actuator cannot silently regress:
    every `st["<key>_ts"] = now()` in self_audit.py must survive a save_state round-trip.
    """
    import re as _re

    mod = load_self_audit()
    # Collect the actuator stamps straight from the module source (default-open).
    audit_src = Path(__file__).with_name("self_audit.py").read_text(encoding="utf-8")
    stamped = set(_re.findall(r'st\["([a-z0-9_]+_ts)"\]\s*=\s*now\(\)', audit_src))
    assert stamped, "no interval-gated actuator stamps found; regex drifted"

    # Reproduce the real save_state allowlist by executing the literal dict through the
    # function under test, then assert every stamp is retained.
    persisted = {}
    class _Mod:
        pass
    # Drive the actual save_state with a state dict carrying a sentinel for each stamp.
    state = {k: 1234567890 for k in stamped}
    state["ts"] = 1234567890
    # Capture what save_state hands to the Go contract (the payload is the state).
    orig = mod.append_hunt_log_go

    def _capture(_type, payload, _proj=()):
        persisted.update(payload)

    mod.append_hunt_log_go = _capture
    try:
        # save_state needs the literal fields the call site supplies; emulate minimal set.
        mod.save_state({
            "ts": 1234567890, "cycle": 1, "cycle_stall": 0, "coverage": 0,
            "coverage_activity_unix": 0, "coverage_flat": False, "last_finding_unix": 0,
            "alert_keys": [], "alert_keys_prev": [], "fz_crashes": 0,
            "jackalope_execs": 0, "needs_diff_enforcer_ts": 1234567890,
            "research_intel_feed_ts": 1234567890, "frame_focus_ts": 0,
            "frame_focus_idx": -1, "push_unpushed": 0, "flap_events": [],
            "flap_slack_ts": 0, "alert_fingerprint_slack_ts": 0,
            "alert_recovery_active": False, "alert_recovery_slack_ts": 0,
            "maintenance_active_ts": 0, "maintenance_detail": "",
            "liveness_absent_since": {},
            **{k: 1234567890 for k in stamped},
        })
    finally:
        mod.append_hunt_log_go = orig

    missing = sorted(k for k in stamped if k not in persisted)
    assert not missing, (
        "save_state dropped interval-gated actuator stamp(s) %s; each will reload as 0 and "
        "its gate will fire every tick" % missing
    )
    # The two stamps that were actually lost on the runtime host must be present.
    for key in ("miss_review_actuator_ts", "uncertified_diff_actuator_ts"):
        assert key in persisted, "save_state dropped %s" % key


def test_self_audit_loop_does_not_drop_actuator_stamps_before_persist():
    """The audit() tail must forward every actuator stamp, not re-list a hand-kept set.

    A stamp set inside audit() but omitted from the save_state literal never reached the
    payload. The default-open forward loop (any `*_ts` in state is carried) is what keeps
    a NEW actuator stamp from silently reloading as 0 and firing every tick.
    """
    import re as _re

    src = Path(__file__).with_name("self_audit.py").read_text(encoding="utf-8")
    idx = src.rindex("save_state(_state_out)")
    tail = src[max(0, idx - 2000):idx]
    # The forward loop must exist and be default-open (suffix match, not an allowlist).
    assert _re.search(r'endswith\("_ts"\)', tail), (
        "audit() tail no longer forwards unknown `*_ts` stamps; a new actuator stamp will "
        "reload as 0 and fire on every tick"
    )
    assert "_state_out[_k]" in tail
    # No hand-listed allowlist may shadow it: every actuator-written stamp must be either
    # carried by the loop or explicitly present.
    audit_src = Path(__file__).with_name("self_audit.py").read_text(encoding="utf-8")
    stamped = set(_re.findall(r'st\["([a-z0-9_]+_ts)"\]\s*=\s*now\(\)', audit_src))
    literal = audit_src[audit_src.rindex("_state_out = {"):audit_src.index("save_state(_state_out)")]
    for key in ("miss_review_actuator_ts", "uncertified_diff_actuator_ts"):
        assert ('"%s"' % key) in literal or key in stamped, (
            "%s is neither forwarded nor echoed into state" % key
        )


def test_apple_cve_actuator_timeout_has_headroom_over_measured_run_and_fits_tick():
    """Regression (2026-10-28): both Apple-CVE actuator timeouts were a bare 300s.

    `apple-cves audit -fix-miss-review` rewrites every parked row and measured
    ~114s wall on an idle host, but the M2 log shows it TIMED OUT at 300s twice
    (08:12, 12:54) whenever the variant-refresh/hunter competed for the single
    SQLite connection. A timed-out actuator persists nothing, so the miss-review
    obligation PRODUCER stayed dark (0 of 4209 rows carried an obligation).

    The timeout must (a) carry real headroom over the measured run and (b) stay
    under the self-audit tick so two runs cannot overlap.
    """
    mod = load_self_audit()
    measured_idle_seconds = 114  # observed on the runtime host, warm
    headroom = 4
    for name in ("MISS_REVIEW_ACTUATOR_TIMEOUT_SEC", "UNCERTIFIED_DIFF_ACTUATOR_TIMEOUT_SEC"):
        assert hasattr(mod, name), "%s missing" % name
        value = int(getattr(mod, name))
        assert value >= measured_idle_seconds * headroom, (
            "%s=%ss gives under %dx headroom over the measured %ss run; a loaded host "
            "will time it out again" % (name, value, headroom, measured_idle_seconds)
        )
    # Must not exceed one tick, or a slow run overlaps the next launchd invocation.
    tick = 1500  # com.appleworm.selfaudit StartInterval
    assert int(mod.MISS_REVIEW_ACTUATOR_TIMEOUT_SEC) < tick
    # Both actuator call sites must pass the constant, not a hardcoded literal.
    src = Path(__file__).with_name("self_audit.py").read_text(encoding="utf-8")
    assert "timeout=MISS_REVIEW_ACTUATOR_TIMEOUT_SEC" in src
    assert "timeout=UNCERTIFIED_DIFF_ACTUATOR_TIMEOUT_SEC" in src


def test_dark_producer_detector_flags_bound_zero_with_parked_rows():
    """The false-green that hid the whole 2026-10-28 postmortem: `-strict` only
    measures COMPLETED rows, so a DEAD obligation producer read green (0 bound of
    4176 parked rows, strict exit 0). The health check must flag a producer that
    binds nothing while required/in-progress rows exist, and must clear once
    binding resumes."""
    mod = load_self_audit()
    payload = {
        "rows": 4209, "miss_review_required": 32, "miss_review_in_progress": 4176,
        "miss_review_obligation_unmet": 0, "miss_review_obligation_bound": 0,
        "miss_review_obligation_unresolved": 2756,
    }
    level, key, detail = mod.apple_cve_dark_producer_finding(payload)
    assert level == "WARN", (level, detail)
    assert key == "apple-cve-miss-review-producer"
    assert "bound=0" in detail or "binds" in detail or "dark" in detail.lower()
    # Healthy: some rows bound.
    ok = dict(payload, miss_review_obligation_bound=1420)
    level2, _, _ = mod.apple_cve_dark_producer_finding(ok)
    assert level2 == "OK", level2
    # Empty matrix (local checkout) must not cry wolf.
    level3, _, _ = mod.apple_cve_dark_producer_finding({"rows": 0})
    assert level3 == "OK", level3


def test_dark_producer_detector_is_wired_into_audit_not_dead_code():
    """The dark-producer detector was added WITH tests but no call site, so it was
    dead code and could not have caught the real 2026-10-28 bug. Assert (a) audit()
    calls it, (b) the companion obligation check stashes the payload it reuses so
    the detector costs no extra audit subprocess, and (c) it runs inside the same
    interval gate as the obligation check (not a fresh unshaped probe)."""
    import re as _re

    src = Path(__file__).with_name("self_audit.py").read_text(encoding="utf-8")
    # A definition alone is not enough -- require a call site in audit().
    calls = _re.findall(r"apple_cve_dark_producer_finding\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", src)
    assert calls, "detector is dead code: no call site"
    # The payload arg must be the stash the obligation check fills, not a literal.
    assert "_LAST_APPLE_CVE_OBLIGATION_PAYLOAD" in src
    assert "apple_cve_dark_producer_finding(_LAST_APPLE_CVE_OBLIGATION_PAYLOAD)" in src
    # The stash must actually be assigned by the obligation check (else always empty).
    assert "_LAST_APPLE_CVE_OBLIGATION_PAYLOAD = data" in src
    # And the call must sit in the same interval gate as the obligation check, so it
    # inherits the measured window rather than probing on every tick.
    gate = src[src.index("miss_review_obligation_ts"):][:900]
    assert "apple_cve_dark_producer_finding(" in gate
    # The WARN key must be deploy-gate exempt like its sibling, or it deadlocks.
    assert '"apple-cve-miss-review-producer"' in src
    _dep = src.index("DEPLOY_NONBLOCKING_WARN_KEYS = (")
    assert "apple-cve-miss-review-producer" in src[_dep:_dep + 700]


def test_reward_loop_open_is_crit_when_verdict_signal_is_dead(tmp_path):
    # The realized-payout reward loop is the system's ground-truth objective. A stale
    # verdict ledger with NO portal snapshot means the signal is dead and the fleet is
    # optimizing blind proxies -- that must be CRIT, not silently green.
    import os, time
    mod = load_self_audit()
    old_root, old_learn = mod.ROOT, mod.LEARN
    try:
        learn = tmp_path / "data" / "learning"
        learn.mkdir(parents=True)
        led = learn / "apple_verdicts.jsonl"
        led.write_text('{"status":"pending"}\n{"status":"accepted"}\n')
        os.utime(str(led), (time.time() - 30 * 86400, time.time() - 30 * 86400))
        mod.LEARN = str(learn)
        mod.ROOT = str(tmp_path)
        level, key, detail, _ = mod.reward_loop_open_findings()
        assert key == "reward-loop-open"
        assert level == "CRIT", "dead reward loop must be CRIT: %s" % detail
        # A live loop (fresh ledger + a portal snapshot) must read OK -- no false-fire.
        (tmp_path / "data" / "submitted_surfaces_portal_x.json").write_text("[]")
        os.utime(str(led), None)
        assert mod.reward_loop_open_findings()[0] == "OK"
    finally:
        mod.ROOT, mod.LEARN = old_root, old_learn
def test_parse_softwareupdate_macos_offer_extracts_beta_build():
    mod = load_self_audit()
    out = (
        "Software Update found the following new or updated software:\n"
        "* Label: Command Line Tools for Xcode 27.2-27.2\n"
        "\tTitle: Command Line Tools for Xcode 27.2, Version: 27.2, Size: 521120KiB, Recommended: YES, \n"
        "* Label: macOS 27.3 Beta-26C5035r\n"
        "\tTitle: macOS 27.3 Beta, Version: 27.3, Size: 6160384KiB, Recommended: YES, Action: restart, \n"
    )
    assert mod.parse_softwareupdate_macos_offer(out) == ("macOS 27.3 Beta", "26C5035r")


def test_parse_softwareupdate_macos_offer_none_when_current():
    mod = load_self_audit()
    assert mod.parse_softwareupdate_macos_offer("No new software available.") == (None, None)
    # Command Line Tools alone is not an OS update and must not trip the macOS matcher.
    clt = "* Label: Command Line Tools for Xcode 27.2-27.2\n\tTitle: Command Line Tools for Xcode 27.2\n"
    assert mod.parse_softwareupdate_macos_offer(clt) == (None, None)


def test_host_seed_freshness_warns_behind_and_surfaces_not_installs():
    mod = load_self_audit()
    out = "* Label: macOS 27.3 Beta-26C5035r\n\tTitle: macOS 27.3 Beta, Version: 27.3, Action: restart,\n"
    level, key, detail, action, cache = mod.host_seed_freshness(
        {}, 1_000_000, list_fn=lambda: out, host_fn=lambda: ("27.2", "26B118"))
    assert level == "WARN"
    assert key == "host-seed"
    assert "26B118" in detail and "macOS 27.3 Beta" in detail
    # Points at the auto-update actuator (operator policy 2026-11-12), not a manual operator step.
    assert "host-seed-autoupdate.sh" in action and "com.appleworm.host-autoupdate" in action
    assert cache["offer_build"] == "26C5035r" and cache["host_build"] == "26B118"


def test_host_seed_freshness_ok_when_current():
    mod = load_self_audit()
    level, key, detail, action, cache = mod.host_seed_freshness(
        {}, 1_000_000, list_fn=lambda: "No new software available.", host_fn=lambda: ("27.3", "26C5035r"))
    assert level == "OK" and key == "host-seed" and action == ""


def test_host_seed_freshness_caches_and_reemits_without_reprobing():
    mod = load_self_audit()
    calls = []
    def list_fn():
        calls.append(1)
        return "* Label: macOS 27.3 Beta-26C5035r\n"
    st = {}
    level1, _, _, _, cache1 = mod.host_seed_freshness(st, 1_000, list_fn=list_fn, host_fn=lambda: ("27.2", "26B118"))
    st["host_seed"] = cache1
    level2, _, _, _, cache2 = mod.host_seed_freshness(st, 1_060, list_fn=list_fn, host_fn=lambda: ("27.2", "26B118"))
    assert level1 == "WARN" and level2 == "WARN"
    assert len(calls) == 1  # probed once, re-emitted the latched WARN from cache the second time


def test_host_seed_freshness_reprobes_when_host_build_moved():
    mod = load_self_audit()
    calls = []
    def list_fn():
        calls.append(1)
        return "No new software available."  # host has since installed the beta
    st = {"host_seed": {"ts": 1_000, "host_version": "27.2", "host_build": "26B118",
                        "offer_label": "macOS 27.3 Beta", "offer_build": "26C5035r"}}
    level, _, _, _, cache = mod.host_seed_freshness(st, 1_060, list_fn=list_fn, host_fn=lambda: ("27.3", "26C5035r"))
    assert len(calls) == 1  # host build changed -> re-probe even inside the interval
    assert level == "OK" and cache["host_build"] == "26C5035r"


def test_host_seed_freshness_probe_failure_no_prior_is_ok_not_alarm():
    mod = load_self_audit()
    level, key, _, action, cache = mod.host_seed_freshness(
        {}, 1_000_000, list_fn=lambda: None, host_fn=lambda: ("27.2", "26B118"))
    assert level == "OK" and action == "" and cache == {}


def test_host_seed_warn_is_deploy_nonblocking():
    mod = load_self_audit()
    assert "host-seed" in mod.DEPLOY_NONBLOCKING_WARN_KEYS
    line = "WARN:host-seed host on 27.2/26B118 but its enrolled seed offers macOS 27.3 Beta (26C5035r), not installed"
    # Operator-cleared host-version WARN must never wedge the code deploy channel.
    assert mod.deploy_gate_warn_is_nonblocking(line, maintenance_active=False)


def test_host_seed_label_registered():
    mod = load_self_audit()
    assert mod.SELF_AUDIT_LABELS["host-seed"][0] == "Host behind macOS seed"


def test_host_seed_offer_label_reconstructs_full_install_label():
    mod = load_self_audit()
    # scripts/host-seed-autoupdate.sh installs the FULL softwareupdate label (name-build). The
    # --host-seed-offer-label CLI reconstructs it from the single-source parser; lock that contract.
    name, build = mod.parse_softwareupdate_macos_offer("* Label: macOS 27.3 Beta-26C5035r\n")
    full = ("%s-%s" % (name, build)) if build else name
    assert full == "macOS 27.3 Beta-26C5035r"
    # A Command Line Tools line alone yields no OS label, so the actuator no-ops (no reboot).
    n2, b2 = mod.parse_softwareupdate_macos_offer("* Label: Command Line Tools for Xcode 27.2-27.2\n")
    assert (n2, b2) == (None, None)

def test_win_classes_single_source_matches_config():
    """FRAME_ROTATION_* and FRAME_FOCUS_SEQUENCE load from config/win_classes.json, not a hand-copy
    (2026-10-23 drift-audit cluster #5; CLAUDE.md single-source-of-truth HARD RULE)."""
    mod = load_self_audit()
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    with open(os.path.join(root, "config", "win_classes.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    assert list(mod.FRAME_ROTATION_WIN_CLASSES) == cfg["focus_classes"], "FRAME_ROTATION_WIN_CLASSES drifted from config"
    assert list(mod.FRAME_ROTATION_DROPPED) == cfg["rotation_dropped"], "FRAME_ROTATION_DROPPED drifted from config"
    assert list(mod.FRAME_FOCUS_SEQUENCE) == cfg["focus_frames"], "FRAME_FOCUS_SEQUENCE drifted from config"
    for c in cfg["paid_floor"]:
        assert c in cfg["focus_classes"] and c not in cfg["rotation_dropped"], "paid class %s not focusable" % c
    for c in ("kernel-memory-corruption", "sandbox-escape", "lifetime-uaf", "browser-sandbox-escape", "wireless-proximity-0click"):
        assert c in cfg["focus_classes"], "drift-audit #5 regression: %s" % c


def test_warn_hysteresis_debounces_single_tick_warn():
    mod = load_self_audit()
    mod.WARN_HYSTERESIS_TICKS = 2
    st = {}
    out = mod.apply_warn_hysteresis([("WARN", "flappy", "d", "")], st)
    assert out[0][0] == "OK" and out[0][4]["debounced_from"] == "WARN"
    out = mod.apply_warn_hysteresis([("WARN", "flappy", "d", "")], st)
    assert out[0][0] == "WARN"
    out = mod.apply_warn_hysteresis([("OK", "flappy", "ok", "")], st)
    assert out[0][0] == "OK" and "flappy" not in st.get("warn_hysteresis", {})
    out = mod.apply_warn_hysteresis([("WARN", "flappy", "d", "")], st)
    assert out[0][0] == "OK"


def test_warn_hysteresis_never_debounces_crit_or_fail():
    mod = load_self_audit()
    mod.WARN_HYSTERESIS_TICKS = 2
    st = {}
    assert mod.apply_warn_hysteresis([("CRIT", "dead", "down", "")], st)[0][0] == "CRIT"
    assert mod.apply_warn_hysteresis([("FAIL", "dead2", "x", "")], st)[0][0] == "FAIL"


def test_keybag_locked_tart_blocker_does_not_block_deploy_but_other_tart_crit_does():
    mod = load_self_audit()
    base = "doctor FAIL: [FAIL] Tart VM health — host=27.3/26C5056a | routed blocker="
    assert mod.deploy_gate_crit_is_nonblocking(base + "sipon-host-keybag-locked: no console user")
    assert not mod.deploy_gate_crit_is_nonblocking(base + "sipon-ipsw-packer-failed: x")


def _hpc_events(tmp_path, rows, junk=""):
    path = tmp_path / "hunt_events.jsonl"
    path.write_text(junk + "".join(json.dumps({
        "type": r.get("type", "provider_call/completed"), "unix": r["unix"],
        "payload": {"role": r.get("role", "hunter"), "provider": r.get("provider", "claude"),
                    "status": r["status"], "failure_class": r.get("cls", ""), "exit_code": r.get("code")},
    }) + "\n" for r in rows))
    return str(path)


def test_hunter_provider_calls_fails_when_every_call_exits_127(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    events = _hpc_events(tmp_path, [{"unix": now_unix - 60 * i, "status": "error", "cls": "child-exit", "code": 127}
                                    for i in range(1, 21)])
    level, key, detail, hint = mod.check_hunter_provider_calls(now_unix, events)
    assert (level, key) == ("FAIL", "hunter-provider-calls")
    assert "claude" in detail and "child-exit" in detail and "127" in detail and "20/20" in detail
    assert "last ok call none" in detail
    assert "executable not found" in hint and "launchctl print gui/<uid>/com.appleworm.hunt" in hint


def test_hunter_provider_calls_ok_when_healthy_or_too_few_or_non_hunter(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    mixed = [{"unix": now_unix - 60 * i, "status": "ok" if i % 2 else "error", "cls": "timeout", "code": 1}
             for i in range(1, 21)]
    assert mod.check_hunter_provider_calls(now_unix, _hpc_events(tmp_path, mixed))[0] == "OK"
    few = [{"unix": now_unix - 60 * i, "status": "error", "cls": "child-exit", "code": 127} for i in range(1, 10)]
    assert mod.check_hunter_provider_calls(now_unix, _hpc_events(tmp_path, few))[0] == "OK"
    other = [{"unix": now_unix - 60 * i, "status": "error", "role": "reviewer", "code": 127} for i in range(1, 30)]
    assert mod.check_hunter_provider_calls(now_unix, _hpc_events(tmp_path, other))[0] == "OK"
    old = [{"unix": now_unix - 4 * 3600 - i, "status": "error", "code": 127} for i in range(30)]
    assert mod.check_hunter_provider_calls(now_unix, _hpc_events(tmp_path, old))[0] == "OK"


def test_hunter_provider_calls_fails_on_error_ratio_with_a_lone_ok(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    rows = [{"unix": now_unix - 60 * i, "status": "error", "cls": "child-exit", "code": 2} for i in range(1, 20)]
    rows.append({"unix": now_unix - 3600, "status": "ok"})
    level, _k, detail, hint = mod.check_hunter_provider_calls(now_unix, _hpc_events(tmp_path, rows))
    assert level == "FAIL" and "19/20" in detail and "last ok call 20" in detail
    assert "executable not found" not in hint


def test_hunter_provider_calls_tail_read_is_bounded(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    rows = [{"unix": now_unix - 60 * i, "status": "error", "cls": "child-exit", "code": 127} for i in range(1, 41)]
    # 'ok' rows far before the seek window must not be read; a partial first line must not break parsing
    junk = ('{"type":"provider_call/completed","unix":%d,"payload":{"role":"hunter","status":"ok"}}\n' % (now_unix - 100)) * 400
    events = _hpc_events(tmp_path, rows, junk)
    level, _k, detail, _h = mod.check_hunter_provider_calls(now_unix, events, max_bytes=3000)
    assert level == "FAIL", detail


def test_hunter_provider_calls_recovering_when_newest_three_ok(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    rows = [{"unix": now_unix - 3600 - 60 * i, "status": "error", "cls": "child-exit", "code": 127} for i in range(1, 30)]
    rows += [{"unix": now_unix - 30 * i, "status": "ok"} for i in range(1, 4)]
    level, key, detail, _h = mod.check_hunter_provider_calls(now_unix, _hpc_events(tmp_path, rows))
    assert (level, key) == ("OK", "hunter-provider-calls")
    assert "recovering: newest 3 calls ok; 29/32 failed in 3h" in detail
    # only 2 ok after the failures -> still FAIL
    rows = rows[:-1]
    assert mod.check_hunter_provider_calls(now_unix, _hpc_events(tmp_path, rows))[0] == "FAIL"


class _FakeLaunchd:
    """Stateful launchctl/plutil double. Nothing here can touch the real host."""

    def __init__(self, loaded, running=(), bootstrap_fail_first=False):
        self.loaded = {k: dict(v) for k, v in loaded.items()}  # "domain/label" -> env dict
        self.running = set(running)
        self.calls = []
        self.plists = {}  # plist path -> parsed plist dict
        self.bootstrap_fail_first = bootstrap_fail_first
        self.bootstrapped = 0

    def __call__(self, argv, timeout=15):
        self.calls.append(list(argv))
        argv = list(argv)
        if argv[:2] == ["sudo", "-n"]:
            argv = argv[2:]
        if argv[0] == "plutil":
            plist = self.plists[argv[-1]]
            val = plist
            for part in argv[2].split("."):
                if not isinstance(val, dict) or part not in val:
                    return 1, "no such key"
                val = val[part]
            return 0, ("true" if val is True else "false" if val is False else str(val)) + "\n"
        assert argv[0] == "launchctl", argv
        verb = argv[1]
        if verb == "print":
            target = argv[2]
            if target not in self.loaded:
                return 113, "Could not find service"
            env = "".join("\t\t%s => %s\n" % kv for kv in self.loaded[target].items())
            state = "running" if target in self.running else "not running"
            return 0, ("%s = {\n\tstate = %s\n\tdefault environment = {\n\t\tPATH => /usr/bin\n\t}\n"
                       "\tenvironment = {\n%s\t}\n}\n" % (target, state, env))
        if verb == "bootout":
            self.loaded.pop(argv[2], None)
            self.running.discard(argv[2])
            return 0, ""
        if verb == "bootstrap":
            self.bootstrapped += 1
            if self.bootstrap_fail_first and self.bootstrapped <= 2:  # plain + sudo fallback both fail once
                return 5, "Bootstrap failed: 5: Input/output error"
            plist = self.plists[argv[3]]
            self.loaded["%s/%s" % (argv[2], plist["Label"])] = dict(plist.get("EnvironmentVariables", {}))
            return 0, ""
        if verb == "kickstart":
            assert "-k" not in argv, "must not use kickstart -k"
            self.running.add(argv[2])
            return 0, ""
        raise AssertionError(argv)

    def verbs(self):
        return [c[c.index("launchctl") + 1] for c in self.calls if "launchctl" in c]


def _drift_fixture(tmp_path, jobs):
    agents, daemons = tmp_path / "agents", tmp_path / "daemons"
    agents.mkdir()
    daemons.mkdir()
    fake = _FakeLaunchd({})
    for domain_dir, label, env, extra in jobs:
        plist = {"Label": label, "EnvironmentVariables": env, **extra}
        path = str(domain_dir(agents, daemons) / (label + ".plist"))
        fake.plists[path] = plist
        Path(path).write_text("x")
    return agents, daemons, fake


GOOD = {"HOME": "/home/ok", "PATH": "/good/bin"}
STALE = {"HOME": "/Users/placeholder", "PATH": "/good/bin"}


def _agent(a, d):
    return a


def _daemon(a, d):
    return d


def test_launchd_env_drift_reloads_stale_job_and_kickstarts(tmp_path):
    mod = load_self_audit()
    agents, daemons, fake = _drift_fixture(tmp_path, [
        (_agent, "com.appleworm.hunt", GOOD, {"KeepAlive": True}),
        (_agent, "com.appleworm.headroom", GOOD, {"RunAtLoad": True}),
        (_agent, "com.appleworm.idle", GOOD, {}),
        (_daemon, "com.appleworm.host-reaper", GOOD, {}),
    ])
    fake.loaded.update({
        "gui/501/com.appleworm.hunt": STALE,
        "gui/501/com.appleworm.headroom": GOOD,
        "system/com.appleworm.host-reaper": GOOD,
        # com.appleworm.idle is not loaded -> skipped
    })
    fake.running.add("gui/501/com.appleworm.headroom")
    fake.bootstrap_fail_first = True
    sleeps = []
    level, key, detail, action = mod.check_launchd_env_drift(
        runner=fake, fix=True, owner_uid=501, agents_dir=str(agents), daemons_dir=str(daemons),
        sleep=sleeps.append, dir_exists=lambda p: p != "/Users/placeholder")
    assert (level, key) == ("OK", "launchd-env-drift"), detail
    assert "gui/501/com.appleworm.hunt" in detail and "kickstart ok" in detail and action
    assert fake.loaded["gui/501/com.appleworm.hunt"] == GOOD
    assert "gui/501/com.appleworm.hunt" in fake.running
    assert 3 in sleeps  # retried the bootstrap once after the I/O error
    touched = {c[c.index("launchctl") + 2] for c in fake.calls if "launchctl" in c and c[c.index("launchctl") + 1] in ("bootout", "bootstrap", "kickstart") and len(c) > c.index("launchctl") + 2}
    assert all("hunt" in t or t == "gui/501" for t in touched), touched  # never touches non-drifted jobs
    assert not any("headroom" in " ".join(c) and "bootout" in c for c in fake.calls)
    # system domain reads go through sudo -n
    assert any(c[:4] == ["sudo", "-n", "launchctl", "print"] and c[4] == "system/com.appleworm.host-reaper" for c in fake.calls)


def test_launchd_env_drift_reports_selfaudit_and_overseer_without_touching_them(tmp_path):
    mod = load_self_audit()
    agents, daemons, fake = _drift_fixture(tmp_path, [
        (_daemon, "com.appleworm.selfaudit", GOOD, {"RunAtLoad": True}),
        (_daemon, "com.appleworm.overseer", GOOD, {"KeepAlive": True}),
    ])
    fake.loaded.update({"system/com.appleworm.selfaudit": STALE, "system/com.appleworm.overseer": STALE})
    level, key, detail, hint = mod.check_launchd_env_drift(
        runner=fake, fix=True, owner_uid=501, agents_dir=str(agents), daemons_dir=str(daemons),
        sleep=lambda s: None, dir_exists=lambda p: True)
    assert (level, key) == ("FAIL", "launchd-env-drift")
    assert "selfaudit" in detail and "overseer" in detail and "report-only" in detail and "HOME loaded=/Users/placeholder" in detail
    assert not set(fake.verbs()) & {"bootout", "bootstrap", "kickstart"}


def test_launchd_env_drift_fix_disabled_and_missing_home_dir(tmp_path):
    mod = load_self_audit()
    agents, daemons, fake = _drift_fixture(tmp_path, [(_agent, "com.appleworm.hunt", {"PATH": "/good/bin"}, {"KeepAlive": True})])
    fake.loaded["gui/501/com.appleworm.hunt"] = {"HOME": "/gone", "PATH": "/good/bin"}
    with patch.dict(os.environ, {"APPLEWORM_SELFAUDIT_FIX_LAUNCHD_DRIFT": "0"}):
        level, _k, detail, _h = mod.check_launchd_env_drift(
            runner=fake, owner_uid=501, agents_dir=str(agents), daemons_dir=str(daemons),
            sleep=lambda s: None, dir_exists=lambda p: False)
    assert level == "FAIL" and "auto-fix disabled" in detail and "does not exist" in detail
    assert not set(fake.verbs()) & {"bootout", "bootstrap", "kickstart"}


def test_launchd_env_drift_ok_when_everything_matches(tmp_path):
    mod = load_self_audit()
    agents, daemons, fake = _drift_fixture(tmp_path, [(_agent, "com.appleworm.hunt", GOOD, {})])
    fake.loaded["gui/501/com.appleworm.hunt"] = GOOD
    level, _k, detail, _a = mod.check_launchd_env_drift(
        runner=fake, fix=True, owner_uid=501, agents_dir=str(agents), daemons_dir=str(daemons),
        sleep=lambda s: None, dir_exists=lambda p: True)
    assert level == "OK" and not set(fake.verbs()) & {"bootout", "bootstrap", "kickstart"}, detail


def test_launchd_env_drift_fails_when_reload_does_not_clear_drift(tmp_path):
    mod = load_self_audit()
    agents, daemons, fake = _drift_fixture(tmp_path, [(_agent, "com.appleworm.hunt", GOOD, {})])
    fake.loaded["gui/501/com.appleworm.hunt"] = STALE
    real_call = fake.__call__

    def never_bootstraps(argv, timeout=15):
        if "bootstrap" in argv:
            return 5, "I/O error"
        return real_call(argv, timeout)
    level, _k, detail, _h = mod.check_launchd_env_drift(
        runner=never_bootstraps, fix=True, owner_uid=501, agents_dir=str(agents), daemons_dir=str(daemons),
        sleep=lambda s: None, dir_exists=lambda p: True)
    assert level == "FAIL" and "reload did not clear drift" in detail and "bootstrap rc=5" in detail


def _lj_fixture(tmp_path, jobs):
    """jobs: label -> (plist_extra, print_text or None for not-loaded, stderr_text or None)."""
    import plistlib
    agents = tmp_path / "agents"
    agents.mkdir()
    prints = {}
    for label, (extra, text, err) in jobs.items():
        pl = dict(extra)
        pl["Label"] = label
        if err is not None:
            ep = tmp_path / (label + ".err")
            ep.write_text(err)
            pl["StandardErrorPath"] = str(ep)
        with open(agents / (label + ".plist"), "wb") as f:
            plistlib.dump(pl, f)
        prints["gui/501/" + label] = text

    def runner(argv, timeout=15):
        target = argv[-1]
        text = prints.get(target)
        if text is None:
            return 113, "Could not find service \"%s\" in domain" % target
        return 0, text
    return str(agents), str(tmp_path / "no-daemons"), runner


def _lj_print(state="not running", exit_line="last exit code = 0", extra=""):
    return "gui/501/x = {\n\tstate = %s\n\truns = 3\n\t%s\n%s}\n" % (state, exit_line, extra)


def test_launchd_job_failures_exit_127_hint_and_stderr_tail(tmp_path):
    mod = load_self_audit()
    agents, daemons, runner = _lj_fixture(tmp_path, {
        "com.appleworm.headroom": ({}, _lj_print(exit_line="last exit code = 127"), "noise\nheadroom: command not found\n\n")})
    level, key, detail, hint = mod.check_launchd_job_failures(runner=runner, owner_uid=501, agents_dir=agents, daemons_dir=daemons)
    assert (level, key) == ("WARN", "launchd-job-failures")
    assert "com.appleworm.headroom" in detail and "127" in detail and "PATH/HOME" in detail
    assert "headroom: command not found" in detail and hint


def test_launchd_job_failures_exit_1_stderr_tail_truncated(tmp_path):
    mod = load_self_audit()
    agents, daemons, runner = _lj_fixture(tmp_path, {
        "com.appleworm.headroom-k3": ({"KeepAlive": True}, _lj_print(exit_line="last exit code = 1"),
                                      "headroom-k3-wrapper: missing key file ~/.k3_key " + "x y " * 80)})
    level, _k, detail, _h = mod.check_launchd_job_failures(runner=runner, owner_uid=501, agents_dir=agents, daemons_dir=daemons)
    assert level == "WARN" and "last exit code 1" in detail and "missing key file" in detail
    assert "PATH/HOME" not in detail
    assert len(detail.split("stderr: ")[1]) <= 160


def test_launchd_job_failures_never_exited_and_zero_are_ok(tmp_path):
    mod = load_self_audit()
    agents, daemons, runner = _lj_fixture(tmp_path, {
        "com.appleworm.hunt": ({"KeepAlive": True}, _lj_print(state="running", exit_line="last exit code = (never exited)"), ""),
        "com.appleworm.fuzz-slo": ({"StartInterval": 60}, _lj_print(), None)})
    level, _k, detail, _h = mod.check_launchd_job_failures(runner=runner, owner_uid=501, agents_dir=agents, daemons_dir=daemons)
    assert level == "OK", detail


def test_launchd_job_failures_plist_present_but_not_loaded(tmp_path):
    mod = load_self_audit()
    agents, daemons, runner = _lj_fixture(tmp_path, {
        "com.appleworm.hunt": ({"KeepAlive": True}, _lj_print(state="running"), None),
        "com.appleworm.ghost": ({"RunAtLoad": True}, None, None)})
    level, _k, detail, _h = mod.check_launchd_job_failures(runner=runner, owner_uid=501, agents_dir=agents, daemons_dir=daemons)
    assert level == "WARN" and "com.appleworm.ghost" in detail and "not loaded" in detail
    assert "com.appleworm.hunt" not in detail


def test_launchd_job_failures_redacts_secrets(tmp_path):
    mod = load_self_audit()
    key = "A1b2C3d4" * 6
    agents, daemons, runner = _lj_fixture(tmp_path, {
        "com.appleworm.a": ({}, _lj_print(exit_line="last exit code = 1"), "auth failed key=%s Bearer abc123 sk-live_ABCDEF123456\n" % key)})
    _l, _k, detail, _h = mod.check_launchd_job_failures(runner=runner, owner_uid=501, agents_dir=agents, daemons_dir=daemons)
    assert key not in detail and "abc123" not in detail and "sk-live" not in detail and "<redacted>" in detail


def test_launchd_job_failures_blacklist_honored(tmp_path):
    mod = load_self_audit()
    agents, daemons, runner = _lj_fixture(tmp_path, {
        "com.appleworm.nothing-to-do": ({}, _lj_print(exit_line="last exit code = 3"), None)})
    level, _k, _d, _h = mod.check_launchd_job_failures(
        runner=runner, owner_uid=501, agents_dir=agents, daemons_dir=daemons,
        allow={"com.appleworm.nothing-to-do": "documented exit 3 = nothing to do"})
    assert level == "OK"


def test_launchd_job_failures_skip_when_launchctl_unavailable(tmp_path):
    mod = load_self_audit()
    agents, daemons, _r = _lj_fixture(tmp_path, {"com.appleworm.a": ({}, _lj_print(), None)})
    level, _k, _d, _h = mod.check_launchd_job_failures(
        runner=lambda argv, timeout=15: (127, "launchctl missing"), owner_uid=501, agents_dir=agents, daemons_dir=daemons)
    assert level == "SKIP"


def test_parse_launchctl_print_ignores_default_environment_block():
    mod = load_self_audit()
    text = "x = {\n\tstate = running\n\tdefault environment = {\n\t\tHOME => /wrong\n\t}\n\tenvironment = {\n\t\tHOME => /right\n\t}\n}\n"
    parsed = mod.parse_launchctl_print(text)
    assert parsed["running"] and parsed["env"] == {"HOME": "/right"}


def test_runtime_placeholder_paths_warns_with_exclusions():
    mod = load_self_audit()
    import scrub_path_policy
    ph = scrub_path_policy.PLACEHOLDER_HOME
    hits = "\n".join([
        "runner/foo.mjs", "scripts/bar.sh", "README.md", "docs/x.txt", "data/learning/a.json",
        "cmd/x/testdata/f.txt", "cmd/x/main_test.go", "scripts/test_x.py", "runner/a.test.mjs",
        "runner/test-a.mjs", "scripts/test-b.sh", "scripts/com.appleworm.hunt.plist",
    ])
    seen = []

    def runner(argv, timeout=15):
        seen.append(argv)
        return 0, hits + "\n"
    level, key, detail, action = mod.check_runtime_placeholder_paths(root="/r", runner=runner)
    assert (level, key) == ("WARN", "runtime-placeholder-paths")
    assert "runner/foo.mjs" in detail and "scripts/bar.sh" in detail and "2 file(s)" in detail
    assert "test_x.py" not in detail and "hunt.plist" not in detail and "README" not in detail
    assert action and seen[0][:4] == ["git", "-C", "/r", "grep"] and ph in seen[0]
    many = "\n".join("runner/f%d.mjs" % i for i in range(15))
    level, _k, detail, _a = mod.check_runtime_placeholder_paths(root="/r", runner=lambda a, timeout=15: (0, many))
    assert level == "WARN" and "+5 more" in detail
    assert mod.check_runtime_placeholder_paths(root="/r", runner=lambda a, timeout=15: (1, ""))[0] == "OK"



def test_launchd_job_failures_running_job_recovered_after_window(tmp_path):
    """A KeepAlive job running steadily since a non-zero exit is recovered; a fresh restart (crash loop) is not."""
    mod = load_self_audit()
    agents = tmp_path / "agents"; agents.mkdir()
    daemons = tmp_path / "daemons"; daemons.mkdir()
    import plistlib
    with open(agents / "com.appleworm.proxy.plist", "wb") as f:
        plistlib.dump({"Label": "com.appleworm.proxy", "KeepAlive": True}, f)
    out = "\tstate = running\n\tpid = 4242\n\truns = 3\n\tlast exit code = 1\n"
    runner = lambda args, timeout=10: (0, out)
    for uptime, want in ((3600, "OK"), (30, "WARN"), (None, "WARN")):
        level, _k, detail, _a = mod.check_launchd_job_failures(
            runner=runner, owner_uid=501, agents_dir=str(agents), daemons_dir=str(daemons),
            stderr_reader=lambda pl: "", allow=set(), uptime_reader=lambda pid, u=uptime: u)
        assert level == want, (uptime, level, detail)
    assert mod._etime_seconds("1-02:03:04") == 93784 and mod._etime_seconds("05:06") == 306



def test_reward_loop_stale_ledger_with_only_ingested_snapshots_asks_for_fresh_export(tmp_path):
    """2026-12-13: both portal snapshots (07_10 with a checkout-rewritten Dec mtime, 11_11) predate the Nov 11 ledger
    write, yet the audit said 'ingestion may be failing'. Already-ingested snapshots must ask for a FRESH export."""
    mod = load_self_audit()
    import time as _t
    learn = tmp_path / "data" / "learning"; learn.mkdir(parents=True)
    ledger = learn / "apple_verdicts.jsonl"; ledger.write_text('{"status":"pending"}\n')
    ledger_t = _t.mktime((2026, 11, 11, 16, 18, 0, 0, 0, -1))
    os.utime(ledger, (ledger_t, ledger_t))
    old = tmp_path / "data" / "submitted_surfaces_portal_2026_07_10.json"; old.write_text("{}")
    os.utime(old, (ledger_t + 26 * 86400, ledger_t + 26 * 86400))  # checkout-rewritten mtime, export date is July
    same_day = tmp_path / "data" / "submitted_surfaces_portal_2026_11_11_export.json"; same_day.write_text("{}")
    os.utime(same_day, (ledger_t - 120, ledger_t - 120))
    mod.LEARN, mod.ROOT = str(learn), str(tmp_path)
    mod.now = lambda: ledger_t + 32 * 86400
    level, key, detail, action = mod.reward_loop_open_findings()
    assert level == "WARN" and "already ingested" in detail and "operator" in action, (level, detail, action)
    newer = tmp_path / "data" / "submitted_surfaces_portal_2026_12_10.json"; newer.write_text("{}")
    level, key, detail, action = mod.reward_loop_open_findings()
    assert "ingestion may be failing" in detail and "2026_12_10" in detail, detail


def _ka_env(tmp_path, extra=None, print_text=None, label="com.appleworm.jackalope"):
    """KeepAlive job fixture with a stateful fake launchctl: records argv, kickstart flips it to running."""
    mod = load_self_audit()
    pl = {"KeepAlive": True, "ThrottleInterval": 300}
    pl.update(extra or {})
    agents, daemons, _r = _lj_fixture(tmp_path, {label: (pl, "x", None)})
    box = {"text": print_text or _lj_print(), "calls": [], "disabled": "", "kick_works": True}
    key = "gui/501/" + label

    def runner(argv, timeout=15):
        box["calls"].append(list(argv))
        if argv[-1] == key and argv[-2] == "print":
            return 0, box["text"]
        if "print-disabled" in argv:
            return 0, "disabled services = {\n%s}\n" % box["disabled"]
        if "kickstart" in argv:
            if box["kick_works"]:
                box["text"] = "\tstate = running\n\tpid = 99\n\truns = 4\n\tlast exit code = (never exited)\n"
            return 0, ""
        return 113, "Could not find service"
    clock = {"t": 1_000_000}
    kw = dict(runner=runner, owner_uid=501, agents_dir=agents, daemons_dir=daemons, stderr_reader=lambda p: "",
              fix=True, state_path=str(tmp_path / "ka.json"), sleep=lambda s: None, clock=lambda: clock["t"],
              uptime_reader=lambda pid: None)
    return mod, kw, box, clock, key


def _kicks(box):
    return [c for c in box["calls"] if "kickstart" in c]


def test_launchd_keepalive_first_observation_records_state_and_does_not_kick(tmp_path):
    mod, kw, box, clock, key = _ka_env(tmp_path)
    level, _k, detail, _h = mod.check_launchd_job_failures(**kw)
    assert level == "WARN" and "KeepAlive job is not running" in detail and "first observation" in detail, detail
    assert not _kicks(box)
    st = json.loads(Path(kw["state_path"]).read_text())
    assert st[key]["first_seen_down_unix"] == 1_000_000


def test_launchd_keepalive_kicks_once_after_window_and_heals(tmp_path):
    mod, kw, box, clock, key = _ka_env(tmp_path)
    mod.check_launchd_job_failures(**kw)
    clock["t"] += 599  # window = max(2*300, 600) = 600
    level, _k, detail, _h = mod.check_launchd_job_failures(**kw)
    assert level == "WARN" and not _kicks(box), detail
    clock["t"] += 2
    level, _k, detail, _h = mod.check_launchd_job_failures(**kw)
    assert _kicks(box) == [["launchctl", "kickstart", key]], _kicks(box)
    assert level == "OK" and detail.startswith("auto-kickstarted: ") and key in detail, (level, detail)


def test_launchd_keepalive_disabled_label_never_kicked(tmp_path):
    mod, kw, box, clock, key = _ka_env(tmp_path)
    box["disabled"] = '\t"com.appleworm.jackalope" => disabled\n'
    mod.check_launchd_job_failures(**kw)
    clock["t"] += 5000
    level, _k, detail, _h = mod.check_launchd_job_failures(**kw)
    assert level == "WARN" and not _kicks(box) and "label disabled" in detail, detail
    # plist Disabled=true is also never kicked
    (tmp_path / "p").mkdir()
    mod2, kw2, box2, clock2, _key2 = _ka_env(tmp_path / "p", extra={"Disabled": True})
    mod2.check_launchd_job_failures(**kw2)
    clock2["t"] += 5000
    assert mod2.check_launchd_job_failures(**kw2)[0] == "WARN" and not _kicks(box2)


def test_launchd_keepalive_nonzero_exit_never_kicked(tmp_path):
    mod, kw, box, clock, key = _ka_env(tmp_path, print_text=_lj_print(exit_line="last exit code = 1"))
    mod.check_launchd_job_failures(**kw)
    clock["t"] += 5000
    level, _k, detail, _h = mod.check_launchd_job_failures(**kw)
    assert level == "WARN" and "last exit code 1" in detail and not _kicks(box), detail


def test_launchd_keepalive_rate_limited_and_flag_off(tmp_path):
    mod, kw, box, clock, key = _ka_env(tmp_path)
    box["kick_works"] = False
    mod.check_launchd_job_failures(**kw)
    clock["t"] += 700
    level, _k, detail, _h = mod.check_launchd_job_failures(**kw)
    assert level == "WARN" and len(_kicks(box)) == 1 and "still not running" in detail, detail
    clock["t"] += 700  # inside the 1800s default rate limit
    level, _k, detail, _h = mod.check_launchd_job_failures(**kw)
    assert level == "WARN" and len(_kicks(box)) == 1 and "rate-limited" in detail, detail
    clock["t"] += 1200
    mod.check_launchd_job_failures(**kw)
    assert len(_kicks(box)) == 2
    # opt-out: no kick, no state written
    (tmp_path / "off").mkdir()
    mod3, kw3, box3, clock3, _k3 = _ka_env(tmp_path / "off")
    kw3["fix"] = False
    mod3.check_launchd_job_failures(**kw3)
    clock3["t"] += 5000
    assert mod3.check_launchd_job_failures(**kw3)[0] == "WARN" and not _kicks(box3)
    assert not Path(kw3["state_path"]).exists()


def test_launchd_keepalive_running_job_clears_state(tmp_path):
    mod, kw, box, clock, key = _ka_env(tmp_path)
    mod.check_launchd_job_failures(**kw)
    assert key in json.loads(Path(kw["state_path"]).read_text())
    box["text"] = "\tstate = running\n\tpid = 7\n\truns = 2\n\tlast exit code = (never exited)\n"
    level, _k, _d, _h = mod.check_launchd_job_failures(**kw)
    assert level == "OK"
    assert json.loads(Path(kw["state_path"]).read_text()) == {}


def test_launchd_keepalive_not_loaded_job_never_bootstrapped_or_kicked(tmp_path):
    mod = load_self_audit()
    agents, daemons, runner = _lj_fixture(tmp_path, {"com.appleworm.retired": ({"KeepAlive": True}, None, None)})
    calls = []
    def rec(argv, timeout=15):
        calls.append(list(argv))
        return runner(argv, timeout)
    kw = dict(runner=rec, owner_uid=501, agents_dir=agents, daemons_dir=daemons, stderr_reader=lambda p: "",
              fix=True, state_path=str(tmp_path / "ka.json"), sleep=lambda s: None, clock=lambda: 1_000_000)
    for _ in range(2):
        level, _k, detail, _h = mod.check_launchd_job_failures(**kw)
        kw["clock"] = lambda: 2_000_000
    assert level == "WARN" and "not loaded" in detail
    assert not [c for c in calls if "kickstart" in c or "bootstrap" in c or "print-disabled" in c], calls


def test_reward_loop_open_is_crit_when_verdict_signal_is_dead(tmp_path):
    # The realized-payout reward loop is the system's ground-truth objective. A stale
    # verdict ledger with NO portal snapshot means the signal is dead and the fleet is
    # optimizing blind proxies -- that must be CRIT, not silently green.
    import os, time
    mod = load_self_audit()
    old_root, old_learn = mod.ROOT, mod.LEARN
    try:
        learn = tmp_path / "data" / "learning"
        learn.mkdir(parents=True)
        led = learn / "apple_verdicts.jsonl"
        led.write_text('{"status":"pending"}\n{"status":"accepted"}\n')
        os.utime(str(led), (time.time() - 30 * 86400, time.time() - 30 * 86400))
        mod.LEARN = str(learn)
        mod.ROOT = str(tmp_path)
        level, key, detail, _ = mod.reward_loop_open_findings()
        assert key == "reward-loop-open"
        assert level == "CRIT", "dead reward loop must be CRIT: %s" % detail
        # A live loop (fresh ledger + a portal snapshot) must read OK -- no false-fire.
        (tmp_path / "data" / "submitted_surfaces_portal_x.json").write_text("[]")
        os.utime(str(led), None)
        assert mod.reward_loop_open_findings()[0] == "OK"
    finally:
        mod.ROOT, mod.LEARN = old_root, old_learn



def test_tart_victim_demand_blocked_keys_off_typed_state(tmp_path, monkeypatch):
    mod = load_self_audit()
    monkeypatch.setattr(mod, "ROOT", str(tmp_path))
    (tmp_path / "data").mkdir()
    state_path = tmp_path / "data" / "tart_victim_demand_state.json"
    now = 1_800_000_000
    assert mod.tart_victim_demand_blocked(now)[0] == "SKIP"

    def write(builds, demand):
        state_path.write_text(json.dumps({"builds": builds, "demand": demand}))

    write({}, {"open": 2, "blocked_since_unix": None, "last_invocation_unix": now - 60})
    assert mod.tart_victim_demand_blocked(now)[0] == "OK"
    write({}, {"open": 2, "blocked_since_unix": now - 3600, "last_skip_reason": "disk-floor", "last_invocation_unix": now - 60})
    assert mod.tart_victim_demand_blocked(now)[0] == "OK"
    write({}, {"open": 2, "blocked_since_unix": now - 25 * 3600, "last_skip_reason": "disk-floor", "last_invocation_unix": now - 60})
    level, _, detail, _ = mod.tart_victim_demand_blocked(now)
    assert level == "WARN" and "disk-floor" in detail
    write({"25G76": {"state": "operator_gated", "blocker_class": "victim-sipon-packer-failed", "next_action": "repair template"}},
          {"open": 1, "blocked_since_unix": None, "last_invocation_unix": now - 60})
    level, _, detail, hint = mod.tart_victim_demand_blocked(now)
    assert level == "WARN" and "25G76" in detail and "repair template" in hint and "--reset 25G76" in hint
    write({}, {"open": 1, "blocked_since_unix": None, "last_invocation_unix": now - 7 * 3600})
    assert mod.tart_victim_demand_blocked(now)[0] == "WARN"
    write({}, {"open": 0, "blocked_since_unix": None, "last_invocation_unix": now - 99 * 3600})
    assert mod.tart_victim_demand_blocked(now)[0] == "OK"


def _slack_delivery_rows(tmp_path, rows):
    d = tmp_path / "data" / "learning"
    d.mkdir(parents=True, exist_ok=True)
    (d / "slack_delivery.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


def test_operator_notify_channel_warns_when_alerts_undelivered_past_24h(tmp_path):
    # 2026-12-03..14: the webhook value was empty, 1649 alerts (154 package_readiness) went undelivered
    # for 11 days and no check read the typed delivery ledger.
    mod = load_self_audit()
    now_unix = 1_800_000_000
    rows = [{"unix": now_unix - 11 * 86400, "type": "finding", "ok": True}]
    rows += [{"unix": now_unix - 10 * 86400 + i, "type": "package_readiness", "ok": False, "reason": "curl_failed"} for i in range(3)]
    rows += [{"unix": now_unix - 3600 + i, "type": "package_retackle", "ok": False, "reason": "no_webhook"} for i in range(2)]
    _slack_delivery_rows(tmp_path, rows)
    level, key, detail, action = mod.check_operator_notify_channel(root=str(tmp_path), now_unix=now_unix)
    assert (level, key) == ("WARN", "operator-notify-channel")
    assert "264h" in detail and "package_readiness=3" in detail and "package_retackle=2" in detail
    assert "slack_webhook" in action


def test_operator_notify_channel_ok_after_recent_delivery(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    _slack_delivery_rows(tmp_path, [
        {"unix": now_unix - 3 * 86400, "type": "package_readiness", "ok": False, "reason": "curl_failed"},
        {"unix": now_unix - 3600, "type": "finding", "ok": True},
        {"unix": now_unix - 60, "type": "package_retackle", "ok": False, "reason": "curl_failed"},
    ])
    level, key, _detail, _action = mod.check_operator_notify_channel(root=str(tmp_path), now_unix=now_unix)
    assert (level, key) == ("OK", "operator-notify-channel")


def test_operator_notify_channel_warns_when_never_delivered(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    _slack_delivery_rows(tmp_path, [{"unix": now_unix - 2 * 86400, "type": "package_readiness", "ok": False, "reason": "no_webhook"}])
    level, key, detail, _action = mod.check_operator_notify_channel(root=str(tmp_path), now_unix=now_unix)
    assert (level, key) == ("WARN", "operator-notify-channel")
    assert "first failure" in detail


def test_operator_notify_channel_ok_without_ledger(tmp_path):
    mod = load_self_audit()
    level, key, _detail, _action = mod.check_operator_notify_channel(root=str(tmp_path), now_unix=1_800_000_000)
    assert (level, key) == ("OK", "operator-notify-channel")


def test_unstageable_base_sweep_surfaces_downgrades_and_errors(tmp_path):
    mod = load_self_audit()
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin" / "appleworm-mem"

    def script(body, rc=0):
        fake.write_text("#!/bin/sh\ncat <<'EOF'\n%s\nEOF\nexit %d\n" % (body, rc))
        fake.chmod(0o755)

    script('{"stranded":[],"downgraded":[],"justified":[]}')
    assert mod.check_unstageable_base_sweep(root=str(tmp_path))[0] == "OK"
    script('{"downgraded":[{"dir":"submissions/1-x","required_build":"26C62"}],"justified":[]}')
    level, key, detail, action = mod.check_unstageable_base_sweep(root=str(tmp_path))
    assert (level, key) == ("WARN", "unstageable-base-sweep") and "1-x" in detail and action
    script('{"downgraded":[],"justified":[{"dir":"submissions/2-y","required_build":"26C62"}]}')
    level, key, detail, action = mod.check_unstageable_base_sweep(root=str(tmp_path))
    assert level == "WARN" and "needs-seed-final-transition" in detail
    script('{"stranded":[{"dir":"submissions/3-z","required_build":"26C62"}],"downgraded":null,"justified":null}')
    level, key, detail, action = mod.check_unstageable_base_sweep(root=str(tmp_path))
    assert level == "WARN" and "3-z" in detail and "report-only" in detail
    script("boom", rc=1)
    assert mod.check_unstageable_base_sweep(root=str(tmp_path))[0] == "WARN"


if __name__ == "__main__":
    collected = {name for name, fn in globals().items() if name.startswith("test_") and callable(fn)}
    uncollected = sorted(_declared_test_names() - collected)
    if uncollected:
        raise SystemExit(
            "test_self_audit: %d test(s) are declared after the runner and would never execute: %s\n"
            "Move the `if __name__ == \"__main__\":` block back to the END of the file."
            % (len(uncollected), ", ".join(uncollected))
        )
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            kwargs = {}
            monkeypatch = None
            tmpdir = None
            params = inspect.signature(fn).parameters
            if "tmp_path" in params:
                tmpdir = tempfile.TemporaryDirectory(prefix="appleworm-self-audit-test-")
                kwargs["tmp_path"] = Path(tmpdir.name)
            if "monkeypatch" in params:
                monkeypatch = DirectMonkeyPatch()
                kwargs["monkeypatch"] = monkeypatch
            try:
                fn(**kwargs)
            finally:
                if monkeypatch is not None:
                    monkeypatch.undo()
                if tmpdir is not None:
                    tmpdir.cleanup()


def _headroom_log(tmp_path, now_unix, rows):
    import time as _t
    lines = []
    for age, status, conn in rows:
        ts = _t.strftime("%Y-%m-%d %H:%M:%S", _t.localtime(now_unix - age)) + ",100"
        if conn:
            lines.append("%s - headroom.proxy - WARNING - [hr_1] Connection error to upstream API (attempt 1/3): ConnectError('[Errno 8] nodename nor servname provided, or not known'); retrying in 1490ms" % ts)
        lines.append("%s - headroom.proxy - INFO - event=proxy_inbound_response id=i method=POST path=/v1/messages status=%d duration_ms=5.0" % (ts, status))
    p = tmp_path / "headroom-proxy.err"
    p.write_text("\n".join(lines) + "\n")
    return str(p)


def test_headroom_proxy_upstream_fails_on_stale_dns_502s(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    log = _headroom_log(tmp_path, now_unix, [(60 * i, 502, True) for i in range(1, 21)])
    level, key, detail, hint = mod.check_headroom_proxy_upstream(now_unix, log)
    assert (level, key) == ("FAIL", "headroom-proxy-upstream")
    assert "kickstart" in hint and "0 status=200" in detail


def test_headroom_proxy_upstream_ok_with_200s_few_samples_or_old_errors(tmp_path):
    mod = load_self_audit()
    now_unix = 1_800_000_000
    mixed = [(60 * i, 200 if i % 2 else 502, True) for i in range(1, 21)]
    assert mod.check_headroom_proxy_upstream(now_unix, _headroom_log(tmp_path, now_unix, mixed))[0] == "OK"
    few = [(60 * i, 502, True) for i in range(1, 5)]
    assert mod.check_headroom_proxy_upstream(now_unix, _headroom_log(tmp_path, now_unix, few))[0] == "OK"
    old = [(7200 + 60 * i, 502, True) for i in range(1, 21)]
    assert mod.check_headroom_proxy_upstream(now_unix, _headroom_log(tmp_path, now_unix, old))[0] == "OK"
    non_dns = [(60 * i, 502, False) for i in range(1, 21)]
    assert mod.check_headroom_proxy_upstream(now_unix, _headroom_log(tmp_path, now_unix, non_dns))[0] == "OK"



def test_frame_rotation_holds_prefer_memory_while_memcorrupt_starved():
    # Two-writer clobber regression: round-robin must not overwrite the overseer's prefer-memory
    # while memory-corruption is starved; normal round-robin must resume when it is not.
    mod = load_self_audit()
    seq = mod.FRAME_FOCUS_SEQUENCE
    pm = seq.index("prefer-memory")
    starved = mod.CLASS_STARVE_H + 1
    other = (pm + 2) % len(seq)
    idx, focus, held = mod.frame_rotation_target(other, starved)
    assert (idx, focus, held) == (pm, "prefer-memory", True)
    # still held on the next rotation (idx already on prefer-memory)
    assert mod.frame_rotation_target(pm, starved) == (pm, "prefer-memory", True)
    # not starved: unchanged round-robin
    for cur in range(-1, len(seq)):
        idx, focus, held = mod.frame_rotation_target(cur, 1.0)
        assert idx == (cur + 1) % len(seq) and focus == seq[idx] and held is False
    # no memcorrupt hunt ever recorded (age 1e9) counts as starved
    assert mod.frame_rotation_target(0, 1e9)[1] == "prefer-memory"
