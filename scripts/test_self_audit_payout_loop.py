#!/usr/bin/env python3
"""Tests for the typed `payout-loop-open` self-audit finding (sent packages with no recorded Apple verdict).

Kept in its own file so it runs under the `make test` discovery loop (scripts/test_*.py) without touching the
large test_self_audit.py. Run directly: python3 scripts/test_self_audit_payout_loop.py
"""
import importlib.util
import inspect
import json
import re
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_self_audit():
    spec = importlib.util.spec_from_file_location("self_audit_payout_loop_under_test", HERE / "self_audit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_pkg(root, name, base="", **rec):
    d = Path(root) / "submissions" / base / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "PACKAGE_STATUS.json").write_text(json.dumps(rec))


def write_ledger(root, rows):
    p = Path(root) / "data" / "learning" / "apple_verdicts.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("".join(json.dumps(r) + "\n" for r in rows))


def sent(root, n, prefix="17880000"):
    for i in range(n):
        write_pkg(root, "%s%02d-lead-%d" % (prefix, i, i), status="sent", reason="operator-set",
                  note="Apple ticket ID: OE90000029%04d" % i)


def test_warns_with_typed_count_when_gap_reaches_threshold(tmp_path):
    mod = load_self_audit()
    sent(tmp_path, 5)
    write_ledger(tmp_path, [{"unix": 100, "ticket": "OE900000000038", "surface": "a", "status": "rejected"}])
    level, key, detail, action, meta = mod.check_payout_loop_open(str(tmp_path))
    assert (level, key) == ("WARN", "payout-loop-open"), (level, key, detail)
    assert meta["sent_packages"] == 5 and meta["sent_without_verdict"] == 4 and meta["verdicts_recorded"] == 1, meta
    assert meta["threshold"] == mod.PAYOUT_LOOP_SYNC_THRESHOLD
    assert "4" in detail and "5" in detail, detail
    assert "appleworm-mem verdict sync" in action, action


def test_gap_exactly_at_threshold_warns_and_one_below_does_not(tmp_path):
    mod = load_self_audit()
    n = mod.PAYOUT_LOOP_SYNC_THRESHOLD
    sent(tmp_path, n)
    level, _key, _detail, action, meta = mod.check_payout_loop_open(str(tmp_path))
    assert level == "WARN" and meta["sent_without_verdict"] == n and "appleworm-mem verdict sync" in action, (level, meta)
    other = tempfile.mkdtemp(prefix="appleworm-payout-")
    sent(other, n - 1)
    level, *_rest = mod.check_payout_loop_open(other)
    assert level == "OK", level


def test_never_escalates_past_warn(tmp_path):
    mod = load_self_audit()
    sent(tmp_path, 40)
    level, *_rest = mod.check_payout_loop_open(str(tmp_path))
    assert level == "WARN", "a human-gated condition must never become CRIT/FAIL however large the gap"


def test_ok_below_threshold_but_count_stays_typed(tmp_path):
    mod = load_self_audit()
    sent(tmp_path, 3)
    write_ledger(tmp_path, [{"unix": 100, "ticket": "OE900000000030", "surface": "a", "status": "pending"}])
    level, key, detail, action, meta = mod.check_payout_loop_open(str(tmp_path))
    assert (level, key) == ("OK", "payout-loop-open"), (level, detail)
    assert meta["sent_without_verdict"] == 2 and meta["sent_packages"] == 3, meta
    assert action == ""


def test_ok_when_every_ticket_has_a_verdict_and_missing_ledger_counts_zero(tmp_path):
    mod = load_self_audit()
    sent(tmp_path, 4)
    write_ledger(tmp_path, [{"unix": 100 + i, "ticket": "OE90000029%04d" % i, "surface": "s%d" % i, "status": "rejected"}
                            for i in range(4)])
    level, _key, _detail, _action, meta = mod.check_payout_loop_open(str(tmp_path))
    assert level == "OK" and meta["sent_without_verdict"] == 0 and meta["verdicts_recorded"] == 4, meta
    # a root with no ledger file at all must not crash and counts every sent package as without a verdict
    other = tempfile.mkdtemp(prefix="appleworm-payout-")
    sent(other, 4)
    level, _key, _detail, _action, meta = mod.check_payout_loop_open(other)
    assert level == "WARN" and meta["sent_without_verdict"] == 4 and meta["verdicts_recorded"] == 0, meta


def test_non_sent_and_internal_duplicate_packages_are_excluded(tmp_path):
    mod = load_self_audit()
    write_pkg(tmp_path, "1788000001-held", status="hold", note="OE900000000038")
    write_pkg(tmp_path, "1788000002-draft", status="draft")
    write_pkg(tmp_path, "1788000003-suppressed", status="suppressed", note="OE900000000049")
    write_pkg(tmp_path, "1788000004-dup-status", status="duplicate-sent", note="OE900000000051")
    write_pkg(tmp_path, "1788000005-dup-reason", status="submitted", reason="duplicate-submitted-surface",
              ticket="OE90000000079")
    write_pkg(tmp_path, "1788000006-real", status="submitted", reason="operator-set", ticket="OE900000000053")
    _level, _key, _detail, _action, meta = mod.check_payout_loop_open(str(tmp_path))
    assert meta["sent_packages"] == 1 and meta["sent_without_verdict"] == 1, meta
    assert meta["internal_duplicates_excluded"] == 2, meta


def test_ticket_counts_once_ticketless_counts_each(tmp_path):
    mod = load_self_audit()
    write_pkg(tmp_path, "1788000001-orig", status="sent", ticket="OE900000000038")
    write_pkg(tmp_path, "1788000002-addendum", status="sent", note="addendum for OE900000000038")
    write_pkg(tmp_path, "1788000003-noticket-a", status="sent", note="operator confirmed submitted")
    write_pkg(tmp_path, "1788000004-noticket-b", status="sent", note="Apple ticket ID not recorded in package.")
    _level, _key, _detail, _action, meta = mod.check_payout_loop_open(str(tmp_path))
    assert meta["sent_packages"] == 3, meta  # 1 ticket + 2 ticketless
    assert meta["sent_without_verdict"] == 3 and meta["sent_without_ticket"] == 2, meta


def test_scans_quarantine_and_sent_bases_and_reads_ticket_from_note(tmp_path):
    mod = load_self_audit()
    write_pkg(tmp_path, "1788093600-udf", base="quarantine", status="sent",
              note="Apple ticket ID: OE9000000078; portal status Reviewing")
    write_pkg(tmp_path, "1788000050-other", base="sent", status="sent", ticket="OE900000000068")
    write_ledger(tmp_path, [{"unix": 100, "ticket": "OE9000000078", "surface": "udf", "status": "pending"}])
    _level, _key, _detail, _action, meta = mod.check_payout_loop_open(str(tmp_path))
    assert meta["sent_packages"] == 2 and meta["sent_without_verdict"] == 1, meta


def test_ledger_reader_counts_distinct_outcomes_and_ignores_garbage(tmp_path):
    mod = load_self_audit()
    p = Path(tmp_path) / "data" / "learning" / "apple_verdicts.jsonl"
    p.parent.mkdir(parents=True)
    p.write_text("\n".join([
        json.dumps({"unix": 100, "ticket": "OE900000000038", "surface": "a", "status": "pending"}),
        json.dumps({"unix": 200, "ticket": "OE900000000038", "surface": "a", "status": "accepted"}),
        "not json",
        json.dumps({"unix": 0, "ticket": "OE900000000044", "surface": "b", "status": "rejected"}),  # unix<=0: Go drops it
        json.dumps({"unix": 300, "surface": "Ticketless ", "status": "pending"}),
        json.dumps({"unix": 301, "surface": "ticketless", "status": "rejected"}),
    ]) + "\n")
    sent(tmp_path, 1, prefix="17880001")
    _level, _key, _detail, _action, meta = mod.check_payout_loop_open(str(tmp_path))
    assert meta["verdicts_recorded"] == 2, meta  # 1 ticket (2 rows) + 1 ticketless surface (2 rows); bad rows ignored


def test_finding_is_human_gated_and_never_blocks_strict_or_deploy():
    mod = load_self_audit()
    line = "WARN:payout-loop-open 7 of 9 sent package(s) have no recorded Apple verdict"
    assert mod.warn_line_is_human_gated(line), "only a human can supply Apple's outcome; must not block deploys"
    assert mod.deploy_gate_warn_is_nonblocking(line)
    # a mixed bundle containing a machine-actionable atom must still block
    assert not mod.warn_line_is_human_gated("WARN:appleworm-mem doctor WARN: [WARN] payout loop open - 3; [WARN] data dir writable - x")


def test_summary_with_the_finding_passes_strict_and_the_deploy_gate(tmp_path):
    """End to end through the real gates: a summary whose only problem is this WARN must not block."""
    mod = load_self_audit()
    mod.SUMMARY = str(Path(tmp_path) / "self_audit_summary.json")
    findings = [("WARN", "payout-loop-open", "7 of 9 sent package(s) have no recorded Apple verdict (2 with no ticket on file); 2 verdict(s) recorded", "", {"sent_without_verdict": 7})]
    text = "HEALTH WARN | cyc 1\n" + "\n".join("%s:%s %s" % (lv, k, d) for lv, k, d, *_ in findings)
    Path(mod.SUMMARY).write_text(json.dumps({"summary_text": text}))
    assert mod.strict_blocking_lines() == [], mod.strict_blocking_lines()
    assert mod.summary_blocks_deploy() is False
    assert mod.summary_blocking_lines() == [] or all(l.startswith("HEALTH") for l in mod.summary_blocking_lines())
    # control: the same summary with an unrelated machine-actionable WARN still blocks
    Path(mod.SUMMARY).write_text(json.dumps({"summary_text": text + "\nWARN:resource-guard disk low"}))
    assert mod.strict_blocking_lines(), "the human gate must not swallow unrelated WARNs"


def test_label_and_count_volatile_identity():
    mod = load_self_audit()
    title, nxt = mod.self_audit_label("payout-loop-open")
    assert title != "payout-loop-open" and "appleworm-mem verdict sync" in nxt, (title, nxt)
    a = mod.self_audit_alert_identity(("WARN", "payout-loop-open", "7 of 9 sent package(s) have no recorded Apple verdict"))
    b = mod.self_audit_alert_identity(("WARN", "payout-loop-open", "8 of 10 sent package(s) have no recorded Apple verdict"))
    assert a == b, "a moving count must not re-fire the Slack alert / recovery fingerprint"


def test_finding_json_carries_the_typed_count():
    mod = load_self_audit()
    row = mod.self_audit_finding_to_json(("WARN", "payout-loop-open", "d", "", {"sent_without_verdict": 7, "sent_packages": 9}))
    assert row["key"] == "payout-loop-open" and row["sent_without_verdict"] == 7 and row["sent_packages"] == 9, row


def test_threshold_mirrors_the_go_constant():
    mod = load_self_audit()
    go = (HERE.parent / "cmd" / "appleworm-mem" / "main.go").read_text()
    m = re.search(r"const payoutLoopSyncThreshold = (\d+)", go)
    assert m, "cmd/appleworm-mem/main.go lost payoutLoopSyncThreshold"
    assert int(m.group(1)) == mod.PAYOUT_LOOP_SYNC_THRESHOLD, "doctor and self-audit disagree on when the loop is open"


def test_check_is_wired_into_the_audit_run():
    # The bug class this finding exists to fix is defined-but-unwired code: a check nobody calls.
    src = (HERE / "self_audit.py").read_text()
    calls = [m for m in re.finditer(r"\bcheck_payout_loop_open\(", src)]
    assert len(calls) >= 2, "check_payout_loop_open is defined but never called from the audit run"
    assert 'meta=pl_meta' in src, "the typed count must be attached to the finding"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            tmpdir = None
            kwargs = {}
            if "tmp_path" in inspect.signature(fn).parameters:
                tmpdir = tempfile.TemporaryDirectory(prefix="appleworm-payout-loop-test-")
                kwargs["tmp_path"] = Path(tmpdir.name)
            try:
                fn(**kwargs)
            finally:
                if tmpdir is not None:
                    tmpdir.cleanup()
    print("test_self_audit_payout_loop: all tests passed")
