#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "top-recurring-errors.py"


def run_top(rows):
    return run_top_with_env(rows, {})

def run_top_with_env(rows, extra_env):
    with tempfile.TemporaryDirectory() as td:
        learn = Path(td) / "learning"
        learn.mkdir(parents=True)
        (learn / "feedback.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows),
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["APPLEWORM_LEARNING_DIR"] = str(learn)
        env["APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_CLEAN"] = "0"
        env.update(extra_env)
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "10"],
            cwd=str(ROOT),
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        return proc.stdout


def run_top_json_payload(rows):
    with tempfile.TemporaryDirectory() as td:
        learn = Path(td) / "learning"
        learn.mkdir(parents=True)
        (learn / "feedback.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows),
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["APPLEWORM_LEARNING_DIR"] = str(learn)
        env["APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_CLEAN"] = "0"
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--json", "10"],
            cwd=str(ROOT),
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        return json.loads(proc.stdout)


def run_top_json(rows):
    payload = run_top_json_payload(rows)
    return payload.get("signatures", payload)


def test_feedback_issue_probe_timeout_is_configurable_and_fails_open():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        learning = root / "learning"
        learning.mkdir()
        (learning / "feedback.jsonl").write_text(
            json.dumps({
                "unix": 100,
                "kind": "observation",
                "lead": "slow-probe-control",
                "outcome": "infra_error",
                "failure_class": "transient-infra",
                "oracle_result": "producer unavailable",
            }) + "\n",
            encoding="utf-8",
        )
        bindir = root / "bin"
        bindir.mkdir()
        mem = bindir / "appleworm-mem"
        mem.write_text("#!/bin/sh\nsleep 10\n", encoding="utf-8")
        mem.chmod(0o755)
        env = os.environ.copy()
        env["APPLEWORM_ROOT"] = str(root)
        env["APPLEWORM_LEARNING_DIR"] = str(learning)
        env["APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_TIMEOUT_SEC"] = "0.05"
        started = time.monotonic()
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "10"],
            cwd=str(ROOT),
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=2,
            check=False,
        )
        elapsed = time.monotonic() - started
        assert proc.returncode == 0, proc.stderr
        assert elapsed < 1.0
        assert "transient-infra" in proc.stdout


def test_json_output_preserves_exact_resolution_key_and_leads():
    rows = [
        {
            "unix": 100,
            "kind": "action",
            "id": "paired-json",
            "lead": "yield:lead-with-alias",
            "action_type": "verify",
            "target": "/usr/sbin/exampled:leaf",
        },
        {
            "unix": 101,
            "kind": "observation",
            "id": "paired-json",
            "lead": "yield:lead-with-alias",
            "outcome": "hold",
            "failure_class": "transient-infra",
            "failure_subtype": "producer-absent",
            "oracle_result": "producer absent before trigger",
        },
    ]
    result = run_top_json(rows)
    assert result == [{
        "count": 1,
        "lead_count": 1,
        "sample_leads": ["yield:lead-with-alias"],
        "signature": "feedback-text:lead=yield:lead-with-alias:failure=transient-infra:outcome=hold:action=verify:target=exampled:leaf:subtype=producer-absent",
        "resolution_key": "recurring-feedback:feedback-text:lead=yield:lead-with-alias:failure=transient-infra:outcome=hold:action=verify:target=exampled:leaf:subtype=producer-absent",
    }]


def test_json_output_includes_subtype_aggregates_with_attempts_and_admission_repeats():
    payload = run_top_json_payload([
        {
            "unix": 100,
            "kind": "observation",
            "lead": "lead-a",
            "outcome": "hold",
            "failure_class": "transient-infra",
            "failure_subtype": "tart-vm",
            "oracle_result": "verify-vm boot phase failed before guest proof",
        },
        {
            "unix": 101,
            "kind": "observation",
            "lead": "lead-b",
            "outcome": "hold",
            "failure_class": "transient-infra",
            "failure_subtype": "tart-vm",
            "oracle_result": "verify-vm guest-proof phase failed after trigger setup",
        },
        {
            "unix": 120,
            "kind": "observation",
            "lead": "lead-b",
            "outcome": "runnable",
            "failure_class": "none",
            "oracle_result": "later recovery validated lead-b",
        },
        {
            "unix": 130,
            "kind": "observation",
            "lead": "lead-c",
            "outcome": "hold",
            "failure_class": "transient-infra",
            "failure_subtype": "tart-vm",
            "oracle_result": "verify action rejected: lead remains parked by prior tart-vm observation",
        },
    ])
    aggregates = {row["subtype"]: row for row in payload["subtype_aggregates"]}
    assert aggregates["tart-vm"]["count"] == 2, aggregates
    assert aggregates["tart-vm"]["lead_count"] == 2, aggregates
    assert aggregates["tart-vm"]["attempts"] == 1, aggregates
    assert aggregates["tart-vm"]["admission_repeats"] == 1, aggregates
    assert aggregates["tart-vm"]["sample_leads"] == ["lead-a", "lead-c"], aggregates


def test_path_valued_target_keeps_image_basename_not_collapsed_to_p():
    # An absolute-path target (a stable Apple image) must survive as its basename,
    # not collapse to the single volatile-path placeholder "p" that erased the
    # discriminator the overseer reads to root-cause (dyld/Foundation/appleraid all
    # printed target=p). Two distinct path targets must produce two distinct,
    # readable target tokens.
    rows = [
        {"unix": 100, "kind": "action", "id": "dyld", "lead": "apple-cve-dyld",
         "action_type": "static-audit", "target": "/usr/lib/dyld"},
        {"unix": 101, "kind": "observation", "id": "dyld", "lead": "apple-cve-dyld",
         "outcome": "hold", "failure_class": "transient-infra",
         "failure_subtype": "producer-absent", "oracle_result": "producer absent"},
        {"unix": 102, "kind": "action", "id": "fnd", "lead": "apple-cve-foundation",
         "action_type": "static-audit",
         "target": "/System/Library/Frameworks/Foundation.framework/Foundation"},
        {"unix": 103, "kind": "observation", "id": "fnd", "lead": "apple-cve-foundation",
         "outcome": "hold", "failure_class": "transient-infra",
         "failure_subtype": "producer-absent", "oracle_result": "producer absent"},
    ]
    out = run_top(rows)
    assert "target=dyld:" in out, out
    assert "target=foundation:" in out, out
    assert "target=p:" not in out, out


def test_non_path_target_token_unchanged_by_basename_reduction():
    # Opposite edge: a non-path target (bundle id / plain name) must be unaffected
    # by the path-basename reduction and tokenize exactly as before.
    rows = [
        {"unix": 100, "kind": "action", "id": "raid", "lead": "apple-cve-appleraid",
         "action_type": "diff", "target": "com.apple.driver.appleraid"},
        {"unix": 101, "kind": "observation", "id": "raid", "lead": "apple-cve-appleraid",
         "outcome": "hold", "failure_class": "transient-infra",
         "failure_subtype": "producer-absent", "oracle_result": "producer absent"},
    ]
    out = run_top(rows)
    assert "target=com.apple.driver.appleraid:" in out, out


def test_artifact_backed_blocker_transition_retires_older_same_lead_infra():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        artifact = Path(td) / "runtime-progress.txt"
        artifact.write_text("TARGET_TRIGGER_SENT=1\nORACLE_REACHED=1\n", encoding="utf-8")
        out = run_top(
            [
                {
                    "unix": 600,
                    "kind": "observation",
                    "lead": "lead-a",
                    "outcome": "invalid",
                    "failure_class": "transient-infra",
                    "failure_subtype": "tart-vm",
                    "oracle_result": "verify-vm run-slot contention before guest",
                },
                {
                    "unix": 700,
                    "kind": "observation",
                    "lead": "lead-a",
                    "outcome": "parsed",
                    "failure_class": "transient-infra",
                    "failure_subtype": "device-absent",
                    "artifact": str(artifact.relative_to(ROOT)),
                    "oracle_result": "runtime parser reached; exact distinct device remains absent",
                },
            ]
        )
        assert ":subtype=tart-vm" not in out
        assert ":subtype=device-absent" not in out


def test_artifactless_or_same_blocker_progress_does_not_retire_infra():
    base = {
        "unix": 600,
        "kind": "observation",
        "lead": "lead-a",
        "outcome": "invalid",
        "failure_class": "transient-infra",
        "failure_subtype": "tart-vm",
        "oracle_result": "verify-vm run-slot contention before guest",
    }
    out = run_top(
        [
            base,
            {
                **base,
                "unix": 700,
                "outcome": "parsed",
                "failure_subtype": "device-absent",
                "artifact": "NONE",
                "oracle_result": "placeholder progress without durable evidence",
            },
        ]
    )
    assert ":subtype=tart-vm" in out

    with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
        artifact = Path(td) / "same-blocker.txt"
        artifact.write_text("still contended\n", encoding="utf-8")
        out = run_top(
            [
                base,
                {
                    **base,
                    "unix": 700,
                    "outcome": "parsed",
                    "artifact": str(artifact.relative_to(ROOT)),
                    "oracle_result": "durable evidence, but the same Tart blocker remains",
                },
            ]
        )
        assert ":subtype=tart-vm" in out


def test_signature_recovery_suppresses_old_verify_vm_utimes():
    out = run_top(
        [
            {
                "unix": 600,
                "kind": "observation",
                "lead": "lead-a",
                "outcome": "invalid",
                "failure_class": "transient-infra",
                "oracle_result": "verify-vm status=error evidence=clone failed after 3 retries: utimes(2) failed: Operation not permitted",
            },
            {
                "unix": 601,
                "kind": "observation",
                "lead": "lead-b",
                "outcome": "invalid",
                "failure_class": "transient-infra",
                "oracle_result": "verify-vm clone failed before guest execution: utimes(2) Operation not permitted",
            },
            {
                "unix": 700,
                "kind": "observation",
                "lead": "overseer-verifyvm-utimes-rootcause",
                "outcome": "runnable",
                "failure_class": "none",
                "oracle_result": "GREEN after commit; root cause fixed and verify-vm utimes EPERM regression control completed",
            },
        ]
    )
    assert "verify-vm-clone-utimes-eperm" not in out


def test_verify_vm_sipon_smoke_suppresses_old_utimes():
    out = run_top(
        [
            {
                "unix": 600,
                "kind": "observation",
                "lead": "lead-a",
                "outcome": "invalid",
                "failure_class": "transient-infra",
                "oracle_result": "verify-vm status=error evidence=clone failed after 6 retries: utimes(2) failed: Operation not permitted",
            },
            {
                "unix": 601,
                "kind": "observation",
                "lead": "lead-b",
                "outcome": "parsed",
                "failure_class": "transient-infra",
                "oracle_result": "verify-vm failed before guest after 6 clone retries with utimes(2) Operation not permitted; guest never booted",
            },
            {
                "unix": 700,
                "kind": "observation",
                "lead": "verify-vm:macos-26.5-25f71-sipon",
                "outcome": "completed_no_crash",
                "failure_class": "none",
                "oracle_result": "verify-vm status=completed_no_crash vm=appleworm-vm-48958 evidence=APPLEWORM_VERIFY_VM_SMOKE sip_enabled=true",
            },
        ]
    )
    assert "verify-vm-clone-utimes-eperm" not in out


def test_signature_recovery_keeps_new_verify_vm_utimes_regression():
    out = run_top(
        [
            {
                "unix": 600,
                "kind": "observation",
                "lead": "lead-a",
                "outcome": "invalid",
                "failure_class": "transient-infra",
                "oracle_result": "verify-vm status=error evidence=clone failed after 3 retries: utimes(2) failed: Operation not permitted",
            },
            {
                "unix": 700,
                "kind": "observation",
                "lead": "overseer-verifyvm-utimes-rootcause",
                "outcome": "runnable",
                "failure_class": "none",
                "oracle_result": "method-blocker:verify-vm-clone-utimes-eperm fixed by Tart lifecycle serialization",
            },
            {
                "unix": 800,
                "kind": "observation",
                "lead": "lead-c",
                "outcome": "invalid",
                "failure_class": "transient-infra",
                "oracle_result": "verify-vm status=error evidence=clone failed after 3 retries: utimes(2) failed: Operation not permitted",
            },
        ]
    )
    assert "1x [1 leads] method-blocker:verify-vm-clone-utimes-eperm" in out


def test_structured_exact_signature_recovery_suppresses_only_older_rows():
    signature = "feedback-watchdog:action=verify:target=verify-vm:oracle=guest-run-crash-triage"
    base = [
        {
            "unix": 600,
            "kind": "observation",
            "lead": "old-watchdog",
            "action_type": "verify",
            "target": "verify-vm",
            "outcome": "invalid",
            "failure_class": "transient-infra",
            "oracle_result": "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 45m; original oracle=guest run crash triage",
        },
        {
            "unix": 700,
            "kind": "observation",
            "lead": "structured-recovery",
            "outcome": "runnable",
            "failure_class": "none",
            "resolution_key": f"recurring-feedback:{signature}",
            "resolved_by": "verify-vm structured deadline regression",
            "oracle_result": "structured deadline test passed",
        },
    ]
    assert run_top(base) == ""
    out = run_top(
        base
        + [
            {
                "unix": 800,
                "kind": "observation",
                "lead": "new-watchdog",
                "action_type": "verify",
                "target": "verify-vm",
                "outcome": "invalid",
                "failure_class": "transient-infra",
                "oracle_result": "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 45m; original oracle=guest run crash triage",
            }
        ]
    )
    assert f"1x [1 leads] {signature}" in out


def test_verify_vm_nil_evidence_recovery_keeps_new_run_errors_visible():
    out = run_top(
        [
            {
                "unix": 1000,
                "kind": "observation",
                "lead": "verify-vm:macos-26.5.2-25f84-sipon",
                "action_type": "verify",
                "target": "/bin/zsh /tmp/a.sh",
                "outcome": "run_error",
                "failure_class": "transient-infra",
                "oracle_result": "verify-vm status=run_error vm=appleworm-vm-1 evidence=<nil>",
                "artifact": "<nil>",
            },
            {
                "unix": 1001,
                "kind": "observation",
                "lead": "verify-vm:macos-26.5.2-25f84-sipon",
                "action_type": "verify",
                "target": "/bin/zsh /tmp/b.sh",
                "outcome": "run_error",
                "failure_class": "transient-infra",
                "oracle_result": "verify-vm status=run_error vm=appleworm-vm-2 evidence=<nil>",
                "artifact": "<nil>",
            },
            {
                "unix": 1100,
                "kind": "observation",
                "lead": "overseer-self-improvement-live-health-runerror",
                "outcome": "runnable",
                "failure_class": "none",
                "oracle_result": "RED reproduced evidence=<nil>; GREEN falls back to PRETARGET_BLOCKER guest output, preserves explicit evidence/IPS; verify-vm feedback evidence contract structurally repaired",
            },
            {
                "unix": 1110,
                "kind": "observation",
                "lead": "verify-vm:macos-26.5.2-25f84-sipon",
                "action_type": "verify",
                "target": "/bin/zsh /tmp/c.sh",
                "outcome": "run_error",
                "failure_class": "transient-infra",
                "oracle_result": "verify-vm status=run_error vm=appleworm-vm-3 evidence=GUI_PREFLIGHT_BEGIN ProductName: macOS",
            },
        ]
    )
    assert "method-blocker:verify-vm-feedback-nil-evidence" not in out
    assert "evidence=gui_preflight_begin" in out


def test_recovery_observation_is_not_counted_as_current_error():
    out = run_top(
        [
            {
                "unix": 900,
                "kind": "observation",
                "lead": "overseer-verifyvm-postfix-audit",
                "outcome": "runnable",
                "failure_class": "transient-infra",
                "oracle_result": "fresh full-lifecycle SIP-on control completed_no_crash after previous utimes failure",
            },
        ]
    )
    assert out == ""


def test_typed_exact_recovery_suppresses_only_older_truncated_signature():
    signature = (
        "feedback-text:lead=verify-vm:iogpu-uaf-25f71:failure=transient-infra:"
        "outcome=error:action=verify:target=iogpu_uaf:message=verify-vm status=error "
        "vm=appleworm-vm-n evidence=iogpu-uaf-25f71 latest verify-vm smoke "
        "outcome=boot_timeout id=ver#b741990c"
    )
    error = {
        "kind": "observation",
        "lead": "verify-vm:iogpu-uaf-25f71",
        "action_type": "verify",
        "target": "/tmp/iogpu_uaf",
        "input": "work/leads/research-intel-xnu-uaf-primitive-conversion/tmp/cycle8-iogpu-uaf-attach-detach-use.c",
        "outcome": "error",
        "failure_class": "transient-infra",
        "oracle_result": (
            "verify-vm status=error vm=appleworm-vm-15792 evidence=iogpu-uaf-25f71 "
            "latest verify-vm smoke outcome=boot_timeout "
            "id=verify-vm_iogpu-uaf-25f71-dk72hah28wqg "
            "evidence=verify-vm status=boot_timeout vm=appleworm-vm-69465 "
            "evidence=no IP address found, is your VM running?"
        ),
        "memory_write": "verify-vm error",
    }
    recovery = {
        "unix": 200,
        "kind": "observation",
        "lead": "capability-opportunity:recurring-feedback-error:iogpu",
        "outcome": "runnable",
        "failure_class": "none",
        "resolution_key": f"recurring-feedback:{signature}",
        "resolved_by": "commit b2570ac7 plus focused regression",
    }
    older = {**error, "unix": 100}
    newer = {**error, "unix": 300}

    assert run_top([older, recovery]) == ""
    out = run_top([older, recovery, newer])
    assert f"1x [1 leads] {signature}" in out


def test_typed_exact_recovery_preserves_full_feedback_signature_width():
    error = {
        "unix": 100,
        "kind": "observation",
        "lead": "verify-vm:macos-26.5.2-25f84-sipoff",
        "action_type": "verify",
        "target": "printf 'verify-vm smoke completed\\n'; sw_vers; csrutil status",
        "outcome": "error",
        "failure_class": "transient-infra",
        "oracle_result": (
            "verify-vm status=error vm=appleworm-vm-12452 evidence=guest sw_vers "
            "mismatch: guest=unknown/unknown expected=26.5.2/25F84"
        ),
    }
    signature = (
        "feedback-text:lead=verify-vm:macos-26.5.2-25f84-sipoff:"
        "failure=transient-infra:outcome=error:action=verify:"
        "target=printf-verify-vm-smoke-completed-n-sw_vers-csrutil-status:"
        "message=verify-vm status=error vm=appleworm-vm-n evidence=guest sw_vers "
        "mismatch: guest=unknown/unknown#8f159549"
    )
    recovery = {
        "unix": 200,
        "kind": "observation",
        "lead": "capability-opportunity:recurring-feedback-error:verify-vm",
        "outcome": "runnable",
        "failure_class": "none",
        "resolution_key": f"recurring-feedback:{signature}",
        "resolved_by": "atomic guest environment proof regression",
    }

    assert run_top([error, recovery]) == ""


def test_shell_harness_command_failures_group_by_root_cause():
    out = run_top(
        [
            {
                "unix": 910,
                "kind": "observation",
                "lead": "hardware-synthesis-companion",
                "outcome": "invalid",
                "failure_class": "invalid-command",
                "oracle_result": "25F84 peer checks ran, pgrep filter matched audit command itself; zsh print separator parsed option and awk $2 expanded under set -u",
            },
            {
                "unix": 911,
                "kind": "observation",
                "lead": "hardware-synthesis-companion",
                "outcome": "invalid",
                "failure_class": "invalid-command",
                "oracle_result": "zsh expanded awk $2 under set -u; audit aborted before process/log gates",
            },
            {
                "unix": 912,
                "kind": "observation",
                "lead": "useractivityd-nsuseractivity-handoff-typeconf",
                "outcome": "invalid",
                "failure_class": "invalid-command",
                "oracle_result": "Bluetooth controller On; log query did not execute because zsh resolved log as builtin: too many arguments",
            },
        ]
    )
    assert "2x [1 leads] method-blocker:shell-harness-quoting:awk-field-expanded-under-shell" in out
    assert "1x [1 leads] method-blocker:shell-harness-observer-path:bare-log-builtin" in out


def test_verify_vm_smoke_with_transient_failure_class_is_recovery_not_error():
    out = run_top(
        [
            {
                "unix": 900,
                "kind": "observation",
                "lead": "feedback-transient-infra",
                "outcome": "parsed",
                "failure_class": "transient-infra",
                "oracle_result": "Fresh current-runtime SIP-on 25F71 verify-vm completed with APPLEWORM_CONTROL, SIP enabled, and no crash",
            },
        ]
    )
    assert out == ""


def test_recovery_signature_ignores_trailing_prose_colon():
    out = run_top(
        [
            {
                "unix": 600,
                "kind": "observation",
                "lead": "quicklook-a",
                "outcome": "invalid",
                "failure_class": "transient-infra",
                "oracle_result": "qlmanage sandbox initialization failed: invalid data type of path filter; expected pattern, got boolean",
            },
            {
                "unix": 700,
                "kind": "observation",
                "lead": "overseer-quicklook-recovery",
                "outcome": "runnable",
                "failure_class": "none",
                "oracle_result": "RECOVERED method-blocker:quicklook-qlmanage-sandbox-init-path-filter: direct and verify-gate controls both emitted thumbnails",
            },
        ]
    )
    assert "quicklook-qlmanage-sandbox-init-path-filter" not in out


def test_recovery_signature_preserves_internal_colons():
    signature = "method-blocker:verify-gate-sip-disabled:lead=bridge-quicklook:build=25f84"
    out = run_top(
        [
            {
                "unix": 600,
                "kind": "observation",
                "lead": "bridge-quicklook",
                "outcome": "invalid",
                "failure_class": "transient-infra",
                "oracle_result": "verify-gate exit 78 on 25F84: System Integrity Protection status disabled",
            },
            {
                "unix": 700,
                "kind": "observation",
                "lead": "overseer-sip-recovery",
                "outcome": "runnable",
                "failure_class": "none",
                "oracle_result": f"RECOVERED {signature}; exact SIP-on control completed",
            },
        ]
    )
    assert "verify-gate-sip-disabled" not in out

def test_clean_feedback_issue_view_suppresses_watchdog_rows():
    env_rows = [
        {
            "unix": 900,
            "kind": "observation",
            "id": "overseer-fixed-action",
            "lead": "overseer-fixed-action",
            "action_type": "meta-evolve",
            "target": "cmd/appleworm-mem/resolver",
            "outcome": "invalid",
            "failure_class": "transient-infra",
            "oracle_result": "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 30m; original oracle=focused regression",
        },
        {
            "unix": 901,
            "kind": "observation",
            "id": "current-real-infra",
            "lead": "current-real-infra",
            "action_type": "verify",
            "target": "verify-vm",
            "outcome": "invalid",
            "failure_class": "transient-infra",
            "oracle_result": "verify-vm clone failed before guest execution: utimes(2) Operation not permitted",
        },
    ]
    out = run_top_with_env(env_rows, {"APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_CLEAN": "1"})
    assert "feedback-watchdog" not in out
    assert "verify-vm-clone-utimes-eperm" in out

def test_active_feedback_issue_view_keeps_watchdog_rows():
    rows = [
        {
            "unix": 900,
            "kind": "observation",
            "id": "still-open-action",
            "lead": "still-open-action",
            "action_type": "meta-evolve",
            "target": "cmd/appleworm-mem/resolver",
            "outcome": "invalid",
            "failure_class": "transient-infra",
            "oracle_result": "doctor feedback watchdog: action crossed pairing-debt grace without matching observation after 30m; original oracle=focused regression",
        },
    ]
    out = run_top_with_env(rows, {"APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_CLEAN": "0"})
    assert "feedback-watchdog:action=meta-evolve:target=cmd/appleworm-mem/resolver:oracle=focused-regression" in out

def test_clean_feedback_issue_view_suppresses_verify_vm_smoke_run_error():
    rows = [
        {
            "unix": 1000,
            "kind": "observation",
            "lead": "verify-vm:macos-26.5.2-25f84-sipoff",
            "action_type": "verify",
            "target": "throwaway Tart VM",
            "outcome": "run_error",
            "failure_class": "transient-infra",
            "oracle_result": "verify-vm status=run_error vm=appleworm-vm-123 evidence=<nil>",
            "artifact": "<nil>",
        },
        {
            "unix": 1001,
            "kind": "observation",
            "lead": "current-real-infra",
            "action_type": "verify",
            "target": "verify-gate",
            "outcome": "invalid",
            "failure_class": "transient-infra",
            "oracle_result": "verify-gate rc=255; wrapped stdout/stderr empty; result file absent before observable app launch",
        },
    ]
    out = run_top_with_env(rows, {"APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_CLEAN": "1"})
    assert "verify-vm:macos-26.5.2-25f84-sipoff" not in out
    assert "verify-gate-empty-output-before-target" in out

def test_active_feedback_issue_view_keeps_verify_vm_smoke_run_error():
    rows = [
        {
            "unix": 1000,
            "kind": "observation",
            "lead": "verify-vm:macos-26.5.2-25f84-sipoff",
            "action_type": "verify",
            "target": "throwaway Tart VM",
            "outcome": "run_error",
            "failure_class": "transient-infra",
            "oracle_result": "verify-vm status=run_error vm=appleworm-vm-123 evidence=<nil>",
            "artifact": "<nil>",
        },
    ]
    out = run_top_with_env(rows, {"APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_CLEAN": "0"})
    assert "feedback-text:lead=verify-vm:macos-26.5.2-25f84-sipoff" in out

def test_help_exits_zero():
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--help"],
        cwd=str(ROOT),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "usage:" in proc.stdout


def run_top_json_with_workspaces(rows, workspaces):
    # workspaces maps a lead-workspace dir component -> status string, written to
    # work/leads/<component>/manifest.json under a hermetic APPLEWORM_ROOT so the
    # cooled-workspace suppression can be exercised without touching the repo.
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        learn = root / "data" / "learning"
        learn.mkdir(parents=True)
        (learn / "feedback.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows),
            encoding="utf-8",
        )
        for component, status in workspaces.items():
            wsdir = root / "work" / "leads" / component
            wsdir.mkdir(parents=True)
            (wsdir / "manifest.json").write_text(
                json.dumps({"status": status}), encoding="utf-8"
            )
        env = os.environ.copy()
        env["APPLEWORM_ROOT"] = str(root)
        env["APPLEWORM_TOP_RECURRING_FEEDBACK_ISSUES_CLEAN"] = "0"
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--json", "10"],
            cwd=str(root),
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        payload = json.loads(proc.stdout)
        return payload.get("signatures", payload)


def _cooled_lead_rows():
    return [
        {
            "unix": 100,
            "kind": "observation",
            "lead": "research-intel-agx-saved-state-pac-coverage-variants",
            "action_type": "static-audit",
            "target": "agx-rtkit-saved-state",
            "outcome": "hold",
            "failure_class": "transient-infra",
            "failure_subtype": "host-policy",
            "oracle_result": "sandbox_apply rc 71 before denied baseline",
        }
        for _ in range(5)
    ]


def _cooled_signature(rows):
    return "feedback-text:lead=research-intel-agx-saved-state-pac-coverage-variants:failure=transient-infra:outcome=hold:action=static-audit:target=agx-rtkit-saved-state:subtype=host-policy"


def test_cooled_lead_workspace_suppresses_recurring_signature():
    rows = _cooled_lead_rows()
    out = run_top_json_with_workspaces(
        rows,
        {"research-intel-agx-saved-state-pac-coverage-variants": "cooled-no-progress"},
    )
    sigs = {row["signature"] for row in out}
    assert _cooled_signature(rows) not in sigs, out


def test_active_lead_workspace_keeps_recurring_signature():
    # Neighboring valid behavior: a still-open (not cooled) workspace, or a
    # missing manifest, must keep the signature visible so a real firing blocker
    # is never hidden.
    rows = _cooled_lead_rows()
    sig = _cooled_signature(rows)

    out_open = run_top_json_with_workspaces(
        rows,
        {"research-intel-agx-saved-state-pac-coverage-variants": "open"},
    )
    assert sig in {row["signature"] for row in out_open}, out_open

    out_missing = run_top_json_with_workspaces(rows, {})
    assert sig in {row["signature"] for row in out_missing}, out_missing


def _producer_absent_row(unix, message):
    return {
        "unix": unix,
        "kind": "observation",
        "lead": "apple-cve-cve-2026-64731-macos-26-6-printing",
        "action_type": "variant-diff",
        "target": "cupsd",
        "outcome": "error",
        "failure_class": "transient-infra",
        "failure_subtype": "producer-absent",
        "oracle_result": message,
    }


def test_typed_subtype_collapses_reworded_producer_absent_rows():
    # One recurring structural blocker (producer-absent staging for the same
    # lead) must rank as a single multi-count signature no matter how the prose
    # is reworded between cycles. Free-text splitting made a 14x blocker read as
    # 14 distinct 1x rows, so the overseer's root-cause instrument reported "no
    # recurring error" and no producer fix was ever prioritized.
    out = run_top(
        [
            _producer_absent_row(
                100,
                "25F84/25G72 arm64e caches hash-pinned; paired filesystem cupsd/adjacent "
                "Printing executables absent; TARGET_TRIGGER_SENT=0",
            ),
            _producer_absent_row(
                101,
                "25F84/25G72 caches hash-pinned; paired standalone cupsd/Printing "
                "executables absent; TARGET_TRIGGER_SENT=0; requeued",
            ),
            _producer_absent_row(
                102,
                "CORRECTED PROVENANCE: standalone cupsd pair absent from staged inventory; "
                "no binary named by advisory; TARGET_TRIGGER_SENT=0",
            ),
        ]
    )
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert len(lines) == 1, out
    assert "3x [1 leads] " in lines[0], out
    assert lines[0].endswith(":subtype=producer-absent"), out
    assert "message=" not in lines[0], out


def test_distinct_typed_subtypes_stay_separate_signatures():
    # Opposite edge: collapsing keys on the TYPED subtype, so two different
    # structural blockers on one lead must not merge into a single bucket.
    producer = _producer_absent_row(200, "staged producer pair absent")
    consumer = {
        **_producer_absent_row(201, "staged producer pair absent"),
        "failure_subtype": "consumer-absent",
    }
    out = run_top([producer, consumer])
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert len(lines) == 2, out
    assert any(ln.endswith(":subtype=producer-absent") for ln in lines), out
    assert any(ln.endswith(":subtype=consumer-absent") for ln in lines), out
    assert all(ln.strip().startswith("1x") for ln in lines), out


def test_untyped_rows_still_split_on_normalized_message():
    # Legacy/untyped rows carry no structured subtype, so the normalized
    # free-text message stays the only discriminator and must keep distinct
    # blockers apart.
    base = {
        "kind": "observation",
        "lead": "legacy-lead",
        "action_type": "verify",
        "target": "t",
        "outcome": "error",
        "failure_class": "transient-infra",
    }
    out = run_top(
        [
            {**base, "unix": 300, "oracle_result": "guest sw_vers mismatch expected 25G72"},
            {**base, "unix": 301, "oracle_result": "boot watchdog expired before login window"},
        ]
    )
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert len(lines) == 2, out
    assert all("message=" in ln for ln in lines), out


def test_observation_inherits_structured_action_identity_from_same_id():
    out = run_top(
        [
            {
                "unix": 400,
                "kind": "action",
                "id": "paired-1",
                "lead": "paired-lead",
                "action_type": "static-audit",
                "target": "AOSKit exact historical pair",
            },
            {
                "unix": 401,
                "kind": "observation",
                "id": "paired-1",
                "lead": "paired-lead",
                "outcome": "hold",
                "failure_class": "transient-infra",
                "failure_subtype": "producer-absent",
                "oracle_result": "exact historical pair absent",
            },
        ]
    )
    assert "action=static-audit" in out, out
    assert "target=aoskit-exact-historical-pair" in out, out
    assert "unknown-action" not in out, out
    assert "unknown-target" not in out, out


def test_corrected_observation_replaces_older_same_action_attempt():
    base = {
        "kind": "observation",
        "id": "attempt-1",
        "lead": "corrected-provenance-lead",
        "action_type": "static-audit",
        "target": "historical carrier pair",
        "outcome": "hold",
        "failure_class": "transient-infra",
        "failure_subtype": "producer-absent",
    }
    out = run_top(
        [
            {**base, "unix": 600, "oracle_result": "historical pair absent; provisional hash"},
            {**base, "unix": 601, "oracle_result": "CORRECTED PROVENANCE: historical pair absent; verified hash"},
            {**base, "id": "attempt-2", "unix": 602, "oracle_result": "separate retry still lacks historical pair"},
        ]
    )
    line = next(ln for ln in out.splitlines() if "corrected-provenance-lead" in ln)
    assert line.strip().startswith("2x"), out


def test_unpaired_observation_keeps_unknown_structured_identity():
    out = run_top(
        [
            {
                "unix": 500,
                "kind": "observation",
                "id": "unpaired-1",
                "lead": "unpaired-lead",
                "outcome": "hold",
                "failure_class": "transient-infra",
                "failure_subtype": "producer-absent",
                "oracle_result": "legacy row has no action record",
            },
        ]
    )
    assert "action=unknown-action" in out, out
    assert "target=unknown-target" in out, out


def test_intent_not_runnable_rows_are_not_recurring_errors():
    # yield-plan execute's "lead does not derive a runnable <kind> intent" exit is
    # structural pre-target no-progress, not a tool-contract invalid-command. Both
    # a stale pre-fix row (failure_class=invalid-command, no typed subtype, exact
    # tool sentinel in oracle_result) and a post-fix typed row
    # (failure_subtype=intent-not-runnable) must be excluded from the ranking, so
    # the overseer stops re-root-causing an already-fixed class every pass. A
    # genuine malformed yield-plan execute command (spawn failure, no sentinel,
    # no typed subtype) must still rank so the guard cannot hide a real bug.
    rows = [
        {
            "unix": 100, "kind": "observation", "lead": "apple-cve-cve-2026-84574-macos-27-coreservices",
            "action_type": "diff", "failure_class": "invalid-command", "outcome": "invalid", "next_action": "modify",
            "oracle_result": "direct yield-plan execute exited 1; yield-plan execute: lead apple-cve-cve-2026-84574-macos-27-coreservices does not derive a runnable apple-cve-variant-triage intent",
        },
        {
            "unix": 101, "kind": "observation", "lead": "apple-cve-cve-2026-64764-ios-26-6-scenekit",
            "action_type": "diff", "failure_class": "invalid-command", "outcome": "invalid", "next_action": "modify",
            "failure_subtype": "intent-not-runnable",
        },
        {
            "unix": 102, "kind": "observation", "lead": "apple-cve-cve-2026-00000-some-harness-bug",
            "action_type": "diff", "failure_class": "invalid-command", "outcome": "invalid", "next_action": "modify",
            "oracle_result": "direct yield-plan execute spawn failed: fork/exec ./bin/appleworm-mem: no such file or directory",
        },
    ]
    out = run_top_json(rows)
    sigs = " || ".join(item["signature"] for item in out)
    assert "does not derive a runnable" not in sigs, (
        "stale intent-not-runnable row ranked as recurring error: " + sigs
    )
    assert "coreservices" not in sigs and "scenekit" not in sigs, (
        "intent-not-runnable CVE lead surfaced as a recurring infra error: " + sigs
    )
    # The genuine malformed command must still mint its signature (GREEN edge).
    assert any("fork-exec" in item["signature"] or "spawn" in item["signature"] or "harness-bug" in item["signature"] for item in out), (
        "genuine malformed yield-plan execute command was wrongly suppressed: " + sigs
    )


def main():
    test_json_output_preserves_exact_resolution_key_and_leads()
    test_json_output_includes_subtype_aggregates_with_attempts_and_admission_repeats()
    test_artifact_backed_blocker_transition_retires_older_same_lead_infra()
    test_artifactless_or_same_blocker_progress_does_not_retire_infra()
    test_typed_subtype_collapses_reworded_producer_absent_rows()
    test_distinct_typed_subtypes_stay_separate_signatures()
    test_untyped_rows_still_split_on_normalized_message()
    test_observation_inherits_structured_action_identity_from_same_id()
    test_corrected_observation_replaces_older_same_action_attempt()
    test_unpaired_observation_keeps_unknown_structured_identity()
    test_signature_recovery_suppresses_old_verify_vm_utimes()
    test_verify_vm_sipon_smoke_suppresses_old_utimes()
    test_signature_recovery_keeps_new_verify_vm_utimes_regression()
    test_recovery_observation_is_not_counted_as_current_error()
    test_typed_exact_recovery_suppresses_only_older_truncated_signature()
    test_typed_exact_recovery_preserves_full_feedback_signature_width()
    test_shell_harness_command_failures_group_by_root_cause()
    test_verify_vm_smoke_with_transient_failure_class_is_recovery_not_error()
    test_recovery_signature_ignores_trailing_prose_colon()
    test_recovery_signature_preserves_internal_colons()
    test_clean_feedback_issue_view_suppresses_watchdog_rows()
    test_active_feedback_issue_view_keeps_watchdog_rows()
    test_clean_feedback_issue_view_suppresses_verify_vm_smoke_run_error()
    test_active_feedback_issue_view_keeps_verify_vm_smoke_run_error()
    test_cooled_lead_workspace_suppresses_recurring_signature()
    test_active_lead_workspace_keeps_recurring_signature()
    test_intent_not_runnable_rows_are_not_recurring_errors()
    test_help_exits_zero()


if __name__ == "__main__":
    main()
