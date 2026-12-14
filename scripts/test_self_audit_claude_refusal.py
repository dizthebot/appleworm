#!/usr/bin/env python3
"""Tests the typed `claude-refusal-spike` self-audit finding. Detection keys ONLY off the typed
provider_call/completed `failure_class == "content-flag"` + `provider == "claude"` fields, never prose.
Run directly: python3 scripts/test_self_audit_claude_refusal.py (or pytest)."""
import importlib.util
import json
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_self_audit():
    spec = importlib.util.spec_from_file_location("self_audit_claude_refusal_under_test", HERE / "self_audit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_events(root, events, raw_lines=()):
    p = Path(root) / "data" / "hunt_events.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("".join(json.dumps(e) + "\n" for e in events) + "".join(l + "\n" for l in raw_lines))


def call(i, flagged=False, lead="", model="claude-sonnet-5-5", provider="claude", role="hunter", **extra):
    payload = {"role": role, "provider": provider, "model": model, "lead_key": lead, "status": "ok",
               "failure_class": "content-flag" if flagged else "none"}
    payload.update(extra)
    return {"unix": 1000 + i, "type": "provider_call/completed", "payload": payload}


def test_fires_above_threshold_and_names_rate_window_leads_models(tmp_path):
    mod = load_self_audit()
    rows = [call(i, flagged=(i % 3 == 0), lead="hot-lead" if i % 6 == 0 else "",
                 model="claude-opus-5-5" if i % 2 else "claude-sonnet-5-5") for i in range(20)]
    write_events(tmp_path, rows)
    level, key, detail, action, meta = mod.check_claude_refusal_rate(str(tmp_path))
    assert (level, key) == ("WARN", "claude-refusal-spike"), (level, detail)
    assert meta["window_cycles"] == 20 and meta["claude_content_flag"] == 7, meta
    assert abs(meta["rate"] - 0.35) < 1e-9 and meta["threshold"] == mod.CLAUDE_REFUSAL_RATE_THRESHOLD
    assert meta["top_leads"][0][0] == "hot-lead", meta
    assert set(meta["models"]) == {"claude-opus-5-5", "claude-sonnet-5-5"}, meta
    assert meta["by_model"]["claude-opus-5-5"] == {"refusals": 3, "cycles": 10, "rate": 0.3}, meta["by_model"]
    for needle in ("35%", "20", "hot-lead", "claude-opus-5-5"):
        assert needle in detail, (needle, detail)


def test_ok_below_threshold(tmp_path):
    mod = load_self_audit()
    write_events(tmp_path, [call(i, flagged=(i == 0)) for i in range(20)])  # 5%
    level, key, _d, action, meta = mod.check_claude_refusal_rate(str(tmp_path))
    assert (level, key) == ("OK", "claude-refusal-spike") and not action and meta["claude_content_flag"] == 1


def test_minimum_sample_suppresses_small_windows(tmp_path):
    mod = load_self_audit()
    write_events(tmp_path, [call(i, flagged=True) for i in range(mod.CLAUDE_REFUSAL_MIN_SAMPLE - 1)])
    level, _k, _d, _a, meta = mod.check_claude_refusal_rate(str(tmp_path))
    assert level == "OK" and meta["window_cycles"] == mod.CLAUDE_REFUSAL_MIN_SAMPLE - 1


def test_only_claude_hunter_calls_count(tmp_path):
    mod = load_self_audit()
    evs = [call(i, flagged=True, provider="codex", model="gpt-x") for i in range(20)]
    evs += [call(30 + i, flagged=True, role="overseer") for i in range(20)]
    evs += [call(60 + i) for i in range(10)]
    write_events(tmp_path, evs)
    level, _k, _d, _a, meta = mod.check_claude_refusal_rate(str(tmp_path))
    assert level == "OK" and meta["claude_content_flag"] == 0 and meta["window_cycles"] == 10, meta


def test_window_is_the_most_recent_calls(tmp_path):
    mod = load_self_audit()
    evs = [call(i, flagged=True) for i in range(30)] + [call(100 + i) for i in range(mod.CLAUDE_REFUSAL_WINDOW)]
    write_events(tmp_path, evs)
    level, _k, _d, _a, meta = mod.check_claude_refusal_rate(str(tmp_path))
    assert level == "OK" and meta["claude_content_flag"] == 0 and meta["window_cycles"] == mod.CLAUDE_REFUSAL_WINDOW, meta


def test_prose_is_never_matched(tmp_path):
    mod = load_self_audit()
    rows = [call(i, note="I can't help with that; flagged for possible cybersecurity risk content-flag",
                 oracle_result="content-flag refusal") for i in range(20)]
    write_events(tmp_path, rows)
    level, _k, _d, _a, meta = mod.check_claude_refusal_rate(str(tmp_path))
    assert level == "OK" and meta["claude_content_flag"] == 0, meta


def test_default_open_when_log_missing_or_field_absent(tmp_path):
    mod = load_self_audit()
    level, key, detail, _a, meta = mod.check_claude_refusal_rate(str(tmp_path))
    assert (level, key) == ("WARN", "claude-refusal-spike") and "unreadable" in detail, (level, detail)
    evs = [call(i) for i in range(12)]
    for e in evs:
        del e["payload"]["failure_class"]
    write_events(tmp_path, evs)
    level, _k, detail, _a, meta = mod.check_claude_refusal_rate(str(tmp_path))
    assert level == "WARN" and "failure_class" in detail and meta["failure_class_present"] == 0, (level, detail)


def test_unparseable_lines_are_reported(tmp_path):
    mod = load_self_audit()
    write_events(tmp_path, [call(i) for i in range(12)], raw_lines=['{"type":"provider_call/completed" not json'])
    _l, _k, _d, _a, meta = mod.check_claude_refusal_rate(str(tmp_path))
    assert meta["unparseable_lines"] == 1, meta


if __name__ == "__main__":
    import sys
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            d = Path(tempfile.mkdtemp(prefix="appleworm-refusal-"))
            try:
                fn(d)
                print("PASS", name)
            except Exception as e:  # noqa: BLE001
                failed += 1
                print("FAIL", name, repr(e))
    sys.exit(1 if failed else 0)
