#!/usr/bin/env python3
"""Verify the APPLEWORM hunt log and its derived read-models.

Checks:
- seq strictly increasing with no gaps
- every poc/completed has a preceding poc/started with matching run_id
- every verdict/recorded has a matching artifact/recorded with matching artifact_id
- derived files exist and point back to data/hunt_events.jsonl
- projected files are reproducible by re-running the projection helper

Exit 0 on pass, 1 on failure.
"""

import json
import os
import subprocess
import sys


def script_dir():
    return os.path.dirname(os.path.abspath(__file__))


def root_dir():
    return os.environ.get("APPLEWORM_ROOT") or os.path.abspath(os.path.join(script_dir(), ".."))


def data_path(name):
    return os.path.join(root_dir(), "data", name)


def read_events(log_path):
    events = []
    if not os.path.exists(log_path):
        return events
    with open(log_path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f"line {i} is not valid JSON: {e}")
            events.append(ev)
    return events


def verify_seq(events):
    findings = []
    for i, ev in enumerate(events):
        seq = ev.get("seq")
        if not isinstance(seq, int):
            findings.append(f"event {i + 1}: seq is not an integer")
            continue
        if i == 0:
            if seq != 1:
                findings.append(f"first seq is {seq}, expected 1")
            continue
        prev = events[i - 1].get("seq")
        if seq != prev + 1:
            findings.append(f"seq gap at event {i + 1}: {prev} -> {seq}")
    return findings


def verify_poc_lifecycle(events):
    findings = []
    started = set()
    for ev in events:
        t = ev.get("type")
        p = ev.get("payload", {})
        rid = p.get("run_id")
        if t == "poc/started" and rid:
            started.add(rid)
        elif t == "poc/completed":
            if not rid:
                findings.append(f"poc/completed seq {ev.get('seq')} missing run_id")
            elif rid not in started:
                findings.append(f"poc/completed seq {ev.get('seq')} run_id {rid!r} has no poc/started")
    return findings


def verify_verdict_artifacts(events):
    findings = []
    artifacts = set()
    for ev in events:
        t = ev.get("type")
        p = ev.get("payload", {})
        if t == "artifact/recorded":
            aid = p.get("artifact_id")
            if aid:
                artifacts.add(aid)
    for ev in events:
        t = ev.get("type")
        p = ev.get("payload", {})
        if t == "verdict/recorded":
            aid = p.get("artifact_id")
            if aid and aid not in artifacts:
                findings.append(f"verdict/recorded seq {ev.get('seq')} artifact_id {aid!r} not found")
    return findings


def verify_derived_headers(path, label):
    findings = []
    if not os.path.exists(path):
        findings.append(f"{label}: {path} does not exist")
        return findings
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except Exception as e:
        findings.append(f"{label}: cannot parse {path}: {e}")
        return findings
    if doc.get("_projected_from") != "data/hunt_events.jsonl":
        findings.append(f"{label}: _projected_from missing or wrong in {path}")
    if not doc.get("_projected_at"):
        findings.append(f"{label}: _projected_at missing in {path}")
    return findings


def verify_reproducible(log_path, name):
    findings = []
    target = data_path({"self_audit_state": "self_audit_state.json",
                        "submitted_surfaces": "submitted_surfaces.json",
                        "focus": "focus.json",
                        "primitive_graph": "primitive_graph.json"}[name])
    if not os.path.exists(target):
        findings.append(f"{name}: cannot re-project missing {target}")
        return findings
    with open(target, "rb") as f:
        before = f.read()
    mem = os.environ.get("APPLEWORM_MEM_BIN") or os.path.join(root_dir(), "bin", "appleworm-mem")
    try:
        subprocess.run(
            [mem, "hunt-log", "append", "--log", log_path, "--type", "noop", "--payload", "{}", "--project", name],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as e:
        findings.append(f"{name}: re-projection failed: {e.stderr.decode('utf-8', errors='replace')}")
        return findings
    with open(target, "rb") as f:
        after = f.read()
    # The _projected_at timestamp will differ, so ignore it for byte comparison.
    before_doc = json.loads(before)
    after_doc = json.loads(after)
    before_doc.pop("_projected_at", None)
    after_doc.pop("_projected_at", None)
    if before_doc != after_doc:
        findings.append(f"{name}: re-projection changed content beyond _projected_at")
    return findings


def main():
    log_path = os.environ.get("APPLEWORM_HUNT_LOG") or data_path("hunt_events.jsonl")
    findings = []

    try:
        events = read_events(log_path)
    except ValueError as e:
        print(f"FAIL: {e}")
        return 1

    findings.extend(verify_seq(events))
    findings.extend(verify_poc_lifecycle(events))
    findings.extend(verify_verdict_artifacts(events))

    for label, name in [
        ("self_audit_state", "self_audit_state.json"),
        ("submitted_surfaces", "submitted_surfaces.json"),
        ("focus", "focus.json"),
    ]:
        path = data_path(name)
        findings.extend(verify_derived_headers(path, label))
        if os.path.exists(path):
            findings.extend(verify_reproducible(log_path, label))

    optional_path = data_path("primitive_graph.json")
    if os.path.exists(optional_path):
        findings.extend(verify_derived_headers(optional_path, "primitive_graph"))
        findings.extend(verify_reproducible(log_path, "primitive_graph"))

    if findings:
        print("FAIL: hunt log verification found issues:")
        for f in findings:
            print(f"  - {f}")
        return 1

    print(f"PASS: {len(events)} events, derived read-models consistent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
