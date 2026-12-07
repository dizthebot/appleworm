#!/usr/bin/env python3
"""Select stale, unmanaged APPLEWORM Tart runner PIDs from `ps` input."""

import argparse
import re
import shlex
import sys
from typing import Optional


def elapsed_seconds(value: str) -> Optional[int]:
    match = re.fullmatch(r"(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)", value)
    if not match:
        return None
    days, hours, minutes, seconds = (int(part or 0) for part in match.groups())
    return seconds + minutes * 60 + hours * 3600 + days * 86400


def tart_target(command: str, verb: str) -> str:
    try:
        tokens = shlex.split(command)
    except ValueError:
        return ""
    for index in range(len(tokens) - 1):
        if tokens[index].endswith("/tart") or tokens[index] == "tart":
            if tokens[index + 1] != verb:
                continue
            for token in tokens[index + 2 :]:
                if token.startswith("-"):
                    continue
                return token
    return ""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--protected", default="")
    parser.add_argument("--min-age-seconds", type=int, default=300)
    args = parser.parse_args()
    protected = set(args.protected.split())
    rows = []

    for line in sys.stdin:
        parts = line.strip().split(None, 3)
        if len(parts) != 4:
            continue
        pid, ppid, elapsed, command = parts
        age = elapsed_seconds(elapsed)
        if age is None or not pid.isdigit() or not ppid.isdigit():
            continue
        rows.append(
            {
                "pid": pid,
                "ppid": ppid,
                "stale": age >= args.min_age_seconds,
                "run_target": tart_target(command, "run"),
                "exec_target": tart_target(command, "exec"),
            }
        )

    rows_by_pid = {row["pid"]: row for row in rows}

    def orphan_tree_root(row):
        current = row
        seen = set()
        while current["pid"] not in seen:
            seen.add(current["pid"])
            if current["ppid"] == "1":
                return current
            parent = rows_by_pid.get(current["ppid"])
            if parent is None:
                return None
            current = parent
        return None

    stale_exec_roots = set()
    stale_exec_pids = set()
    for row in rows:
        target = row["exec_target"]
        if not target or (target not in protected and not target.startswith("appleworm-")):
            continue
        root = orphan_tree_root(row)
        if root is None or not root["stale"]:
            continue
        stale_exec_roots.add(root["pid"])
        stale_exec_pids.add(row["pid"])

    live_exec_targets = {
        row["exec_target"]
        for row in rows
        if row["exec_target"]
        and row["pid"] not in stale_exec_pids
        and (row["exec_target"] in protected or row["exec_target"].startswith("appleworm-"))
    }

    for row in rows:
        vm = row["run_target"]
        if row["pid"] in stale_exec_roots:
            print(row["pid"])
            continue
        if not row["stale"]:
            continue
        if row["ppid"] == "1" and vm.startswith("appleworm-vm-") and vm not in protected:
            print(row["pid"])
            continue
        if row["ppid"] == "1" and vm.startswith("macos-") and vm not in live_exec_targets:
            print(row["pid"])
            continue
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
