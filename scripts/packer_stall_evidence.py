#!/usr/bin/env python3
"""Classify a stalled SIP-on Packer build from its PACKER_LOG file.

Usage: packer_stall_evidence.py [--stuck-seconds N] <packer-log>   (prints ONE JSON object)

Without --stuck-seconds it always exits 0. With it, it is the live stall probe for
scripts/bounded-command.sh --stall-probe: exit 0 only when the build shows the drift signature, or is stuck on a pre-click Setup Assistant
screen, and that screen has been re-observed for >= N seconds (now - stuck_since_unix); every other case, including
an unreadable log or a bad N, exits 1 so the probe can never kill a healthy build.

Why: the tart Packer plugin has no timeout on `<wait>`/`<click>`. When Setup Assistant shows a screen
the template does not expect, the plugin waits forever, the VZ VNC server stops sending frames for the
static screen, and the log only gains framebuffer-timeout noise. scripts/packer-stall-guard.sh kills
the build after the noise-only window; this script reads the log right after that kill and tells a
template drift (needs a template edit) apart from a host-side VNC stall (retry).

Output fields: kind ("setup-screen-drift"|"vnc-stall"), phase ("setup-assistant"|"desktop"),
last_click (pattern or null), frames_after_last_click, last_screen_repeats, last_screen
(texts of the last OCR frame, order kept, de-duplicated, max 40, each max 200 chars).

One OCR frame = a batch of consecutive `Observed` lines <=2s apart; a click line or a >2s gap starts a new
batch. kind == setup-screen-drift iff the Setup Assistant is still showing (no OCR text equal to
DESKTOP_MARKER anywhere in the log), at least one boot step click succeeded, at least 2 frames were OCR'd after the last click, and the last
screen was delivered at least twice. Two frames show the same screen when their texts, minus the
menu-bar clock (OCR'd in every frame and ticking every minute, e.g. 'ABC \u2022 Sun 13 Dec 20:41'),
overlap with Jaccard >= SAME_SCREEN_MIN_JACCARD (tolerates a one-off OCR noise token). Everything
else is a vnc-stall.
"""
import datetime
import json
import os
import re
import sys
import time

# The template's own desktop boundary: `<wait60s><wait 'Finder'>` in scripts/tart-sipon-ipsw.pkr.hcl.
# scripts/test-tart-sipon-ipsw-packer.sh asserts the template still waits for this text.
DESKTOP_MARKER = "Finder"
BATCH_GAP_SEC = 2
MIN_FRAMES_FOR_DRIFT = 2
MIN_REPEATS_FOR_DRIFT = 2
MAX_SCREEN_TEXTS = 40
MAX_TEXT_LEN = 200
# A clock time anywhere in an OCR text marks the volatile menu-bar clock; ignored when comparing frames.
CLOCK_RE = re.compile(r"\b\d{1,2}:\d{2}\b")
SAME_SCREEN_MIN_JACCARD = 0.8

LINE_RE = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \S+ plugin: (.*)$")
CLICK_RE = re.compile(r"Clicking at '(.*)'s center \(")
OBSERVED_RE = re.compile(r"Observed '(.*)' with confidence ")


def _ts(text):
    return datetime.datetime.strptime(text, "%Y/%m/%d %H:%M:%S").timestamp()


def _screen_key(texts):
    return {t for t in texts if not CLOCK_RE.search(t)}


def _same_screen(a, b):
    if not a or not b:
        return False
    return len(a & b) / len(a | b) >= SAME_SCREEN_MIN_JACCARD


def analyze(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    last_click = None
    last_click_ts = None
    batches = []  # batches since the last click: list of [texts]
    batch_starts = []
    current = None
    prev_obs_ts = None
    saw_desktop = False
    for raw in lines:
        m = LINE_RE.match(raw)
        if not m:
            continue
        body = m.group(2)
        c = CLICK_RE.search(body)
        if c:
            last_click = c.group(1)
            try:
                last_click_ts = _ts(m.group(1))
            except ValueError:
                last_click_ts = None
            batches = []
            batch_starts = []
            current = None
            prev_obs_ts = None
            continue
        o = OBSERVED_RE.search(body)
        if not o:
            continue
        try:
            ts = _ts(m.group(1))
        except ValueError:
            continue
        text = o.group(1)
        if text == DESKTOP_MARKER:
            saw_desktop = True
        if current is None or prev_obs_ts is None or ts - prev_obs_ts > BATCH_GAP_SEC:
            current = []
            batches.append(current)
            batch_starts.append(ts)
        current.append(text)
        prev_obs_ts = ts
    last_texts = []
    if batches:
        seen = set()
        for t in batches[-1]:
            if t not in seen:
                seen.add(t)
                last_texts.append(t[:MAX_TEXT_LEN])
        last_texts = last_texts[:MAX_SCREEN_TEXTS]
    last_key = _screen_key(batches[-1]) if batches else set()
    repeats = sum(1 for b in batches if _same_screen(_screen_key(b), last_key))
    stuck_since = None
    if batches:
        i = len(batches) - 1
        while i > 0 and _same_screen(_screen_key(batches[i - 1]), last_key):
            i -= 1
        stuck_since = batch_starts[i]
    phase = "desktop" if saw_desktop else "setup-assistant"
    # Drift needs a successful click first: the OCR flow worked, then met a screen the template does not
    # expect. A stall before any click is the keyboard-driven Language step typing too early (timing;
    # a retry succeeds), not a template drift.
    drift = (
        phase == "setup-assistant"
        and last_click is not None
        and len(batches) >= MIN_FRAMES_FOR_DRIFT
        and repeats >= MIN_REPEATS_FOR_DRIFT
    )
    return {
        "kind": "setup-screen-drift" if drift else "vnc-stall",
        "phase": phase,
        "last_click": last_click,
        "last_click_unix": last_click_ts,
        "stuck_since_unix": stuck_since,
        "frames_after_last_click": len(batches),
        "last_screen_repeats": repeats,
        "last_screen": last_texts,
    }


def main(argv):
    args = argv[1:]
    probe = bool(args) and args[0] == "--stuck-seconds"
    stuck_seconds = None
    if probe:
        try:
            stuck_seconds = float(args[1]) if len(args) > 1 else None
        except ValueError:
            stuck_seconds = None
        args = args[2:]
    if len(args) != 1:
        out = {"kind": "vnc-stall", "error": "usage: packer_stall_evidence.py [--stuck-seconds N] <packer-log>"}
    else:
        try:
            out = analyze(args[0])
        except Exception as exc:  # unreadable/odd log must never break the caller
            out = {"kind": "vnc-stall", "error": f"{type(exc).__name__}: {exc}"[:300]}
    rc = 0
    if probe:
        now = float(os.environ.get("APPLEWORM_STALL_PROBE_NOW") or time.time())
        since = out.get("stuck_since_unix")
        window = (stuck_seconds is not None and stuck_seconds > 0
                  and since is not None and now - float(since) >= stuck_seconds)
        drift_stuck = out.get("kind") == "setup-screen-drift"
        # A pre-click stall (keyboard-driven Language step typed too early) is a retryable timing fault,
        # but the plugin's <wait> never times out, so without this the build holds the VM slot until its
        # deadline. Kill it once the same Setup Assistant screen has been re-observed for the window; the
        # kind stays vnc-stall so the stage script still writes the retryable blocker.
        pre_click_stuck = (out.get("phase") == "setup-assistant" and out.get("last_click") is None
                           and int(out.get("last_screen_repeats") or 0) >= MIN_REPEATS_FOR_DRIFT)
        stuck = window and (drift_stuck or pre_click_stuck)
        if stuck:
            out["stuck_reason"] = "drift" if drift_stuck else "pre-click-stall"
        out["stuck_for_seconds"] = int(now - float(since)) if since is not None else None
        rc = 0 if stuck else 1
    print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
