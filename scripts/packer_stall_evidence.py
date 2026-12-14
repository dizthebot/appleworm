#!/usr/bin/env python3
"""Classify a stalled SIP-on Packer build from its PACKER_LOG file.

Usage: packer_stall_evidence.py <packer-log>   (prints ONE JSON object, always exits 0)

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
DESKTOP_MARKER anywhere in the log), at least 2 frames were OCR'd after the last click, and the last
screen was delivered at least twice with an identical text set. Everything else is a vnc-stall.
"""
import datetime
import json
import re
import sys

# The template's own desktop boundary: `<wait60s><wait 'Finder'>` in scripts/tart-sipon-ipsw.pkr.hcl.
# scripts/test-tart-sipon-ipsw-packer.sh asserts the template still waits for this text.
DESKTOP_MARKER = "Finder"
BATCH_GAP_SEC = 2
MIN_FRAMES_FOR_DRIFT = 2
MIN_REPEATS_FOR_DRIFT = 2
MAX_SCREEN_TEXTS = 40
MAX_TEXT_LEN = 200

LINE_RE = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \S+ plugin: (.*)$")
CLICK_RE = re.compile(r"Clicking at '(.*)'s center \(")
OBSERVED_RE = re.compile(r"Observed '(.*)' with confidence ")


def _ts(text):
    return datetime.datetime.strptime(text, "%Y/%m/%d %H:%M:%S").timestamp()


def analyze(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().splitlines()
    last_click = None
    batches = []  # batches since the last click: list of [texts]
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
            batches = []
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
    last_set = set(batches[-1]) if batches else None
    repeats = sum(1 for b in batches if set(b) == last_set) if batches else 0
    phase = "desktop" if saw_desktop else "setup-assistant"
    drift = (
        phase == "setup-assistant"
        and len(batches) >= MIN_FRAMES_FOR_DRIFT
        and repeats >= MIN_REPEATS_FOR_DRIFT
    )
    return {
        "kind": "setup-screen-drift" if drift else "vnc-stall",
        "phase": phase,
        "last_click": last_click,
        "frames_after_last_click": len(batches),
        "last_screen_repeats": repeats,
        "last_screen": last_texts,
    }


def main(argv):
    if len(argv) != 2:
        out = {"kind": "vnc-stall", "error": "usage: packer_stall_evidence.py <packer-log>"}
    else:
        try:
            out = analyze(argv[1])
        except Exception as exc:  # unreadable/odd log must never break the caller
            out = {"kind": "vnc-stall", "error": f"{type(exc).__name__}: {exc}"[:300]}
    print(json.dumps(out, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
