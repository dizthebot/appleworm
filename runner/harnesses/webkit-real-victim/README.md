# webkit-real-victim

Reusable harness for turning a WebKit-class browser lead into a Gate-0-shaped Safari/WebContent artifact.

The harness is intentionally small:

- `server.py` serves the payload and records `/mark` telemetry as JSONL.
- `run.sh` opens a dedicated Safari document, captures host/Safari/WebKit provenance, waits for a bounded run, and copies new Safari/WebKit crash reports.
- `poc.html` is a no-op payload scaffold with attempt markers.
- `control.html` is a benign page-load control.

Use this when a lead needs proof that attacker-controlled bytes crossed into a real browser victim. The local HTTP server is only the producer and telemetry sink. It is never the victim.

## Quick Start

```bash
./run.sh poc.html 18500 30
```

The output directory is `runs/<UTC timestamp>-<pid>/` unless `APPLEWORM_BROWSER_VICTIM_OUT` is set.

## Output Semantics

- `provenance.txt` records `sw_vers`, Safari version, WebKit bundle version, payload hash, URL, and run ID.
- `marks.jsonl` records payload-side lifecycle markers. A browser negative is void unless the positive control marker appears.
- `crashes/` contains Safari/WebKit `.ips` reports created after the run started.
- `classification.txt` reports one of:
  - `GATE0_BROWSER_VICTIM=HARNESS_MISS_NO_PAGE_EXECUTION` when this run has no positive-control script marker; no target verdict is valid.
  - `GATE0_BROWSER_VICTIM=CANDIDATE_DISTINCT_VICTIM` when a Safari/WebKit victim process crashed.
  - `GATE0_BROWSER_VICTIM=HOLD_NON_BROWSER_PROC` when only a non-browser process crashed.
  - `GATE0_BROWSER_VICTIM=NO_CRASH_OR_SIDE_EFFECT_YET` when no crash was collected.

## Contract

1. Serve attacker input over `127.0.0.1`; treat the server as producer/telemetry only.
2. Open the unique per-run URL through LaunchServices; the positive-control script marker proves Safari executed it.
3. Emit a run ID, attempt index, payload hash, and page-executed marker.
4. Start crash/log observation before navigation.
5. Count only `Safari`, `com.apple.WebKit.WebContent`, `com.apple.WebKit.GPU`, or `com.apple.WebKit.Networking` as browser-victim candidates.

If the crashing `procName` is the harness, server, `jsc`, or a custom lab process, the result is HOLD/self-boundary until the payload fires in a distinct Apple browser victim.
