# webkit-race-probe

A reusable, parametric harness for provoking same-process multi-thread races in WebKit's graphics/layout paths. It pairs a main-thread DOM/Canvas layout loop with one or more Workers running `OffscreenCanvas` path/canvas operations on a shared underlying graphics object.

This harness is intentionally generic: you point it at a target function (e.g., `isPointInStroke`, `stroke`, `fill`, `drawImage`) and it creates scheduling pressure until the process crashes or a timeout is reached. Use it for source-hunt leads where source analysis suggests two attacker-reachable functions touch the same mutable object from different threads.

## Quick start

```bash
# 1. Serve the harness
python3 -m http.server 18080 --bind 127.0.0.1 --directory .

# 2. Run in a WebKit ASan MiniBrowser
open -n /path/to/WebKit/WebKitBuild/Release/MiniBrowser.app \
    --args --url http://127.0.0.1:18080/race.html
```

To keep the race loop running when the window is not frontmost:

```bash
defaults write org.webkit.MiniBrowser PageVisibilityBasedProcessSuppressionEnabled -bool false
defaults write org.webkit.MiniBrowser HiddenPageDOMTimerThrottlingEnabled -bool false
```

## Parameters (URL query string)

All parameters are optional.

| Param | Default | Description |
|---|---|---|
| `target` | `isPointInStroke` | Worker target: `isPointInStroke`, `stroke`, `fill`, `drawImage`, `getImageData` |
| `workers` | `4` | Number of concurrent Workers |
| `pathPoints` | `1000` | Number of points in the racing Path2D |
| `mainBurstMs` | `16` | Milliseconds per main-thread layout burst |
| `workerChunk` | `1000` | Operations per worker inner loop before posting status |
| `svg` | `true` | Whether to add an SVG element whose layout is forced |
| `timeout` | `0` | Stop after N seconds (0 = run forever) |

Example:

```
http://127.0.0.1:18080/race.html?target=stroke&workers=8&pathPoints=2000
```

## Expected artifacts

- High CPU usage from the WebContent process.
- WebContent crash in `~/Library/Logs/DiagnosticReports/com.apple.WebKit.WebContent*.ips`.
- In an ASan build: `log show` messages from `libclang_rt.asan_osx_dynamic.dylib` showing double-free, heap-use-after-free, or data race.

## Interpreting results

A crash alone is not a finding. Use the stack and root-cause analysis to decide whether the crash reflects a real shared-state race:

- Do both the main thread and a worker thread appear in related stacks?
- Is the faulting object a shared `CGContext`, `CGPath`, `ImageBuffer`, or `IOSurface`?
- Can you reproduce it in stock Safari default runtime?

See `skills/webkit-source-hunt/SKILL.md` for the full source-hunt workflow.

## Customizing the race target

Edit `race.html` and add a new function in the `workerTarget` dispatcher and the matching main-thread path. Keep the pattern:

1. Main thread forces layout/paint on the object.
2. Worker(s) mutate/query the object through `OffscreenCanvas` or a shared buffer.
3. Both paths are attacker-reachable without a contrived scheduler.
