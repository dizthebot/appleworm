# WebCodecs H.264 decoder harness

Reusable harness to test whether a given H.264 MP4 reaches `com.apple.WebKit.GPU`
and/or `VTDecoderXPCService` through WebKit WebContent via the WebCodecs API.

## Files

- `demux.py` — extract H.264 from MP4 to WebCodecs manifest + avcC config.
- `probe.html` — runs `VideoDecoder` in a WKWebView and reports decoded frames / errors.
- `WKProbeLoader` — minimal WKWebView host that forwards `window.webkit.messageHandlers.appleworm` to stdout.
- `observe_media.sh` — watches for WebKit.GPU and VTDecoderXPCService processes, distinguishing baseline (already-running) PIDs from newly spawned ones.
- `run.sh` — one-shot runner: demux + serve + observe + load probe.

## Usage

```bash
./run.sh /path/to/video.mp4 [port] [hw-mode]
```

`hw-mode` is passed to `VideoDecoder` as `hardwareAcceleration` (default: `prefer-software`).

## Output semantics

- `CONFIG_SUPPORTED=true` — WebCodecs accepts the stream.
- `COMPLETE:WEBCODECS_FRAMES=N:ERRORS=0` — decoded N frames successfully.
- `GPU_PROCESS_NEW` — a new `com.apple.WebKit.GPU` process was spawned by the probe.
- `VT_PROCESS_NEW` — a new `VTDecoderXPCService` process was spawned by the probe.
- `*_PROCESS_BASELINE` — the process was already running before the probe started.

## Findings so far (macOS 26.x, WebKit bundled)

- Progressive Baseline H.264 decodes via WebKit.GPU; `VTDecoderXPCService` is **not** spawned.
- PAFF (interlaced) H.264 also decodes successfully via WebKit.GPU with no `VTDecoderXPCService`.
- High 4:4:4 Predictive is rejected at `isConfigSupported` (`CONFIG_SUPPORTED=false`).
- Both `prefer-software` and `prefer-hardware` decode inside WebKit.GPU; no new VTDecoderXPCService appears.

=> The WebCodecs path does **not** currently reach `VTDecoderXPCService` for these inputs.
