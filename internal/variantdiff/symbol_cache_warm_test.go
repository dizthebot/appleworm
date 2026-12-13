package variantdiff

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Measured 2026-12-13: ipsw builds <dsc>.a2s lazily inside the first symbol-dependent command (46 s
// on the runtime host). The 30 s disassembly cap killed that build every time, so every later call
// repeated it and died too. The fake models that: the first symbol-dependent call per cache dir
// sleeps, then drops a marker; later calls return instantly.
func writeWarmFakeIPSW(t *testing.T, sleepSecs string) (tool, logPath, cachePath string) {
	t.Helper()
	dir := t.TempDir()
	tool = filepath.Join(dir, "ipsw")
	logPath = filepath.Join(dir, "calls.log")
	cachePath = filepath.Join(dir, "cache", "dyld_shared_cache_arm64e")
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$IPSW_CALL_LOG"
marker="$(dirname "$3")/.warm"
case "$*" in
  *"--vaddr"*) printf '{"sub_1000":[{"addr":4096,"op":"ret","disass":"ret"}]}\n'; exit 0 ;;
esac
if [ -n "$IPSW_PREFAIL_ONCE" ] && [ ! -f "$(dirname "$3")/.prefail" ]; then
  touch "$(dirname "$3")/.prefail"; echo "failed to find image: multiple images found" >&2; exit 1
fi
if [ ! -f "$marker" ]; then
  sleep "$IPSW_WARM_SLEEP"
  touch "$marker"
fi
if [ -n "$IPSW_WARM_FAIL" ]; then echo "boom" >&2; exit 1; fi
case "$*" in
  *"dyld a2s"*) printf 'Address location dylib=/x/WebKit\n0x1000: _fn + 0\n' ;;
  *) printf '{"_fn":[{"addr":4096,"op":"ret","disass":"ret"}]}\n' ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPSW_CALL_LOG", logPath)
	t.Setenv("IPSW_WARM_SLEEP", sleepSecs)
	t.Setenv("IPSW_WARM_FAIL", "")
	t.Setenv("IPSW_PREFAIL_ONCE", "")
	resetIPSWSymbolCacheWarmState()
	t.Cleanup(resetIPSWSymbolCacheWarmState)
	return tool, logPath, cachePath
}

func lowerWarmTimeout(t *testing.T, d time.Duration) {
	old := ipswSymbolCacheWarmTimeout
	ipswSymbolCacheWarmTimeout = d
	t.Cleanup(func() { ipswSymbolCacheWarmTimeout = old })
}

var warmSymbolFn = IPSWFunctionFingerprint{Image: "/x/WebKit", Symbol: "_fn"}
var warmInput = IPSWCrossVersionDiffInput{CommandTimeout: 300 * time.Millisecond}

func TestSymbolModeDisassemblyWarmsCacheUnderLongTimeout(t *testing.T) {
	tool, _, cache := writeWarmFakeIPSW(t, "1")
	lowerWarmTimeout(t, 5*time.Second)
	var buf bytes.Buffer
	SetProgressWriter(&buf, time.Hour)
	defer SetProgressWriter(nil, 0)

	if _, err := disassembleIPSWFunctionUncached(context.Background(), tool, cache, warmSymbolFn, warmInput); err != nil {
		t.Fatalf("first symbol-mode call must survive the cache build under the warm timeout: %v", err)
	}
	start := time.Now()
	if _, err := disassembleIPSWFunctionUncached(context.Background(), tool, cache, warmSymbolFn, warmInput); err != nil {
		t.Fatalf("second call must be served by the warm cache: %v", err)
	}
	if time.Since(start) > 250*time.Millisecond {
		t.Fatalf("second call should be fast, took %s", time.Since(start))
	}
	out := buf.String()
	if !strings.Contains(out, "variantdiff symbol-cache warm: image=cache status=ok elapsed=") {
		t.Fatalf("expected a symbol-cache warm progress line, got %q", out)
	}
	if strings.Count(out, "symbol-cache warm:") != 1 {
		t.Fatalf("exactly one warm line per cache, got %q", out)
	}
}

func TestFailedWarmUpIsAttemptedOnce(t *testing.T) {
	tool, logPath, cache := writeWarmFakeIPSW(t, "1")
	lowerWarmTimeout(t, 500*time.Millisecond) // < sleep: warm-up itself times out
	var buf bytes.Buffer
	SetProgressWriter(&buf, time.Hour)
	defer SetProgressWriter(nil, 0)

	if _, err := disassembleIPSWFunctionUncached(context.Background(), tool, cache, warmSymbolFn, warmInput); err == nil {
		t.Fatal("warm-up shorter than the build must fail")
	}
	start := time.Now()
	if _, err := disassembleIPSWFunctionUncached(context.Background(), tool, cache, warmSymbolFn, warmInput); err == nil {
		t.Fatal("cache still cold, second call must fail")
	}
	// Normal timeout is 300ms; a retried warm-up would run 500ms.
	if el := time.Since(start); el > 450*time.Millisecond {
		t.Fatalf("second call must use the normal timeout, took %s", el)
	}
	if got := strings.Count(buf.String(), "symbol-cache warm:"); got != 1 || !strings.Contains(buf.String(), "status=error") {
		t.Fatalf("one error warm line expected, got %q", buf.String())
	}
	_ = logPath
}

func TestSymbolCacheWarmIsSingleFlight(t *testing.T) {
	tool, logPath, cache := writeWarmFakeIPSW(t, "1")
	lowerWarmTimeout(t, 5*time.Second)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := disassembleIPSWFunctionUncached(context.Background(), tool, cache, warmSymbolFn, warmInput)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("both callers must succeed: %v", err)
		}
	}
	data, _ := os.ReadFile(logPath)
	if n := strings.Count(string(data), "\n"); n != 2 {
		t.Fatalf("one warm-up + one warm call expected, got %d calls: %q", n, data)
	}
}

func TestA2SVerifyWarmsCache(t *testing.T) {
	tool, _, cache := writeWarmFakeIPSW(t, "1")
	lowerWarmTimeout(t, 5*time.Second)
	fn := IPSWFunctionFingerprint{Image: "/x/WebKit", Symbol: "_fn", Address: "0x1000"}
	if err := verifyIPSWVaddrAttribution(context.Background(), tool, cache, fn, 300*time.Millisecond); err != nil {
		t.Fatalf("a2s verify must survive the cache build under the warm timeout: %v", err)
	}
}

func TestVaddrOnlyPathDoesNotWarm(t *testing.T) {
	tool, logPath, cache := writeWarmFakeIPSW(t, "1")
	lowerWarmTimeout(t, 5*time.Second)
	var buf bytes.Buffer
	SetProgressWriter(&buf, time.Hour)
	defer SetProgressWriter(nil, 0)
	// vaddr call itself is not symbol-dependent; a2s fails on the cold cache under the normal timeout
	// only if it does not warm, so use a synthetic name where no a2s mismatch path is reached.
	fn := IPSWFunctionFingerprint{Image: "/x/WebKit", Symbol: "sub_1000", Address: "0x1000"}
	start := time.Now()
	_, _ = disassembleIPSWFunctionUncached(context.Background(), tool, cache, fn, warmInput)
	_ = start
	data, _ := os.ReadFile(logPath)
	if !strings.Contains(string(data), "--vaddr 0x1000") {
		t.Fatalf("vaddr call must be unchanged, calls=%q", data)
	}
}

// A first call that fails faster than the normal timeout cannot have built the cache (e.g. an image
// resolution error ipsw reports before walking symbols). It must not consume the one warm-up, or every
// later call falls back into the 30s build-kill loop the warm-up exists to break.
func TestFastFailingFirstCallDoesNotConsumeWarmUp(t *testing.T) {
	tool, _, cache := writeWarmFakeIPSW(t, "1")
	t.Setenv("IPSW_PREFAIL_ONCE", "1")
	lowerWarmTimeout(t, 5*time.Second)
	if _, err := disassembleIPSWFunctionUncached(context.Background(), tool, cache, warmSymbolFn, warmInput); err == nil {
		t.Fatal("first call must fail fast (pre-build error)")
	}
	if _, err := disassembleIPSWFunctionUncached(context.Background(), tool, cache, warmSymbolFn, warmInput); err != nil {
		t.Fatalf("second call must still get the warm timeout and survive the build: %v", err)
	}
}
