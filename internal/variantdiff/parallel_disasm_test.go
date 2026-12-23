package variantdiff

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const parallelTestImage = "/usr/lib/libparallel.dylib"

// writeParallelFakeIPSW writes a fake ipsw whose every call sleeps for the delay. Addresses ending in 0
// disassemble to data-only bodies, addresses ending in 7 fail, everything else is code. It returns the tool,
// the call log, and a regular file standing in for the dyld cache.
func writeParallelFakeIPSW(t *testing.T, delay string) (tool, logPath, cache string) {
	t.Helper()
	dir := t.TempDir()
	tool = filepath.Join(dir, "ipsw")
	logPath = filepath.Join(dir, "calls.log")
	cache = filepath.Join(dir, "dyld_shared_cache_arm64e")
	if err := os.WriteFile(cache, []byte("cache"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$IPSW_CALL_LOG"
sleep ` + delay + `
for a; do last=$a; done
case "$*" in
  *"dyld a2s"*)
    printf 'Address location dylib=` + parallelTestImage + ` section=__TEXT.__text\n'
    printf '%s: _f%s\n' "$last" "${last#0x}"
    ;;
  *"dsc disass"*)
    case "$last" in
      *7) printf 'boom\n' >&2; exit 1 ;;
      *0) op='udf'; txt='00 00 00 00 udf #0x0' ;;
      *) op='ret'; txt='c0 03 5f d6 ret' ;;
    esac
    printf '{"s":[{"addr":%d,"op":"%s","disass":"%s"}]}\n' "$last" "$op" "$txt"
    ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPSW_CALL_LOG", logPath)
	return tool, logPath, cache
}

func parallelTestFunctions(n int) []IPSWFunctionFingerprint {
	fns := make([]IPSWFunctionFingerprint, 0, n)
	for i := 0; i < n; i++ {
		addr := fmt.Sprintf("0x%x", 0x1000+i*0x10+i%10)
		fns = append(fns, IPSWFunctionFingerprint{
			Image: parallelTestImage, Symbol: "_f" + strings.TrimPrefix(addr, "0x"), Address: addr,
			Size: 64, FingerprintSource: "function-start-size",
		})
	}
	return fns
}

// runDataStartsStage mirrors the pipeline wiring: plan, prefetch, then the unchanged serial stage.
func runDataStartsStage(ctx context.Context, tool, cache, workDir string, oldFns []IPSWFunctionFingerprint) []IPSWFunctionFingerprint {
	input := IPSWCrossVersionDiffInput{WorkDir: workDir, CommandTimeout: 20 * time.Second}
	newFns := []IPSWFunctionFingerprint{{Image: parallelTestImage, Symbol: "_unrelated", Address: "0x9000", Size: 8, FingerprintSource: "symbol-size"}}
	ctx = withIPSWDisasmPrefetch(ctx)
	prefetchIPSWDisassemblyPlan(ctx, tool, input, func(add func(string, IPSWFunctionFingerprint)) {
		filterRemovedFunctionDataStarts(oldFns, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
			add(cache, fn)
			return "", errDisasmPlanOnly
		})
	})
	return filterRemovedFunctionDataStarts(oldFns, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
		return disassembleIPSWFunction(ctx, tool, cache, fn, input)
	})
}

func countCalls(t *testing.T, logPath, needle string) int {
	t.Helper()
	data, _ := os.ReadFile(logPath)
	return strings.Count(string(data), needle)
}

func TestParallelDisasmWorkersEnv(t *testing.T) {
	orig := hostLoad1
	defer func() { hostLoad1 = orig }()
	hostLoad1 = func() float64 { return 0 } // idle host: configured count stands regardless of real load
	for raw, want := range map[string]int{"": defaultDisasmWorkers, "1": 1, "6": 6, "0": defaultDisasmWorkers, "-3": defaultDisasmWorkers, "x": defaultDisasmWorkers, "999": maxDisasmWorkers} {
		t.Setenv(disasmWorkersEnv, raw)
		if got := ipswDisasmWorkers(); got != want {
			t.Fatalf("%q: workers=%d want %d", raw, got, want)
		}
	}
}

func TestParallelDisasmWorkersLoadAwareBackoff(t *testing.T) {
	orig := hostLoad1
	defer func() { hostLoad1 = orig }()
	t.Setenv(disasmWorkersEnv, "8")
	t.Setenv(disasmLoadCeilingEnv, "12")

	hostLoad1 = func() float64 { return 25 } // busy -> collapse to serial
	if got := ipswDisasmWorkers(); got != 1 {
		t.Fatalf("under high load want 1, got %d", got)
	}
	hostLoad1 = func() float64 { return 3 } // idle -> configured count
	if got := ipswDisasmWorkers(); got != 8 {
		t.Fatalf("under low load want 8, got %d", got)
	}
	hostLoad1 = func() float64 { return -1 } // unreadable -> fail-open to configured
	if got := ipswDisasmWorkers(); got != 8 {
		t.Fatalf("fail-open want 8, got %d", got)
	}
	t.Setenv(disasmWorkersEnv, "1")
	hostLoad1 = func() float64 { return 99 }
	if got := ipswDisasmWorkers(); got != 1 {
		t.Fatalf("configured 1 under load want 1, got %d", got)
	}
}

func TestParallelDisasmMatchesSerialAndIsFaster(t *testing.T) {
	fns := parallelTestFunctions(16)
	run := func(workers string) ([]IPSWFunctionFingerprint, time.Duration, int, int) {
		t.Setenv(disasmWorkersEnv, workers)
		tool, logPath, cache := writeParallelFakeIPSW(t, "0.1")
		workDir := t.TempDir()
		start := time.Now()
		out := runDataStartsStage(context.Background(), tool, cache, workDir, fns)
		elapsed := time.Since(start)
		return out, elapsed, countCalls(t, logPath, "dsc disass"), countCalls(t, logPath, "dyld a2s")
	}
	serial, serialTime, serialDisass, serialA2S := run("1")
	parallel, parallelTime, parDisass, parA2S := run("4")
	if !reflect.DeepEqual(serial, parallel) {
		t.Fatalf("workers=4 output differs from workers=1:\nserial=%+v\nparallel=%+v", serial, parallel)
	}
	if len(serial) == 0 || len(serial) == len(fns) {
		t.Fatalf("fixture must exercise data-only drops and failures, kept %d of %d", len(serial), len(fns))
	}
	if serialDisass != parDisass || serialA2S != parA2S {
		t.Fatalf("parallel prefetch must not repeat or skip calls: serial disass/a2s=%d/%d parallel=%d/%d", serialDisass, serialA2S, parDisass, parA2S)
	}
	t.Logf("serial=%s parallel=%s calls disass/a2s=%d/%d", serialTime, parallelTime, parDisass, parA2S)
	if parallelTime > serialTime*6/10 {
		t.Fatalf("workers=4 not measurably faster: serial=%s parallel=%s", serialTime, parallelTime)
	}
}

func TestParallelDisasmWithoutWorkDirStillMatchesSerial(t *testing.T) {
	fns := parallelTestFunctions(10)
	run := func(workers string) []IPSWFunctionFingerprint {
		t.Setenv(disasmWorkersEnv, workers)
		tool, logPath, cache := writeParallelFakeIPSW(t, "0.01")
		out := runDataStartsStage(context.Background(), tool, cache, "", fns)
		if got := countCalls(t, logPath, "dsc disass"); got != len(fns) {
			t.Fatalf("workers=%s: %d disass calls for %d functions", workers, got, len(fns))
		}
		return out
	}
	if serial, parallel := run("1"), run("4"); !reflect.DeepEqual(serial, parallel) {
		t.Fatalf("no-memo results differ: %+v vs %+v", serial, parallel)
	}
}

func TestParallelDisasmCancellationStopsWorkers(t *testing.T) {
	t.Setenv(disasmWorkersEnv, "4")
	tool, logPath, cache := writeParallelFakeIPSW(t, "2")
	fns := parallelTestFunctions(40)
	ctx, cancel := context.WithCancel(context.Background())
	var finished atomic.Bool
	go func() {
		time.Sleep(400 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	input := IPSWCrossVersionDiffInput{WorkDir: t.TempDir(), CommandTimeout: 30 * time.Second}
	items := make([]disasmPrefetchItem, 0, len(fns))
	for _, fn := range fns {
		items = append(items, disasmPrefetchItem{cachePath: cache, fn: fn})
	}
	prefetchIPSWDisassembly(withIPSWDisasmPrefetch(ctx), tool, input, 4, items)
	finished.Store(true)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("prefetch did not stop promptly after cancel: %s", elapsed)
	}
	if started := countCalls(t, logPath, "dsc disass"); started > 8 {
		t.Fatalf("workers kept launching after cancel: %d disass calls started", started)
	}
}
