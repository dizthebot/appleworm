package variantdiff

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
)

// Bounded parallel disassembly prefetch.
//
// The pipeline's disassembly stages (equal-size refinement, removed-function data-start / masked-body /
// renamed-callee filters, lead refinement) each loop serially and spend about two ipsw processes per
// function (dsc disass + dyld a2s). Rather than touch stage logic or ordering, each stage is first run in
// PLAN mode: the stage itself is called with a recording disassembler, which captures exactly which
// (cache, function) pairs it asks for. A bounded worker pool then warms the on-disk memo for those pairs, and
// the real serial stage runs unchanged and finds them cached. The prefetch is purely a performance hint: the
// real stage always makes its own decisions, so results are identical for any worker count.

// disasmWorkersEnv is the single knob for prefetch parallelism. 1 disables prefetch entirely (today's serial
// behaviour); the default is deliberately modest because the host also runs the live hunter and Tart VMs.
const (
	disasmWorkersEnv     = "AVHS_VARIANTDIFF_DISASM_WORKERS"
	defaultDisasmWorkers = 4
	maxDisasmWorkers     = 16
)

// errDisasmPlanOnly is returned to a stage running in plan mode so it moves on without real work.
var errDisasmPlanOnly = errors.New("variantdiff: disassembly plan pass")

// ipswDisasmWorkers is the only reader of disasmWorkersEnv.
func ipswDisasmWorkers() int {
	raw := strings.TrimSpace(os.Getenv(disasmWorkersEnv))
	if raw == "" {
		return defaultDisasmWorkers
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return defaultDisasmWorkers
	}
	if n > maxDisasmWorkers {
		return maxDisasmWorkers
	}
	return n
}

type disasmCtxKey int

const (
	disasmStoreKey disasmCtxKey = iota
	disasmLaneKey
	disasmSidecarCheckedKey
)

type prefetchedDisasm struct {
	text string
	err  error
}

// disasmPrefetchStore holds results that could not be persisted to the disk memo (errors, empty bodies, or
// every result when no work dir is set). Each entry is consumed once by the serial call that asked for it.
type disasmPrefetchStore struct {
	mu      sync.Mutex
	results map[string]prefetchedDisasm
}

func withIPSWDisasmPrefetch(ctx context.Context) context.Context {
	if ctx.Value(disasmStoreKey) != nil {
		return ctx
	}
	return context.WithValue(ctx, disasmStoreKey, &disasmPrefetchStore{results: map[string]prefetchedDisasm{}})
}

func disasmStoreFrom(ctx context.Context) *disasmPrefetchStore {
	s, _ := ctx.Value(disasmStoreKey).(*disasmPrefetchStore)
	return s
}

func disasmLaneFrom(ctx context.Context) chan struct{} {
	l, _ := ctx.Value(disasmLaneKey).(chan struct{})
	return l
}

func withoutDisasmLane(ctx context.Context) context.Context {
	if disasmLaneFrom(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, disasmLaneKey, (chan struct{})(nil))
}

func disasmPrefetchKey(cachePath string, fn IPSWFunctionFingerprint) string {
	return cachePath + "|" + strings.ToLower(strings.TrimSpace(fn.Address)) + "|" + fn.Symbol + "|" + fn.Image
}

func takePrefetchedDisasm(ctx context.Context, cachePath string, fn IPSWFunctionFingerprint) (string, error, bool) {
	s := disasmStoreFrom(ctx)
	if s == nil {
		return "", nil, false
	}
	key := disasmPrefetchKey(cachePath, fn)
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.results[key]
	if ok {
		delete(s.results, key)
	}
	return r.text, r.err, ok
}

// checkAddr2SymSidecar runs the empty-sidecar guard unless the prefetch already did it for this batch.
// Workers must not each run it: removing a zero-byte .a2s that a sibling worker's ipsw is still building
// would corrupt the cache build.
func checkAddr2SymSidecar(ctx context.Context, cachePath string) error {
	if ctx.Value(disasmSidecarCheckedKey) != nil {
		return nil
	}
	return removeEmptyAddr2SymSidecar(cachePath)
}

type disasmPrefetchItem struct {
	cachePath string
	fn        IPSWFunctionFingerprint
}

// prefetchIPSWDisassemblyPlan collects a stage's requests by running plan with a recorder, then warms them.
func prefetchIPSWDisassemblyPlan(ctx context.Context, toolPath string, input IPSWCrossVersionDiffInput, plan func(add func(cachePath string, fn IPSWFunctionFingerprint))) {
	workers := ipswDisasmWorkers()
	if workers <= 1 || disasmStoreFrom(ctx) == nil || ctx.Err() != nil {
		return
	}
	var items []disasmPrefetchItem
	plan(func(cachePath string, fn IPSWFunctionFingerprint) {
		items = append(items, disasmPrefetchItem{cachePath: cachePath, fn: fn})
	})
	prefetchIPSWDisassembly(ctx, toolPath, input, workers, items)
}

// prefetchIPSWDisassembly runs the items on a bounded pool and returns when all are done or ctx is cancelled.
func prefetchIPSWDisassembly(ctx context.Context, toolPath string, input IPSWCrossVersionDiffInput, workers int, items []disasmPrefetchItem) {
	store := disasmStoreFrom(ctx)
	if store == nil || workers <= 1 || len(items) == 0 {
		return
	}
	// Entries from an earlier stage's prefetch that were never consumed do not leak into this one.
	store.mu.Lock()
	store.results = map[string]prefetchedDisasm{}
	store.mu.Unlock()

	seen := make(map[string]bool, len(items))
	todo := make([]disasmPrefetchItem, 0, len(items))
	sidecars := map[string]bool{}
	for _, it := range items {
		key := disasmPrefetchKey(it.cachePath, it.fn)
		if seen[key] {
			continue
		}
		seen[key] = true
		if memo := ipswDisasmMemoPath(input.WorkDir, it.cachePath, it.fn); memo != "" {
			if data, err := os.ReadFile(memo); err == nil && len(data) > 0 {
				continue // already cached
			}
		}
		todo = append(todo, it)
		sidecars[it.cachePath] = true
	}
	if len(todo) == 0 {
		return
	}
	for cachePath := range sidecars {
		if err := removeEmptyAddr2SymSidecar(cachePath); err != nil {
			return // leave the error to the serial path, which reports it per function
		}
	}
	if workers > len(todo) {
		workers = len(todo)
	}
	workerCtx := context.WithValue(ctx, disasmLaneKey, make(chan struct{}, workers))
	workerCtx = context.WithValue(workerCtx, disasmSidecarCheckedKey, true)

	jobs := make(chan disasmPrefetchItem)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range jobs {
				if ctx.Err() != nil {
					continue // drain without work so the feeder can finish
				}
				memo := ipswDisasmMemoPath(input.WorkDir, it.cachePath, it.fn)
				text, persisted, err := disassembleIPSWFunctionFresh(workerCtx, toolPath, it.cachePath, it.fn, input, memo)
				if ctx.Err() != nil || persisted {
					continue // cancelled results are not trusted; persisted ones are served from disk
				}
				store.mu.Lock()
				store.results[disasmPrefetchKey(it.cachePath, it.fn)] = prefetchedDisasm{text: text, err: err}
				store.mu.Unlock()
			}
		}()
	}
feed:
	for _, it := range todo {
		select {
		case jobs <- it:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
}
