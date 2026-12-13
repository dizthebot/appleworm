package variantdiff

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Work-unit progress for long diffs. variant-refresh.sh runs `appleworm-mem diff` under bounded-command.sh
// --idle-seconds (default 600) with the diff's own output as the progress file; fingerprinting up to 64
// images per side ran silently past that window on loaded hosts and every pair was killed (2026-10-20).
// Each completed ipsw command is a unit of real work and reports here, rate-limited, so the idle watchdog
// sees progress while a single hung ipsw still trips it. Library callers get no output unless
// SetProgressWriter is called (cmd/appleworm-mem diff points it at stderr).
var (
	progressMu     sync.Mutex
	progressWriter io.Writer
	progressEvery  time.Duration
	progressLast   time.Time
	progressCount  int
)

// SetProgressWriter routes progress lines to w at most once per every (0 = every command); nil disables.
func SetProgressWriter(w io.Writer, every time.Duration) {
	progressMu.Lock()
	defer progressMu.Unlock()
	progressWriter = w
	progressEvery = every
	progressLast = time.Time{}
	progressCount = 0
}

func reportIPSWProgress(args []string, elapsed time.Duration, err error) {
	progressMu.Lock()
	defer progressMu.Unlock()
	progressCount++
	if progressWriter == nil {
		return
	}
	now := time.Now()
	if !progressLast.IsZero() && now.Sub(progressLast) < progressEvery {
		return
	}
	progressLast = now
	status := "ok"
	if err != nil {
		status = "error"
	}
	fmt.Fprintf(progressWriter, "variantdiff progress: ipsw_commands=%d last=%q status=%s elapsed=%s\n",
		progressCount, ipswArgsSummary(args), status, elapsed.Round(time.Second))
}

// ipswArgsSummary keeps the subcommand and the image basename, e.g. "dyld macho WebKit".
func ipswArgsSummary(args []string) string {
	var parts []string
	for i, a := range args {
		if i < 2 {
			parts = append(parts, a)
		}
	}
	for i := len(args) - 1; i >= 2; i-- {
		if !strings.HasPrefix(args[i], "-") {
			parts = append(parts, filepath.Base(args[i]))
			break
		}
	}
	return strings.Join(parts, " ")
}

// reportIPSWSymbolCacheWarm emits one unthrottled line per symbol-cache warm-up attempt so a drain log
// shows whether warm-ups happen and how long ipsw takes to build the a2s cache.
func reportIPSWSymbolCacheWarm(cachePath string, elapsed time.Duration, err error) {
	progressMu.Lock()
	defer progressMu.Unlock()
	if progressWriter == nil {
		return
	}
	status, tail := "ok", ""
	if err != nil {
		status = "error"
		tail = fmt.Sprintf(" err=%q", tailString(err.Error(), 200))
	}
	fmt.Fprintf(progressWriter, "variantdiff symbol-cache warm: image=%s status=%s elapsed=%s%s\n",
		filepath.Base(filepath.Dir(cachePath)), status, elapsed.Round(time.Second), tail)
}
