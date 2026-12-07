package variantdiff

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// Regression (2026-10-20, M2): every macOS pair diff spent more than 10 minutes fingerprinting up to 64
// images per side without writing a byte, so variant-refresh's bounded-command idle watchdog
// (--idle-seconds 600, progress file = the diff's own output) killed it rc=125 every time:
// 120 VARIANT_DIFF_NO_PROGRESS kills since 10-12. Completed ipsw commands are the work units; each
// one reports (rate-limited) so the watchdog sees progress while a truly hung ipsw still trips it.

func TestReportIPSWProgressRateLimitedAndCounted(t *testing.T) {
	var buf bytes.Buffer
	SetProgressWriter(&buf, time.Hour)
	defer SetProgressWriter(nil, 0)
	reportIPSWProgress([]string{"dyld", "macho", "/caches/dyld_shared_cache_arm64e", "/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit", "--json"}, 1500*time.Millisecond, nil)
	reportIPSWProgress([]string{"dyld", "symaddr", "/caches/x", "/usr/lib/libz.1.dylib"}, time.Second, nil)
	out := buf.String()
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("second report inside the interval must be suppressed, got %q", out)
	}
	for _, want := range []string{"ipsw_commands=1", "dyld macho WebKit", "status=ok"} {
		if !strings.Contains(out, want) {
			t.Fatalf("progress line %q missing %q", out, want)
		}
	}
	progressMu.Lock()
	progressLast = time.Time{}
	progressMu.Unlock()
	reportIPSWProgress([]string{"dyld", "symaddr", "/caches/x", "/usr/lib/libz.1.dylib"}, time.Second, context.DeadlineExceeded)
	if !strings.Contains(buf.String(), "ipsw_commands=3") || !strings.Contains(buf.String(), "status=error") {
		t.Fatalf("suppressed commands must still be counted and errors reported: %q", buf.String())
	}
}

func TestReportIPSWProgressWithoutWriterIsSilent(t *testing.T) {
	SetProgressWriter(nil, 0)
	reportIPSWProgress([]string{"dyld", "macho"}, time.Second, nil) // must not panic
}

func TestRunIPSWCommandReportsProgress(t *testing.T) {
	var buf bytes.Buffer
	SetProgressWriter(&buf, 0)
	defer SetProgressWriter(nil, 0)
	if _, err := runIPSWCommandInDir(context.Background(), 30*time.Second, "", "/usr/bin/true", "dyld", "info", "/caches/x"); err != nil {
		t.Fatalf("runIPSWCommandInDir: %v", err)
	}
	if !strings.Contains(buf.String(), "variantdiff progress:") {
		t.Fatalf("a completed ipsw command must report progress, got %q", buf.String())
	}
}
