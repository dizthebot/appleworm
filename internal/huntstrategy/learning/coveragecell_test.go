package learning

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func resetCurrentBuildCache() {
	buildOnce = sync.Once{}
	buildVal = ""
}

func TestCurrentBuildTimesOutHungSwVers(t *testing.T) {
	resetCurrentBuildCache()
	t.Cleanup(resetCurrentBuildCache)

	dir := t.TempDir()
	script := filepath.Join(dir, "sw_vers")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 6\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	start := time.Now()
	got := CurrentBuild()
	elapsed := time.Since(start)

	if got != fallbackBuild {
		t.Fatalf("CurrentBuild()=%q, want fallback build on timeout", got)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("CurrentBuild() took %s; hung sw_vers should be killed by timeout", elapsed)
	}
}
