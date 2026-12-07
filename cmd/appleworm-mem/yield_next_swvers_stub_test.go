// Shared hermetic sw_vers stub for static-lead yield tests.
//
// yield_next.go resolves the current build via `sw_vers -buildVersion` (the
// host), so tests that seed synthetic static leads pinned to a fixed
// TargetBuild must not observe the live host build: once the operator's host
// moved off 26A434 every such row was parked by
// staticLeadMemunsafeRadarBuildMismatch and five regression tests broke for
// reasons unrelated to what they cover. Pin PATH to a stub like the
// sibling tests (SkipsCurrentBuildHold/SkipsMemunsafeRadarWrongTargetBuild)
// already did.
package main

import (
	"os"
	"path/filepath"
	"testing"
)

// stubHostBuild pins `sw_vers -buildVersion` to build for the duration of t.
func stubHostBuild(t *testing.T, build string) {
	t.Helper()
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	swVers := filepath.Join(binDir, "sw_vers")
	script := "#!/bin/sh\nif [ \"$1\" = \"-buildVersion\" ]; then echo " + build + "; else echo 'BuildVersion: " + build + "'; fi\n"
	if err := os.WriteFile(swVers, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}
