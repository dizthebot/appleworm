package variantdiff

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStripANSI(t *testing.T) {
	in := "\x1b[2m0x00000001D3A9AF20\x1b[0m"
	if got := stripANSI(in); got != "0x00000001D3A9AF20" {
		t.Fatalf("stripANSI did not remove escapes: %q", got)
	}
	if got := stripANSI("plain"); got != "plain" {
		t.Fatalf("stripANSI altered plain text: %q", got)
	}
}

// TestCollectIPSWFingerprintsStripsANSIColor is the regression guard for the bug
// that made every function look changed: ipsw emitted ANSI color codes to the pipe,
// which broke the symbol/starts parser into a size-less fallback, so cross-version
// addresses shifted and every function compared "changed". runIPSWCommand must strip
// the escapes so sizes are derived from FUNCTION STARTS.
func TestCollectIPSWFingerprintsStripsANSIColor(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	// Fake ipsw that ALWAYS colorizes (ignores NO_COLOR), so the test exercises the
	// defensive stripANSI in runIPSWCommand, not just the env.
	script := "#!/bin/sh\n" +
		"esc=$(printf '\\033')\n" +
		"case \"$*\" in\n" +
		"  *--starts*)\n" +
		"    printf '%sFUNCTION STARTS%s\\n' \"$esc[1m\" \"$esc[0m\"\n" +
		"    printf '%s0x00000001D3A9AF20%s\\n' \"$esc[2m\" \"$esc[0m\"\n" +
		"    printf '%s0x00000001D3A9AF74%s\\n' \"$esc[2m\" \"$esc[0m\"\n" +
		"    printf '%s0x00000001D3A9B014%s\\n' \"$esc[2m\" \"$esc[0m\"\n" +
		"    ;;\n" +
		"esac\n" +
		"printf '%s0x1d3a9af20%s:  %s(__TEXT,__text)%s\\t%s__Z16ParseEXRChunkPKvm%s\\n' \"$esc[2m\" \"$esc[22m\" \"$esc[36m\" \"$esc[0m\" \"$esc[1m\" \"$esc[0m\"\n" +
		"printf '%s0x1d3a9af74%s:  %s(__TEXT,__text)%s\\t%s__Z14SecondFunctionv%s\\n' \"$esc[2m\" \"$esc[22m\" \"$esc[36m\" \"$esc[0m\" \"$esc[1m\" \"$esc[0m\"\n"
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake ipsw: %v", err)
	}

	fps, err := collectIPSWFingerprints(context.Background(), tool, "/tmp/fake_cache_arm64e", IPSWCrossVersionDiffInput{
		TargetImages:   []string{"/usr/lib/libAppleEXR.dylib"},
		CommandTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	var first *IPSWFunctionFingerprint
	for i := range fps {
		if fps[i].Symbol == "__Z16ParseEXRChunkPKvm" {
			first = &fps[i]
		}
	}
	if first == nil {
		t.Fatalf("symbol not parsed from ANSI-colored output; got %d fps: %#v", len(fps), fps)
	}
	if first.Size != 0x54 {
		t.Fatalf("size not derived from ANSI-colored FUNCTION STARTS: got %d want %d", first.Size, 0x54)
	}
}
