package variantdiff

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReexportUmbrellaCollectsChildAndIgnoresLoads(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "ipsw")
	log := filepath.Join(dir, "calls")
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$CALLS"
case "$*" in
  *"Child.framework/Child"*)
    cat <<'OUT'
FUNCTION STARTS
===============
0x180001000
0x180001080
SYMBOLS
=======
0x180001000:  (__TEXT,__text) external _ChildParse
OUT
    ;;
  *"dyld macho"*"Umbrella.framework/Umbrella")
    cat <<'OUT'
010: LC_REEXPORT_DYLIB           /System/Library/Frameworks/Child.framework/Child (1)
011: LC_LOAD_DYLIB               /usr/lib/libUnrelated.dylib (1)
OUT
    ;;
  *) printf 'no symbols\n' ;;
esac
`
	if err := os.WriteFile(tool, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CALLS", log)
	fns, err := collectIPSWFingerprints(context.Background(), tool, "/tmp/cache", IPSWCrossVersionDiffInput{
		TargetImages: []string{"/System/Library/Frameworks/Umbrella.framework/Umbrella"}, CommandTimeout: fakeIPSWCommandTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(fns) != 1 || fns[0].Symbol != "_ChildParse" {
		t.Fatalf("re-export child missing: %#v", fns)
	}
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(calls), "libUnrelated") {
		t.Fatalf("ordinary load was traversed: %s", calls)
	}
}

func TestReexportHeaderRequiresExplicitLoadCommand(t *testing.T) {
	header := "010: LC_REEXPORT_DYLIB /System/Library/Frameworks/Child.framework/Child (1)\n011: LC_LOAD_DYLIB /usr/lib/libUnrelated.dylib (1)"
	got := ipswReexportImages(header)
	if len(got) != 1 || got[0] != "/System/Library/Frameworks/Child.framework/Child" {
		t.Fatalf("unexpected re-export closure: %q", got)
	}
}
