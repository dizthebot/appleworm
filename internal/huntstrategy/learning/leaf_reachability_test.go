package learning

import (
	"strings"
	"testing"
)

func TestFBTReachLaneDefaultOff(t *testing.T) {
	t.Setenv("APPLEWORM_FBT_REACH_ENABLED", "")
	if FBTReachEnabled() {
		t.Fatal("the kernel-fbt reachability lane must be OFF by default")
	}
	t.Setenv("APPLEWORM_FBT_REACH_ENABLED", "1")
	if !FBTReachEnabled() {
		t.Fatal("APPLEWORM_FBT_REACH_ENABLED=1 must enable the lane")
	}
}

func TestRunLeafReachProbeRefusedWhenLaneOff(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Setenv("APPLEWORM_FBT_REACH_ENABLED", "")
	_, err := RunLeafReachProbe("com.apple.AGXG14X", "*getHWDSID*", "/usr/bin/true", "26A434", "l", 0)
	if err == nil || !strings.Contains(err.Error(), "lane disabled") {
		t.Fatalf("a disabled lane must refuse to run dtrace, got %v", err)
	}
}

func TestBuildFBTReachProbeConstructsEntryCountOnly(t *testing.T) {
	p, err := BuildFBTReachProbe("com.apple.AGXG14X", "*getHWDSID*")
	if err != nil {
		t.Fatalf("valid tokens: %v", err)
	}
	// read-only entry count only: an fbt entry probe, a count aggregation, and an
	// END print — no destructive actions.
	for _, want := range []string{"fbt:com.apple.AGXG14X:*getHWDSID*:entry", "@c = sum(1)", "REACH_COUNT"} {
		if !strings.Contains(p, want) {
			t.Fatalf("probe missing %q: %s", want, p)
		}
	}
	for _, banned := range []string{"copyout", "copyin", "stop()", "raise(", "system(", "chill("} {
		if strings.Contains(p, banned) {
			t.Fatalf("read-only probe must not contain %q: %s", banned, p)
		}
	}
}

func TestBuildFBTReachProbeRejectsInjection(t *testing.T) {
	for _, bad := range []string{
		"com.apple.AGXG14X:entry { system(\"id\"); }",
		"x; }",
		"a b",
	} {
		if _, err := BuildFBTReachProbe("", bad); err == nil {
			t.Fatalf("unsafe leaf token %q must be rejected", bad)
		}
	}
	if _, err := BuildFBTReachProbe("mod with space", "*x*"); err == nil {
		t.Fatal("unsafe module token must be rejected")
	}
}
