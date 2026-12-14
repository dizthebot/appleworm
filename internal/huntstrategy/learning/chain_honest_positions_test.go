package learning

import (
	"testing"

	"github.com/hazcod/appleworm/internal/ips"
)

// Defect 1: an other-uid daemon (mostly sandboxed) must not stand in for an unsandboxed uid-501 process.
func TestPositionOtherUIDDaemonSatisfiesOnlyItself(t *testing.T) {
	for _, r := range Positions() {
		want := r == PositionOtherUIDDaemon
		if r == PositionUnknown {
			want = false
		}
		if got := PositionSatisfies(PositionOtherUIDDaemon, r); got != want {
			t.Errorf("other-uid-daemon satisfies %s = %v, want %v", r, got, want)
		}
	}
	for _, g := range []Position{PositionRoot, PositionRootSIPProtected, PositionKernel} {
		if !PositionSatisfies(g, PositionOtherUIDDaemon) {
			t.Errorf("%s must still satisfy other-uid-daemon", g)
		}
	}
	if PositionSatisfies(PositionUID501, PositionOtherUIDDaemon) {
		t.Error("uid501 must not satisfy other-uid-daemon")
	}
}

func TestChainMDNSResponderDoesNotFeedUID501OnlyLink(t *testing.T) {
	rows := []Escalation{
		cEsc("mdnsresponder", PositionRemoteNetwork, PositionOtherUIDDaemon, ips.RungCodeExec, StageArtifact, StatusOpen, "mdns"),
		cEsc("appleraid", PositionUID501, PositionKernel, ips.RungArbitraryWrite, StageArtifact, StatusOpen, "raid"),
	}
	cs := ChainCandidates(ChainNodePool(rows, keepAll), ChainHistory(rows))
	if c, ok := candByID(cs, "mdnsresponder > appleraid"); ok {
		t.Fatalf("sandboxed other-uid daemon must not compose into a uid501-only link: %+v", c)
	}
}

// Defect 2: a path with a skippable intermediate link is not minimal and must not be emitted.
func TestChainPrunesPathsWithSkippableIntermediateLink(t *testing.T) {
	rows := []Escalation{
		cEsc("icns", PositionAppSandbox, PositionUID501, ips.RungCodeExec, StageArtifact, StatusSubmitted, "icns"),
		cEsc("dasd", PositionUID501, PositionRoot, ips.RungCodeExec, StageArtifact, StatusOpen, "dasd"),
		cEsc("appleraid", PositionUID501, PositionKernel, ips.RungCodeExec, StageArtifact, StatusOpen, "raid"),
	}
	cs := ChainCandidates(ChainNodePool(rows, keepAll), ChainHistory(rows))
	if c, ok := candByID(cs, "icns > dasd > appleraid"); ok {
		t.Fatalf("non-minimal path kept (dasd is skippable): %+v", c)
	}
	if _, ok := candByID(cs, "icns > appleraid"); !ok {
		t.Fatalf("minimal variant must stay: %+v", cs)
	}
}
