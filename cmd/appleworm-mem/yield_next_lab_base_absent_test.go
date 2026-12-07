package main

import (
	"strings"
	"testing"
)

// A missing Tart base is an INVENTORY GAP, not transient Tart health.
//
// The prior contract recorded it as transient-infra/tart-vm, which routed the row
// into the verification-lab blocker class. That class unlocks on a host-exact
// doctor + SIP-on/SIP-off verify-vm smoke -- a check that PASSES on a host whose
// own build is staged, while the demanded historical build is still absent. The
// unlock therefore reported a resource_delta, re-admitted the lead, and the lead
// re-derived the identical PRE_TARGET blocker: a gate that cannot say no.
//
// This test pins the failing case and its opposite edge together, so the fix
// cannot be re-broken and cannot swallow the genuine tart-vm health class.
func TestLabBaseAbsentIsPrerequisiteNotTartHealth(t *testing.T) {
	if !bountyNoProgressPrerequisiteSubtype("lab-base-absent") {
		t.Fatal("lab-base-absent must classify as a prerequisite subtype; a typed inventory gap is not a transient retry")
	}
	// Opposite edge: tart-vm stays transient so a genuine clone/boot/contention
	// failure still routes to the lab-health lane instead of parking as a
	// prerequisite that waits on an admission delta that will never come.
	if bountyNoProgressPrerequisiteSubtype("tart-vm") {
		t.Fatal("tart-vm must stay transient: a registered base failing to clone/boot is lab health, not a prerequisite")
	}

	absent := yieldNextItem{FailureClass: "transient-infra", FailureSubtype: "lab-base-absent"}
	if got := yieldNextBlockerClass(absent); got != "external-admission" {
		t.Fatalf("blocker_class=%q, want external-admission: a lab inventory gap must demand a structured resource delta", got)
	}
	missing := yieldNextMissingArtifact(yieldNextItem{
		FailureClass: "transient-infra", FailureSubtype: "lab-base-absent", BlockerClass: "external-admission",
	})
	if !strings.Contains(missing, "tart.bases") || !strings.Contains(missing, "config/lab-resources.yaml") {
		t.Fatalf("missing_artifact=%q must name the typed lab-resources tart.bases registration", missing)
	}
	unlock := yieldNextUnlockCondition(yieldNextItem{
		FailureClass: "transient-infra", FailureSubtype: "lab-base-absent", BlockerClass: "external-admission",
	})
	if !strings.Contains(unlock, "tart.bases") {
		t.Fatalf("unlock_condition=%q must require registering the exact build+role base", unlock)
	}
	if !strings.Contains(unlock, "verify-vm smoke") {
		t.Fatalf("unlock_condition=%q must explicitly refuse a passing host-exact smoke as the unlock", unlock)
	}

	// Opposite edge: a registered base that failed to clone/boot must keep the
	// verification-lab class and its smoke-based unlock, unchanged.
	health := yieldNextItem{FailureClass: "transient-infra", FailureSubtype: "tart-vm"}
	if got := yieldNextBlockerClass(health); got != "verification-lab" {
		t.Fatalf("blocker_class=%q, want verification-lab for transient tart-vm health", got)
	}
	healthMissing := yieldNextMissingArtifact(yieldNextItem{
		FailureClass: "transient-infra", FailureSubtype: "tart-vm", BlockerClass: "verification-lab",
	})
	if !strings.Contains(healthMissing, "verify-vm") {
		t.Fatalf("verification-lab missing_artifact=%q must still demand a fresh verify-vm/Tart smoke", healthMissing)
	}

	// Opposite edge: a plain external-admission row with no lab subtype keeps the
	// peer/session/signing wording; the refinement must not leak across the class.
	peer := yieldNextMissingArtifact(yieldNextItem{
		FailureClass: "transient-infra", FailureSubtype: "session-absent", BlockerClass: "external-admission",
	})
	if strings.Contains(peer, "tart.bases") {
		t.Fatalf("session-absent missing_artifact=%q must not inherit the lab-base wording", peer)
	}
	if !strings.Contains(peer, "signing/profile") {
		t.Fatalf("session-absent missing_artifact=%q lost its structured availability marker wording", peer)
	}
}
