package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Audit resolution was inferred from two dozen accreted phrases in a free-text blob, so
// rewording a wall note flipped a lead between resolved and open with no change in substance.
func TestHardwareSynthesisAuditResolvedPrefersTypedField(t *testing.T) {
	// Wording the phrase matcher reads as resolved.
	prose := learning.Escalation{WallReason: "required artifact satisfied after synthesis audit"}
	if !hardwareSynthesisAuditResolved(prose) {
		t.Fatal("rows without the field must still resolve via the phrase matcher")
	}

	declaredOpen := prose
	declaredOpen.AuditResolution = "open"
	if hardwareSynthesisAuditResolved(declaredOpen) {
		t.Error("declared open must win over resolved-sounding prose")
	}

	declaredResolved := learning.Escalation{WallReason: "no audit has run"}
	declaredResolved.AuditResolution = "resolved"
	if !hardwareSynthesisAuditResolved(declaredResolved) {
		t.Error("declared resolved must win over open-sounding prose")
	}

	unknown := prose
	unknown.AuditResolution = "banana"
	if !hardwareSynthesisAuditResolved(unknown) {
		t.Error("an unrecognised value must fall back rather than read as open")
	}
}

// The blocker router matched words like "historical" and "n-1" across five joined fields, so a
// note that merely mentioned a build pair was routed as a historical blocker.
func TestTartVMBlockerClassPrefersTypedField(t *testing.T) {
	const class, subtype = "transient-infra", "tart-vm"
	prose := learning.FeedbackRecord{Input: "historical build_pair= old_cache; no exact base admitted in lab inventory"}
	if !feedbackFailureClassRemediationHistoricalTartVMBlocker(prose, class, subtype) {
		t.Fatal("rows without the field must still route via the phrase matcher")
	}

	live := prose
	live.BlockerClass = "live-target"
	if feedbackFailureClassRemediationHistoricalTartVMBlocker(live, class, subtype) {
		t.Error("declared live-target must win over historical-sounding prose")
	}

	historical := learning.FeedbackRecord{Input: "nothing suggestive here"}
	historical.BlockerClass = "historical-pair"
	if !feedbackFailureClassRemediationHistoricalTartVMBlocker(historical, class, subtype) {
		t.Error("declared historical-pair must win over neutral prose")
	}

	// The typed field must not bypass the class/subtype guard.
	if feedbackFailureClassRemediationHistoricalTartVMBlocker(historical, "verify-gap", subtype) {
		t.Error("a declared blocker class must not apply outside transient-infra/tart-vm")
	}
}
