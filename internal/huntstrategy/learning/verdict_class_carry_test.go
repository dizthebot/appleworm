package learning

import "testing"

// Class names the SUBMISSION's bug class, not one status row. A later status-advance row that omits it
// (portal ingest, package-note sync) must not erase the typed class an earlier row established, or the
// realized-verdict factor silently re-files a kernel win as "other" on the next pending->paid advance.
func TestVerdictClassCarriesForwardAcrossStatusRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE-CL", Surface: "Free-text portal title", Class: "kernel-memory-corruption", Status: "accepted"})
	RecordVerdict(AppleVerdict{Unix: 200, Ticket: "OE-CL", Surface: "Free-text portal title", Status: "paid", USD: 1000})
	v := latestVerdicts()[verdictKey(AppleVerdict{Ticket: "OE-CL"})]
	if v.Class != "kernel-memory-corruption" || v.Status != "paid" {
		t.Fatalf("latest row must keep the typed class across a status advance: got class=%q status=%q", v.Class, v.Status)
	}
	if a := aggregateVerdictsByClass()["kernel-memory-corruption"]; a.paid != 1 {
		t.Fatalf("the paid outcome must be credited to the typed class, got %+v (other=%+v)", a, aggregateVerdictsByClass()["other"])
	}
	// An explicit later class still wins (a deliberate re-classification is not overridden).
	RecordVerdict(AppleVerdict{Unix: 300, Ticket: "OE-CL", Surface: "Free-text portal title", Class: "info-leak/aslr", Status: "paid", USD: 1000})
	if got := latestVerdicts()[verdictKey(AppleVerdict{Ticket: "OE-CL"})].Class; got != "info-leak/aslr" {
		t.Fatalf("explicit later class must win, got %q", got)
	}
}
