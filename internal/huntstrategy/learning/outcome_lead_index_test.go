package learning

import "testing"

// OutcomeEventsForLead now serves slices backed by a memoized index. Callers append to
// the result (yield_next merges a legacy lead key into it), so the returned slice must
// have zero spare capacity -- otherwise append writes into the shared cache and one
// lead's history silently corrupts another's.
func TestOutcomeEventsByLeadReturnsClippedSlices(t *testing.T) {
	evts := []OutcomeEvent{
		{Lead: "lead-a", Outcome: "rejected"},
		{Lead: "lead-b", Outcome: "walled"},
		{Lead: "lead-a", Outcome: "hold"},
		{Lead: " lead-a ", Outcome: "trimmed-key"},
		{Lead: "", Outcome: "skipped"},
	}
	idx := outcomeEventsByLead(evts)

	a := idx["lead-a"]
	if len(a) != 3 {
		t.Fatalf("lead-a: want 3 events (exact trimmed match), got %d", len(a))
	}
	if got := idx["lead-b"]; len(got) != 1 || got[0].Outcome != "walled" {
		t.Fatalf("lead-b: unexpected %+v", got)
	}
	if _, ok := idx[""]; ok {
		t.Fatalf("empty lead key must not be indexed")
	}

	// Simulate the real caller: append a legacy lead's events onto lead-a's slice.
	clipped := a[:len(a):len(a)]
	merged := append(clipped, idx["lead-b"]...)
	merged[len(merged)-1].Outcome = "MUTATED"

	if idx["lead-b"][0].Outcome != "walled" {
		t.Fatalf("append through the returned slice corrupted the shared index: %+v", idx["lead-b"])
	}
	for i, e := range idx["lead-a"] {
		if e.Outcome == "MUTATED" {
			t.Fatalf("lead-a event %d was overwritten via aliased backing array", i)
		}
	}
}
