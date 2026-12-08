package learning

import "testing"

// A typed primitive without evidence, or a prose-only note, must not open a StagePrimitive lead
// (ckg-mds IOPCBALstate / netajl getnamedstream fabricated-primitive churn).
func TestUnevidencedPrimitiveHoldOpensNoConversionLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	routeEscalation(AttemptResult{Outcome: "hold", Lead: "ckg-mds", Surface: "kernel", Primitive: "OOB Read", Note: "no crash"})
	routeEscalation(AttemptResult{Outcome: "hold", Lead: "prose-only", Surface: "kernel", Note: "runtime-positive primitive reached"})
	if n := len(ListEscalations("open")); n != 0 {
		t.Fatalf("unevidenced primitive hold must open nothing, got %d", n)
	}
	routeEscalation(AttemptResult{Outcome: "hold", Lead: "real", Surface: "kernel", Primitive: "OOB Read", Evidence: "/tmp/ev.txt"})
	if open := ListEscalations("open"); len(open) != 1 || open[0].Stage != StagePrimitive {
		t.Fatalf("evidenced primitive must open StagePrimitive, got %+v", open)
	}
}
