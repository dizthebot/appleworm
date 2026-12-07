package learning

import (
	"strings"
	"testing"
)

func TestGate0YieldSummaryCountsConversionAndInvalidProofs(t *testing.T) {
	SetDataRoot(t.TempDir())
	defer SetDataRoot("data/learning")

	RecordOutcome(AttemptResult{Surface: "primitive", Strategy: "shape", Outcome: "hold", Note: "runtime-positive primitive"})
	RecordOutcome(AttemptResult{Surface: "bad", Strategy: "shape", Outcome: "leaked", Evidence: "inline", Note: "simulated same-process proof"})
	RecordOutcome(AttemptResult{Surface: "converted", Strategy: "shape", Outcome: "parsed", Converted: true})

	s := Gate0YieldSummary(10)
	for _, want := range []string{"primitive hold(s)", "conversion(s)", "invalid-boundary proof(s)", "artifact-rate"} {
		if !strings.Contains(s, want) {
			t.Fatalf("summary missing %q: %s", want, s)
		}
	}
}
