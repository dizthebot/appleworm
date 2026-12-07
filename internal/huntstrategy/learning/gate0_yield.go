package learning

import (
	"fmt"
	"strings"
)

func Gate0YieldSummary(window int) string {
	events := readRecentOutcomeEvents(window)
	if len(events) == 0 {
		return ""
	}
	var artifacts, conversions, primitives, invalidProofs int
	for _, e := range events {
		out := strings.ToLower(strings.TrimSpace(e.Outcome))
		if isArtifactOutcome(out) && e.Reward > 0 {
			artifacts++
		}
		if e.Converted {
			conversions++
		}
		if out == "hold" {
			primitives++
		}
		if targetInvalidEvidenceEvent(e) {
			invalidProofs++
		}
	}
	rate := 0
	if len(events) > 0 {
		rate = int(float64(artifacts) * 100 / float64(len(events)))
	}
	return fmt.Sprintf("GATE-0 YIELD (last %d attempts): %d artifact(s), %d conversion(s), %d primitive hold(s), %d invalid-boundary proof(s), artifact-rate=%d%%. Optimize primitive -> distinct-victim artifact, not raw crashes.\n",
		len(events), artifacts, conversions, primitives, invalidProofs, rate)
}
