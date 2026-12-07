package fuzzrunner

import (
	"strings"

	"github.com/hazcod/appleworm/internal/runners/reanalysisrunner"
)

// DisasmAnchorFromAnalysis promotes a structured reanalysis result into the
// disasm anchor required by the fuzzing gate. Callers still supply the
// mutation strategy, coverage target, replay oracle, and seed hash because
// those depend on the campaign, not on the static analysis.
func DisasmAnchorFromAnalysis(
	res reanalysisrunner.AnalysisResult,
	seedSHA256,
	strategy,
	coverageTarget,
	replayOracle string,
) DisasmAnchor {
	anchor := DisasmAnchor{
		Function:         res.Function,
		TrustedField:     "",
		MutationStrategy: strategy,
		CoverageTarget:   coverageTarget,
		ReplayOracle:     replayOracle,
		SeedSHA256:       seedSHA256,
		Surface:          res.Binary,
	}

	// Prefer the first heuristic trusted-field candidate if it names an offset.
	if len(res.TrustedFieldCandidates) > 0 {
		cand := res.TrustedFieldCandidates[0]
		if strings.TrimSpace(cand.Name) != "" {
			anchor.TrustedField = cand.Name
		} else if strings.TrimSpace(cand.Offset) != "" {
			anchor.TrustedField = "offset_" + cand.Offset
		}
	}

	return anchor
}
