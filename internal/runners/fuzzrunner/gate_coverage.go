package fuzzrunner

import "strings"

// CoverageGate flags batches that failed to exercise the target as coverage
// misses. A batch with executed=0 or an infra_error outcome did not reach the
// parser body, so it cannot satisfy the coverage target documented in the disasm
// anchor. The flag is appended to Detail rather than changing Outcome so the
// caller can still see the underlying reason.
func CoverageGate(event interface{}) error {
	ev, ok := event.(PostExecuteEvent)
	if !ok {
		return nil
	}
	res := ev.Result
	if res == nil {
		return nil
	}
	missed := res.Executed == 0 || res.Outcome == "infra_error"
	if missed {
		res.Detail = strings.TrimSpace(res.Detail) + "; coverage_target_missed"
	}
	return nil
}
