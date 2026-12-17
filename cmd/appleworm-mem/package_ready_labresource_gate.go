package main

import (
	"fmt"
	"strings"
)

// packageLintLabResourceHoldPrefix marks the ready/sent gate issue so the issue
// classifier can downgrade a promoted-but-unproven package into the existing lab-base
// hold lane (see packageLintIssueRecordFor).
const packageLintLabResourceHoldPrefix = "lab-resource requirement unmet: "

// packageStatusClearSentinel is the deliberate operator clear for a sticky typed
// lab-resource field (required_base/build/sip), which is otherwise preserved when the
// flag is omitted. Passing NONE forces the field empty after a replay.
const packageStatusClearSentinel = "NONE"

// packageStatusPromotesProof reports whether moving to status asserts the packaged proof
// is trustworthy enough to put before an operator or to mark sent -- exactly the
// transitions a proof captured on a superseded lab base must not reach.
func packageStatusPromotesProof(status string) bool {
	switch strings.TrimSpace(strings.ToLower(status)) {
	case "submit-ready", "gated-review", "sent", "addendum-ready":
		return true
	default:
		return false
	}
}

// packageReadyLabResourceRequirementIssues blocks promotion of a package that still
// carries an unmet typed lab-resource requirement (required_base/build/sip). yield_next
// already treats such a package as waiting on a lab resource
// (packageHasTypedLabBaseRequirement); this enforces the SAME typed signal at the
// submit/sent gate, so a proof captured on a base the shipping build supersedes cannot be
// promoted to operator-ready or marked sent until it is replayed on the required base and
// the requirement explicitly cleared. Single source: the typed required_* fields, never a
// prose hold note.
func packageReadyLabResourceRequirementIssues(rec packageStatusRecord, status string) []string {
	if !packageStatusPromotesProof(status) {
		return nil
	}
	var reqs []string
	if b := strings.TrimSpace(rec.RequiredBase); b != "" {
		reqs = append(reqs, "required_base="+b)
	}
	if b := strings.TrimSpace(rec.RequiredBuild); b != "" {
		reqs = append(reqs, "required_build="+b)
	}
	if s := strings.TrimSpace(rec.RequiredSIP); s != "" {
		reqs = append(reqs, "required_sip="+s)
	}
	if len(reqs) == 0 {
		return nil
	}
	return []string{fmt.Sprintf(
		"%scannot promote to %q while a typed lab resource is still required (%s); the packaged proof was captured on a base the requirement supersedes -- replay the proof on that base/build (SIP-on) and clear the requirement (appleworm-mem package-status -dir <dir> -required-build NONE -required-base NONE) before promotion",
		packageLintLabResourceHoldPrefix, strings.ToLower(strings.TrimSpace(status)), strings.Join(reqs, ", "))}
}
