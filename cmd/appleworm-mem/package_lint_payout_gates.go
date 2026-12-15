package main

import (
	"fmt"
	"strings"

	"github.com/hazcod/appleworm/internal/ips"
)

// Payout-calibration gates (2026-12-15). Apple prices a report by the impact its runtime artifact
// PROVES, not by the primitive's name; three recurring floor patterns cost real award tiers:
//
//  1. a crash-only arbitrary-WRITE (WnR=1 fault at a chosen address) with no controlled value or
//     demonstrated effect -- held for conversion in package_lint_rung_domain.go.
//  2. a package whose only distinct-victim artifact PROVES no primitive (a recoverable-DoS verdict)
//     shipped as a finding -- packageRecoverableDoSNegIssues below.
//  3. hedged impact prose ("could potentially", "may allow") an Apple analyst reads as unproven and
//     downgrades -- packageHedgedImpactIssues below.
//
// Every gate keys off a STRUCTURED signal (ips.VerdictProvesNoPrimitive, typed claim bools) or, for
// the prose WARN, a fixed banned-phrase list -- never a substring classification of the finding.

const (
	packageLintRecoverableDoSNegPrefix = "recoverable DoS (NEG): "
	packageLintHedgedImpactPrefix      = "hedged impact language in "
)

// Issue kinds for the payout-calibration gates. Declared here (same package main) so the enum's
// alignment block in package_lint_issue_kind.go is left untouched; packageLintIssueRecordFor maps
// the prefixes above onto these codes.
const (
	packageLintIssueRecoverableDoSNeg packageLintIssueKind = "recoverable-dos-neg"
	packageLintIssueHedgedImpact      packageLintIssueKind = "hedged-impact"
)

// packageDeclaresNonCrashImpact reports whether the package's typed claims assert an impact a
// recoverable-DoS crash verdict would not: a privilege gain, a protected read-back, a security
// decision / persistent state change, a sandbox impact, or a captured Target Flag. When one is set
// the DoS verdict is not the finding's ceiling, so the NEG gate stays silent.
func packageDeclaresNonCrashImpact(claims *packageClaims) bool {
	if claims == nil {
		return false
	}
	if packageBoolClaimTrue(claims.UserPrivesc) ||
		packageBoolClaimTrue(claims.AppSandboxReach) ||
		packageBoolClaimTrue(claims.ProtectedBytesRead) ||
		packageBoolClaimTrue(claims.SecurityDecisionImpact) ||
		packageBoolClaimTrue(claims.DaemonCacheStateMutation) ||
		packageBoolClaimTrue(claims.SIPOnCacheDeletion) {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(claims.TargetFlag), "captured") {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(claims.SandboxImpact)) {
	case "", "none":
		return false
	default:
		return true
	}
}

// packageRecoverableDoSNegIssues flags a package whose EVERY distinct-victim crash artifact proves
// no convertible primitive -- ips.VerdictProvesNoPrimitive is true (launch-abort / null-deref /
// abort / trap-abort) -- and that declares no other impact. That is a recoverable DoS with no
// boundary bypass = NEG (CLAUDE.md TL;DR #7), and a NEG submission costs standing. Convertible DoS
// verdicts (oob-read-dos, wilderness-dos, mitigation-detected-dos, needs-triage, ...) are excluded
// by the predicate, so GATE 0c is honored: this never folds a crash that can still be steered.
func packageRecoverableDoSNegIssues(payloadDir string, claims *packageClaims) []string {
	var victims []packageParsedCrashArtifact
	for _, a := range packageParsedCrashArtifacts(payloadDir) {
		if packageArtifactIsDistinctVictim(a.Report) {
			victims = append(victims, a)
		}
	}
	if len(victims) == 0 {
		return nil
	}
	verdicts := make([]string, 0, len(victims))
	for _, a := range victims {
		if !ips.VerdictProvesNoPrimitive(a.Report.Verdict) {
			return nil
		}
		verdicts = append(verdicts, fmt.Sprintf("%s=%s", a.Rel, a.Report.Verdict))
	}
	if packageDeclaresNonCrashImpact(claims) {
		return nil
	}
	return []string{fmt.Sprintf("%severy distinct-victim artifact proves no primitive (%s); a recoverable DoS with no boundary bypass is out of scope (NEG) and a NEG submission costs standing -- add a distinct-victim artifact proving a primitive or a boundary bypass, record a typed impact (user_privesc / protected_bytes_read / security_decision_impact), or do not package",
		packageLintRecoverableDoSNegPrefix, strings.Join(verdicts, ", "))}
}

// packageHedgedImpactPhrases is the fixed banned-phrase list from CLAUDE.md severity calibration and
// apple-red-team angle 5. An analyst reads a hedge as "unproven" and downgrades, so the report must
// state what the artifact DEMONSTRATES. This is a prose style WARN, never a finding classifier, so a
// fixed phrase list is the right tool (not a substring classification of the finding itself).
var packageHedgedImpactPhrases = []string{
	"could potentially",
	"may allow",
	"might allow",
	"may enable",
	"might enable",
	"could allow",
	"could enable",
	"under certain conditions",
	"with some effort",
	"theoretically could",
}

// packageHedgedImpactIssues emits one non-blocking WARN naming the hedges found in an Apple-facing
// document, so the writer replaces them with demonstrated-impact verbs before upload.
func packageHedgedImpactIssues(name, text string) []string {
	low := strings.ToLower(text)
	var found []string
	for _, p := range packageHedgedImpactPhrases {
		if strings.Contains(low, p) {
			found = append(found, fmt.Sprintf("%q", p))
		}
	}
	if len(found) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("%s%s: %s -- replace with what the runtime artifact demonstrates (returns / reads / writes / crashes); Apple reads a hedge as unproven and downgrades the tier",
		packageLintHedgedImpactPrefix, name, strings.Join(found, ", "))}
}
