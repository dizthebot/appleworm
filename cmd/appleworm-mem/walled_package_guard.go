package main

import (
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Walled-lead guard: the escalation ledger and the submission package are separate stores with no
// consistency check between them, so a WALL never reaches the package it invalidates.
//
// project_kctl_reg_list_kaslr_leak, 2026-07-31: the loop walled the lead having concluded the class
// "structurally cannot produce" a Target Flag and was "capping the class at Tier-C
// info-leak-enables-chain" — and in the SAME wall_reason asserted the package was "Gate-4
// content-complete + package-lint clean, gated-review awaiting human red-team/portal upload". It
// held the proven ceiling and the report's "defeats kernel ASLR" headline in one reasoning step and
// never connected them. Verified: WallReason is read only by yield_next for queue display/dedup,
// escalate-close touches no package file, and package_lint referenced escalation state nowhere.
//
// The invariant enforced here is deliberately narrow and uses TYPED fields only — the escalation
// Status enum and the PACKAGE_STATUS enum, never wall prose: a package whose lead is WALLED must
// not sit in a submit-track status. A wall means the lead could not be converted; the package
// therefore needs a human disposition (rewrite to the proven ceiling, or quarantine) before it can
// present as submittable again.

// submitTrackPackageStatuses are the statuses that present a package as ready or nearly ready to go
// to Apple. A walled lead must not rest in any of them.
var submitTrackPackageStatuses = map[string]bool{
	"gated-review": true,
	"submit-ready": true,
	"triage-ready": true,
	"ready":        true,
}

// walledLeadForPackage returns the walled escalation lead key whose row points AT this package.
//
// Matching is on Escalation.Evidence, which carries the submission path
// (submissions/<pkg>/apple/evidence/...) because escalation rows are backfilled from findings and a
// finding records its evidence path. That is a real structured link. Name-similarity matching does
// NOT work here and was tried first: the live pair is package
// "1785474985-kernel-kctl-reg-list-kaslr-leak" against lead key
// "kernel-kctl-reg-list-variant-reverify", which share only a prefix.
func walledLeadForPackage(packageName string, walled []learning.Escalation) string {
	pkg := strings.TrimSpace(packageName)
	if pkg == "" {
		return ""
	}
	needle := "submissions/" + pkg + "/"
	for _, e := range walled {
		ev := strings.TrimSpace(e.Evidence)
		if ev == "" {
			continue
		}
		if strings.Contains(ev, needle) || strings.HasSuffix(ev, "submissions/"+pkg) {
			return e.LeadKey
		}
	}
	return ""
}

// WalledPackageIssues reports a package sitting in a submit-track status while its lead is walled.
func WalledPackageIssues(dir, packageName, status string, walled []learning.Escalation) []string {
	st := strings.ToLower(strings.TrimSpace(status))
	if !submitTrackPackageStatuses[st] {
		return nil
	}
	lead := walledLeadForPackage(packageName, walled)
	if lead == "" {
		return nil
	}
	// A walled lead normally blocks submit-track statuses, but if the package already has a
	// proven lower-tier artifact (sandbox baseline plus observable side effect), gated-review
	// may be retained as a warning while a human decides whether to quarantine or rewrite.
	// submit-ready is still blocked because a human must explicitly clear the wall.
	if st == "gated-review" && packageHasProvenLowerTierArtifact(dir) {
		return []string{
			"walled-package warning: escalation lead " + lead + " is WALLED, but the package has a " +
				"proven lower-tier artifact; keep in gated-review until a human clears the wall or rewrites " +
				"the package to the proven ceiling",
		}
	}
	return []string{
		"package status " + st + " but escalation lead " + lead + " is WALLED; a wall means the lead " +
			"could not be converted, so the package must not present as submittable — rewrite it to the " +
			"proven ceiling or quarantine it, then set the status deliberately",
	}
}

// packageHasProvenLowerTierArtifact checks whether the package already contains evidence of a
// real boundary crossing at a lower tier: a sandbox-enforcement baseline plus an observable side
// effect that the sandboxed caller could not produce directly. This prevents a lead wall from
// folding a real lower-tier finding.
func packageHasProvenLowerTierArtifact(dir string) bool {
	payloadDir, payloadIssues := packagePayloadDir(dir)
	if len(payloadIssues) > 0 {
		return false
	}
	low := strings.ToLower(packageEvidenceFilesText(payloadDir))
	hasSideEffect := containsAny(low, "encoded_txns", "buy_result", "leaked", "protected side effect", "gate-0 runtime artifact")
	hasSandboxBaseline := containsAny(low,
		"sandbox_check", "denied=1", "direct_read", "denied",
		"eperm", "eacces", "permission denied", "you don’t have permission", "you don't have permission",
	)
	return hasSideEffect && hasSandboxBaseline
}
