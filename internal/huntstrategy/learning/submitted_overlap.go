package learning

import (
	"sort"
	"strings"
)

// submitted_overlap.go closes the silent-cheap-skip gap: an OPEN escalation whose
// component already matches a submitted-surface ledger token is a candidate
// already-sent duplicate. browser-webcontent sat parked on a tart-vm resource
// blocker for a bug already sent to Apple (OE9000000000027) because nothing
// joined the open escalation to the submitted-surface ledger — it only
// re-surfaced when a beta base arrived as a resource delta and re-fired the same
// banner. Matching is the typed whole-token IsSubmittedComponent, never a surface
// substring; retirement is routed through the patch-sufficiency gate so a surface
// overlap alone never suppresses a lead (appleworm-pass-provenance).

// SubmittedSurfaceOverlapRow is one open escalation that overlaps a submitted
// surface. ExactSentDup is the precise tier: the escalation's distinct-victim
// artifact sha matches a sent-artifact row, so it is the same bug regardless of
// surface/strategy drift. Without it, the row is the coarse component-overlap tier.
type SubmittedSurfaceOverlapRow struct {
	LeadKey                  string `json:"lead_key"`
	Surface                  string `json:"surface"`
	Status                   string `json:"status"`
	ResourceBlockerSubtype   string `json:"resource_blocker_subtype,omitempty"`
	PreTargetBlocked         bool   `json:"pre_target_blocked"`
	ExactSentDup             bool   `json:"exact_sent_dup"`
	PatchSufficiencyVerified bool   `json:"patch_sufficiency_verified"`
	Ticket                   string `json:"ticket,omitempty"`
}

// submittedOverlapStaleAttempts is the no-progress threshold that distinguishes a
// rotting parked lead from a freshly-queued one. A component overlap alone is NOT
// a duplicate (a different WebKit bug on browser:WebContent is not the submitted
// one — appleworm-pass-provenance: never suppress on surface alone); the signal is a
// resource-parked lead that has gone this many attempts WITHOUT progress while
// sitting on a component that already carries a submitted bug — the exact shape
// that left browser-webcontent cheap-skipping.
const submittedOverlapStaleAttempts = 8

// OpenEscalationSubmittedSurfaceOverlap returns the rotting parked escalations
// whose surface matches a submitted-surface token, annotated with whether a
// current-build patch-sufficiency row already clears them. It is a review queue,
// not a suppressor: retirement still requires the patch-sufficiency gate.
func OpenEscalationSubmittedSurfaceOverlap(build string) []SubmittedSurfaceOverlapRow {
	var out []SubmittedSurfaceOverlapRow
	for _, e := range readEscalations() {
		if e.Status != StatusOpen || strings.TrimSpace(e.Surface) == "" {
			continue
		}
		// Precise tier: the lead's distinct-victim artifact sha was sent to Apple.
		// Exact identity: flagged regardless of park/stall/strategy drift.
		exactTicket, exact := "", false
		if sha := strings.TrimSpace(e.RetainedArtifactSHA); sha != "" {
			if t, ok := SentArtifactTicket(sha); ok {
				exactTicket, exact = t, true
			}
		}
		// Coarse tier: the rot signature: parked on a resource blocker AND stalled
		// on a submitted component. A fresh/progressing lead is normal variant work.
		componentRot := e.PreTargetBlocked &&
			e.AttemptsSinceProgress >= submittedOverlapStaleAttempts &&
			IsSubmittedComponent(e.Surface)
		if !exact && !componentRot {
			continue
		}
		ok, rec := PatchSufficiencyVerified(e.LeadKey, build)
		ticket := exactTicket
		if ticket == "" {
			ticket = rec.Ticket
		}
		out = append(out, SubmittedSurfaceOverlapRow{
			LeadKey:                  e.LeadKey,
			Surface:                  e.Surface,
			Status:                   string(e.Status),
			ResourceBlockerSubtype:   e.ResourceBlockerSubtype,
			PreTargetBlocked:         e.PreTargetBlocked,
			ExactSentDup:             exact,
			PatchSufficiencyVerified: ok,
			Ticket:                   ticket,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ExactSentDup != out[j].ExactSentDup {
			return out[i].ExactSentDup // exact dups first
		}
		return out[i].LeadKey < out[j].LeadKey
	})
	return out
}

// SubmittedOverlapAudit summarizes the overlap queue for the self-audit: the
// total open overlaps and how many are EXACT sent-dups still lacking a
// patch-sufficiency check (the actionable precise subset).
func SubmittedOverlapAudit(build string) (total, exactUnverified int) {
	for _, r := range OpenEscalationSubmittedSurfaceOverlap(build) {
		total++
		if r.ExactSentDup && !r.PatchSufficiencyVerified {
			exactUnverified++
		}
	}
	return total, exactUnverified
}

// ApplySubmittedSurfaceOverlap retires ONLY the overlaps that also carry a
// verified current-build patch-sufficiency row with a ticket (through the gate);
// everything else is returned as needing a patch-sufficiency check rather than
// silently closed. A surface overlap alone is never sufficient to suppress.
func ApplySubmittedSurfaceOverlap(build string) (submitted []string, needsCheck []string) {
	for _, row := range OpenEscalationSubmittedSurfaceOverlap(build) {
		if row.PatchSufficiencyVerified && strings.TrimSpace(row.Ticket) != "" {
			if ok, _ := SubmitEscalationGated(row.LeadKey, row.Ticket, "auto-join: submitted-surface overlap + current-build patch-sufficiency verified", build, true); ok {
				submitted = append(submitted, row.LeadKey)
				continue
			}
		}
		needsCheck = append(needsCheck, row.LeadKey)
	}
	return submitted, needsCheck
}
