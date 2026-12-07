package learning

import (
	"strings"
	"testing"
)

// DECISION (2026-10-22): this replaces TestVerdictRealizedFactor_NeverDemotesBelowNeutral, which pinned the
// 2026-07-21 boost-only rule (2b725350: "never down-weight a whole class"). That rule is a MISWIRING now, not
// a legitimate invariant: with a promote-only factor a class Apple keeps rejecting ranks at parity with a
// never-tried class, so the realized ledger could not correct the allocation. Evidence, 32 Apple dispositions:
// Target Flag submissions 0 accepted / 2 rejected, every realized A/B/C/D win in crash, leak, conversion,
// sandbox or TCC classes, and the loop still peaked on the flag arm because nothing could push it down.
// What survives from the old rule is its REASON: a reject is usually about one submission's evidence, so the
// demotion must be evidence-gated, bounded, and never an avoidance. Pinned below: a reject-only class is
// demoted but floors at verdictDemoteFloor (never zero, never skipped), one reject alone moves nothing, a
// banked win is never demoted, and in-flight tickets offset rejects.
func TestVerdictRealizedFactor_RejectOnlyClassIsDemotedButNeverAvoided(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 8; i++ {
		RecordVerdict(AppleVerdict{Ticket: "OE-R" + string(rune('a'+i)), Surface: "lead", Class: "spoofed-injection", Status: "rejected"})
	}
	RecordVerdict(AppleVerdict{Ticket: "OE-T", Surface: "strike", Class: "spoofed-injection", Status: "threatened"})
	f := VerdictRealizedFactor("spoofed-injection")
	if f >= 1.0 {
		t.Fatalf("a class with 9 decided rejections and 0 accepts must rank BELOW neutral, got %v", f)
	}
	if f < verdictDemoteFloor-1e-9 || f <= 0 {
		t.Fatalf("demotion must floor at %v (hunt freely, never avoid), got %v", verdictDemoteFloor, f)
	}
}

func TestVerdictRealizedFactor_DemotionIsEvidenceGradedAndSingleRejectIsNeutral(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordVerdict(AppleVerdict{Ticket: "OE-1", Surface: "a", Class: "race-toctou", Status: "rejected"})
	if f := VerdictRealizedFactor("race-toctou"); f != 1.0 {
		t.Fatalf("one reject is a single submission's evidence problem, not a class signal: got %v, want 1.0", f)
	}
	RecordVerdict(AppleVerdict{Ticket: "OE-2", Surface: "b", Class: "race-toctou", Status: "rejected"})
	two := VerdictRealizedFactor("race-toctou")
	RecordVerdict(AppleVerdict{Ticket: "OE-3", Surface: "c", Class: "race-toctou", Status: "rejected"})
	three := VerdictRealizedFactor("race-toctou")
	if !(two < 1.0 && three < two) {
		t.Fatalf("each additional unanswered reject must lower the factor: two=%v three=%v", two, three)
	}
}

// A banked win means the class demonstrably pays: later rejects never push it below neutral.
func TestVerdictRealizedFactor_BankedWinIsNeverDemotedByRejects(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordVerdict(AppleVerdict{Ticket: "OE-W", Surface: "win", Class: "info-leak/aslr", Status: "accepted", Tier: "D"})
	for i := 0; i < 10; i++ {
		RecordVerdict(AppleVerdict{Ticket: "OE-L" + string(rune('a'+i)), Surface: "lose", Class: "info-leak/aslr", Status: "rejected"})
	}
	if f := VerdictRealizedFactor("info-leak/aslr"); f < 1.0 {
		t.Fatalf("a class with an accepted ticket must stay >= neutral, got %v", f)
	}
}

// Tickets Apple is still working (Reproduced/Reviewing) are live upside, not a verdict against the class:
// each in-flight ticket cancels one reject before any demotion applies. Duplicates are neutral, not rejects.
func TestVerdictRealizedFactor_InFlightOffsetsRejectsAndDuplicatesAreNeutral(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 3; i++ {
		RecordVerdict(AppleVerdict{Ticket: "OE-R" + string(rune('a'+i)), Surface: "x", Class: "type-confusion", Status: "rejected"})
	}
	RecordVerdict(AppleVerdict{Ticket: "OE-P1", Surface: "x", Class: "type-confusion", Status: "pending"})
	RecordVerdict(AppleVerdict{Ticket: "OE-P2", Surface: "x", Class: "type-confusion", Status: "pending"})
	if f := VerdictRealizedFactor("type-confusion"); f < 1.0 {
		t.Fatalf("3 rejects offset by 2 in-flight tickets leave 1 unanswered reject: want >= 1.0, got %v", f)
	}
	SetDataRoot(t.TempDir())
	for i := 0; i < 6; i++ {
		RecordVerdict(AppleVerdict{Ticket: "OE-D" + string(rune('a'+i)), Surface: "y", Class: "heap-grooming", Status: "duplicate"})
	}
	if f := VerdictRealizedFactor("heap-grooming"); f != 1.0 {
		t.Fatalf("duplicates say Apple already knew the bug, not that the class is unwelcome: got %v, want 1.0", f)
	}
}

// A banked tier-A win promotes the class above neutral (proven-paying classes rank a bit higher).
func TestVerdictRealizedFactor_WinBoostsAboveNeutral(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordVerdict(AppleVerdict{Ticket: "OE-A", Surface: "ANECompilerService XPC root", Class: "tcc/sandbox-data", Status: "accepted", Tier: "A"})
	for i := 0; i < 13; i++ {
		RecordVerdict(AppleVerdict{Ticket: "OE-R" + string(rune('a'+i)), Surface: "tcc lead", Class: "tcc/sandbox-data", Status: "rejected"})
	}
	if f := VerdictRealizedFactor("tcc/sandbox-data"); f <= 1.0 {
		t.Fatalf("tier-A win did not promote class: got %v, want > 1.0", f)
	}
}

// The factor is bounded so a single hot class cannot dominate the ranking.
func TestVerdictRealizedFactor_BoundedCeiling(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 10; i++ {
		RecordVerdict(AppleVerdict{Ticket: "OE-S" + string(rune('a'+i)), Surface: "big win", Class: "info-leak/aslr", Status: "accepted", Tier: "S"})
	}
	if f := VerdictRealizedFactor("info-leak/aslr"); f > 1.6+1e-9 {
		t.Fatalf("factor exceeded ceiling: got %v, want <= 1.6", f)
	}
}

// The append-only ledger may hold several rows per ticket as its status advances; aggregation must
// keep only the latest, so re-syncing the portal is idempotent (pending -> accepted counts as 1 accept).
func TestAggregate_DedupByTicketLatestWins(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordVerdict(AppleVerdict{Unix: 100, Ticket: "OE-X", Surface: "lead", Class: "file-read/traversal", Status: "pending"})
	RecordVerdict(AppleVerdict{Unix: 200, Ticket: "OE-X", Surface: "lead", Class: "file-read/traversal", Status: "accepted", Tier: "C"})
	agg := aggregateVerdictsByClass()["file-read/traversal"]
	if agg.accepted != 1 || agg.pending != 0 {
		t.Fatalf("dedup-by-ticket failed: accepted=%d pending=%d, want accepted=1 pending=0", agg.accepted, agg.pending)
	}
}

// Pending (in-flight) tickets surface in the recall digest as live upside.
func TestVerdictSummary_ShowsInFlight(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordVerdict(AppleVerdict{Ticket: "OE-P", Surface: "live lead", Class: "info-leak/aslr", Status: "pending"})
	if s := VerdictSummary(); !strings.Contains(s, "in-flight") {
		t.Fatalf("summary missing in-flight signal:\n%s", s)
	}
}

// The recall digest must never tell the hunter to avoid a class; it steers submission quality only.
func TestVerdictSummary_NoAvoidLanguage(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 6; i++ {
		RecordVerdict(AppleVerdict{Ticket: "OE-R" + string(rune('a'+i)), Surface: "lead", Class: "integer-overflow", Status: "rejected"})
	}
	RecordVerdict(AppleVerdict{Ticket: "OE-T", Surface: "strike", Class: "other", Status: "threatened"})
	s := strings.ToLower(VerdictSummary())
	// The header legitimately says "...not which classes to hunt or avoid", so check for the actual
	// avoidance DIRECTIVES that must never steer the hunter, not the bare word "avoid".
	for _, bad := range []string{"net-negative", "do not resubmit", "; avoid"} {
		if strings.Contains(s, bad) {
			t.Fatalf("summary contains class-avoidance directive %q:\n%s", bad, s)
		}
	}
	if !strings.Contains(s, "hunt freely") {
		t.Fatalf("summary should tell the hunter to hunt freely:\n%s", s)
	}
}

// The Apple portal vocabulary must map correctly: Addressed/In Beta/Reproduced = accepted (Apple
// confirmed the issue is a real in-scope bug; "Reproduced" is operator-authoritative for an
// accepted-but-not-yet-paid finding), Reviewing/Received/In progress = pending (not yet decided).
func TestCanonicalVerdictStatus_PortalVocab(t *testing.T) {
	cases := map[string]string{
		"Addressed":   "accepted",
		"In Beta":     "accepted",
		"Reviewing":   "pending",
		"Reproduced":  "accepted",
		"Received":    "pending",
		"In progress": "pending",
		"rejected":    "rejected",
	}
	for in, want := range cases {
		if got := canonicalVerdictStatus(in); got != want {
			t.Errorf("canonicalVerdictStatus(%q) = %q, want %q", in, got, want)
		}
	}
}
