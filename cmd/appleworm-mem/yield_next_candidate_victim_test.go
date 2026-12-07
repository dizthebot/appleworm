package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// #3 distinct-victim ENTRY term: the component->victim-family map must classify the realized-ledger
// WINNING surfaces to a typed victim+boundary and return empty/empty for an unknown surface (absence of
// signal, never a guess).
func TestCandidateVictimFamilyMapsWinningSurfaces(t *testing.T) {
	cases := []struct{ in, wantV, wantB string }{
		{"ImageIO", "QuickLookThumbnailsAgent|BlastDoor", "zero-click-media"},
		{"CoreMedia hevc decode", "QuickLookThumbnailsAgent|BlastDoor", "zero-click-media"},
		{"screensharingd", "unauth-LAN-peer", "network-preauth"},
		{"AppleUSBFTDI", "IORegistry|unprivileged-userspace", "device-served"},
		{"TCC sandbox", "cross-uid|protected-data", "sandbox-tcc"},
		{"com.apple.cfprefsd", "privileged-daemon", "xpc-deputy"},
		{"TotallyUnknownThing", "", ""},
	}
	for _, c := range cases {
		v, b := candidateVictimFamily(c.in)
		if v != c.wantV || b != c.wantB {
			t.Errorf("candidateVictimFamily(%q) = (%q,%q), want (%q,%q)", c.in, v, b, c.wantV, c.wantB)
		}
	}
}

// A lead that names a distinct victim across a boundary must outrank a victimless lead of equal reward
// at selection (the #3 entry-term boost); a victimless lead takes no penalty.
func TestCandidateVictimBonusOutranksVictimlessEqualReward(t *testing.T) {
	victim := yieldNextItem{CandidateVictim: "QuickLookThumbnailsAgent|BlastDoor", BoundaryKind: "zero-click-media", RewardCeilingUSD: 100000, Priority: 100}
	none := yieldNextItem{RewardCeilingUSD: 100000, Priority: 100}
	sv, sn := yieldNextActionabilityScore(victim), yieldNextActionabilityScore(none)
	if sv <= sn {
		t.Errorf("victim-bearing lead score %d must exceed victimless equal-reward lead score %d", sv, sn)
	}
	if sv-sn != yieldNextCandidateVictimBonus {
		t.Errorf("victim boost delta = %d, want exactly yieldNextCandidateVictimBonus=%d", sv-sn, yieldNextCandidateVictimBonus)
	}
}

// The finishing lane — the ONLY lane draining the measured primitive->artifact cliff — must ALSO
// carry the #3 distinct-victim ENTRY signal. CandidateVictim/BoundaryKind were wired ONLY for variant
// rows (yield_next.go), so every finishing row scored victimless even when its surface was a
// realized-ledger WINNING family (live M2 2026-10-28: 3 finish-me rows, 0 candidate_victim). This is
// the SELECTION prior (candidateVictimFamily), distinct from the strictly-recorded FinishVictim.
func TestFinishingLaneCarriesCandidateVictimEntrySignal(t *testing.T) {
	flFixture(t)
	rows := []learning.Escalation{
		flEscalation("imageio-decoder", func(e *learning.Escalation) {
			e.Surface = "ImageIO EXR decoder"
		}),
		flEscalation("unknown-surface", func(e *learning.Escalation) {
			e.Surface = "totally-unknown-thing"
			e.ComponentClass = ""
		}),
	}
	items := flLeadKeys(yieldNextFromFinishingLane(flOpts(rows)))

	img, ok := items["imageio-decoder"]
	if !ok {
		t.Fatal("imageio-decoder must still queue as a finish-me row")
	}
	if img.CandidateVictim != "QuickLookThumbnailsAgent|BlastDoor" || img.BoundaryKind != "zero-click-media" {
		t.Fatalf("a held primitive on a winning surface must carry the typed entry signal, got (%q,%q)",
			img.CandidateVictim, img.BoundaryKind)
	}
	// The entry signal is a SELECTION prior: it must not silently become the strict FinishVictim.
	if img.FinishVictim == "" {
		t.Fatalf("imageio-decoder keeps its strict FinishVictim; entry signal %q must not replace it", img.CandidateVictim)
	}

	unk := items["unknown-surface"]
	if unk.CandidateVictim != "" || unk.BoundaryKind != "" {
		t.Fatalf("an unknown surface stays victimless (absence, never a guess), got (%q,%q)",
			unk.CandidateVictim, unk.BoundaryKind)
	}
}

// The universal finalize pass must give EVERY producer's row the entry signal from its structured
// identity, not just the two producers that set it at build time. A high-reward-lead / package row
// built by a producer that never knew the victim must still carry the prior when its lead key names a
// winning family; an unknown key stays victimless.
func TestAnnotateYieldNextCandidateVictimCoversEveryProducer(t *testing.T) {
	known := yieldNextItem{Kind: "high-reward-lead", LeadKey: "reachable-parser:quicklook-imageio-exr"}
	unknown := yieldNextItem{Kind: "package-repair", LeadKey: "submissions/1793-totally-unmapped-thing"}
	already := yieldNextItem{Kind: "variant-diff", LeadKey: "x", CandidateVictim: "keep", BoundaryKind: "keep"}
	annotateYieldNextCandidateVictim(&known)
	annotateYieldNextCandidateVictim(&unknown)
	annotateYieldNextCandidateVictim(&already)

	if known.CandidateVictim == "" || known.BoundaryKind == "" {
		t.Fatalf("a lead key naming a winning family must get the entry signal, got (%q,%q)", known.CandidateVictim, known.BoundaryKind)
	}
	if unknown.CandidateVictim != "" || unknown.BoundaryKind != "" {
		t.Fatalf("an unknown lead key stays victimless, got (%q,%q)", unknown.CandidateVictim, unknown.BoundaryKind)
	}
	if already.CandidateVictim != "keep" || already.BoundaryKind != "keep" {
		t.Fatalf("a producer-set signal must not be overwritten, got (%q,%q)", already.CandidateVictim, already.BoundaryKind)
	}
}
