package learning

import (
	"path/filepath"
	"testing"
)

// TestConvertedRepeatImpactGate proves the repeat-conversion reward gate.
//
// RED case it closes: `Converted=true` was the one artifact signal Observe paid without checking it
// against typed ledger state, and it also exempted the row from the findingSigBanked novelty-strip
// (which fires only for Novel && !Converted). A lead could therefore re-bank RewardConverted forever
// by minting a fresh strategy string per attempt -- live, twelve leaked+converted rows walked one SMB
// length field 1055..1066 and banked 5.0 each with an identical structured identity and an all-zero
// result.
//
// Opposite edges asserted below (a real conversion must still be paid): tier advance, new build,
// new boundary/primitive, and a novel first artifact are all untouched.
func TestConvertedRepeatImpactGate(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	ev := writeTextEvidence(t, "leak.log", "baseline denied; daemon returned protected value\n")
	base := func() AttemptResult {
		return AttemptResult{
			Lead: "smb-tail", Surface: "smbfs xsym tail", Outcome: "leaked",
			Class: "info-leak/aslr", Build: "26A5421a", Evidence: ev,
		}
	}

	// Seed the lead's first genuine artifact: a novel leak. Untouched by this gate.
	first := base()
	first.Strategy, first.Novel = "sipon-1066-one-byte", true
	if rw := Observe(first); rw != RewardLeak {
		t.Fatalf("novel first leak must bank RewardLeak %v, got %v", RewardLeak, rw)
	}

	// The first CONVERSION on a new impact identity is credited in full.
	conv := base()
	conv.Strategy, conv.Converted, conv.Primitive = "sipon-1065-two-byte", true, "uninit-tail-readback"
	if rw := Observe(conv); rw != RewardConverted {
		t.Fatalf("first converted claim on a new impact identity must bank %v, got %v", RewardConverted, rw)
	}

	// GREEN (the fix): re-asserting the SAME structured impact identity under a fresh strategy
	// string banks the bare re-fire reward (0), not RewardConverted. This is the decrement walk.
	for _, strat := range []string{"sipon-1064-three-byte", "sipon-1063-four-byte", "sipon-1055-twelve-byte"} {
		repeat := base()
		repeat.Strategy, repeat.Converted, repeat.Primitive = strat, true, "uninit-tail-readback"
		if rw := Observe(repeat); rw != 0 {
			t.Fatalf("repeat conversion %q with unchanged impact identity must bank 0, got %v", strat, rw)
		}
	}

	// OPPOSITE EDGE 1 -- TIER ADVANCE: same lead and same structured identity, but the artifact
	// converted leaked -> flagged (Target Flag). That is a real impact advance and this gate must
	// NOT claim it as a repeat. Asserted on the predicate directly: whether a flagged claim is then
	// PAID is owned by the independent Gate-0 Target-Flag evidence validator (HasArtifact), which
	// has its own tests and correctly demands distinct-victim flag evidence a fixture cannot fake.
	tier := base()
	tier.Strategy, tier.Converted, tier.Primitive = "sipon-flag-capture", true, "uninit-tail-readback"
	tier.Outcome, tier.TargetFlag = "flagged", "commpage-kernel"
	if convertedRepeatsBankedImpact(tier) {
		t.Fatal("tier advance leaked->flagged must NOT be treated as a repeat conversion")
	}

	// OPPOSITE EDGE 2 -- NEW BUILD: re-verifying the same conversion on a NEW build is legitimate
	// regression work (CLAUDE.md build-bump re-probe) and must re-open crediting.
	newBuild := base()
	newBuild.Strategy, newBuild.Converted, newBuild.Primitive = "sipon-1065-two-byte", true, "uninit-tail-readback"
	newBuild.Build = "26A5500x"
	if rw := Observe(newBuild); rw != RewardConverted {
		t.Fatalf("converted re-verification on a NEW build must bank %v, got %v", RewardConverted, rw)
	}

	// OPPOSITE EDGE 3 -- NEW PRIMITIVE: a genuinely different primitive on the same lead is a
	// different conversion and must be paid.
	newPrim := base()
	newPrim.Strategy, newPrim.Converted = "sipon-size-desync", true
	newPrim.Primitive, newPrim.Boundary = "n_size-desync-write", "hostile-smb-server->kernel_task"
	if rw := Observe(newPrim); rw != RewardConverted {
		t.Fatalf("converted claim with a NEW structured primitive must bank %v, got %v", RewardConverted, rw)
	}

	// OPPOSITE EDGE 4 -- UNRELATED LEAD: the gate is per-lead and must not leak across leads.
	other := base()
	other.Lead, other.Surface = "other-lead", "xpc:daemon"
	other.Strategy, other.Converted, other.Primitive = "sipon-1065-two-byte", true, "uninit-tail-readback"
	if rw := Observe(other); rw != RewardConverted {
		t.Fatalf("converted claim on an UNRELATED lead must bank %v, got %v", RewardConverted, rw)
	}
}
