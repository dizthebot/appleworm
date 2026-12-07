package variantdiff

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Ground truth: JavaScriptCore
// JSC::Yarr::YarrGenerator<YarrJITDefaultRegisters>::matchBackreference, the leaf
// Apple fixed for CVE-2026-43740 (macOS 26.5.2 / Safari, "disclosure of process
// memory"). 25F80 0x1a3b3a6a0 (367 instructions) -> 25F84 0x1a3b4ada8 (362).
// testdata bodies are the `ipsw dyld disass` output captured for the lead
// yield_apple-cve-cve-2026-43740-safari-26-5-2-webkit:
//
//	jsc_25F80_matchBackreference.txt sha256 37d3f92894c2e04f99d3d43732083f050b7dda7c0b3528f660460093e273036d
//	jsc_25F84_matchBackreference.txt sha256 de3442ac0e972d56ed2a0e1337e923b116a075cb45e00a9ceea37cc6104ce459
func loadMatchBackreferenceBodies(t *testing.T) (string, string) {
	t.Helper()
	oldBytes, err := os.ReadFile(filepath.Join("testdata", "jsc_25F80_matchBackreference.txt"))
	if err != nil {
		t.Fatalf("read 25F80 body: %v", err)
	}
	newBytes, err := os.ReadFile(filepath.Join("testdata", "jsc_25F84_matchBackreference.txt"))
	if err != nil {
		t.Fatalf("read 25F84 body: %v", err)
	}
	return string(oldBytes), string(newBytes)
}

// The exact fix site, verbatim from the two bodies above. N-1 computes argument 1
// as checkedOffset - inputPosition behind a Checked<unsigned> underflow trap; N
// passes the constant 0.
const (
	computedArgCallSite = `0x1a3b3a864:  28 7b 40 b9   ldr	w8, [x25, #0x78]
0x1a3b3a868:  c9 2a 40 b9   ldr	w9, [x22, #0x28]
0x1a3b3a86c:  01 01 09 6b   subs	w1, w8, w9
0x1a3b3a870:  e3 1e 00 54   b.lo	0x1a3b3ac4c
0x1a3b3a874:  e0 03 13 aa   mov	x0, x19
0x1a3b3a878:  c2 00 80 52   mov	w2, #0x6
0x1a3b3a87c:  03 01 80 52   mov	w3, #0x8
0x1a3b3a880:  5f ea ff 97   bl	0x1a3b351fc`

	constantArgCallSite = `0x1a3b4af6c:  e0 03 13 aa   mov	x0, x19
0x1a3b4af70:  01 00 80 52   mov	w1, #0
0x1a3b4af74:  c2 00 80 52   mov	w2, #0x6
0x1a3b4af78:  03 01 80 52   mov	w3, #0x8
0x1a3b4af7c:  89 ea ff 97   bl	0x1a3b459a0`
)

// TestConstantFoldedCallArgIsInvisibleToGuardFamilies pins the ROOT CAUSE this
// signal exists for. Without it the CVE-2026-43740 pair presents zero added guard
// sites, zero removed guard families, zero added field constraints and an empty
// predicate delta, so the changed function is dropped before ranking.
func TestConstantFoldedCallArgIsInvisibleToGuardFamilies(t *testing.T) {
	oldDisasm, newDisasm := loadMatchBackreferenceBodies(t)

	oldSites := detectIPSWGuardSites(oldDisasm)
	newSites := detectIPSWGuardSites(newDisasm)
	if got := addedIPSWGuardSites(oldSites, newSites); len(got) != 0 {
		t.Fatalf("guard families should see no added site for this fix, got %d", len(got))
	}
	oldCounts := detectIPSWGuardPatternCounts(oldDisasm)
	newCounts := detectIPSWGuardPatternCounts(newDisasm)
	if got := realRemovedIPSWGuardPatterns(removedIPSWGuardSites(oldSites, newSites), oldCounts, newCounts); len(got) != 0 {
		t.Fatalf("guard families should see no removed family for this fix, got %v", got)
	}
	if got := addedIPSWFieldConstraints(detectIPSWFieldConstraints(oldDisasm), detectIPSWFieldConstraints(newDisasm)); len(got) != 0 {
		t.Fatalf("no field constraint moved, got %v", got)
	}
	if !detectPredicateTermDelta(oldDisasm, newDisasm).Empty() {
		t.Fatal("predicate delta should be empty for this fix")
	}
}

// TestAddedConstantFoldedCallArgOnRealCVEPair is the GREEN half: the new signal
// admits the fix, and it admits exactly the one call site Apple changed.
func TestAddedConstantFoldedCallArgOnRealCVEPair(t *testing.T) {
	oldDisasm, newDisasm := loadMatchBackreferenceBodies(t)

	added := addedIPSWConstantFoldedCallArgSites(oldDisasm, newDisasm)
	if len(added) != 1 {
		t.Fatalf("want exactly the one folded call site, got %d: %v", len(added), added)
	}
	const want = "constant-folded-call-arg:a1=0,a2=6,a3=8"
	if added[0].Signature != want {
		t.Fatalf("signature = %q, want %q", added[0].Signature, want)
	}
	if added[0].Pattern != ipswConstantFoldedCallArgPattern {
		t.Fatalf("pattern = %q", added[0].Pattern)
	}
	if !ipswGuardPatternIsRealGuard(added[0].Pattern) {
		t.Fatal("constant-folded-call-arg must rank as a real guard, not a branch-changed demotion")
	}
	patterns := ipswGuardPatternsFromSites(added)
	if len(patterns) != 1 || patterns[0] != ipswConstantFoldedCallArgPattern {
		t.Fatalf("pattern order must carry the family or Added stays empty: %v", patterns)
	}
	// The idiom must never be suppressed as compiler codegen.
	if ipswAddedGuardIsBenignJumpTableCodegen(added, oldDisasm, newDisasm) {
		t.Fatal("fold site must not be suppressed as if-chain->jump-table codegen")
	}
	if ipswAddedGuardIsArithmeticNoise(added, oldDisasm, newDisasm) {
		t.Fatal("fold site must not be suppressed as weak-immediate arithmetic noise")
	}
}

// TestAddedConstantFoldedCallArgRejectsNonFolds is the adversarial half: the
// signal must stay silent on the neighbouring shapes that are NOT the fix idiom.
func TestAddedConstantFoldedCallArgRejectsNonFolds(t *testing.T) {
	oldDisasm, newDisasm := loadMatchBackreferenceBodies(t)

	t.Run("identical bodies", func(t *testing.T) {
		if got := addedIPSWConstantFoldedCallArgSites(newDisasm, newDisasm); len(got) != 0 {
			t.Fatalf("an unchanged body has no fold, got %v", got)
		}
		if got := addedIPSWConstantFoldedCallArgSites(oldDisasm, oldDisasm); len(got) != 0 {
			t.Fatalf("an unchanged body has no fold, got %v", got)
		}
	})

	t.Run("reverse direction is not a fold", func(t *testing.T) {
		// N-1 constant -> N computed is a LOST constant, not a gained one. The added
		// side must not claim it (the removal side owns that class).
		if got := addedIPSWConstantFoldedCallArgSites(newDisasm, oldDisasm); len(got) != 0 {
			t.Fatalf("un-folding must not register as an added fold, got %v", got)
		}
	})

	t.Run("constant value change only", func(t *testing.T) {
		// Same argument indexes, one immediate re-tuned: a disagreeing shared index
		// matches no prior site, so nothing is emitted.
		changed := strings.Replace(constantArgCallSite, "mov	w2, #0x6", "mov	w2, #0x9", 1)
		if changed == constantArgCallSite {
			t.Fatal("fixture rewrite did not apply")
		}
		if got := addedIPSWConstantFoldedCallArgSites(constantArgCallSite, changed); len(got) != 0 {
			t.Fatalf("a re-tuned constant is not a fold, got %v", got)
		}
	})

	t.Run("below the two-constant anchor", func(t *testing.T) {
		// A lone `mov w0,#0` before a call is ubiquitous and carries no identity.
		lone := `0x100000000:  01 00 80 52   mov	w0, #0
0x100000004:  89 ea ff 97   bl	0x100001000`
		if got := detectIPSWCallArgConstantSites(splitDisasmLines(lone)); len(got) != 0 {
			t.Fatalf("a single constant argument is not a comparable shape, got %v", got)
		}
	})

	t.Run("computed argument is not a constant", func(t *testing.T) {
		sites := detectIPSWCallArgConstantSites(splitDisasmLines(computedArgCallSite))
		if len(sites) != 1 {
			t.Fatalf("want one site, got %d", len(sites))
		}
		if strings.Contains(sites[0].Signature, "a1=") {
			t.Fatalf("argument 1 is computed by subs and must not be read as a constant: %q", sites[0].Signature)
		}
	})

	t.Run("an earlier mov cannot overwrite a later computation", func(t *testing.T) {
		// `mov w1,#0` followed by a `subs w1,...` that recomputes the same index must
		// resolve to COMPUTED: the last writer in program order wins.
		shadowed := `0x100000000:  01 00 80 52   mov	w1, #0
0x100000004:  28 7b 40 b9   ldr	w8, [x25, #0x78]
0x100000008:  01 01 09 6b   subs	w1, w8, w9
0x10000000c:  c2 00 80 52   mov	w2, #0x6
0x100000010:  03 01 80 52   mov	w3, #0x8
0x100000014:  89 ea ff 97   bl	0x100001000`
		sites := detectIPSWCallArgConstantSites(splitDisasmLines(shadowed))
		if len(sites) != 1 {
			t.Fatalf("want one site, got %d", len(sites))
		}
		if strings.Contains(sites[0].Signature, "a1=") {
			t.Fatalf("shadowed constant must not be read as the argument source: %q", sites[0].Signature)
		}
	})

	t.Run("provenance stops at the previous call", func(t *testing.T) {
		// Constants set before an intervening `bl` belong to THAT call, not this one.
		crossing := `0x100000000:  c2 00 80 52   mov	w2, #0x6
0x100000004:  03 01 80 52   mov	w3, #0x8
0x100000008:  89 ea ff 97   bl	0x100002000
0x10000000c:  01 00 80 52   mov	w1, #0
0x100000010:  89 ea ff 97   bl	0x100001000`
		for _, site := range detectIPSWCallArgConstantSites(splitDisasmLines(crossing)) {
			if strings.Contains(site.Signature, "a2=6") && strings.Contains(site.Signature, "a1=0") {
				t.Fatalf("argument provenance leaked across an intervening call: %q", site.Signature)
			}
		}
	})

	t.Run("vector registers are not argument registers", func(t *testing.T) {
		// canonicalARMRegister would canonicalize d0/v0 to "0" and collide with x0.
		for _, operand := range []string{"d0", "v0", "s1", "q2", "x19", "w28", "sp"} {
			if idx := ipswARMArgumentRegisterIndex(operand); idx >= 0 {
				t.Fatalf("%q must not resolve to argument index %d", operand, idx)
			}
		}
		for operand, want := range map[string]int{"x0": 0, "w1": 1, "x7": 7} {
			if idx := ipswARMArgumentRegisterIndex(operand); idx != want {
				t.Fatalf("%q resolved to %d, want %d", operand, idx, want)
			}
		}
	})

	t.Run("immediate spelling is one identity", func(t *testing.T) {
		hex := strings.Replace(constantArgCallSite, "mov	w3, #0x8", "mov	w3, #8", 1)
		if hex == constantArgCallSite {
			t.Fatal("fixture rewrite did not apply")
		}
		a := detectIPSWCallArgConstantSites(splitDisasmLines(constantArgCallSite))
		b := detectIPSWCallArgConstantSites(splitDisasmLines(hex))
		if len(a) != 1 || len(b) != 1 || a[0].Signature != b[0].Signature {
			t.Fatalf("#0x8 and #8 must share one identity: %v vs %v", a, b)
		}
	})
}

// TestRefineAdmitsConstantFoldedCallArgLead is the end-to-end half: the real pair
// must now survive refinement and land as a guard-added memory-safety lead, and
// an unchanged body must still be dropped.
func TestRefineAdmitsConstantFoldedCallArgLead(t *testing.T) {
	oldDisasm, newDisasm := loadMatchBackreferenceBodies(t)
	const symbol = "__ZN3JSC4Yarr13YarrGeneratorINS0_23YarrJITDefaultRegistersEE18matchBackreferenceE"
	const image = "/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore"

	change := ipswFunctionChange{
		Old:  IPSWFunctionFingerprint{Image: image, Symbol: symbol, Address: "0x1a3b3a6a0"},
		New:  IPSWFunctionFingerprint{Image: image, Symbol: symbol, Address: "0x1a3b4ada8"},
		Rank: 0.6,
	}
	lead := LeadRef{ID: "cfa-e2e", LeadType: "patched_function", TargetBinary: image, ChangedFunction: symbol, Confidence: 0.5, Rank: 0.6}

	refineWith := func(oldBody string) ([]LeadRef, bool) {
		return refineIPSWCrossVersionLeadsWithDisassembly(
			[]LeadRef{lead},
			[]ipswFunctionChange{change},
			map[string]IPSWFunctionFingerprint{},
			func(cacheLabel string, fn IPSWFunctionFingerprint) (string, error) {
				if cacheLabel == "old" {
					return oldBody, nil
				}
				return newDisasm, nil
			},
		)
	}

	refined, deliberate := refineWith(oldDisasm)
	if !deliberate {
		t.Fatal("refinement must be deliberate when both bodies disassemble")
	}
	if len(refined) != 1 {
		t.Fatalf("the CVE-2026-43740 leaf must survive refinement, got %d leads", len(refined))
	}
	got := refined[0]
	if !strings.Contains(got.Metadata["guard_patterns_added"], ipswConstantFoldedCallArgPattern) {
		t.Fatalf("guard_patterns_added = %q", got.Metadata["guard_patterns_added"])
	}
	if !containsString(got.Tags, "guard-added") {
		t.Fatalf("tags = %v, want guard-added (not branch-changed)", got.Tags)
	}
	if got.Rank <= lead.Rank {
		t.Fatalf("rank must be promoted, got %v from %v", got.Rank, lead.Rank)
	}

	// Opposite edge: an unchanged body has no fold and must still be dropped, so
	// widening the gate cannot flood the queue with untouched functions.
	if dropped, _ := refineWith(newDisasm); len(dropped) != 0 {
		t.Fatalf("an unchanged body must still be dropped, got %d leads", len(dropped))
	}
}
