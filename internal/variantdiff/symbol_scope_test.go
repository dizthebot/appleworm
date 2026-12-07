package variantdiff

import "testing"

func fp(image, symbol string) IPSWFunctionFingerprint {
	return IPSWFunctionFingerprint{Image: image, Symbol: symbol, BytesSHA256: symbol + "-hash"}
}

// A symbol scope must keep only the named leaves (underscore-tolerant,
// case-insensitive, substring for mangled C++), while retaining header/pseudo
// fingerprints the admission channel keys off.
func TestFilterFingerprintsBySymbolKeepsNamedAndHeaders(t *testing.T) {
	fns := []IPSWFunctionFingerprint{
		fp("ImageIO", "_CGImageCreateByScaling"),
		fp("ImageIO", "_unrelatedHelper"),
		fp("ImageIO", "__ZN3foo7scalingEv"), // mangled, contains "scaling"
		fp("ImageIO", ""),                   // header/pseudo fingerprint
	}
	got := filterFingerprintsBySymbol(fns, []string{"CGImageCreateByScaling", "scaling"})
	var names []string
	for _, f := range got {
		names = append(names, f.Symbol)
	}
	// Expect the exact leaf, the mangled substring match, and the empty-symbol header.
	if len(got) != 3 {
		t.Fatalf("want 3 retained (named + mangled + header), got %d: %v", len(got), names)
	}
	for _, f := range got {
		if f.Symbol == "_unrelatedHelper" {
			t.Fatalf("unrelated leaf must be filtered out: %v", names)
		}
	}
}

// Opposite edge: an empty wanted set is a no-op so unscoped runs are unchanged.
func TestFilterFingerprintsBySymbolEmptyIsNoop(t *testing.T) {
	fns := []IPSWFunctionFingerprint{fp("A", "_x"), fp("A", "_y")}
	got := filterFingerprintsBySymbol(fns, nil)
	if len(got) != 2 {
		t.Fatalf("empty wanted must not filter: got %d", len(got))
	}
	got = filterFingerprintsBySymbol(fns, []string{"   ", "_"})
	if len(got) != 2 {
		t.Fatalf("whitespace/underscore-only wanted must not filter: got %d", len(got))
	}
}

// SAFETY INVARIANT: a symbol-scoped run NEVER reports full coverage, even when
// every image resolved and nothing was found. Otherwise an empty lead set from a
// subset-of-functions diff would be read as a clean negative and could mark a
// $100K CVE row diffed/dead. This is the must-still-fail guard: if a future edit
// lets symbolsScoped collapse to "complete", a scoped-clean run silently buries
// the row.
func TestCompletionStatusSymbolScopedNeverComplete(t *testing.T) {
	complete := ImageAdmission{Requested: []string{"ImageIO"}, ResolvedDSC: []string{"ImageIO"}}
	if got := complete.CompletionStatus(true, true); got != CompletionStatusPartialSymbols {
		t.Fatalf("symbol-scoped fully-resolved run must be partial-symbol-scope, got %q", got)
	}
	if got := complete.CompletionStatus(false, true); got != CompletionStatusPartialSymbols {
		t.Fatalf("symbol-scoped (no image scope) run must be partial-symbol-scope, got %q", got)
	}
	// Neighboring valid behavior still holds: without symbol scope the prior
	// image-scope semantics are unchanged.
	if got := complete.CompletionStatus(true, false); got != CompletionStatusComplete {
		t.Fatalf("unscoped fully-resolved run must stay complete, got %q", got)
	}
	partial := ImageAdmission{Requested: []string{"ImageIO", "Absent"}, ResolvedDSC: []string{"ImageIO"}, Unresolved: []string{"Absent"}}
	if got := partial.CompletionStatus(true, false); got != CompletionStatusPartialImages {
		t.Fatalf("image-scoped unresolved run must stay partial-image-admission, got %q", got)
	}
	// And the new status is distinct from the "empty == dead" sentinel every
	// consumer gates on.
	if CompletionStatusPartialSymbols == CompletionStatusComplete {
		t.Fatal("partial-symbol-scope must not equal complete")
	}
}
