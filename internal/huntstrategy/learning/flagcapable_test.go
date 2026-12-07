package learning

import "testing"

// TestFlagCapableClassesAreAdmissibleWinClasses drift-guards the single-source
// flag-capable set against the admissible win-class vocabulary. If winClasses
// renames or drops a class, this fails instead of silently keying steering off
// a dead class name.
func TestFlagCapableClassesAreAdmissibleWinClasses(t *testing.T) {
	admissible := map[string]struct{}{}
	for _, n := range CoverageClassNames() {
		admissible[n] = struct{}{}
	}
	got := FlagCapableClasses()
	if len(got) == 0 {
		t.Fatal("flag-capable class set is empty")
	}
	for _, c := range got {
		if _, ok := admissible[c]; !ok {
			t.Fatalf("flag-capable class %q absent from CoverageClassNames() (drift from winClasses)", c)
		}
		if !IsFlagCapableClass(c) {
			t.Fatalf("IsFlagCapableClass(%q)=false, want true", c)
		}
	}
	// Codec/parser/data-only classes must stay flag-INCAPABLE (linear / fixed
	// offset primitives cannot capture a Target Flag).
	for _, c := range []string{"memory-safety-codec", "parser-memory-safety", "tcc/sandbox-data", "integer-overflow", "render-materialization", "info-leak/aslr"} {
		if IsFlagCapableClass(c) {
			t.Fatalf("class %q must not be flag-capable", c)
		}
	}
	if IsFlagCapableClass("") || IsFlagCapableClass("nonexistent-class") {
		t.Fatal("empty/unknown class must not be flag-capable")
	}
}
