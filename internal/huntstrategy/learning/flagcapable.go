package learning

import "strings"

// flagCapableClasses is the SINGLE SOURCE OF TRUTH for the admissible coverage
// classes whose primitives can realistically reach a Target-Flag capture /
// crit-tier payout rung: attacker-controlled write ADDRESS, pointer leak,
// UAF-with-controlled-reclaim, controlled-index OOB, or a sandbox/0-click
// escape. Codec and parser memory-safety classes produce linear / fixed-offset
// primitives that are flag-INCAPABLE and are deliberately excluded (evidence:
// project-appleworm-crit-landing-funnel-diagnosis-2026-11-05 — 0 flag captures while
// ~900 cycles poured into flag-incapable codec/parser work).
//
// Selection, steering, and reward code MUST key off this set only; never
// re-type the list elsewhere (single-source-of-truth rule). Every entry MUST be
// a member of CoverageClassNames(); TestFlagCapableClassesAreAdmissibleWinClasses
// enforces that so the set can never drift from winClasses.
var flagCapableClasses = []string{
	"browser-sandbox-escape",
	"wireless-proximity-0click",
	"0-click-proximity-parser",
	"0-click-victim-artifact-template",
	"kernel-memory-corruption",
	"kernel-primitive-conversion",
	"kernel-groom-matrix",
	"kernel-grammar-harness",
	"kernel-reachability-workflow",
	"mach-port-primitive-conversion",
	"heap-grooming",
	"xpc-jop-sandbox-pivot",
	"entitlement-confused-deputy",
	"pcc-boundary-impact",
	"sandbox-escape",
	"type-confusion",
	"lifetime-uaf",
	"auth-bypass",
	"mie-bypass",
}

var flagCapableClassSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(flagCapableClasses))
	for _, c := range flagCapableClasses {
		m[c] = struct{}{}
	}
	return m
}()

// FlagCapableClasses returns a copy of the single-source flag-capable class set.
func FlagCapableClasses() []string {
	out := make([]string, len(flagCapableClasses))
	copy(out, flagCapableClasses)
	return out
}

// IsFlagCapableClass reports whether an admissible coverage class can reach a
// Target-Flag capture / crit-tier payout rung. Input is trimmed; unknown or
// codec/parser classes return false.
func IsFlagCapableClass(class string) bool {
	_, ok := flagCapableClassSet[strings.TrimSpace(class)]
	return ok
}
