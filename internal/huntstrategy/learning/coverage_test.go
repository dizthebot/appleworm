package learning

import (
	"strings"
	"testing"
)

func TestCoverageFlagsUnderExplored(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 5; i++ {
		RecordOutcome(AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Outcome: "parsed"})
	}
	s := CoverageSummary()
	if !strings.Contains(s, "memory-safety-codec: 5") {
		t.Fatalf("codec class should tally 5:\n%s", s)
	}
	if !strings.Contains(s, "UNDER-EXPLORED") || !strings.Contains(s, "tcc/sandbox-data") {
		t.Fatalf("never-tried tcc class must be flagged under-explored:\n%s", s)
	}
}

func TestCoverageSummaryUsesCoverageCells(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 4; i++ {
		RecordCoverage("type-confusion", "runtime-trace", "CoreFoo:decode", "25F80", "parsed", false, "", "", int64(i+1))
	}
	s := CoverageSummary()
	if !strings.Contains(s, "type-confusion: 4") {
		t.Fatalf("coverage summary should tally rolled-up coverage attempts:\n%s", s)
	}
}

func TestClassify(t *testing.T) {
	for surface, want := range map[string]string{
		"sideeffect:tcc": "tcc/sandbox-data",
		"Safari / WebKit / JavaScriptCore / WebContent / GPU broker sandbox": "browser-sandbox-escape",
		"AWDL / AirDrop / sharingd / wirelessproxd / rapportd / Continuity":  "wireless-proximity-0click",
		"XNU / IOKit / DriverKit kernel primitive conversion":                "kernel-primitive-conversion",
		"AMFI / task_for_pid task-port-entitlement-overgrant-process-memory": "entitlement-confused-deputy",
		"XPC services / launchd helpers xpc-jop-sandbox-pivot":               "xpc-jop-sandbox-pivot",
		"Private Cloud Compute / PCC request data boundary":                  "pcc-boundary-impact",
		"fuzz:exr":           "memory-safety-codec",
		"crashwatch:Hydra":   "memory-safety-codec",
		"lead:type-confused": "type-confusion",
		"Authorization Services auth-bypass state machine": "auth-bypass",
		"MIE mitigation-bypass controlled write":           "mie-bypass",
		"weird:thing":                                      "other",
	} {
		if got := classify(surface); got != want {
			t.Errorf("classify(%q)=%q want %q", surface, got, want)
		}
	}
}

func TestHighPayoutCoverageVocabulary(t *testing.T) {
	for _, class := range []string{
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
		"auth-bypass",
		"mie-bypass",
	} {
		if !validCoverageClass(class) {
			t.Fatalf("%q should be a valid high-payout coverage class", class)
		}
	}
	if !CoverageMethods["exploit-escalation"] {
		t.Fatal("exploit-escalation should be a valid coverage method")
	}
}

// TestDeferredMetadataTrustInversionClassIsAdditive pins the class added 2026-10-16 after the
// PwnEscape write-up: an offset that authorizes a deferred write is validated in one coordinate
// frame and consumed in another after the bytes it lands on were already trusted. There is no
// thread race, so race-toctou cannot express it, and without a typed class no wall record can
// list it under "bug classes NOT attempted".
func TestDeferredMetadataTrustInversionClassIsAdditive(t *testing.T) {
	const class = DeferredMetadataTrustInversionClass
	if !validCoverageClass(class) {
		t.Fatalf("%q must be an admissible coverage class", class)
	}
	if got := classify(class + ":xnu:bsd/skywalk"); got != class {
		t.Fatalf("classify = %q, want %q", got, class)
	}
	// Appended last: inputs an earlier matcher owned keep their class.
	for surface, want := range map[string]string{
		"semantic-toctou:checksum": "race-toctou",
		"double-fetch:iokit":       "race-toctou",
		"uaf:reclaim":              "lifetime-uaf",
	} {
		if got := classify(surface); got != want {
			t.Fatalf("classify(%q) = %q, want %q", surface, got, want)
		}
	}
	if classBaseScore(class) <= classBaseScore("unlisted-class") {
		t.Fatalf("classBaseScore(%q) must rank above the default", class)
	}
}
