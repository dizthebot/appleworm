package learning

import "testing"

// TestClassifyBrowserSandboxChainHomesToBrowserEscape pins the crit-steer Phase-1
// fix: a browser-sandbox-escape CHAIN lead must home to the flag-capable
// browser-sandbox-escape class, not be swallowed by tcc/sandbox-data's bare
// "sandbox" alternative (which zeroed its flag-capable reward/census signal).
func TestClassifyBrowserSandboxChainHomesToBrowserEscape(t *testing.T) {
	if got := classify("browser-sandbox-chain"); got != "browser-sandbox-escape" {
		t.Fatalf("classify(browser-sandbox-chain)=%q, want browser-sandbox-escape", got)
	}
	if got := AdmissibleCoverageClass("browser-sandbox-chain", "research-intel-browser-webcontent-sandbox-escape-reward-lane"); got != "browser-sandbox-escape" {
		t.Fatalf("AdmissibleCoverageClass(browser-sandbox-chain...)=%q, want browser-sandbox-escape", got)
	}
	if !IsFlagCapableClass(classify("browser-sandbox-chain")) {
		t.Fatal("reclassified browser-sandbox-chain must be flag-capable")
	}
	// Regression controls: unrelated classes must NOT move.
	controls := map[string]string{
		"sideeffect-tcc-documentrevisions": "tcc/sandbox-data",
		"spotlight-mdquery-contents":       "tcc/sandbox-data",
		"exr-codec-oob":                    "memory-safety-codec",
		"nfs-vnop-reclaim-uaf":             "lifetime-uaf",
		"iokit-externalmethod-kext":        "kernel-memory-corruption",
	}
	for in, want := range controls {
		if got := classify(in); got != want {
			t.Fatalf("regression: classify(%q)=%q, want %q (Phase-1 must not move unrelated classes)", in, got, want)
		}
	}
}
