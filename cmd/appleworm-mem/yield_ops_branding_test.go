package main

import "testing"

// The App Sandbox probe scaffold is copied into Apple-facing packages (apple/xcode-poc). Its default
// output must pass the same branding check package-lint applies, or every package built from it fails
// lint by construction and burns a repair cycle (live 2026-12-14: package 1797219540 drafted with
// "APPLEWORM Sandbox Probe" in Info.plist). The test reuses the lint's own checker so generator and
// linter cannot drift.
func TestSandboxProbeScaffoldDefaultsPassPoCBrandingLint(t *testing.T) {
	dir := t.TempDir()
	if _, err := xcodeHarnessPlanForDir(dir, "", "", "", true); err != nil {
		t.Fatalf("scaffold: %v", err)
	}
	if issues := packageAppleFacingPoCBrandingIssues(dir); len(issues) != 0 {
		t.Fatalf("default sandbox probe scaffold fails package-lint branding: %v", issues)
	}
}
