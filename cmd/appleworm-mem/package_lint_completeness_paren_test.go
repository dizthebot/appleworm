package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Live 2026-12-14 (submissions/1797219540-*): the MISSING line "codesign-entitlements proof
// (evidence/codesign_entitlements.txt)" kept blocking gated-review after the file was packaged,
// because the reference token was taken with its leading "(" delimiter, so the doctor sweep could
// never auto-resolve the lint-blocked hold.
func TestPackageLintCompletenessParenthesizedReferenceRederived(t *testing.T) {
	pkg := filepath.Join(t.TempDir(), "submissions", "1799000002-paren-completeness-ref")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "gated-review", "awaiting red-team")
	files := map[string]string{
		"REPORT.md":                          "# Finding\n\nImpact: sandbox escape.\n\nRuntime artifact: evidence/crash.ips\n",
		"EVIDENCE_MANIFEST.txt":              "- evidence/crash.ips: crash\n- poc/exploit.zsh: poc\n- evidence/codesign_entitlements.txt: entitlements\n",
		"evidence/crash.ips":                 `{"procName":"APPLEWORMVictim"}`,
		"poc/exploit.zsh":                    "#!/bin/zsh\n",
		"evidence/codesign_entitlements.txt": "[Dict]\n",
		"COMPLETENESS.txt":                   "APPLEWORM package completeness — INCOMPLETE\n\nMISSING (agent must complete before red-team):\n  - codesign-entitlements proof (evidence/codesign_entitlements.txt)\n\nGate-4 set: REPORT.md + PoC source + runtime artifact.\n",
	}
	for name, body := range files {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if issues := packageLintIssuesForStatus(pkg, "gated-review"); containsIssue(issues, "COMPLETENESS.txt MISSING") {
		t.Fatalf("parenthesized reference to a packaged file must not block, got:\n%v", issues)
	}
	if err := os.RemoveAll(packageLintTestPath(pkg, "evidence/codesign_entitlements.txt")); err != nil {
		t.Fatal(err)
	}
	if issues := packageLintIssuesForStatus(pkg, "gated-review"); !containsIssue(issues, "COMPLETENESS.txt MISSING: codesign-entitlements proof") {
		t.Fatalf("a genuinely missing parenthesized reference must still block, got:\n%v", issues)
	}
}
