package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// A distinct finding whose report CITES a sibling submitted surface to argue non-duplication
// must NOT be terminally suppressed (the ImageIO ETC OOB-write vs the sent ETC OOB-read).
// Terminal dedup keys off the package TYPED identity, never the report prose (HARD RULE).
func TestPackageLintSubmittedSurfaceUsesTypedIdentityNotProse(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeStandingProtectionLedgerForTest(t, filepath.Join(dataDir, "submitted_surfaces.json"), "submitted-surfaces", "imageio etc ktx unchecked offset commpage read")
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	// (A) prose-only citation -> typed identity (dir base) distinct -> must NOT suppress.
	proseDir := filepath.Join(t.TempDir(), "1791985199-imageio-etc-xpc-unclamped-length-write")
	if err := os.MkdirAll(proseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	report := "# ImageIO ETC decode-output OOB write via lengths[0]\n\nThis is NOT a duplicate of the submitted imageio etc ktx unchecked offset commpage read bug (package 1789022490-imageio-etc-commpage-arbitrary-read): different field (length vs offset), different direction (write vs read).\n"
	if err := writePackageLintTestFile(t, proseDir, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := strings.Join(packageLintIssues(proseDir), "\n"); strings.Contains(issues, "submitted/dead") {
		t.Fatalf("distinct finding citing a sibling in prose must NOT be terminally suppressed; issues=%q", issues)
	}

	// (B) typed identity (dir base) IS the submitted surface -> must still suppress.
	dupDir := filepath.Join(t.TempDir(), "1799999999-imageio-etc-ktx-unchecked-offset-commpage-read")
	if err := os.MkdirAll(dupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, dupDir, "REPORT.md", []byte("# unrelated body text\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := strings.Join(packageLintIssues(dupDir), "\n"); !strings.Contains(issues, "submitted/dead") {
		t.Fatalf("a package whose typed identity matches a submitted surface must still be suppressed; issues=%q", issues)
	}
}
