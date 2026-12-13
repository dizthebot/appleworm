package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// The deterministic variant-triage executor re-marks a diffed row "diffed/needs-reach" citing only
// the triage index it rendered. Certification reads the cited evidence, and the index never carries
// the diff body, so every com.apple.kernel row failed "requires a structured XNU-core analysis
// section" although its diff artifact has one (live 2026-12-13: CVE-2026-43809/43810/43814 failed
// invalid-command within minutes; 137 kernel rows sit at diffed/needs-triage).
func triageMarkFixture(t *testing.T, diffBody string) (*appleCVEVariantTriageIntent, intelligence.AppleCVEMatrixRow) {
	t.Helper()
	dir := t.TempDir()
	diff := filepath.Join(dir, "26A434__26B118.txt")
	triage := filepath.Join(dir, "triage.md")
	if err := os.WriteFile(diff, []byte(diffBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(triage, []byte("# APPLEWORM Apple CVE Variant Triage Index\nlead: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	intent := &appleCVEVariantTriageIntent{LeadKey: "apple-cve-x-kernel", SourceEvidence: diff, TriageArtifact: triage}
	row := intelligence.AppleCVEMatrixRow{LeadKey: intent.LeadKey, DiffEvidence: diff + " (image=com.apple.kernel)", TargetImages: []string{"com.apple.kernel"}}
	return intent, row
}

const kernelRankedDiff = "+84     2936->3020  kernel           _decmpfs_decompress_file funcs=1->1\n"

func TestVariantTriageMarkEvidenceKeepsKernelDiffCertifiable(t *testing.T) {
	intent, row := triageMarkFixture(t, kernelRankedDiff)
	if kind, _ := appleCVEDiffCertificationBlocker(intent.TriageArtifact, row.TargetImages); kind != appleCVEDiffCertificationKindXNUCoreEmpty {
		t.Fatalf("precondition: the triage index alone must fail XNU-core certification, got %q", kind)
	}
	ev := appleCVEVariantTriageMarkEvidence(intent, row)
	if kind, detail := appleCVEDiffCertificationBlocker(ev, row.TargetImages); kind == appleCVEDiffCertificationKindXNUCoreEmpty {
		t.Fatalf("triage mark evidence %q must cite the source diff so XNU-core certification reads it: %s", ev, detail)
	}
	if f := strings.Fields(ev); len(f) == 0 || f[0] != intent.TriageArtifact {
		t.Fatalf("the triage index must stay the first (primary) evidence token: %q", ev)
	}
	intent.SourceEvidence = appleCVEVariantTriageInlineEvidenceRef
	if kind, _ := appleCVEDiffCertificationBlocker(appleCVEVariantTriageMarkEvidence(intent, row), row.TargetImages); kind == appleCVEDiffCertificationKindXNUCoreEmpty {
		t.Fatal("inline-source triage must cite the row's diff evidence too")
	}
}

// OPPOSITE EDGE: citing the source never launders a diff that lacks the section.
func TestVariantTriageMarkEvidenceDoesNotLaunderSectionlessDiff(t *testing.T) {
	intent, row := triageMarkFixture(t, "+12  248->260  com.apple.driver.X  _foo funcs=1->1\n")
	if kind, _ := appleCVEDiffCertificationBlocker(appleCVEVariantTriageMarkEvidence(intent, row), row.TargetImages); kind != appleCVEDiffCertificationKindXNUCoreEmpty {
		t.Fatalf("a kernel row whose diff has no XNU-core section must still be refused, got %q", kind)
	}
}
