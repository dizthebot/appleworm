package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

const kfdKext = "com.apple.driver.CoreStorage"

func kfdSetup(t *testing.T, artifact string) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	if artifact != "" {
		writeTestFile(t, filepath.Join(dir, filepath.FromSlash(kpArtifactRel)), artifact)
	}
}

func kfdRow(evidence string, targets ...string) intelligence.AppleCVEMatrixRow {
	row := kpRow()
	row.Status = "diffed"
	row.StatusSubstatus = "needs-triage"
	row.TargetImages = targets
	row.DiffEvidence = evidence
	return row
}

func kfdPythonEvidence(kext string) string {
	return kpArtifactRel + " (image=" + kext + ")"
}

func kfdGoJoinEvidence(kext string) string {
	return autoDiffJoinKernelEvidence(kpVersion, []string{kext}, autoDiffJoinKernelMatch{
		Artifact: kpArtifactRel,
		Pair:     "26A434__26B118",
		Matched:  []string{kext},
		Semantic: map[string]int{kext: 3},
		Functions: map[string][]string{kext: {
			"__ZN19CoreStoragePhysical10readHeaderEv",
			"__ZN19CoreStoragePhysical5startEP9IOService",
		}},
	})
}

func kfdAnalyze(t *testing.T, row intelligence.AppleCVEMatrixRow) appleCVEVariantTriageAnalysis {
	t.Helper()
	ref, source, ok := appleCVEVariantTriageEvidenceSource(row)
	if !ok {
		t.Fatal("no evidence source for row")
	}
	return analyzeAppleCVEVariantTriageEvidence(row, &appleCVEVariantTriageIntent{
		LeadKey: row.LeadKey, SourceEvidence: ref, TargetImages: row.TargetImages,
	}, source)
}

func TestKernelFuncDiffPythonShapeIsTriageReady(t *testing.T) {
	kfdSetup(t, kpArtifact)
	row := kfdRow(kfdPythonEvidence(kfdKext), kfdKext)
	if !appleCVEVariantTriageReady(row) {
		t.Fatal("kernel row with a FUNC-DIFF artifact naming semantic>0 functions must be triage-ready")
	}
	a := kfdAnalyze(t, row)
	want := kfdKext + ":__ZN19CoreStoragePhysical10readHeaderEv"
	if a.ChangedLeaf != want {
		t.Fatalf("ChangedLeaf=%q want %q", a.ChangedLeaf, want)
	}
	if !strings.Contains(a.ReadinessReason, kfdKext) || !strings.Contains(a.ReadinessReason, "semantic=3") || !strings.Contains(a.ReadinessReason, "26A434__26B118.txt") {
		t.Fatalf("reason must name kext, semantic count and artifact: %q", a.ReadinessReason)
	}
}

func TestKernelFuncDiffGoJoinShapeIsTriageReady(t *testing.T) {
	kfdSetup(t, kpArtifact)
	row := kfdRow(kfdGoJoinEvidence(kfdKext), kfdKext)
	if !appleCVEVariantTriageReady(row) {
		t.Fatal("Go auto-diff-join kernel evidence must be triage-ready")
	}
	if got := kfdAnalyze(t, row).ChangedLeaf; got != kfdKext+":__ZN19CoreStoragePhysical10readHeaderEv" {
		t.Fatalf("ChangedLeaf=%q", got)
	}
}

func TestKernelFuncDiffPicksFirstSemanticTargetInTargetOrder(t *testing.T) {
	kfdSetup(t, kpArtifact)
	row := kfdRow(kfdPythonEvidence(kpKextZero), "com.apple.driver.CoreStorageFsck", "com.apple.driver.DCPAVFamilyProxy", kfdKext)
	a := kfdAnalyze(t, row)
	if !a.ReadyForReach || !strings.HasPrefix(a.ChangedLeaf, "com.apple.driver.DCPAVFamilyProxy:") {
		t.Fatalf("want first semantic>0 target in target order, got ready=%v leaf=%q", a.ReadyForReach, a.ChangedLeaf)
	}
}

func TestKernelFuncDiffNegativeCases(t *testing.T) {
	noMagic := strings.Replace(kpArtifact, appleCVEKernelArtifactMagic, "# something-else", 1)
	cases := []struct {
		name     string
		artifact string
		row      intelligence.AppleCVEMatrixRow
	}{
		{"no magic", noMagic, kfdRow(kfdPythonEvidence(kfdKext), kfdKext)},
		{"no section for target", kpArtifact, kfdRow(kfdPythonEvidence(kpKextNoLine), kpKextNoLine)},
		{"semantic zero", kpArtifact, kfdRow(kfdPythonEvidence(kpKextZero), kpKextZero)},
		{"artifact missing", "", kfdRow(kfdPythonEvidence(kfdKext), kfdKext)},
		{"go join artifact missing", "", kfdRow(kfdGoJoinEvidence(kfdKext), kfdKext)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kfdSetup(t, tc.artifact)
			if appleCVEVariantTriageReady(tc.row) {
				t.Fatal("must stay not-ready")
			}
		})
	}
}

func TestKernelFuncDiffContaminatedNamedInReason(t *testing.T) {
	art := strings.Replace(kpArtifact, "XNU_CORE_FUNC_CODEGEN_CONTAMINATED=0\n+320", "XNU_CORE_FUNC_CODEGEN_CONTAMINATED=1\n+320", 1)
	kfdSetup(t, art)
	a := kfdAnalyze(t, kfdRow(kfdPythonEvidence(kfdKext), kfdKext))
	if !a.ReadyForReach || !strings.Contains(a.ReadinessReason, "codegen-contaminated") {
		t.Fatalf("contaminated section stays eligible and is named: ready=%v reason=%q", a.ReadyForReach, a.ReadinessReason)
	}
}

func TestKernelFuncDiffCarriesFullCandidateList(t *testing.T) {
	kfdSetup(t, kpArtifact)
	a := kfdAnalyze(t, kfdRow(kfdPythonEvidence(kfdKext), kfdKext))
	if len(a.CandidateLeaves) != 3 || a.CandidateLeaves[2] != kfdKext+":__ZN19CoreStoragePhysical4initEP12OSDictionary" {
		t.Fatalf("CandidateLeaves=%v", a.CandidateLeaves)
	}
}

func TestKernelFuncDiffDSCRowUnchanged(t *testing.T) {
	kfdSetup(t, "")
	writeTestFile(t, "work/variant-diff/lead.json", `{"lead":"x"}`)
	row := kfdRow("work/variant-diff/lead.json", "/usr/lib/libfoo.dylib")
	row.Component = "libfoo"
	if appleCVEVariantTriageReady(row) {
		t.Fatal("DSC/JSON lead without markers must stay not-ready")
	}
	writeTestFile(t, "work/variant-diff/lead2.json", `{"changed_leaf":"foo::bar"}`)
	row.DiffEvidence = "work/variant-diff/lead2.json"
	if a := kfdAnalyze(t, row); !a.ReadyForReach || a.ChangedLeaf != "foo::bar" || len(a.CandidateLeaves) != 0 {
		t.Fatalf("marker path changed: %+v", a)
	}
}

func TestKernelFuncDiffArtifactParsedOnceForSharedRows(t *testing.T) {
	kfdSetup(t, kpArtifact)
	appleCVEKernelFuncDiffCacheReset()
	before := appleCVEKernelFuncDiffParses.Load()
	for i := 0; i < 25; i++ {
		row := kfdRow(kfdPythonEvidence(kfdKext), kfdKext)
		if !appleCVEVariantTriageReady(row) {
			t.Fatal("not ready")
		}
	}
	if got := appleCVEKernelFuncDiffParses.Load() - before; got != 1 {
		t.Fatalf("artifact parsed %d times for 25 rows, want 1", got)
	}
	// A changed artifact (size/mtime) invalidates the memo.
	path := filepath.FromSlash(kpArtifactRel)
	if err := os.WriteFile(path, []byte(kpArtifact+"\n# trailing\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	appleCVEVariantTriageReady(kfdRow(kfdPythonEvidence(kfdKext), kfdKext))
	if got := appleCVEKernelFuncDiffParses.Load() - before; got != 2 {
		t.Fatalf("modified artifact must re-parse once, parses=%d", got)
	}
}
