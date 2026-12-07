package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

func writeStructuredPackageControlsForTest(t *testing.T, pkg string, mutate func(*packageMetadata, *packageEvidenceReview)) {
	t.Helper()
	meta := packageMetadata{
		SchemaVersion: "1.0",
		Surface:       filepath.Base(filepath.Clean(pkg)),
		Component:     "unit-test-component",
		Status:        "gated-review",
		Substatus:     "test-fixture-reviewed",
		Impact: packageMetadataImpact{
			DistinctVictim: true,
			ProtectedBytes: true,
		},
	}
	review := packageEvidenceReview{
		SchemaVersion:      "1.0",
		Reviewer:           packageEvidenceReviewReviewer{Kind: "llm", Model: "codex-test-reviewer"},
		ReviewedAt:         time.Now().UTC().Format(time.RFC3339),
		Gate0:              packageReviewVerdict{Verdict: "valid", Reason: "test fixture LLM review"},
		TargetFlag:         packageReviewVerdict{Verdict: "not-applicable", Reason: "test fixture LLM review"},
		ClaimTruth:         packageReviewVerdict{Verdict: "supported", Reason: "test fixture LLM review"},
		SIPOnQA:            packageReviewVerdict{Verdict: "valid", Evidence: []string{"evidence/local_sipon_qa.log"}, Reason: "test fixture LLM review"},
		AppSandbox:         packageReviewVerdict{Verdict: "not-applicable", Reason: "test fixture LLM review"},
		PoC:                packageReviewVerdict{Verdict: "valid", Reason: "test fixture LLM review"},
		RequiredNextAction: "none",
	}
	if mutate != nil {
		mutate(&meta, &review)
	}
	writeJSONForTest(t, filepath.Join(pkg, packageMetadataFilename), meta)
	payloadDir := filepath.Join(pkg, packageApplePayloadDir)
	hash, err := packageArtifactSetSHA256(payloadDir)
	if err != nil {
		t.Fatal(err)
	}
	review.ArtifactSetSHA256 = hash
	review.EvidenceFiles = packageEvidenceReviewFilesForTest(t, payloadDir)
	writeJSONForTest(t, filepath.Join(pkg, packageEvidenceReviewFilename), review)
}

func writeJSONForTest(t *testing.T, path string, value any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func packageEvidenceReviewFilesForTest(t *testing.T, payloadDir string) []packageEvidenceReviewFile {
	t.Helper()
	var paths []string
	if err := filepath.WalkDir(payloadDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != payloadDir && packageZipSkipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if packageZipSkipFile(d.Name()) {
			return nil
		}
		paths = append(paths, path)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sort.Strings(paths)
	out := make([]packageEvidenceReviewFile, 0, len(paths))
	for _, path := range paths {
		sum, err := sha256File(path)
		if err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(payloadDir, path)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, packageEvidenceReviewFile{
			Path:   filepath.ToSlash(rel),
			SHA256: sum,
			Role:   "package-artifact",
		})
	}
	return out
}
