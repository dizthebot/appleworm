package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// diffedTechnicalProseEvidence is a COMPLETED diff certification whose analysis
// prose legitimately contains English fragments that the legacy blocker
// vocabulary also lists ("no cached", "no exact"). Filed as
// work/overseer-source-requests/2026-09-05-apple-cves-blocker-phrase-substring-false-positive.md
// from lead apple-cve-cve-2026-64784-safari-26-6-1-webkit.
const diffedTechnicalProseEvidence = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore:JSC::UnlinkedCodeBlockGenerator::finalize@0x1a5c201b4\n" +
	"WebKit and WebCore contain no cached-bytecode consumer, so CachedMetadataTable::decode is not reachable from the shipping browser."

// TestDiffedMarkIgnoresProseBlockerWithoutTypedCode is the exact reported failure:
// a fully diffed row (source commit, shipping binary:function, vaddr) was refused
// because its technical prose matched a free-text vocabulary entry.
func TestDiffedMarkIgnoresProseBlockerWithoutTypedCode(t *testing.T) {
	if _, blocked := intelligence.AppleCVEEvidenceBlockerPhrase(diffedTechnicalProseEvidence); !blocked {
		t.Fatal("fixture no longer exercises the prose vocabulary; pick another ambiguous phrase")
	}
	err := validateAppleCVEMarkEvidenceTyped("diffed", diffedTechnicalProseEvidence,
		"apple-cve-cve-2026-64784-safari-26-6-1-webkit", "WebKit", nil, "")
	if err != nil {
		t.Fatalf("diffed mark with concrete target rejected on prose: %v", err)
	}
}

// TestDiffedMarkStillBlocksOnTypedBlockerCode is the opposite edge: the STRUCTURED
// field must still refuse a diffed mark, otherwise the fix would delete the gate.
func TestDiffedMarkStillBlocksOnTypedBlockerCode(t *testing.T) {
	err := validateAppleCVEMarkEvidenceTyped("diffed", diffedTechnicalProseEvidence,
		"apple-cve-cve-2026-64784-safari-26-6-1-webkit", "WebKit", nil, "missing-pair")
	if err == nil {
		t.Fatal("typed missing-pair blocker no longer refuses a diffed mark")
	}
	if !strings.Contains(err.Error(), "blocker") {
		t.Fatalf("typed blocker rejection lost its reason: %v", err)
	}
}

// TestDiffedMarkStillRequiresConcreteTarget proves the fix did not turn `diffed`
// into a free pass: evidence with no concrete target is still refused.
func TestDiffedMarkStillRequiresConcreteTarget(t *testing.T) {
	if err := validateAppleCVEMarkEvidenceTyped("diffed", "no cached predecessor for the WebKit pair",
		"apple-cve-cve-2026-64784-safari-26-6-1-webkit", "WebKit", nil, ""); err == nil {
		t.Fatal("diffed mark without a concrete target was accepted")
	}
}

// TestRowBlocksDiffProseScopedToUncertifiedRows pins the row-level predicate that
// yield_next's variant-triage readiness reads: prose may only demote a row that
// has NOT been certified diffed; the typed code decides at every status.
func TestRowBlocksDiffProseScopedToUncertifiedRows(t *testing.T) {
	needsDiff := intelligence.AppleCVEMatrixRow{
		LeadKey:      "apple-cve-cve-2026-64784-safari-26-6-1-webkit",
		Status:       "needs-diff",
		Component:    "WebKit",
		DiffEvidence: diffedTechnicalProseEvidence,
	}
	if !appleCVERowBlocksDiff(needsDiff) {
		t.Fatal("needs-diff prose fallback regressed; legacy untyped rows must still defer")
	}

	diffed := needsDiff
	diffed.Status = "diffed"
	if appleCVERowBlocksDiff(diffed) {
		t.Fatal("certified diffed row demoted by analysis prose; variant-triage would never see it")
	}

	diffedTyped := diffed
	diffedTyped.DiffBlockerCode = "missing-pair"
	if !appleCVERowBlocksDiff(diffedTyped) {
		t.Fatal("typed blocker code stopped blocking a diffed row")
	}
}

// TestDiffedRowStillBlocksOnStructuredArtifactBlocker is the opposite edge for
// the row predicate: a certified `diffed` row whose referenced artifact carries a
// complete structured admission block WITH a declared blocker must still be held
// out of the triage lane. Only the free-text vocabulary lost authority here.
func TestDiffedRowStillBlocksOnStructuredArtifactBlocker(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "diff-attribution.json")
	body := `{
  "mapped_binary": "/System/Library/Frameworks/WebKit.framework/WebKit",
  "changed_leaf": "WebCore::CSSStyleSheet::canAccessRules() const",
  "build_pair": {"old": "25F80", "new": "25F84"},
  "semantic_diff": {"security_meaning": "authorization change"},
  "trusted_fields": ["stylesheet owner document"],
  "runtime_reach_plan": {"victim": "stock Safari WebContent", "trigger": "read cssRules"},
  "blocker": {"failure_class": "transient-infra", "failure_subtype": "producer-absent"}
}`
	if err := os.WriteFile(artifact, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	blocked := intelligence.AppleCVEMatrixRow{
		LeadKey:      "apple-cve-cve-2026-64784-safari-26-6-1-webkit",
		Status:       "diffed",
		Component:    "WebKit",
		DiffEvidence: artifact,
	}
	if !appleCVERowBlocksDiff(blocked) {
		t.Fatal("structured artifact blocker stopped holding a diffed row")
	}

	cleanBody := strings.Replace(body,
		"  \"blocker\": {\"failure_class\": \"transient-infra\", \"failure_subtype\": \"producer-absent\"}\n",
		"  \"blocker\": null\n", 1)
	clean := filepath.Join(dir, "diff-attribution-clean.json")
	if err := os.WriteFile(clean, []byte(cleanBody), 0o644); err != nil {
		t.Fatal(err)
	}
	ready := blocked
	ready.DiffEvidence = clean
	if appleCVERowBlocksDiff(ready) {
		t.Fatal("structurally unblocked artifact still demoted a diffed row")
	}
}
