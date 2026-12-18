package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestAppleCVEDiffedEvidenceCanNameTargetInEvidenceFile(t *testing.T) {
	dir := t.TempDir()
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldwd) })
	if err := os.MkdirAll(filepath.Join("work", "variant-kernel", "25F84"), 0o755); err != nil {
		t.Fatal(err)
	}
	evidence := filepath.Join("work", "diff-evidence.md")
	target := "work/variant-kernel/25F84/kernelcache.release.vma2"
	if err := os.WriteFile(evidence, []byte("mapped target: "+target+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateAppleCVEMarkEvidence("diffed", evidence, ""); err != nil {
		t.Fatalf("diffed evidence file with target path rejected: %v", err)
	}
	row := intelligence.AppleCVEMatrixRow{Status: "diffed", DiffEvidence: evidence}
	if got := appleCVELeadLocation(row); got != target {
		t.Fatalf("lead location = %q, want %q", got, target)
	}
}

func TestAppleCVEMarkRejectsLostOrTemporaryEvidence(t *testing.T) {
	dir := t.TempDir()
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldwd) })
	if err := os.MkdirAll("work/evidence", 0o755); err != nil {
		t.Fatal(err)
	}
	ref := "work/evidence/diff.txt"
	if err := os.WriteFile(ref, []byte("changed leaf in /System/Library/Frameworks/WebKit.framework/WebKit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateAppleCVEMarkEvidenceTyped("needs-diff", ref, "", "WebKit", []string{"/System/Library/Frameworks/WebKit.framework/WebKit"}, ""); err != nil {
		t.Fatalf("durable evidence rejected: %v", err)
	}
	if err := os.Remove(ref); err != nil {
		t.Fatal(err)
	}
	if err := validateAppleCVEMarkEvidenceTyped("needs-diff", ref, "", "WebKit", []string{"/System/Library/Frameworks/WebKit.framework/WebKit"}, ""); err == nil {
		t.Fatal("deleted evidence accepted")
	}
	if err := os.WriteFile(ref, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateAppleCVEMarkEvidenceTyped("needs-diff", ref, "", "WebKit", []string{"/System/Library/Frameworks/WebKit.framework/WebKit"}, ""); err == nil {
		t.Fatal("empty evidence accepted")
	}
	if err := os.MkdirAll("run_tmp", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("run_tmp/diff.txt", []byte("leaf"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateAppleCVEMarkEvidenceTyped("needs-diff", "run_tmp/diff.txt", "", "WebKit", []string{"/System/Library/Frameworks/WebKit.framework/WebKit"}, ""); err == nil {
		t.Fatal("temporary evidence accepted")
	}
}

func TestAppleCVEDiffedStructuredAttributionOverridesIncidentalBlockerWords(t *testing.T) {
	dir := t.TempDir()
	evidence := filepath.Join(dir, "attribution.json")
	text := `{
  "mapped_binary": "/System/Library/Frameworks/WebKit.framework/WebKit",
  "changed_leaf": "WebCore::CSSStyleSheet::canAccessRules() const",
  "build_pair": {"old": "25F80", "new": "25F84"},
  "semantic_diff": {"security_meaning": "the exact vulnerable-to-fixed pair changes authorization"},
  "trusted_fields": ["stylesheet owner document"],
  "runtime_reach_plan": {"victim": "stock Safari WebContent", "trigger": "read cssRules", "positive_oracle": "cross-origin token readback"}
}`
	if err := os.WriteFile(evidence, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateAppleCVEMarkEvidence("diffed", evidence, ""); err != nil {
		t.Fatalf("complete structured attribution rejected due incidental prose: %v", err)
	}
}

func TestAppleCVEDiffedStructuredAttributionRetainsTypedBlocker(t *testing.T) {
	dir := t.TempDir()
	evidence := filepath.Join(dir, "blocked-attribution.json")
	text := `{
  "mapped_binary": "/System/Library/Frameworks/WebKit.framework/WebKit",
  "changed_leaf": "WebCore::CSSStyleSheet::canAccessRules() const",
  "build_pair": {"old": "25F80", "new": "25F84"},
  "semantic_diff": {"security_meaning": "authorization change"},
  "trusted_fields": ["stylesheet owner document"],
  "runtime_reach_plan": {"victim": "stock Safari WebContent", "trigger": "read cssRules", "positive_oracle": "cross-origin token readback"},
  "blocker": {"failure_class": "transient-infra", "failure_subtype": "producer-absent"}
}`
	if err := os.WriteFile(evidence, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	err := validateAppleCVEMarkEvidence("diffed", evidence, "")
	if err == nil || !strings.Contains(err.Error(), "input/cache blocker") {
		t.Fatalf("typed blocker error = %v, want blocker rejection", err)
	}
}

func TestAppleCVELeadLocationPrefersStagedVariantInputOverProsePath(t *testing.T) {
	dir := t.TempDir()
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldwd) })
	evidence := filepath.Join("work", "diff-evidence.md")
	if err := os.MkdirAll("work", 0o755); err != nil {
		t.Fatal(err)
	}
	target := "work/variant-kernel/25E253/kernelcache.release.Mac17,6_7_8_9"
	text := "ruled out userland `/usr/sbin/mDNSResponder`\nmapped target: `" + target + "`\n"
	if err := os.WriteFile(evidence, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	row := intelligence.AppleCVEMatrixRow{Status: "diffed", DiffEvidence: evidence}
	if got := appleCVELeadLocation(row); got != target {
		t.Fatalf("lead location = %q, want staged kernelcache %q", got, target)
	}
	tokens := appleCVEEvidenceLocationTokens(evidence)
	for _, token := range tokens {
		if token == "work/variant-kernel/25E253/kernelcache.release.Mac17" {
			t.Fatalf("truncated variant token leaked into location tokens: %#v", tokens)
		}
	}
	images := preferredAppleCVEDiffImages(tokens)
	for _, image := range images {
		if image == "/usr/sbin/mDNSResponder" {
			t.Fatalf("decoy prose path leaked into preferred diff images: %#v", images)
		}
	}
}

func TestAppleCVELeadLocationIgnoresDyldMapSupportFiles(t *testing.T) {
	evidence := strings.Join([]string{
		"mapped target: /System/Library/Frameworks/SyncServices.framework/Versions/A/SyncServices",
		"present in staged maps:",
		"work/variant-diff/old/25E253__MacOS/dyld_shared_cache_arm64e.map",
		"work/variant-diff/new/25F71__MacOS/dyld_shared_cache_arm64e.map",
	}, "\n")
	row := intelligence.AppleCVEMatrixRow{Status: "needs-diff", DiffEvidence: evidence}
	want := "/System/Library/Frameworks/SyncServices.framework/Versions/A/SyncServices"
	if got := appleCVELeadLocation(row); got != want {
		t.Fatalf("lead location = %q, want concrete target %q", got, want)
	}
	images := preferredAppleCVEDiffImages(appleCVEEvidenceLocationTokens(evidence))
	if len(images) != 1 || images[0] != want {
		t.Fatalf("preferred images = %#v, want only concrete target", images)
	}
}

func TestAppleCVELeadLocationIgnoresDyldMapLineReferences(t *testing.T) {
	target := "/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libwebrtc.dylib"
	evidence := strings.Join([]string{
		"mapped target: " + target,
		"map evidence: /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e.map:905",
		"support map: /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e.map",
	}, "\n")
	row := intelligence.AppleCVEMatrixRow{Status: "needs-diff", DiffEvidence: evidence}
	if got := appleCVELeadLocation(row); got != target {
		t.Fatalf("lead location = %q, want concrete target %q", got, target)
	}
	images := preferredAppleCVEDiffImages(appleCVEEvidenceLocationTokens(evidence))
	if len(images) != 1 || images[0] != target {
		t.Fatalf("preferred images = %#v, want only concrete target", images)
	}
}

func TestAppleCVENeedsDiffRejectsMapOnlyEvidence(t *testing.T) {
	evidence := strings.Join([]string{
		"present in staged maps:",
		"work/variant-diff/old/25E253__MacOS/dyld_shared_cache_arm64e.map",
		"work/variant-diff/new/25F71__MacOS/dyld_shared_cache_arm64e.map",
	}, "\n")
	if err := validateAppleCVEMarkEvidence("needs-diff", evidence, ""); err == nil || !strings.Contains(err.Error(), "concrete target") {
		t.Fatalf("needs-diff map-only evidence error = %v", err)
	}
	audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{{
		CVEID:        "CVE-2026-28924",
		LeadKey:      "apple-cve-cve-2026-28924-macos-26-5-sync-services",
		Status:       "needs-diff",
		Category:     "memory_corruption",
		VulnClass:    "memory safety",
		DiffEvidence: evidence,
	}})
	if audit.EmptyLocations != 1 || len(audit.Issues) == 0 || audit.Issues[0].Kind != "empty-location" {
		t.Fatalf("audit = %+v, want empty-location issue", audit)
	}
}

func TestAppleCVEDiffedEvidenceRequiresConcreteTarget(t *testing.T) {
	dir := t.TempDir()
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldwd) })
	if err := os.MkdirAll("work", 0o755); err != nil {
		t.Fatal(err)
	}
	evidence := filepath.Join("work", "diff-evidence.md")
	if err := os.WriteFile(evidence, []byte("diffed but no target image here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = validateAppleCVEMarkEvidence("diffed", evidence, "")
	if err == nil || !strings.Contains(err.Error(), "must name concrete target") {
		t.Fatalf("diffed evidence without target error = %v", err)
	}
	audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{{
		CVEID:        "CVE-2026-0000",
		LeadKey:      "apple-cve-cve-2026-0000-macos-kernel",
		Status:       "diffed",
		Category:     "memory_corruption",
		VulnClass:    "memory safety",
		DiffEvidence: evidence,
	}})
	if audit.EmptyLocations != 1 || len(audit.Issues) == 0 || audit.Issues[0].Kind != "empty-location" {
		t.Fatalf("audit = %+v, want empty-location issue", audit)
	}
}

func TestAppleCVEMissReviewCLIListsAndClosesDebt(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cve.db")
	t.Setenv("APPLEWORM_INTEL_DB", dbPath)
	store, err := intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-64731",
		AdvisoryURL: "https://support.apple.com/en-us/128067",
		ReleaseName: "macOS Tahoe 26.6",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "WebKit",
		Category:    "memory_corruption",
		VulnClass:   "memory safety",
		Status:      "covered",
		Priority:    80,
		LeadKey:     "apple-cve-cve-2026-64731-macos-26-6-webkit",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		cmdAppleCVEs([]string{"miss-reviews", "-status", "required", "-n", "5"})
	})
	if !strings.Contains(out, row.LeadKey) || !strings.Contains(out, "why did APPLEWORM not find") {
		t.Fatalf("miss-reviews output=%q", out)
	}
	out = captureStdout(t, func() {
		cmdAppleCVEs([]string{"mark-miss-review",
			"-lead", row.LeadKey,
			"-status", "complete",
			"-root-cause", "coverage-gap",
			"-appleworm-change", "skill-update",
			"-evidence", "skills/feedback-loop-optimizer/SKILL.md updated for CVE miss pattern",
		})
	})
	if !strings.Contains(out, "marked miss_review rows=1 status=complete") {
		t.Fatalf("mark-miss-review output=%q", out)
	}
	store, err = intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "complete", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].MissReviewRootCause != "coverage-gap" || rows[0].MissReviewAPPLEWORMChange != "skill-update" {
		t.Fatalf("stored miss review rows=%+v", rows)
	}
}

func TestAppleCVEMissReviewGroupsAndClosesEquivalentRows(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cve.db")
	t.Setenv("APPLEWORM_INTEL_DB", dbPath)
	store, err := intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID:            "CVE-2026-70001",
			AdvisoryURL:      "https://support.apple.com/en-us/128001",
			ReleaseName:      "macOS 27",
			Product:          "macOS",
			Version:          "27.0",
			Component:        "Bluetooth",
			Category:         "memory_corruption",
			VulnClass:        "memory safety",
			TargetImages:     []string{"/System/Library/PrivateFrameworks/Bluetooth.framework/Bluetooth"},
			Status:           "covered",
			StatusSubstatus:  "closed",
			MissReviewStatus: "required",
			LeadKey:          "apple-cve-cve-2026-70001-macos-27-bluetooth",
		},
		{
			CVEID:            "CVE-2026-70001",
			AdvisoryURL:      "https://support.apple.com/en-us/128002",
			ReleaseName:      "iOS 27",
			Product:          "iOS",
			Version:          "27.0",
			Component:        "Bluetooth",
			Category:         "memory_corruption",
			VulnClass:        "memory safety",
			TargetImages:     []string{"/System/Library/PrivateFrameworks/Bluetooth.framework/Bluetooth"},
			Status:           "covered",
			StatusSubstatus:  "closed",
			MissReviewStatus: "required",
			LeadKey:          "apple-cve-cve-2026-70001-ios-27-bluetooth",
		},
		{
			CVEID:            "CVE-2026-70001",
			AdvisoryURL:      "https://support.apple.com/en-us/128003",
			ReleaseName:      "Safari 27",
			Product:          "Safari",
			Version:          "27.0",
			Component:        "Bluetooth",
			Category:         "memory_corruption",
			VulnClass:        "memory safety",
			TargetImages:     []string{"/different/target"},
			Status:           "needs-diff",
			StatusSubstatus:  "queued-diff",
			MissReviewStatus: "required",
			LeadKey:          "apple-cve-cve-2026-70001-safari-27-bluetooth",
		},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	groups := groupAppleCVEMissReviewRows(rows, 10)
	if len(groups) != 2 {
		t.Fatalf("groups=%+v, want 2 groups", groups)
	}
	key := appleCVEMissReviewGroupKey(rows[0])
	out := captureStdout(t, func() {
		cmdAppleCVEs([]string{"miss-reviews", "-status", "required", "-grouped", "-n", "5"})
	})
	if !strings.Contains(out, "group="+key) || !strings.Contains(out, "rows=2") || !strings.Contains(out, "-group-key "+key) {
		t.Fatalf("grouped miss-reviews output=%q", out)
	}
	out = captureStdout(t, func() {
		cmdAppleCVEs([]string{"miss-reviews", "-status", "required", "-grouped", "-n", "5", "-json"})
	})
	var summaries []appleCVEMissReviewGroupSummary
	if err := json.Unmarshal([]byte(out), &summaries); err != nil {
		t.Fatalf("grouped miss-review JSON did not decode: %v\n%s", err, out)
	}
	var matchedSummary *appleCVEMissReviewGroupSummary
	for i := range summaries {
		if summaries[i].GroupKey == key {
			matchedSummary = &summaries[i]
			break
		}
	}
	if len(summaries) != 2 || matchedSummary == nil || matchedSummary.Rows != 2 || len(matchedSummary.LeadKeys) != 2 {
		t.Fatalf("grouped miss-review JSON summaries=%+v, want exact group summary", summaries)
	}
	out = captureStdout(t, func() {
		cmdAppleCVEs([]string{"mark-miss-review",
			"-group-key", key,
			"-status", "complete",
			"-root-cause", "coverage-gap",
			"-appleworm-change", "skill-update",
			"-evidence", "skills/feedback-loop-optimizer/SKILL.md updated grouped CVE miss review path",
		})
	})
	if !strings.Contains(out, "marked miss_review rows=2") {
		t.Fatalf("group mark output=%q", out)
	}
	closed, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "complete", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(closed) != 2 {
		t.Fatalf("closed rows=%+v, want exact equivalent group only", closed)
	}
	open, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "required", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 1 || open[0].LeadKey != rows[2].LeadKey {
		t.Fatalf("open rows=%+v, want divergent target left required", open)
	}
}

func TestAppleCVEFixMissReviewParksNonterminalStatesBehindExactObligations(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	t.Setenv("APPLEWORM_INTEL_DB", dbPath)
	store, err := intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID: "CVE-2026-71001", AdvisoryURL: "https://support.apple.com/en-us/149001",
			ReleaseName: "macOS 27", Product: "macOS", Version: "27.0", Component: "CoreMedia",
			Category: "privacy_bypass", VulnClass: "authorization bypass",
			TargetImages: []string{"/System/Library/Frameworks/CoreMedia.framework/CoreMedia"},
			Status:       "needs-diff", StatusSubstatus: "queued-diff",
			StatusReason:     "variant diff inputs supplied; evidence recorded in diff_evidence",
			DiffEvidence:     "queued by needs-diff timeout rule; target_image=/System/Library/Frameworks/CoreMedia.framework/CoreMedia",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-71001-macos-27-coremedia",
		},
		{
			CVEID: "CVE-2026-71002", AdvisoryURL: "https://support.apple.com/en-us/149002",
			ReleaseName: "macOS 27", Product: "macOS", Version: "27.0", Component: "CloudAttestation",
			Category: "privacy_bypass", VulnClass: "authorization bypass",
			Status: "unmapped", StatusSubstatus: "needs-target-map",
			StatusReason:     "LLM target-mapping feed required: component has no concrete target image",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-71002-macos-27-cloudattestation",
		},
		{
			CVEID: "CVE-2026-71003", AdvisoryURL: "https://support.apple.com/en-us/149003",
			ReleaseName: "macOS 27", Product: "macOS", Version: "27.0", Component: "Audio",
			Category: "memory_corruption", VulnClass: "memory safety",
			TargetImages: []string{"/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox"},
			Status:       "deferred", StatusSubstatus: "evidence-ref-missing",
			StatusReason:     "missing evidence reference replaced by apple-cves audit",
			DiffEvidence:     "missing evidence reference replaced by apple-cves audit; missing_ref_count=1",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-71003-macos-27-audio",
		},
		{
			CVEID: "CVE-2026-71004", AdvisoryURL: "https://support.apple.com/en-us/149004",
			ReleaseName: "macOS 15.7.8", Product: "macOS", Version: "15.7.8", Component: "BOM",
			Category: "memory_corruption", VulnClass: "memory safety",
			TargetImages: []string{"/System/Library/PrivateFrameworks/Bom.framework/Bom"},
			Status:       "deferred", StatusSubstatus: "blocked",
			StatusReason:     "deferred pending input/cache; evidence recorded in diff_evidence",
			DiffEvidence:     "missing evidence reference replaced by apple-cves audit; missing_ref_count=1",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-71004-macos-15-7-8-bom",
		},
		{
			CVEID: "CVE-2026-71005", AdvisoryURL: "https://support.apple.com/en-us/149005",
			ReleaseName: "macOS 27", Product: "macOS", Version: "27.0", Component: "CoreGraphics",
			Category: "memory_corruption", VulnClass: "memory safety",
			TargetImages: []string{"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"},
			Status:       "diffed", StatusSubstatus: "no-cve-specific-leaf",
			StatusReason:     "pair diff completed without a CVE-specific leaf",
			DiffEvidence:     "work/variant-diff/coregraphics.json",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-71005-macos-27-coregraphics",
		},
		{
			CVEID: "CVE-2026-71006", AdvisoryURL: "https://support.apple.com/en-us/149006",
			ReleaseName: "macOS 27", Product: "macOS", Version: "27.0", Component: "ImageIO",
			Category: "memory_corruption", VulnClass: "memory safety",
			TargetImages: []string{"/System/Library/Frameworks/ImageIO.framework/ImageIO"},
			Status:       "covered", StatusReason: "generic ImageIO coverage exists",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-71006-macos-27-imageio",
		},
		{
			CVEID: "CVE-2026-86950", AdvisoryURL: "https://support.apple.com/en-us/149228",
			ReleaseName: "macOS 26.7.1", Product: "macOS", Version: "26.7.1", Component: "CoreGraphics",
			Category: "memory_corruption", VulnClass: "memory safety",
			TargetImages: []string{"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"},
			Status:       "covered", StatusReason: "exact render-materialization obligation is installed",
			MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-86950-macos-26-7-1-coregraphics",
			PrescribedDurableFix: &intelligence.AppleCVEPrescribedDurableFix{
				LedgerPath: "data/reachable_parsers.tsv",
				MatchKey:   "coregraphics-path-rasterizer:pdf-path",
			},
		},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	fixed, err := fixAppleCVEMissReviews(context.Background(), store, rows)
	if err != nil {
		t.Fatal(err)
	}
	if fixed != len(rows) {
		t.Fatalf("fixed=%d, want %d", fixed, len(rows))
	}
	gotRows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "all", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	byLead := map[string]intelligence.AppleCVEMatrixRow{}
	for _, row := range gotRows {
		byLead[row.LeadKey] = row
	}
	want := map[string][4]string{
		"apple-cve-cve-2026-71001-macos-27-coremedia":        {"in-progress", "prescribed-fix-pending", "coverage-gap", "coverage-requeue"},
		"apple-cve-cve-2026-71002-macos-27-cloudattestation": {"in-progress", "prescribed-fix-pending", "target-map-gap", "intel-update"},
		"apple-cve-cve-2026-71003-macos-27-audio":            {"in-progress", "prescribed-fix-pending", "stale-negative", "coverage-requeue"},
		"apple-cve-cve-2026-71004-macos-15-7-8-bom":          {"complete", "", "external-upstream", "no-change-justified"},
		"apple-cve-cve-2026-71005-macos-27-coregraphics":     {"in-progress", "prescribed-fix-pending", "coverage-gap", "coverage-requeue"},
		"apple-cve-cve-2026-71006-macos-27-imageio":          {"in-progress", "prescribed-fix-pending", "coverage-gap", "coverage-requeue"},
		"apple-cve-cve-2026-86950-macos-26-7-1-coregraphics": {"complete", "", "already-found", "no-change-justified"},
	}
	for lead, fields := range want {
		got, ok := byLead[lead]
		if !ok {
			t.Fatalf("lead %s missing; rows=%+v", lead, gotRows)
		}
		if got.MissReviewStatus != fields[0] || got.MissReviewSubstatus != fields[1] ||
			got.MissReviewRootCause != fields[2] || got.MissReviewAPPLEWORMChange != fields[3] {
			t.Fatalf("lead %s review=%s/%s root/change=%s/%s, want %s/%s %s/%s", lead,
				got.MissReviewStatus, got.MissReviewSubstatus, got.MissReviewRootCause, got.MissReviewAPPLEWORMChange,
				fields[0], fields[1], fields[2], fields[3])
		}
		if strings.Contains(got.MissReviewEvidence, "source-patch") {
			t.Fatalf("lead %s retained unrelated source-patch evidence: %q", lead, got.MissReviewEvidence)
		}
	}
}

func TestAppleCVEAuditReopensFalseGreenMissReviews(t *testing.T) {
	ctx := context.Background()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	headBytes, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	head := strings.TrimSpace(string(headBytes))
	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID: "CVE-2026-72001", AdvisoryURL: "https://support.apple.com/en-us/149101",
			ReleaseName: "macOS 27", Product: "macOS", Version: "27.0", Component: "ImageIO",
			Category: "memory_corruption", VulnClass: "memory safety", Status: "covered",
			MissReviewStatus: "complete", MissReviewRootCause: "already-found", MissReviewAPPLEWORMChange: "no-change-justified",
			MissReviewEvidence: "prior-review-evidence:missing-obligation", LeadKey: "apple-cve-cve-2026-72001-macos-27-imageio",
		},
		{
			CVEID: "CVE-2026-72002", AdvisoryURL: "https://support.apple.com/en-us/149102",
			ReleaseName: "macOS 27", Product: "macOS", Version: "27.0", Component: "CoreGraphics",
			Category: "memory_corruption", VulnClass: "memory safety", Status: "covered",
			MissReviewStatus: "complete", MissReviewRootCause: "coverage-gap", MissReviewAPPLEWORMChange: "coverage-requeue",
			MissReviewEvidence: "prior-review-evidence:stale-provenance", LeadKey: "apple-cve-cve-2026-72002-macos-27-coregraphics",
			PrescribedDurableFix: &intelligence.AppleCVEPrescribedDurableFix{
				LedgerPath: "data/reachable_parsers.tsv",
				MatchKey:   "absent-exact-obligation:test-only",
			},
		},
		{
			CVEID: "CVE-2026-72003", AdvisoryURL: "https://support.apple.com/en-us/149103",
			ReleaseName: "macOS 27", Product: "macOS", Version: "27.0", Component: "CoreMedia",
			Category: "memory_corruption", VulnClass: "memory safety",
			Status: "needs-diff", StatusSubstatus: "queued-diff", StatusReason: "exact diff remains queued",
			MissReviewStatus: "complete", MissReviewRootCause: "coverage-gap", MissReviewAPPLEWORMChange: "source-patch",
			MissReviewEvidence: "source-patch " + head + "; prior-review-evidence:unbound", LeadKey: "apple-cve-cve-2026-72003-macos-27-coremedia",
		},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}

	audit := auditAppleCVERows(rows)
	if audit.MissReviewInvalid != 3 {
		t.Fatalf("invalid=%d, want 3; issues=%+v", audit.MissReviewInvalid, audit.Issues)
	}
	issueKinds := map[string]bool{}
	for _, issue := range audit.Issues {
		issueKinds[issue.Kind] = true
	}
	for _, kind := range []string{"obligation-missing", "stale-provenance", "source-change-unbound"} {
		if !issueKinds[kind] {
			t.Fatalf("missing audit issue %q; issues=%+v", kind, audit.Issues)
		}
	}

	fixed, err := fixAppleCVEMissReviews(ctx, store, rows)
	if err != nil {
		t.Fatal(err)
	}
	if fixed != len(rows) {
		t.Fatalf("fixed=%d, want %d", fixed, len(rows))
	}
	gotRows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "in-progress", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(gotRows) != len(rows) {
		t.Fatalf("reopened rows=%+v, want %d", gotRows, len(rows))
	}
	for _, row := range gotRows {
		if row.MissReviewSubstatus != intelligence.AppleCVEMissReviewSubstatusPrescribedFixPending {
			t.Fatalf("lead %s substatus=%q, want prescribed-fix-pending", row.LeadKey, row.MissReviewSubstatus)
		}
		if !strings.Contains(row.MissReviewEvidence, "prior-review-evidence:") {
			t.Fatalf("lead %s lost prior review evidence: %q", row.LeadKey, row.MissReviewEvidence)
		}
	}
	gotByLead := map[string]intelligence.AppleCVEMatrixRow{}
	for _, row := range gotRows {
		gotByLead[row.LeadKey] = row
	}
	if gotByLead[rows[0].LeadKey].Status != "covered" || gotByLead[rows[1].LeadKey].Status != "covered" || gotByLead[rows[2].LeadKey].Status != "needs-diff" {
		t.Fatalf("repair changed lifecycle state: %+v", gotRows)
	}
}

func TestAppleCVEFixMissReviewEvidenceConvergesOnRepeat(t *testing.T) {
	// Regression: appleCVEMissReviewStateEvidence used whole-string dedupe, so once a prior
	// evidence string had been append-joined it never equalled a fresh diff_evidence /
	// status_reason fragment. Every -fix-miss-review pass re-appended the same block and the
	// field grew without bound (~239 bytes/run on the live matrix). Fragment-level dedupe must
	// make the second and later runs reproduce the first exactly.
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	t.Setenv("APPLEWORM_INTEL_DB", dbPath)
	store, err := intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-86950", AdvisoryURL: "https://support.apple.com/en-us/149228",
		ReleaseName: "macOS 26.7.1", Product: "macOS", Version: "26.7.1", Component: "CoreGraphics",
		Category: "memory_corruption", VulnClass: "memory safety",
		TargetImages: []string{"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"},
		Status:       "needs-diff", StatusSubstatus: "queued-diff",
		StatusReason:     "variant diff inputs supplied; evidence recorded in diff_evidence",
		DiffEvidence:     "queued by needs-diff timeout rule; target_image=/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
		MissReviewStatus: "required", LeadKey: "apple-cve-cve-2026-86950-macos-26-7-1-coregraphics",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	evidence := func() string {
		rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "all", Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 {
			t.Fatalf("rows=%d, want 1", len(rows))
		}
		return rows[0].MissReviewEvidence
	}
	for i := 0; i < 3; i++ {
		if _, err := fixAppleCVEMissReviews(context.Background(), store, []intelligence.AppleCVEMatrixRow{row}); err != nil {
			t.Fatal(err)
		}
	}
	first := evidence()
	if strings.Count(first, "queued by needs-diff timeout rule") != 1 {
		t.Fatalf("diff_evidence fragment duplicated in %q", first)
	}
	if strings.Count(first, "variant diff inputs supplied") != 1 {
		t.Fatalf("status_reason fragment duplicated in %q", first)
	}
	for i := 0; i < 2; i++ {
		if _, err := fixAppleCVEMissReviews(context.Background(), store, []intelligence.AppleCVEMatrixRow{row}); err != nil {
			t.Fatal(err)
		}
		if got := evidence(); got != first {
			t.Fatalf("repeat run changed evidence length %d -> %d:\n%s", len(first), len(got), got)
		}
	}
}

func TestAppleCVEMissReviewRelatedHoldsPreserveEvidenceStatus(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data", "learning", "outcomes.jsonl")
	rows := `{"lead":"quarantine-boundary","surface":"quarantine/LaunchServices","outcome":"hold","build":"25F84","evidence":"missing.txt"}` + "\n" +
		`{"lead":"quarantine-confirmed","surface":"quarantine","outcome":"hold","build":"25F84","evidence":"present.txt"}` + "\n" +
		`{"lead":"unrelated","surface":"WebKit","outcome":"hold","build":"25F84","evidence":"present.txt"}` + "\n"
	rows += `{"lead":"package-repair","surface":"submissions/quarantine/other-package","outcome":"hold","build":"25F84","evidence":"present.txt"}` + "\n"
	rows += `{"lead":"kernel-unrelated","surface":"Gatekeeper / quarantine","outcome":"hold","build":"25F84","evidence":"present.txt"}` + "\n"
	rows += `{"lead":"yield:submissions/quarantine/package","surface":"package-repair","outcome":"hold","build":"25F84","evidence":"present.txt"}` + "\n"
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(rows), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "present.txt"), []byte("proof"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := appleCVEMissReviewRelatedHolds(path, "Quarantine")
	if len(got) != 2 || got[0].Lead != "quarantine-boundary" || got[0].EvidenceStatus != "missing" || got[1].EvidenceStatus != "present" {
		t.Fatalf("related holds=%+v", got)
	}
	if other := appleCVEMissReviewRelatedHolds(path, "WebKit"); len(other) != 1 || other[0].Lead != "unrelated" {
		t.Fatalf("other component=%+v", other)
	}
}

func TestAppleCVEMissAnalysisCLIClassifiesAdvisoryCoverage(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cve.db")
	t.Setenv("APPLEWORM_INTEL_DB", dbPath)
	store, err := intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	advisory := "https://support.apple.com/en-us/149035"
	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID:       "CVE-2026-84518",
			AdvisoryURL: advisory,
			ReleaseName: "macOS Golden Gate 27",
			Product:     "macOS",
			Version:     "27.0",
			Component:   "Safari",
			Category:    "privacy_bypass",
			VulnClass:   "tracking protection bypass",
			TargetImages: []string{
				"/Applications/Safari.app/Contents/MacOS/Safari",
			},
			Status:   "covered",
			Priority: 80,
		},
		{
			CVEID:       "CVE-2026-84635",
			AdvisoryURL: advisory,
			ReleaseName: "macOS Golden Gate 27",
			Product:     "macOS",
			Version:     "27.0",
			Component:   "WebKit",
			Category:    "denial_of_service",
			VulnClass:   "availability",
			TargetImages: []string{
				"/System/Library/Frameworks/WebKit.framework/WebKit",
			},
			Status:   "diffed",
			Priority: 50,
		},
		{
			CVEID:           "CVE-2026-84559",
			AdvisoryURL:     advisory,
			ReleaseName:     "macOS Golden Gate 27",
			Product:         "macOS",
			Version:         "27.0",
			Component:       "UnmappedComponent",
			Category:        "privacy_bypass",
			VulnClass:       "privacy bypass",
			Status:          "unmapped",
			StatusSubstatus: "needs-target-map",
			Priority:        70,
		},
		{
			CVEID:           "CVE-2026-84560",
			AdvisoryURL:     advisory,
			ReleaseName:     "macOS Golden Gate 27",
			Product:         "macOS",
			Version:         "27.0",
			Component:       "Foundation",
			Category:        "ui_spoofing",
			VulnClass:       "secure prompt clickjacking",
			TargetImages:    []string{"/System/Library/Frameworks/Foundation.framework/Foundation"},
			Status:          "needs-diff",
			StatusSubstatus: "missing-version-cache",
			Priority:        70,
		},
		{
			CVEID:       "CVE-2026-64731",
			AdvisoryURL: "https://support.apple.com/en-us/128067",
			ReleaseName: "macOS Tahoe 26.6",
			Product:     "macOS",
			Version:     "26.6",
			Component:   "WebKit",
			Category:    "memory_corruption",
			VulnClass:   "memory safety",
			TargetImages: []string{
				"/System/Library/Frameworks/WebKit.framework/WebKit",
			},
			Status:   "needs-diff",
			Priority: 100,
		},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		cmdAppleCVEs([]string{"miss-analysis", "-advisory", advisory, "-product", "macOS", "-json"})
	})
	var report appleCVEMissAnalysisReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("miss-analysis json decode failed: %v\n%s", err, out)
	}
	if report.Rows != 4 || report.CVEs != 4 || report.MatrixSeen != 4 {
		t.Fatalf("report counts=%+v, want four advisory rows", report)
	}
	if report.Found != 1 || report.Seen != 1 || report.Unseen != 1 || report.Blocked != 1 {
		t.Fatalf("bucket counts found=%d seen=%d unseen=%d blocked=%d", report.Found, report.Seen, report.Unseen, report.Blocked)
	}
	if report.Statuses["needs-diff"] != 1 || report.Statuses["covered"] != 1 || report.Statuses["diffed"] != 1 || report.Statuses["unmapped"] != 1 {
		t.Fatalf("status counts=%+v", report.Statuses)
	}
}

func TestAppleCVERejectsHollowProvenanceOnlyEvidenceFile(t *testing.T) {
	dir := t.TempDir()
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldwd) })
	if err := os.MkdirAll(filepath.Join("work", "leads", "cve", "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	hollow := filepath.Join("work", "leads", "cve", "evidence", "hollow.md")
	hollowText := strings.Join([]string{
		"# CVE-2026-64723 three-symbol normalized comparison",
		"",
		"APPLEWORM_PASS_PROVENANCE",
		"lead: apple-cve-cve-2026-64723-macos-26-6-kernel",
		"source_root: work/variant-kernel/25F84 and work/variant-kernel/25G72",
		"source_rev: 25F84:sha256:old;25G72:sha256:new",
		"target_build: 25G72",
		"boundary: unprivileged app to XNU kernel information-disclosure boundary",
		"victim: XNU kernel (CVE-specific consumer not yet mapped)",
		"input_sha256: NONE",
		"artifact_sha256: PENDING",
		"mode: current",
		"",
		"No VM run or kernel trigger was sent. TARGET_TRIGGER_SENT=0.",
	}, "\n")
	if err := os.WriteFile(hollow, []byte(hollowText), 0o644); err != nil {
		t.Fatal(err)
	}
	err = validateAppleCVEMarkEvidence("needs-diff", hollow, "")
	if err == nil || !strings.Contains(err.Error(), "provenance/no-trigger") {
		t.Fatalf("hollow needs-diff evidence error = %v", err)
	}
	audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{{
		CVEID:        "CVE-2026-64723",
		LeadKey:      "apple-cve-cve-2026-64723-macos-26-6-kernel",
		Status:       "needs-diff",
		Category:     "information_disclosure",
		VulnClass:    "kernel memory disclosure",
		DiffEvidence: hollow,
	}})
	if audit.EmptyLocations != 1 || len(audit.Issues) == 0 || audit.Issues[0].Kind != "hollow-evidence" {
		t.Fatalf("audit = %+v, want hollow-evidence issue", audit)
	}

	concrete := filepath.Join("work", "leads", "cve", "evidence", "concrete-hold.md")
	concreteText := strings.Join([]string{
		"# Current-provenance HOLD",
		"",
		"APPLEWORM_PASS_PROVENANCE",
		"lead: apple-cve-cve-2026-64723-macos-26-6-kernel",
		"source_root: work/variant-kernel/25F84 and work/variant-kernel/25G72",
		"source_rev: 25F84:sha256:old;25G72:sha256:new",
		"target_build: 25G72",
		"boundary: unprivileged app to XNU kernel information-disclosure boundary",
		"victim: XNU kernel (CVE-specific consumer not yet mapped)",
		"input_sha256: NONE",
		"artifact_sha256: PENDING",
		"mode: current",
		"",
		"old input: work/variant-kernel/25F84/kernelcache.release.VirtualMac2,1",
		"new input: work/variant-kernel/25G72/kernelcache.release.VirtualMac2,1",
		"candidate: com.apple.kernel:_cluster_write_ext has a changed branch around the trusted write size field.",
		"No target trigger was sent. TARGET_TRIGGER_SENT=0.",
	}, "\n")
	if err := os.WriteFile(concrete, []byte(concreteText), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateAppleCVEMarkEvidence("needs-diff", concrete, ""); err != nil {
		t.Fatalf("concrete current-provenance hold evidence rejected: %v", err)
	}
}

func TestAppleCVELeadCommandsUseRuntimeRelativeMemBinary(t *testing.T) {
	out := captureStdout(t, func() {
		printAppleCVELeads([]intelligence.AppleCVEMatrixRow{{
			LeadKey:      "apple-cve-cve-2026-0001-macos-26-5-kernel",
			CVEID:        "CVE-2026-0001",
			Priority:     90,
			Component:    "Kernel",
			ReleaseName:  "macOS Tahoe 26.5",
			Category:     "privilege_escalation",
			TargetImages: []string{"work/variant-kernel/25F84/kernelcache.release.vma2"},
		}})
	})
	if !strings.Contains(out, "lease: ./bin/appleworm-mem lease ") {
		t.Fatalf("lead output missing executable lease command:\n%s", out)
	}
	if strings.Contains(out, "lease: appleworm-mem ") {
		t.Fatalf("lead output used bare lease command:\n%s", out)
	}

	out = captureStdout(t, func() {
		printAppleCVELeads([]intelligence.AppleCVEMatrixRow{{
			LeadKey:     "apple-cve-cve-2026-0002-macos-26-5-kernel",
			CVEID:       "CVE-2026-0002",
			Priority:    70,
			Component:   "Kernel",
			ReleaseName: "macOS Tahoe 26.5",
		}})
	})
	if !strings.Contains(out, "skip-lease: ./bin/appleworm-mem apple-cves mark ") {
		t.Fatalf("lead output missing executable skip command:\n%s", out)
	}
	if strings.Contains(out, "skip-lease: appleworm-mem ") {
		t.Fatalf("lead output used bare skip command:\n%s", out)
	}
}

func TestAppleCVELeadOutputShowsVulnLookupAsTriageOnly(t *testing.T) {
	row := intelligence.AppleCVEMatrixRow{
		LeadKey:      "apple-cve-cve-2026-70002-macos-26-6-kernel",
		CVEID:        "CVE-2026-70002",
		AdvisoryURL:  "https://support.apple.com/enriched",
		ReleaseName:  "macOS Tahoe 26.6",
		Product:      "macOS",
		Version:      "26.6",
		Component:    "Kernel",
		Category:     "memory_corruption",
		VulnClass:    "kernel memory corruption",
		Status:       "needs-diff",
		Priority:     82,
		TargetImages: []string{"com.apple.kernel"},
		VulnLookup: &intelligence.VulnLookupEnrichment{
			CVEID:             "CVE-2026-70002",
			ExternalCVSSScore: 9.8,
			ExternalCWEs:      []string{"CWE-787"},
			KEVCount:          1,
			SightingCount:     2,
			EPSSScore:         0.03123,
			EPSSPercentile:    0.96,
		},
	}

	out := captureStdout(t, func() { printAppleCVELeads([]intelligence.AppleCVEMatrixRow{row}) })
	if !strings.Contains(out, "vulnlookup_boost=") {
		t.Fatalf("lead header did not show vulnlookup priority consumption:\n%s", out)
	}
	if !strings.Contains(out, "vulnlookup: triage-only kev=1 sightings=2 external_cvss=9.8 cwes=CWE-787") {
		t.Fatalf("lead output did not show vulnlookup as triage-only structured context:\n%s", out)
	}
}

func TestAppleCVELeadEvidenceFileBlockerSkipsLease(t *testing.T) {
	dir := t.TempDir()
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldwd) })
	if err := os.MkdirAll(filepath.Join("work", "variant-kernel", "25E246"), 0o755); err != nil {
		t.Fatal(err)
	}
	evidence := filepath.Join("work", "smb-needs-diff.txt")
	text := strings.Join([]string{
		"Decision: needs-diff",
		"Mapped primary target: /System/Library/KernelCollections/SystemKernelExtensions.kc",
		"Fixed-side 26.4 kernelcache inputs staged locally:",
		"work/variant-kernel/25E246/25E246__MacOS/kernelcache.release.*",
		"Need exact vulnerable pre-26.4 26.3/25D and fixed 26.4/25E same-arch kernelcache roots.",
	}, "\n")
	if err := os.WriteFile(evidence, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	row := intelligence.AppleCVEMatrixRow{
		LeadKey:      "apple-cve-cve-2026-28835-macos-26-4-smb",
		CVEID:        "CVE-2026-28835",
		Status:       "needs-diff",
		Component:    "SMB",
		ReleaseName:  "macOS Tahoe 26.4",
		DiffEvidence: evidence,
	}
	if !appleCVEEvidenceBlocksDiff(evidence, "") {
		t.Fatalf("evidence file blocker was not detected")
	}
	if got := normalizeAppleCVEMarkStatusForCLI("needs-diff", evidence); got != "deferred" {
		t.Fatalf("normalized status = %q, want deferred", got)
	}
	audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row})
	if audit.BlockedNeedsDiff != 1 {
		t.Fatalf("audit=%+v, want blocked needs-diff", audit)
	}
	out := captureStdout(t, func() { printAppleCVELeads([]intelligence.AppleCVEMatrixRow{row}) })
	if !strings.Contains(out, "BLOCKED_NEEDS_INPUT") || !strings.Contains(out, "skip-lease: ./bin/appleworm-mem apple-cves mark") {
		t.Fatalf("blocked lead did not render skip-lease:\n%s", out)
	}
	if strings.Contains(out, " lease: ./bin/appleworm-mem lease ") {
		t.Fatalf("blocked lead rendered lease:\n%s", out)
	}
}

func TestAppleCVELeadMissingVersionSubstatusSkipsLease(t *testing.T) {
	row := intelligence.AppleCVEMatrixRow{
		LeadKey:         "apple-cve-cve-2026-28834-macos-26-4-gpu-drivers",
		CVEID:           "CVE-2026-28834",
		Status:          "needs-diff",
		StatusSubstatus: "missing-version-cache",
		Component:       "GPU Drivers",
		ReleaseName:     "macOS Tahoe 26.4",
		DiffEvidence:    "mapped target /System/Library/Extensions/IOGPUFamily.kext/Contents/MacOS/IOGPUFamily",
		TargetImages:    []string{"/System/Library/Extensions/IOGPUFamily.kext/Contents/MacOS/IOGPUFamily"},
	}
	out := captureStdout(t, func() { printAppleCVELeads([]intelligence.AppleCVEMatrixRow{row}) })
	if !strings.Contains(out, "BLOCKED_NEEDS_INPUT") || !strings.Contains(out, "skip-lease: ./bin/appleworm-mem apple-cves mark") {
		t.Fatalf("missing-version-cache lead did not render skip-lease:\n%s", out)
	}
	if !strings.Contains(out, "location: /System/Library/Extensions/IOGPUFamily.kext/Contents/MacOS/IOGPUFamily") {
		t.Fatalf("missing-version-cache lead hid mapped target location:\n%s", out)
	}
	if strings.Contains(out, "location: BLOCKED_NEEDS_INPUT") {
		t.Fatalf("missing-version-cache lead conflated target location with input blocker:\n%s", out)
	}
	if strings.Contains(out, " lease: ./bin/appleworm-mem lease ") {
		t.Fatalf("missing-version-cache lead rendered lease:\n%s", out)
	}
}

func TestAppleCVERepairCachePreservesMappedLeadWithoutExactCache(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-28819",
		AdvisoryURL: "https://support.apple.com/en-us/127116",
		ReleaseName: "macOS Sequoia 15.7.7",
		Product:     "macOS",
		Version:     "15.7.7",
		Component:   "Wi-Fi",
		Impact:      "An app may be able to execute arbitrary code with kernel privileges",
		Category:    "privilege_escalation",
		VulnClass:   "privilege escalation",
		Status:      "needs-diff",
		Priority:    110,
		DiffEvidence: "mapped target /System/Library/Extensions/IO80211Family.kext:" +
			"IO80211BssManager::getAssociatedAuthType(apple80211_authtype_data*) RSN AKM-suite parsing loop",
		LeadKey: "apple-cve-cve-2026-28819-macos-15-7-7-wi-fi",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.Disposition != "blocked-missing-cache" || result.Status != "needs-diff" {
		t.Fatalf("result=%+v, want needs-diff with separate missing-cache disposition", result)
	}
	if !strings.Contains(result.Evidence, "blocker=missing input/cache") || !strings.Contains(result.Evidence, "IO80211Family.kext") {
		t.Fatalf("evidence=%q missing exact blocker/target", result.Evidence)
	}
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].LeadKey != row.LeadKey || rows[0].DiffEvidence != row.DiffEvidence {
		t.Fatalf("needs-diff rows=%+v, want original mapping evidence preserved", rows)
	}
}

func TestAppleCVERepairCacheClearsStaleQueuedDiffForLowValueKernelTarget(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	row := intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-28834",
		AdvisoryURL:     "https://support.apple.com/en-us/126794",
		ReleaseName:     "macOS Tahoe 26.4",
		Product:         "macOS",
		Version:         "26.4",
		Component:       "GPU Drivers",
		Impact:          "An app may be able to cause unexpected system termination",
		Category:        "race_condition",
		VulnClass:       "race condition",
		Status:          "needs-diff",
		StatusSubstatus: "queued-diff",
		StatusReason:    "exact staged variant inputs are cache-ready",
		Priority:        10,
		DiffEvidence:    "mapped target /System/Library/Extensions/IOGPUFamily.kext/Contents/MacOS/IOGPUFamily",
		TargetImages:    []string{"/System/Library/Extensions/IOGPUFamily.kext/Contents/MacOS/IOGPUFamily"},
		LeadKey:         "apple-cve-cve-2026-28834-macos-26-4-gpu-drivers",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.Disposition != "noop-low-value" || result.Status != "needs-diff" {
		t.Fatalf("result=%+v, want low-value row preserved while clearing stale readiness", result)
	}
	refreshed, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.StatusSubstatus != "missing-version-cache" || !strings.Contains(refreshed.StatusReason, "blocker=missing input/cache") {
		t.Fatalf("refreshed=%+v, want missing-version-cache replacing stale queued-diff", refreshed)
	}
}

func TestAppleCVEMarkLeadPreservesConcreteMappingWithoutExactCache(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2024-40781", AdvisoryURL: "https://support.apple.com/en-us/120912", ReleaseName: "macOS Ventura 13.6.8", Product: "macOS", Version: "13.6.8",
		Component: "PackageKit", Impact: "A local attacker may be able to elevate their privileges", Category: "privilege_escalation",
		Status: "unmapped", Priority: 85, LeadKey: "apple-cve-cve-2024-40781-macos-13-6-8-packagekit",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	evidence := "mapped target /System/Library/PrivateFrameworks/PackageKit.framework/PackageKit"
	result, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", evidence)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "needs-diff" || result.Disposition != "marked" || result.Evidence != evidence {
		t.Fatalf("result=%+v, want successful mapping with separate persisted cache blocker", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != "missing-version-cache" || got.DiffEvidence != evidence {
		t.Fatalf("stored row=%+v, want needs-diff with original evidence", got)
	}
	if len(got.TargetImages) != 1 || got.TargetImages[0] != "/System/Library/PrivateFrameworks/PackageKit.framework/PackageKit" {
		t.Fatalf("target_images=%v, want evidence-derived mapping persisted", got.TargetImages)
	}
}

func TestAppleCVEMarkLeadTerminalClosesReleaseSiblings(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	rows := []intelligence.AppleCVEMatrixRow{
		{CVEID: "CVE-2026-43750", AdvisoryURL: "https://support.apple.com/26-6", Product: "macOS", Version: "26.6", Component: "Wi-Fi", Status: "needs-diff", LeadKey: "wifi-26-6"},
		{CVEID: "CVE-2026-43750", AdvisoryURL: "https://support.apple.com/15-7-8", Product: "macOS", Version: "15.7.8", Component: "Wi-Fi", Status: "needs-diff", LeadKey: "wifi-15-7-8"},
	}
	for _, row := range rows {
		seedAppleCVERow(t, dir, row)
	}
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if _, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, "wifi-26-6", "covered", "runtime family oracle"); err != nil {
		t.Fatal(err)
	}
	covered, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "macOS", Status: "covered", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(covered) != 2 {
		t.Fatalf("covered rows=%+v, want both release siblings closed", covered)
	}
}

func TestAppleCVELeadsListingKeepsReleaseSiblingsIndependentlyReadable(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"15.4","build":"24E248"},
		{"version":"15.3.2","build":"24D81"},
		{"version":"14.7.5","build":"23H527"},
		{"version":"14.7.4","build":"23H420"},
		{"version":"13.7.5","build":"22H527"},
		{"version":"13.7.4","build":"22H420"}
	]`)
	for _, build := range []string{"24E248", "24D81", "23H527", "23H420", "22H527", "22H420"} {
		writeTestFile(t, filepath.Join(dir, "variant-diff", "old", build+"__MacOS", "dyld_shared_cache_arm64e"), "cache")
	}
	rows := []intelligence.AppleCVEMatrixRow{
		{CVEID: "CVE-2025-24215", AdvisoryURL: "https://support.apple.com/en-us/122373", Product: "macOS", Version: "15.4", Component: "CloudKit", Status: "needs-diff", TargetImages: []string{"/System/Library/PrivateFrameworks/CloudKitCode.framework/CloudKitCode"}, LeadKey: "apple-cve-cve-2025-24215-macos-15-4-cloudkit"},
		{CVEID: "CVE-2025-24215", AdvisoryURL: "https://support.apple.com/en-us/122374", Product: "macOS", Version: "14.7.5", Component: "CloudKit", Status: "needs-diff", TargetImages: []string{"/System/Library/PrivateFrameworks/CloudKitCode.framework/CloudKitCode"}, LeadKey: "apple-cve-cve-2025-24215-macos-14-7-5-cloudkit"},
		{CVEID: "CVE-2025-24215", AdvisoryURL: "https://support.apple.com/en-us/122375", Product: "macOS", Version: "13.7.5", Component: "CloudKit", Status: "needs-diff", TargetImages: []string{"/System/Library/PrivateFrameworks/CloudKitCode.framework/CloudKitCode"}, LeadKey: "apple-cve-cve-2025-24215-macos-13-7-5-cloudkit"},
	}
	for _, row := range rows {
		seedAppleCVERow(t, dir, row)
	}
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	for _, want := range rows {
		got, err := queryAppleCVELeadRows(context.Background(), store, "all", "needs-diff", 20, want.LeadKey)
		if err != nil {
			t.Fatalf("query exact lead %q: %v", want.LeadKey, err)
		}
		if len(got) != 1 || got[0].LeadKey != want.LeadKey {
			t.Fatalf("query exact lead %q returned %+v", want.LeadKey, got)
		}
	}

	got, err := queryAppleCVELeadRows(context.Background(), store, "all", "needs-diff", 20, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(rows) {
		t.Fatalf("default listing returned %d sibling rows, want %d: %+v", len(got), len(rows), got)
	}
	seen := map[string]bool{}
	for _, row := range got {
		seen[row.LeadKey] = true
	}
	for _, want := range rows {
		if !seen[want.LeadKey] {
			t.Fatalf("default listing hid release-specific row %q: %+v", want.LeadKey, got)
		}
	}
}

func TestAppleCVELeadsListingFiltersBlockedAndParkedNeedsDiffRows(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.5","build":"25F71"},
		{"version":"26.4","build":"25E246"}
	]`)
	for _, build := range []string{"25E246", "25F71"} {
		writeTestFile(t, filepath.Join(dir, "variant-diff", "old", build+"__MacOS", "dyld_shared_cache_arm64e"), "cache")
	}
	blocked := intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-90001",
		AdvisoryURL:     "https://support.apple.com/example-blocked",
		Product:         "macOS",
		Version:         "26.5",
		Component:       "Kernel",
		Impact:          "An app may be able to execute arbitrary code with kernel privileges",
		Category:        "privilege_escalation",
		VulnClass:       "kernel memory corruption",
		Status:          "needs-diff",
		StatusSubstatus: "missing-version-cache",
		StatusReason:    "blocker=missing input/cache",
		DiffEvidence:    "blocker=missing input/cache: exact security-only predecessor cache absent",
		TargetImages:    []string{"com.apple.kernel"},
		Priority:        145,
		LeadKey:         "apple-cve-cve-2026-90001-macos-26-5-kernel",
	}
	parked := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-90002",
		AdvisoryURL:  "https://support.apple.com/example-parked",
		Product:      "macOS",
		Version:      "26.5",
		Component:    "TV App",
		Impact:       "An app may be able to read files outside its container",
		Category:     "file-read/traversal",
		VulnClass:    "file read",
		Status:       "needs-diff",
		DiffEvidence: "mapped target /usr/libexec/tvd",
		TargetImages: []string{"/usr/libexec/tvd"},
		Priority:     140,
		LeadKey:      "apple-cve-cve-2026-90002-macos-26-5-tv-app",
	}
	runnable := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-90003",
		AdvisoryURL:  "https://support.apple.com/example-runnable",
		Product:      "macOS",
		Version:      "26.5",
		Component:    "Clipboard",
		Impact:       "An app may be able to access sensitive user data",
		Category:     "privacy_bypass",
		VulnClass:    "privacy bypass",
		Status:       "needs-diff",
		DiffEvidence: "mapped target /usr/libexec/pboard",
		TargetImages: []string{"/usr/libexec/pboard"},
		Priority:     50,
		LeadKey:      "apple-cve-cve-2026-90003-macos-26-5-clipboard",
	}
	for _, row := range []intelligence.AppleCVEMatrixRow{blocked, parked, runnable} {
		seedAppleCVERow(t, dir, row)
	}
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		ID: "parked-cve-action", Kind: "action", Lead: parked.LeadKey,
		ActionType: "static-audit", Target: "apple-cve-variant-diff:" + parked.LeadKey,
		CheapFilter: "exact staged input missing", Oracle: "staged input probe",
		ExpectedArtifact: "input or typed absence", StopRule: "paired observation records input availability",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		ID:             "parked-cve-action",
		Unix:           100,
		Kind:           "observation",
		Lead:           parked.LeadKey,
		Outcome:        "hold",
		OracleResult:   "producer input still absent for this exact lead",
		FailureClass:   "transient-infra",
		FailureSubtype: "producer-absent",
		NextAction:     "retry-later",
		MemoryWrite:    "./bin/appleworm-mem observe -lead " + parked.LeadKey + " -outcome hold -note producer-absent",
	}); err != nil {
		t.Fatal(err)
	}

	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	got, err := queryAppleCVELeadRows(context.Background(), store, "all", "needs-diff", 8, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].LeadKey != runnable.LeadKey {
		t.Fatalf("default leads returned %+v, want only runnable lead %q", got, runnable.LeadKey)
	}
	exact, err := queryAppleCVELeadRows(context.Background(), store, "all", "needs-diff", 8, blocked.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(exact) != 1 || exact[0].LeadKey != blocked.LeadKey {
		t.Fatalf("exact blocked lead query returned %+v", exact)
	}
}

// TestAppleCVELeadsListingReportsSuppressedRowsInsteadOfSilentAbsence pins the
// visibility contract that killed the recurring "apple-cves mark/query
// persistence defect" escalation class. Live repro before the fix:
// apple-cve-cve-2025-24156-macos-13-7-3-xsan persisted as
// status=needs-diff substatus=missing-version-cache, yet
// "apple-cves leads -status needs-diff -n 10000" printed nothing at all, so the
// hunter concluded the mark had not persisted and filed an overseer source
// request (data/learning/feedback.jsonl, oracle_result "mark returned marked
// but exact lead absent from needs-diff/deferred/unmapped/covered/dead queries
// at n=10000"). The store was correct; the query was silent.
func TestAppleCVELeadsListingReportsSuppressedRowsInsteadOfSilentAbsence(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.5","build":"25F71"},
		{"version":"26.4","build":"25E246"}
	]`)
	for _, build := range []string{"25E246", "25F71"} {
		writeTestFile(t, filepath.Join(dir, "variant-diff", "old", build+"__MacOS", "dyld_shared_cache_arm64e"), "cache")
	}

	// parked: persisted at needs-diff, mapped and cache-ready, but held out of
	// the queue by a typed resource-delta observation. This is the row whose
	// silence the hunter misread as an unpersisted mark.
	parked := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-90011",
		AdvisoryURL:  "https://support.apple.com/example-parked-visibility",
		Product:      "macOS",
		Version:      "26.5",
		Component:    "Xsan",
		Impact:       "An app may be able to execute arbitrary code with kernel privileges",
		Category:     "privilege_escalation",
		VulnClass:    "kernel memory corruption",
		Status:       "needs-diff",
		DiffEvidence: "mapped target /usr/libexec/xsand",
		TargetImages: []string{"/usr/libexec/xsand"},
		Priority:     145,
		LeadKey:      "apple-cve-cve-2026-90011-macos-26-5-xsan",
	}
	runnable := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-90012",
		AdvisoryURL:  "https://support.apple.com/example-runnable-visibility",
		Product:      "macOS",
		Version:      "26.5",
		Component:    "Clipboard",
		Impact:       "An app may be able to access sensitive user data",
		Category:     "privacy_bypass",
		VulnClass:    "privacy bypass",
		Status:       "needs-diff",
		DiffEvidence: "mapped target /usr/libexec/pboard",
		TargetImages: []string{"/usr/libexec/pboard"},
		Priority:     50,
		LeadKey:      "apple-cve-cve-2026-90012-macos-26-5-clipboard",
	}
	for _, row := range []intelligence.AppleCVEMatrixRow{parked, runnable} {
		seedAppleCVERow(t, dir, row)
	}
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		ID: "parked-visibility-action", Kind: "action", Lead: parked.LeadKey,
		ActionType: "static-audit", Target: "apple-cve-variant-diff:" + parked.LeadKey,
		CheapFilter: "exact staged input missing", Oracle: "staged input probe",
		ExpectedArtifact: "input or typed absence", StopRule: "paired observation records input availability",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		ID:             "parked-visibility-action",
		Unix:           100,
		Kind:           "observation",
		Lead:           parked.LeadKey,
		Outcome:        "hold",
		OracleResult:   "producer input still absent for this exact lead",
		FailureClass:   "transient-infra",
		FailureSubtype: "producer-absent",
		NextAction:     "retry-later",
		MemoryWrite:    "./bin/appleworm-mem observe -lead " + parked.LeadKey + " -outcome hold -note producer-absent",
	}); err != nil {
		t.Fatal(err)
	}

	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()

	// RED/GREEN: the persisted-but-parked row must be counted and announced.
	rows, suppressed, err := queryAppleCVELeadRowsWithVisibility(ctx, store, "all", "needs-diff", 8, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed != 1 {
		t.Fatalf("suppressed=%d, want 1 parked row reported (rows=%+v)", suppressed, rows)
	}
	notice := appleCVELeadParkedNotice("needs-diff", len(rows), suppressed)
	if notice == "" {
		t.Fatal("parked rows produced no visibility notice; a silent empty listing is indistinguishable from an unpersisted mark")
	}
	if !strings.Contains(notice, "-include-blocked") {
		t.Fatalf("notice does not name the recovery flag: %q", notice)
	}
	if !strings.Contains(notice, "NOT an unpersisted mark") {
		t.Fatalf("notice does not rule out the persistence-defect misreading: %q", notice)
	}

	// Opposite edge: the actionable neighbour must still be listed normally, so
	// the fix adds observability without weakening the actionability filter.
	if len(rows) != 1 || rows[0].LeadKey != runnable.LeadKey {
		t.Fatalf("actionable listing returned %+v, want only %q", rows, runnable.LeadKey)
	}

	// Must-still-be-silent: with nothing suppressed the footer must not fire, so
	// the notice cannot become background noise on a healthy queue.
	if got := appleCVELeadParkedNotice("needs-diff", 1, 0); got != "" {
		t.Fatalf("notice fired with zero suppressed rows: %q", got)
	}

	// -include-blocked surfaces the row and reports no suppression, so the count
	// is never double-charged against an unfiltered query. The conservation
	// invariant (shown + suppressed == everything persisted at this status) is
	// what makes a silent listing structurally impossible.
	all, suppressedAll, err := queryAppleCVELeadRowsWithVisibility(ctx, store, "all", "needs-diff", 8, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if suppressedAll != 0 {
		t.Fatalf("include-blocked suppressed=%d, want 0", suppressedAll)
	}
	if len(all) != 2 {
		t.Fatalf("include-blocked returned %d rows, want 2", len(all))
	}
	if len(rows)+suppressed != len(all) {
		t.Fatalf("visibility not conserved: shown=%d suppressed=%d total=%d", len(rows), suppressed, len(all))
	}

	// An exact -lead query bypasses filtering entirely and reports no suppression.
	exact, suppressedExact, err := queryAppleCVELeadRowsWithVisibility(ctx, store, "all", "needs-diff", 8, parked.LeadKey, false)
	if err != nil {
		t.Fatal(err)
	}
	if suppressedExact != 0 || len(exact) != 1 || exact[0].LeadKey != parked.LeadKey {
		t.Fatalf("exact lead query rows=%+v suppressed=%d", exact, suppressedExact)
	}
}

func TestAppleCVELeadsListingSuppressesMethodRotationParkedDiffedRows(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Chdir(dir)
	evidence := filepath.Join("work", "leads", "apple-cve-cve-2026-90021-macos-27-kernel", "evidence", "LEAF.md")
	writeTestFile(t, filepath.Join(dir, evidence), "changed_leaf=vm_shared_region_slide_page\n")
	parked := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-90021",
		AdvisoryURL:  "https://support.apple.com/example-method-rotation-visibility",
		Product:      "macOS",
		Version:      "27",
		Component:    "Kernel",
		Impact:       "An app may be able to cause unexpected system termination",
		Category:     "memory_corruption",
		VulnClass:    "kernel memory corruption",
		Status:       "diffed",
		DiffEvidence: evidence,
		TargetImages: []string{"com.apple.kernel"},
		Priority:     118,
		LeadKey:      "apple-cve-cve-2026-90021-macos-27-kernel",
	}
	runnableEvidence := filepath.Join("work", "leads", "apple-cve-cve-2026-90022-macos-27-smb", "evidence", "REACH.md")
	writeTestFile(t, filepath.Join(dir, runnableEvidence), "TARGET_TRIGGER_SENT=0\n")
	runnable := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-90022",
		AdvisoryURL:  "https://support.apple.com/example-runnable-diffed",
		Product:      "macOS",
		Version:      "27",
		Component:    "SMB",
		Impact:       "Mounting a maliciously crafted SMB network share may lead to system termination",
		Category:     "memory_corruption",
		VulnClass:    "memory safety",
		Status:       "diffed",
		DiffEvidence: runnableEvidence,
		TargetImages: []string{"/sbin/mount_smbfs"},
		Priority:     65,
		LeadKey:      "apple-cve-cve-2026-90022-macos-27-smb",
	}
	for _, row := range []intelligence.AppleCVEMatrixRow{parked, runnable} {
		seedAppleCVERow(t, dir, row)
	}
	recordYieldNextFeedbackAction(t, "method-rotation-action", parked.LeadKey)
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		ID:           "method-rotation-action",
		Unix:         time.Now().Unix() - 100,
		Kind:         "observation",
		Lead:         parked.LeadKey,
		Outcome:      "parsed",
		FailureClass: "none",
		NextAction:   "pivot",
		OracleResult: "current method reached the leaf but produced no Gate-0 artifact; requires new method",
		Artifact:     evidence,
		MemoryWrite:  "no CVE status change; method rotation required",
	}); err != nil {
		t.Fatal(err)
	}

	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, suppressed, err := queryAppleCVELeadRowsWithVisibility(context.Background(), store, "all", "diffed", 8, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed != 1 {
		t.Fatalf("suppressed=%d, want method-rotation row suppressed (rows=%+v)", suppressed, rows)
	}
	if len(rows) != 1 || rows[0].LeadKey != runnable.LeadKey {
		t.Fatalf("actionable diffed rows=%+v, want only %q", rows, runnable.LeadKey)
	}
	all, suppressedAll, err := queryAppleCVELeadRowsWithVisibility(context.Background(), store, "all", "diffed", 8, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if suppressedAll != 0 || len(all) != 2 {
		t.Fatalf("include-blocked rows=%+v suppressed=%d, want both rows and no suppression", all, suppressedAll)
	}
}

// TestAppleCVEMarkReportsQueryabilityOfThePersistedRow closes the loop at the
// mark site: the caller learns immediately that a successfully persisted row is
// parked, instead of discovering silence in a later status query. The verdict
// keys off the same structured actionability predicate the listing filter uses,
// never off evidence prose.
func TestAppleCVEMarkReportsQueryabilityOfThePersistedRow(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.5","build":"25F71"},
		{"version":"26.4","build":"25E246"}
	]`)
	for _, build := range []string{"25E246", "25F71"} {
		writeTestFile(t, filepath.Join(dir, "variant-diff", "old", build+"__MacOS", "dyld_shared_cache_arm64e"), "cache")
	}

	parked := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-90013",
		AdvisoryURL:  "https://support.apple.com/example-mark-parked",
		Product:      "macOS",
		Version:      "26.5",
		Component:    "NetFS",
		Impact:       "An app may be able to break out of its sandbox",
		Category:     "sandbox-escape",
		VulnClass:    "logic",
		Status:       "needs-diff",
		DiffEvidence: "mapped target /System/Library/Frameworks/NetFS.framework/NetFS",
		TargetImages: []string{"/System/Library/Frameworks/NetFS.framework/NetFS"},
		Priority:     120,
		LeadKey:      "apple-cve-cve-2026-90013-macos-26-5-netfs",
	}
	actionable := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-90014",
		AdvisoryURL:  "https://support.apple.com/example-mark-actionable",
		Product:      "macOS",
		Version:      "26.5",
		Component:    "Clipboard",
		Impact:       "An app may be able to access sensitive user data",
		Category:     "privacy_bypass",
		VulnClass:    "privacy bypass",
		Status:       "needs-diff",
		DiffEvidence: "mapped target /usr/libexec/pboard",
		TargetImages: []string{"/usr/libexec/pboard"},
		Priority:     50,
		LeadKey:      "apple-cve-cve-2026-90014-macos-26-5-clipboard",
	}
	for _, row := range []intelligence.AppleCVEMatrixRow{parked, actionable} {
		seedAppleCVERow(t, dir, row)
	}
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		ID: "mark-parked-action", Kind: "action", Lead: parked.LeadKey,
		ActionType: "static-audit", Target: "apple-cve-variant-diff:" + parked.LeadKey,
		CheapFilter: "exact staged input missing", Oracle: "staged input probe",
		ExpectedArtifact: "input or typed absence", StopRule: "paired observation records input availability",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		ID:             "mark-parked-action",
		Unix:           100,
		Kind:           "observation",
		Lead:           parked.LeadKey,
		Outcome:        "hold",
		OracleResult:   "producer input still absent for this exact lead",
		FailureClass:   "transient-infra",
		FailureSubtype: "producer-absent",
		NextAction:     "retry-later",
		MemoryWrite:    "./bin/appleworm-mem observe -lead " + parked.LeadKey + " -outcome hold -note producer-absent",
	}); err != nil {
		t.Fatal(err)
	}

	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()

	parkedRow, err := appleCVEFindLeadRow(ctx, store, parked.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := appleCVELeadQueryability(parkedRow); got != "parked(requires -include-blocked)" {
		t.Fatalf("queryability for a parked needs-diff row = %q", got)
	}

	// Opposite edge: a queue-visible row must not be mislabelled parked, or the
	// annotation becomes noise the caller learns to ignore.
	actionableRow, err := appleCVEFindLeadRow(ctx, store, actionable.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := appleCVELeadQueryability(actionableRow); got != "actionable" {
		t.Fatalf("queryability for a queue-visible needs-diff row = %q", got)
	}

	// The mark-site verdict and the listing must never disagree: whatever the
	// annotation calls queryable has to actually appear in the plain listing.
	rows, suppressed, err := queryAppleCVELeadRowsWithVisibility(ctx, store, "all", "needs-diff", 8, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed != 1 || len(rows) != 1 || rows[0].LeadKey != actionable.LeadKey {
		t.Fatalf("mark annotation disagrees with listing: rows=%+v suppressed=%d", rows, suppressed)
	}
}

func TestAppleCVEMarkLeadKeepsStructuredTargetSeparateFromProducerCachePaths(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	evidencePath := filepath.Join(dir, "system-extensions-target-map.txt")
	evidence := strings.Join([]string{
		"verified target /System/Library/Frameworks/SystemExtensions.framework/Versions/A/Helpers/sysextd",
		"exact admitted input /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e",
		"required old input work/variant-diff/old/24C101__MacOS/dyld_shared_cache_arm64e",
		"required new input work/variant-diff/old/24D60__MacOS/dyld_shared_cache_arm64e",
	}, "\n")
	if err := os.WriteFile(evidencePath, []byte(evidence), 0o600); err != nil {
		t.Fatal(err)
	}
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2025-24135", AdvisoryURL: "https://support.apple.com/example", ReleaseName: "macOS Sequoia 15.3", Product: "macOS", Version: "15.3",
		Component: "System Extensions", Impact: "An app may be able to gain elevated privileges", Category: "privilege_escalation",
		Status: "unmapped", Priority: 85, LeadKey: "apple-cve-cve-2025-24135-macos-15-3-system-extensions",
		// Simulate the live legacy corruption: producer inputs displaced the
		// concrete mapping in target_images during an earlier mark operation.
		TargetImages: []string{
			"/System/Library/Frameworks/SystemExtensions.framework/Versions/A/Helpers/sysextd",
			"/System/Library/Frameworks/SystemExtensions.framework/Versions/A/SystemExtensions",
			"/System/Library/LaunchDaemons/com.apple.sysextd.plist",
			"/System/Library/Sandbox/Profiles/com.apple.sysextd.sb",
			"/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e",
		},
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	if result.Disposition != "marked" {
		t.Fatalf("result=%+v, want mapping success reported independently of producer readiness", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/System/Library/Frameworks/SystemExtensions.framework/Versions/A/Helpers/sysextd"}
	if !reflect.DeepEqual(got.TargetImages, want) {
		t.Fatalf("target_images=%v, want structured concrete target %v; producer paths belong only to readiness evidence", got.TargetImages, want)
	}
	if got.StatusSubstatus != "missing-version-cache" || !strings.Contains(got.StatusReason, "blocker=missing input/cache") {
		t.Fatalf("stored row=%+v, want typed producer/cache blocker preserved", got)
	}
}

func TestAppleCVEMarkLeadKeepsCacheReadyHighValueNeedsDiff(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantDiffCache(t, dir, "packagekit-26.6.json", `[{"target_binary":"/System/Library/PrivateFrameworks/PackageKit.framework/PackageKit","new_version":"macOS 26.6"}]`)
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-64700", AdvisoryURL: "https://support.apple.com/en-us/128067", ReleaseName: "macOS Tahoe 26.6", Product: "macOS", Version: "26.6",
		Component: "PackageKit", Impact: "A local attacker may be able to elevate their privileges", Category: "privilege_escalation",
		Status: "unmapped", Priority: 85, LeadKey: "apple-cve-cve-2026-64700-macos-26-6-packagekit",
		TargetImages: []string{"/System/Library/PrivateFrameworks/PackageKit.framework/PackageKit"},
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	result, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", "mapped target /System/Library/PrivateFrameworks/PackageKit.framework/PackageKit")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "needs-diff" || !strings.Contains(result.Evidence, "PackageKit.framework/PackageKit") {
		t.Fatalf("result=%+v, want cache-ready needs-diff preserved", result)
	}
}

func TestAppleCVEMarkLeadAcceptsEvidenceFileWithAdmittedExactVariantInputs(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	setYieldNextFixtureEnv(t, dir)
	t.Setenv("APPLEWORM_DIFF_WORKDIR", filepath.Join(dir, "work", "variant-diff"))
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.4","build":"25E246"},
		{"version":"26.3.2","build":"25D2140"}
	]`)
	oldCache := filepath.Join("work", "variant-diff", "old", "25D2140__MacOS", "dyld_shared_cache_arm64e")
	newCache := filepath.Join("work", "variant-diff", "old", "25E246__MacOS", "dyld_shared_cache_arm64e")
	writeTestFile(t, filepath.Join(dir, oldCache), "old cache")
	writeTestFile(t, filepath.Join(dir, newCache), "new cache")
	target := "/System/Library/PrivateFrameworks/SystemMigration.framework/Versions/A/SystemMigration"
	evidencePath := filepath.Join(dir, "systemmigration-target-map.md")
	evidence := strings.Join([]string{
		"# CVE-2026-28844 SystemMigration concrete target map",
		"TARGET_IMAGES: " + target,
		"## Exact admitted variant inputs",
		"The current pipeline snapshot and existence checks admit an exact vulnerable/fixed pair without acquisition:",
		"- N-1: macOS 26.3 / build `25D2140`, extracted arm64e cache `" + oldCache + "`.",
		"- N: macOS 26.4 / build `25E246`, extracted arm64e cache `" + newCache + "`.",
		"All paths existed when checked. The required 25D2140 input is present for the next function-level patch diff.",
		"TARGET_TRIGGER_SENT=0",
		"PAYLOAD_SENT=0",
		"GATE0_ARTIFACT=NONE",
	}, "\n")
	writeTestFile(t, evidencePath, evidence)
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-28844", AdvisoryURL: "https://support.apple.com/en-us/126794", ReleaseName: "macOS Tahoe 26.4", Product: "macOS", Version: "26.4",
		Component: "SystemMigration", Impact: "An app may be able to read arbitrary files", Category: "file-read/traversal",
		Status: "unmapped", Priority: 50, LeadKey: "apple-cve-cve-2026-28844-macos-26-4-systemmigration",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if _, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", evidencePath); err != nil {
		t.Fatal(err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != "queued-diff" {
		t.Fatalf("stored row=%+v, want cache-ready queued-diff from admitted exact staged pair", got)
	}
	if got.StatusReason != "exact staged variant inputs are cache-ready" {
		t.Fatalf("status_reason=%q, want cache-ready readiness reason", got.StatusReason)
	}
	if !reflect.DeepEqual(got.TargetImages, []string{target}) {
		t.Fatalf("target_images=%v, want structured target %v", got.TargetImages, target)
	}
}

func TestAppleCVEMarkLeadDoesNotPersistInspectionCommandsAsTargets(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	evidencePath := filepath.Join(dir, "target-map.txt")
	evidence := "Concrete current-build target images\n/usr/libexec/sandboxd\ndependency: /usr/lib/libsandbox.1.dylib\n\nOracle commands\n/usr/bin/file /usr/libexec/sandboxd\n/usr/bin/codesign -dv /usr/libexec/sandboxd\n/usr/bin/otool -L /usr/libexec/sandboxd\n/usr/bin/shasum -a 256 /usr/libexec/sandboxd\n"
	if err := os.WriteFile(evidencePath, []byte(evidence), 0o600); err != nil {
		t.Fatal(err)
	}
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2025-43285", AdvisoryURL: "https://support.apple.com/example", ReleaseName: "macOS Sequoia 15.7", Product: "macOS", Version: "15.7",
		Component: "AppSandbox", Impact: "An app may be able to access protected user data", Category: "sandbox_escape",
		Status: "unmapped", Priority: 85, LeadKey: "apple-cve-cve-2025-43285-macos-15-7-appsandbox",
		TargetImages: []string{"/usr/bin/file"},
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if _, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", evidencePath); err != nil {
		t.Fatal(err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/usr/libexec/sandboxd", "/usr/lib/libsandbox.1.dylib"}
	if !reflect.DeepEqual(got.TargetImages, want) {
		t.Fatalf("target_images=%v, want only mapped carriers %v", got.TargetImages, want)
	}
}

func TestAppleCVEMarkNeedsDiffRequiresExactLeadForCacheAdmission(t *testing.T) {
	if err := validateAppleCVEMarkSelectorForCacheAdmission("", "needs-diff"); err == nil || !strings.Contains(err.Error(), "-lead") {
		t.Fatalf("error=%v, want exact-lead requirement", err)
	}
	if err := validateAppleCVEMarkSelectorForCacheAdmission("", "deferred"); err != nil {
		t.Fatalf("neighboring batch deferred mark rejected: %v", err)
	}
	if err := validateAppleCVEMarkSelectorForCacheAdmission("apple-cve-cve-2026-64700-macos-26-6-packagekit", "needs-diff"); err != nil {
		t.Fatalf("exact lead needs-diff rejected: %v", err)
	}
}

func TestAppleCVEVariantHighValueMatchesPipelineSensitiveDataContract(t *testing.T) {
	sensitive := intelligence.AppleCVEMatrixRow{
		Component: "StorageKit",
		Impact:    "An app may be able to access sensitive user data",
		Priority:  70,
	}
	if !appleCVEVariantHighValue(sensitive) {
		t.Fatal("sensitive-data row must use the same high-value admission as pipeline metrics")
	}
	memoryCorruption := intelligence.AppleCVEMatrixRow{
		Component:   "HFS",
		Description: "A memory corruption issue was addressed with improved validation",
		Priority:    45,
	}
	if !appleCVEVariantHighValue(memoryCorruption) {
		t.Fatal("description-level memory-corruption row must use the same high-value admission as pipeline metrics")
	}
	// A privacy row is admitted on its STRUCTURED category (privacy_bypass ->
	// reward-ceiling guard), never on advisory Description prose (CLAUDE.md
	// "Structured signals, not substring matching"). Every real macOS matrix
	// row carries a populated category; a category-less row that matched only
	// Apple's advisory text is not a shape the pipeline produces.
	structuredPrivacy := intelligence.AppleCVEMatrixRow{
		Component: "Safari",
		Category:  "privacy_bypass",
		Impact:    "An app may be able to access protected user data",
		Priority:  70,
	}
	if !appleCVEVariantHighValue(structuredPrivacy) {
		t.Fatal("privacy_bypass row must be admitted via its structured category, not advisory Description prose")
	}
	lowValue := intelligence.AppleCVEMatrixRow{
		Component: "WebKit",
		Impact:    "Visiting a website may lead to an app denial-of-service",
		Priority:  25,
	}
	if appleCVEVariantHighValue(lowValue) {
		t.Fatal("DoS-only low-priority row must remain outside high-value cache admission")
	}

	// Structured admission for the OOB-read-mislabeled-as-DoS class: a
	// denial_of_service row with real CVSS that already maps to a concrete
	// parser/daemon diff image must be admitted so the DoS label is falsifiable
	// (CLAUDE.md OOB-read priority rule; CVE-2026-43777 screensharingd).
	dosMappedParser := intelligence.AppleCVEMatrixRow{
		Component:    "ScreenSharing",
		Category:     "denial_of_service",
		Impact:       "Processing a maliciously crafted message may lead to a denial-of-service",
		CVSSScore:    7.5,
		Priority:     40,
		TargetImages: []string{"/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"},
	}
	if !appleCVEVariantHighValue(dosMappedParser) {
		t.Fatal("DoS row with real CVSS mapped to a concrete parser/daemon image must be admitted for variant diff")
	}

	// Opposite edge 1: the same category + CVSS but NO mapped diff image stays
	// out -- admission is derived from the concrete target mapping, not category
	// alone, so an unmapped DoS row cannot be force-admitted.
	dosUnmapped := intelligence.AppleCVEMatrixRow{
		Component: "ScreenSharing",
		Category:  "denial_of_service",
		Impact:    "Processing a maliciously crafted message may lead to a denial-of-service",
		CVSSScore: 7.5,
		Priority:  40,
	}
	if appleCVEVariantHighValue(dosUnmapped) {
		t.Fatal("DoS row without a mapped concrete diff image must not be admitted on category alone")
	}

	// Opposite edge 2: a mapped DoS row below the CVSS bar stays out.
	dosLowCVSS := intelligence.AppleCVEMatrixRow{
		Component:    "ScreenSharing",
		Category:     "denial_of_service",
		CVSSScore:    3.3,
		Priority:     40,
		TargetImages: []string{"/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"},
	}
	if appleCVEVariantHighValue(dosLowCVSS) {
		t.Fatal("mapped DoS row below the CVSS bar must not be admitted")
	}
}

// Regression guard (measured over all 3930 macOS matrix rows, 2026-10-03):
// the high-value variant classes whose bug-class signal lives ONLY in Apple's
// advisory Description ("An out-of-bounds read was addressed...", "A use after
// free issue...") carry a coarse structured category ("information_disclosure",
// "memory_corruption") that the reward-ceiling guard admits on its own. The
// admission gate therefore does NOT need advisory Description prose, and MUST
// keep admitting these rows from structured fields so no future refactor can
// silently fold the submission-tier info-leak / memory-safety variant channel
// (the exact silent fold that buried 419 rows before the floor fix).
func TestAppleCVEVariantHighValueAdmitsHighValueClassesWithoutDescription(t *testing.T) {
	cases := []intelligence.AppleCVEMatrixRow{
		{Component: "ImageIO", Category: "information_disclosure", VulnClass: "process memory disclosure", Impact: "Processing a maliciously crafted file may result in disclosure of process memory", Priority: 60},
		{Component: "HFS", Category: "memory_corruption", VulnClass: "memory safety", Impact: "An app may be able to cause unexpected system termination", Priority: 65},
		{Component: "Safari", Category: "privacy_bypass", VulnClass: "privacy bypass", Impact: "An app may be able to access protected user data", Priority: 70},
	}
	for _, row := range cases {
		if row.Description != "" {
			t.Fatalf("test row for %q must have empty Description to prove the gate is structure-driven", row.Component)
		}
		if !appleCVEVariantHighValue(row) {
			t.Fatalf("high-value class %q/%q must be admitted from structured fields with no advisory Description", row.Category, row.VulnClass)
		}
	}
}

func TestAppleCVERepairCacheLeavesReadyRowNeedsDiff(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	oldKC := filepath.Join("work", "variant-kernel", "24G90", "kernelcache.release.VirtualMac2,1")
	newKC := filepath.Join("work", "variant-kernel", "24G100", "kernelcache.release.VirtualMac2,1")
	writeTestMachOARM64(t, filepath.Join(dir, oldKC))
	writeTestMachOARM64(t, filepath.Join(dir, newKC))
	row := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-28819",
		AdvisoryURL:  "https://support.apple.com/en-us/127116",
		ReleaseName:  "macOS Sequoia 15.7.7",
		Product:      "macOS",
		Version:      "15.7.7",
		Component:    "Wi-Fi",
		Impact:       "An app may be able to execute arbitrary code with kernel privileges",
		Category:     "privilege_escalation",
		VulnClass:    "privilege escalation",
		Status:       "needs-diff",
		Priority:     110,
		DiffEvidence: "mapped target /System/Library/Extensions/IO80211Family.kext old=" + oldKC + " new=" + newKC,
		LeadKey:      "apple-cve-cve-2026-28819-macos-15-7-7-wi-fi",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.Disposition != "cache-ready" || result.Status != "needs-diff" {
		t.Fatalf("result=%+v, want cache-ready no-op", result)
	}
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].LeadKey != row.LeadKey {
		t.Fatalf("needs-diff rows=%+v, want original row", rows)
	}
	if len(rows[0].TargetImages) == 0 {
		t.Fatalf("persisted target_images=%v, want deterministic legacy mapping", rows[0].TargetImages)
	}
}

func TestAppleCVERepairAllCachesRequeuesDeferredMissingCacheWhenExactPairArrives(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.4","build":"25E246"},
		{"version":"26.3.2","build":"25D2140"}
	]`)
	writeTestFile(t, filepath.Join(dir, "variant-diff", "old", "25D2140__MacOS", "dyld_shared_cache_arm64e"), "old cache")
	writeTestFile(t, filepath.Join(dir, "variant-diff", "old", "25E246__MacOS", "dyld_shared_cache_arm64e"), "new cache")
	target := "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/LaunchServices"
	stale := "blocker=missing input/cache: high-value mapped needs-diff row target=" + target + " version=26.4 lacks exact old/new staged dyld pair"
	row := intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-28845",
		AdvisoryURL:     "https://support.apple.com/en-us/126794",
		ReleaseName:     "macOS Tahoe 26.4",
		Product:         "macOS",
		Version:         "26.4",
		Component:       "LaunchServices",
		Impact:          "An app may be able to access protected user data",
		Category:        "authorization",
		VulnClass:       "authorization issue",
		Status:          "deferred",
		StatusSubstatus: "blocked",
		StatusReason:    stale,
		Priority:        100,
		DiffEvidence:    stale,
		TargetImages:    []string{target},
		LeadKey:         "apple-cve-cve-2026-28845-macos-26-4-launchservices",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 1 || result.CacheReady != 1 || result.Blocked != 0 {
		t.Fatalf("result=%+v, want one deferred stale blocker requeued as cache-ready", result)
	}
	refreshed, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.Status != "needs-diff" || refreshed.StatusSubstatus != "queued-diff" {
		t.Fatalf("refreshed=%+v, want needs-diff queued-diff", refreshed)
	}
	if appleCVEEvidenceBlocksDiff(refreshed.DiffEvidence, refreshed.LeadKey) {
		t.Fatalf("diff_evidence still blocks diff: %q", refreshed.DiffEvidence)
	}
	if !strings.Contains(refreshed.DiffEvidence, "prior_evidence_sha256=") {
		t.Fatalf("diff_evidence=%q, want stale blocker provenance hash", refreshed.DiffEvidence)
	}
}

func TestAppleCVERepairAllCachesRequeuesAutoDeferredKernelcacheBlocker(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.6","build":"25G72"},
		{"version":"26.5.2","build":"25F84"}
	]`)
	writeTestMachOARM64(t, filepath.Join(dir, "work", "variant-kernel", "25F84", "25F84__MacOS", "kernelcache.release.VirtualMac2,1"))
	writeTestMachOARM64(t, filepath.Join(dir, "work", "variant-kernel", "25G72", "kernelcache.release.vma2"))

	stale := "auto-deferred by apple-cves audit: blocked-needs-diff: needs-diff evidence contains an input/cache blocker; prior_evidence=work/leads/yield_apple-cve-cve-2026-43682-macos-26-6-hfs/evidence/2026-08-25-CVE-2026-43682-hfs-miss-review.md"
	row := intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-43682",
		AdvisoryURL:     "https://support.apple.com/en-us/128067",
		ReleaseName:     "macOS Tahoe 26.6",
		Product:         "macOS",
		Version:         "26.6",
		Component:       "HFS",
		Impact:          "A remote user may be able to cause unexpected system termination or corrupt kernel memory",
		Category:        "memory_corruption",
		VulnClass:       "kernel memory corruption",
		Status:          "deferred",
		StatusSubstatus: "blocked",
		StatusReason:    stale,
		Priority:        145,
		DiffEvidence:    stale,
		TargetImages:    []string{"com.apple.filesystems.hfs.kext", "com.apple.filesystems.hfs"},
		LeadKey:         "apple-cve-cve-2026-43682-macos-26-6-hfs",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 1 || result.CacheReady != 1 || result.Blocked != 0 {
		t.Fatalf("result=%+v, want auto-deferred kernelcache blocker requeued as cache-ready", result)
	}
	refreshed, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.Status != "needs-diff" || refreshed.StatusSubstatus != "queued-diff" {
		t.Fatalf("refreshed=%+v, want needs-diff queued-diff", refreshed)
	}
	if appleCVEEvidenceBlocksDiff(refreshed.DiffEvidence, refreshed.LeadKey) {
		t.Fatalf("diff_evidence still blocks diff: %q", refreshed.DiffEvidence)
	}
}

func TestAppleCVERepairAllCachesBlocksMissingAndPreservesBothMappings(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantDiffCache(t, dir, "ready.json", `[{"target_binary":"/System/Library/Frameworks/WebKit.framework/WebKit","new_version":"macOS 26.6"}]`)
	missing := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-28819",
		AdvisoryURL:  "https://support.apple.com/en-us/127116",
		ReleaseName:  "macOS Sequoia 15.7.7",
		Product:      "macOS",
		Version:      "15.7.7",
		Component:    "Wi-Fi",
		Impact:       "An app may be able to execute arbitrary code with kernel privileges",
		Status:       "needs-diff",
		Priority:     110,
		DiffEvidence: "mapped target /System/Library/Extensions/IO80211Family.kext",
		LeadKey:      "apple-cve-cve-2026-28819-macos-15-7-7-wi-fi",
	}
	ready := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-64728",
		AdvisoryURL:  "https://support.apple.com/en-us/127116",
		ReleaseName:  "macOS Tahoe 26.6",
		Product:      "macOS",
		Version:      "26.6",
		Component:    "WebKit",
		Impact:       "Maliciously crafted web content may violate iframe sandboxing policy",
		Status:       "needs-diff",
		Priority:     100,
		DiffEvidence: "mapped target /System/Library/Frameworks/WebKit.framework/WebKit",
		LeadKey:      "apple-cve-cve-2026-64728-macos-26-6-webkit",
	}
	seedAppleCVERow(t, dir, missing)
	seedAppleCVERow(t, dir, ready)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 2 || result.Blocked != 1 || result.Deferred != 0 || result.CacheReady != 1 {
		t.Fatalf("result=%+v, want scanned=2 blocked=1 deferred=0 cache-ready=1", result)
	}
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("needs-diff rows=%+v, want both mapped rows preserved", rows)
	}
	readiness := map[string]string{}
	for _, got := range rows {
		readiness[got.LeadKey] = got.StatusSubstatus
	}
	if readiness[missing.LeadKey] != "missing-version-cache" || readiness[ready.LeadKey] != "queued-diff" {
		t.Fatalf("readiness=%v, want blocked row routed and ready neighbor queued", readiness)
	}
}

func TestAppleCVERepairAllCachesContinuesPastUnmappedRow(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	unmapped := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2025-43472", AdvisoryURL: "https://support.apple.com/en-us/test", Product: "macOS", Version: "15.7.2",
		Component: "Bash", Impact: "An app may be able to execute arbitrary code", Status: "needs-diff", Priority: 110,
		LeadKey: "apple-cve-cve-2025-43472-macos-15-7-2-bash",
	}
	mapped := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-99999", AdvisoryURL: "https://support.apple.com/en-us/test", Product: "macOS", Version: "15.7.2",
		Component: "dyld", Impact: "An app may be able to execute arbitrary code", Status: "needs-diff", Priority: 110,
		TargetImages: []string{"/usr/lib/dyld"}, DiffEvidence: "mapped target /usr/lib/dyld",
		LeadKey: "apple-cve-cve-2026-99999-macos-15-7-2-dyld",
	}
	seedAppleCVERow(t, dir, unmapped)
	seedAppleCVERow(t, dir, mapped)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 2 || result.Blocked != 2 || result.Unchanged != 0 {
		t.Fatalf("result=%+v, want both row-local blockers counted without aborting", result)
	}
	if len(result.BlockedDetails) != 1 || result.BlockedDetails[0].LeadKey != unmapped.LeadKey || result.BlockedDetails[0].Disposition != "blocked-missing-target" {
		t.Fatalf("blocked details=%+v, want typed missing-target detail", result.BlockedDetails)
	}
	refreshed, err := appleCVEFindLeadRow(context.Background(), store, mapped.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.StatusSubstatus != "missing-version-cache" {
		t.Fatalf("mapped neighbor substatus=%q, want repair to continue after unmapped row", refreshed.StatusSubstatus)
	}
	if _, err := repairAppleCVENeedsDiffCache(context.Background(), store, unmapped.LeadKey); err == nil {
		t.Fatal("single-lead repair accepted an unmapped row; want strict validation preserved")
	}
}

func TestAppleCVERepairCacheRejectsUnrelatedSameVersionArtifact(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeVariantDiffCache(t, dir, "unrelated.json", `[{"target_binary":"/System/Library/Frameworks/WebKit.framework/WebKit","new_version":"macOS 15.4"}]`)
	row := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2025-30462",
		AdvisoryURL:  "https://support.apple.com/en-us/122375",
		ReleaseName:  "macOS Sequoia 15.4",
		Product:      "macOS",
		Version:      "15.4",
		Component:    "dyld",
		Impact:       "Apps may be able to launch without App Sandbox restrictions",
		Status:       "needs-diff",
		Priority:     110,
		TargetImages: []string{"/usr/lib/dyld"},
		DiffEvidence: "mapped target /usr/lib/dyld",
		LeadKey:      "apple-cve-cve-2025-30462-macos-15-4-dyld",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.Disposition != "blocked-missing-cache" || result.Status != "needs-diff" {
		t.Fatalf("result=%+v, want unrelated artifact rejected without losing mapping lifecycle", result)
	}
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].StatusSubstatus != "missing-version-cache" {
		t.Fatalf("rows=%+v, want persisted missing-version-cache readiness", rows)
	}
	if rows[0].DiffEvidence != row.DiffEvidence {
		t.Fatalf("diff evidence=%q, want mapping evidence preserved as %q", rows[0].DiffEvidence, row.DiffEvidence)
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	refreshed, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.StatusSubstatus != "missing-version-cache" {
		t.Fatalf("refreshed row=%+v, want operational readiness preserved across advisory sync", refreshed)
	}
}

func TestAppleCVERepairCacheRowUsesPreloadedMatrixRow(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-99999", AdvisoryURL: "https://support.apple.com/en-us/test", Product: "macOS", Version: "15.4",
		Component: "dyld", Status: "needs-diff", Priority: 110,
		TargetImages: []string{"/usr/lib/dyld"}, DiffEvidence: "mapped target /usr/lib/dyld",
		LeadKey: "apple-cve-cve-2026-99999-macos-15-4-dyld",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := repairAppleCVENeedsDiffCacheRow(context.Background(), store, row)
	if err != nil {
		t.Fatal(err)
	}
	if result.LeadKey != row.LeadKey || result.Disposition != "blocked-missing-cache" {
		t.Fatalf("result=%+v, want preloaded row repaired without a store lookup", result)
	}
}

func TestAppleCVEAuditFixDeferPreservesPriorEvidence(t *testing.T) {
	dir := t.TempDir()
	row := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-28835",
		AdvisoryURL:  "https://support.apple.com/en-us/126794",
		ReleaseName:  "macOS Tahoe 26.4",
		Product:      "macOS",
		Version:      "26.4",
		Component:    "SMB",
		Status:       "needs-diff",
		DiffEvidence: "work/apple-cve-cve-2026-28835-macos-26-4-smb-needs-diff-20260708.txt",
		LeadKey:      "apple-cve-cve-2026-28835-macos-26-4-smb",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	audit := appleCVEAuditResult{Issues: []appleCVEAuditIssue{{
		Kind:    "blocked-needs-diff",
		LeadKey: row.LeadKey,
		CVEID:   row.CVEID,
		Status:  row.Status,
		Detail:  "needs-diff evidence contains an input/cache blocker",
	}}}
	fixed, err := deferAppleCVEAuditFindings(context.Background(), store, []intelligence.AppleCVEMatrixRow{row}, audit)
	if err != nil {
		t.Fatal(err)
	}
	if fixed != 1 {
		t.Fatalf("fixed=%d, want 1", fixed)
	}
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "deferred", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("deferred rows=%+v, want one row", rows)
	}
	if !strings.Contains(rows[0].DiffEvidence, "auto-deferred by apple-cves audit: blocked-needs-diff") ||
		!strings.Contains(rows[0].DiffEvidence, "prior_evidence="+row.DiffEvidence) {
		t.Fatalf("diff evidence did not preserve prior artifact: %q", rows[0].DiffEvidence)
	}
}

func TestAppleCVEAuditFixMissingStoresDurableInlineEvidence(t *testing.T) {
	dir := t.TempDir()
	row := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-0003",
		AdvisoryURL:  "https://support.apple.com/en-us/000003",
		ReleaseName:  "macOS Tahoe 26.6",
		Product:      "macOS",
		Version:      "26.6",
		Component:    "Kernel",
		Status:       "deferred",
		DiffEvidence: "work/leads/missing/evidence/variant-map.txt",
		LeadKey:      "apple-cve-cve-2026-0003-macos-26-6-kernel",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	audit := appleCVEAuditResult{Issues: []appleCVEAuditIssue{{
		Kind:    "missing-evidence-ref",
		LeadKey: row.LeadKey,
		CVEID:   row.CVEID,
		Status:  row.Status,
		Detail:  row.DiffEvidence,
	}}}
	fixed, err := fixAppleCVEMissingEvidence(context.Background(), store, []intelligence.AppleCVEMatrixRow{row}, audit, "work/apple-cves-audit-missing-ephemeral.txt")
	if err != nil {
		t.Fatal(err)
	}
	if fixed != 1 {
		t.Fatalf("fixed=%d, want 1", fixed)
	}
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "deferred", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("deferred rows=%+v, want one row", rows)
	}
	if strings.Contains(rows[0].DiffEvidence, "work/apple-cves-audit-missing-") ||
		strings.Contains(rows[0].DiffEvidence, row.DiffEvidence) {
		t.Fatalf("repair retained an ephemeral or missing path: %q", rows[0].DiffEvidence)
	}
	if !strings.Contains(rows[0].DiffEvidence, "missing_ref_sha256=") ||
		!strings.Contains(rows[0].DiffEvidence, "missing_ref_count=1") {
		t.Fatalf("repair omitted deterministic missing-reference identity: %q", rows[0].DiffEvidence)
	}
	if got := auditAppleCVERows(rows); got.MissingEvidenceRefs != 0 {
		t.Fatalf("repaired row re-alerted as missing evidence: %+v", got)
	}
}

func TestAppleCVEAuditResolvesRetiredSourceRequestEvidenceRef(t *testing.T) {
	defer appleCVETestChdir(t)()

	retired := filepath.Join("work", "overseer-source-requests", "variant-chain-floor-blocks-179-needs-diff-rows.md")
	resolved := filepath.Join("work", "overseer-source-requests", "resolved", "variant-chain-floor-blocks-179-needs-diff-rows.md")
	if err := os.MkdirAll(filepath.Dir(resolved), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resolved, []byte("retired source request receipt"), 0o640); err != nil {
		t.Fatal(err)
	}

	rows := []intelligence.AppleCVEMatrixRow{{
		CVEID:           "CVE-2025-46279",
		LeadKey:         "apple-cve-cve-2025-46279-macos-26-2-icons",
		Product:         "macOS",
		Version:         "26.2",
		Component:       "Icons",
		Category:        "privacy_bypass",
		VulnClass:       "privacy bypass",
		Status:          "deferred",
		StatusSubstatus: appleCVESubstatusEvidenceRefMissing,
		StatusReason:    appleCVEEvidenceRefParkReasonPrefix + "; missing_ref_count=1",
		TargetImages:    []string{"/System/Library/PrivateFrameworks/IconServices.framework/IconServices"},
		DiffEvidence:    "mapped target /System/Library/PrivateFrameworks/IconServices.framework/IconServices; producer request: " + retired,
	}}
	audit := auditAppleCVERows(rows)
	if audit.MissingEvidenceRefs != 0 {
		t.Fatalf("retired source-request evidence should resolve through resolved/: %+v", audit.Issues)
	}
}

func TestAppleCVEAuditTreatsPreDiffVariantRootsAsDependencies(t *testing.T) {
	defer appleCVETestChdir(t)()
	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID:        "CVE-2026-0004",
			LeadKey:      "apple-cve-cve-2026-0004-macos-26-6-gpu-drivers",
			Status:       "needs-diff",
			Category:     "memory_corruption",
			VulnClass:    "memory safety",
			TargetImages: []string{"/System/Library/Extensions/IOGPUFamily.kext"},
			DiffEvidence: "mapped IOGPUFamily kernel fileset; input root work/variant-kernel/",
		},
		{
			CVEID:        "CVE-2026-0005",
			LeadKey:      "apple-cve-cve-2026-0005-macos-26-6-gpu-drivers",
			Status:       "diffed",
			Category:     "memory_corruption",
			VulnClass:    "memory safety",
			TargetImages: []string{"/System/Library/Extensions/IOGPUFamily.kext"},
			DiffEvidence: "claimed artifact work/variant-kernel/",
		},
	}
	audit := auditAppleCVERows(rows)
	if audit.MissingEvidenceRefs != 1 {
		t.Fatalf("missing evidence refs=%d issues=%+v, want only diffed artifact", audit.MissingEvidenceRefs, audit.Issues)
	}
	if len(audit.Issues) != 1 || audit.Issues[0].LeadKey != rows[1].LeadKey || audit.Issues[0].Kind != "missing-evidence-ref" {
		t.Fatalf("issues=%+v, want missing diffed artifact only", audit.Issues)
	}
}

func TestAppleCVEAuditTreatsCompactVariantInputSetsAsDependencies(t *testing.T) {
	rows := []intelligence.AppleCVEMatrixRow{{
		CVEID:        "CVE-2026-0008",
		LeadKey:      "apple-cve-cve-2026-0008-macos-26-3-notification-center",
		Status:       "deferred",
		Category:     "sandbox_escape",
		VulnClass:    "sandbox escape",
		TargetImages: []string{"/System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter"},
		DiffEvidence: "inputs work/variant-diff{old,new} and work/variant-kernel={25F84,25G72}",
	}}
	audit := auditAppleCVERows(rows)
	if audit.MissingEvidenceRefs != 0 {
		t.Fatalf("compact variant input sets are dependencies, not evidence refs; issues=%+v", audit.Issues)
	}
}

func appleCVETestChdir(t *testing.T) func() {
	t.Helper()
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	return func() { _ = os.Chdir(oldwd) }
}

func TestAppleCVEAuditResolvesRelativeEvidenceAgainstLeadWorkspace(t *testing.T) {
	defer appleCVETestChdir(t)()

	leadKey := "yield:apple-cve-cve-2026-0006-macos-26-6-example"
	info, err := learning.LeadWorkspaceForKey(leadKey)
	if err != nil {
		t.Fatalf("LeadWorkspaceForKey: %v", err)
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o750); err != nil {
		t.Fatalf("mkdir evidence: %v", err)
	}
	artifact := filepath.Join(info.EvidenceDir, "gate0.txt")
	if err := os.WriteFile(artifact, []byte("mock artifact"), 0o640); err != nil {
		t.Fatalf("write artifact: %v", err)
	}

	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID:        "CVE-2026-0006",
			LeadKey:      leadKey,
			Status:       "diffed",
			TargetImages: []string{"/usr/libexec/example"},
			DiffEvidence: " Gate-0 artifact: evidence/gate0.txt",
		},
	}
	audit := auditAppleCVERows(rows)
	if audit.MissingEvidenceRefs != 0 {
		t.Fatalf("relative evidence ref resolved from lead workspace should not be missing; issues=%+v", audit.Issues)
	}
}

func TestAppleCVEAuditResolvesEvidenceForStrippedYieldPrefix(t *testing.T) {
	defer appleCVETestChdir(t)()

	// The yield queue created the workspace with a "yield:" prefix, but the
	// apple-cve ledger stores the lead key without it.
	workspaceKey := "yield:apple-cve-cve-2026-0007-macos-26-6-example"
	ledgerKey := "apple-cve-cve-2026-0007-macos-26-6-example"
	info, err := learning.LeadWorkspaceForKey(workspaceKey)
	if err != nil {
		t.Fatalf("LeadWorkspaceForKey: %v", err)
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o750); err != nil {
		t.Fatalf("mkdir evidence: %v", err)
	}
	artifact := filepath.Join(info.EvidenceDir, "gate0.txt")
	if err := os.WriteFile(artifact, []byte("mock artifact"), 0o640); err != nil {
		t.Fatalf("write artifact: %v", err)
	}

	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID:        "CVE-2026-0007",
			LeadKey:      ledgerKey,
			Status:       "diffed",
			TargetImages: []string{"/usr/libexec/example"},
			DiffEvidence: " Gate-0 artifact: evidence/gate0.txt",
		},
	}
	audit := auditAppleCVERows(rows)
	if audit.MissingEvidenceRefs != 0 {
		t.Fatalf("relative evidence ref should resolve via yield-prefixed workspace; issues=%+v", audit.Issues)
	}
}

func TestAppleCVEAuditResolvesBareFilenameAfterWorkspacePath(t *testing.T) {
	defer appleCVETestChdir(t)()

	leadKey := "apple-cve-cve-2024-54489-macos-15-2-disk-utility"
	workspaceKey := "yield:" + leadKey
	info, err := learning.LeadWorkspaceForKey(workspaceKey)
	if err != nil {
		t.Fatalf("LeadWorkspaceForKey: %v", err)
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o750); err != nil {
		t.Fatalf("mkdir evidence: %v", err)
	}
	for _, name := range []string{"CVE-2024-54489_component_map.md", "mount_vfstype_live_probe_25G72.txt", "mount_exec_mount_pathbuild.disas.txt"} {
		p := filepath.Join(info.EvidenceDir, name)
		if err := os.WriteFile(p, []byte("mock artifact"), 0o640); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID:        "CVE-2024-54489",
			LeadKey:      leadKey,
			Status:       "deferred",
			TargetImages: []string{"/sbin/mount"},
			DiffEvidence: "prior_evidence=work/leads/yield_apple-cve-cve-2024-54489-macos-15-2-disk-utility/evidence/CVE-2024-54489_component_map.md + mount_vfstype_live_probe_25G72.txt + mount_exec_mount_pathbuild.disas.txt",
		},
	}
	audit := auditAppleCVERows(rows)
	if audit.MissingEvidenceRefs != 0 {
		t.Fatalf("bare filenames after an absolute workspace path should resolve; issues=%+v", audit.Issues)
	}
}

func TestAppleCVEAuditIgnoresBareFilenameBeforeWorkspaceContext(t *testing.T) {
	defer appleCVETestChdir(t)()

	rows := []intelligence.AppleCVEMatrixRow{{
		CVEID:        "CVE-2026-64783",
		LeadKey:      "apple-cve-cve-2026-64783-macos-26-6-webkit",
		Status:       "covered",
		TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"},
		DiffEvidence: "prior attribution disproven: b8352ed0.json scoped JavaScriptCore+WebKit only",
	}}

	audit := auditAppleCVERows(rows)
	if audit.MissingEvidenceRefs != 0 {
		t.Fatalf("standalone prose filename should not be a missing evidence ref; issues=%+v", audit.Issues)
	}
}

func TestAppleCVEAuditIgnoresUnresolvedBareFilenameAfterWorkspaceContext(t *testing.T) {
	defer appleCVETestChdir(t)()

	leadKey := "apple-cve-cve-2026-64783-macos-26-6-webkit"
	workspaceKey := "yield:" + leadKey
	info, err := learning.LeadWorkspaceForKey(workspaceKey)
	if err != nil {
		t.Fatalf("LeadWorkspaceForKey: %v", err)
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o750); err != nil {
		t.Fatalf("mkdir evidence: %v", err)
	}
	artifact := filepath.Join(info.EvidenceDir, "cve-2026-64783-diff-triage-verdict.md")
	if err := os.WriteFile(artifact, []byte("mock artifact"), 0o640); err != nil {
		t.Fatalf("write artifact: %v", err)
	}

	rows := []intelligence.AppleCVEMatrixRow{{
		CVEID:        "CVE-2026-64783",
		LeadKey:      leadKey,
		Status:       "covered",
		TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"},
		DiffEvidence: artifact + " | prior attribution disproven: b8352ed0.json scoped JavaScriptCore+WebKit only",
	}}

	audit := auditAppleCVERows(rows)
	if audit.MissingEvidenceRefs != 0 {
		t.Fatalf("unresolved prose filename after workspace context should not be a missing evidence ref; issues=%+v", audit.Issues)
	}
}

func TestAppleCVEAuditIgnoresEllipsisEvidenceAbbreviation(t *testing.T) {
	defer appleCVETestChdir(t)()

	rows := []intelligence.AppleCVEMatrixRow{{
		CVEID:        "CVE-2026-64700",
		LeadKey:      "apple-cve-cve-2026-64700-macos-26-6-kernel",
		Status:       "deferred",
		TargetImages: []string{"com.apple.kernel"},
		DiffEvidence: "prior evidence summarized as .../evidence/proc_getexecutablevnode-disasm-25F84__25G72.txt",
	}}

	audit := auditAppleCVERows(rows)
	if audit.MissingEvidenceRefs != 0 {
		t.Fatalf("ellipsis-shortened evidence path should not be a missing evidence ref; issues=%+v", audit.Issues)
	}
}

func TestAppleCVECompressedEvidencePlaceholderRejected(t *testing.T) {
	evidence := "<<ccr:e181210fe12f,string,575B>>"
	if err := validateAppleCVEMarkEvidence("needs-diff", evidence, ""); err == nil {
		t.Fatalf("needs-diff compressed placeholder was accepted")
	}
	if err := validateAppleCVEMarkEvidence("diffed", evidence, ""); err == nil {
		t.Fatalf("diffed compressed placeholder was accepted")
	}
	audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{{
		CVEID:        "CVE-2026-28878",
		LeadKey:      "apple-cve-cve-2026-28878-macos-15-7-7-crash-reporter",
		Status:       "needs-diff",
		Category:     "memory_corruption",
		VulnClass:    "memory safety",
		DiffEvidence: evidence,
	}})
	if audit.EmptyLocations != 1 || len(audit.Issues) == 0 || audit.Issues[0].Kind != "compressed-evidence" {
		t.Fatalf("audit=%+v, want compressed-evidence issue", audit)
	}
}

func TestAppleCVEMarkLeadAdmitsComponentCommandCarriers(t *testing.T) {
	store, err := intelligence.NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	rows := []intelligence.AppleCVEMatrixRow{
		{CVEID: "CVE-2025-43254", AdvisoryURL: "https://support.apple.com/13-7-7", ReleaseName: "macOS Ventura 13.7.7", Product: "macOS", Version: "13.7.7", Component: "file", Status: "unmapped", LeadKey: "apple-cve-cve-2025-43254-macos-13-7-7-file"},
		{CVEID: "CVE-2025-6965", AdvisoryURL: "https://support.apple.com/15-6", ReleaseName: "macOS Sequoia 15.6", Product: "macOS", Version: "15.6", Component: "SQLite", Status: "unmapped", LeadKey: "apple-cve-cve-2025-6965-macos-15-6-sqlite"},
		{CVEID: "CVE-2024-44236", AdvisoryURL: "https://support.apple.com/14-7-1", ReleaseName: "macOS Sonoma 14.7.1", Product: "macOS", Version: "14.7.1", Component: "sips", Status: "unmapped", LeadKey: "apple-cve-cve-2024-44236-macos-14-7-1-sips"},
		{CVEID: "CVE-2024-45306", AdvisoryURL: "https://support.apple.com/13-7-2", ReleaseName: "macOS Ventura 13.7.2", Product: "macOS", Version: "13.7.2", Component: "Vim", Status: "unmapped", LeadKey: "apple-cve-cve-2024-45306-macos-13-7-2-vim"},
		{CVEID: "CVE-2025-99999", AdvisoryURL: "https://support.apple.com/15-6", ReleaseName: "macOS Sequoia 15.6", Product: "macOS", Version: "15.6", Component: "ImageIO", Status: "unmapped", LeadKey: "apple-cve-cve-2025-99999-macos-15-6-imageio"},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name      string
		lead      string
		component string
		target    string
	}{
		{name: "file", lead: "apple-cve-cve-2025-43254-macos-13-7-7-file", component: "file", target: "/usr/bin/file"},
		{name: "sqlite", lead: "apple-cve-cve-2025-6965-macos-15-6-sqlite", component: "SQLite", target: "/usr/bin/sqlite3"},
		{name: "sips", lead: "apple-cve-cve-2024-44236-macos-14-7-1-sips", component: "sips", target: "/usr/bin/sips"},
		{name: "vim", lead: "apple-cve-cve-2024-45306-macos-13-7-2-vim", component: "Vim", target: "/usr/bin/vim"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateAppleCVETargetImageOverride([]string{tc.target}); err == nil {
				t.Fatalf("generic override admitted component-specific command carrier %q", tc.target)
			}
			if err := validateAppleCVETargetImageOverrideForComponent([]string{tc.target}, tc.component); err != nil {
				t.Fatalf("component override rejected %q: %v", tc.target, err)
			}
			if err := validateAppleCVEMarkEvidence("needs-diff", "TARGET_IMAGE="+tc.target, tc.lead); err != nil {
				t.Fatalf("lead-hinted evidence rejected %q: %v", tc.target, err)
			}
			evidence := "TARGET_IMAGES: " + tc.target
			if _, err := markAppleCVELeadWithCacheAdmission(ctx, store, tc.lead, "needs-diff", evidence); err != nil {
				t.Fatalf("component command carrier rejected: %v", err)
			}
			if _, err := markAppleCVELeadWithCacheAdmission(ctx, store, tc.lead, "needs-diff", evidence, tc.target); err != nil {
				t.Fatalf("explicit component command carrier rejected: %v", err)
			}
			got, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 20})
			if err != nil {
				t.Fatal(err)
			}
			var exact []intelligence.AppleCVEMatrixRow
			for _, row := range got {
				if row.LeadKey == tc.lead {
					exact = append(exact, row)
				}
			}
			if len(exact) != 1 || !reflect.DeepEqual(exact[0].TargetImages, []string{tc.target}) {
				t.Fatalf("marked rows=%+v, want exact target %q", got, tc.target)
			}
			if !appleCVEVariantHasMappedTarget(exact[0]) {
				t.Fatalf("row with target_images=%v was treated as targetless", exact[0].TargetImages)
			}
			reason := appleCVEVariantMissingCacheEvidence(exact[0])
			if !strings.Contains(reason, "target="+tc.target) {
				t.Fatalf("missing-cache reason = %q, want target=%s", reason, tc.target)
			}
		})
	}

	if _, err := markAppleCVELeadWithCacheAdmission(ctx, store, "apple-cve-cve-2025-99999-macos-15-6-imageio", "needs-diff", "TARGET_IMAGES: /usr/bin/file"); err == nil {
		t.Fatalf("unrelated component admitted /usr/bin/file command transcript as a target")
	}
	if _, err := markAppleCVELeadWithCacheAdmission(ctx, store, "apple-cve-cve-2025-99999-macos-15-6-imageio", "needs-diff", "TARGET_IMAGES: /usr/bin/sips"); err == nil {
		t.Fatalf("unrelated component admitted /usr/bin/sips command transcript as a target")
	}
	if _, err := markAppleCVELeadWithCacheAdmission(ctx, store, "apple-cve-cve-2025-99999-macos-15-6-imageio", "needs-diff", "TARGET_IMAGES: /usr/bin/vim"); err == nil {
		t.Fatalf("unrelated component admitted /usr/bin/vim command transcript as a target")
	}
}

func TestResearchIntelAndBountyLeaseCommandsUseRuntimeRelativeMemBinary(t *testing.T) {
	cue := intelligence.ResearchIntelCue{
		ID:                  "sample",
		Title:               "sample lead",
		Status:              "open",
		Priority:            80,
		Component:           "SampleComponent",
		BugClass:            "sandbox_escape",
		Boundary:            "local app to Apple service",
		Primitive:           "file read",
		ArtifactRequirement: "Gate-0 artifact",
	}
	out := captureStdout(t, func() { printResearchIntelLeads([]intelligence.ResearchIntelCue{cue}) })
	if !strings.Contains(out, "lease: ./bin/appleworm-mem lease ") {
		t.Fatalf("research intel output missing executable lease command:\n%s", out)
	}
	if strings.Contains(out, "lease: appleworm-mem ") {
		t.Fatalf("research intel output used bare lease command:\n%s", out)
	}

	row := bountyRankForCue(cue, appleBountyReward{
		ID:           "sample-reward",
		Scope:        "macOS",
		MaxRewardUSD: 100000,
		EntryPoint:   "App Sandbox",
		EndPoint:     "User data",
	})
	if !strings.HasPrefix(row.LeaseCommand, "./bin/appleworm-mem lease ") {
		t.Fatalf("bounty lease command = %q, want ./bin/appleworm-mem", row.LeaseCommand)
	}
	if strings.HasPrefix(row.LeaseCommand, "appleworm-mem ") {
		t.Fatalf("bounty lease command used bare command: %q", row.LeaseCommand)
	}
}

func TestAppleCVEComponentMacOSImagesMapsCrossPlatformComponents(t *testing.T) {
	cases := []struct {
		component string
		want      string
		wantNot   string
	}{
		{"WebKit", "/System/Library/Frameworks/WebKit.framework/WebKit", ""},
		{"JavaScriptCore", "/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore", ""},
		{"Web Extensions", "/System/Library/PrivateFrameworks/SafariServices.framework/SafariServices", ""},
		{"IOGPUFamily", "/System/Library/Extensions/IOGPUFamily.kext/Contents/MacOS/IOGPUFamily", ""},
		{"CoreText", "/System/Library/Frameworks/CoreText.framework/CoreText", ""},
		{"xar", "/usr/lib/libxar.1.dylib", "/usr/lib/libarchive.2.dylib"},
		{"SharedFileList", "/System/Library/CoreServices/sharedfilelistd", ""},
	}
	for _, c := range cases {
		got := appleCVEComponentMacOSImages(c.component)
		found := false
		for _, img := range got {
			if img == c.want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("component %q images=%#v, want to contain %q", c.component, got, c.want)
		}
		for _, img := range got {
			if c.wantNot != "" && img == c.wantNot {
				t.Fatalf("component %q images=%#v, must not contain %q", c.component, got, c.wantNot)
			}
		}
	}
	if imgs := appleCVEComponentMacOSImages("UnknownComponent"); len(imgs) != 0 {
		t.Fatalf("unknown component returned images=%#v", imgs)
	}
}

func TestAppleCVEComponentMacOSImagesMapsGPUDriversAlias(t *testing.T) {
	want := "/System/Library/Extensions/IOGPUFamily.kext/Contents/MacOS/IOGPUFamily"
	images, evidence, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
		CVEID:     "CVE-2025-24256",
		Product:   "macOS",
		Version:   "15.4",
		Component: "GPU Drivers",
		Status:    "unmapped",
		LeadKey:   "apple-cve-cve-2025-24256-macos-15-4-gpu-drivers",
	})
	if !ok {
		t.Fatal("expected deterministic mapping for Apple advisory component GPU Drivers")
	}
	if len(images) != 1 || images[0] != want {
		t.Fatalf("images=%#v, want %#v", images, []string{want})
	}
	if !strings.Contains(evidence, "component=GPU Drivers") || !strings.Contains(evidence, want) {
		t.Fatalf("evidence missing advisory component or concrete target: %q", evidence)
	}
	if !strings.Contains(evidence, "work/variant-kernel/") || !strings.Contains(evidence, "kernelcache.release") {
		t.Fatalf("GPU Drivers evidence missing kernelcache staging contract: %q", evidence)
	}
	if strings.Contains(evidence, "dyld_shared_cache") {
		t.Fatalf("GPU Drivers evidence incorrectly names userspace dyld cache: %q", evidence)
	}
}

func TestAppleCVEAutoMapTargetMapsNativeMacOSKernelComponents(t *testing.T) {
	stubHostOSForYieldNext(t, "26.6", "25G72")
	cases := []struct {
		component string
		want      string
	}{
		{"HFS", "com.apple.filesystems.hfs.kext"},
		{"cd9660", "com.apple.filesystems.cd9660"},
		{"WebDAV", "com.apple.filesystems.webdav"},
		{"AFPFS", "com.apple.filesystems.afpfs"},
		{"Kernel", "com.apple.kernel"},
	}
	for _, c := range cases {
		t.Run(c.component, func(t *testing.T) {
			images, evidence, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
				CVEID:     "CVE-2026-64697",
				Product:   "macOS",
				Version:   "26.6",
				Component: c.component,
				Status:    "unmapped",
				LeadKey:   "apple-cve-native-kernel-component",
			})
			if !ok {
				t.Fatalf("expected deterministic mapping for native macOS component %q", c.component)
			}
			if len(images) != 1 || images[0] != c.want {
				t.Fatalf("images=%#v, want %#v", images, []string{c.want})
			}
			if !strings.Contains(evidence, "work/variant-kernel/") || !strings.Contains(evidence, "kernelcache.release") {
				t.Fatalf("evidence missing kernelcache staging contract: %q", evidence)
			}
			if strings.Contains(evidence, "dyld_shared_cache") {
				t.Fatalf("native kernel mapping incorrectly names userspace dyld cache: %q", evidence)
			}
		})
	}

	if _, _, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
		CVEID:     "CVE-2026-99999",
		Product:   "macOS",
		Version:   "26.6",
		Component: "MadeUpKernelComponent",
		Status:    "unmapped",
		LeadKey:   "apple-cve-unknown-native-component",
	}); ok {
		t.Fatal("unknown native component must remain unmapped")
	}
}

func TestAppleCVEAutoMapTargetMapsTopQueueNativeComponents(t *testing.T) {
	stubHostOSForYieldNext(t, "26.6", "25G72")
	cases := []struct {
		component string
		want      []string
	}{
		{"WebContentFilter", []string{"com.apple.kernel"}},
		{"AVEVideoEncoder", []string{"com.apple.driver.AppleAVE2"}},
		{"Wi-Fi", []string{"com.apple.iokit.IO80211Family", "com.apple.driver.AppleBCMWLANCore"}},
	}
	for _, c := range cases {
		t.Run(c.component, func(t *testing.T) {
			images, evidence, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
				CVEID:     "CVE-2026-99998",
				Product:   "macOS",
				Version:   "26.6",
				Component: c.component,
				Status:    "unmapped",
				LeadKey:   "apple-cve-top-queue-native-component",
			})
			if !ok {
				t.Fatalf("expected deterministic mapping for top-queue component %q", c.component)
			}
			if !reflect.DeepEqual(images, c.want) {
				t.Fatalf("images=%#v, want %#v", images, c.want)
			}
			if !strings.Contains(evidence, "work/variant-kernel/") || strings.Contains(evidence, "dyld_shared_cache") {
				t.Fatalf("evidence does not use kernelcache staging contract: %q", evidence)
			}
		})
	}

	if _, _, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
		CVEID:     "CVE-2026-99997",
		Product:   "macOS",
		Version:   "26.6",
		Component: "File System",
		Status:    "unmapped",
		LeadKey:   "apple-cve-generic-file-system-component",
	}); ok {
		t.Fatal("generic File System component must remain unmapped until a concrete filesystem is identified")
	}
}

func TestAppleCVEAutoMapTargetMapsHighVolumeNativeKernelAliases(t *testing.T) {
	stubHostOSForYieldNext(t, "26.6", "25G72")
	cases := []struct {
		component string
		want      string
	}{
		{"AppleMobileFileIntegrity", "com.apple.driver.AppleMobileFileIntegrity"},
		{"Intel Graphics Driver", "com.apple.iokit.IOGraphicsFamily"},
		{"ASP TCP", "com.apple.nke.asp_tcp"},
	}
	for _, c := range cases {
		t.Run(c.component, func(t *testing.T) {
			images, evidence, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
				CVEID:     "CVE-2026-99994",
				Product:   "macOS",
				Version:   "26.6",
				Component: c.component,
				Status:    "unmapped",
				LeadKey:   "apple-cve-high-volume-native-kernel-alias",
			})
			if !ok {
				t.Fatalf("expected deterministic mapping for native kernel component %q", c.component)
			}
			if !reflect.DeepEqual(images, []string{c.want}) {
				t.Fatalf("images=%#v, want %#v", images, []string{c.want})
			}
			if !strings.Contains(evidence, "work/variant-kernel/") || strings.Contains(evidence, "dyld_shared_cache") {
				t.Fatalf("evidence does not use kernelcache staging contract: %q", evidence)
			}
		})
	}
}

func TestAppleCVEAutoMapTargetRequiresProductEvidence(t *testing.T) {
	stubHostOSForYieldNext(t, "26.5.2", "25F84")
	row := intelligence.AppleCVEMatrixRow{
		CVEID:     "CVE-2026-43704",
		Product:   "iOS",
		Version:   "26.5.2",
		Component: "Web Extensions",
		Status:    "unmapped",
		LeadKey:   "apple-cve-cve-2026-43704-ios-26-5-2-web-extensions",
	}
	images, evidence, ok := appleCVEAutoMapTarget(row)
	if ok || len(images) != 0 || evidence != "" {
		t.Fatalf("iOS row inherited macOS mapping: images=%v evidence=%q ok=%v", images, evidence, ok)
	}
}

func TestAppleCVEAutoMapCommandMapsUnmappedRow(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	stubHostOSForYieldNext(t, "26.5.2", "25F84")
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-43743",
		AdvisoryURL: "https://support.apple.com/en-us/127594",
		ReleaseName: "iOS 26.5.2 and iPadOS 26.5.2",
		Product:     "iOS",
		Version:     "26.5.2",
		Component:   "IOGPUFamily",
		Impact:      "An app may be able to cause unexpected system termination",
		Category:    "race_condition",
		VulnClass:   "race condition",
		TargetImages: []string{
			"/System/Library/Extensions/IOGPUFamily.kext/Contents/MacOS/IOGPUFamily",
		},
		Status:   "unmapped",
		Priority: 10,
		LeadKey:  "apple-cve-cve-2026-43743-ios-26-5-2-iogpufamily",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := autoMapAppleCVEs(context.Background(), store, autoMapAppleCVEsOptions{Product: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Mapped) != 0 {
		t.Fatalf("mapped=%+v, want startup backfill to repair stale unmapped row before auto-map", result.Mapped)
	}
	if len(result.Skipped) != 1 || result.Skipped[0].Reason != "product-specific target evidence required" {
		t.Fatalf("iOS row not held for product evidence: %+v", result.Skipped)
	}

	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "unmapped", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].LeadKey != row.LeadKey {
		t.Fatalf("unmapped rows=%+v, want held row", rows)
	}
	if len(rows[0].TargetImages) != 0 || rows[0].StatusSubstatus == "queued-diff" {
		t.Fatalf("iOS row still diff-admitted without product evidence: %+v", rows[0])
	}
}

func TestAppleCVEAutoMapCommandRoutesHighValueRowWithoutExactCache(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	stubHostOSForYieldNext(t, "26.6", "25G72")
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-28951",
		AdvisoryURL: "https://support.apple.com/en-us/127115",
		ReleaseName: "macOS Tahoe 26.5",
		Product:     "macOS",
		Version:     "26.5",
		Component:   "Kernel",
		Impact:      "An app may be able to gain root privileges",
		Category:    "privilege_escalation",
		VulnClass:   "kernel",
		TargetImages: []string{
			"com.apple.kernel",
		},
		Status:   "unmapped",
		Priority: 110,
		LeadKey:  "apple-cve-cve-2026-28951-macos-26-5-kernel",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := autoMapAppleCVEs(context.Background(), store, autoMapAppleCVEsOptions{Product: "macOS"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Mapped) != 0 || len(result.Skipped) != 0 {
		t.Fatalf("mapped=%+v skipped=%+v, want startup backfill to handle stale unmapped row", result.Mapped, result.Skipped)
	}
	needsDiff, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(needsDiff) != 1 || needsDiff[0].StatusSubstatus != "queued-diff" || !strings.Contains(strings.Join(needsDiff[0].TargetImages, "\n"), "com.apple.kernel") {
		t.Fatalf("needs-diff=%+v, want mapped queued-diff row", needsDiff)
	}
}

func TestAppleCVEAutoMapCommandMapsNativeFilesetIdentity(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	stubHostOSForYieldNext(t, "26.6", "25G72")
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-64699",
		AdvisoryURL: "https://support.apple.com/en-us/128067",
		ReleaseName: "macOS Tahoe 26.6",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "WebDAV",
		Status:      "unmapped",
		Priority:    110,
		LeadKey:     "apple-cve-cve-2026-64699-macos-26-6-webdav",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := autoMapAppleCVEs(context.Background(), store, autoMapAppleCVEsOptions{Product: "macOS"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Mapped) != 1 || len(result.Skipped) != 0 {
		t.Fatalf("mapped=%+v skipped=%+v, want native fileset mapping", result.Mapped, result.Skipped)
	}
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || appleCVELeadLocation(rows[0]) != "com.apple.filesystems.webdav" {
		t.Fatalf("needs-diff rows=%+v location=%q", rows, appleCVELeadLocation(rows[0]))
	}
}

func TestAppleCVEAutoMapTargetMapsTopQueueNativeUserlandComponents(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.6","build":"25G72"},
		{"version":"26.5.2","build":"25F84"}
	]`)
	stubHostOSForYieldNext(t, "26.6", "25G72")
	cases := []struct {
		component string
		want      []string
	}{
		{"Game Center", []string{"/usr/libexec/gamed"}},
		{"Apple Account", []string{
			"/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount",
		}},
		{"Accounts", []string{
			"/System/Library/Frameworks/Accounts.framework/Versions/A/Accounts",
			"/System/Library/PrivateFrameworks/AccountsDaemon.framework/Versions/A/AccountsDaemon",
		}},
		{"Model I/O", []string{"/System/Library/Frameworks/ModelIO.framework/ModelIO"}},
		{"Disk Images", []string{
			"/System/Library/PrivateFrameworks/DiskImages.framework/DiskImages",
			"/System/Library/PrivateFrameworks/DiskImages2.framework/DiskImages2",
		}},
		{"mDNSResponder", []string{"/usr/sbin/mDNSResponder"}},
		{"CUPS", []string{"/usr/sbin/cupsd"}},
		{"Printing", []string{
			"/usr/sbin/cupsd",
			"/System/Library/PrivateFrameworks/PrintingPrivate.framework/Versions/A/PrintUITool",
			"/System/Library/PrivateFrameworks/PrintKit.framework/Versions/A/XPCServices/com.apple.PrintKit.PrinterTool.xpc/Contents/MacOS/com.apple.PrintKit.PrinterTool",
		}},
	}
	for _, c := range cases {
		t.Run(c.component, func(t *testing.T) {
			images, evidence, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
				CVEID:     "CVE-2026-99996",
				Product:   "macOS",
				Version:   "26.6",
				Component: c.component,
				Status:    "unmapped",
				LeadKey:   "apple-cve-top-queue-native-userland-component",
			})
			if !ok {
				t.Fatalf("expected deterministic mapping for %q", c.component)
			}
			if !reflect.DeepEqual(images, c.want) {
				t.Fatalf("images=%#v, want %#v", images, c.want)
			}
			wantComponent, wantDyld := false, false
			for _, image := range c.want {
				if appleCVETargetRequiresOnDiskComponent(image) {
					wantComponent = true
				} else {
					wantDyld = true
				}
			}
			if !strings.Contains(evidence, "work/variant-diff/") ||
				(strings.Contains(evidence, "components/") != wantComponent) ||
				(strings.Contains(evidence, "dyld_shared_cache") != wantDyld) {
				t.Fatalf("evidence does not use userspace cache contract: %q", evidence)
			}
		})
	}

	if _, _, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
		CVEID:     "CVE-2026-99995",
		Product:   "macOS",
		Version:   "26.6",
		Component: "MadeUpUserlandComponent",
		Status:    "unmapped",
		LeadKey:   "apple-cve-unknown-native-userland-component",
	}); ok {
		t.Fatal("unknown native userspace component must remain unmapped")
	}
}

func TestAppleCVEAutoMapTargetUsesStructuredRowTargets(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.6","build":"25G72"},
		{"version":"26.5.2","build":"25F84"}
	]`)
	stubHostOSForYieldNext(t, "26.6", "25G72")

	want := []string{
		"/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit",
	}
	images, evidence, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-43730",
		Product:      "macOS",
		Version:      "26.6",
		Component:    "AuthKit",
		TargetImages: want,
		Status:       "unmapped",
		LeadKey:      "apple-cve-cve-2026-43730-macos-26-6-authkit",
	})
	if !ok {
		t.Fatal("structured target_images must be sufficient for deterministic auto-map")
	}
	if !reflect.DeepEqual(images, want) {
		t.Fatalf("images=%#v, want structured targets %#v", images, want)
	}
	if !strings.Contains(evidence, want[0]) {
		t.Fatalf("evidence missing structured target %q: %q", want[0], evidence)
	}

	if _, _, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
		CVEID:     "CVE-2026-99994",
		Product:   "macOS",
		Version:   "26.6",
		Component: "MadeUpUserlandComponent",
		Status:    "unmapped",
		LeadKey:   "apple-cve-unknown-without-structured-targets",
	}); ok {
		t.Fatal("unknown component without structured targets must remain unmapped")
	}
}

func TestAppleCVEAutoMapTargetUsesRowVersionPairNotHostPair(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.6","build":"25G72"},
		{"version":"26.5.2","build":"25F84"},
		{"version":"26.5.1","build":"25F80"}
	]`)
	stubHostOSForYieldNext(t, "26.6", "25G72")

	current := intelligence.AppleCVEMatrixRow{Product: "macOS", Version: "26.6", Component: "Game Center"}
	_, currentEvidence, ok := appleCVEAutoMapTarget(current)
	if !ok {
		t.Fatal("expected current row to map")
	}
	if !strings.Contains(currentEvidence, "build=25G72 prior=25F84") {
		t.Fatalf("current evidence missing exact adjacent pair: %q", currentEvidence)
	}

	historical := intelligence.AppleCVEMatrixRow{Product: "macOS", Version: "26.2", Component: "Game Center"}
	_, historicalEvidence, ok := appleCVEAutoMapTarget(historical)
	if !ok {
		t.Fatal("expected historical row target identity to map")
	}
	if strings.Contains(historicalEvidence, "25G72") || strings.Contains(historicalEvidence, "25F84") {
		t.Fatalf("historical evidence inherited unrelated host pair: %q", historicalEvidence)
	}
	if !strings.Contains(historicalEvidence, "build=unknown prior=unknown") ||
		!strings.Contains(historicalEvidence, "exact N-1/N on-disk component pair for version=26.2") ||
		!strings.Contains(historicalEvidence, "components/usr/libexec/gamed") ||
		strings.Contains(historicalEvidence, "dyld_shared_cache") {
		t.Fatalf("historical evidence must preserve typed unknown pair: %q", historicalEvidence)
	}
}

func TestAppleCVEAutoMapTargetDerivesMixedUserlandInputClasses(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.6","build":"25G72"},
		{"version":"26.5.2","build":"25F84"}
	]`)

	_, evidence, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
		Product:   "macOS",
		Version:   "26.6",
		Component: "Spotlight",
		TargetImages: []string{
			"/System/Library/Frameworks/CoreSpotlight.framework/CoreSpotlight",
			"/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Versions/A/Support/mds",
		},
	})
	if !ok {
		t.Fatal("expected structured mixed targets to map")
	}
	for _, want := range []string{"dyld_shared_cache", "components/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Versions/A/Support/mds"} {
		if !strings.Contains(evidence, want) {
			t.Fatalf("mixed evidence missing %q: %q", want, evidence)
		}
	}
}

func TestAppleCVEAutoMapTargetTreatsFrameworkHelperExecutableAsStandaloneComponent(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.6","build":"25G72"},
		{"version":"26.5.2","build":"25F84"}
	]`)

	target := "/System/Library/PrivateFrameworks/PrintingPrivate.framework/Versions/A/PrintUITool"
	images, evidence, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
		Product:      "macOS",
		Version:      "26.6",
		Component:    "Printing",
		TargetImages: []string{target},
	})
	if !ok {
		t.Fatal("expected framework helper executable target to map")
	}
	if !reflect.DeepEqual(images, []string{target}) {
		t.Fatalf("images=%#v, want %#v", images, []string{target})
	}
	if strings.Contains(evidence, "dyld_shared_cache") {
		t.Fatalf("framework helper executable must not be satisfied by dyld cache alone: %q", evidence)
	}
	want := "components/System/Library/PrivateFrameworks/PrintingPrivate.framework/Versions/A/PrintUITool"
	if !strings.Contains(evidence, want) {
		t.Fatalf("framework helper executable evidence missing %q: %q", want, evidence)
	}
}

func TestAppleCVEAutoMapTargetMapsNativeKernelComponentAliases(t *testing.T) {
	stubHostOSForYieldNext(t, "26.6", "25G72")
	cases := []struct {
		component string
		want      []string
	}{
		{"IOHIDFamily", []string{"com.apple.iokit.IOHIDFamily"}},
		{"Pro Res", []string{"com.apple.driver.AppleProResHW"}},
		{"IOSurfaceAccelerator", []string{"com.apple.driver.AppleM2ScalerCSCDriver"}},
	}
	for _, c := range cases {
		t.Run(c.component, func(t *testing.T) {
			images, evidence, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
				CVEID:     "CVE-2026-99994",
				Product:   "macOS",
				Version:   "26.6",
				Component: c.component,
				Status:    "unmapped",
				LeadKey:   "apple-cve-native-kernel-component",
			})
			if !ok {
				t.Fatalf("expected deterministic mapping for %q", c.component)
			}
			if !reflect.DeepEqual(images, c.want) {
				t.Fatalf("images=%#v, want %#v", images, c.want)
			}
			if !strings.Contains(evidence, "work/variant-kernel/") || !strings.Contains(evidence, "kernelcache.release") {
				t.Fatalf("evidence does not use kernelcache contract: %q", evidence)
			}
		})
	}

	if _, _, ok := appleCVEAutoMapTarget(intelligence.AppleCVEMatrixRow{
		CVEID:     "CVE-2026-99993",
		Product:   "macOS",
		Version:   "26.6",
		Component: "AppleDouble",
		Status:    "unmapped",
		LeadKey:   "apple-cve-ambiguous-native-component",
	}); ok {
		t.Fatal("AppleDouble must remain unmapped until its exact shipping parser binary is proven")
	}
}

func TestAppleCVEAutoMapCommandAdmitsDriverFilesetIdentity(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	stubHostOSForYieldNext(t, "26.6", "25G72")
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-64747",
		AdvisoryURL: "https://support.apple.com/en-us/128067",
		ReleaseName: "macOS Tahoe 26.6",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "AVEVideoEncoder",
		Status:      "unmapped",
		Priority:    110,
		LeadKey:     "apple-cve-cve-2026-64747-macos-26-6-avevideoencoder",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := autoMapAppleCVEs(context.Background(), store, autoMapAppleCVEsOptions{Product: "macOS"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Mapped) != 1 || len(result.Skipped) != 0 {
		t.Fatalf("mapped=%+v skipped=%+v, want driver fileset mapping", result.Mapped, result.Skipped)
	}
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || appleCVELeadLocation(rows[0]) != "com.apple.driver.AppleAVE2" {
		t.Fatalf("needs-diff rows=%+v location=%q", rows, appleCVELeadLocation(rows[0]))
	}
}

func TestAppleCVEAutoMapCommandKeepsHighValueRowNeedsDiffWithExactCache(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	stubHostOSForYieldNext(t, "26.6", "25G72")
	writeVariantDiffCache(t, dir, "game-center-26.6.json", `[{"target_binary":"/usr/libexec/gamed","new_version":"macOS 26.6"}]`)
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-64740",
		AdvisoryURL: "https://support.apple.com/en-us/128067",
		ReleaseName: "macOS Tahoe 26.6",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "Game Center",
		Impact:      "A malicious app may be able to break out of its sandbox",
		Category:    "sandbox_escape",
		VulnClass:   "sandbox escape",
		TargetImages: []string{
			"/usr/libexec/gamed",
		},
		Status:   "unmapped",
		Priority: 113,
		LeadKey:  "apple-cve-cve-2026-64740-macos-26-6-game-center",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := autoMapAppleCVEs(context.Background(), store, autoMapAppleCVEsOptions{Product: "macOS"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Mapped) != 0 || len(result.Skipped) != 0 {
		t.Fatalf("mapped=%+v skipped=%+v, want startup backfill to handle stale unmapped row", result.Mapped, result.Skipped)
	}
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].LeadKey != row.LeadKey {
		t.Fatalf("needs-diff=%+v, want cache-ready mapped row", rows)
	}
}

func TestAppleCVEAutoMapCommandSkipsNonCrossPlatform(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-99999",
		AdvisoryURL: "https://support.apple.com/en-us/127594",
		Product:     "iOS",
		Version:     "26.5.2",
		Component:   "MadeUpIOSOnly",
		Status:      "unmapped",
		LeadKey:     "apple-cve-cve-2026-99999-ios-26-5-2-madeupiosonly",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := autoMapAppleCVEs(context.Background(), store, autoMapAppleCVEsOptions{Product: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Mapped) != 0 {
		t.Fatalf("expected no mappings, got %+v", result.Mapped)
	}
	if len(result.Skipped) != 1 || result.Skipped[0].Reason != "product-specific target evidence required" {
		t.Fatalf("skipped=%+v, want product-specific target evidence gate", result.Skipped)
	}
}

func TestAppleCVEAutoMapCommandDryRunDoesNotWrite(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-43704",
		AdvisoryURL: "https://support.apple.com/en-us/127594",
		Product:     "iOS",
		Version:     "26.5.2",
		Component:   "Web Extensions",
		Status:      "unmapped",
		LeadKey:     "apple-cve-cve-2026-43704-ios-26-5-2-web-extensions",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := autoMapAppleCVEs(context.Background(), store, autoMapAppleCVEsOptions{Product: "all", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Mapped) != 0 || len(result.Skipped) != 1 {
		t.Fatalf("dry-run admitted iOS row without product evidence: %+v", result)
	}
	rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "unmapped", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("dry-run wrote status change: unmapped rows=%+v", rows)
	}
}

func TestAppleCVESkillRoutesFilesystemKextAndMaps(t *testing.T) {
	cases := []struct {
		component string
		category  string
		vulnClass string
		impact    string
		desc      string
		wantSkill string
	}{
		{"cd9660", "", "unknown", "An app may be able to cause unexpected system termination or read kernel memory", "", "filesystem-kext"},
		{"hfs", "", "unknown", "A remote user may be able to cause unexpected system termination or corrupt kernel memory", "", "filesystem-kext"},
		{"Maps", "", "sandbox escape", "A malicious app may be able to break out of its sandbox", "", "app-bundle-sandbox-escape"},
		{"MapKit", "", "sandbox escape", "A malicious app may be able to break out of its sandbox", "", "app-bundle-sandbox-escape"},
		{"Safari", "privacy_bypass", "authorization bypass", "An app may be able to access sensitive user data", "An authorization issue was addressed with improved state management.", "auth-bypass"},
		{"Safari", "denial_of_service", "availability", "Processing maliciously crafted web content may lead to an unexpected Safari crash", "", "browser-sandbox-chain"},
		{"Game Center", "privacy_bypass", "protected data access", "An app may be able to access sensitive user data", "This issue was addressed with improved data protection.", "sandbox-tcc-bypass"},
		{"WebKit", "privacy_bypass", "protected data access", "An app may be able to access sensitive user data", "WebKit Bugzilla: 311228", "browser-sandbox-chain"},
	}
	for _, c := range cases {
		t.Run(c.component, func(t *testing.T) {
			skill := appleCVESkill(intelligence.AppleCVEMatrixRow{
				Component:   c.component,
				Category:    c.category,
				VulnClass:   c.vulnClass,
				Impact:      c.impact,
				Description: c.desc,
			})
			if skill != c.wantSkill {
				t.Fatalf("skill=%q, want %q", skill, c.wantSkill)
			}
		})
	}
}

// TestAppleCVEMarkStructuredTargetImagesCorrectsPoisonedMapping is the exact
// failure repro filed by four independent hunt cycles: once target_images held
// a bad scrape, every mark path preferred the persisted value, so the column
// could be FILLED but never CORRECTED without direct sqlite surgery. The typed
// -target-images signal must replace it verbatim and skip evidence scraping.
func TestAppleCVEMarkStructuredTargetImagesCorrectsPoisonedMapping(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	evidencePath := filepath.Join(dir, "libnetcore-map.md")
	evidence := strings.Join([]string{
		"dlopen(/usr/lib/libnetcore.dylib, 0x0001): tried: '/usr/lib/libnetcore.dylib' (no such file)",
		"the libnetcore project ships as Network",
		"/System/Library/Frameworks/Network.framework/Versions/A/Network",
	}, "\n")
	if err := os.WriteFile(evidencePath, []byte(evidence), 0o600); err != nil {
		t.Fatal(err)
	}
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-20671", AdvisoryURL: "https://support.apple.com/example", ReleaseName: "macOS Sequoia 15.7.4", Product: "macOS", Version: "15.7.4",
		Component: "libnetcore", Impact: "An app may be able to cause unexpected system termination", Category: "memory_corruption",
		Status: "unmapped", Priority: 85, LeadKey: "apple-cve-cve-2026-20671-macos-15-7-4-libnetcore",
		TargetImages: []string{"/usr/lib/libnetcore.dylib", "com.apple.kernel"},
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	override := []string{
		"/System/Library/Frameworks/Network.framework/Versions/A/Network",
		"/usr/lib/libusrtcp.dylib",
	}
	if _, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", evidencePath, override...); err != nil {
		t.Fatal(err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.TargetImages, override) {
		t.Fatalf("target_images=%v, want the structured override %v to replace the poisoned mapping verbatim", got.TargetImages, override)
	}
}

func TestAppleCVEMarkStructuredTargetImagesAdmitsXcodeBundleOverride(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	evidencePath := filepath.Join(dir, "xcode-documentation-map.md")
	if err := os.WriteFile(evidencePath, []byte("typed target_images carries the concrete Xcode helper mapping\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2024-44162",
		AdvisoryURL: "https://support.apple.com/en-us/121239",
		ReleaseName: "Xcode 16",
		Product:     "Xcode",
		Version:     "16",
		Component:   "IDE Documentation",
		Impact:      "A malicious application may gain access to a user's Keychain items",
		Category:    "privacy_bypass",
		VulnClass:   "protected data access",
		Status:      "unmapped",
		Priority:    95,
		LeadKey:     "apple-cve-cve-2024-44162-xcode-16-ide-documentation",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	target := "/Applications/Xcode.app/Contents/SharedFrameworks/DNTDocumentationSupport.framework/Versions/A/XPCServices/com.apple.dt.Xcode.DNTCoreDocumentationServiceHelper.xpc/Contents/MacOS/com.apple.dt.Xcode.DNTCoreDocumentationServiceHelper"
	if err := validateAppleCVEMarkEvidence("needs-diff", "TARGET_IMAGE="+target, row.LeadKey); err != nil {
		t.Fatalf("Xcode bundle target evidence rejected: %v", err)
	}
	if _, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", evidencePath, target); err != nil {
		t.Fatalf("Xcode bundle target override rejected: %v", err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.TargetImages, []string{target}) {
		t.Fatalf("target_images=%v, want Xcode helper override", got.TargetImages)
	}
	if err := validateAppleCVETargetImageOverrideForComponent([]string{"/Applications/Random.app/Contents/MacOS/Random"}, row.Component); err == nil {
		t.Fatal("arbitrary /Applications bundle was admitted as an Apple CVE target")
	}

	xcodeGit := "/Applications/Xcode.app/Contents/Developer/usr/bin/git"
	if err := validateAppleCVETargetImageOverrideForComponent([]string{xcodeGit}, "Git"); err != nil {
		t.Fatalf("component-matched Xcode toolchain carrier rejected: %v", err)
	}
	if err := validateAppleCVEMarkEvidence("needs-diff", "TARGET_IMAGE="+xcodeGit, "apple-cve-cve-2024-32002-xcode-16-git"); err != nil {
		t.Fatalf("lead-matched Xcode toolchain carrier evidence rejected: %v", err)
	}
	if err := validateAppleCVETargetImageOverrideForComponent([]string{xcodeGit}, row.Component); err == nil {
		t.Fatal("Xcode toolchain carrier was admitted under an unrelated advisory component")
	}
}

func TestAppleCVETargetImageOverrideAdmitsPolicyFileButRejectsPolicyDirectory(t *testing.T) {
	file := "/System/Library/Sandbox/Profiles/application.sb"
	if err := validateAppleCVETargetImageOverride([]string{file}); err != nil {
		t.Fatalf("policy file rejected: %v", err)
	}
	dir := t.TempDir()
	if err := validateAppleCVETargetImageOverride([]string{dir}); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("directory override err=%v, want explicit rejection", err)
	}
}

func TestAppleCVEMarkHistoricalVictimContextSetsRuntimeResourceCueFields(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-43655",
		AdvisoryURL: "https://support.apple.com/en-us/127115",
		ReleaseName: "macOS Tahoe 26.5",
		Product:     "macOS",
		Version:     "26.5",
		Component:   "IOSurfaceAccelerator",
		Status:      "deferred",
		Priority:    110,
		LeadKey:     "apple-cve-cve-2026-43655-macos-26-5-iosurfaceaccelerator",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	evidence := filepath.Join(dir, "work/leads/apple-cve-cve-2026-43655-macos-26-5-iosurfaceaccelerator/evidence/CVE-2026-43655_exploitability_triage_25E253_25F71.md")
	writeTestFile(t, evidence, "historical victim evidence\n")
	reason := "exact affected build 25E253 victim lane absent; live Tart bases stay on runtime-host build"
	if _, err := markAppleCVELeadWithCacheAdmissionAndContext(context.Background(), store, row.LeadKey, "deferred", evidence, appleCVEMarkStatusContextOverride{
		Substatus: "historical-victim-required",
		Reason:    reason,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "deferred" || got.StatusSubstatus != "historical-victim-required" || got.StatusReason != reason {
		t.Fatalf("status context=(%q,%q,%q)", got.Status, got.StatusSubstatus, got.StatusReason)
	}
	wantTargets := []string{"com.apple.driver.AppleM2ScalerCSCDriver"}
	if !reflect.DeepEqual(got.TargetImages, wantTargets) {
		t.Fatalf("target_images=%v, want %v", got.TargetImages, wantTargets)
	}
}

func TestAppleCVEMarkCorrectedEvidenceReplacesStaleInferredTargets(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	evidencePath := filepath.Join(dir, "corrected-target-map.md")
	valid := "/System/Library/PrivateFrameworks/WorkflowKit.framework/Versions/A/WorkflowKit"
	consumer := "/System/Library/PrivateFrameworks/WorkflowKit.framework/XPCServices/BackgroundShortcutRunner.xpc/Contents/MacOS/BackgroundShortcutRunner"
	if err := os.WriteFile(evidencePath, []byte(strings.Join([]string{
		"Corrected concrete targets:",
		valid,
		consumer,
	}, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2024-40787", AdvisoryURL: "https://support.apple.com/example", ReleaseName: "macOS Sonoma 14.6", Product: "macOS", Version: "14.6",
		Component: "Shortcuts", Impact: "An app may be able to access sensitive user data", Category: "privacy_bypass",
		Status: "needs-diff", Priority: 70, LeadKey: "apple-cve-cve-2024-40787-macos-14-6-shortcuts",
		TargetImages: []string{
			"/System/Applications/Shortcuts.app/Contents/MacOS/Shortcuts:",
			consumer + ":",
			"/System/Library/LaunchDaemons/com.apple.shortcuts.plist",
		},
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if _, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", evidencePath); err != nil {
		t.Fatal(err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{valid, consumer}
	if !reflect.DeepEqual(got.TargetImages, want) {
		t.Fatalf("target_images=%v, want corrected evidence targets %v", got.TargetImages, want)
	}
}

func TestAppleCVEMarkRejectsMacOSAppTargetForIOS(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-84600", AdvisoryURL: "https://support.apple.com/example",
		ReleaseName: "iOS 27", Product: "iOS", Version: "27", Component: "Shortcuts",
		Status: "unmapped", LeadKey: "apple-cve-cve-2026-84600-ios-27-shortcuts",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, err = markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", "TARGET_PRODUCT: iOS", "/System/Applications/Shortcuts.app/Contents/MacOS/Shortcuts")
	if err == nil || !strings.Contains(err.Error(), "macOS") {
		t.Fatalf("iOS mark accepted macOS app target: %v", err)
	}
}

func TestAppleCVETargetProductProvenanceAllowsStagedIOSCarrier(t *testing.T) {
	evidence := "TARGET_PRODUCT: iOS\nTARGET_BUILD: 23A100\nTARGET_SOURCE_SHA256: " + strings.Repeat("a", 64)
	images := []string{"/System/Library/PrivateFrameworks/WorkflowKit.framework/WorkflowKit"}
	if err := validateAppleCVETargetProductProvenance("iOS", evidence, images); err != nil {
		t.Fatal(err)
	}
	if err := validateAppleCVETargetProductProvenance("iOS", "TARGET_PRODUCT: macOS\nTARGET_BUILD: 23A100\nTARGET_SOURCE_SHA256: "+strings.Repeat("a", 64), images); err == nil {
		t.Fatal("cross-product provenance accepted")
	}
}

func TestAppleCVEAutoMapTargetSkipsOtherProduct(t *testing.T) {
	row := intelligence.AppleCVEMatrixRow{Product: "iOS", Version: "27", Component: "Shortcuts"}
	if images, _, ok := appleCVEAutoMapTarget(row); ok || len(images) != 0 {
		t.Fatalf("macOS map admitted for iOS: %v, %v", images, ok)
	}
}

func TestAppleCVEMarkPrefersStructuredEvidenceTargetImagesOverProsePaths(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	evidencePath := filepath.Join(dir, "quartzcore-map.md")
	target := "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore"
	if err := os.WriteFile(evidencePath, []byte(strings.Join([]string{
		"TARGET_IMAGES: " + target,
		"Producer input: /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e",
		"Directory only: /System/Library/Frameworks/QuartzCore.framework/Versions/A/",
		"Out of scope: /usr/lib/swift/libswiftQuartzCore.dylib",
	}, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2024-23294", AdvisoryURL: "https://support.apple.com/example", ReleaseName: "macOS Sonoma 14.4", Product: "macOS", Version: "14.4",
		Component: "QuartzCore", Impact: "Processing malicious input may lead to code execution", Category: "memory_corruption",
		Status: "unmapped", Priority: 100, LeadKey: "apple-cve-cve-2024-23294-macos-14-4-quartzcore",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if _, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", evidencePath); err != nil {
		t.Fatal(err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{target}; !reflect.DeepEqual(got.TargetImages, want) {
		t.Fatalf("target_images=%v, want authoritative TARGET_IMAGES field %v", got.TargetImages, want)
	}
}

func TestAppleCVEConcretePathTokensPreservesBacktickDelimitedPathsWithSpaces(t *testing.T) {
	fullPath := "/System/Applications/Image Capture.app/Contents/MacOS/Image Capture"
	evidencePath := filepath.Join(t.TempDir(), "image-capture-map.md")
	if err := os.WriteFile(evidencePath, []byte(strings.Join([]string{
		"- Path: `" + fullPath + "`",
		"- Paired service: `/usr/libexec/ptpcamerad`",
		"- Absent sibling: `/System/Applications/Missing Capture.app/Contents/MacOS/Missing Capture`",
	}, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	tokens := appleCVEEvidenceLocationTokens(evidencePath)

	if !reflect.DeepEqual(tokens, []string{fullPath, "/usr/libexec/ptpcamerad"}) {
		t.Fatalf("tokens=%v, want complete backtick-delimited paths while negative-polarity paths stay excluded", tokens)
	}
}

func TestAppleCVEPathTokenizersDoNotCompileRegexPerCall(t *testing.T) {
	raw, err := os.ReadFile("apple_cves.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, fn := range []string{"func appleCVEConcretePathTokens", "func appleCVEDelimitedPathTokens"} {
		start := strings.Index(src, fn)
		if start < 0 {
			t.Fatalf("%s not found", fn)
		}
		body := src[start:]
		if next := strings.Index(body[1:], "\nfunc "); next >= 0 {
			body = body[:next+1]
		}
		if strings.Contains(body, "regexp.MustCompile") {
			t.Fatalf("%s must use package-level compiled regexps, not per-call regexp.MustCompile", fn)
		}
	}
}

func TestAppleCVEEvidenceLocationTokensMemoInvalidatesEvidenceFile(t *testing.T) {
	dir := t.TempDir()
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldwd) })

	if err := os.MkdirAll("work", 0o755); err != nil {
		t.Fatal(err)
	}
	evidencePath := filepath.Join("work", "memo-evidence.md")
	if err := os.WriteFile(evidencePath, []byte("mapped target: `/usr/libexec/ptpcamerad`\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := strings.Join(appleCVEEvidenceLocationTokens(evidencePath), "\n")
	if !strings.Contains(first, "/usr/libexec/ptpcamerad") {
		t.Fatalf("first tokens lost evidence file content: %q", first)
	}
	if err := os.WriteFile(evidencePath, []byte("mapped target: `/usr/sbin/mDNSResponder` with changed-size marker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := strings.Join(appleCVEEvidenceLocationTokens(evidencePath), "\n")
	if !strings.Contains(second, "/usr/sbin/mDNSResponder") || strings.Contains(second, "/usr/libexec/ptpcamerad") {
		t.Fatalf("memo did not invalidate after evidence file changed: %q", second)
	}
}

// TestAppleCVEMarkRejectsArchInvalidStructuredTargetImage guards the
// feedback-loop-optimizer architecture invariant: an x86_64 live kernel
// collection is never a macOS arm64e variant input, and the caller must be told
// rather than have the entry silently dropped.
func TestAppleCVEMarkRejectsArchInvalidStructuredTargetImage(t *testing.T) {
	err := validateAppleCVETargetImageOverride([]string{
		"/System/Library/KernelCollections/BootKernelExtensions.kc",
	})
	if err == nil {
		t.Fatal("x86_64 live KernelCollections entry accepted as a macOS arm64e variant target")
	}
	if !strings.Contains(err.Error(), "BootKernelExtensions.kc") {
		t.Fatalf("error %q does not name the rejected entry", err)
	}
	for _, junk := range []string{"/bin/ls", "/usr/bin/strings", "/System/Library/LaunchDaemons"} {
		if validateAppleCVETargetImageOverride([]string{junk}) == nil {
			t.Fatalf("%q accepted as a CVE carrier", junk)
		}
	}
}

func TestAppleCVETargetValidatorAllowsKnownCommandCarriersButRejectsInspectionTools(t *testing.T) {
	for _, carrier := range []string{"/usr/bin/ssh", "/usr/bin/sudo", "/bin/bash", "/bin/zsh", "/usr/bin/mddiagnose"} {
		if err := validateAppleCVETargetImageOverride([]string{carrier}); err != nil {
			t.Fatalf("known Apple CVE carrier %q rejected: %v", carrier, err)
		}
	}
	for _, tool := range []string{"/usr/bin/grep", "/usr/bin/strings", "/bin/ls"} {
		if err := validateAppleCVETargetImageOverride([]string{tool}); err == nil {
			t.Fatalf("inspection tool %q accepted as a CVE carrier", tool)
		}
	}
}

func TestAppleCVEXcodeGitCommandCarrier(t *testing.T) {
	git := "/Applications/Xcode.app/Contents/Developer/usr/bin/git"
	if _, err := os.Stat(git); err != nil {
		t.Skipf("Xcode Git unavailable: %v", err)
	}
	if !appleCVEXcodeCommandCarrierPathToken(git, "Git") {
		t.Fatal("installed Xcode Git Mach-O rejected")
	}
	if err := validateAppleCVETargetImageOverrideForComponent([]string{git}, "Git"); err != nil {
		t.Fatalf("Git target rejected: %v", err)
	}
	for _, target := range []string{
		"/Applications/Xcode.app/Contents/Developer/usr/bin/codesign",
		"/Applications/Xcode.app/Contents/Developer/usr/bin/git/child",
		"/Applications/Xcode.app/Contents/Developer/usr/bin/missing-git",
		"/Applications/Xcode.app/Contents/Developer/usr/bin/git,other",
	} {
		if appleCVEXcodeCommandCarrierPathToken(target, "Git") {
			t.Fatalf("invalid carrier admitted: %q", target)
		}
	}
	if appleCVEXcodeCommandCarrierPathToken("/usr/bin/git", "Git") {
		t.Fatal("system shim conflated with Xcode carrier")
	}
}

// TestAppleCVECommandCarrierAdmissionIsDerivedNotAllowlisted is the RED half of
// the paired test for the structural carrier fix. Command-carrier admission had
// been a hand-maintained allowlist that cost one stalled hunt cycle plus one
// overseer source commit per carrier (file, sips, sqlite, then vim in
// a8708d2d). Every other Apple CLI component stayed blocked behind the same
// wall: curl (30 matrix rows), perl, ruby, git, python and tar all rejected a
// correct concrete carrier with "needs-diff evidence must name a concrete
// target image". Admission must instead be DERIVED from the advisory component
// matching the binary basename, so no new carrier needs a source patch.
func TestAppleCVECommandCarrierAdmissionIsDerivedNotAllowlisted(t *testing.T) {
	for _, tc := range []struct{ component, target, lead string }{
		{"curl", "/usr/bin/curl", "apple-cve-cve-2025-0725-macos-15-3-curl"},
		{"Perl", "/usr/bin/perl", "apple-cve-cve-2024-56406-macos-15-5-perl"},
		{"Ruby", "/usr/bin/ruby", "apple-cve-cve-2025-27221-macos-15-5-ruby"},
		{"Git", "/usr/bin/git", "apple-cve-cve-2024-32002-macos-15-0-git"},
		{"Python", "/usr/bin/python3", "apple-cve-cve-2025-4516-macos-26-0-python"},
		{"tar", "/usr/bin/tar", "apple-cve-cve-2024-23253-macos-14-4-tar"},
		{"OpenSSH", "/usr/bin/ssh", "apple-cve-cve-2025-26465-macos-15-4-openssh"},
	} {
		t.Run(tc.component, func(t *testing.T) {
			if err := validateAppleCVETargetImageOverrideForComponent([]string{tc.target}, tc.component); err != nil {
				t.Fatalf("component-derived carrier %q rejected for component %q: %v", tc.target, tc.component, err)
			}
			if err := validateAppleCVEMarkEvidence("needs-diff", "TARGET_IMAGE="+tc.target, tc.lead); err != nil {
				t.Fatalf("lead-derived carrier %q rejected for lead %q: %v", tc.target, tc.lead, err)
			}
		})
	}
}

// TestAppleCVECommandCarrierDerivationStillRejectsTranscriptTooling is the
// opposite-edge partner: derivation must not degrade into a blanket /usr/bin
// allowlist. Inspection tooling scraped out of an evidence command transcript
// still has to be rejected while a real carrier component is in scope, a
// non-Apple bin directory is never a carrier, and a carrier path must not be
// admitted under an unrelated component.
func TestAppleCVECommandCarrierDerivationStillRejectsTranscriptTooling(t *testing.T) {
	const curlLead = "apple-cve-cve-2025-0725-macos-15-3-curl"
	for _, tool := range []string{"/usr/bin/codesign", "/usr/bin/shasum", "/usr/bin/otool", "/usr/bin/strings", "/usr/bin/grep", "/bin/ls"} {
		if err := validateAppleCVETargetImageOverrideForComponent([]string{tool}, "curl"); err == nil {
			t.Fatalf("inspection tool %q admitted while component=curl was in scope", tool)
		}
		if err := validateAppleCVEMarkEvidence("needs-diff", "TARGET_IMAGE="+tool, curlLead); err == nil {
			t.Fatalf("inspection tool %q admitted via lead-derived component", tool)
		}
	}
	for _, foreign := range []string{"/opt/homebrew/bin/curl", "/usr/local/bin/curl"} {
		if err := validateAppleCVETargetImageOverrideForComponent([]string{foreign}, "curl"); err == nil {
			t.Fatalf("non-Apple carrier path %q admitted for component=curl", foreign)
		}
	}
	if err := validateAppleCVETargetImageOverrideForComponent([]string{"/usr/bin/curl"}, "ImageIO"); err == nil {
		t.Fatal("carrier admitted under an unrelated advisory component")
	}
	if err := validateAppleCVETargetImageOverride([]string{"/usr/bin/curl"}); err == nil {
		t.Fatal("carrier admitted with no component in scope")
	}
	// A purely numeric lead tail is a version fragment, never a component.
	if hint := appleCVELeadCommandCarrierComponentHint("apple-cve-cve-2025-0725-macos-15-3"); hint != "" {
		t.Fatalf("numeric lead tail produced component hint %q", hint)
	}
}

// TestAppleCVEEvidenceScraperKeepsSpacesAndDropsDisprovedPaths is the
// opposite-edge partner: it proves the hardened scraper still admits the real
// carriers (including paths containing spaces and fileset identities) while
// dropping tooling, sweep-root directories, and negative-polarity mentions.
func TestAppleCVEEvidenceScraperKeepsSpacesAndDropsDisprovedPaths(t *testing.T) {
	carrier := "/System/Applications/QuickTime Player.app/Contents/MacOS/QuickTime Player"
	if _, err := os.Stat(carrier); err != nil {
		t.Skipf("space-bearing system carrier absent on this host: %v", err)
	}
	evidence := strings.Join([]string{
		"Concrete carriers",
		carrier,
		"com.apple.iokit.IOBluetoothFamily",
		"Architecture-validation note: /System/Library/KernelCollections/BootKernelExtensions.kc is Mach-O 64-bit x86_64 and is not a valid arm64e input",
		"ruled out: /usr/lib/libnetcore.dylib",
		"Oracle commands",
		"/usr/bin/strings /System/Library/CoreServices/whatever",
		"/System/Library/LaunchDaemons",
	}, "\n")

	tokens := appleCVEConcretePathTokens(evidence)
	joined := strings.Join(tokens, "\n")
	if !strings.Contains(joined, "QuickTime Player.app/Contents/MacOS/QuickTime Player") {
		t.Fatalf("space-bearing carrier lost; tokens=%v", tokens)
	}
	for _, banned := range []string{"BootKernelExtensions.kc", "libnetcore.dylib"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("disproved/arch-invalid path %q survived scraping; tokens=%v", banned, tokens)
		}
	}
	// Neighbouring valid behaviour must survive the hardening.
	if !appleCVEConcreteTargetToken("com.apple.iokit.IOBluetoothFamily") {
		t.Fatal("fileset identity rejected after hardening")
	}
	if !appleCVEConcreteTargetToken("/System/Library/PrivateFrameworks/PackageKit.framework/PackageKit") {
		t.Fatal("ordinary framework carrier rejected after hardening")
	}
	if appleCVEConcreteTargetToken("/System/Library/LaunchDaemons") {
		t.Fatal("sweep-root directory still admitted as a target image")
	}
}

// TestAppleCVEStaleTaxonomySubstatusNotCountedUnclassified is the RED half of
// the paired test: a row whose structured taxonomy is resolved must leave the
// unclassified audit count even though its derived substatus is still stamped
// unclassified-taxonomy. Before the structured-predicate fix, terminal rows
// (covered/dead) never recomputed their substatus, so repaired rows stayed in
// the taxonomy-repair queue forever.
func TestAppleCVEStaleTaxonomySubstatusNotCountedUnclassified(t *testing.T) {
	row := intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-43721",
		LeadKey:         "apple-cve-cve-2026-43721-macos-26-5-2-webkit-storage",
		Status:          "covered",
		StatusSubstatus: "unclassified-taxonomy",
		Component:       "WebKit Storage",
		Category:        "privacy_bypass",
		VulnClass:       "protected data access",
	}
	if intelligence.AppleCVERowUnclassified(row) {
		t.Fatalf("resolved taxonomy row must not be unclassified: %+v", row)
	}
	if !intelligence.AppleCVEStaleTaxonomySubstatus(row) {
		t.Fatalf("resolved taxonomy row with stamped substatus must be stale: %+v", row)
	}
	audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row})
	if audit.Unclassified != 0 {
		t.Fatalf("audit.Unclassified = %d, want 0 (%+v)", audit.Unclassified, audit)
	}
	if audit.StaleSubstatus != 1 {
		t.Fatalf("audit.StaleSubstatus = %d, want 1 (%+v)", audit.StaleSubstatus, audit)
	}
	if len(audit.Issues) != 1 || audit.Issues[0].Kind != "stale-taxonomy-substatus" {
		t.Fatalf("audit issues = %+v, want single stale-taxonomy-substatus", audit.Issues)
	}
}

// TestAppleCVEGenuinelyUnclassifiedStillCounted is the opposite-edge half: the
// fix must not silence rows whose taxonomy really is unresolved, including
// mixed-case placeholders that the old untrimmed comparison let slip through.
func TestAppleCVEGenuinelyUnclassifiedStillCounted(t *testing.T) {
	cases := []intelligence.AppleCVEMatrixRow{
		{CVEID: "CVE-2026-64713", LeadKey: "a", Status: "deferred", Category: "other", VulnClass: "unknown"},
		{CVEID: "CVE-2026-64714", LeadKey: "b", Status: "deferred", Category: "", VulnClass: "memory safety"},
		{CVEID: "CVE-2026-64715", LeadKey: "c", Status: "deferred", Category: "memory_corruption", VulnClass: ""},
		{CVEID: "CVE-2026-64716", LeadKey: "d", Status: "deferred", Category: " Other ", VulnClass: "memory safety"},
		{CVEID: "CVE-2026-64717", LeadKey: "e", Status: "deferred", Category: "memory_corruption", VulnClass: "Unknown"},
		// stale substatus alongside genuinely unresolved taxonomy stays unclassified.
		{CVEID: "CVE-2026-64718", LeadKey: "f", Status: "covered", StatusSubstatus: "unclassified-taxonomy", Category: "other", VulnClass: "unknown"},
	}
	for _, row := range cases {
		if !intelligence.AppleCVERowUnclassified(row) {
			t.Fatalf("row %s must stay unclassified: %+v", row.CVEID, row)
		}
	}
	audit := auditAppleCVERows(cases)
	if audit.Unclassified != len(cases) {
		t.Fatalf("audit.Unclassified = %d, want %d (%+v)", audit.Unclassified, len(cases), audit)
	}
	if audit.StaleSubstatus != 0 {
		t.Fatalf("audit.StaleSubstatus = %d, want 0; unresolved taxonomy is not stale drift", audit.StaleSubstatus)
	}
}

// TestAppleCVERepairCacheRestoresLegacyDemotedMappingEvidence pins the recovery
// path for the largest rot class in the CVE ledger: 879 mapped high-value rows
// that a pre-12d1331b producer demoted to deferred/blocked while overwriting
// diff_evidence with its own blocker prose, keeping the real mapping artifact
// only as that prose's prior_evidence= tail. repair-cache requeued them and then
// fell through to noop-status whenever the exact pair was still unstaged, which
// is always for a historical CVE pair -- so the demotion was terminal and the
// mapping work was stranded outside needs-diff, invisible to the needs-diff
// timeout enforcer and the diff queue.
//
// The table pairs the repair against its fail-closed edges in the same test:
// a dangling pointer, a "none" pointer, and a neighbouring deferred park that
// this path must not resurrect. Each edge must still end deferred, because a
// restore that invents an unresolvable evidence path trades a rotted verdict for
// a lying one.
func TestAppleCVERepairCacheRestoresLegacyDemotedMappingEvidence(t *testing.T) {
	const target = "/usr/libexec/sandboxd"
	legacyBlocker := func(prior string) string {
		return "blocker=missing input/cache: high-value mapped needs-diff row target=" + target +
			" version=15 release=macOS Sequoia 15 lacks exact old/new staged dyld/kernelcache pair;" +
			" stage vulnerable/fixed predecessor inputs for this release, then mark needs-diff with" +
			" old/new work/variant-diff or work/variant-kernel paths; prior_evidence=" + prior
	}

	cases := []struct {
		name string
		// artifact: relative filename to create under the temp dir, or "" for none.
		artifact               string
		artifactBody           string
		priorOverride          string
		substatus              string
		reason                 string
		wantStatus             string
		wantDisposition        string
		wantEvidenceIsArtifact bool
	}{
		{
			name:                   "restores stage and mapping artifact when the pointer resolves",
			artifact:               "CVE-2024-44125_macl_appbundle_target_image_map.md",
			artifactBody:           "Mapped primary target: /usr/libexec/sandboxd\n",
			substatus:              "blocked",
			wantStatus:             "needs-diff",
			wantDisposition:        appleCVEDispositionRestoredMappingEvidence,
			wantEvidenceIsArtifact: true,
		},
		{
			// Fail closed: the artifact was deleted since the demotion, so there is
			// nothing to restore and persisting the path anyway would write a
			// dangling evidence pointer into the ledger.
			name:            "keeps the row deferred when the pointer dangles",
			priorOverride:   "work/leads/gone/CVE-2024-44125_map.md",
			substatus:       "blocked",
			wantStatus:      "deferred",
			wantDisposition: "noop-status",
		},
		{
			// Fail closed: the producer emits prior_evidence=none when the row had
			// no evidence to preserve. That is an absent artifact, not a recoverable one.
			name:            "keeps the row deferred when the pointer is none",
			priorOverride:   "none",
			substatus:       "blocked",
			wantStatus:      "deferred",
			wantDisposition: "noop-status",
		},
		{
			// Opposite edge: a deferred park requeued for a DIFFERENT reason (the
			// evidence-ref audit park) carries a perfectly resolvable prior_evidence=
			// pointer too. The restore may only undo the one demotion it names, so
			// this row must keep its own verdict rather than be swept up by a
			// pointer-shaped match.
			name:            "does not resurrect a deferred park requeued for another reason",
			substatus:       "blocked",
			reason:          appleCVEEvidenceRefParkReasonPrefix + "; prior_evidence=RESOLVABLE",
			wantStatus:      "deferred",
			wantDisposition: "noop-status",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			setYieldNextFixtureEnv(t, dir)

			prior := tc.priorOverride
			if tc.artifact != "" {
				prior = filepath.Join(dir, tc.artifact)
				if err := os.WriteFile(prior, []byte(tc.artifactBody), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			reason := tc.reason
			if reason == "" {
				reason = legacyBlocker(prior)
			} else if strings.Contains(reason, "RESOLVABLE") {
				kept := filepath.Join(dir, "kept-mapping.md")
				if err := os.WriteFile(kept, []byte("Mapped primary target: "+target+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				reason = strings.Replace(reason, "RESOLVABLE", kept, 1)
			}
			evidence := reason

			row := intelligence.AppleCVEMatrixRow{
				CVEID:           "CVE-2024-44125",
				AdvisoryURL:     "https://support.apple.com/en-us/121238",
				ReleaseName:     "macOS Sequoia 15",
				Product:         "macOS",
				Version:         "15",
				Component:       "Sandbox",
				Impact:          "An app may be able to break out of its sandbox",
				Category:        "privilege_escalation",
				VulnClass:       "privilege escalation",
				Status:          "deferred",
				StatusSubstatus: tc.substatus,
				StatusReason:    reason,
				Priority:        110,
				DiffEvidence:    evidence,
				TargetImages:    []string{target},
				LeadKey:         "apple-cve-cve-2024-44125-macos-15-sandbox",
			}
			seedAppleCVERow(t, dir, row)
			store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()

			result, err := repairAppleCVENeedsDiffCache(context.Background(), store, row.LeadKey)
			if err != nil {
				t.Fatal(err)
			}
			if result.Disposition != tc.wantDisposition {
				t.Fatalf("disposition=%q want %q (result=%+v)", result.Disposition, tc.wantDisposition, result)
			}

			refreshed, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.EqualFold(refreshed.Status, tc.wantStatus) {
				t.Fatalf("persisted status=%q want %q", refreshed.Status, tc.wantStatus)
			}
			if !tc.wantEvidenceIsArtifact {
				return
			}
			if refreshed.DiffEvidence != prior {
				t.Fatalf("diff_evidence=%q want restored artifact %q", refreshed.DiffEvidence, prior)
			}
			if !strings.EqualFold(strings.TrimSpace(refreshed.StatusSubstatus), "missing-version-cache") {
				t.Fatalf("substatus=%q want missing-version-cache", refreshed.StatusSubstatus)
			}
			// The restored row must stay visible to the needs-diff consumers that
			// the demotion had hidden it from; that visibility is the whole point.
			needsDiff, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", Limit: 10})
			if err != nil {
				t.Fatal(err)
			}
			if len(needsDiff) != 1 || needsDiff[0].LeadKey != row.LeadKey {
				t.Fatalf("needs-diff rows=%+v, want the restored row queryable", needsDiff)
			}
		})
	}
}

func TestAppleCVEPriorEvidencePathFailsClosed(t *testing.T) {
	cases := map[string]string{
		"blocker=x; prior_evidence=work/leads/a/evidence/map.md":            "work/leads/a/evidence/map.md",
		"blocker=x; prior_evidence=none":                                    "",
		"blocker=x; prior_evidence=":                                        "",
		"blocker=x with no marker at all":                                   "",
		"prior_evidence=work/a.md; prior_evidence=work/b.md":                "work/b.md",
		"blocker=x; prior_evidence=work/leads/a/map.md trailing prose here": "work/leads/a/map.md",
	}
	for text, want := range cases {
		if got := appleCVEPriorEvidencePath(text); got != want {
			t.Fatalf("appleCVEPriorEvidencePath(%q)=%q want %q", text, got, want)
		}
	}
}

// TestAppleCVEAuditStrictFailsOnFalseGreenMissReview pins the hard gate: a
// completed miss review bound only to lifecycle state must make `audit -strict`
// exit non-zero, so a downstream actuator cannot read a false-green as closure.
// The clean twin proves -strict does not false-alarm on a review that needs no
// prescribed ledger obligation. This is the 2026-10-28 CVE-2026-86950 miss mode
// (2942/2942 rows read `complete` with empty prescribed obligations).
func TestAppleCVEAuditStrictFailsOnFalseGreenMissReview(t *testing.T) {
	t.Chdir("../..")
	bin := filepath.Join(t.TempDir(), "appleworm-mem")
	build := exec.Command("go", "build", "-o", bin, "./cmd/appleworm-mem")
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("build unavailable: %v %s", err, out)
	}

	run := func(t *testing.T, row intelligence.AppleCVEMatrixRow) (int, map[string]any, string) {
		t.Helper()
		dir := t.TempDir()
		seedAppleCVERow(t, dir, row)
		cmd := exec.Command(bin, "apple-cves", "audit", "-strict", "-json")
		// Point the binary at the FIXTURE ledger, never the repo's live data/intel/cve.db.
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "APPLEWORM_INTEL_DB="+filepath.Join(dir, "cve.db"))
		var stdout, stderr strings.Builder
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		code := 0
		if exit, ok := runErr.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else if runErr != nil {
			t.Fatalf("audit run failed: %v %s", runErr, stderr.String())
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(stdout.String()), &payload); err != nil {
			t.Fatalf("stdout is not parseable JSON under -json (exit %d): %v\nstdout=%q", code, err, stdout.String())
		}
		return code, payload, stderr.String()
	}

	// FALSE GREEN: complete + already-found with no prescribed obligation. The
	// lifecycle reads closed, but nothing machine-checkable binds it.
	code, payload, stderr := run(t, intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-86950", AdvisoryURL: "https://support.apple.com/en-us/149228",
		ReleaseName: "macOS Tahoe 26.7.1", Product: "macOS", Version: "26.7.1", Component: "CoreGraphics",
		Category: "memory_corruption", VulnClass: "memory safety", Status: "covered",
		MissReviewStatus: "complete", MissReviewRootCause: "already-found", MissReviewAPPLEWORMChange: "no-change-justified",
		MissReviewEvidence: "prior-review-evidence:false-green", LeadKey: "apple-cve-cve-2026-86950-macos-26-7-1-coregraphics",
	})
	if code != 1 {
		t.Fatalf("exit=%d, want 1 for a false-green complete miss review; stderr=%q", code, stderr)
	}
	if got, _ := payload["miss_review_obligation_unmet"].(float64); got < 1 {
		t.Fatalf("payload=%v; -strict must carry a nonzero miss_review_obligation_unmet", payload)
	}

	// CLEAN: external-upstream needs no prescribed ledger path; nothing must alarm.
	code, payload, stderr = run(t, intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-86951", AdvisoryURL: "https://support.apple.com/en-us/149229",
		ReleaseName: "macOS Tahoe 26.7.1", Product: "macOS", Version: "26.7.1", Component: "ImageIO",
		Category: "memory_corruption", VulnClass: "memory safety", Status: "covered",
		MissReviewStatus: "complete", MissReviewRootCause: "external-upstream", MissReviewAPPLEWORMChange: "no-change-justified",
		MissReviewEvidence: "prior-review-evidence:clean", LeadKey: "apple-cve-cve-2026-86951-macos-26-7-1-imageio",
	})
	if code != 0 {
		t.Fatalf("exit=%d, want 0 for a clean complete miss review; stderr=%q payload=%v", code, stderr, payload)
	}
	if got, _ := payload["miss_review_obligation_unmet"].(float64); got != 0 {
		t.Fatalf("payload=%v; a clean row must report miss_review_obligation_unmet=0", payload)
	}
}

func TestAppleCVEMissReviewAlreadyApplied(t *testing.T) {
	row := intelligence.AppleCVEMatrixRow{
		MissReviewStatus: "complete", MissReviewRootCause: "rc", MissReviewAPPLEWORMChange: "chg", MissReviewEvidence: "ev",
		PrescribedDurableFix: &intelligence.AppleCVEPrescribedDurableFix{LedgerPath: "p", MatchKey: "k"},
	}
	if !appleCVEMissReviewAlreadyApplied(row, "COMPLETE", "rc", "chg", "ev", "p", "k") {
		t.Fatal("equal row must be skipped")
	}
	for _, c := range [][6]string{{"x", "chg", "ev", "p", "k", "rc"}, {"rc", "x", "ev", "p", "k", ""}, {"rc", "chg", "x", "p", "k", ""}, {"rc", "chg", "ev", "x", "k", ""}, {"rc", "chg", "ev", "p", "x", ""}} {
		if c[5] == "rc" {
			continue
		}
		if appleCVEMissReviewAlreadyApplied(row, "complete", c[0], c[1], c[2], c[3], c[4]) {
			t.Fatalf("drift %v must rewrite", c)
		}
	}
	if appleCVEMissReviewAlreadyApplied(row, "in-progress", "rc", "chg", "ev", "p", "k") {
		t.Fatal("status drift must rewrite")
	}
	row.PrescribedDurableFix = nil
	if appleCVEMissReviewAlreadyApplied(row, "complete", "rc", "chg", "ev", "p", "k") {
		t.Fatal("missing obligation must rewrite")
	}
}

func TestAppleCVEMarkProseEvidenceKeepsCleanPersistedTargets(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	evidencePath := filepath.Join(dir, "miss-review.md")
	if err := os.WriteFile(evidencePath, []byte("Write entry points include `/usr/bin/security` among others.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []string{"/System/Library/Frameworks/Security.framework/Security"}
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-28860", AdvisoryURL: "https://support.apple.com/example", ReleaseName: "macOS 26.4", Product: "macOS", Version: "26.4",
		Component: "Security", Impact: "An app may be able to access sensitive user data", Category: "privacy_bypass",
		Status: "needs-diff", Priority: 70, LeadKey: "apple-cve-cve-2026-28860-macos-26-4-security", TargetImages: want,
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := markAppleCVELeadWithCacheAdmission(context.Background(), store, row.LeadKey, "needs-diff", evidencePath); err != nil {
		t.Fatal(err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.TargetImages, want) {
		t.Fatalf("target_images=%v, want unchanged %v", got.TargetImages, want)
	}
}

func TestAppleCVEComponentMacOSImagesXsanMapsToACFS(t *testing.T) {
	got := appleCVEComponentMacOSImages(" Xsan ")
	if len(got) != 1 || got[0] != "com.apple.filesystems.acfs" {
		t.Fatalf("Xsan => %v", got)
	}
	if got := appleCVEComponentMacOSImages("xsanx"); len(got) != 0 {
		t.Fatalf("near-miss component mapped: %v", got)
	}
}
