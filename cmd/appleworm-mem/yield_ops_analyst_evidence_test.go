package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func analystFindingsContain(r analystReview, sub string) bool {
	for _, f := range r.Findings {
		if strings.Contains(strings.ToLower(f), strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

func analystCounterContains(r analystReview, sub string) bool {
	for _, c := range r.CounterCase {
		if strings.Contains(strings.ToLower(c), strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

func writeAnalystPkg(t *testing.T, evidence map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	payload := filepath.Join(dir, "apple")
	if err := os.MkdirAll(filepath.Join(payload, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "REPORT.md"), []byte("# report\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, body := range evidence {
		if err := os.WriteFile(filepath.Join(payload, "evidence", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return payload
}

// A package that ships a real Gate-0 artifact file must be credited even when the
// report prose contains none of the analyst's magic words. Before the fix this cost
// a phantom +25 risk on every package whose crash filename ends with an alphanumeric
// stem ("kernel-panic-26A5425a.panic"), because containsAtWordStart(".panic") needs a
// non-alphanumeric byte before the dot and no real filename has one.
func TestAnalystPackageCreditsPackagedArtifactFileWithoutProseMarkers(t *testing.T) {
	dir := writeAnalystPkg(t, map[string]string{"kernel-panic-26A5425a.panic": "panic(cpu 1 caller ...)\n"})
	prose := "Mounting a crafted image makes the kernel read past a 2048-byte allocation.\n"

	review := analystReviewForPackage(dir, prose)
	if analystFindingsContain(review, "Gate-0 runtime artifact") {
		t.Fatalf("packaged .panic artifact was not credited: risk=%d findings=%v", review.RiskScore, review.Findings)
	}
	if !analystCounterContains(review, "packaged Gate-0 runtime artifact file") {
		t.Fatalf("expected packaged-artifact counter case, got %v", review.CounterCase)
	}
}

// MUST STILL FAIL: prose alone cannot buy the Gate-0 credit. This is the exact gaming
// vector observed on 2026-09-11, where a package was rewritten to say ".panic" and
// "readback" and its analyst risk dropped 45->0 with no evidence change.
func TestAnalystPackageRefusesProseOnlyGate0Claim(t *testing.T) {
	dir := writeAnalystPkg(t, nil)
	prose := strings.Join([]string{
		"Gate-0 runtime artifact: kernel-panic-26A5425a.panic",
		"FLAG_CAPTURED confirmed by readback of the victim buffer.",
		"See the attached crash.ips and verify.log.",
	}, "\n")

	review := analystReviewForPackage(dir, prose)
	if !analystFindingsContain(review, "no packaged Gate-0 runtime artifact file") {
		t.Fatalf("prose-only Gate-0 claim was accepted: risk=%d findings=%v counter=%v", review.RiskScore, review.Findings, review.CounterCase)
	}
	if analystCounterContains(review, "packaged Gate-0 runtime artifact file present") {
		t.Fatalf("empty package must not earn the packaged-artifact counter case: %v", review.CounterCase)
	}
}

// Neighboring valid behavior: free text with no package directory still resolves the
// Gate-0 term from naming, and the extension token now matches inside real filenames.
func TestAnalystFreeTextArtifactNamingUnchangedForNonPackages(t *testing.T) {
	named := analystReviewForText("evidence map\nkernel-panic-26A5425a.panic\n")
	if analystFindingsContain(named, "Gate-0 runtime artifact") {
		t.Fatalf("free text naming an artifact file must be credited: %v", named.Findings)
	}
	bare := analystReviewForText("a crafted image makes the kernel read past an allocation")
	if !analystFindingsContain(bare, "no named Gate-0 runtime artifact") {
		t.Fatalf("free text naming nothing must still be flagged: risk=%d findings=%v", bare.RiskScore, bare.Findings)
	}
}

// The 2026-09-11 package shipped its own scorer-tuning note inside the Apple-facing
// Worst-Case Impact section. The existing APPLEWORM/Gate terminology rule could not catch it:
// it sits behind a legacy-plaintext-heading early return and never runs on Markdown
// reports. This rule runs unconditionally.
func TestPackageReportGuidelineFlagsLeakedPipelineTerminology(t *testing.T) {
	leaked := strings.Join([]string{
		"# Kernel Out-of-Bounds Read",
		"",
		"## Worst-Case Impact",
		"Rewrote REPORT.md to name the runtime artifact in phrasing the yield-plan analyst",
		"heuristic can see. analyst risk 45->0, yield-score 50->100, package_block false.",
		"package-lint OK, ZIP rebuilt, PACKAGE_STATUS set triage-ready.",
	}, "\n")
	issues := packageReportGuidelineIssues(leaked)
	found := false
	for _, i := range issues {
		if strings.Contains(i, "exposes internal pipeline terminology") {
			found = true
		}
	}
	if !found {
		t.Fatalf("leaked pipeline terminology not flagged: %v", issues)
	}
}

// MUST STILL PASS: a legitimate Apple-facing report describing a real kernel bug must
// not trip the rule. Guards against the over-broad first draft, which fired on every
// package in submissions/ via scaffold words like "triage-ready".
func TestPackageReportGuidelineAllowsLegitimateVulnerabilityProse(t *testing.T) {
	clean := strings.Join([]string{
		"# Kernel Out-of-Bounds Read in the cd9660 Rock Ridge PX Handler",
		"",
		"## Worst-Case Impact",
		"A local user can mount a crafted ISO9660 image and trigger an out-of-bounds",
		"kernel read through ordinary file-metadata queries. The PX handler copies a",
		"32-bit value read at record offset +0x14 into st_uid, observable via stat(2).",
		"",
		"## Evidence Map",
		"kernel-panic-26A5425a.panic",
	}, "\n")
	for _, i := range packageReportGuidelineIssues(clean) {
		if strings.Contains(i, "exposes internal pipeline terminology") {
			t.Fatalf("legitimate report prose was flagged: %v", i)
		}
	}
}
