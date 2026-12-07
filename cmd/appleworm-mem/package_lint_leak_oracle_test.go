package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 2026-11-05: package 1793867873 (SceneKit __loadKTX) auto-promoted to triage-ready with
// protected_bytes_read=true and capture_sip_mode=sip-on, but its leak evidence was a thumbnail
// pixel histogram with no guard-fill / foreign-marker oracle. The rulebook (info-leak-aslr §3a)
// requires LEAK_ORACLE_VALID before a leak claim: no oracle at all must block, not pass.

func writeLeakPackage(t *testing.T, qa string) string {
	t.Helper()
	dir := t.TempDir()
	payload := filepath.Join(dir, "apple")
	if err := os.MkdirAll(payload, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "REPORT.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, packageQAStatusFilename), []byte(qa), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func hasLeakOracleIssue(issues []string) bool {
	for _, iss := range issues {
		if strings.Contains(strings.ToLower(iss), "leak oracle") {
			return true
		}
	}
	return false
}

func TestLeakClaimWithoutOracleIsBlocked(t *testing.T) {
	dir := writeLeakPackage(t, `{"sip_mode":"sip-on","claims":{"target_flag":"not_applicable","protected_bytes_read":true,"distinct_victim":true,"victim_proc":"SceneKitQLThumbnailExtension"}}`)
	issues := packageSubmitReadyImpactClaimIssues(dir)
	if !hasLeakOracleIssue(issues) {
		t.Fatalf("a protected_bytes_read claim with no leak oracle must be blocked, got: %v", issues)
	}
}

func TestMemoryDisclosureClaimWithoutOracleIsBlocked(t *testing.T) {
	dir := writeLeakPackage(t, `{"sip_mode":"sip-on","claims":{"target_flag":"not_applicable","app_sandbox_reach":true,"sandbox_impact":"memory-disclosure","distinct_victim":true,"victim_proc":"SceneKitQLThumbnailExtension"}}`)
	issues := packageSubmitReadyImpactClaimIssues(dir)
	if !hasLeakOracleIssue(issues) {
		t.Fatalf("a memory-disclosure claim with no leak oracle must be blocked, got: %v", issues)
	}
}

func TestLeakClaimWithStructuredOraclePasses(t *testing.T) {
	dir := writeLeakPackage(t, `{"sip_mode":"sip-on","claims":{"target_flag":"not_applicable","protected_bytes_read":true,"sipon_impact_confirmed":true,"distinct_victim":true,"victim_proc":"SceneKitQLThumbnailExtension"}}`)
	issues := packageSubmitReadyImpactClaimIssues(dir)
	if hasLeakOracleIssue(issues) {
		t.Fatalf("a leak claim with sipon_impact_confirmed=true must pass the oracle gate, got: %v", issues)
	}
}

func TestLeakClaimWithForeignMarkerPasses(t *testing.T) {
	dir := writeLeakPackage(t, `{"sip_mode":"sip-on","claims":{"target_flag":"not_applicable","protected_bytes_read":true,"distinct_victim":true,"victim_proc":"SceneKitQLThumbnailExtension"}}`)
	if err := os.WriteFile(filepath.Join(dir, "COMPLETENESS.txt"), []byte("leak oracle run: FOREIGN_MARKER_HIT=7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	issues := packageSubmitReadyImpactClaimIssues(dir)
	if hasLeakOracleIssue(issues) {
		t.Fatalf("a leak claim with FOREIGN_MARKER_HIT>=1 must pass the oracle gate, got: %v", issues)
	}
}

func TestLeakClaimWithRefutedOracleIsBlocked(t *testing.T) {
	dir := writeLeakPackage(t, `{"sip_mode":"sip-on","claims":{"target_flag":"not_applicable","protected_bytes_read":true,"sipon_impact_confirmed":false,"distinct_victim":true,"victim_proc":"SceneKitQLThumbnailExtension"}}`)
	issues := packageSubmitReadyImpactClaimIssues(dir)
	if !hasLeakOracleIssue(issues) {
		t.Fatalf("a leak claim whose oracle is explicitly refuted must be blocked, got: %v", issues)
	}
}

func TestNonLeakImpactClaimDoesNotNeedLeakOracle(t *testing.T) {
	dir := writeLeakPackage(t, `{"sip_mode":"sip-on","claims":{"target_flag":"not_applicable","user_privesc":true,"distinct_victim":true,"victim_proc":"root-helperd"}}`)
	issues := packageSubmitReadyImpactClaimIssues(dir)
	if hasLeakOracleIssue(issues) {
		t.Fatalf("a non-leak impact claim must not require a leak oracle, got: %v", issues)
	}
}

func TestLeakOracleIssueIsInsufficientImpactHold(t *testing.T) {
	dir := writeLeakPackage(t, `{"sip_mode":"sip-on","claims":{"target_flag":"not_applicable","protected_bytes_read":true,"distinct_victim":true,"victim_proc":"SceneKitQLThumbnailExtension"}}`)
	issues := packageSubmitReadyImpactClaimIssues(dir)
	rec := packageLintIssueRecordFor(issues[0])
	if rec.Code != packageLintIssueInsufficientImpact || rec.Status != "hold" {
		t.Fatalf("leak-oracle block must map to an insufficient-impact HOLD, got code=%q status=%q", rec.Code, rec.Status)
	}
}
