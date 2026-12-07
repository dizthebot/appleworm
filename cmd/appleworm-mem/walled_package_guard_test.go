package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Regression: a walled lead must not leave its package presenting as submittable.
//
// project_kctl_reg_list_kaslr_leak, 2026-07-31. The loop walled the lead — "structurally cannot
// produce" a Target Flag, "capping the class at Tier-C info-leak-enables-chain" — and in the SAME
// wall_reason asserted the package was "Gate-4 content-complete + package-lint clean, gated-review
// awaiting human red-team/portal upload". The package sat at gated-review with a "defeats kernel
// ASLR" headline that was later refuted outright. WallReason is read only by yield_next for queue
// display, escalate-close touches no package file, and package_lint knew nothing of escalations, so
// no check could fire.
func TestWalledLeadBlocksSubmitTrackPackage(t *testing.T) {
	// The real pair from M2: the lead key and the package name share only a prefix, so the link
	// must come from Evidence, not name similarity.
	walled := []learning.Escalation{
		{LeadKey: "kernel-kctl-reg-list-variant-reverify", Status: "walled",
			Evidence: "submissions/1785474985-kernel-kctl-reg-list-kaslr-leak/apple/evidence/sipon_vm_run.json"},
		{LeadKey: "some-other-unrelated-lead-entirely", Status: "walled",
			Evidence: "submissions/9999999999-unrelated/apple/evidence/x.json"},
	}
	pkg := "1785474985-kernel-kctl-reg-list-kaslr-leak"
	dir := t.TempDir()

	for _, st := range []string{"gated-review", "submit-ready", "triage-ready", "ready", "GATED-REVIEW"} {
		got := WalledPackageIssues(dir, pkg, st, walled)
		if len(got) != 1 {
			t.Errorf("status %q: want 1 issue, got %d (%v)", st, len(got), got)
			continue
		}
		if !strings.Contains(got[0], "WALLED") ||
			!strings.Contains(got[0], "kernel-kctl-reg-list-variant-reverify") {
			t.Errorf("status %q: issue must name the walled lead: %s", st, got[0])
		}
	}

	// Terminal / non-submit statuses are the CORRECT resting places for a walled lead.
	for _, st := range []string{"not-ready", "suppressed", "quarantined", "draft", "hold", "sent", ""} {
		if got := WalledPackageIssues(dir, pkg, st, walled); len(got) != 0 {
			t.Errorf("status %q must not be flagged, got: %v", st, got)
		}
	}
}

// A package whose lead is NOT walled must never be flagged, or every healthy package trips.
func TestUnwalledPackageIsQuiet(t *testing.T) {
	walled := []learning.Escalation{{LeadKey: "completely-different-lead-key", Status: "walled",
		Evidence: "submissions/9999999999-unrelated/apple/evidence/x.json"}}
	if got := WalledPackageIssues(t.TempDir(), "1783260206-com-apple-helpd-HelpData", "gated-review", walled); len(got) != 0 {
		t.Errorf("unrelated package flagged: %v", got)
	}
	if got := WalledPackageIssues(t.TempDir(), "anything", "gated-review", nil); len(got) != 0 {
		t.Errorf("empty walled list must be quiet: %v", got)
	}
}

// A walled row with no Evidence path, or one pointing elsewhere, must not match.
func TestWalledMatchDoesNotOvermatch(t *testing.T) {
	walled := []learning.Escalation{
		{LeadKey: "no-evidence-row", Status: "walled"},
		{LeadKey: "other-package", Status: "walled",
			Evidence: "submissions/1111111111-other-package/apple/evidence/y.json"},
		{LeadKey: "prefix-lookalike", Status: "walled",
			Evidence: "submissions/1785474985-kernel-kctl-reg-list-kaslr-leak-EXTRA/apple/e.json"},
	}
	if got := WalledPackageIssues(t.TempDir(), "1785474985-kernel-kctl-reg-list-kaslr-leak", "gated-review", walled); len(got) != 0 {
		t.Errorf("short lead keys must not match: %v", got)
	}
}

// A gated-review package with a proven lower-tier artifact gets a non-blocking warning instead of a
// hold, so a real lower-tier finding is not folded just because the Target Flag conversion failed.
func TestWalledGatedReviewWithLowerTierArtifactWarns(t *testing.T) {
	walled := []learning.Escalation{
		{LeadKey: "storekit-octane-xpc-confused-deputy", Status: "walled",
			Evidence: "submissions/1785522896-storekit-octane-xpc-confused-deputy/apple/evidence/storekit_leak.log"},
	}
	pkg := "1785522896-storekit-octane-xpc-confused-deputy"
	dir := t.TempDir()

	// No artifact: should block.
	if got := WalledPackageIssues(dir, pkg, "gated-review", walled); len(got) != 1 || strings.Contains(got[0], "warning:") {
		t.Fatalf("expected blocking issue without artifact, got: %v", got)
	}

	// Add a proven lower-tier artifact: sandbox baseline + observable side effect.
	if err := os.MkdirAll(filepath.Join(dir, "apple", "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "apple", "evidence", "storekit_leak.log"), []byte(
		"sandbox_check('mach-lookup', 'com.apple.storekitoctane') denied=1\n"+
			"BUY_RESULT=success ENCODED_TXNS=leaked\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := WalledPackageIssues(dir, pkg, "gated-review", walled)
	if len(got) != 1 || !strings.Contains(got[0], "walled-package warning") {
		t.Fatalf("expected non-blocking warning with lower-tier artifact, got: %v", got)
	}

	// submit-ready is still blocked even with the artifact.
	if got := WalledPackageIssues(dir, pkg, "submit-ready", walled); len(got) != 1 || strings.Contains(got[0], "warning:") {
		t.Fatalf("expected blocking issue for submit-ready even with artifact, got: %v", got)
	}
}
