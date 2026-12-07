package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// blockerCodeFixtureRow is the shape that produced the recurring "apple-cves
// mark/query persistence defect" source requests: a COMPLETE mapping whose
// evidence prose also describes the next cycle's gap ("blocker=", "no exact",
// "missing input"). The free-text gate demoted it needs-diff -> deferred, so the
// row vanished from `apple-cves leads -status needs-diff`.
func blockerCodeFixtureRow(lead string) intelligence.AppleCVEMatrixRow {
	return intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-64739",
		AdvisoryURL:  "https://support.apple.com/en-us/128072",
		ReleaseName:  "macOS Sonoma 14.8.8",
		Product:      "macOS",
		Version:      "14.8.8",
		Component:    "Libnotify",
		Category:     "memory-corruption",
		Status:       "unmapped",
		Priority:     85,
		TargetImages: []string{"/usr/lib/system/libsystem_notify.dylib"},
		LeadKey:      lead,
	}
}

func openBlockerCodeStore(t *testing.T, dir string) *intelligence.AppleCVEStore {
	t.Helper()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

const blockerCodeProseEvidence = "/usr/lib/system/libsystem_notify.dylib mapped; runtime blocker=no pre-fix victim on the fleet"

// RED/GREEN for the exact reported failure: with the typed code stated as
// "none", the mark must persist needs-diff, stay visible to the row-level gate,
// and survive the audit pass that previously auto-deferred it on prose.
func TestAppleCVEMarkTypedBlockerNoneKeepsNeedsDiffQueryable(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	lead := "apple-cve-cve-2026-64739-macos-14-8-8-libnotify"
	seedAppleCVERow(t, dir, blockerCodeFixtureRow(lead))
	store := openBlockerCodeStore(t, dir)

	if got := normalizeAppleCVEMarkStatusForCLIWithBlocker("needs-diff", intelligence.AppleCVEBlockerNone, blockerCodeProseEvidence); got != "needs-diff" {
		t.Fatalf("normalized status=%q, want needs-diff when the typed blocker is none", got)
	}
	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(context.Background(), store, lead, "needs-diff", blockerCodeProseEvidence, appleCVEMarkStatusContextOverride{}, intelligence.AppleCVEBlockerNone); err != nil {
		t.Fatal(err)
	}

	row, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != "needs-diff" {
		t.Fatalf("status=%q substatus=%q, want needs-diff preserved", row.Status, row.StatusSubstatus)
	}
	if row.DiffBlockerCode != intelligence.AppleCVEBlockerNone {
		t.Fatalf("diff_blocker_code=%q, want the typed code persisted", row.DiffBlockerCode)
	}
	if appleCVERowBlocksDiff(row) {
		t.Fatalf("row-level gate still blocks on prose despite typed blocker=none: evidence=%q", row.DiffEvidence)
	}
	if audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row}); audit.BlockedNeedsDiff != 0 {
		t.Fatalf("audit.BlockedNeedsDiff=%d, want 0; the prose audit must not re-defer a typed-clear row", audit.BlockedNeedsDiff)
	}
}

// Opposite edge 1: a stated non-none blocker must still park the row. The typed
// field replaces the prose gate, it does not disable blocking.
func TestAppleCVEMarkTypedBlockerMissingPairStillDefers(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	lead := "apple-cve-cve-2026-64739-macos-14-8-8-libnotify-pair"
	seedAppleCVERow(t, dir, blockerCodeFixtureRow(lead))
	store := openBlockerCodeStore(t, dir)

	status := normalizeAppleCVEMarkStatusForCLIWithBlocker("needs-diff", intelligence.AppleCVEBlockerMissingPair, "/usr/lib/system/libsystem_notify.dylib mapped; both builds staged")
	if status != "deferred" {
		t.Fatalf("normalized status=%q, want deferred for a stated missing-pair blocker", status)
	}
	if err := store.MarkLeadTargetsWithBlocker(context.Background(), lead, "needs-diff", "missing-version-cache", "exact 23H124/23H222 pair absent", blockerCodeProseEvidence, intelligence.AppleCVEBlockerMissingPair, []string{"/usr/lib/system/libsystem_notify.dylib"}); err != nil {
		t.Fatal(err)
	}
	row, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != "deferred" {
		t.Fatalf("status=%q, want deferred", row.Status)
	}
	if !appleCVERowBlocksDiff(row) {
		t.Fatalf("row-level gate must block a stated missing-pair blocker: %+v", row)
	}
}

// Opposite edge 2 (must-still-fail): an UNSTATED blocker keeps the legacy prose
// inference, so unmigrated producers do not silently unpark thousands of rows.
func TestAppleCVEUnstatedBlockerKeepsProseInferenceAndIsLoud(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	lead := "apple-cve-cve-2026-64739-macos-14-8-8-libnotify-legacy"
	row := blockerCodeFixtureRow(lead)
	row.Status = "needs-diff"
	row.DiffEvidence = blockerCodeProseEvidence
	if !appleCVERowBlocksDiff(row) {
		t.Fatal("unstated blocker must fall back to the prose gate")
	}
	if audit := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row}); audit.BlockedNeedsDiff != 1 {
		t.Fatalf("audit.BlockedNeedsDiff=%d, want 1 for an unstated-blocker prose row", audit.BlockedNeedsDiff)
	}
	var status string
	_, stderr := captureStdoutStderr(t, func() {
		status = normalizeAppleCVEMarkStatusForCLIWithBlocker("needs-diff", "", blockerCodeProseEvidence)
	})
	if status != "deferred" {
		t.Fatalf("status=%q, want the legacy prose downgrade preserved", status)
	}
	if !strings.Contains(stderr, "blocker=") || !strings.Contains(stderr, "-blocker none") {
		t.Fatalf("stderr=%q, want the downgrade to name the matched phrase and the -blocker remedy", stderr)
	}
}

// An unsupported code must be rejected instead of being silently treated as
// "unstated", which would reopen the silent-misfile class from the other side.
func TestAppleCVEBlockerCodeRejectsUnknownValue(t *testing.T) {
	if _, err := intelligence.NormalizeAppleCVEBlockerCode("probably-blocked"); err == nil {
		t.Fatal("want an error for an unsupported blocker code")
	}
	for _, code := range []string{"", intelligence.AppleCVEBlockerNone, intelligence.AppleCVEBlockerMissingInput,
		intelligence.AppleCVEBlockerMissingPair, intelligence.AppleCVEBlockerExtraction, intelligence.AppleCVEBlockerCacheMiss} {
		if _, err := intelligence.NormalizeAppleCVEBlockerCode(code); err != nil {
			t.Fatalf("code %q rejected: %v", code, err)
		}
	}
	if intelligence.AppleCVEBlockerCodeBlocksDiff(intelligence.AppleCVEBlockerNone) {
		t.Fatal("none must not block")
	}
	if !intelligence.AppleCVEBlockerCodeBlocksDiff(intelligence.AppleCVEBlockerCacheMiss) {
		t.Fatal("cache-miss must block")
	}
}

func TestAppleCVEBlockerCodeAcceptsUpstreamEmbargoedAsRetryableDiffBlocker(t *testing.T) {
	code, err := intelligence.NormalizeAppleCVEBlockerCode("upstream-embargoed")
	if err != nil {
		t.Fatalf("upstream-embargoed rejected: %v", err)
	}
	if code != intelligence.AppleCVEBlockerUpstreamEmbargoed {
		t.Fatalf("normalized code=%q, want typed upstream embargo blocker", code)
	}
	if !intelligence.AppleCVEBlockerCodeBlocksDiff(code) {
		t.Fatal("upstream embargo must keep attribution work retryable and blocked")
	}
	if intelligence.AppleCVEBlockerCodePostDiff(code) {
		t.Fatal("upstream embargo blocks source attribution, not runtime conversion")
	}
}
