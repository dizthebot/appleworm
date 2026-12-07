package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// seedAppleCVEMatrixRows upserts a whole fixture matrix through ONE store
// handle. The per-row helper reopens the sqlite file for every row, which is
// far too slow for a fixture that has to exceed the old paging window.
func seedAppleCVEMatrixRows(t *testing.T, dir string, rows []intelligence.AppleCVEMatrixRow) {
	t.Helper()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, row := range rows {
		if row.UpdatedAt.IsZero() {
			row.UpdatedAt = time.Now()
		}
		if strings.TrimSpace(row.MissReviewStatus) == "" {
			row.MissReviewStatus = "complete"
			row.MissReviewRootCause = "already-found"
			row.MissReviewAPPLEWORMChange = "no-change-justified"
			row.MissReviewEvidence = "lifecycle window fixture already reviewed"
		}
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatalf("seed %s %s: %v", row.CVEID, row.Version, err)
		}
	}
}

// TestAppleCVELifecycleQueueAdmissionSeesDriftBeyondTheOldRowWindow is the exact
// failure repro for the false-green lifecycle gate. The admission snapshot used
// to group over a 1000-row newest-first PAGE of the matrix. A CVE whose terminal
// row sorts inside that page and whose active backport siblings sort outside it
// grouped as "terminal only", so doctor, self-audit and the admission OK verdict
// all printed terminal-sibling-drift=0 for a group pipeline-metrics was alerting
// on (live case: CVE-2026-43750 macOS Wi-Fi, covered 26.6 + needs-diff 15.7.8 and
// 14.8.8, on a 3539-row matrix).
//
// The fixture reproduces that geometry: the covered row sorts newest, >1000
// filler rows sort between, and the active sibling sorts oldest.
func TestAppleCVELifecycleQueueAdmissionSeesDriftBeyondTheOldRowWindow(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)

	// Seed the active sibling first to model legacy inconsistent state. A newly
	// discovered active sibling now inherits a pre-existing terminal verdict at
	// upsert time, while the lifecycle audit must still detect old drift already
	// present in a database created before that producer guard existed.
	rows := []intelligence.AppleCVEMatrixRow{
		{
			CVEID:       "CVE-2026-90001",
			AdvisoryURL: "https://support.apple.com/en-us/900003",
			ReleaseName: "macOS Sonoma 14.8.8",
			Product:     "macOS",
			Version:     "14.8.8",
			Component:   "Wi-Fi",
			Status:      "needs-diff",
			Priority:    85,
			LeadKey:     "apple-cve-cve-2026-90001-macos-14-8-8-wi-fi",
		},
		{
			CVEID:       "CVE-2026-90001",
			AdvisoryURL: "https://support.apple.com/en-us/900001",
			ReleaseName: "macOS Tahoe 26.6",
			Product:     "macOS",
			Version:     "26.6",
			Component:   "Wi-Fi",
			Status:      "covered",
			Priority:    85,
			LeadKey:     "apple-cve-cve-2026-90001-macos-26-6-wi-fi",
		},
	}
	// Filler sorts between the terminal row and the active sibling. `deferred` is
	// neither terminal nor active, so the filler cannot itself create or mask a
	// drift group -- it only pushes the active sibling past the old page.
	for i := 0; i < 1100; i++ {
		rows = append(rows, intelligence.AppleCVEMatrixRow{
			CVEID:        fmt.Sprintf("CVE-2026-8%04d", i),
			AdvisoryURL:  "https://support.apple.com/en-us/900002",
			ReleaseName:  "macOS Sequoia 15.7.9",
			Product:      "macOS",
			Version:      "15.7.9",
			Component:    "Filler",
			Status:       "deferred",
			DiffEvidence: "producer unavailable on the current host",
			Priority:     10,
			LeadKey:      fmt.Sprintf("apple-cve-cve-2026-8%04d-macos-15-7-9-filler", i),
		})
	}
	// Opposite edge, seeded in the SAME store so the widened window is proven not
	// to fire indiscriminately: a terminal-only group, an active-only group, and a
	// same-CVE pair split across two different components are all legitimate and
	// must stay unflagged.
	rows = append(rows,
		intelligence.AppleCVEMatrixRow{
			CVEID: "CVE-2026-90002", AdvisoryURL: "https://support.apple.com/en-us/900004",
			ReleaseName: "macOS Sonoma 14.8.8", Product: "macOS", Version: "14.8.8",
			Component: "TerminalOnly", Status: "covered", Priority: 40,
			LeadKey: "apple-cve-cve-2026-90002-macos-14-8-8-terminalonly",
		},
		intelligence.AppleCVEMatrixRow{
			CVEID: "CVE-2026-90003", AdvisoryURL: "https://support.apple.com/en-us/900005",
			ReleaseName: "macOS Sonoma 14.8.8", Product: "macOS", Version: "14.8.8",
			Component: "ActiveOnly", Status: "needs-diff", Priority: 40,
			LeadKey: "apple-cve-cve-2026-90003-macos-14-8-8-activeonly",
		},
		intelligence.AppleCVEMatrixRow{
			CVEID: "CVE-2026-90004", AdvisoryURL: "https://support.apple.com/en-us/900006",
			ReleaseName: "macOS Tahoe 26.6", Product: "macOS", Version: "26.6",
			Component: "CoveredComponent", Status: "covered", Priority: 40,
			LeadKey: "apple-cve-cve-2026-90004-macos-26-6-coveredcomponent",
		},
		intelligence.AppleCVEMatrixRow{
			CVEID: "CVE-2026-90004", AdvisoryURL: "https://support.apple.com/en-us/900007",
			ReleaseName: "macOS Sonoma 14.8.8", Product: "macOS", Version: "14.8.8",
			Component: "OtherComponent", Status: "needs-diff", Priority: 40,
			LeadKey: "apple-cve-cve-2026-90004-macos-14-8-8-othercomponent",
		},
	)
	seedAppleCVEMatrixRows(t, dir, rows)

	admission := appleCVELifecycleQueueAdmission()
	if len(admission.TerminalSiblingDrift) != 1 {
		t.Fatalf("drift beyond the old row window was not detected: %+v", admission.TerminalSiblingDrift)
	}
	got := admission.TerminalSiblingDrift[0]
	if !strings.Contains(got, "CVE-2026-90001 macOS Wi-Fi") || !strings.Contains(got, "terminal=1 active=1") {
		t.Fatalf("drift row = %q, want the covered/needs-diff Wi-Fi group", got)
	}
	for _, unwanted := range []string{"CVE-2026-90002", "CVE-2026-90003", "CVE-2026-90004"} {
		for _, row := range admission.TerminalSiblingDrift {
			if strings.Contains(row, unwanted) {
				t.Fatalf("terminal-only / active-only / cross-component group wrongly flagged: %q", row)
			}
		}
	}
	if admission.OK {
		t.Fatalf("admission must not report OK while a drift group is open: %+v", admission)
	}
	if !strings.Contains(admission.Detail, "terminal-sibling-drift=1") {
		t.Fatalf("detail lost the drift count: %q", admission.Detail)
	}

	// Neighbouring behaviour: doctor reads the same snapshot, so its verdict and
	// detail must stay byte-identical to the structured admission.
	healthOK, detail := appleCVELifecycleQueueHealth()
	if healthOK != admission.OK || detail != admission.Detail {
		t.Fatalf("doctor health drifted from the structured snapshot: ok=%v/%v", healthOK, admission.OK)
	}
}

// TestAppleCVELifecycleQueueAdmissionCountsWholeNeedsDiffBacklog pins the second
// half of the same class: the stage backlogs were read through 512-row caps while
// needs-diff alone holds 1525 rows, so `ready-needs-diff` reported a third of the
// real backlog. The fixture seeds more needs-diff rows than the old cap and
// asserts every one of them is counted.
func TestAppleCVELifecycleQueueAdmissionCountsWholeNeedsDiffBacklog(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)

	const seeded = 600
	rows := make([]intelligence.AppleCVEMatrixRow, 0, seeded)
	for i := 0; i < seeded; i++ {
		rows = append(rows, intelligence.AppleCVEMatrixRow{
			CVEID:       fmt.Sprintf("CVE-2026-7%04d", i),
			AdvisoryURL: "https://support.apple.com/en-us/700001",
			ReleaseName: "macOS Tahoe 26.6",
			Product:     "macOS",
			Version:     "26.6",
			Component:   "Kernel",
			Status:      "needs-diff",
			Priority:    50,
			LeadKey:     fmt.Sprintf("apple-cve-cve-2026-7%04d-macos-26-6-kernel", i),
		})
	}
	seedAppleCVEMatrixRows(t, dir, rows)

	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	index, err := store.MatrixStatusIndex(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(index) != seeded {
		t.Fatalf("MatrixStatusIndex returned %d of %d rows; the lifecycle index must be unbounded", len(index), seeded)
	}
	needsDiff, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", NewestFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(needsDiff) != seeded {
		t.Fatalf("unlimited needs-diff query returned %d of %d rows", len(needsDiff), seeded)
	}
	// Opposite edge: an explicit caller-supplied limit still pages, so the
	// unbounded lifecycle read did not remove paging for consumers that want it.
	paged, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", Limit: 25, NewestFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(paged) != 25 {
		t.Fatalf("explicit limit stopped paging: got %d rows, want 25", len(paged))
	}
}
