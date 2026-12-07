package main

import (
	"testing"
	"time"
)

// Regression (2026-10-20): `intel sync -since-days 7` stored 0 rows on every overseer pass because one
// 7-day request set (26,579 CVEs) could never finish inside NVD's unauthenticated rate limit and the
// overseer's 90 s sync timeout. The sync now walks fixed windows from a persisted cursor.

func TestNVDSyncStartResumesFromCursorWithOverlap(t *testing.T) {
	now := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	floor := now.AddDate(0, 0, -7)
	if got := nvdSyncStart(now, 7, time.Time{}); !got.Equal(floor) {
		t.Fatalf("no cursor: start=%s want %s", got, floor)
	}
	cursor := now.Add(-2 * time.Hour)
	if got := nvdSyncStart(now, 7, cursor); !got.Equal(cursor.Add(-nvdSyncOverlap)) {
		t.Fatalf("cursor: start=%s want %s", got, cursor.Add(-nvdSyncOverlap))
	}
	if got := nvdSyncStart(now, 7, now.AddDate(0, 0, -30)); !got.Equal(floor) {
		t.Fatalf("a cursor older than the window must clamp to the floor, got %s", got)
	}
}

func TestNVDSyncWindowsCoverRangeWithoutGaps(t *testing.T) {
	start := time.Date(2026, 10, 13, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 10, 14, 5, 0, 0, 0, time.UTC)
	w := nvdSyncWindows(start, end, 12*time.Hour)
	if len(w) != 3 {
		t.Fatalf("windows=%d want 3: %v", len(w), w)
	}
	if !w[0][0].Equal(start) || !w[len(w)-1][1].Equal(end) {
		t.Fatalf("windows must span [start,end]: %v", w)
	}
	for i := 1; i < len(w); i++ {
		if !w[i][0].Equal(w[i-1][1]) {
			t.Fatalf("gap between windows %d and %d: %v", i-1, i, w)
		}
	}
	if got := nvdSyncWindows(end, start, time.Hour); len(got) != 0 {
		t.Fatalf("an empty range must produce no windows, got %v", got)
	}
}
