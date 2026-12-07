package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// RED anchor: a lead-scoped query whose row was re-parked to a different status by a
// typed policy must say so. Before this notice existed the caller saw only the row and
// could not tell a persisted-then-re-parked row from a lost mark, which is what produced
// the "apple-cves mark reports success but the row is unreachable" source-request cluster.
func TestAppleCVELeadReparkNoticeTypedRepark(t *testing.T) {
	rows := []intelligence.AppleCVEMatrixRow{{
		LeadKey:         "cve-2025-43322/macos-sonoma",
		Status:          "deferred",
		StatusSubstatus: "below-chain-floor",
		StatusReason:    "release predates the oldest staged variant chain entry",
	}}
	got := appleCVELeadReparkNotice("cve-2025-43322/macos-sonoma", "needs-diff", rows)
	if got == "" {
		t.Fatalf("expected a re-park notice for a typed status change, got none")
	}
	for _, want := range []string{
		`requested-status="needs-diff"`,
		`observed-status="deferred"`,
		"status-substatus=below-chain-floor",
		"the mark PERSISTED",
		"NOT an unpersisted mark",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("notice missing %q; got %q", want, got)
		}
	}
	if strings.Contains(got, "IS reportable") {
		t.Fatalf("typed re-park must not be labelled reportable drift; got %q", got)
	}
}

// Opposite edge 1: an UNEXPLAINED status change is real drift and must stay reportable,
// mirroring the overseer inbox oracle which refuses to retire a request on an untyped
// status. If this collapsed into the reassuring branch the notice would suppress a genuine
// defect.
func TestAppleCVELeadReparkNoticeUnexplainedDriftStaysReportable(t *testing.T) {
	rows := []intelligence.AppleCVEMatrixRow{{
		LeadKey: "cve-2025-43322/macos-sonoma",
		Status:  "deferred",
	}}
	got := appleCVELeadReparkNotice("cve-2025-43322/macos-sonoma", "needs-diff", rows)
	if !strings.Contains(got, "IS reportable") {
		t.Fatalf("unexplained status drift must stay reportable; got %q", got)
	}
	if strings.Contains(got, "Do not file") {
		t.Fatalf("unexplained drift must not be suppressed; got %q", got)
	}
}

// Opposite edge 2: neighbouring valid behaviour. A row that still holds the requested
// status, a non-lead (status-scoped) listing, and an -status all query must all stay
// silent so the footer never fires on healthy queries.
func TestAppleCVELeadReparkNoticeSilentOnHealthyQueries(t *testing.T) {
	matching := []intelligence.AppleCVEMatrixRow{{
		LeadKey:         "cve-2025-43322/macos-sonoma",
		Status:          "needs-diff",
		StatusSubstatus: "queued-diff",
		StatusReason:    "scheduled",
	}}
	reparked := []intelligence.AppleCVEMatrixRow{{
		LeadKey:         "cve-2025-43322/macos-sonoma",
		Status:          "deferred",
		StatusSubstatus: "below-chain-floor",
		StatusReason:    "predates chain floor",
	}}
	cases := []struct {
		name   string
		lead   string
		status string
		rows   []intelligence.AppleCVEMatrixRow
	}{
		{"status still matches", "cve-2025-43322/macos-sonoma", "needs-diff", matching},
		{"not lead scoped", "", "needs-diff", reparked},
		{"status all", "cve-2025-43322/macos-sonoma", "all", reparked},
		{"empty status", "cve-2025-43322/macos-sonoma", "", reparked},
		{"no rows", "cve-2025-43322/macos-sonoma", "needs-diff", nil},
		{"blank observed status", "cve-2025-43322/macos-sonoma", "needs-diff", []intelligence.AppleCVEMatrixRow{{LeadKey: "cve-2025-43322/macos-sonoma"}}},
	}
	for _, tc := range cases {
		if got := appleCVELeadReparkNotice(tc.lead, tc.status, tc.rows); got != "" {
			t.Fatalf("%s: expected silence, got %q", tc.name, got)
		}
	}
}

// The re-check command mark now prints must be status-independent, or it reproduces the
// exact oracle that went silent on re-park.
func TestAppleCVELeadRecheckCommandIsStatusIndependent(t *testing.T) {
	got := appleCVELeadRecheckCommand("cve-2025-43322/macos-sonoma")
	if !strings.Contains(got, "-lead") || !strings.Contains(got, "cve-2025-43322/macos-sonoma") {
		t.Fatalf("recheck command must pin the exact lead key; got %q", got)
	}
	if !strings.Contains(got, "-include-blocked") {
		t.Fatalf("recheck command must bypass the actionability filter; got %q", got)
	}
	if strings.Contains(got, "-status") {
		t.Fatalf("recheck command must not be status-scoped; got %q", got)
	}
}
