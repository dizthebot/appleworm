package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func idxTestRecords() []learning.FeedbackRecord {
	return []learning.FeedbackRecord{
		{Lead: "ipsw-cross-version-diff:macos:aaa", Kind: "observation", Outcome: "rejected"},
		{Lead: "other-lead", Kind: "observation", Outcome: "walled"},
		{Lead: "yield:ipsw-cross-version-diff:macos:aaa", Kind: "observation", Outcome: "hold"},
		{Lead: "IPSW-Cross-Version-Diff:MacOS:AAA", Kind: "observation", Outcome: "parsed"},
		{Lead: "  ipsw-cross-version-diff:macos:bbb  ", Kind: "observation", Outcome: "wall"},
		{Lead: "", Kind: "observation", Outcome: "ignored"},
	}
}

// independentLeadMatch restates the required matching rule WITHOUT calling the
// production normalizer, so a regression in normalizedLedgerLeadKey cannot break the
// oracle and the assertion in the same direction. Two lead strings denote the same
// lead when they are equal ignoring surrounding space, ASCII case, and an optional
// leading "yield:" alias prefix.
func independentLeadMatch(a, b string) bool {
	canon := func(v string) string {
		v = strings.ToLower(strings.Trim(v, " \t"))
		for strings.HasPrefix(v, "yield:") {
			v = v[len("yield:"):]
		}
		return v
	}
	ca, cb := canon(a), canon(b)
	return ca != "" && ca == cb
}

// linearScanForLead is the pre-index behaviour: the candidate set a caller would see
// when walking the whole ledger. The index must reproduce it exactly.
func linearScanForLead(records []learning.FeedbackRecord, leads ...string) []learning.FeedbackRecord {
	var out []learning.FeedbackRecord
	for _, r := range records {
		for _, l := range leads {
			if independentLeadMatch(r.Lead, l) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// GREEN: the index returns exactly the linear-scan candidate set, in ledger order.
func TestFeedbackRecordsForLeadsMatchesLinearScan(t *testing.T) {
	records := idxTestRecords()
	cases := [][]string{
		{"ipsw-cross-version-diff:macos:aaa"},
		{"yield:ipsw-cross-version-diff:macos:aaa"},
		{"IPSW-CROSS-VERSION-DIFF:MACOS:AAA"},
		{"ipsw-cross-version-diff:macos:bbb"},
		{"ipsw-cross-version-diff:macos:aaa", "ipsw-cross-version-diff:macos:bbb"},
		{"other-lead"},
	}
	for _, leads := range cases {
		got := feedbackRecordsForLeads(records, leads...)
		want := linearScanForLead(records, leads...)
		if len(got) != len(want) {
			t.Fatalf("leads=%v: got %d rows, linear scan had %d", leads, len(got), len(want))
		}
		for i := range got {
			if got[i].Lead != want[i].Lead || got[i].Outcome != want[i].Outcome {
				t.Fatalf("leads=%v row %d: got %+v want %+v", leads, i, got[i], want[i])
			}
		}
	}
}

// MUST-STILL-FAIL: the index must never leak an unrelated lead's rows. A false match
// here would let one lead's terminal wall suppress a different, live lead.
func TestFeedbackRecordsForLeadsRejectsUnrelatedLeads(t *testing.T) {
	records := idxTestRecords()
	for _, r := range feedbackRecordsForLeads(records, "ipsw-cross-version-diff:macos:aaa") {
		if !independentLeadMatch(r.Lead, "ipsw-cross-version-diff:macos:aaa") {
			t.Fatalf("index leaked unrelated lead %q", r.Lead)
		}
	}
	if got := feedbackRecordsForLeads(records, "no-such-lead"); len(got) != 0 {
		t.Fatalf("unknown lead must yield no rows, got %d", len(got))
	}
	if got := feedbackRecordsForLeads(records, ""); len(got) != 0 {
		t.Fatalf("empty lead must yield no rows, got %d", len(got))
	}
	if got := feedbackRecordsForLeads(nil, "ipsw-cross-version-diff:macos:aaa"); len(got) != 0 {
		t.Fatalf("empty ledger must yield no rows, got %d", len(got))
	}
}

// Reverse-iterating callers return on the NEWEST matching row, so ascending ledger
// order must survive the index or terminal-suppression verdicts silently invert.
func TestFeedbackRecordsForLeadsPreservesLedgerOrder(t *testing.T) {
	records := idxTestRecords()
	got := feedbackRecordsForLeads(records,
		"ipsw-cross-version-diff:macos:bbb", "ipsw-cross-version-diff:macos:aaa")
	var outcomes []string
	for _, r := range got {
		outcomes = append(outcomes, r.Outcome)
	}
	want := "rejected,hold,parsed,wall"
	if strings.Join(outcomes, ",") != want {
		t.Fatalf("merged buckets out of ledger order: got %q want %q", strings.Join(outcomes, ","), want)
	}
}

// The memo is keyed on slice identity; a different ledger must not serve stale rows.
func TestFeedbackIndexDoesNotServeStaleLedger(t *testing.T) {
	a := idxTestRecords()
	if got := feedbackRecordsForLeads(a, "ipsw-cross-version-diff:macos:aaa"); len(got) != 3 {
		t.Fatalf("ledger A: want 3 rows, got %d", len(got))
	}
	b := []learning.FeedbackRecord{{Lead: "ipsw-cross-version-diff:macos:aaa", Kind: "observation", Outcome: "only"}}
	got := feedbackRecordsForLeads(b, "ipsw-cross-version-diff:macos:aaa")
	if len(got) != 1 || got[0].Outcome != "only" {
		t.Fatalf("ledger B served stale rows: %+v", got)
	}
}
