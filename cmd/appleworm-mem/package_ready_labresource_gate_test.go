package main

import "testing"

// Gate: a package waiting on a typed lab resource (required_base/build/sip) must not be
// promoted to an operator-ready or sent state until the proof is replayed on that base
// and the requirement explicitly cleared. Same typed signal yield_next already enforces.
func TestPackageReadyLabResourceRequirementGate(t *testing.T) {
	cases := []struct {
		name        string
		status      string
		base, build string
		sip         string
		wantBlocked bool
	}{
		{"submit-ready + required_build blocks", "submit-ready", "", "26C62", "", true},
		{"sent + required_base blocks", "sent", "macos-27.3-26c62-sipon", "", "", true},
		{"gated-review + required_build blocks", "gated-review", "", "26C62", "", true},
		{"addendum-ready + required_sip blocks", "addendum-ready", "", "", "on", true},
		{"submit-ready + no requirement allowed", "submit-ready", "", "", "", false},
		{"draft + required_build allowed", "draft", "", "26C62", "", false},
		{"hold + required_build allowed", "hold", "", "26C62", "", false},
		{"triage-ready + required_build allowed", "triage-ready", "", "26C62", "", false},
	}
	for _, c := range cases {
		rec := packageStatusRecord{RequiredBase: c.base, RequiredBuild: c.build, RequiredSIP: c.sip}
		got := packageReadyLabResourceRequirementIssues(rec, c.status)
		if c.wantBlocked && len(got) == 0 {
			t.Errorf("%s: expected a blocking issue, got none", c.name)
		}
		if !c.wantBlocked && len(got) != 0 {
			t.Errorf("%s: expected no issue, got %v", c.name, got)
		}
	}
}

// The gate issue must classify as a lab-base hold so the doctor sweep auto-downgrades a
// promoted package into the existing lab-base lane instead of leaving it operator-ready.
func TestPackageReadyLabResourceIssueClassifiesAsLabBaseHold(t *testing.T) {
	issues := packageReadyLabResourceRequirementIssues(
		packageStatusRecord{RequiredBuild: "26C62"}, "submit-ready")
	if len(issues) != 1 {
		t.Fatalf("want 1 issue, got %d: %v", len(issues), issues)
	}
	recs := packageLintIssueRecordsForMessages(issues)
	if len(recs) != 1 {
		t.Fatalf("want 1 record, got %d", len(recs))
	}
	if recs[0].BlockerClass != "lab-base-absent" {
		t.Errorf("want blocker_class lab-base-absent, got %q", recs[0].BlockerClass)
	}
	if recs[0].Status != "hold" {
		t.Errorf("want status hold, got %q", recs[0].Status)
	}
	if got := packageProblematicStatusForIssueRecords(recs); got != "hold" {
		t.Errorf("want problematic status hold, got %q", got)
	}
}

// Sticky typed lab-resource fields are preserved when omitted; the NONE sentinel is the
// deliberate clear after a replay, so the gate can be satisfied without hand-editing JSON.
func TestRequiredLabResourceClearSentinel(t *testing.T) {
	dir := t.TempDir()
	writePackageStatusRecord(dir, packageStatusRecord{Status: "hold", RequiredBuild: "26C62", RequiredBase: "macos-27.3-26c62-sipon"})
	if got := readPackageStatusFile(dir).RequiredBuild; got != "26C62" {
		t.Fatalf("setup: required_build=%q", got)
	}
	writePackageStatusRecord(dir, packageStatusRecord{Status: "hold"})
	if got := readPackageStatusFile(dir).RequiredBuild; got != "26C62" {
		t.Fatalf("omit should preserve (sticky), got %q", got)
	}
	writePackageStatusRecord(dir, packageStatusRecord{Status: "hold", RequiredBuild: "NONE", RequiredBase: "NONE"})
	if got := readPackageStatusFile(dir).RequiredBuild; got != "" {
		t.Errorf("NONE should clear required_build, got %q", got)
	}
	if got := readPackageStatusFile(dir).RequiredBase; got != "" {
		t.Errorf("NONE should clear required_base, got %q", got)
	}
}
