package learning

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func withSubmittedSurfaceRoot(t *testing.T, tokens ...string) {
	t.Helper()
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	SetDataRoot(dataDir)
	entries := `{"entries":[`
	for i, tok := range tokens {
		if i > 0 {
			entries += ","
		}
		entries += `{"token":` + strconv.Quote(tok) + `,"reason":"test"}`
	}
	entries += `]}`
	if err := os.WriteFile(filepath.Join(base, "submitted_surfaces.json"), []byte(entries), 0o644); err != nil {
		t.Fatal(err)
	}
}

func parkStale(t *testing.T, key string) {
	t.Helper()
	m := readEscalations()
	e := m[key]
	e.PreTargetBlocked = true
	e.PreTargetBlockedSet = true
	e.AttemptsSinceProgress = submittedOverlapStaleAttempts + 12
	m[key] = e
	writeEscalations(m)
}

func TestSubmittedSurfaceOverlapFlagsOpenSentLead(t *testing.T) {
	withSubmittedSurfaceRoot(t, "browser:WebContent")
	OpenEscalation("browser-webcontent", "browser:WebContent", "", "")
	parkStale(t, "browser-webcontent")
	rows := OpenEscalationSubmittedSurfaceOverlap("26A434")
	if len(rows) != 1 || rows[0].LeadKey != "browser-webcontent" {
		t.Fatalf("expected browser-webcontent flagged as submitted-surface overlap, got %+v", rows)
	}
	if rows[0].PatchSufficiencyVerified {
		t.Fatal("no patch-sufficiency row yet -> must not read as verified")
	}
}

func TestOverlapWithoutSubmittedTokenIsNotFlagged(t *testing.T) {
	withSubmittedSurfaceRoot(t, "some-other-surface")
	OpenEscalation("browser-webcontent", "browser:WebContent", "", "")
	parkStale(t, "browser-webcontent")
	if rows := OpenEscalationSubmittedSurfaceOverlap("26A434"); len(rows) != 0 {
		t.Fatalf("a surface with no submitted token must not be flagged, got %+v", rows)
	}
}

func TestApplyOverlapLeavesUnverifiedOpenAndRetiresVerified(t *testing.T) {
	withSubmittedSurfaceRoot(t, "browser:WebContent")
	OpenEscalation("browser-webcontent", "browser:WebContent", "", "")
	parkStale(t, "browser-webcontent")

	// no patch-sufficiency row -> conservative: stays open, flagged needs-check
	sub, needs := ApplySubmittedSurfaceOverlap("26A434")
	if len(sub) != 0 || len(needs) != 1 {
		t.Fatalf("unverified overlap must stay open, got submitted=%v needs=%v", sub, needs)
	}

	// sufficient current-build row + ticket -> retires through the gate
	if _, err := RecordPatchSufficiency(PatchSufficiencyRecord{
		Lead: "browser-webcontent", TargetBuild: "26A434", Ticket: "OE9000000000027",
		Verdict: "sufficient", PatchPresent: true, IncompleteFixSwept: true,
	}); err != nil {
		t.Fatalf("record: %v", err)
	}
	sub, needs = ApplySubmittedSurfaceOverlap("26A434")
	if len(sub) != 1 || len(needs) != 0 {
		t.Fatalf("verified+ticketed overlap must retire, got submitted=%v needs=%v", sub, needs)
	}
}

func TestExactSentArtifactOverlapFlaggedRegardlessOfPark(t *testing.T) {
	withSubmittedSurfaceRoot(t) // no component token needed; the exact tier is sha-based
	OpenEscalation("browser-webcontent", "browser:WebContent", "", "")
	// fresh + not parked + not stale => the coarse component tier would NOT flag it
	sha := "36c3cde2521c26da0b5b10ae6d3772f4e719f07146fae36c205332906a752bb2"
	if !SetEscalationRetainedArtifact("browser-webcontent", sha) {
		t.Fatal("expected escalation artifact sha to attach")
	}
	if _, err := RecordSentArtifact(SentArtifactRecord{SHA256: sha, Ticket: "OE9000000000027"}); err != nil {
		t.Fatalf("record sent-artifact: %v", err)
	}
	rows := OpenEscalationSubmittedSurfaceOverlap("26A434")
	if len(rows) != 1 || !rows[0].ExactSentDup || rows[0].Ticket != "OE9000000000027" {
		t.Fatalf("exact artifact-sha match must flag as precise sent-dup with ticket regardless of park, got %+v", rows)
	}
}

func TestUnmatchedArtifactShaNotFlagged(t *testing.T) {
	withSubmittedSurfaceRoot(t)
	OpenEscalation("browser-webcontent", "browser:WebContent", "", "")
	if !SetEscalationRetainedArtifact("browser-webcontent", "aaaa000000000000000000000000000000000000000000000000000000000000") {
		t.Fatal("expected escalation artifact sha to attach")
	}
	// a different sent sha must not match
	_, _ = RecordSentArtifact(SentArtifactRecord{SHA256: "bbbb000000000000000000000000000000000000000000000000000000000000", Ticket: "OE999"})
	if rows := OpenEscalationSubmittedSurfaceOverlap("26A434"); len(rows) != 0 {
		t.Fatalf("a non-matching artifact sha must not flag, got %+v", rows)
	}
}
