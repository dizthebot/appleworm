package learning

import "testing"

// Historical feedback replay (escalate-reconcile) must not undo a capability-proven re-probe with an absence
// row recorded before it; only an absence observed after the re-probe (a real retest) may re-park the lead.
func TestHistoricalReplayHonorsResourceReprobe(t *testing.T) {
	const reprobe = int64(2_000_000_000)
	admitted := Escalation{LeadKey: "mdnsresponder", Status: StatusOpen, OpenedUnix: reprobe - 60*86400,
		LastAttemptUnix: reprobe - 10*86400, PreTargetBlocked: false, PreTargetBlockedSet: true, ResourceReprobeUnix: reprobe}
	absence := func(unix int64) FeedbackRecord {
		return FeedbackRecord{Kind: "observation", Lead: "mdnsresponder", FailureClass: "transient-infra", FailureSubtype: "producer-absent", NextAction: "retry-later", Unix: unix}
	}
	for _, tc := range []struct {
		name       string
		rec        FeedbackRecord
		historical bool
		wantParked bool
	}{
		{"older absence row is superseded", absence(reprobe - 10*86400), true, false},
		{"same-second absence row is superseded", absence(reprobe), true, false},
		{"undated absence row is superseded", absence(0), true, false},
		{"absence after the re-probe re-parks", absence(reprobe + 60), true, true},
		{"live (non-replay) absence re-parks", absence(reprobe - 10*86400), false, true},
	} {
		m := map[string]Escalation{"mdnsresponder": admitted}
		applyFeedbackEscalationResourceStateLocked(m, tc.rec, tc.historical)
		if got := m["mdnsresponder"].PreTargetBlocked; got != tc.wantParked {
			t.Fatalf("%s: parked=%v want %v (%+v)", tc.name, got, tc.wantParked, m["mdnsresponder"])
		}
	}
	// Never re-probed: historical replay keeps its existing semantics (row newer than opening re-parks).
	fresh := admitted
	fresh.ResourceReprobeUnix = 0
	m := map[string]Escalation{"mdnsresponder": fresh}
	applyFeedbackEscalationResourceStateLocked(m, absence(reprobe-10*86400), true)
	if !m["mdnsresponder"].PreTargetBlocked {
		t.Fatalf("never-re-probed lead must still be parked by a replayed absence row newer than its opening")
	}
}
