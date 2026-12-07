package learning

import "testing"

// A bounded `appleworm-mem diff` that exceeds its -deadline and emits no artifact is a
// transient-infra blocker (retry-later), but the hunter kept typing it
// invalid-command, which routes it to harness-invalid-command-repair and defers
// the live CVE variant-diff lead. FeedbackInvalidCommandIsMistyped corrects that
// at the write point from the row's OWN typed fields.
func TestFeedbackInvalidCommandIsMistyped(t *testing.T) {
	cases := []struct {
		name string
		rec  FeedbackRecord
		want bool
	}{
		{
			// RED: the dominant recurring-error row. invalid-command but its own
			// next_action is retry-later and the subtype names a deadline.
			name: "diff-deadline-retry-later",
			rec:  FeedbackRecord{FailureClass: "invalid-command", FailureSubtype: "scoped-diff-deadline-no-artifact", NextAction: "retry-later"},
			want: true,
		},
		{
			// retry-later with no subtype at all is still the typed contradiction.
			name: "retry-later-empty-subtype",
			rec:  FeedbackRecord{FailureClass: "invalid-command", NextAction: "retry-later"},
			want: true,
		},
		{
			// Pre-existing rule: a known external-blocker subtype retypes even
			// when next_action is not retry-later.
			name: "external-blocker-subtype",
			rec:  FeedbackRecord{FailureClass: "invalid-command", FailureSubtype: "producer-absent", NextAction: "pivot"},
			want: true,
		},
		{
			// RED: the DOMINANT historical form the next_action-only gate missed.
			// A bounded diff hit its deadline but the writer chose modify. The typed
			// deadline subtype is authoritative: it is a timeout, not a repair.
			name: "deadline-subtype-modify",
			rec:  FeedbackRecord{FailureClass: "invalid-command", FailureSubtype: "scoped-diff-deadline-no-artifact", NextAction: "modify"},
			want: true,
		},
		{
			// RED: target-deadline is verifyVMRunFailure's timeout subtype; an
			// invalid-command row carrying it is self-contradictory regardless of
			// next_action.
			name: "target-deadline-modify",
			rec:  FeedbackRecord{FailureClass: "invalid-command", FailureSubtype: "target-deadline", NextAction: "modify"},
			want: true,
		},
		{
			// GREEN: an empty-subtype modify row is indistinguishable from a genuine
			// malformed command by typed fields and must stay invalid-command - the
			// producer must stamp the typed subtype, we never guess from prose.
			name: "deadline-prose-but-empty-subtype-stays",
			rec:  FeedbackRecord{FailureClass: "invalid-command", FailureSubtype: "", NextAction: "modify"},
			want: false,
		},
		{
			// GREEN (must stay invalid-command): a genuinely malformed command
			// whose remediation is repair sets next_action=modify.
			name: "genuine-malformed-modify",
			rec:  FeedbackRecord{FailureClass: "invalid-command", FailureSubtype: "script-contract", NextAction: "modify"},
			want: false,
		},
		{
			// Opposite edge: a non-invalid-command class is never touched, even
			// with next_action=retry-later.
			name: "already-transient",
			rec:  FeedbackRecord{FailureClass: "transient-infra", FailureSubtype: "tart-vm", NextAction: "retry-later"},
			want: false,
		},
		{
			// Terminal-negative outcome is a real verdict, not a transient hold:
			// never retype even if next_action=retry-later was also (inconsistently) set.
			name: "terminal-rejected-outcome",
			rec:  FeedbackRecord{FailureClass: "invalid-command", Outcome: "rejected", NextAction: "retry-later"},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FeedbackInvalidCommandIsMistyped(tc.rec); got != tc.want {
				t.Fatalf("FeedbackInvalidCommandIsMistyped(%s)=%v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

// End-to-end through RecordFeedback: a mistyped deadline diff observation must
// land as transient-infra so retry-later routing (not harness-repair / defer)
// takes over. The paired genuine-malformed row must still land as
// invalid-command so real command defects are not hidden.
func TestRecordFeedbackRetypesInvalidCommandDeadline(t *testing.T) {
	SetDataRoot(t.TempDir())

	mkObs := func(lead, nextAction string) FeedbackRecord {
		action, err := recordFeedbackForTest(t, FeedbackRecord{
			Kind:             "action",
			Lead:             lead,
			ActionType:       "diff",
			CheapFilter:      "staged n-1/n cache pair present",
			Oracle:           "appleworm-mem diff emits a changed-leaf leads json within deadline",
			ExpectedArtifact: "work/variant-diff/leads json",
			StopRule:         "diff emits a concrete changed leaf or the pair is re-queued with more headroom",
		})
		if err != nil {
			t.Fatalf("record action for %s: %v", lead, err)
		}
		return FeedbackRecord{
			Kind:         "observation",
			ID:           action.ID,
			Lead:         action.Lead,
			Outcome:      "invalid",
			OracleResult: "DEADLINE_EXCEEDED=1 after 1802s; changed leaf absent; TARGET_TRIGGER_SENT=0",
			Artifact:     "NONE",
			FailureClass: "invalid-command",
			NextAction:   nextAction,
			MemoryWrite:  "appleworm-mem apple-cves mark -status deferred",
		}
	}

	got, err := recordFeedbackForTest(t, mkObs("apple-cve-deadline-diff", "retry-later"))
	if err != nil {
		t.Fatalf("record deadline observation: %v", err)
	}
	if got.FailureClass != "transient-infra" {
		t.Fatalf("deadline+retry-later failure_class=%q, want transient-infra (retry-later, not harness-repair/defer)", got.FailureClass)
	}

	stay, err := recordFeedbackForTest(t, mkObs("apple-cve-bad-command", "modify"))
	if err != nil {
		t.Fatalf("record malformed observation: %v", err)
	}
	if stay.FailureClass != "invalid-command" {
		t.Fatalf("genuine malformed (next_action=modify) failure_class=%q, want invalid-command preserved", stay.FailureClass)
	}
}
