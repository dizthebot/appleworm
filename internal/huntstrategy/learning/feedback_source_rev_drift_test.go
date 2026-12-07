package learning

import (
	"os/exec"
	"strings"
	"testing"
)

// gitRevsForDriftTest returns two real commits from this checkout where older is
// an ancestor of newer. Skips when git history is unavailable, so the test never
// asserts against a fabricated history.
func gitRevsForDriftTest(t *testing.T) (older, newer string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	head, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		t.Skip("no git HEAD in this checkout")
	}
	parent, err := exec.Command("git", "rev-parse", "HEAD~1").Output()
	if err != nil {
		t.Skip("no parent commit in this checkout")
	}
	return strings.TrimSpace(string(parent)), strings.TrimSpace(string(head))
}

func driftAction(t *testing.T, lead, provenance string) FeedbackRecord {
	t.Helper()
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        lead,
		ActionType:  "verify",
		CheapFilter: "corpus row exists",
		Oracle:      "appleworm-mem triage",
		Provenance:  provenance,
	})
	if err != nil {
		t.Fatalf("record action: %v", err)
	}
	return action
}

// TestFeedbackObservationRejectsAncestorSourceRevDriftAsInvalidCommand is the
// exact failure: a cycle threw away a real finding audit because the overseer
// committed while it ran, so the recorded source_rev no longer equalled HEAD.
func TestFeedbackObservationRejectsAncestorSourceRevDriftAsInvalidCommand(t *testing.T) {
	older, newer := gitRevsForDriftTest(t)
	SetDataRoot(t.TempDir())
	lead := "drift-ancestor"
	provenance := "source_rev=" + older + ";actual_source_rev=" + newer + ";target_build=26A5425a"
	action := driftAction(t, lead, provenance)

	_, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           action.ID,
		Lead:         lead,
		Outcome:      "invalid",
		OracleResult: "feedback action source_rev mismatched git rev-parse HEAD",
		Artifact:     "NONE",
		FailureClass: "invalid-command",
		NextAction:   "modify",
		MemoryWrite:  "appleworm-mem observe -lead " + lead + " -outcome hold -note 'rev drift'",
		Provenance:   provenance,
	})
	if err == nil {
		t.Fatalf("expected ancestor source_rev drift to be rejected as invalid-command")
	}
	if !strings.Contains(err.Error(), "expected pass drift") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestFeedbackObservationAllowsStaleEvidenceOnSourceRevDrift is the opposite
// edge: the escape hatch must stay open when the evidence paths really did
// change between the two revs.
func TestFeedbackObservationAllowsStaleEvidenceOnSourceRevDrift(t *testing.T) {
	older, newer := gitRevsForDriftTest(t)
	SetDataRoot(t.TempDir())
	lead := "drift-stale-allowed"
	provenance := "source_rev=" + older + ";actual_source_rev=" + newer + ";target_build=26A5425a"
	action := driftAction(t, lead, provenance)

	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           action.ID,
		Lead:         lead,
		Outcome:      "hold",
		OracleResult: "evidence-bearing path changed between the two revs; replay required",
		Artifact:     "NONE",
		FailureClass: "stale-evidence",
		NextAction:   "retry-later",
		MemoryWrite:  "appleworm-mem observe -lead " + lead + " -outcome hold -note 'replay on current rev'",
		Provenance:   provenance,
	}); err != nil {
		t.Fatalf("stale-evidence drift observation must still record: %v", err)
	}
}

// TestFeedbackObservationAllowsGenuineInvalidCommandWithoutDrift is the
// must-still-fire edge: a real setup failure keeps its invalid-command class
// when no structured drift pair is present.
func TestFeedbackObservationAllowsGenuineInvalidCommandWithoutDrift(t *testing.T) {
	_, newer := gitRevsForDriftTest(t)
	SetDataRoot(t.TempDir())
	lead := "genuine-invalid-command"
	provenance := "source_rev=" + newer + ";target_build=26A5425a"
	action := driftAction(t, lead, provenance)

	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           action.ID,
		Lead:         lead,
		Outcome:      "invalid",
		OracleResult: "harness failed to compile: missing SDK header",
		Artifact:     "NONE",
		FailureClass: "invalid-command",
		NextAction:   "modify",
		MemoryWrite:  "appleworm-mem observe -lead " + lead + " -outcome hold -note 'repair harness'",
		Provenance:   provenance,
	}); err != nil {
		t.Fatalf("genuine invalid-command must still record: %v", err)
	}
}

// TestFeedbackObservationAllowsInvalidCommandOnUnknownRevPair is the fail-open
// edge: an undecidable history (foreign or fabricated revs) is not evidence, so
// the gate must not block the row.
func TestFeedbackObservationAllowsInvalidCommandOnUnknownRevPair(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "drift-unknown-revs"
	provenance := "source_rev=" + strings.Repeat("a", 40) + ";actual_source_rev=" + strings.Repeat("b", 40)
	action := driftAction(t, lead, provenance)

	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           action.ID,
		Lead:         lead,
		Outcome:      "invalid",
		OracleResult: "revisions are not in this checkout",
		Artifact:     "NONE",
		FailureClass: "invalid-command",
		NextAction:   "modify",
		MemoryWrite:  "appleworm-mem observe -lead " + lead + " -outcome hold -note 'unknown revs'",
		Provenance:   provenance,
	}); err != nil {
		t.Fatalf("undecidable rev pair must fail open: %v", err)
	}
}

// TestFeedbackSourceRevAncestryRejectsReversedDrift proves direction matters: a
// recorded rev NEWER than the observed rev is a genuinely different checkout and
// stays reportable as invalid-command.
func TestFeedbackSourceRevAncestryRejectsReversedDrift(t *testing.T) {
	older, newer := gitRevsForDriftTest(t)
	if ancestor, decided := feedbackSourceRevAncestry(newer, older); !decided || ancestor {
		t.Fatalf("reversed pair: ancestor=%v decided=%v, want ancestor=false decided=true", ancestor, decided)
	}
	if ancestor, decided := feedbackSourceRevAncestry(older, newer); !decided || !ancestor {
		t.Fatalf("forward pair: ancestor=%v decided=%v, want ancestor=true decided=true", ancestor, decided)
	}
	if _, decided := feedbackSourceRevAncestry("abc123", newer); decided {
		t.Fatalf("short prefix must be undecidable")
	}
}
