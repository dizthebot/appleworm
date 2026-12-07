package learning

import "testing"

// lab-base-absent must type the row as an external/pre-target blocker so
// pre_target_blocked is set from the structured subtype rather than inferred
// from note prose. Paired with its opposite edge: an unknown subtype must NOT
// be promoted, or every misspelling would silently become a blocked row.
func TestFeedbackExternalBlockerSubtypeLabBaseAbsent(t *testing.T) {
	if !feedbackExternalBlockerSubtype("lab-base-absent") {
		t.Fatal("lab-base-absent must be a typed external blocker subtype")
	}
	if !feedbackExternalBlockerSubtype("Lab-Base-Absent ") {
		t.Fatal("subtype matching must stay case/space insensitive like its siblings")
	}
	if !feedbackExternalBlockerSubtype("tart-vm") {
		t.Fatal("tart-vm must remain a typed external blocker subtype")
	}
	if feedbackExternalBlockerSubtype("lab-base-missing") {
		t.Fatal("unknown subtypes must not be promoted to external blockers")
	}
}
