package learning

import "testing"

func TestCloseEscalationAddendumPersistsAndRejectsUnknownLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{"k": {LeadKey: "k", Stage: StageArtifact, Status: StatusOpen, LastProgressUnix: 100}})
	})
	got, err := CloseEscalationAddendum(" k ", 1234)
	if err != nil {
		t.Fatalf("close failed: %v", err)
	}
	if got.AddendumClosedUnix != 1234 {
		t.Fatalf("returned row must carry the closure, got %d", got.AddendumClosedUnix)
	}
	if rows := ListEscalations(""); len(rows) != 1 || rows[0].AddendumClosedUnix != 1234 || rows[0].LastProgressUnix != 100 {
		t.Fatalf("closure not persisted (or progress disturbed): %+v", rows)
	}
	if _, err := CloseEscalationAddendum("missing", 1); err == nil {
		t.Fatal("unknown lead must return an error")
	}
	if _, err := CloseEscalationAddendum("", 1); err == nil {
		t.Fatal("empty lead must return an error")
	}
}
