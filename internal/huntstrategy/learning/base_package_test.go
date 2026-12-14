package learning

import "testing"

func TestNormalizeBasePackage(t *testing.T) {
	cases := map[string]string{
		"":                           "",
		"  ":                         "",
		"submissions/1-x":            "submissions/1-x",
		"/some/abs/submissions/1-x/": "submissions/1-x",
		"1-x":                        "submissions/1-x",
		".":                          "",
	}
	for in, want := range cases {
		if got := NormalizeBasePackage(in); got != want {
			t.Errorf("NormalizeBasePackage(%q)=%q want %q", in, got, want)
		}
	}
}

func TestSetEscalationIdentityAndLinkPersistBasePackage(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot("data/learning") })
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{"k": {LeadKey: "k", Stage: StageArtifact, Status: StatusOpen}})
	})
	SetEscalationIdentity("k", AttemptResult{BasePackage: "/x/submissions/1-synthetic"})
	if got := ListEscalations("")[0].BasePackage; got != "submissions/1-synthetic" {
		t.Fatalf("observe-path identity must persist base_package, got %q", got)
	}
	if _, ok := SetEscalationBasePackage("k", ""); !ok {
		t.Fatal("clear failed")
	}
	if got := ListEscalations("")[0].BasePackage; got != "" {
		t.Fatalf("clear must remove link, got %q", got)
	}
	if _, ok := SetEscalationBasePackage("missing", "submissions/1-x"); ok {
		t.Fatal("unknown key must report not found")
	}
	if !StageAtOrAboveArtifact(StageFlag) || StageAtOrAboveArtifact(StagePrimitive) || StageAtOrAboveArtifact(StageBoundary) {
		t.Fatal("stage threshold wrong")
	}
}
