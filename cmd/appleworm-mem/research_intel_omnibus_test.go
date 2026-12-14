package main

import "testing"

func TestOmnibusUncoveredMembers(t *testing.T) {
	cells := map[string]int{"Game Center": 2, "Maps": 0}
	f := func(l string) int { return cells[l] }
	got := researchIntelOmnibusUncoveredMembers("Game Center / Maps / NetFSFramework", f)
	if len(got) != 2 || got[0] != "Maps" || got[1] != "NetFSFramework" {
		t.Fatalf("got %v", got)
	}
	if r := researchIntelOmnibusUncoveredMembers("Game Center", f); r != nil {
		t.Fatalf("single component must pass: %v", r)
	}
	if r := researchIntelOmnibusUncoveredMembers("Game Center / Game Center", f); len(r) != 0 {
		t.Fatalf("covered members must pass: %v", r)
	}
	if !researchIntelOmnibusGatedStatus("deferred") || researchIntelOmnibusGatedStatus("researching") {
		t.Fatal("status gate")
	}
}
