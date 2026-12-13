package learning

import "testing"

// The ladder stage must never claim more than the evidence proves. Live 2026-12-13 every pc/rce row
// was unproven: CaptureEscalation staged by substring-matching the capture NOTE ("rce" also matches
// "source"/"resource"/"force"), and each artifact-backed crash/leak conversion climbed one rung
// (the icns extension-theft OOB read went control -> flag -> pc on two leak conversions).

func TestFlagCaptureNoteProseDoesNotStageRCE(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("lead-src", "targetflag:commpage", "0x41", "/tmp/c.ips")
	CaptureEscalation("lead-src", "/tmp/flag.ips", "FLAG_CAPTURED=commpage-user; harness built from source, resource fork used")
	open := ListEscalations("open")
	if len(open) != 1 || open[0].Stage != StageFlag {
		t.Fatalf("a flag capture proves the flag rung only; note prose must not stage or close it: open=%+v captured=%+v", open, ListEscalations("captured"))
	}
}

func TestArtifactConversionCannotStageAboveControl(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenEscalation("lead-leak", "sideeffect:tcc", "0x0", "/tmp/a.ips")
	AdvanceEscalationWithArtifact("lead-leak", "/tmp/o1.txt") // artifact -> control
	for i := 0; i < 3; i++ {
		AdvanceEscalationWithArtifact("lead-leak", "/tmp/o2.txt")
	}
	open := ListEscalations("open")
	if len(open) != 1 || open[0].Stage != StageControl {
		t.Fatalf("a crash/leak conversion that is not a flag capture proves at most control: %+v", open)
	}
	if open[0].AttemptsSinceProgress != 0 {
		t.Fatalf("an artifact-backed conversion is still progress; the counter must reset")
	}
}

func TestArtifactConversionStillClimbsToControl(t *testing.T) {
	SetDataRoot(t.TempDir())
	OpenPrimitiveEscalation("lead-prim", "surface", "/tmp/p.txt", "note")
	AdvanceEscalationWithArtifact("lead-prim", "/tmp/a.ips")
	if s := ListEscalations("open")[0].Stage; s != StageArtifact {
		t.Fatalf("primitive + artifact conversion lands on artifact, got %s", s)
	}
	AdvanceEscalationWithArtifact("lead-prim", "/tmp/b.ips")
	if s := ListEscalations("open")[0].Stage; s != StageControl {
		t.Fatalf("second artifact conversion climbs to control, got %s", s)
	}
}

func TestClampUnprovenCeilingStagesLowersOnlyOpenRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	withEscalationLock(func() {
		m := readEscalations()
		m["open-pc"] = Escalation{LeadKey: "open-pc", Stage: StagePC, Status: StatusOpen}
		m["open-rce"] = Escalation{LeadKey: "open-rce", Stage: StageRCE, Status: StatusOpen}
		m["walled-pc"] = Escalation{LeadKey: "walled-pc", Stage: StagePC, Status: StatusWalled}
		m["open-control"] = Escalation{LeadKey: "open-control", Stage: StageControl, Status: StatusOpen}
		writeEscalations(m)
	})
	if n := ClampUnprovenCeilingStages(); n != 2 {
		t.Fatalf("clamped %d rows, want 2 (open pc + open rce)", n)
	}
	got := map[string]Stage{}
	for _, e := range append(ListEscalations("open"), ListEscalations("walled")...) {
		got[e.LeadKey] = e.Stage
	}
	want := map[string]Stage{"open-pc": StageFlag, "open-rce": StageFlag, "walled-pc": StagePC, "open-control": StageControl}
	for k, w := range want {
		if got[k] != w {
			t.Fatalf("%s stage=%s want %s", k, got[k], w)
		}
	}
	if n := ClampUnprovenCeilingStages(); n != 0 {
		t.Fatalf("second run clamped %d; must be idempotent", n)
	}
}
