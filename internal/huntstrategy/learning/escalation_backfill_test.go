package learning

import (
	"os"
	"testing"
)

func TestBackfillEscalationsFromFindings(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "fuzz:jp2", Strategy: "dimprod", Outcome: "crashed", Novel: true, FAR: "0x12340000", Evidence: writeCrashIPS(t)})

	// Simulate an old store where findings existed before the escalation queue.
	m := readEscalations()
	for k := range m {
		delete(m, k)
	}
	writeEscalations(m)

	if n := BackfillEscalationsFromFindings(); n != 1 {
		t.Fatalf("backfilled=%d want 1", n)
	}
	open := ListEscalations("open")
	if len(open) != 1 || open[0].Stage != StageArtifact || open[0].Surface != "fuzz:jp2" {
		t.Fatalf("bad backfilled escalation: %+v", open)
	}
}

func TestStaleWeakEscalationIsSkippedAndReconciled(t *testing.T) {
	SetDataRoot(t.TempDir())
	raw := `{"unix":1,"surface":"targetflag:commpage","strategy":"pc","kind":"flag","reward":8,"evidence":"/tmp/flag.ips","sig":"weak","note":"FLAG_CAPTURED=commpage-user: local direct evidence only"}`
	raw += "\n" + `{"unix":2,"surface":"fuzz:exr","strategy":"dimprod","kind":"crash","reward":5,"far":"0x12340000","sig":"crash"}`
	if err := os.WriteFile(FindingsFile(), []byte(raw+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	OpenEscalation("targetflag-commpage-pc", "targetflag:commpage", "0x41", "/tmp/flag.ips")
	OpenEscalation("fuzz-exr-dimprod", "fuzz:exr", "0x12340000", "")
	if got := StaleOpenEscalationCount(); got != 1 {
		t.Fatalf("stale open escalation count = %d, want 1", got)
	}
	next, ok := NextEscalation("test-worker", 60)
	if !ok || next.LeadKey != "fuzz-exr-dimprod" {
		t.Fatalf("NextEscalation must skip weak stale lead, got ok=%v lead=%+v", ok, next)
	}
	ReleaseLead("fuzz-exr-dimprod")
	if n := ReconcileEscalationsWithFindings(); n != 1 {
		t.Fatalf("reconciled=%d want 1", n)
	}
	if got := StaleOpenEscalationCount(); got != 0 {
		t.Fatalf("stale open escalation count after reconcile = %d, want 0", got)
	}
}

func TestStableFindingLeadBacksEscalationAfterEvidenceAdvances(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "apple-cve-cve-2026-28844-macos-26-4-systemmigration"
	oldEvidence := t.TempDir() + "/adi_killpath_boundary_26A5388g.txt"
	newEvidence := t.TempDir() + "/adi_killpath_boundary_replay_26A5388g.txt"
	if err := os.WriteFile(oldEvidence, []byte("DENIED_BASELINE=1\nGATE0_ARTIFACT=ROOT_SIDE_SYMLINK_DELETE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newEvidence, []byte("DOUBLE_VERIFY=1\nGATE0_ARTIFACT=ROOT_SIDE_SYMLINK_DELETE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	Observe(AttemptResult{
		Lead:     lead,
		Surface:  "variant-map",
		Strategy: "adi-killpath-symlink",
		Outcome:  "leaked",
		Novel:    true,
		Evidence: oldEvidence,
	})
	AdvanceEscalation(lead, newEvidence)

	if got := StaleOpenEscalationCount(); got != 0 {
		t.Fatalf("stable lead-backed escalation wrongly counted stale after evidence advanced: got %d want 0", got)
	}
	if n := ReconcileEscalationsWithFindings(); n != 0 {
		t.Fatalf("stable lead-backed escalation wrongly walled after evidence advanced: walled %d want 0", n)
	}
}

// TestConfirmedFindingEscalationNotWrongfullyWalled locks the mislabel fix: an escalation opened
// under a distinct -lead name (e.g. a CVE-variant) whose key differs from the finding's
// Surface-Strategy key must still be recognized as backed by the confirmed finding via FAR/evidence
// — never counted stale, never auto-quarantined — and RepairWrongfulWalls must re-open only rows
// that were wrongly auto-quarantined (not orphans, submitted rows, or real hard_walls).
func TestConfirmedFindingEscalationNotWrongfullyWalled(t *testing.T) {
	SetDataRoot(t.TempDir())
	ips := writeCrashIPS(t)
	// Confirmed leak finding, keyed by findingLeadKey = "iohidfamily-raw-iokit-clamp-bypass".
	Observe(AttemptResult{Surface: "IOHIDFamily", Strategy: "raw-iokit-clamp-bypass", Outcome: "leaked", Novel: true, FAR: "0x114b94110", Evidence: ips})
	if len(ConfirmedFindings()) == 0 {
		t.Fatal("setup: expected a confirmed finding")
	}
	// Escalation for the SAME finding under a distinct CVE-variant -lead: lead key differs, but
	// FAR/evidence are shared, so it IS backed by the confirmed finding.
	OpenEscalation("apple-cve-2026-28943-macos-14-8-7-iohidfamily", "IOHIDFamily", "0x114b94110", ips)

	if got := StaleOpenEscalationCount(); got != 0 {
		t.Fatalf("FAR-backed escalation wrongly counted stale: got %d want 0", got)
	}
	if n := ReconcileEscalationsWithFindings(); n != 0 {
		t.Fatalf("reconcile wrongly walled a FAR-backed escalation: walled %d want 0", n)
	}
	if e := readEscalations()["apple-cve-2026-28943-macos-14-8-7-iohidfamily"]; e.Status != StatusOpen {
		t.Fatalf("confirmed finding's escalation must stay open, got status %q", e.Status)
	}

	// Repair pass: FAR-backed auto-quarantined ghost and hardware/state-only false walls
	// re-open; orphan, submitted, and semantic hard_wall rows stay walled.
	m := readEscalations()
	m["ghost"] = Escalation{LeadKey: "iohid-alt-lead", Surface: "IOHIDFamily", Stage: StageArtifact, Status: StatusWalled, WallReason: autoQuarantineReason, NextMutation: autoQuarantineReason, FAR: "0x114b94110"}
	m["orphan"] = Escalation{LeadKey: "no-such-finding", Surface: "nowhere", Stage: StageArtifact, Status: StatusWalled, WallReason: autoQuarantineReason, FAR: "0xdeadbeef"}
	m["shipped"] = Escalation{LeadKey: "submissions/999-iohid", Surface: "IOHIDFamily", Stage: StageArtifact, Status: StatusWalled, WallReason: autoQuarantineReason, FAR: "0x114b94110"}
	m["hardwall"] = Escalation{LeadKey: "iohid-real-wall", Surface: "IOHIDFamily", Stage: StageArtifact, Status: StatusWalled, WallReason: "hard_wall: root-caused NEG", FAR: "0x114b94110"}
	m["open-stale-hint"] = Escalation{LeadKey: "iohid-open-stale-hint", Surface: "IOHIDFamily", Stage: StageArtifact, Status: StatusOpen, NextMutation: autoQuarantineReason, FAR: "0x114b94110"}
	m["hardware"] = Escalation{LeadKey: "rapportd-rti-unconditional-accept", Surface: "rapportd RTI", Stage: StagePrimitive, Status: StatusWalled, WallReason: "hard_wall:software-only RTI endpoint synthesis; flag=not_applicable; failed=software-substitute-to-distinct-consumer; alternate=Simulator/CoreDevice/lockdown-Handoff-replay/local-endpoint-shaping; root_cause=live paired Universal Control/iPhone-Mirroring session must mint per-session endpoint and M2 lacks producer plus no paired device/session"}
	writeEscalations(m)

	if got := RepairWrongfulWalls(); got != 3 {
		t.Fatalf("RepairWrongfulWalls should re-open the FAR-backed ghost, clear the stale open hint, and repair the hardware false wall: got %d want 3", got)
	}
	after := readEscalations()
	if after["ghost"].Status != StatusOpen || after["ghost"].NextMutation != "" {
		t.Fatalf("FAR-backed auto-quarantined row must be re-opened with stale quarantine hint cleared, got %+v", after["ghost"])
	}
	if after["open-stale-hint"].NextMutation != "" {
		t.Fatalf("already-open backed row must clear stale quarantine hint, got %+v", after["open-stale-hint"])
	}
	if after["hardware"].Status != StatusOpen || after["hardware"].WallReason != "" || after["hardware"].AttemptsSinceProgress <= staleAttemptThreshold {
		t.Fatalf("hardware/state false wall must be re-opened and cooled, got %+v", after["hardware"])
	}
	if after["orphan"].Status != StatusWalled || after["shipped"].Status != StatusWalled || after["hardwall"].Status != StatusWalled {
		t.Fatalf("orphan/submitted/hard_wall must stay walled: orphan=%q shipped=%q hardwall=%q", after["orphan"].Status, after["shipped"].Status, after["hardwall"].Status)
	}
}
