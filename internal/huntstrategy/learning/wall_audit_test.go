package learning

import (
	"strings"
	"testing"
)

func TestAuditWalledEscalationsReopensServicedAdministrativePark(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "apple-cve-cve-2026-64749-macos-26-6-kernel"
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			lead: {
				LeadKey:    lead,
				Surface:    "variant-diff",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: autoBacklogDeferReason,
			},
		})
	})
	RecordOutcome(AttemptResult{Lead: lead, Surface: "variant-diff", Strategy: "semantic-diff", Outcome: "hold"})

	dry := AuditWalledEscalations(WallAuditOptions{})
	if len(dry.Entries) != 1 || dry.Entries[0].Decision != WallAuditReopenNow || dry.Entries[0].Category != "admin-park-serviced" {
		t.Fatalf("bad dry-run entry: %+v", dry.Entries)
	}
	if dry.Applied != 0 {
		t.Fatalf("dry-run applied rows: %+v", dry)
	}

	applied := AuditWalledEscalations(WallAuditOptions{Apply: true})
	if applied.Applied != 1 {
		t.Fatalf("applied=%d want 1: %+v", applied.Applied, applied.Entries)
	}
	row := ListEscalations("open")[0]
	if row.LeadKey != lead || row.WallReason != "" || row.NextMutation == "" {
		t.Fatalf("row not reopened with mutation: %+v", row)
	}
}

func TestAuditWalledEscalationsReopensWeakHardWallAndParksResourceWall(t *testing.T) {
	SetDataRoot(t.TempDir())
	hardwareWall := "hard_wall:software-only RTI endpoint synthesis; flag=not_applicable; failed=software-substitute-to-distinct-consumer-Gate0-artifact; alternate=Simulator/CoreDevice/lockdown-Handoff-replay/pure-XPC-replay/local-endpoint-shaping; root_cause=live paired Universal Control/iPhone-Mirroring session must mint per-session endpoint and M2 lacks producer plus no paired device/session"
	preTargetWall := "hard_wall:primitive=verify-vm;flag=not_applicable;failed=PRE_TARGET tart-vm: a healthy Tart VM for the target macOS build is not available;alternate=use host-native verification or repair the Tart base image and reopen;root_cause=tart-vm requires a working Tart VM base for the exact target build"
	hostPolicyWall := "hard_wall:primitive=managed GUI admission;flag=not_applicable;failed=PRE_TARGET host-policy: operator-managed host policy denied the GUI lane before target trigger;alternate=wait for policy delta and re-run admission preflight;root_cause=host-policy blocks the runner before any Apple target receives input"
	companionWall := "hard_wall:primitive=owned peer admission;flag=not_applicable;failed=PRE_TARGET companion-absent: no owned iPhone/iPad companion was available before target trigger;alternate=attach owned companion and re-run admission preflight;root_cause=companion-absent blocks delivery before any Apple target receives input"
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			"weak": {
				LeadKey:    "weak",
				Surface:    "variant-diff",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: "hard_wall: ran once, probably patched",
			},
			"resource": {
				LeadKey:    "resource",
				Surface:    "rapportd RTI",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: hardwareWall,
			},
			"pretarget": {
				LeadKey:    "pretarget",
				Surface:    "verify-vm",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: preTargetWall,
			},
			"pretarget-policy": {
				LeadKey:    "pretarget-policy",
				Surface:    "managed host policy",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: hostPolicyWall,
			},
			"pretarget-companion": {
				LeadKey:    "pretarget-companion",
				Surface:    "owned companion admission",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				WallReason: companionWall,
			},
		})
	})

	applied := AuditWalledEscalations(WallAuditOptions{Apply: true})
	if applied.Applied != 5 {
		t.Fatalf("applied=%d want 5: %+v", applied.Applied, applied.Entries)
	}
	entries := map[string]WallAuditEntry{}
	for _, entry := range applied.Entries {
		entries[entry.LeadKey] = entry
	}
	rows := map[string]Escalation{}
	for _, row := range ListEscalations("open") {
		rows[row.LeadKey] = row
	}
	if rows["weak"].Status != StatusOpen || rows["weak"].AttemptsSinceProgress != 0 || rows["weak"].PreTargetBlocked {
		t.Fatalf("weak hard wall not reopened for direct reverify: %+v", rows["weak"])
	}
	if rows["resource"].Status != StatusOpen || rows["resource"].AttemptsSinceProgress <= staleAttemptThreshold || !rows["resource"].PreTargetBlockedSet || !rows["resource"].PreTargetBlocked {
		t.Fatalf("resource wall not reopened as parked pre-target blocker: %+v", rows["resource"])
	}
	if rows["pretarget"].Status != StatusOpen || rows["pretarget"].AttemptsSinceProgress <= staleAttemptThreshold || !rows["pretarget"].PreTargetBlockedSet || !rows["pretarget"].PreTargetBlocked {
		t.Fatalf("typed pre-target wall not reopened as parked pre-target blocker: %+v", rows["pretarget"])
	}
	if rows["pretarget-policy"].Status != StatusOpen || rows["pretarget-policy"].AttemptsSinceProgress <= staleAttemptThreshold || !rows["pretarget-policy"].PreTargetBlockedSet || !rows["pretarget-policy"].PreTargetBlocked {
		t.Fatalf("host-policy pre-target wall not reopened as parked pre-target blocker: %+v", rows["pretarget-policy"])
	}
	if entries["pretarget-policy"].Decision != WallAuditRequeueResource || entries["pretarget-policy"].Category != "resource-blocker:host-policy" || !strings.Contains(rows["pretarget-policy"].NextMutation, "failure_subtype=host-policy") {
		t.Fatalf("host-policy wall not categorized with typed resource recheck: entry=%+v row=%+v", entries["pretarget-policy"], rows["pretarget-policy"])
	}
	if rows["pretarget-companion"].Status != StatusOpen || rows["pretarget-companion"].AttemptsSinceProgress <= staleAttemptThreshold || !rows["pretarget-companion"].PreTargetBlockedSet || !rows["pretarget-companion"].PreTargetBlocked {
		t.Fatalf("companion-absent pre-target wall not reopened as parked pre-target blocker: %+v", rows["pretarget-companion"])
	}
	if entries["pretarget-companion"].Decision != WallAuditRequeueResource || entries["pretarget-companion"].Category != "resource-blocker:companion-absent" || !strings.Contains(rows["pretarget-companion"].NextMutation, "failure_subtype=companion-absent") {
		t.Fatalf("companion-absent wall not categorized with typed resource recheck: entry=%+v row=%+v", entries["pretarget-companion"], rows["pretarget-companion"])
	}
}

func TestAuditWalledEscalationsKeepsRealHardWallAndSubmittedRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	real := "hard_wall:primitive=OOB read; flag=commpage-user; failed=no controlled store reached; alternate=tried two-channel grooming; root_cause=load faults before any attacker-controlled store"
	withEscalationLock(func() {
		writeEscalations(map[string]Escalation{
			"real": {
				LeadKey:    "real",
				Surface:    "ImageIO",
				Stage:      StagePrimitive,
				Status:     StatusWalled,
				Evidence:   "work/leads/real/evidence/wall.txt",
				WallReason: real,
			},
			"submissions/pkg": {
				LeadKey:    "submissions/pkg",
				Surface:    "submissions/pkg",
				Stage:      StageArtifact,
				Status:     StatusWalled,
				WallReason: autoQuarantineReason,
			},
		})
	})

	applied := AuditWalledEscalations(WallAuditOptions{Apply: true})
	if applied.Applied != 0 {
		t.Fatalf("applied=%d want 0: %+v", applied.Applied, applied.Entries)
	}
	if len(ListEscalations("open")) != 0 {
		t.Fatalf("terminal rows should remain walled: %+v", ListEscalations("open"))
	}
}
