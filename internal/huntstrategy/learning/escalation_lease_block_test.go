package learning

import (
	"strings"
	"testing"
	"time"
)

func TestEscalationLeaseBlockStaleCooldown(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	writeEscalations(map[string]Escalation{
		"stuck": {LeadKey: "stuck", Status: StatusOpen, Stage: StagePrimitive, Surface: "QL", Evidence: "e",
			AttemptsSinceProgress: 134, LastAttemptUnix: now - 3600},
		"fresh": {LeadKey: "fresh", Status: StatusOpen, Stage: StagePrimitive, Surface: "QL", Evidence: "e",
			AttemptsSinceProgress: 2, LastAttemptUnix: now - 60},
		"cooled": {LeadKey: "cooled", Status: StatusOpen, Stage: StagePrimitive, Surface: "QL", Evidence: "e",
			AttemptsSinceProgress: 134, LastAttemptUnix: now - 4*86400},
		"parked": {LeadKey: "parked", Status: StatusOpen, Stage: StagePrimitive, Surface: "QL", Evidence: "e",
			ResourceBlockerSubtype: "gui-session"},
		"walled": {LeadKey: "walled", Status: StatusWalled, AttemptsSinceProgress: 500, LastAttemptUnix: now},
	})
	reason, overridable, blocked := EscalationLeaseBlock("stuck", "w1", now)
	if !blocked || !overridable || !strings.HasPrefix(reason, "escalation-stale-cooldown") {
		t.Fatalf("stuck lead inside cooldown must be blocked+overridable, got %q %v %v", reason, overridable, blocked)
	}
	if _, _, blocked := EscalationLeaseBlock("yield:stuck", "w1", now); !blocked {
		t.Fatal("yield: alias of a cooling lead must also be blocked")
	}
	if _, overridable, blocked := EscalationLeaseBlock("parked", "w1", now); !blocked || overridable {
		t.Fatal("resource-blocked lead must be blocked and not overridable by a method claim")
	}
	// Opposite edges: fresh lead, elapsed cooldown, terminal row, unknown key all stay claimable.
	for _, k := range []string{"fresh", "cooled", "walled", "brand-new-breadth-lead"} {
		if reason, _, blocked := EscalationLeaseBlock(k, "w1", now); blocked {
			t.Fatalf("%s must remain leasable, got %q", k, reason)
		}
	}
	// The worker escalate-next already granted the lease to is never blocked mid-cycle.
	writeLeases(map[string]leaseRec{"stuck": {Worker: "w1", Unix: now, TTL: 1800}})
	if _, _, blocked := EscalationLeaseBlock("stuck", "w1", now); blocked {
		t.Fatal("current lease holder must not be blocked from re-claiming")
	}
	if _, _, blocked := EscalationLeaseBlock("stuck", "w2", now); !blocked {
		t.Fatal("a different worker must still be blocked")
	}
}

func TestEscalationHardLeaseBlocksIndexesOnlyNonOverridable(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	writeEscalations(map[string]Escalation{
		"parked": {LeadKey: "yield:parked", Status: StatusOpen, Stage: StagePrimitive, Surface: "QL", Evidence: "e",
			ResourceBlockerSubtype: "gui-session"},
		"tool": {LeadKey: "tool", Status: StatusOpen, Stage: StagePrimitive, Surface: "QL", Evidence: "e",
			ToolContractBrokenUnix: now - 10},
		"stuck": {LeadKey: "stuck", Status: StatusOpen, Stage: StagePrimitive, Surface: "QL", Evidence: "e",
			AttemptsSinceProgress: 134, LastAttemptUnix: now - 3600},
		"walled": {LeadKey: "walledpark", Status: StatusWalled, ResourceBlockerSubtype: "gui-session"},
		// Two open rows sharing one key: the hard block must win regardless of map order.
		"dupsoft": {LeadKey: "dup", Status: StatusOpen, Stage: StagePrimitive, Surface: "QL", Evidence: "e",
			AttemptsSinceProgress: 134, LastAttemptUnix: now - 3600},
		"duphard": {LeadKey: "dup", Status: StatusOpen, Stage: StagePrimitive, Surface: "QL", Evidence: "e",
			ResourceBlockerSubtype: "hardware-absent"},
	})
	hard := EscalationHardLeaseBlocks(now)
	for _, k := range []string{"parked", "tool", "dup"} {
		if _, ok := hard[k]; !ok {
			t.Fatalf("%s must be indexed as a hard lease block; got %v", k, hard)
		}
	}
	for _, k := range []string{"stuck", "walledpark", "brand-new"} {
		if r, ok := hard[k]; ok {
			t.Fatalf("%s must not be a hard block (overridable or terminal), got %q", k, r)
		}
	}
	for i := 0; i < 20; i++ {
		reason, overridable, blocked := EscalationLeaseBlock("dup", "w1", now)
		if !blocked || overridable || !strings.HasPrefix(reason, "escalation-resource-blocker") {
			t.Fatalf("dup key must deterministically return the hard block, got %q %v %v", reason, overridable, blocked)
		}
	}
}
