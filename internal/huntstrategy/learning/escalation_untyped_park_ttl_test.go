package learning

import (
	"testing"
	"time"
)

func untypedParkRow(key string, asp int, lastAttempt int64) Escalation {
	return Escalation{LeadKey: key, Status: StatusOpen, Stage: StageArtifact, Surface: "QL", Evidence: "e",
		PreTargetBlocked: true, PreTargetBlockedSet: true, AttemptsSinceProgress: asp, LastAttemptUnix: lastAttempt}
}

func TestUntypedPreTargetParkBlocksOnlyInsideWindow(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	writeEscalations(map[string]Escalation{
		"inside": untypedParkRow("inside", 1, now-3600),
		"past":   untypedParkRow("past", 1, now-untypedParkFloorSec-60),
		"capped": untypedParkRow("capped", 500, now-untypedParkCapSec-60),
		"grown":  untypedParkRow("grown", 500, now-untypedParkFloorSec-60),
	})
	if reason, overridable, blocked := EscalationLeaseBlock("inside", "w1", now); !blocked || overridable || reason != "escalation-pre-target-prerequisite-blocked" {
		t.Fatalf("untyped park inside window must hard-block, got %q %v %v", reason, overridable, blocked)
	}
	if reason, _, blocked := EscalationLeaseBlock("past", "w1", now); blocked {
		t.Fatalf("untyped park past window must be leasable for a retest, got %q", reason)
	}
	if reason, _, blocked := EscalationLeaseBlock("capped", "w1", now); blocked {
		t.Fatalf("untyped park past the cap must be leasable even at huge asp, got %q", reason)
	}
	if _, _, blocked := EscalationLeaseBlock("grown", "w1", now); !blocked {
		t.Fatal("high attempts_since_progress must grow the window past the floor")
	}
	if _, ok := EscalationHardLeaseBlocks(now)["inside"]; !ok {
		t.Fatal("hard-block index must carry the in-window park")
	}
	if _, ok := EscalationHardLeaseBlocks(now)["past"]; ok {
		t.Fatal("hard-block index must drop the expired park")
	}
}

func TestTypedPreTargetParkBlocksRegardlessOfAge(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	e := untypedParkRow("typed", 1, now-365*86400)
	e.ResourceBlockerSubtype = "gui-session"
	writeEscalations(map[string]Escalation{"typed": e})
	if _, overridable, blocked := EscalationLeaseBlock("typed", "w1", now); !blocked || overridable {
		t.Fatalf("typed park must block at any age, got overridable=%v blocked=%v", overridable, blocked)
	}
	if !preTargetParkActive(e, now) {
		t.Fatal("typed park must be active at any age")
	}
}

func TestPreTargetCoolingDownAgreesWithLeaseGate(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	for name, e := range map[string]Escalation{
		"inside": untypedParkRow("inside", 3, now-60),
		"past":   untypedParkRow("past", 3, now-untypedParkCapSec-60),
		"typed": func() Escalation {
			x := untypedParkRow("typed", 3, now-untypedParkCapSec-60)
			x.ResourceBlockerSubtype = "gui-session"
			return x
		}(),
	} {
		writeEscalations(map[string]Escalation{name: e})
		_, _, blocked := EscalationLeaseBlock(name, "w1", now)
		if got := EscalationPreTargetPrerequisiteCoolingDown(e, now); got != blocked {
			t.Fatalf("%s: cooling-down=%v disagrees with lease gate blocked=%v", name, got, blocked)
		}
	}
}
