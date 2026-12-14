package learning

import (
	"strings"
	"testing"
)

// writeCrashIPS encodes a store fault (WnR=1), so a crash artifact proves arbitrary-write
// (ips.Report.MaxProvableRung). The actuator must stamp exactly that, never more.
func TestBackfillEscalationGrantRungsStampsCrashProvenRung(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Outcome: "crashed", Novel: true, FAR: "0x171dd8000", Evidence: writeCrashIPS(t)})
	open := ListEscalations("open")
	if len(open) != 1 || strings.TrimSpace(open[0].GrantRung) != "" {
		t.Fatalf("precondition: want 1 open row with empty grant_rung, got %+v", open)
	}

	rep := BackfillEscalationGrantRungs(false)
	if rep.Filled != 1 {
		t.Fatalf("Filled=%d want 1 (a store-fault crash proves a rung)", rep.Filled)
	}
	if got := ListEscalations("open")[0].GrantRung; got != "arbitrary-write" {
		t.Fatalf("grant_rung=%q want arbitrary-write", got)
	}

	// Idempotent: a second pass skips the stamped row and never overwrites it.
	rep2 := BackfillEscalationGrantRungs(false)
	if rep2.Filled != 0 || rep2.Skipped != 1 {
		t.Fatalf("second pass Filled=%d Skipped=%d want 0/1 (no overwrite)", rep2.Filled, rep2.Skipped)
	}
	if got := ListEscalations("open")[0].GrantRung; got != "arbitrary-write" {
		t.Fatalf("grant_rung changed on re-run: %q", got)
	}
}

func TestBackfillEscalationGrantRungsDryRunDoesNotWrite(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "fuzz:jp2", Strategy: "dimprod", Outcome: "crashed", Novel: true, FAR: "0x171dd8000", Evidence: writeCrashIPS(t)})
	if rep := BackfillEscalationGrantRungs(true); rep.Filled != 1 {
		t.Fatalf("dry Filled=%d want 1 (counts without writing)", rep.Filled)
	}
	if got := ListEscalations("open")[0].GrantRung; got != "" {
		t.Fatalf("dry run persisted grant_rung=%q, want empty", got)
	}
}
