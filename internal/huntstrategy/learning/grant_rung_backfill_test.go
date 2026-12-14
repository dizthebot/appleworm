package learning

import (
	"strings"
	"testing"
)

// writeCrashIPS encodes a store fault (WnR=1) -> ips.MaxProvableRung CANDIDATE = arbitrary-write. A crash
// proves only register-control, so the actuator must stamp register-control (never the candidate) and
// mark the grant crash-sourced.
func TestBackfillEscalationGrantRungsStampsRegisterControlFloor(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Outcome: "crashed", Novel: true, FAR: "0x171dd8000", Evidence: writeCrashIPS(t)})
	open := ListEscalations("open")
	if len(open) != 1 || strings.TrimSpace(open[0].GrantRung) != "" {
		t.Fatalf("precondition: want 1 open row with empty grant_rung, got %+v", open)
	}

	rep := BackfillEscalationGrantRungs(false)
	if rep.Filled != 1 {
		t.Fatalf("Filled=%d want 1", rep.Filled)
	}
	got := ListEscalations("open")[0]
	if got.GrantRung != "register-control" {
		t.Fatalf("grant_rung=%q want register-control (a crash proves only register-control, not the arbitrary-write candidate)", got.GrantRung)
	}
	if got.GrantRungSource != GrantRungSourceCrash {
		t.Fatalf("grant_rung_source=%q want %q", got.GrantRungSource, GrantRungSourceCrash)
	}

	// Idempotent: second pass skips (already floor + crash-sourced), never re-stamps or re-caps.
	rep2 := BackfillEscalationGrantRungs(false)
	if rep2.Filled != 0 || rep2.Recapped != 0 || rep2.Skipped != 1 {
		t.Fatalf("second pass Filled=%d Recapped=%d Skipped=%d want 0/0/1", rep2.Filled, rep2.Recapped, rep2.Skipped)
	}
}

func TestBackfillEscalationGrantRungsDryRunDoesNotWrite(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "fuzz:jp2", Strategy: "dimprod", Outcome: "crashed", Novel: true, FAR: "0x171dd8000", Evidence: writeCrashIPS(t)})
	if rep := BackfillEscalationGrantRungs(true); rep.Filled != 1 {
		t.Fatalf("dry Filled=%d want 1", rep.Filled)
	}
	if got := ListEscalations("open")[0].GrantRung; got != "" {
		t.Fatalf("dry run persisted grant_rung=%q, want empty", got)
	}
}

// A pre-provenance-field crash stamp (GrantRung set, no source) whose value equals its own crash
// candidate is retrofitted: capped to register-control and marked crash, once.
func TestBackfillEscalationGrantRungsRetrofitsUnsourcedCrashOverClaim(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Outcome: "crashed", Novel: true, FAR: "0x171dd8000", Evidence: writeCrashIPS(t)})
	m := readEscalations()
	var key string
	for k, e := range m {
		e.GrantRung = "arbitrary-write" // what the pre-cap actuator wrote from MaxProvableRung
		e.GrantRungSource = ""          // provenance field did not exist then
		m[k] = e
		key = k
	}
	writeEscalations(m)

	rep := BackfillEscalationGrantRungs(false)
	if rep.Recapped != 1 {
		t.Fatalf("Recapped=%d want 1", rep.Recapped)
	}
	got := readEscalations()[key]
	if got.GrantRung != "register-control" || got.GrantRungSource != GrantRungSourceCrash {
		t.Fatalf("after retrofit grant_rung=%q source=%q want register-control/%s", got.GrantRung, got.GrantRungSource, GrantRungSourceCrash)
	}
}

// PROVENANCE beats value: a VETTED (observe-sourced) arbitrary-write whose value EQUALS its crash
// candidate must be preserved, never capped -- the exact bug the provenance gate fixes vs a value match.
func TestBackfillEscalationGrantRungsPreservesVettedRungEqualToCrashCandidate(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Outcome: "crashed", Novel: true, FAR: "0x171dd8000", Evidence: writeCrashIPS(t)})
	m := readEscalations()
	var key string
	for k, e := range m {
		e.GrantRung = "arbitrary-write"            // crash candidate is ALSO arbitrary-write (coincides)
		e.GrantRungSource = GrantRungSourceObserve // but vetted: attacker value+address proven
		m[k] = e
		key = k
	}
	writeEscalations(m)

	rep := BackfillEscalationGrantRungs(false)
	if rep.Recapped != 0 {
		t.Fatalf("Recapped=%d want 0 (a vetted rung must never be capped)", rep.Recapped)
	}
	got := readEscalations()[key]
	if got.GrantRung != "arbitrary-write" || got.GrantRungSource != GrantRungSourceObserve {
		t.Fatalf("vetted rung changed: grant_rung=%q source=%q want arbitrary-write/observe", got.GrantRung, got.GrantRungSource)
	}
}
