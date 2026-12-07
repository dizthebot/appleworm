package learning

import (
	"path/filepath"
	"testing"
)

// TestStructuredStatusGateDowngradesQuarantinedSuppressed proves the structured terminal-status reward
// gate. It isolates the gate's INCREMENTAL effect: a CONVERTED re-fire (Converted=true) bypasses the
// findingSigBanked novelty-strip (which only fires for Novel && !Converted), so absent this gate a
// converted re-fire of an already-quarantined/suppressed finding would still bank full RewardLeak. The
// gate now banks it 0 by reading the finding's structured package status. Opposite edge: a converted
// re-fire whose finding is LIVE (sent) still banks full reward, and a brand-new lead is untouched.
func TestStructuredStatusGateDowngradesQuarantinedSuppressed(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	evidence := writeTextEvidence(t, "leak.log", "baseline denied; daemon returned protected value\n")

	writePackageStatusForTest(t, filepath.Join(root, "submissions", "111-suppressed-dupe"), "suppressed")
	writeJSONLine(t, FindingsFile(), Finding{
		Unix: 111, Lead: "suppressed-dupe", Surface: "sideeffect:tcc", Strategy: "orig", Kind: "leak", Sig: "leak|lead:suppressed-dupe",
	})
	writePackageStatusForTest(t, filepath.Join(root, "submissions", "222-quarantined-dupe"), "quarantined")
	writeJSONLine(t, FindingsFile(), Finding{
		Unix: 222, Lead: "quarantined-dupe", Surface: "crashwatch:x", Strategy: "orig", Kind: "leak", Sig: "leak|lead:quarantined-dupe",
	})
	writePackageStatusForTest(t, filepath.Join(root, "submissions", "333-sent-live"), "sent")
	writeJSONLine(t, FindingsFile(), Finding{
		Unix: 333, Lead: "sent-live", Surface: "xpc:daemon", Strategy: "orig", Kind: "leak", Sig: "leak|lead:sent-live",
	})

	// GREEN: a CONVERTED re-fire of a SUPPRESSED finding banks 0 (Converted bypasses the novelty-strip,
	// so only THIS gate downgrades it).
	if rw := Observe(AttemptResult{Lead: "suppressed-dupe", Surface: "sideeffect:tcc", Strategy: "cycle2", Outcome: "leaked", Converted: true, Evidence: evidence}); rw != 0 {
		t.Fatalf("converted suppressed re-fire must downgrade to reward 0, got %v", rw)
	}
	// GREEN: a CONVERTED re-fire of a QUARANTINED finding banks 0.
	if rw := Observe(AttemptResult{Lead: "quarantined-dupe", Surface: "crashwatch:x", Strategy: "cycle2", Outcome: "leaked", Converted: true, Evidence: evidence}); rw != 0 {
		t.Fatalf("converted quarantined re-fire must downgrade to reward 0, got %v", rw)
	}
	// OPPOSITE EDGE: a CONVERTED re-fire of a SENT (live) finding is NOT zeroed by this gate. A converted
	// re-confirm of an already-banked leak banks a partial re-confirm reward, not full RewardLeak; the
	// contract this gate owns is only that it must not DOWNGRADE a live-status lead to 0.
	if rw := Observe(AttemptResult{Lead: "sent-live", Surface: "xpc:daemon", Strategy: "cycle2", Outcome: "leaked", Converted: true, Evidence: evidence}); rw == 0 {
		t.Fatalf("converted sent/live re-fire must NOT be zeroed by the status gate, got %v", rw)
	}
	// OPPOSITE EDGE: a genuinely NEW lead with no banked finding is untouched by this gate.
	if rw := Observe(AttemptResult{Lead: "brand-new-lead", Surface: "xpc:other", Strategy: "orig", Outcome: "leaked", Novel: true, Evidence: evidence}); rw != RewardLeak {
		t.Fatalf("new lead must keep full reward %v, got %v", RewardLeak, rw)
	}
}
