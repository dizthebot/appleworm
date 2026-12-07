package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// The 2026-10-29 deadlock: a base-absent park (tart-vm) survives the base being
// rebuilt, so the health-watchdog smoke is refused at admission forever and
// doctor Tart VM health stays red. The smoke must self-clear the park, but ONLY
// when the base is genuinely present and ONLY for the base subtype.
func TestVerifyVMSmokeAutoClearBaseAbsentPark(t *testing.T) {
	const lead = "verify-vm:macos-27.2-26b118-sipon"
	const base = "macos-27.2-26b118-sipon"

	parked := func(subtype string) func(string, string) (string, bool) {
		return func(gotLead, gotAction string) (string, bool) {
			if gotLead != lead || gotAction != "verify" {
				t.Fatalf("park query must key off the smoke lead/verify, got %q/%q", gotLead, gotAction)
			}
			if subtype == "" {
				return "", false
			}
			return subtype, true
		}
	}
	present := func(v bool) func() bool { return func() bool { return v } }

	t.Run("present tart-vm park records a resource delta and clears", func(t *testing.T) {
		var got learning.FeedbackRecord
		recorded := 0
		rec := func(r learning.FeedbackRecord) (learning.FeedbackRecord, error) {
			recorded++
			got = r
			return r, nil
		}
		subtype, cleared := verifyVMSmokeAutoClearBaseAbsentPark(lead, base, parked("tart-vm"), present(true), rec)
		if !cleared || subtype != "tart-vm" {
			t.Fatalf("expected cleared tart-vm, got subtype=%q cleared=%v", subtype, cleared)
		}
		if recorded != 1 {
			t.Fatalf("expected exactly one resource-delta record, got %d", recorded)
		}
		if !got.ResourceDelta {
			t.Fatalf("recorded observation must set ResourceDelta=true: %+v", got)
		}
		if got.Kind != "observation" || got.Lead != lead || got.ActionType != "verify" {
			t.Fatalf("recorded observation mis-keyed: %+v", got)
		}
		if got.Outcome != "runnable" || got.FailureClass != "none" || got.NextAction != "extend" || got.FailureSubtype != "tart-vm" {
			t.Fatalf("recorded observation typed fields wrong: %+v", got)
		}
		if got.OracleResult == "" || got.MemoryWrite == "" {
			t.Fatalf("recorded observation needs a real oracle-result and memory-write: %+v", got)
		}
	})

	t.Run("absent base is never auto-cleared", func(t *testing.T) {
		rec := func(r learning.FeedbackRecord) (learning.FeedbackRecord, error) {
			t.Fatalf("must not record a resource delta while the base is still absent: %+v", r)
			return r, nil
		}
		if subtype, cleared := verifyVMSmokeAutoClearBaseAbsentPark(lead, base, parked("tart-vm"), present(false), rec); cleared || subtype != "" {
			t.Fatalf("absent base must not clear, got subtype=%q cleared=%v", subtype, cleared)
		}
	})

	t.Run("non-base subtype park is left intact", func(t *testing.T) {
		rec := func(r learning.FeedbackRecord) (learning.FeedbackRecord, error) {
			t.Fatalf("base presence does not speak for a %q resource: %+v", r.FailureSubtype, r)
			return r, nil
		}
		// gui-session is a resource-absence subtype too, but base presence does not
		// prove the GUI session arrived, so it must stay parked.
		if _, cleared := verifyVMSmokeAutoClearBaseAbsentPark(lead, base, parked("gui-session"), present(true), rec); cleared {
			t.Fatalf("gui-session park must not be cleared by base presence")
		}
	})

	t.Run("unparked lead does nothing", func(t *testing.T) {
		rec := func(r learning.FeedbackRecord) (learning.FeedbackRecord, error) {
			t.Fatalf("must not record anything when the lead is not parked: %+v", r)
			return r, nil
		}
		if _, cleared := verifyVMSmokeAutoClearBaseAbsentPark(lead, base, parked(""), present(true), rec); cleared {
			t.Fatalf("unparked lead must not clear")
		}
	})
}

// A base-absent park whose base is no longer a protected target is provenance-dead: the watchdog
// stops smoking it, so it is never self-cleared and lingers forever. The provenance sweep must
// invalidate exactly the non-target parks and leave a current-target park for the smoke's own
// self-clear.
func TestVerifyVMClearStaleNonTargetBaseParks(t *testing.T) {
	parked := []string{
		"verify-vm:macos-27.2-26b118-sipon",   // old build, not a target -> clear
		"verify-vm:macos-27.2-26b118-sipoff",  // old build, not a target -> clear
		"verify-vm:macos-27.3-26c5035r-sipon", // current target -> leave alone
	}
	protected := map[string]bool{
		"macos-27.3-26c5035r-sipon":  true,
		"macos-27.3-26c5035r-sipoff": true,
	}
	var recorded []learning.FeedbackRecord
	rec := func(r learning.FeedbackRecord) (learning.FeedbackRecord, error) {
		recorded = append(recorded, r)
		return r, nil
	}
	n := verifyVMClearStaleNonTargetBaseParks(protected, func() []string { return parked }, rec)
	if n != 2 || len(recorded) != 2 {
		t.Fatalf("expected 2 non-target parks cleared, got n=%d records=%d", n, len(recorded))
	}
	for _, r := range recorded {
		if !r.ResourceDelta || r.FailureSubtype != "tart-vm" || r.ActionType != "verify" {
			t.Fatalf("stale-park delta malformed: %+v", r)
		}
		if r.Lead == "verify-vm:macos-27.3-26c5035r-sipon" {
			t.Fatalf("provenance sweep must NOT clear the current-target base park")
		}
	}
}
