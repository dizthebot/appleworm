package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// After a seed-update reboot the host re-auto-logins, but a stale gui-session park
// (recorded while console=root during the outage) is refused at admission before the
// live host-session check can re-run, and the base-absent autoclear leaves gui-session
// parks intact. The smoke must self-clear the gui-session park ONLY when the host Aqua
// session is genuinely present, and ONLY for the gui-session subtype.
func TestVerifyVMSmokeAutoClearGUISessionPark(t *testing.T) {
	const lead = "verify-vm:macos-27.3-26c5056a-sipon"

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

	t.Run("present gui-session park records a resource delta and clears", func(t *testing.T) {
		var got learning.FeedbackRecord
		recorded := 0
		rec := func(r learning.FeedbackRecord) (learning.FeedbackRecord, error) {
			recorded++
			got = r
			return r, nil
		}
		subtype, cleared := verifyVMSmokeAutoClearGUISessionPark(lead, parked("gui-session"), present(true), rec)
		if !cleared || subtype != "gui-session" {
			t.Fatalf("expected cleared gui-session, got subtype=%q cleared=%v", subtype, cleared)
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
		if got.Outcome != "runnable" || got.FailureClass != "none" || got.NextAction != "extend" || got.FailureSubtype != "gui-session" {
			t.Fatalf("recorded observation typed fields wrong: %+v", got)
		}
		if got.OracleResult == "" || got.MemoryWrite == "" {
			t.Fatalf("recorded observation needs a real oracle-result and memory-write: %+v", got)
		}
	})

	t.Run("absent host session is never auto-cleared", func(t *testing.T) {
		rec := func(r learning.FeedbackRecord) (learning.FeedbackRecord, error) {
			t.Fatalf("must not record a resource delta while the host session is still absent: %+v", r)
			return r, nil
		}
		if subtype, cleared := verifyVMSmokeAutoClearGUISessionPark(lead, parked("gui-session"), present(false), rec); cleared || subtype != "" {
			t.Fatalf("absent host session must not clear, got subtype=%q cleared=%v", subtype, cleared)
		}
	})

	t.Run("non-gui-session subtype park is left intact", func(t *testing.T) {
		rec := func(r learning.FeedbackRecord) (learning.FeedbackRecord, error) {
			t.Fatalf("must not touch a non-gui-session park: %+v", r)
			return r, nil
		}
		if subtype, cleared := verifyVMSmokeAutoClearGUISessionPark(lead, parked("tart-vm"), present(true), rec); cleared || subtype != "" {
			t.Fatalf("tart-vm park must be left to the base-absent autoclear, got subtype=%q cleared=%v", subtype, cleared)
		}
	})
}
