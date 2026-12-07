package main

import (
	"os"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Regression: an `observe` that asserts a real artifact but banks no finding must say so.
//
// On 2026-07-31 project_kctl_reg_list_kaslr_leak (App Sandbox reads net.systm.kctl.reg_list,
// 61 raw kernel VAs on SIP-on 25G72, denied vm.vm_kernel_slide baseline) reached a packaged
// gated-review submission with no finding registered, so escalate-backfill created no escalation
// row, escalate-next never resumed it, and GATE 0c never forced the kASLR-slide conversion.
//
// While diagnosing it, `observe -outcome leaked -novel` WITHOUT -evidence was confirmed on the live
// M2 to print reward=0.00 and bank nothing, while the identical call WITH -evidence printed
// reward=5.00 and banked. cmdObserve printed only the reward, so the two were indistinguishable.
func TestObserveMissingFindingReason(t *testing.T) {
	cases := []struct {
		name             string
		outcome, far, ev string
		want             string
	}{
		{"leak without evidence", "leaked", "", "", "needs -evidence"},
		{"flag without evidence", "flagged", "", "", "needs -evidence"},
		{"crash without far", "crashed", "", "", "needs a non-zero -far"},
		{"crash with far falls through", "crashed", "0x1056f4008", "", "already banked/deduped"},
		{"leak with evidence falls through", "leaked", "", "evidence/sipon_vm_run.json", "already banked/deduped"},
		{"case and space insensitive", "  LEAKED  ", "", "   ", "needs -evidence"},
	}
	for _, tc := range cases {
		got := observeMissingFindingReason(tc.outcome, tc.far, tc.ev)
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: observeMissingFindingReason(%q,%q,%q) = %q, want it to contain %q",
				tc.name, tc.outcome, tc.far, tc.ev, got, tc.want)
		}
	}
}

func TestObservePreTargetStateRequiresEvidence(t *testing.T) {
	cases := []struct {
		name             string
		preTargetSet     bool
		preTargetBlocked bool
		evidence         string
		wantErr          bool
	}{
		{"blocked without evidence", true, true, "", true},
		{"blocked with evidence", true, true, "work/leads/example/evidence/preflight.txt", false},
		{"explicit unblocked without evidence", true, false, "", true},
		{"explicit unblocked with evidence", true, false, "work/leads/example/evidence/target-admitted.txt", false},
		{"ordinary hold without evidence", false, false, "", false},
	}
	for _, tc := range cases {
		err := observePreTargetEvidenceError(tc.preTargetSet, tc.preTargetBlocked, tc.evidence)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: error=%v, wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

func TestObserveFindingIntentRequiresLead(t *testing.T) {
	cases := []struct {
		name      string
		outcome   string
		novel     bool
		converted bool
		far       string
		evidence  string
		lead      string
		wantErr   bool
	}{
		{"novel crash without lead", "crashed", true, false, "0x1234", "", "", true},
		{"converted leak without lead", "leaked", false, true, "", "work/evidence/leak.txt", "", true},
		{"artifact crash without lead", "crashed", false, false, "0x1234", "", "", true},
		{"finding intent with lead", "leaked", true, false, "", "work/evidence/leak.txt", "lead-a", false},
		{"ordinary parsed without lead", "parsed", false, false, "", "", "", false},
		{"ordinary crash probe without artifact intent", "crashed", false, false, "", "", "", false},
	}
	for _, tc := range cases {
		err := observeFindingIntentLeadError(tc.outcome, tc.novel, tc.converted, tc.far, tc.evidence, tc.lead)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: error=%v, wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

func TestDoctorUnbankedRescueMentionsLead(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	if strings.Contains(source, "rescue with `appleworm-mem observe -novel -evidence <artifact>`") {
		t.Fatal("doctor rescue text must not teach finding-asserting observe calls without -lead")
	}
	if !strings.Contains(source, "rescue with `appleworm-mem observe -lead <lead> -novel -evidence <artifact>`") {
		t.Fatal("doctor rescue text must show the required -lead field")
	}
}

// The warning must fire only for outcomes that assert a real artifact, or it becomes noise on the
// blocker outcomes that make up most of the ledger.
func TestOnlyFindingOutcomesWarn(t *testing.T) {
	for _, o := range []string{"flagged", "leaked", "crashed"} {
		if !learning.FeedbackOutcomeAssertsFinding(o) {
			t.Errorf("%q must be treated as asserting a finding", o)
		}
	}
	// "success" is infrastructure bookkeeping -- the capability-opportunity / harness-repair lanes
	// use it for things like "tokens daily returns valid JSON". Counting it inflated the
	// unregistered-finding alarm with CLI repairs that were never findings.
	for _, o := range []string{"hold", "parsed", "rejected", "wall", "timeout", "invalid",
		"completed_no_crash", "run_error", "quarantined", "success", "killed-fp"} {
		if learning.FeedbackOutcomeAssertsFinding(o) {
			t.Errorf("%q must not trigger the unbanked-finding warning", o)
		}
	}
}

// Killed-fp is recorded in a separate ledger, not as a finding.
func TestKilledFPDoesNotAssertFinding(t *testing.T) {
	if learning.FeedbackOutcomeAssertsFinding("killed-fp") {
		t.Fatal("killed-fp must not be treated as a finding-asserting outcome")
	}
}

// Helpers for cmdObserve are not exported; this test verifies the learning
// integration path that cmdObserve uses for killed-fp.
func TestRecordFalsePositiveIntegration(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	r := learning.AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod", Lead: "exr-dimprod"}
	if err := learning.RecordFalsePositive(r, "log shows 0xffff...", "constant string from driver, not a leak", 20); err != nil {
		t.Fatalf("RecordFalsePositive: %v", err)
	}
	if !learning.FalsePositiveBanked("exr-dimprod", "fuzz:exr", "log shows 0xffff...") {
		t.Fatal("expected false positive to be banked")
	}
}

// Paired adversarial regression for the FAR-independence hole in observeMissingFindingReason.
//
// A kernel panic is FAR-independent by design (outcome.go crashIPSProves returns true for
// Verdict=="kernel-panic"), and an ASSERTION panic has no fault address at all. The reason string
// nevertheless keyed off `far == ""` alone, so a crashed observe carrying a real, proving kernel
// panic that banked nothing for an unrelated reason (dedup / suppression / already-submitted) was
// told to supply a value that does not exist, and cmdObserve exits 2 on the "a novel/converted"
// prefix. Measured 2026-09-03: the NFSv4.1 mbuf double-free banks with far="" and reward=5.00.
//
// Opposite edge in the same test: a crashed observe with NO proving artifact must STILL be told the
// FAR is missing. Widening this predicate must not silence the case it was written for.
func TestObserveMissingFindingReasonHonorsFARIndependentArtifacts(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}
	// Real shape: RELEASE_ARM64_VMAPPLE guest assertion panic, no FAR anywhere in it.
	panicPath := write("guest.panic", `{"bug_type":"210","os_version":"macOS 27.0 (26A5425a)"}
{"panicString":"panic(cpu 2 caller 0xfffffe0014590070): m_free: freeing an already freed mbuf @uipc_mbuf.c:1601\n          lr: 0xfffffe0013e06f90  fp: 0xfffffe8fa2b3b3b0\nKernel Extensions in backtrace:\n         com.apple.filesystems.nfs(1.0)[541F6EAB-5A1B-3B22-9B78-C868E432AC22]@0xfffffe0013dbdac0->0xfffffe0013e5cf9f\n"}`)
	emptyPath := write("empty.panic", "")

	cases := []struct {
		name, far, ev string
		wantContains  string
		why           string
	}{
		{
			name: "proving kernel panic without far is not a missing-far report", far: "", ev: panicPath,
			wantContains: "already banked/deduped",
			why:          "an assertion panic has no FAR by construction; demanding one sends the hunter after a nonexistent value",
		},
		{
			name: "empty stub evidence still reports the missing far", far: "", ev: emptyPath,
			wantContains: "needs a non-zero -far",
			why:          "MUST STILL FAIL: a non-proving artifact leaves the FAR as the real gap",
		},
		{
			name: "no evidence at all still reports the missing far", far: "", ev: "",
			wantContains: "needs a non-zero -far",
			why:          "MUST STILL FAIL: the original 2026-07-31 case must not be silenced",
		},
		{
			name: "nonexistent evidence path still reports the missing far", far: "", ev: dir + "/nope.panic",
			wantContains: "needs a non-zero -far",
			why:          "MUST STILL FAIL: a path that does not resolve proves nothing",
		},
	}
	for _, tc := range cases {
		got := observeMissingFindingReason("crashed", tc.far, tc.ev)
		if !strings.Contains(got, tc.wantContains) {
			t.Errorf("%s: reason = %q, want it to contain %q (%s)", tc.name, got, tc.wantContains, tc.why)
		}
	}

	// The predicate the reason now consults must agree with the banker on the same inputs.
	if !learning.HasArtifact(learning.AttemptResult{Outcome: "crashed", Evidence: panicPath}) {
		t.Fatalf("HasArtifact rejected a real kernel panic with no FAR; the reason string and the banker have diverged")
	}
}
