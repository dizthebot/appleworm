package learning

import "testing"

// Regression: the memory-write hygiene gate must key off the TYPED kind, not "field is non-empty".
//
// Observed on M2 2026-07-31: project_kctl_reg_list_kaslr_leak (App Sandbox reads
// net.systm.kctl.reg_list and recovers 61 raw kernel VAs, SIP-on, with a denied vm.vm_kernel_slide
// baseline) reached a packaged gated-review submission having NEVER been registered as a finding.
// Its memory_write was prose naming a memory file, not an `appleworm-mem observe` invocation, and the
// gate only tested TrimSpace(MemoryWrite) == "" so the prose passed. No finding meant
// escalate-backfill created no escalation row; no escalation row meant escalate-next never resumed
// it and GATE 0c never forced the kASLR-slide conversion. It stopped one cycle deep.
func TestClassifyMemoryWrite(t *testing.T) {
	cases := map[string]MemoryWriteKind{
		"":     MemoryWriteNone,
		"   ":  MemoryWriteNone,
		"NONE": MemoryWriteNone,
		"n/a":  MemoryWriteNone,
		"-":    MemoryWriteNone,
		// A blocker outcome banks nothing BY DESIGN, so a bare observe is complete.
		"./bin/appleworm-mem observe -surface x -strategy y -outcome hold": MemoryWriteObserve,
		"appleworm-mem observe -lead foo -outcome parsed":                  MemoryWriteObserve,
		// A finding-asserting outcome that cannot bank: recordFinding needs novel/converted AND the
		// Gate-0 artifact flag. This is the shape that lost the opendirectoryd predicate-injection
		// lead on 2026-07-31 (root victim, next_action=convert, zero findings, zero escalation rows).
		"appleworm-mem observe -lead foo -outcome leaked":                                MemoryWriteObserveIncomplete,
		"appleworm-mem observe -lead y -outcome crashed -note 'root opendirectoryd IPS'": MemoryWriteObserveIncomplete,
		"appleworm-mem observe -lead z -outcome crashed -novel":                          MemoryWriteObserveIncomplete,
		"appleworm-mem observe -lead z -outcome crashed -far 0x1056f4008":                MemoryWriteObserveIncomplete,
		// Complete: asserts a finding, claims novelty, carries the artifact.
		"appleworm-mem observe -lead z -outcome crashed -novel -far 0x1056f4008":         MemoryWriteObserve,
		"appleworm-mem observe -lead z -outcome leaked -converted -evidence work/e.txt":  MemoryWriteObserve,
		"./bin/appleworm-mem learn -surface quicklook -claim producer-fixed -validated":  MemoryWriteCommand,
		"appleworm-mem intervene -tier loop -scope feedback -change fixed":               MemoryWriteCommand,
		"./bin/appleworm-mem feedback issue -source doctor -label runtime -detail dirty": MemoryWriteCommand,
		// The exact shape that slipped through on the kctl lead.
		"project_kctl_reg_list_kaslr_leak.md SIP-on KPTR_COUNT=40":                               MemoryWriteProse,
		"structured issue fed into feedback; reproduce=appleworm-mem package-lint -dir submissions/x": MemoryWriteProse,
		"structured issue fed into feedback; reproduce=appleworm-mem intervene -tier loop":            MemoryWriteProse,
	}
	for in, want := range cases {
		if got := ClassifyMemoryWrite(in); got != want {
			t.Errorf("ClassifyMemoryWrite(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRegistersFinding(t *testing.T) {
	if !MemoryWriteObserve.RegistersFinding() {
		t.Error("observe-command must count as registering a finding")
	}
	for _, k := range []MemoryWriteKind{MemoryWriteProse, MemoryWriteNone,
		MemoryWriteObserveIncomplete, MemoryWriteCommand, ""} {
		if k.RegistersFinding() {
			t.Errorf("%q must not count as registering a finding", k)
		}
	}
}

func TestFeedbackOutcomeAssertsFinding(t *testing.T) {
	for _, o := range []string{"flagged", "leaked", "crashed", "FLAGGED", " leaked "} {
		if !FeedbackOutcomeAssertsFinding(o) {
			t.Errorf("%q must assert a finding", o)
		}
	}
	// Blockers and no-ops must not trip the alarm, or the signal drowns in noise.
	// "success" is infrastructure bookkeeping (CLI/harness repair), not a Gate-0 artifact.
	for _, o := range []string{"hold", "rejected", "parsed", "invalid", "wall", "timeout",
		"completed_no_crash", "run_error", "quarantined", "success", ""} {
		if FeedbackOutcomeAssertsFinding(o) {
			t.Errorf("%q must not assert a finding", o)
		}
	}
}

// The precise failure: a finding-asserting outcome whose memory_write is prose. Under the old
// non-empty check this was invisible; it must now be counted.
func TestKctlShapeIsCountedAsUnregistered(t *testing.T) {
	kind := ClassifyMemoryWrite("project_kctl_reg_list_kaslr_leak.md SIP-on KPTR_COUNT=40")
	if kind == MemoryWriteNone {
		t.Fatal("precondition: the kctl memory_write was non-empty, so the old gate passed it")
	}
	if kind.RegistersFinding() {
		t.Fatal("prose must not count as registering a finding")
	}
	if !FeedbackOutcomeAssertsFinding("flagged") {
		t.Fatal("the kctl observation outcome was 'flagged', which asserts a finding")
	}
}
