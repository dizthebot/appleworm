package main

import (
	"strings"
	"testing"
)

// Verbatim fragments from submissions/1785474985-kernel-kctl-reg-list-kaslr-leak, which passed
// every structural package-lint check on 2026-07-31 and was nonetheless refuted by hand:
// the pointer set is byte-identical across two boots (unslid link-time addresses, zero ASLR
// information) and vm.vm_kernel_slide returns ENOENT for root, so nothing was ever denied.
const (
	kctlReport = `Unprivileged App Sandbox process defeats kernel ASLR: net.systm.kctl.reg_list sysctl
returns 40+ raw, unredacted kernel function pointers.
Because the pointers shift by the same value as the kernel ASLR slide, one defeats kASLR outright:
slide = leaked_ptr - link_time_address.
The front-door kernel-slide API (vm.vm_kernel_slide) is correctly denied in the same process,
showing Apple intends this class of disclosure to be blocked.
Observe KPTR_COUNT >= 40 across three independent launches, consistent.`

	kctlEvidence = `appsandbox_run1.log
KPTR[0] off=80 0xfffffe000bbd0d60
KPTR_COUNT=61
VM_KERNEL_SLIDE rc=-1 errno=2 (No such file or directory)
exit=0`
)

func TestClaimGuardCatchesTheKctlPackage(t *testing.T) {
	issues := ClaimGuardIssues(kctlReport, kctlEvidence)
	if len(issues) != 3 {
		t.Fatalf("want 3 contradictions, got %d: %v", len(issues), issues)
	}
	joined := strings.Join(issues, " | ")
	for _, want := range []string{"ENOENT", "COMPUTED slide", "ACROSS BOOTS"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in: %s", want, joined)
		}
	}
	// The same-boot hint must be surfaced, since that is what made three runs look corroborating.
	if !strings.Contains(joined, "within ONE boot") {
		t.Errorf("must call out that repeat runs within one boot prove only determinism: %s", joined)
	}
}

// A genuine denial (EPERM/EACCES) must NOT be flagged.
func TestClaimGuardAcceptsRealDenial(t *testing.T) {
	ev := "baseline.log\nTCC_READ rc=-1 errno=1 (Operation not permitted)\n"
	rep := "The direct API is denied to the same sandboxed process, proving enforcement."
	if got := ClaimGuardIssues(rep, ev); len(got) != 0 {
		t.Errorf("EPERM denial must pass, got: %v", got)
	}
	ev13 := "baseline.log\nopen() rc=-1 errno=13 (Permission denied)\n"
	if got := ClaimGuardIssues(rep, ev13); len(got) != 0 {
		t.Errorf("EACCES denial must pass, got: %v", got)
	}
}

// A properly-evidenced ASLR claim must pass: derived slide plus cross-boot variance.
func TestClaimGuardAcceptsProvenASLRClaim(t *testing.T) {
	rep := "This defeats kernel ASLR by recovering the slide from the disclosed pointer."
	ev := `derivation.txt
slide = 0x1a2b4000 derived against booted kernelcache, 15/15 symbols agree
boot A pointers differ from boot B pointers across two boots (reboot performed)`
	if got := ClaimGuardIssues(rep, ev); len(got) != 0 {
		t.Errorf("a fully-evidenced ASLR claim must pass, got: %v", got)
	}
}

func TestClaimGuardIgnoresNegatedASLRDisclaimer(t *testing.T) {
	report := "This report does not claim a KASLR defeat — the proven ceiling is a kernel heap disclosure."
	if got := ClaimGuardIssues(report, "no ASLR evidence is asserted"); len(got) != 0 {
		t.Fatalf("negated ASLR disclaimer was treated as a claim: %v", got)
	}
}

func TestClaimGuardStillFindsPositiveClaimAfterNegatedDisclaimer(t *testing.T) {
	report := "The first sample does not prove a KASLR defeat. The second sample defeats KASLR outright."
	got := ClaimGuardIssues(report, "three independent runs")
	if len(got) != 2 {
		t.Fatalf("positive ASLR claim hidden by neighboring disclaimer: got %d issues: %v", len(got), got)
	}
}

// Reports that make no such claim must never be flagged — the guard must not become noise.
func TestClaimGuardQuietOnUnrelatedReports(t *testing.T) {
	for _, rep := range []string{
		"Heap overflow in the JPEG decoder reachable from QuickLook; crash IPS attached.",
		"Sandbox escape via XPC; the helper accepts a caller-supplied path.",
		"",
	} {
		if got := ClaimGuardIssues(rep, "some evidence errno=2"); len(got) != 0 {
			t.Errorf("unrelated report flagged: %q -> %v", rep, got)
		}
	}
}

// A denial claim with no errno evidence at all is not contradicted — absence of evidence is
// handled by the other structural checks, not by this guard inventing a contradiction.
func TestClaimGuardNeedsContradictingEvidence(t *testing.T) {
	if got := ClaimGuardIssues("the API is denied to the sandbox", "log with no errno values"); len(got) != 0 {
		t.Errorf("no errno evidence must not fabricate a contradiction, got: %v", got)
	}
}
