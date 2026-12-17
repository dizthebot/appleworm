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

// Gate #1 (2026-12-17): a disasm "guard-absence" claim ("neither function calls
// rootless_check", "does not reject", "no SIP check") must be backed by in-package
// disassembly evidence from the target build. This is the exact failure that let
// PackageKit 1797259408 reach triage-ready with a false "no SIP check" root cause:
// _PKSIPOpenPathSafely was in the delete path all along.
func TestClaimGuardDisasmAbsenceNeedsEvidence(t *testing.T) {
	// The original false ① root cause, with NO disasm evidence file -> must flag.
	falseReport := "`-[PKObsoletionInstallOperation main]` removes each entry with `unlinkat` " +
		"(26C5056a PackageKit `0x1b57e2f10`). Neither function calls `rootless_check_trusted_fd` " +
		"or `_isRestrictedPath`; SIP does not block it."
	if got := ClaimGuardIssues(falseReport, "run output: DIR_DELETED=1\nORACLE_VALID=1"); len(got) == 0 {
		t.Fatalf("unbacked guard-absence disasm claim must be flagged, got none")
	}
	// Same claim, but a disassembly evidence file is present -> must NOT flag.
	disasmEv := "pk_obsoletion_main.s\n0x1b57e2eec:  bl _PKSIPOpenPathSafely\n0x1b57e2f10:  bl j__unlinkat\n"
	if got := ClaimGuardIssues(falseReport, disasmEv); len(got) != 0 {
		t.Errorf("guard-absence claim backed by disasm evidence must not be flagged, got: %v", got)
	}
	// A POSITIVE disasm citation (no absence verb) with no evidence -> must NOT flag.
	posReport := "`main` calls `_PKSIPOpenPathSafely` at `0x1b57e2eec` before the `unlinkat`."
	if got := ClaimGuardIssues(posReport, ""); len(got) != 0 {
		t.Errorf("positive disasm citation must not be flagged, got: %v", got)
	}
	// Non-disasm prose that merely contains "no ..." -> must NOT flag.
	proseReport := "Full sandbox escape to unsandboxed code execution with no user interaction required."
	if got := ClaimGuardIssues(proseReport, ""); len(got) != 0 {
		t.Errorf("non-disasm prose must not be flagged, got: %v", got)
	}
}

func TestPackageLeadKeyIsDirPath(t *testing.T) {
	cases := []struct {
		lead string
		want bool
	}{
		{"reachable-parser:root_sip_packagekit_pkobsoletioninstalloperation", false},
		{"root-sip-protected-filesystem-via-packagekit-target-flag-tcc", false},
		{"submissions/1797264061-root-sip-protected-filesystem-via-packagekit-sip-p", true},
		{"1797268158-root-SIP-protected-filesystem", true},
		{"", false},
		{"  submissions/1797268158-x  ", true},
	}
	for _, c := range cases {
		if got := packageLeadKeyIsDirPath(c.lead); got != c.want {
			t.Errorf("packageLeadKeyIsDirPath(%q)=%v want %v", c.lead, got, c.want)
		}
	}
}

func TestResolvePackageLead(t *testing.T) {
	cases := []struct{ lead, fallback, want string }{
		{"submissions/9999999999-fake", "root-sip-via-packagekit-sip-p", "root-sip-via-packagekit-sip-p"},
		{"reachable-parser:precise", "coarse-slug", "reachable-parser:precise"},
		{"", "my-slug", "my-slug"},
		{"submissions/8888888888-x", "submissions/7777777777-y", "submissions/8888888888-x"},
		{"1794399629-mediaremoted-dup", "mediaremoted-identity-spoof", "mediaremoted-identity-spoof"},
		{"", "", ""},
		{"semantic-only", "", "semantic-only"},
	}
	for _, c := range cases {
		if got := resolvePackageLead(c.lead, c.fallback); got != c.want {
			t.Errorf("resolvePackageLead(%q,%q)=%q want %q", c.lead, c.fallback, got, c.want)
		}
	}
}
