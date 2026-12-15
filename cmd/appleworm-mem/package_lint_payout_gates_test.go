package main

import (
	"path/filepath"
	"testing"
)

// Payout-calibration gates (2026-12-15). These lock in the three behaviours that turned crash-only
// primitives into floor ($1K) awards: a bare arbitrary-WRITE fault must hold for conversion, an
// all-DoS package must not ship, and hedged impact prose must warn.

// userspaceWriteIPS is a distinct-victim userspace crash whose faulting access is a store (WnR=1),
// so ips.Report.MaxProvableRung() == arbitrary-write.
func userspaceWriteIPS() string {
	return rungDomainIPS("com.apple.ExampleService", "/System/Library/PrivateFrameworks/Example.framework/ExampleService",
		"KERN_INVALID_ADDRESS at 0x4141414141414141", 0x92000044, 0x4141414141414141, 0x1000)
}

// userspaceNullDerefIPS faults at a NULL + small offset read; ips classifies it null-deref-dos,
// which ips.VerdictProvesNoPrimitive reports true (no attacker-controlled address to steer).
func userspaceNullDerefIPS() string {
	return rungDomainIPS("com.apple.ExampleService", "/System/Library/PrivateFrameworks/Example.framework/ExampleService",
		"KERN_INVALID_ADDRESS at 0x0000000000000028", 0x92000006, 0x28, 0x1000)
}

func payloadDirOf(pkg string) string { return filepath.Join(pkg, packageApplePayloadDir) }

// A bare arbitrary-write FAULT with no demonstrated effect is the floor Apple pays ~$1K for; it must
// be held for conversion, exactly like register control.
func TestArbitraryWriteCrashHeldForConversion(t *testing.T) {
	qa := `{"claims":{"primitive_rung":"arbitrary-write"}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", qa,
		map[string]string{"evidence/victim.ips": userspaceWriteIPS()})
	issues := rungDomainIssues(t, pkg)
	var held bool
	for _, is := range issues {
		if rec := packageLintIssueRecordFor(is); rec.Code == packageLintIssuePrimitiveRungUpgrade {
			held = true
			if rec.Status != "hold" {
				t.Fatalf("arbitrary-write crash hold must carry status hold, got %q", rec.Status)
			}
		}
	}
	if !held {
		t.Fatalf("a crash-only arbitrary-write claim must be held for conversion, got %v", issues)
	}
}

// A write with a demonstrated same-victim effect (a security decision / privesc) is a real primitive
// and must ship, not hold.
func TestArbitraryWriteWithDemonstratedEffectShips(t *testing.T) {
	qa := `{"claims":{"primitive_rung":"arbitrary-write","security_decision_impact":true}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/victim.ips\n", qa,
		map[string]string{"evidence/victim.ips": userspaceWriteIPS()})
	if issues := rungDomainIssues(t, pkg); containsIssue(issues, "primitive rung UPGRADE") {
		t.Fatalf("an arbitrary write with a demonstrated effect must ship, got %v", issues)
	}
}

func TestRecoverableDoSNegFiresOnAllNoPrimitivePackage(t *testing.T) {
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/crash.ips\n", "",
		map[string]string{"evidence/crash.ips": userspaceNullDerefIPS()})
	issues := packageRecoverableDoSNegIssues(payloadDirOf(pkg), packageClaimsForPayload(payloadDirOf(pkg)))
	if !containsIssue(issues, "recoverable DoS (NEG)") {
		t.Fatalf("an all-no-primitive package with no typed impact must be flagged NEG, got %v", issues)
	}
	if rec := packageLintIssueRecordFor(issues[0]); rec.Code != packageLintIssueRecoverableDoSNeg || rec.Status != "not-ready" {
		t.Fatalf("recoverable-dos-neg must be a blocking not-ready issue, got code=%q status=%q", rec.Code, rec.Status)
	}
}

func TestRecoverableDoSNegSilentWhenImpactClaimed(t *testing.T) {
	qa := `{"claims":{"user_privesc":true}}`
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/crash.ips\n", qa,
		map[string]string{"evidence/crash.ips": userspaceNullDerefIPS()})
	if issues := packageRecoverableDoSNegIssues(payloadDirOf(pkg), packageClaimsForPayload(payloadDirOf(pkg))); len(issues) != 0 {
		t.Fatalf("a typed impact claim lifts the NEG gate, got %v", issues)
	}
}

// GATE 0c: a convertible crash (a real write candidate) must never be folded as recoverable DoS.
func TestRecoverableDoSNegSilentOnConvertibleCrash(t *testing.T) {
	pkg := writeRungDomainPackage(t, "# Finding\n\nRuntime artifact: evidence/crash.ips\n", "",
		map[string]string{"evidence/crash.ips": userspaceWriteIPS()})
	if issues := packageRecoverableDoSNegIssues(payloadDirOf(pkg), packageClaimsForPayload(payloadDirOf(pkg))); len(issues) != 0 {
		t.Fatalf("a convertible write candidate must not be folded as DoS, got %v", issues)
	}
}

func TestHedgedImpactWarnsAndIsNonBlocking(t *testing.T) {
	issues := packageHedgedImpactIssues("apple/REPORT.md", "This could potentially allow and may allow an attacker to read memory.")
	if !containsIssue(issues, "hedged impact language in") {
		t.Fatalf("hedged prose must warn, got %v", issues)
	}
	rec := packageLintIssueRecordFor(issues[0])
	if rec.Code != packageLintIssueHedgedImpact || rec.Severity != "warning" {
		t.Fatalf("hedged-impact must be a non-blocking warning, got code=%q severity=%q", rec.Code, rec.Severity)
	}
	if len(packageHedgedImpactIssues("apple/REPORT.md", "The PoC demonstrates a controlled write that leaks a kernel pointer.")) != 0 {
		t.Fatalf("demonstrated-impact prose must not warn")
	}
}
