package ips

import "strings"
import "testing"

// Regression: a deliberate trap must never be reported as a null dereference.
//
// Real .ips from M2 2026-07-31 (appleworm-vm-60305_opendirectoryd): uid=501 stored an attacker
// policyContent via pwpolicy, a wrong-password dscl authonly made ROOT opendirectoryd evaluate it,
// and Apple's predicate guard trapped the CAST. The report said:
//
//	verdict: null-deref-dos
//	reason:  "FAR < 0x1000 = NULL pointer + small offset; DoS not a controlled write (NEG)"
//
// EXC_BREAKPOINT has no fault address; the .ips still carries far 0x0, which fell into the
// FAR<0x1000 branch. That points an analyst at a null-pointer bug that does not exist and hides
// that a mitigation fired on attacker input inside a root daemon.
func TestTrapExceptionNotClassifiedAsNullDeref(t *testing.T) {
	guard := `"procName":"opendirectoryd" "exception":{"type":"EXC_BREAKPOINT"} ` +
		`+[_NSPredicateUtilities _predicateSecurityAction] castObject:toType:`
	v, reason := verdict(guard, "0x0", "EXC_BREAKPOINT", 0, false, "")
	if v == "null-deref-dos" {
		t.Fatalf("EXC_BREAKPOINT at a security guard classified as null-deref-dos: %s", reason)
	}
	if v != "mitigation-detected-dos" {
		t.Errorf("verdict = %q, want mitigation-detected-dos", v)
	}
	if strings.Contains(strings.ToLower(reason), "null pointer") {
		t.Errorf("reason must not claim a null pointer: %q", reason)
	}

	// A plain trap with no guard frame is still not a null deref.
	v2, r2 := verdict(`"exception":{"type":"EXC_BREAKPOINT"} __builtin_trap`, "0x0", "EXC_BREAKPOINT", 0, false, "")
	if v2 != "trap-abort-dos" {
		t.Errorf("plain trap verdict = %q, want trap-abort-dos (%s)", v2, r2)
	}

	// A genuine EXC_BAD_ACCESS at a low address must STILL be null-deref-dos.
	v3, _ := verdict(`"exception":{"type":"EXC_BAD_ACCESS"} KERN_INVALID_ADDRESS`, "0x8", "EXC_BAD_ACCESS", 0, false, "")
	if v3 != "null-deref-dos" {
		t.Errorf("real low-address fault verdict = %q, want null-deref-dos", v3)
	}
}
