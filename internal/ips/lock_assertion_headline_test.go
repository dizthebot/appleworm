package ips

import "testing"

// A real XNU .panic carries the panic message, then "Debugger message:" and a fixed trailer that
// ALWAYS includes "Zone info:\n  Zone map: ...". isDefensiveLockAssertion scanned the WHOLE
// panicString for corruption words, so the trailer's "zone" matched and every full-length lock
// assertion fell back to a bankable bare "kernel-panic" -- the exact UDF getstreamdir over-claim the
// classifier exists to prevent (live 2026-12-13: avhs-vm-37270 panic, 26C5056a).
const fullUDFLockAssertionPanic = `{"bug_type":"210","os_version":"macOS 27.3 (26C5056a)"}
{"panicString":"panic(cpu 1 caller 0xfffffe001cecc6d8): Mutex 0xfffffe31c98feb50 is unexpectedly owned by thread 0xfffffe30c2c97530 @lock_mtx.c:165\nDebugger message: panic\nMemory ID: 0x0\nOS release type: User\nOS version: 26C5056a\nKernel version: Darwin Kernel Version 27.3.0\nZone info:\n  Zone map: 0xfffffe122e000000 - 0xfffffe382e000000\n  . VM    : 0xfffffe122e000000 - 0xfffffe17fa000000\nPanicked task 0xfffffe2a8b65f530: 0 pages, 285 threads: pid 0: kernel_task\nKernel Extensions in backtrace:\n  com.apple.filesystems.udf(2.5)[0C1B2A3D-1111-2222-3333-444455556666]@0xfffffe001d000000->0xfffffe001d03ffff\n"}`

func TestFullPanicLogLockAssertionIsRecoverableDoS(t *testing.T) {
	r := Parse(fullUDFLockAssertionPanic)
	if r.Verdict != "kernel-panic-assertion-dos" {
		t.Fatalf("full-length lock_mtx owner assertion verdict=%q want kernel-panic-assertion-dos; the trailer's \"Zone info:\" must not count as a corruption signature (reason=%s)", r.Verdict, r.Reason)
	}
}

// OPPOSITE EDGE: corruption named in the panic MESSAGE still outranks a lock signature.
func TestHeadlineCorruptionStillOutranksLockSignature(t *testing.T) {
	for name, raw := range map[string]string{
		"zone-element-modified": `{"bug_type":"210"}
{"panicString":"panic(cpu 0 caller 0xfffffe0018a64994): [kalloc.type.var4.64]: element modified after free (off:0, val:0x4141414141414141, sz:64, ptr:0xfffffe2a8b65f530) lck_mtx held\nDebugger message: panic\nZone info:\n  Zone map: 0xfffffe122e000000 - 0xfffffe382e000000\n"}`,
		"data-abort-multiline": `{"bug_type":"210"}
{"panicString":"panic(cpu 4 caller 0xfffffe0018a64994): Kernel data abort. at pc 0xfffffe001cecc6d8, lr 0xfffffe001cecc6a0 (saved state: 0xfffffe8b2f2a3a40)\n\t  x0:  0x4141414141414141 x1:  0xfffffe31c98feb50\nlck_mtx owner check bypassed\nDebugger message: panic\nZone info:\n  Zone map: 0xfffffe122e000000 - 0xfffffe382e000000\n"}`,
	} {
		if r := Parse(raw); r.Verdict == "kernel-panic-assertion-dos" {
			t.Fatalf("%s: corruption in the panic message must outrank the lock signature, got %q", name, r.Verdict)
		}
	}
}

// OPPOSITE EDGE: a lock word that appears ONLY in the trailer (e.g. a kext or thread name) does not
// make a non-lock panic an assertion.
func TestLockWordOnlyInTrailerIsNotAnAssertion(t *testing.T) {
	raw := `{"bug_type":"210"}
{"panicString":"panic(cpu 0 caller 0xfffffe0018a64994): udf: inconsistent extent length 0x41414141\nDebugger message: panic\nPanicked thread: 0xfffffe2a8b65f530, backtrace: 0xfffffe8b2f2a3a40, tid: 1234 name lck_mtx_worker\nZone info:\n  Zone map: 0xfffffe122e000000 - 0xfffffe382e000000\n"}`
	if r := Parse(raw); r.Verdict == "kernel-panic-assertion-dos" {
		t.Fatalf("lock word only in the trailer must not classify as an assertion, got %q", r.Verdict)
	}
}
