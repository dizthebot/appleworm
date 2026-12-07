package variantdiff

import "testing"

// WTF's tagged refcount teardown computes the decremented count into the CAS
// DESIRED register and tests that, not the expected/observed register, and the
// CAS retry pair sits between the cas* and the last-reference compare:
//
//	sub  x9, x8, #0x2        ; x9 = desired = count-1, tag preserved
//	add  x10, x0, #0x8
//	mov  x11, x8
//	casl x11, x9, [x10]      ; x11 = expected/observed, x9 = desired
//	cmp  x11, x8
//	b.ne <retry>
//	cmp  x9, #0x1            ; <-- last-reference test on the DESIRED value
//
// The old helper only accepted operand index 0 and only looked at the strictly
// adjacent line, so every N build that inlined a destructor its N-1 called out of
// line emitted this teardown as an ADDED size-exact guard site and floated the row
// into the unified yield queue (measured: ipswxd-ff47da765be70f79 at priority 134
// with ten sibling rows carrying the identical shape on the same image pair).
func TestSizeExactSuppressesCASDesiredOperandRefcountTeardown(t *testing.T) {
	// Verbatim 25G72 WebCore CallableWrapper destructor shape.
	teardown := `
0x1a94c91e8: sub x9, x8, #0x2
0x1a94c91ec: add x10, x0, #0x8
0x1a94c91f0: mov x11, x8
0x1a94c91f4: casl x11, x9, [x10]
0x1a94c91f8: cmp x11, x8
0x1a94c91fc: b.ne 0x1a94c91e8
0x1a94c9204: cmp x9, #0x1
0x1a94c9208: b.ne 0x1a94c9260`
	if got := detectIPSWGuardPatternCounts(teardown)["size-exact"]; got != 0 {
		t.Fatalf("CAS desired-operand refcount teardown is lifetime state, not a size-exact guard: got %d", got)
	}
	for _, site := range detectIPSWGuardSites(teardown) {
		if site.Pattern == "size-exact" {
			t.Fatalf("CAS desired-operand teardown emitted a size-exact site: %+v", site)
		}
	}

	// Same shape with a tag-shifted immediate. The suppressor keys on register
	// provenance, never on the compare immediate: RefCounted::deref compares #1
	// while ThreadSafeWeakPtrControlBlock teardown uses tag-shifted constants.
	tagged := `
0x1a94c91e8: sub x9, x8, #0x2
0x1a94c91ec: add x10, x0, #0x8
0x1a94c91f0: mov x11, x8
0x1a94c91f4: casl x11, x9, [x10]
0x1a94c91f8: cmp x11, x8
0x1a94c91fc: b.ne 0x1a94c91e8
0x1a94c9204: cmp x9, #0x3
0x1a94c9208: b.ne 0x1a94c9260`
	if got := detectIPSWGuardPatternCounts(tagged)["size-exact"]; got != 0 {
		t.Fatalf("tag-shifted CAS teardown immediate must not defeat suppression: got %d", got)
	}
}

// Adversarial edges: the widened window must not swallow real guards.
func TestSizeExactCASLookbackDoesNotOverSuppress(t *testing.T) {
	// The compared register is REDEFINED between the cas* and the cmp, so the
	// compare no longer consumes the CAS result -- it is a real load-and-check.
	redefined := `
0x3000: mov x11, x8
0x3004: casl x11, x9, [x10]
0x3008: cmp x11, x8
0x300c: ldr x9, [x0, #0x20]
0x3010: cmp x9, #0x1
0x3014: b.ne 0x3030`
	if got := detectIPSWGuardPatternCounts(redefined)["size-exact"]; got != 1 {
		t.Fatalf("a compare whose register was redefined after the cas is a real guard: got %d", got)
	}

	// No cas* anywhere in the lookback window.
	noCAS := `
0x3100: ldr w8, [x0, #0x20]
0x3104: mov w9, w8
0x3108: add w10, w9, #0x1
0x310c: cmp w10, #0x1
0x3110: b.ne 0x3130`
	if got := detectIPSWGuardPatternCounts(noCAS)["size-exact"]; got != 1 {
		t.Fatalf("no cas in the lookback window means the compare stays a real guard: got %d", got)
	}

	// The cas* is further back than the bounded window allows.
	tooFar := `
0x3200: mov x11, x8
0x3204: casl x11, x9, [x10]
0x3208: nop
0x320c: nop
0x3210: nop
0x3214: nop
0x3218: cmp x9, #0x1
0x321c: b.ne 0x3230`
	if got := detectIPSWGuardPatternCounts(tooFar)["size-exact"]; got != 1 {
		t.Fatalf("lookback must stay bounded; a distant cas must not suppress: got %d", got)
	}

	// The existing positive fixture must stay detectable.
	decodedSize := `
0x2000: ldr w8, [x0, #0x20]
0x2004: cmp w8, #0x10
0x2008: b.ne 0x2020`
	if got := detectIPSWGuardPatternCounts(decodedSize)["size-exact"]; got != 1 {
		t.Fatalf("ordinary decoded-size equality must remain detectable: got %d", got)
	}
}
