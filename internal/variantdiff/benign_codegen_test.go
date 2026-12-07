package variantdiff

import "testing"

// realNewJumpTableDisasm is the exact shape ipsw's `dsc disass` emits for the NEW
// (23E246) libxpc __xpc_plist_parse_xml plist-type switch: a computed jump table whose
// index load scales by 4 bytes. Crucially ipsw prints the shift as "lsl #0x2" (hex),
// which is what the earlier decimal-only "#2" substring check missed, letting the
// benign-codegen false positive re-surface as a $500K top-yield lead nine times.
const realNewJumpTableDisasm = `0x197ee3704: ldr	w8, [sp, #0x20]
0x197ee3708: sub	w16, w8, #0x5
0x197ee370c: cmp	w16, #0xd
0x197ee3710: b.hi	0x197ee3b2c
0x197ee3714: cmp	x16, #0xd
0x197ee3718: csel	x16, x16, xzr, ls
0x197ee371c: adrp	x17, 0x197eb6000
0x197ee3720: add	x17, x17, #0x818
0x197ee3724: ldrsw	x16, [x17, x16, lsl #0x2]
0x197ee3728: adr	x17, 0x197ee3728
0x197ee372c: add	x16, x17, x16
0x197ee3730: br	x16`

// realOldIfChainDisasm is the OLD (23D8133) shape: an if-else comparison chain with a
// default fall-through (bounds-safe by construction, no computed index) plus an
// unrelated 8-byte-scaled float array load ("lsl #0x3") that is NOT a jump table
// because no register-indirect branch follows it.
const realOldIfChainDisasm = `0x197529754: cmp	w8, #0xa
0x197529758: b.gt	0x197529798
0x19752975c: cmp	w8, #0x5
0x197529760: b.eq	0x197529894
0x197529764: cmp	w8, #0x6
0x197529768: b.eq	0x197529928
0x19752976c: cmp	w8, #0x7
0x197529770: b.ne	0x197529bc8
0x197529e18: ldr	d1, [x10, x9, lsl #0x3]
0x197529e1c: scvtf	d1, d1
0x197529e20: fadd	d0, d0, d1
0x197529e24: add	x8, x8, #0x1`

func TestJumpTableDispatchAcceptsHexShiftAmount(t *testing.T) {
	// The real ipsw "lsl #0x2" spelling must register as a jump-table dispatch; the
	// decimal-only check regressed here and let the benign lead through.
	if !ipswDisasmHasJumpTableDispatch(realNewJumpTableDisasm) {
		t.Fatal("NEW jump table with hex-spelled 'lsl #0x2' scaled load + br x16 must be detected")
	}
	// The OLD if-chain has an 8-byte-scaled float load but no computed branch after it,
	// so it must NOT be mistaken for a jump table.
	if ipswDisasmHasJumpTableDispatch(realOldIfChainDisasm) {
		t.Fatal("OLD float array 'ldr d1, [x10, x9, lsl #0x3]' (no br) must not count as a jump table")
	}
}

func TestMemOperandScaledByWordOrDoubleMatchesHexAndDecimal(t *testing.T) {
	shouldMatch := []string{
		"ldrsw	x16, [x17, x16, lsl #0x2]", // ipsw hex, word scale
		"ldr	x9, [x8, x10, lsl #0x3]",     // ipsw hex, double scale
		"ldrsw	x16, [x17, x16, lsl #2]",   // decimal, word scale
		"ldr	x9, [x8, x10, lsl #3]",       // decimal, double scale
	}
	for _, s := range shouldMatch {
		if !ipswMemOperandScaledByWordOrDouble(s) {
			t.Fatalf("expected word/double scaling to match: %q", s)
		}
	}
	shouldNotMatch := []string{
		"ldr	x9, [x8, x10, lsl #0x20]", // larger shift, hex
		"ldr	x9, [x8, x10, lsl #24]",   // larger shift, decimal
		"ldr	x9, [x8, x10, lsl #0x4]",  // 16-byte scale, not a jump table
		"ldr	x9, [x8, #0x10]",          // no index scaling at all
	}
	for _, s := range shouldNotMatch {
		if ipswMemOperandScaledByWordOrDouble(s) {
			t.Fatalf("did not expect word/double scaling to match: %q", s)
		}
	}
}

func TestBenignJumpTableCodegenFiresOnRealLibxpcShape(t *testing.T) {
	// End-to-end over the real disasm shapes: only a bounds-branch was added, NEW newly
	// introduces the jump table, OLD is an if-chain with no jump table => benign codegen.
	added := []ipswGuardSite{{Pattern: "bounds-branch"}}
	if !ipswAddedGuardIsBenignJumpTableCodegen(added, realOldIfChainDisasm, realNewJumpTableDisasm) {
		t.Fatal("real libxpc __xpc_plist_parse_xml 23D8133->23E246 shape must classify as benign jump-table codegen")
	}
}

func TestBenignJumpTableCodegenDoesNotOverSuppress(t *testing.T) {
	// A real added guard alongside a jump table must NOT be suppressed.
	mixed := []ipswGuardSite{{Pattern: "bounds-branch"}, {Pattern: "overflow-high-half"}}
	if ipswAddedGuardIsBenignJumpTableCodegen(mixed, realOldIfChainDisasm, realNewJumpTableDisasm) {
		t.Fatal("an added overflow guard alongside the jump table must not be treated as benign codegen")
	}
	// No jump table in NEW => not the codegen shape, keep the lead.
	if ipswAddedGuardIsBenignJumpTableCodegen([]ipswGuardSite{{Pattern: "bounds-branch"}}, realOldIfChainDisasm, realOldIfChainDisasm) {
		t.Fatal("without a NEW jump table the benign-codegen classifier must not fire")
	}
}
