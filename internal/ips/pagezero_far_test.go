package ips

import "testing"

// pageZeroFixture mirrors the live 26C5056a mdworker_shared libarchive read_toc crash: FAR 0x2672 sits
// in "UNUSED SPACE AT START" (the 4 GiB __PAGEZERO), yet the report -- like every real report --
// names libsystem_malloc.dylib in usedImages, so the whole-text "malloc" adjacency arm called it a
// controlled-write-candidate "adjacent to a MAPPED/MTE-tagged allocation".
func pageZeroFixture(far string) string {
	return `{"bug_type":"309","proc_name":"mdworker_shared"}
{"procName":"mdworker_shared","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","subtype":"KERN_INVALID_ADDRESS at ` + far + `"},"faultingThread":0,"vmRegionInfo":"` + far + ` is not in any region.  Bytes before following region: 4307982734\n      REGION TYPE                    START - END         [ VSIZE] PRT/MAX SHRMOD  REGION DETAIL\n      UNUSED SPACE AT START\n--->  \n      __TEXT                      100c6c000-100ccc000    [  384K] r-x/r-x SM=COW  /System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared","threads":[{"frames":[{"imageIndex":0,"symbol":"read_toc","imageOffset":593644}]}],"usedImages":[{"name":"libarchive.2.dylib"},{"name":"libsystem_malloc.dylib"}]}`
}

func TestPageZeroFARIsNullDerefNotWriteCandidate(t *testing.T) {
	for _, far := range []string{"0x0000000000002672", "0x0000000000002a3c", "0x00000000fffff000"} {
		r := Parse(pageZeroFixture(far))
		if r.Verdict != "null-deref-dos" {
			t.Fatalf("FAR %s inside __PAGEZERO: verdict=%q want null-deref-dos (nothing is mapped below 4 GiB); reason=%s", far, r.Verdict, r.Reason)
		}
		if r.IsWriteCandidate() {
			t.Fatalf("FAR %s inside __PAGEZERO must never be a write candidate", far)
		}
	}
}

// OPPOSITE EDGE (GATE 0c): a FAR whose low 32 bits are a repeated attacker byte pattern is a
// smuggled value used as a pointer -- register-control evidence -- and must not be folded to DoS.
func TestPageZeroAttackerPatternFARIsNotFolded(t *testing.T) {
	if r := Parse(pageZeroFixture("0x0000000041414141")); r.Verdict == "null-deref-dos" {
		t.Fatalf("attacker-pattern FAR 0x41414141 folded to null-deref-dos; it is register-control evidence (reason=%s)", r.Reason)
	}
}

// OPPOSITE EDGE: a FAR above __PAGEZERO keeps the existing allocation-adjacency classification.
func TestFARAbovePageZeroKeepsAdjacencyArm(t *testing.T) {
	if r := Parse(pageZeroFixture("0x000000010d400000")); r.Verdict == "null-deref-dos" {
		t.Fatalf("FAR above 4 GiB must not be classified by the __PAGEZERO rule, got %q", r.Verdict)
	}
}
