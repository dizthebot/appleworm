package ips

import (
	"strings"
	"testing"
)

func TestVerdicts(t *testing.T) {
	cases := []struct {
		name, raw, wantVerdict, wantFAR string
	}{
		{"null-deref", `"procName":"X" "signal":"SIGSEGV" KERN_INVALID_ADDRESS at 0x0000000000000008`, "null-deref-dos", "0x0000000000000008"},
		{"wilderness", `"procName":"qlmanage" "signal":"SIGSEGV" KERN_INVALID_ADDRESS at 0xbeef0000c0de0000 ... vmRegionInfo: 0xbeef0000c0de0000 is not in any region; bytes after unmapped`, "wilderness-dos", "0xbeef0000c0de0000"},
		{"candidate", `"procName":"HydraRenderingService" "signal":"SIGSEGV" KERN_INVALID_ADDRESS at 0x000000012a4c0000 vmRegionInfo: MALLOC_LARGE 0x000000012a400000-0x000000012a500000`, "controlled-write-candidate", "0x000000012a4c0000"},
		{"no-far", `"procName":"Y" "signal":"SIGABRT"`, "no-far", ""},
		{"abort-dos-terminate", `"procName":"coreaudiod" "signal":"SIGABRT" std::terminate() libc++abi.dylib _objc_terminate DictionaryBase::GetValueForKey`, "abort-dos", ""},
		{"stack-chk-preserved", `"procName":"Z" "signal":"SIGABRT" __stack_chk_fail`, "no-far", ""},
	}
	for _, c := range cases {
		r := Parse(c.raw)
		if r.Verdict != c.wantVerdict {
			t.Errorf("%s: verdict=%q want %q (reason: %s)", c.name, r.Verdict, c.wantVerdict, r.Reason)
		}
		if r.FAR != c.wantFAR {
			t.Errorf("%s: FAR=%q want %q", c.name, r.FAR, c.wantFAR)
		}
	}
}

func TestPACInstructionAbortIsNotWriteCandidate(t *testing.T) {
	raw := `{"bug_type":"309","procName":"usdcat"}
{"procName":"usdcat","procPath":"/usr/bin/usdcat","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGKILL","subtype":"KERN_INVALID_ADDRESS at 0x14188002859838d4 -> 0x00000002859838d4 (possible pointer authentication failure)"},"termination":{"namespace":"PAC_EXCEPTION"},"faultingThread":0,"threads":[{"threadState":{"far":{"value":1448048028519250132},"esr":{"value":2181038084,"description":"(Instruction Abort) Translation fault"}},"frames":[{"symbol":"pxrInternal__aapl__pxrReserved__::Tf_DiagnosticHelper::IssueWarning(char const*, ...) const"}]}],"usedImages":[{"name":"libusd_ms"}],"osVersion":{"train":"macOS 26.5.2","build":"25F84"},"vmRegionInfo":"MALLOC __DATA"}`
	r := Parse(raw)
	if r.Verdict != "pac-control-flow-crash" {
		t.Fatalf("PAC instruction abort verdict=%q want pac-control-flow-crash; reason=%s", r.Verdict, r.Reason)
	}
	if r.IsWriteCandidate() {
		t.Fatalf("PAC instruction abort must not be a write candidate")
	}
}

func TestTriggeredThreadESRBeatsUnrelatedInstructionAbort(t *testing.T) {
	raw := `{"bug_type":"309","procName":"ImageIOXPCService"}
{"procName":"ImageIOXPCService","procPath":"\/System\/Library\/Frameworks\/ImageIO.framework\/Versions\/A\/XPCServices\/ImageIOXPCService.xpc\/Contents\/MacOS\/ImageIOXPCService","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGBUS","subtype":"KERN_PROTECTION_FAILURE at 0x000000012a4c0000"},"threads":[{"threadState":{"far":{"value":4096},"esr":{"value":2181038084,"description":"(Instruction Abort) Translation fault"}},"frames":[{"symbol":"localeconv"}]},{"triggered":true,"threadState":{"far":{"value":5004591104},"esr":{"value":2449473604,"description":"(Data Abort) byte write Translation fault"}},"frames":[{"symbol":"nv::DecompressETC_EAC(unsigned char const*, unsigned long, unsigned char*, unsigned int, unsigned int, bool)"}]}],"usedImages":[{"name":"ImageIO"}],"osVersion":{"train":"macOS 27.0","build":"26A5425a"},"vmRegionInfo":"0x12a4c0000 is in 0x12a400000-0x12a500000; bytes after start: 786432\n      REGION TYPE                    START - END         [ VSIZE] PRT\/MAX SHRMOD  REGION DETAIL\n--->  MALLOC_LARGE                12a400000-12a500000    [ 1024K] rw-\/rwx SM=PRV"}`
	r := Parse(raw)
	if r.Verdict != "controlled-write-candidate" {
		t.Fatalf("triggered data-write thread verdict=%q want controlled-write-candidate; reason=%s", r.Verdict, r.Reason)
	}
	if r.FaultingFn != "nv::DecompressETC_EAC(unsigned char const*, unsigned long, unsigned char*, unsigned int, unsigned int, bool)" {
		t.Fatalf("faulting_fn=%q, want triggered thread leaf", r.FaultingFn)
	}
	if r.FAR != "0x12a4c0000" {
		t.Fatalf("FAR=%q, want triggered thread FAR", r.FAR)
	}
}

func TestProcAndWriteCandidate(t *testing.T) {
	r := Parse(`"procName":"HydraRenderingService" KERN_INVALID_ADDRESS at 0x000000012a4c0000 MALLOC_TINY 0x000000012a400000-`)
	if r.Proc != "HydraRenderingService" {
		t.Fatalf("proc=%q", r.Proc)
	}
	if !r.IsWriteCandidate() {
		t.Fatalf("MALLOC-adjacent FAR must be a write candidate, got %q", r.Verdict)
	}
	if Parse(`at 0x10`).IsWriteCandidate() {
		t.Fatalf("null-deref must NOT be a write candidate")
	}
}

func TestVerdictHugeFAROOMIsWilderness(t *testing.T) {
	// A tens-of-GB FAR with NO allocation adjacency is the dimprod/undersized-alloc OOM
	// signature (decode computed a multi-GB offset and walked into unmapped VA): attacker
	// controls the bytes, not the destination = recoverable DoS, NOT a needs-triage write
	// candidate. This is the matrixmixmap-dimprod reward-5 false positive (FAR ~53 GB).
	r := Parse(`"procName":"exr" "signal":"SIGSEGV" KERN_INVALID_ADDRESS at 0xc83c080b0`)
	if r.Verdict != "wilderness-dos" {
		t.Fatalf("huge-FAR OOM must be wilderness-dos, got %q (%s)", r.Verdict, r.Reason)
	}
	if r.IsWriteCandidate() {
		t.Fatalf("huge-FAR OOM must NOT be a write candidate")
	}
	// Control: malloc-adjacency still wins (checked before the huge-FAR rule).
	if Parse(`KERN_INVALID_ADDRESS at 0x000000012a4c0000 MALLOC_TINY 0x000000012a400000-`).Verdict != "controlled-write-candidate" {
		t.Fatalf("malloc-adjacent FAR must stay a controlled-write-candidate")
	}
}

func TestSelfHarnessRedactionProof(t *testing.T) {
	// OE900000000025 regression: Apple redacts /Users/<name>/... to /Users/USER/*/..., so the
	// appleworm substring is gone from a real .ips. A redacted userland CLI binary must still
	// be classified self-harness (our PoC), not a distinct Apple target.
	redacted := `"procName":"ext_chan_harness_nohandler" "procPath":"/Users/USER/*/ext_chan_harness_nohandler" KERN_INVALID_ADDRESS at 0x000000012a4c0000 MALLOC_TINY 0x000000012a400000-`
	if !Parse(redacted).SelfHarness {
		t.Fatalf("redacted userland CLI harness must be SelfHarness=true")
	}
	// Non-redacted workspace path still matches.
	if !Parse(`"procPath":"/Users/example/appleworm/work/x/poc" at 0x12a4c0000`).SelfHarness {
		t.Fatalf("explicit appleworm path must be SelfHarness=true")
	}
	// A real Apple system target is NOT self-harness.
	if Parse(`"procName":"qlmanage" "procPath":"/usr/bin/qlmanage" at 0x12a4c0000`).SelfHarness {
		t.Fatalf("Apple system binary must NOT be SelfHarness")
	}
	// A .app bundle (possible real target / operator sandboxed repro) is NOT auto-suppressed.
	if Parse(`"procPath":"/Users/USER/*/Foo.app/Contents/MacOS/Foo" at 0x12a4c0000`).SelfHarness {
		t.Fatalf(".app bundle must NOT be auto SelfHarness")
	}
	// Fail-open: no procPath parsed leaves SelfHarness false.
	if Parse(`"procName":"Z" at 0x12a4c0000`).SelfHarness {
		t.Fatalf("missing procPath must leave SelfHarness false")
	}
}

func TestVerdictReadFaultNotWrite(t *testing.T) {
	// §9f: a Data Abort with ESR WnR=0 is a LOAD = OOB read, even when the FAR is malloc-adjacent.
	// ESR 0x92000044 (=2449473604) = data abort, WnR=1 (write); 0x92000004 (=2449473540) = WnR=0 (read).
	read := `"procName":"X" KERN_INVALID_ADDRESS at 0x000000012a4c0000 MALLOC_TINY 0x000000012a400000- "esr":{"value":2449473540}`
	if v := Parse(read).Verdict; v != "oob-read-dos" {
		t.Fatalf("WnR=0 malloc-adjacent must be oob-read-dos, got %q", v)
	}
	if Parse(read).IsWriteCandidate() {
		t.Fatalf("a read fault must NOT be a write candidate")
	}
	// Control: WnR=1 (write) at the same malloc-adjacent FAR stays a controlled-write-candidate, and the
	// reason must DISCLOSE that the store was ESR-confirmed (WnR=1), not merely FAR-adjacent.
	write := `"procName":"X" KERN_INVALID_ADDRESS at 0x000000012a4c0000 MALLOC_TINY 0x000000012a400000- "esr":{"value":2449473604}`
	rw := Parse(write)
	if rw.Verdict != "controlled-write-candidate" {
		t.Fatalf("WnR=1 malloc-adjacent must stay controlled-write-candidate, got %q", rw.Verdict)
	}
	if !strings.Contains(rw.Reason, "WnR=1") || !strings.Contains(rw.Reason, "CONFIRMED") {
		t.Fatalf("WnR=1 write-candidate reason must disclose the confirmed store provenance, got %q", rw.Reason)
	}
	// Undetermined: a malloc-adjacent FAR with NO parseable ESR (redacted/symbolicated report) is still a
	// write candidate (so a real userspace OOB write is not under-claimed), but the reason must disclose
	// that read-vs-write was NOT decoded, so a reviewer does not treat the write as ESR-confirmed.
	undet := `"procName":"X" KERN_INVALID_ADDRESS at 0x000000012a4c0000 MALLOC_TINY 0x000000012a400000-`
	ru := Parse(undet)
	if ru.Verdict != "controlled-write-candidate" {
		t.Fatalf("no-ESR malloc-adjacent must stay controlled-write-candidate (no under-claim), got %q", ru.Verdict)
	}
	if !strings.Contains(ru.Reason, "NOT decoded") || !strings.Contains(ru.Reason, "UNCONFIRMED") {
		t.Fatalf("no-ESR write-candidate reason must disclose read-vs-write was not decoded, got %q", ru.Reason)
	}
}

func TestVerdictControlledAddressReadIsNotCollapsedToDoS(t *testing.T) {
	// A load through an attacker-pattern pointer is a controlled-address read primitive,
	// not a generic guard-page OOB read. It is still not a write candidate.
	controlled := `"procName":"ImageIOXPCService" KERN_INVALID_ADDRESS at 0x4141414141414149 "esr":{"value":2449473540}`
	r := Parse(controlled)
	if r.Verdict != "controlled-read-candidate" {
		t.Fatalf("attacker-pattern WnR=0 FAR verdict=%q want controlled-read-candidate; reason=%s", r.Verdict, r.Reason)
	}
	if r.IsWriteCandidate() {
		t.Fatalf("controlled-address read must not be mislabeled a write candidate")
	}

	// Opposite edge: a normal high-address read fault remains generic OOB-read DoS.
	ordinary := `"procName":"ImageIOXPCService" KERN_INVALID_ADDRESS at 0x000000012a4c0000 "esr":{"value":2449473540}`
	if v := Parse(ordinary).Verdict; v != "oob-read-dos" {
		t.Fatalf("ordinary WnR=0 FAR must stay oob-read-dos, got %q", v)
	}
	poison := `"procName":"ImageIOXPCService" KERN_INVALID_ADDRESS at 0xfffffffffffffff9 "esr":{"value":2449473540}`
	if v := Parse(poison).Verdict; v != "oob-read-dos" {
		t.Fatalf("non-printable poison WnR=0 FAR must stay oob-read-dos, got %q", v)
	}
}

// TestSelfHarnessJSONEscapedPath locks the 2026-06-14 gate miss: a real JSON .ips encodes procPath
// with escaped slashes ("\/private\/tmp\/rb7"), so the "/private/tmp/" userland-prefix fallback missed
// and SelfHarness was FALSE for the AppleH264SW rb7 self-crash. Every prior self-harness test used
// UN-escaped raw paths, so none exercised the form a shipping crash reporter actually emits.
func TestSelfHarnessJSONEscapedPath(t *testing.T) {
	if !Parse(`"procName":"rb7" "procPath":"\/private\/tmp\/rb7" at 0x12a4c0000`).SelfHarness {
		t.Fatalf("JSON-escaped /private/tmp PoC procPath must be SelfHarness")
	}
	if Parse(`"procName":"qlmanage" "procPath":"\/usr\/bin\/qlmanage" at 0x12a4c0000`).SelfHarness {
		t.Fatalf("JSON-escaped /usr/bin Apple binary must NOT be SelfHarness")
	}
	if Parse(`"procPath":"\/Applications\/Foo.app\/Contents\/MacOS\/Foo" at 0x12a4c0000`).SelfHarness {
		t.Fatalf("JSON-escaped .app victim must NOT be SelfHarness")
	}
}

func TestVerdictProvesNoPrimitiveKeepsConvertibleNeighbors(t *testing.T) {
	for _, verdict := range []string{"launch-abort-dos", "null-deref-dos", "abort-dos", "trap-abort-dos"} {
		if !VerdictProvesNoPrimitive(verdict) {
			t.Fatalf("verdict %q must be terminal for crash-artifact conversion", verdict)
		}
	}
	for _, verdict := range []string{
		"controlled-write-candidate", "controlled-read-candidate", "oob-read-dos",
		"wilderness-dos", "mitigation-detected-dos", "pac-control-flow-crash",
		"kernel-panic", "needs-triage", "no-far", "",
	} {
		if VerdictProvesNoPrimitive(verdict) {
			t.Fatalf("verdict %q remains convertible or unclassified and must not be folded", verdict)
		}
	}
}

// Both real producer spellings must classify as a kernel panic. The panic *contents* payload
// verify-vm persists uses snake_case "panic_string" and carries no bug_type header line; keying
// only on camelCase made it parse as Verdict="needs-triage", i.e. "no kernel crash".
func TestParseKernelPanicBothProducerSpellings(t *testing.T) {
	for name, raw := range map[string]string{
		"panicString": `{"bug_type":"210","os_version":"macOS 27.0 (26A5421a)"}
{"panicString":"panic(cpu 3 caller 0xfffffe001cea1b1c): zone bound checks @zalloc.c:1272\ncom.apple.filesystems.smbfs(7.0) SMBFS::smbfs_update_symlink_cache\n"}`,
		"panic_string": `{"files_to_attach":["\/Library\/Logs\/DiagnosticReports\/panic-full-2026-08-30-200002.0002.panic"],"panic_string":"panic(cpu 3 caller 0xfffffe001bbadb1c): zone bound checks @zalloc.c:1272\ncom.apple.filesystems.smbfs(7.0) SMBFS::smbfs_update_symlink_cache\n"}`,
	} {
		r := Parse(raw)
		if r.Verdict != "kernel-panic" {
			t.Fatalf("%s: verdict = %q, want kernel-panic", name, r.Verdict)
		}
		if r.Proc != "kernel" {
			t.Fatalf("%s: proc = %q, want kernel", name, r.Proc)
		}
		if r.Reason == "" {
			t.Fatalf("%s: reason empty, want the panic line", name)
		}
	}
	// Opposite edge: a userspace report must not be reclassified as a kernel panic.
	r := Parse(`{"procName":"qlmanage","procPath":"\/usr\/bin\/qlmanage","faultingThread":0,"threads":[{"threadState":{"far":{"value":5004853248}}}]}`)
	if r.Verdict == "kernel-panic" {
		t.Fatal("userspace report misclassified as kernel-panic")
	}
}

// An UNSYMBOLICATED guest kernel panic (RELEASE_ARM64_VMAPPLE, the shape verify-vm captures) has
// no C++ Class::method in its panic string, so reKernSym misses and FaultingFn used to stay "".
// findingSig then fell back to the FAR component -- and an ASSERTION panic has no FAR by
// construction -- collapsing the crash signature to "crash|<surface>|". Every later
// unsymbolicated kernel panic on that surface deduped against the first and was silently dropped.
//
// Fixtures are the real 2026-09-03 NFSv4.1 mbuf double-free captured TWICE at different KASLR
// slides (evidence SHA256SUMS-panic-20260903.txt). Slide invariance is the whole point: both must
// resolve to the same kext-relative leaf.
const panicUnsymNFSSlideA = `{"bug_type":"210","os_version":"macOS 27.0 (26A5425a)"}
{"kernel":"Darwin Kernel Version 27.0.0: root:xnu-13432.1.9~3\/RELEASE_ARM64_VMAPPLE","panicString":"panic(cpu 2 caller 0xfffffe0014590070): m_free: freeing an already freed mbuf @uipc_mbuf.c:1601\nDebugger message: panic\nOS version: 26A5425a\nKernel slide:      0x000000000a0e8000\nBacktrace (CPU 2), panicked thread: 0xfffffe39472ac540\n          lr: 0xfffffe0013f868d0  fp: 0xfffffe8fa2b3b1f0\n          lr: 0xfffffe00141058c0  fp: 0xfffffe8fa2b3b260\n          lr: 0xfffffe0014103a14  fp: 0xfffffe8fa2b3b2d0\n          lr: 0xfffffe0014590070  fp: 0xfffffe8fa2b3b340\n          lr: 0xfffffe0013e06f90  fp: 0xfffffe8fa2b3b3b0\nKernel Extensions in backtrace:\n         com.apple.filesystems.nfs(1.0)[541F6EAB-5A1B-3B22-9B78-C868E432AC22]@0xfffffe0013dbdac0->0xfffffe0013e5cf9f\n            dependency: com.apple.kec.corecrypto(27.0)[E2920D4E-CCAA-3728-8932-37BE033F0D10]@0xfffffe0013d29940->0xfffffe0013d97573\n"}`

const panicUnsymNFSSlideB = `{"bug_type":"210","os_version":"macOS 27.0 (26A5425a)"}
{"kernel":"Darwin Kernel Version 27.0.0: root:xnu-13432.1.9~3\/RELEASE_ARM64_VMAPPLE","panicString":"panic(cpu 5 caller 0xfffffe001c180070): m_free: freeing an already freed mbuf @uipc_mbuf.c:1601\nDebugger message: panic\nOS version: 26A5425a\nKernel slide:      0x0000000011cd8000\nBacktrace (CPU 5), panicked thread: 0xfffffe39472ac540\n          lr: 0xfffffe001bb768d0  fp: 0xfffffe8fa2b3b1f0\n          lr: 0xfffffe001bcf58c0  fp: 0xfffffe8fa2b3b260\n          lr: 0xfffffe001bcf3a14  fp: 0xfffffe8fa2b3b2d0\n          lr: 0xfffffe001c180070  fp: 0xfffffe8fa2b3b340\n          lr: 0xfffffe001b9f6f90  fp: 0xfffffe8fa2b3b3b0\nKernel Extensions in backtrace:\n         com.apple.filesystems.nfs(1.0)[541F6EAB-5A1B-3B22-9B78-C868E432AC22]@0xfffffe001b9adac0->0xfffffe001ba4cf9f\n            dependency: com.apple.kec.corecrypto(27.0)[E2920D4E-CCAA-3728-8932-37BE033F0D10]@0xfffffe001b919940->0xfffffe001b987573\n"}`

func TestParseUnsymbolicatedKernelPanicYieldsSlideInvariantKextLeaf(t *testing.T) {
	a, b := Parse(panicUnsymNFSSlideA), Parse(panicUnsymNFSSlideB)
	const want = "com.apple.filesystems.nfs+0x494d0"
	for name, r := range map[string]Report{"slideA": a, "slideB": b} {
		if r.Verdict != "kernel-panic" {
			t.Fatalf("%s: verdict = %q, want kernel-panic", name, r.Verdict)
		}
		if r.FaultingFn != want {
			t.Fatalf("%s: faulting_fn = %q, want %q — an unsymbolicated panic must still name a leaf, "+
				"or findingSig collapses to crash|<surface>| and dedups distinct kernel bugs away", name, r.FaultingFn, want)
		}
	}
	// Slide invariance is what makes the leaf usable as a dedup signature.
	if a.FaultingFn != b.FaultingFn {
		t.Fatalf("same bug at two KASLR slides produced different leaves: %q vs %q", a.FaultingFn, b.FaultingFn)
	}
	// A FAR must NOT be fabricated: an assertion panic legitimately has none.
	if a.FAR != "" {
		t.Fatalf("assertion panic must carry no fabricated FAR, got %q", a.FAR)
	}
}

func TestParseKernelPanicLeafFailsClosedAndKeepsSymbolWhenPresent(t *testing.T) {
	// Opposite edge 1: a SYMBOLICATED panic keeps returning the C++ symbol, not a kext offset.
	sym := Parse(panicFullFixtureForIPSTest)
	if sym.FaultingFn != "SMBFS::smbfs_update_symlink_cache" {
		t.Fatalf("symbolicated panic leaf = %q, want the Class::method symbol", sym.FaultingFn)
	}
	// Opposite edge 2: no "Kernel Extensions in backtrace" block => no leaf, never a fabricated one.
	noKext := Parse(`{"bug_type":"210"}
{"panicString":"panic(cpu 1 caller 0xfffffe0014590070): m_free: freeing an already freed mbuf @uipc_mbuf.c:1601\n          lr: 0xfffffe0013f868d0  fp: 0xfffffe8fa2b3b1f0\n"}`)
	if noKext.FaultingFn != "" {
		t.Fatalf("panic with no kext ranges must yield no leaf, got %q", noKext.FaultingFn)
	}
	// Opposite edge 3: kext ranges present but NO frame lands inside one => fail closed.
	outOfRange := Parse(`{"bug_type":"210"}
{"panicString":"panic(cpu 1 caller 0xfffffe0014590070): assert failed @foo.c:1\n          lr: 0xfffffe0099999999  fp: 0xfffffe8fa2b3b1f0\nKernel Extensions in backtrace:\n         com.apple.filesystems.nfs(1.0)[541F6EAB-5A1B-3B22-9B78-C868E432AC22]@0xfffffe0013dbdac0->0xfffffe0013e5cf9f\n"}`)
	if outOfRange.FaultingFn != "" {
		t.Fatalf("no in-range frame must yield no leaf, got %q", outOfRange.FaultingFn)
	}
}

// TestKernelFaultAttributionDistinguishesPCfromReturnAddress is the RED case from the AppleRAID
// contenthint producer-bug panic (quarantined 2026-10-05, package 1791172800). The fault PC was in a
// shared kalloc helper OUTSIDE the AppleRAID image, but a deep backtrace `lr` landed in the AppleRAID
// range, so FaultingFn was attributed AppleRAID+0x1e00 — making a producer-corrupted crash look like
// the vulnerable AppleRAID leaf faulted on the faulting thread. The typed attribution field now makes
// that distinction machine-visible so a Gate-0 crash gate never mistakes a caller return address for
// the faulting leaf.
func TestKernelFaultAttributionDistinguishesPCfromReturnAddress(t *testing.T) {
	const kextBlock = `\nKernel Extensions in backtrace:\n         AppleRAID(5.1)[4A01509A-4C02-3E53-A64F-D45A2FE08FE9]@0xfffffe001ec38110->0xfffffe001ec55d0f\n`

	// GREEN: the fault PC itself lands inside the AppleRAID range => attribution "fault-pc", the
	// strong GATE-0-valid signal that the vulnerable function is on the faulting thread.
	pcInRange := Parse(`{"bug_type":"210"}
{"panicString":"panic(cpu 2 caller 0xfffffe0020da092c): Kernel data abort. at pc 0xfffffe001ec39f10, lr 0xfffffe001ec39ec8\n          lr: 0xfffffe001ec39f10  fp: 0xfffffe8fa2b3b1f0` + kextBlock + `"}`)
	if pcInRange.FaultingFn != "AppleRAID+0x1e00" {
		t.Fatalf("fault-pc-in-range leaf = %q, want AppleRAID+0x1e00", pcInRange.FaultingFn)
	}
	if pcInRange.KernelFaultAttribution != "fault-pc" {
		t.Fatalf("fault-pc-in-range attribution = %q, want fault-pc", pcInRange.KernelFaultAttribution)
	}

	// RED: the real contenthint panic — fault PC 0x…20bf84a0 is OUTSIDE AppleRAID, only a deep lr lands
	// in range. Same FaultingFn, but attribution MUST flag it as a backtrace return address so the leaf
	// is not trusted as the faulting instruction.
	pcOutOfRange := Parse(`{"bug_type":"210"}
{"panicString":"panic(cpu 2 caller 0xfffffe0020da092c): Kernel data abort. at pc 0xfffffe0020bf84a0, lr 0xfffffe0020bf7ec8\n          lr: 0xfffffe0020482918  fp: 0xfffffe8fa2b3b1f0\n          lr: 0xfffffe001ec39f10  fp: 0xfffffe8fa2b3b260` + kextBlock + `"}`)
	if pcOutOfRange.FaultingFn != "AppleRAID+0x1e00" {
		t.Fatalf("return-address fallback leaf = %q, want AppleRAID+0x1e00", pcOutOfRange.FaultingFn)
	}
	if pcOutOfRange.KernelFaultAttribution != "backtrace-return-address" {
		t.Fatalf("fault-pc-out-of-range attribution = %q, want backtrace-return-address", pcOutOfRange.KernelFaultAttribution)
	}

	// Opposite edge: a symbolicated panic reports attribution "symbolicated".
	sym := Parse(panicFullFixtureForIPSTest)
	if sym.KernelFaultAttribution != "symbolicated" {
		t.Fatalf("symbolicated panic attribution = %q, want symbolicated", sym.KernelFaultAttribution)
	}
}

// panicFullFixtureForIPSTest mirrors the symbolicated smbfs panic already used by the learning
// package's crash-artifact fixtures, kept local so this package has no cross-package dependency.
const panicFullFixtureForIPSTest = `{"bug_type":"210","os_version":"macOS 27.0 (26A5421a)"}
{"panicString":"panic(cpu 3 caller 0xfffffe001cea1b1c): zone bound checks @zalloc.c:1272\nDebugger message: panic\ncom.apple.filesystems.smbfs(7.0) SMBFS::smbfs_update_symlink_cache\n"}`

// TestStackGuardFaultIsNotWriteCandidate is the RED case from five real ImageIOXPCService reports
// (2026-09-06): CoreSVG SVGReader::resolveDefinitions recursion hits the thread guard page. Before
// the fix the single word "malloc" elsewhere in the report promoted it to controlled-write-candidate,
// a Tier-A/B over-claim on what is a recoverable DoS (NEG).
func TestStackGuardFaultIsNotWriteCandidate(t *testing.T) {
	raw := `{"bug_type":"309","proc_name":"ImageIOXPCService"}
{"procName":"ImageIOXPCService","exception":{"codes":"0x0000000000000002, 0x0000000107e03fb0","message":"Could not determine thread index for stack guard region","type":"EXC_BAD_ACCESS","signal":"SIGBUS","subtype":"KERN_PROTECTION_FAILURE at 0x0000000107e03fb0"},"faultingThread":2,"threads":[{"frames":[{"symbol":"SVGReader::resolveDefinitions()"}]}],"vmRegionInfo":"0x107e03fb0 is in 0x107e00000-0x107e04000;  bytes after start: 16304  bytes before end: 79\n      REGION TYPE                    START - END         [ VSIZE] PRT/MAX SHRMOD  REGION DETAIL\n      Guard                       107a8c000-107e00000    [ 3536K] ---/--- SM=NUL  \n--->  Stack Guard                 107e00000-107e04000    [   16K] ---/rwx SM=PRV  \n      Stack                       107e04000-107e8c000    [  544K] rw-/rwx SM=COW  ","legacyInfo":{"threadTriggered":{"queue":"com.apple.main-thread"}},"vmSummary":"MALLOC                     56.0M        3"}`
	r := Parse(raw)
	if r.Verdict != "stack-exhaustion-dos" {
		t.Fatalf("stack-guard fault verdict=%q want stack-exhaustion-dos; reason=%s", r.Verdict, r.Reason)
	}
	if r.IsWriteCandidate() {
		t.Fatalf("stack-guard exhaustion must never be a write candidate (Tier-A/B over-claim)")
	}
	if r.FARRegionType != "Stack Guard" {
		t.Fatalf("FARRegionType=%q want %q", r.FARRegionType, "Stack Guard")
	}
}

// TestHeapWriteCandidateSurvivesAStackGuardRegionElsewhere is the OPPOSITE-EDGE / anti-fold test
// required by GATE 0c: a genuine heap OOB-write candidate whose region map ALSO lists a Stack Guard
// region for some other thread must STILL classify as controlled-write-candidate. This proves the
// new arm keys off the typed FAR-CONTAINING region (the `--->` arrow), not a substring anywhere in
// the report, so it cannot silently fold real write primitives.
func TestHeapWriteCandidateSurvivesAStackGuardRegionElsewhere(t *testing.T) {
	raw := `{"bug_type":"309","proc_name":"HydraRenderingService"}
{"procName":"HydraRenderingService","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","subtype":"KERN_INVALID_ADDRESS at 0x000000012a4c0000"},"faultingThread":0,"vmRegionInfo":"0x12a4c0000 is in 0x12a400000-0x12a500000;  bytes after start: 786432\n      REGION TYPE                    START - END         [ VSIZE] PRT/MAX SHRMOD  REGION DETAIL\n      Stack Guard                 107e00000-107e04000    [   16K] ---/rwx SM=PRV  \n--->  MALLOC_LARGE                12a400000-12a500000    [ 1024K] rw-/rwx SM=PRV  \n      Stack                       107e04000-107e8c000    [  544K] rw-/rwx SM=COW  "}`
	r := Parse(raw)
	if r.Verdict != "controlled-write-candidate" {
		t.Fatalf("heap write candidate verdict=%q want controlled-write-candidate; reason=%s", r.Verdict, r.Reason)
	}
	if !r.IsWriteCandidate() {
		t.Fatalf("a MALLOC_LARGE-contained FAR must remain a write candidate")
	}
	if r.FARRegionType != "MALLOC_LARGE" {
		t.Fatalf("FARRegionType=%q want MALLOC_LARGE (must read the arrow line, not the first region)", r.FARRegionType)
	}
}

// TestDefensiveLockAssertionPanicIsRecoverableDoS is the regression for the UDF getstreamdir race
// (submission 1790297205, red-teamed to HOLD 2026-09-25). The captured .panic is XNU's own
// lock-invariant assertion ("Mutex ... is unexpectedly owned by thread ... @lock_mtx.c:165") — the
// kernel detecting an inconsistent lock state and halting SAFELY = recoverable DoS (NEG). The loop
// classified it as a bare "kernel-panic", which crashIPSProves() treats as a proven Gate-0
// primitive, so it was packaged as a memory-corruption/UAF submission. A defensive lock-invariant
// assertion must classify as its own recoverable-DoS verdict, not as an undifferentiated kernel
// crash primitive.
func TestDefensiveLockAssertionPanicIsRecoverableDoS(t *testing.T) {
	// Verbatim panic string family from evidence/vm25985_udf_lockmtx165_panic_SIPON.panic.
	raw := `{"bug_type":"210","os_version":"macOS 27.0 (26A428)"}
{"panicString":"panic(cpu 0 caller 0xfffffe0018a64994): Mutex 0xfffffe315d823590 is unexpectedly owned by thread 0xfffffe2a8b65f530 @lock_mtx.c:165\ncom.apple.filesystems.udf(2.5) UDFFileNode::FillFileEntry\n"}`
	r := Parse(raw)
	if r.Verdict != "kernel-panic-assertion-dos" {
		t.Fatalf("lock_mtx owner assertion verdict=%q want kernel-panic-assertion-dos; reason=%s", r.Verdict, r.Reason)
	}
	if r.Proc != "kernel" {
		t.Fatalf("proc=%q want kernel", r.Proc)
	}
	low := strings.ToLower(r.Reason)
	if !strings.Contains(low, "recoverable dos") || !strings.Contains(low, "assertion") {
		t.Fatalf("reason must name recoverable DoS + assertion, got %q", r.Reason)
	}
	// LCK_MTX_ASSERT is the same defensive class.
	r2 := Parse(`{"bug_type":"210"}
{"panicString":"panic(cpu 2 caller 0xfffffe00189aa000): LCK_MTX_ASSERT: mutex 0x... not owned by thread @lck_mtx.c:2201\n"}`)
	if r2.Verdict != "kernel-panic-assertion-dos" {
		t.Fatalf("LCK_MTX_ASSERT verdict=%q want kernel-panic-assertion-dos", r2.Verdict)
	}
}

// TestMemoryCorruptionKernelPanicIsNotDowngradedToAssertionDoS is the anti-fold / GATE-0c opposite
// edge: real kernel memory-corruption panics (data abort, zone/allocator guard, double-free) must
// STILL classify as the convertible "kernel-panic" primitive, never be swept into the assertion-DoS
// bucket. A data-abort that also happens to mention a lock frame must NOT be folded — memory
// corruption evidence outranks the lock-assertion signature.
func TestMemoryCorruptionKernelPanicIsNotDowngradedToAssertionDoS(t *testing.T) {
	cases := map[string]string{
		"kernel-data-abort": `{"bug_type":"210"}
{"panicString":"panic(cpu 1 caller 0xfffffe0014590070): Kernel data abort. at pc 0xfffffe00, lr 0xfffffe00\ncom.apple.filesystems.udf(2.5) UDFFileNode::FillFileEntry\n"}`,
		// A data abort whose text also references a mutex frame must still be kernel-panic.
		"data-abort-near-lock": `{"bug_type":"210"}
{"panicString":"panic(cpu 3 caller 0xfffffe00): Kernel data abort. Fault address 0xdeadbeef in lck_mtx_lock\n"}`,
	}
	for name, raw := range cases {
		if r := Parse(raw); r.Verdict != "kernel-panic" {
			t.Fatalf("%s: verdict=%q want kernel-panic (must not fold real corruption to assertion-dos); reason=%s", name, r.Verdict, r.Reason)
		}
	}
}

// TestAssertionDoSStaysConvertible: GATE 0c — a defensive assertion is a recoverable DoS for the
// demonstrated artifact, but the underlying race may still convert to a real primitive, so the
// verdict must NOT be listed in VerdictProvesNoPrimitive (which would kill the conversion queue).
func TestAssertionDoSStaysConvertible(t *testing.T) {
	if VerdictProvesNoPrimitive("kernel-panic-assertion-dos") {
		t.Fatal("kernel-panic-assertion-dos must stay convertible (GATE 0c): not a proven-no-primitive verdict")
	}
}

// TestParseKernelPanicDataAbortWnR: a kernel panic's FAR and WnR live only in the panicString
// register dump (lowercase `esr:`/`far:`), which the kernel branch returned early before ever
// decoding. Without this, a kernel OOB-READ panic could be packaged as a controlled WRITE and the
// quarantine trigger #2 could not discriminate it. Fixtures are the two real AppleRAID/AppleLVMGroup
// captures: initializeVolumes (esr 0x96000047, WnR=1 store) and publishSet (esr 0x96000007, WnR=0 load).
func TestParseKernelPanicDataAbortWnR(t *testing.T) {
	write := `{"bug_type":"210","os_version":"macOS 27.0 (26A428)"}
{"panicString":"panic(cpu 1 caller 0xfffffe002de1492c): Kernel data abort. at pc 0xfffffe002bcc5ddc, lr 0xcdfffe002bcc5dd8\n  x24: 0x0000000000000400 x21: 0x0000000000002000\n  pc:  0xfffffe002bcc5ddc cpsr: 0x60401204         esr: 0x0000000096000047  far: 0xfffffe241032c000\ncom.apple.driver.AppleRAID(5.1) AppleLVMGroup::initializeVolumes\n"}`
	if r := Parse(write); r.KernelFaultAccess != "write" {
		t.Fatalf("WnR=1 kernel data abort must decode KernelFaultAccess=write, got %q (far=%q verdict=%q)", r.KernelFaultAccess, r.FAR, r.Verdict)
	} else if r.FAR != "0xfffffe241032c000" {
		t.Fatalf("kernel panic FAR must be extracted, got %q", r.FAR)
	} else if r.Verdict != "kernel-panic" {
		t.Fatalf("WnR decode must not change the convertible kernel-panic verdict, got %q", r.Verdict)
	}

	read := `{"bug_type":"210","os_version":"macOS 27.0.1 (26A434)"}
{"panicString":"panic(cpu 0 caller 0xfffffe002ea7492c): Kernel data abort. at pc 0xfffffe002c924298, lr 0x71ec7e002c9242d8\n  pc:  0xfffffe002c924298 cpsr: 0x60401204         esr: 0x0000000096000007  far: 0xfffffe29ea3e8000\ncom.apple.driver.AppleRAID(5.1) AppleLVMGroup::publishSet\n"}`
	if r := Parse(read); r.KernelFaultAccess != "read" {
		t.Fatalf("WnR=0 kernel data abort must decode KernelFaultAccess=read (a write-claim package on this artifact is trigger #2), got %q", r.KernelFaultAccess)
	} else if r.Verdict != "kernel-panic" {
		t.Fatalf("read decode must not change the convertible kernel-panic verdict, got %q", r.Verdict)
	}

	// Fail-closed: a non-data-abort panic (zone bound check, no esr register line) must leave
	// KernelFaultAccess empty rather than guessing a direction.
	noesr := `{"bug_type":"210"}
{"panicString":"panic(cpu 3 caller 0xfffffe001cea1b1c): zone bound checks @zalloc.c:1272\ncom.apple.filesystems.smbfs(7.0) SMBFS::smbfs_update_symlink_cache\n"}`
	if r := Parse(noesr); r.KernelFaultAccess != "" {
		t.Fatalf("panic with no ESR register line must leave KernelFaultAccess empty (fail closed), got %q", r.KernelFaultAccess)
	} else if r.Verdict != "kernel-panic" {
		t.Fatalf("no-esr panic verdict=%q want kernel-panic", r.Verdict)
	}
}
