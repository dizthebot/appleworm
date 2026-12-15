package ips

import (
	"fmt"
	"testing"
)

const testDextPath = "/System/Library/DriverExtensions/com.apple.DriverKit-ExampleWLAN.dext/com.apple.DriverKit-ExampleWLAN"

// rungIPS is a two-line .ips (header + body) whose faulting thread carries the given ESR/FAR/PC.
func rungIPS(procName, procPath, subtype string, esr, far, pc uint64) string {
	return fmt.Sprintf(`{"bug_type":"309","name":%q}
{"procName":%q,"procPath":%q,"userID":270,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","subtype":%q},"faultingThread":0,"threads":[{"triggered":true,"frames":[{"imageOffset":36,"symbol":"VictimLeaf","imageIndex":0}],"threadState":{"x":[{"value":%d}],"pc":{"value":%d},"far":{"value":%d},"esr":{"value":%d}}}],"usedImages":[{"name":"Victim"}]}`,
		procName, procName, procPath, subtype, far-0x18, pc, far, esr)
}

// Apple paid a DriverKit capture at the userspace tier and docked report accuracy because the
// package called it a kernel Target Flag: a .dext is a sandboxed userspace service, whatever its
// bundle name says. The parser must expose that as a typed field so no gate infers privilege from
// a component name.
func TestExecDomainDriverKitDextIsUserspace(t *testing.T) {
	r := Parse(rungIPS("com.apple.DriverKit-ExampleWLAN", testDextPath, "KERN_INVALID_ADDRESS at 0xbf60e7fa45741446", 0x92000004, 0xbf60e7fa45741446, 0x190e3483c))
	if r.ExecDomain != ExecDomainDriverKit {
		t.Fatalf("dext victim: ExecDomain=%q, want %q", r.ExecDomain, ExecDomainDriverKit)
	}
	if ExecDomainIsKernel(r.ExecDomain) {
		t.Fatal("a DriverKit dext crash must never read as kernel domain")
	}
}

func TestExecDomainKernelPanic(t *testing.T) {
	r := Parse("{\"bug_type\":\"210\"}\n{\"panicString\":\"panic(cpu 0): Kernel data abort\"}")
	if r.ExecDomain != ExecDomainKernel || !ExecDomainIsKernel(r.ExecDomain) {
		t.Fatalf("kernel panic: ExecDomain=%q, want %q", r.ExecDomain, ExecDomainKernel)
	}
}

func TestExecDomainPlainProcessIsUserspace(t *testing.T) {
	r := Parse(rungIPS("QuickLookUIService", "/System/Library/Frameworks/QuickLookUI.framework/QuickLookUIService", "KERN_INVALID_ADDRESS at 0x00000001a5b18000", 0x92000004, 0x1a5b18000, 0x190e3483c))
	if r.ExecDomain != ExecDomainUserspace {
		t.Fatalf("plain process: ExecDomain=%q, want %q", r.ExecDomain, ExecDomainUserspace)
	}
}

// Apple's ladder (award letter, 2026-10): a load through a corrupted pointer is 64-bit register
// control; the higher tiers need program-counter redirection or a write at a chosen address. The
// faulting-thread access type is the ceiling a crash artifact can prove.
func TestMaxProvableRungFollowsFaultingAccess(t *testing.T) {
	cases := []struct {
		name, subtype string
		esr, far, pc  uint64
		access, rung  string
	}{
		{"load through controlled pointer", "KERN_INVALID_ADDRESS at 0xbf60e7fa45741446", 0x92000004, 0xbf60e7fa45741446, 0x190e3483c, FaultAccessRead, RungRegisterControl},
		{"store at controlled address", "KERN_INVALID_ADDRESS at 0xbf60e7fa45741446", 0x92000044, 0xbf60e7fa45741446, 0x190e3483c, FaultAccessWrite, RungArbitraryWrite},
		{"pac-subtype masks a real store (attacker 0xCAFE marker)", "KERN_INVALID_ADDRESS at 0xcafe0000000040d8 -> 0xffff8000000040d8 (possible pointer authentication failure)", 0x92000044, 0xcafe0000000040d8, 0x190e3483c, FaultAccessWrite, RungArbitraryWrite},
		{"branch to controlled pc", "KERN_INVALID_ADDRESS at 0x0000041414141414", 0x82000006, 0x41414141414, 0x41414141414, FaultAccessExec, RungPCControl},
		{"pac-poisoned branch", "KERN_INVALID_ADDRESS at 0x2000041414141414 -> 0x0000041414141414 (possible pointer authentication failure)", 0x82000006, 0x2000041414141414, 0x2000041414141414, FaultAccessPACFail, RungRegisterControl},
		{"fpac authentication trap", "KERN_INVALID_ADDRESS at 0x0000000000000000", 0x72000000, 0x8, 0x190e3483c, FaultAccessPACFail, RungRegisterControl},
	}
	for _, c := range cases {
		r := Parse(rungIPS("com.apple.DriverKit-ExampleWLAN", testDextPath, c.subtype, c.esr, c.far, c.pc))
		if r.FaultAccess != c.access {
			t.Errorf("%s: FaultAccess=%q, want %q", c.name, r.FaultAccess, c.access)
		}
		if got := r.MaxProvableRung(); got != c.rung {
			t.Errorf("%s: MaxProvableRung=%q, want %q", c.name, got, c.rung)
		}
	}
}

func TestMaxProvableRungUnknownWithoutESR(t *testing.T) {
	r := Parse(`{"procName":"Victim","exception":{"type":"EXC_BAD_ACCESS","subtype":"KERN_INVALID_ADDRESS at 0x41414141"}}`)
	if r.FaultAccess != "" || r.MaxProvableRung() != "" {
		t.Fatalf("no decodable ESR must prove no rung, got access=%q rung=%q", r.FaultAccess, r.MaxProvableRung())
	}
}

func TestKernelPanicFaultAccessFeedsRung(t *testing.T) {
	r := Parse("{\"bug_type\":\"210\"}\n{\"panicString\":\"panic(cpu 0): Kernel data abort. cpsr: 0x60400204 esr: 0x96000047  far: 0xfffffe241032c000\"}")
	if r.ExecDomain != ExecDomainKernel || r.FaultAccess != FaultAccessWrite || r.MaxProvableRung() != RungArbitraryWrite {
		t.Fatalf("kernel store panic: domain=%q access=%q rung=%q", r.ExecDomain, r.FaultAccess, r.MaxProvableRung())
	}
}

func TestRungRankOrdersAppleLadder(t *testing.T) {
	ladder := []string{RungRegisterControl, RungArbitraryRead, RungArbitraryWrite, RungPCControl, RungCodeExec}
	for i := 1; i < len(ladder); i++ {
		if RungRank(ladder[i]) <= RungRank(ladder[i-1]) {
			t.Fatalf("rung %q must outrank %q", ladder[i], ladder[i-1])
		}
	}
	if RungRank("") != 0 || RungRank("bogus") != 0 {
		t.Fatal("unknown rungs must rank 0")
	}
	aliases := map[string]string{
		"register-control": RungRegisterControl,
		"read-address":     RungArbitraryRead,
		"write-address":    RungArbitraryWrite,
		"jump-address":     RungPCControl,
		"PC_Control":       RungPCControl,
		"codeexec":         RungCodeExec,
		"bogus":            "",
	}
	for in, want := range aliases {
		if got := NormalizeRung(in); got != want {
			t.Errorf("NormalizeRung(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestCrashProvesRung(t *testing.T) {
	cases := []struct {
		claimed, proven string
		want            bool
	}{
		{RungPCControl, RungRegisterControl, false},
		{RungArbitraryWrite, RungRegisterControl, false},
		{RungRegisterControl, RungRegisterControl, true},
		{RungArbitraryWrite, RungPCControl, true},
		// A crash at the flag target cannot tell PC control from code execution.
		{RungCodeExec, RungPCControl, true},
		// An arbitrary read is demonstrated by a read-back, so a crash cannot refute it.
		{RungArbitraryRead, RungRegisterControl, true},
		{"", RungRegisterControl, true},
	}
	for _, c := range cases {
		if got := CrashProvesRung(c.claimed, c.proven); got != c.want {
			t.Errorf("CrashProvesRung(%q, %q)=%v, want %v", c.claimed, c.proven, got, c.want)
		}
	}
}

func TestTargetFlagKindForDomain(t *testing.T) {
	domains := map[string]string{
		ExecDomainKernel:    TargetFlagKindCommpageKernel,
		ExecDomainDriverKit: TargetFlagKindCommpageUser,
		ExecDomainUserspace: TargetFlagKindCommpageUser,
		"":                  "",
	}
	for d, want := range domains {
		if got := TargetFlagKindForDomain(d); got != want {
			t.Errorf("TargetFlagKindForDomain(%q)=%q, want %q", d, got, want)
		}
	}
	kinds := map[string]string{
		"Commpage_Kernel":            TargetFlagKindCommpageKernel,
		"commpage-user:jump-address": TargetFlagKindCommpageUser,
		"TCC":                        TargetFlagKindTCC,
		"captured":                   "",
		"":                           "",
	}
	for in, want := range kinds {
		if got := NormalizeTargetFlagKind(in); got != want {
			t.Errorf("NormalizeTargetFlagKind(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestRungLadderIsACopy(t *testing.T) {
	ladder := RungLadder()
	if len(ladder) != 5 || ladder[0] != RungRegisterControl || ladder[len(ladder)-1] != RungCodeExec {
		t.Fatalf("RungLadder must expose the ladder lowest-first, got %v", ladder)
	}
	ladder[0] = "mutated"
	if RungLadder()[0] != RungRegisterControl {
		t.Fatal("RungLadder must return a copy")
	}
}
