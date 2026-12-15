package ips

import (
	"path"
	"strings"
)

// Typed privilege domain and primitive rung of a crash artifact.
//
// Apple prices a memory-corruption report by WHERE the fault ran and HOW MUCH control the runtime
// evidence proves (award letter, 2026-10, Wireless Proximity): a capture inside a sandboxed DriverKit
// userspace service is not a kernel capture, and a load through a corrupted pointer is 64-bit
// register control, not program-counter redirection or an arbitrary write at a chosen address. Both
// facts are decoded here from structured producer fields (procPath, faulting-thread ESR, exception
// subtype) so no gate infers privilege or control from a component name or from report wording.

const (
	ExecDomainKernel    = "kernel"
	ExecDomainDriverKit = "driverkit" // a DriverKit extension: a sandboxed USERSPACE service
	ExecDomainUserspace = "userspace"

	FaultAccessRead    = "read"     // Data Abort, WnR=0
	FaultAccessWrite   = "write"    // Data Abort, WnR=1
	FaultAccessExec    = "exec"     // Instruction Abort: the PC itself landed on the fault address
	FaultAccessPACFail = "pac-fail" // pointer authentication rejected the forged pointer

	// driverKitBundleExt is the bundle extension of a DriverKit extension. A process whose procPath
	// runs from inside such a bundle is a userspace driver, never the kernel.
	driverKitBundleExt = ".dext"
)

// ExecDomainIsKernel reports whether a typed domain is kernel privilege.
func ExecDomainIsKernel(domain string) bool { return domain == ExecDomainKernel }

// execDomainForProcPath derives the domain of a userspace crash from its procPath segments.
func execDomainForProcPath(procPath string) string {
	for _, seg := range strings.Split(procPath, "/") {
		if strings.EqualFold(path.Ext(seg), driverKitBundleExt) {
			return ExecDomainDriverKit
		}
	}
	return ExecDomainUserspace
}

// esrFaultAccess decodes an ESR_EL1 value into the typed faulting access. pacRejected is the
// producer's own pointer-authentication verdict (exception subtype); with FEAT_FPAC the
// authentication instruction itself traps with EC 0x1C.
func esrFaultAccess(esr uint64, pacRejected bool) string {
	ec := (esr >> 26) & 0x3f
	// FEAT_FPAC: the authentication instruction itself traps (EC 0x1c) -- an unambiguous PAC fault.
	if ec == 0x1c {
		return FaultAccessPACFail
	}
	// Instruction Abort: PC landed on the fault address. A forged/poisoned CODE pointer that
	// authentication rejected is a PAC-poisoned branch (register control), not clean PC control,
	// so the producer's PAC verdict still wins for an instruction abort.
	if esrInstructionAbortVal(esr) {
		if pacRejected {
			return FaultAccessPACFail
		}
		return FaultAccessExec
	}
	// Data Abort: the ESR WnR bit is the hard faulting-access fact and OVERRIDES the crash
	// reporter's cosmetic "(possible pointer authentication failure)" subtype, which fires merely
	// because the forged FAR has high bits set (e.g. an attacker 0xCAFE marker on a non-ptrauth
	// struct field). Without FEAT_FPAC a rejected auth poisons the pointer and faults on USE as an
	// ordinary Data Abort, so the ESR still carries the true access: a store (WnR=1) is an
	// arbitrary-write candidate, a load (WnR=0) is register control -- never downgraded to pac-fail
	// by the subtype guess alone (structured signal over substring match -- core rulebook HARD RULE).
	if isRead, known := esrReadFaultVal(esr); known {
		if isRead {
			return FaultAccessRead
		}
		return FaultAccessWrite
	}
	// Not FPAC, not an instruction abort, and no decodable Data-Abort WnR: fall back to the
	// producer's pointer-authentication verdict.
	if pacRejected {
		return FaultAccessPACFail
	}
	return ""
}

// subtypeReportsPACFailure reads the crash reporter's own pointer-authentication annotation.
func subtypeReportsPACFailure(subtype string) bool {
	return strings.Contains(strings.ToLower(subtype), "pointer authentication")
}

// Apple's memory-corruption primitive ladder, lowest award first. A Target Flag capture is priced
// by the rung it proves, so the ladder is defined once here and every gate ranks against it.
const (
	RungRegisterControl = "register-control"
	RungArbitraryRead   = "arbitrary-read"
	RungArbitraryWrite  = "arbitrary-write"
	RungPCControl       = "pc-control"
	RungCodeExec        = "code-exec"
)

var rungLadder = []string{RungRegisterControl, RungArbitraryRead, RungArbitraryWrite, RungPCControl, RungCodeExec}

// rungAliases maps the Target Flag check names used by Apple's flag harness and by earlier
// FLAG_CAPTURED=<kind>:<check> markers onto the ladder.
var rungAliases = map[string]string{
	"register":       RungRegisterControl,
	"register-value": RungRegisterControl,
	"gpr-control":    RungRegisterControl,
	"read":           RungArbitraryRead,
	"read-address":   RungArbitraryRead,
	"write":          RungArbitraryWrite,
	"write-address":  RungArbitraryWrite,
	"pc":             RungPCControl,
	"jump-address":   RungPCControl,
	"codeexec":       RungCodeExec,
	"code-execution": RungCodeExec,
}

// RungLadder returns a copy of the ladder, lowest award first.
func RungLadder() []string { return append([]string(nil), rungLadder...) }

// NormalizeRung maps a rung name or alias onto the ladder; "" when it is not a rung.
func NormalizeRung(s string) string {
	k := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", "-")
	for _, r := range rungLadder {
		if k == r {
			return r
		}
	}
	return rungAliases[k]
}

// RungRank is the 1-based ladder position of a rung (0 when unknown), so callers compare rungs
// without re-typing the ladder.
func RungRank(s string) int {
	n := NormalizeRung(s)
	for i, r := range rungLadder {
		if n != "" && n == r {
			return i + 1
		}
	}
	return 0
}

// MaxProvableRung is the highest ladder rung this crash artifact can prove on its own: a load
// through a controlled pointer (or a forged pointer that authentication rejected) is register
// control, a store is an arbitrary-write candidate, and an Instruction Abort is PC control. An
// arbitrary READ needs a read-back of the leaked value, which no crash carries. "" when the
// faulting access was not decodable or the process never ran its own code.
func (r Report) MaxProvableRung() string {
	if r.LaunchFailure {
		return ""
	}
	switch r.FaultAccess {
	case FaultAccessExec:
		return RungPCControl
	case FaultAccessWrite:
		return RungArbitraryWrite
	case FaultAccessRead, FaultAccessPACFail:
		return RungRegisterControl
	}
	return ""
}

// CrashProvesRung reports whether a crash artifact proving `proven` backs a claim of `claimed`.
// An arbitrary read is demonstrated by a read-back of the leaked value, so no crash refutes it;
// and a crash at the flag target cannot tell PC control from code execution, so a code-exec claim
// is checked against PC control.
func CrashProvesRung(claimed, proven string) bool {
	c := NormalizeRung(claimed)
	if c == "" || c == RungArbitraryRead {
		return true
	}
	need := RungRank(c)
	if pc := RungRank(RungPCControl); need > pc {
		need = pc
	}
	return RungRank(proven) >= need
}

// Target Flag families. A commpage flag is captured in the privilege domain the fault ran in.
const (
	TargetFlagKindCommpageUser   = "commpage-user"
	TargetFlagKindCommpageKernel = "commpage-kernel"
	TargetFlagKindTCC            = "tcc"
)

// NormalizeTargetFlagKind maps a flag family, optionally suffixed with its check
// (`commpage-user:jump-address`), onto a family constant; "" when it is not a family.
func NormalizeTargetFlagKind(s string) string {
	k := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", "-")
	if i := strings.IndexByte(k, ':'); i >= 0 {
		k = k[:i]
	}
	switch k {
	case TargetFlagKindCommpageUser, TargetFlagKindCommpageKernel, TargetFlagKindTCC:
		return k
	}
	return ""
}

// TargetFlagKindForDomain is the commpage flag family a crash in the given domain captures.
func TargetFlagKindForDomain(domain string) string {
	switch domain {
	case ExecDomainKernel:
		return TargetFlagKindCommpageKernel
	case ExecDomainDriverKit, ExecDomainUserspace:
		return TargetFlagKindCommpageUser
	}
	return ""
}
