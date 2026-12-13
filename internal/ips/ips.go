// Package ips parses a macOS crash report (.ips, JSON or symbolicated text) into the few fields the
// hunt cares about, and applies the §9d verdict. A memory-WRITE candidate needs a non-NULL FAR in or
// adjacent to mapped memory. A load through an explicit attacker-byte FAR is instead a controlled-
// address READ candidate. FAR=0/tiny is NULL-deref DoS; an uncontrolled unmapped FAR is wilderness
// DoS. Those generic DoS classes are not findings.
package ips

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type Report struct {
	// Simulated reports are non-fatal diagnostics, even when their exception and frames look like a crash.
	Simulated   bool   `json:"is_simulated,omitempty"`
	Proc        string `json:"proc"`
	SelfHarness bool   `json:"self_harness"`
	// UserID is the crashing process's uid from the .ips body. -1 means "not present in the report".
	// Needed because a mitigation-caught trap has no fault address, so privilege of the VICTIM is the
	// signal that distinguishes attacker-bytes-reached-a-root-daemon from an ordinary user-process abort.
	UserID int `json:"user_id"`
	// ParentProc is the crashing process's parent name from the .ips body ("" when not reported).
	// A uid-0 victim whose parent is a shell / elevation tool / script interpreter was launched as
	// root by the harness, so it crosses no privilege boundary (see HarnessLaunchedParent).
	ParentProc string `json:"parent_proc,omitempty"`
	ProcPath   string `json:"proc_path"`
	FaultingFn string `json:"faulting_fn"`
	FAR        string `json:"far"`
	// FARRegionType is the vmRegionInfo REGION TYPE of the region that CONTAINS the FAR (the `--->`
	// arrow line), e.g. "MALLOC_LARGE", "Stack Guard", "VM_ALLOCATE". Typed placement signal so gates
	// reason about where the fault actually landed instead of substring-matching the whole report.
	FARRegionType string `json:"far_region_type,omitempty"`
	// KernelFaultAccess is the decoded WnR of a kernel data-abort panic: "write" (WnR=1, a store),
	// "read" (WnR=0, a load), or "" when the panic is not a Data Abort or carries no parseable ESR.
	// A kernel panic returns early in Parse() (it has no userspace threads[]/FAR shape), so before this
	// field the §9f read-vs-write guard — added after OE900000000025 titled a guard-page `ldr` an "OOB
	// write" — did NOT run on kernel panics at all. The quarantine trigger #2 (report claims a WRITE but
	// the ESR WnR=0) was therefore unenforceable on the entire kernel class. This typed field lets gates
	// discriminate a kernel OOB-READ panic from a controlled-WRITE panic without re-parsing the prose.
	KernelFaultAccess string `json:"kernel_fault_access,omitempty"`
	// KernelFaultAttribution records HOW FaultingFn was resolved on a kernel panic, so a gate can tell
	// whether the named leaf is the actual faulting instruction or merely a caller return address:
	//   "symbolicated"             — a Class::method leaf came straight out of a symbolicated panic.
	//   "fault-pc"                 — FaultingFn is the kext+offset that CONTAINS the fault PC ("at pc 0x…").
	//                                GATE-0 valid: the vulnerable function is genuinely on the faulting thread.
	//   "backtrace-return-address" — the fault PC was NOT inside any declared kext range; FaultingFn is only
	//                                the first backtrace `lr` (a caller return address) that happened to land
	//                                in a kext range. The vulnerable leaf is NOT confirmed on the faulting
	//                                thread — the fault is in another image (often a shared kalloc/copy helper
	//                                or a producer-corrupted path). A crash gate MUST NOT treat this as proof
	//                                that the submitted component's function faulted. Measured 2026-10-05 on
	//                                the AppleRAID-contenthint producer-bug panic (fault PC 0x…20bf84a0 outside
	//                                AppleRAID …ec38110→…ec55d0f, attributed AppleRAID+0x1e00 via a deep lr).
	//   ""                         — not a kernel panic, or no leaf resolved.
	KernelFaultAttribution string `json:"kernel_fault_attribution,omitempty"`
	Signal                 string `json:"signal"`
	ExceptionType          string `json:"exception_type"`
	OSVersion              string `json:"os_version,omitempty"`
	Build                  string `json:"build,omitempty"`
	Verdict                string `json:"verdict"` // controlled-write-candidate | controlled-read-candidate | pac-control-flow-crash | null-deref-dos | oob-read-dos | stack-exhaustion-dos | wilderness-dos | abort-dos | trap-abort-dos | launch-abort-dos | mitigation-detected-dos | kernel-panic | kernel-panic-assertion-dos | needs-triage | no-far
	Reason                 string `json:"reason"`
	// TerminationNamespace is the .ips `termination.namespace` field (DYLD, CODESIGNING, SIGNAL, ...).
	// It is the STRUCTURED signal for "how was this process killed", kept as a typed field so gates key
	// off it instead of substring-matching the reason prose.
	TerminationNamespace string `json:"termination_namespace,omitempty"`
	// LaunchFailure is true when the dynamic linker halted the process BEFORE its own code ran
	// (termination.namespace=DYLD: missing/unloadable library, typically a stale DYLD_INSERT_LIBRARIES
	// in the launchd domain). The target never executed a single instruction of its own, so such a
	// report can never be a memory-safety fault or a Gate-0 artifact — it is a HOST ENVIRONMENT defect
	// that silently breaks every experiment using that victim consumer.
	LaunchFailure bool `json:"launch_failure,omitempty"`
	// ExecDomain is the privilege domain the fault ran in (ExecDomainKernel | ExecDomainDriverKit |
	// ExecDomainUserspace), derived from the report shape and procPath, never from a name.
	ExecDomain string `json:"exec_domain,omitempty"`
	// FaultAccess is the faulting-thread access decoded from its ESR (FaultAccessRead | Write |
	// Exec | PACFail), "" when no faulting-thread ESR is present. See MaxProvableRung.
	FaultAccess string `json:"fault_access,omitempty"`
}

// reParentProcJSON reads the parent process name of the crashing process from the .ips body.
var reParentProcJSON = regexp.MustCompile(`"parentProc"\s*:\s*"([^"]*)"`)

// harnessLauncherParents is the single definition of the parent processes through which a test
// harness, not the system, starts a process: interactive shells, privilege-elevation tools, script
// interpreters and command wrappers. Apple daemons and XPC services are launched by launchd or by
// another daemon, never through these.
var harnessLauncherParents = map[string]bool{
	"bash": true, "zsh": true, "sh": true, "dash": true, "ksh": true, "tcsh": true, "csh": true, "fish": true,
	"sudo": true, "su": true, "login": true, "doas": true,
	"python": true, "perl": true, "ruby": true, "node": true, "osascript": true, "expect": true,
	"env": true, "timeout": true, "gtimeout": true, "nohup": true, "xargs": true,
}

// HarnessLaunchedParent reports whether parent names a harness launcher (shell, sudo, interpreter,
// wrapper). Version suffixes ("python3.12", "perl5.34") and case ("Python") are normalized. An empty
// parent (not reported) is not a harness launcher, so a redacted report keeps today's behaviour.
func HarnessLaunchedParent(parent string) bool {
	n := strings.ToLower(strings.TrimSpace(parent))
	n = strings.TrimRight(n, "0123456789.")
	return n != "" && harnessLauncherParents[n]
}

var (
	reProcJSON = regexp.MustCompile(`"proc(?:_n|N)ame"\s*:\s*"([^"]+)"`)
	reProcText = regexp.MustCompile(`(?m)^Process:\s+([^\s\[]+)`)
	reSigJSON  = regexp.MustCompile(`"signal"\s*:\s*"([^"]+)"`)
	reSigText  = regexp.MustCompile(`Exception Type:\s+\S+\s*\(([^)]+)\)`)
	reExc      = regexp.MustCompile(`"type"\s*:\s*"(EXC_[A-Z_]+)"|Exception Type:\s+(EXC_[A-Z_]+)`)
	reFAR      = regexp.MustCompile(`(?:KERN_[A-Z_]+|EXC_BAD_ACCESS)[^0-9]*?(0x[0-9a-fA-F]{4,16})|"faultingAddress"\s*:\s*"?(0x[0-9a-fA-F]+)|\bat (0x[0-9a-fA-F]{6,16})`)
	reFault0   = regexp.MustCompile(`(?m)^\s*0\s+\S+\s+(.+?)\s+\+\s+\d+`)
	reSymJSON  = regexp.MustCompile(`"symbol"\s*:\s*"([^"]+)"`)
	reESR      = regexp.MustCompile(`"esr"\s*:\s*\{[^}]*?"value"\s*:\s*(\d+)|\bESR:?\s*(0x[0-9a-fA-F]+)`)
	// reFARRegionArrow captures the REGION TYPE on the `--->` line of vmRegionInfo — the ONE region
	// that actually CONTAINS the FAR. Every other region in the map is a neighbour, so keying a
	// verdict off a whole-report substring ("malloc" anywhere in the text) attributes an unrelated
	// region to the fault. This is the typed placement signal; the arrow is emitted by the OS, so it
	// is a structured producer field, not prose. Handles both a real newline and the JSON-escaped
	// `\n` that a .ips carries inside its vmRegionInfo string value.
	reFARRegionArrow = regexp.MustCompile(`--->\s*(?:\\n)?\s*([A-Za-z][A-Za-z0-9 _.\-]*?)\s{2,}(?:0x)?[0-9a-fA-F]+-(?:0x)?[0-9a-fA-F]+`)
	// Kernel panic (bug_type 210) has a wholly different shape from a userspace crash.
	// Both spellings are real producer shapes and are matched as a CONTENT type, never as a
	// filename: /Library/Logs/DiagnosticReports/panic-full-*.panic writes "panicString", while the
	// panic *contents* payload that verify-vm persists alongside it writes "panic_string" (with
	// files_to_attach / log_path). Keying on only the camelCase spelling made a captured
	// panic-contents JSON parse as Verdict="needs-triage", i.e. read as "no kernel crash", so the
	// whole kernel/filesystem-kext/IOKit Gate-0 lane silently produced no artifact.
	rePanicString = regexp.MustCompile(`"panic_?[sS]tring"\s*:\s*"((?:[^"\\]|\\.)*)"`)
	reBugType210  = regexp.MustCompile(`"bug_type"\s*:\s*"?210"?`)
	// A kernel panic's register dump spells the fault registers LOWERCASE inside the panicString
	// (`... cpsr: 0x... esr: 0x0000000096000047  far: 0xfffffe241032c000`), a form neither reESR
	// (`\bESR`) nor reFAR match. These two anchor on that exact kernel spelling so the kernel-panic
	// branch can decode WnR and surface the faulting address.
	reESRKernel   = regexp.MustCompile(`\besr:\s*(0x[0-9a-fA-F]+)`)
	reFARKernel   = regexp.MustCompile(`\bfar:\s*(0x[0-9a-fA-F]+)`)
	reOSBuildJSON = regexp.MustCompile(`"build"\s*:\s*"([^"]+)"|"os_version"\s*:\s*"([^"]+)"`)
	reKernSym     = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*::[A-Za-z_][A-Za-z0-9_~]*)`)
	// termination.namespace: JSON `"termination":{...,"namespace":"DYLD",...}` and the symbolicated
	// text forms `Termination Reason:   DYLD, [0x1] ...` / `Termination Reason:  Namespace DYLD, Code 1`.
	reTermNSJSON = regexp.MustCompile(`"namespace"\s*:\s*"([A-Za-z_]+)"`)
	reTermNSText = regexp.MustCompile(`(?m)^Termination Reason:\s+(?:Namespace\s+)?([A-Za-z_]+)`)
)

// terminationNamespace extracts the .ips termination namespace. The JSON match is scoped to a window
// after the `"termination"` key so an unrelated `"namespace"` elsewhere in the report cannot win.
func terminationNamespace(raw string) string {
	if i := strings.Index(raw, `"termination"`); i >= 0 {
		end := i + 4096
		if end > len(raw) {
			end = len(raw)
		}
		if m := reTermNSJSON.FindStringSubmatch(raw[i:end]); m != nil {
			return strings.ToUpper(strings.TrimSpace(m[1]))
		}
	}
	if m := reTermNSText.FindStringSubmatch(raw); m != nil {
		return strings.ToUpper(strings.TrimSpace(m[1]))
	}
	return ""
}

// esrReadFaultVal decodes a raw ESR_EL1 value. Returns (isRead, known): known=true only when the ESR
// is a Data Abort (EC 0x24/0x25) where the WnR bit is meaningful; isRead=true when WnR=0 (the faulting
// instruction is a LOAD). A read fault is an out-of-bounds READ, never a controlled write, regardless
// of FAR adjacency — §9f, added after OE900000000025 titled a guard-page `ldr` an "OOB write".
func esrReadFaultVal(esr uint64) (bool, bool) {
	if ec := (esr >> 26) & 0x3f; ec != 0x24 && ec != 0x25 {
		return false, false // not a Data Abort; WnR not meaningful
	}
	return esr&0x40 == 0, true // ISS bit 6 (WnR): 0=read/load, 1=write/store
}

func esrInstructionAbortVal(esr uint64) bool {
	ec := (esr >> 26) & 0x3f
	return ec == 0x20 || ec == 0x21
}

// attackerPatternFAR identifies an explicit printable byte-fill pointer such as
// 0x4141414141414149. Six matching printable bytes are required so ordinary
// heap/guard addresses, zero-extended offsets, and non-printable poison pointers
// cannot satisfy it.
// userPageZeroEnd is the end of the __PAGEZERO reservation of every 64-bit macOS userspace process.
const userPageZeroEnd = 0x1_0000_0000

// attackerPatternLow32 reports whether the low 32 bits of v repeat one printable attacker byte at
// least three times (0x41414141): a value below __PAGEZERO's end can carry at most four non-zero
// bytes, so attackerPatternFAR's six-byte threshold can never fire for it.
func attackerPatternLow32(v uint64) bool {
	var counts [256]uint8
	for i := 0; i < 4; i++ {
		counts[byte(v>>(8*i))]++
	}
	for b := 0x20; b <= 0x7e; b++ {
		if counts[b] >= 3 {
			return true
		}
	}
	return false
}

func attackerPatternFAR(v uint64) bool {
	var counts [256]uint8
	for i := 0; i < 8; i++ {
		counts[byte(v>>(8*i))]++
	}
	for b := 0x20; b <= 0x7e; b++ {
		if counts[b] >= 6 {
			return true
		}
	}
	return false
}

// esrReadFault is the regex fallback for symbolicated/redacted reports with no parseable JSON body.
// The JSON path (parseBody) scopes the ESR to the faulting thread; this whole-text scan only runs
// when that fails, and grabs the first ESR mention (best-effort).
func esrReadFault(raw string) (bool, bool) {
	m := reESR.FindStringSubmatch(raw)
	if m == nil {
		return false, false
	}
	s, base := m[1], 10
	if s == "" {
		s, base = strings.TrimPrefix(strings.ToLower(m[2]), "0x"), 16
	}
	esr, err := strconv.ParseUint(s, base, 64)
	if err != nil {
		return false, false
	}
	return esrReadFaultVal(esr)
}

func first(ms []string) string {
	for _, m := range ms[1:] {
		if m != "" {
			return m
		}
	}
	return ""
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// kernelFaultingFrame best-efforts a faulting kernel symbol out of a panic string/backtrace.
// Precise symbolication needs the kernelcache; this is enough to label the panic with a leaf
// for triage rather than leaving FaultingFn empty.
//
// A symbolicated panic carries a C++ "Class::method" and that wins. A RELEASE_ARM64_VMAPPLE
// guest panic (the shape verify-vm captures) is UNSYMBOLICATED: its backtrace is bare
// `lr: 0x… fp: 0x…` frames, so reKernSym misses and FaultingFn stayed "". That empty leaf is
// not cosmetic — findingSig (internal/huntstrategy/learning/findings.go) falls back to the FAR
// component, and an ASSERTION panic has no FAR by construction, so the crash signature
// collapsed to "crash|<surface>|". Every later unsymbolicated kernel panic on that surface then
// dedups against the first one and is silently dropped, degrading exactly the highest-payout
// class (kernel / filesystem-kext / IOKit). Measured 2026-09-03 on the NFSv4.1 mbuf
// double-free: sig = "crash|nfs-nfsv41-back-channel|", far = "".
//
// So when reKernSym misses, fall back to a SLIDE-INVARIANT kext-relative leaf, which is the
// same convention faultingFnFromFrames already uses for unsymbolicated userspace frames
// ("<image>+0x<offset>"). Fails closed: no kext range containing any frame yields "", never a
// fabricated leaf, and this never invents a FAR.
func kernelFaultingFrame(panicMsg string) (fn, attribution string) {
	if m := reKernSym.FindStringSubmatch(panicMsg); m != nil {
		return strings.TrimSpace(m[1]), "symbolicated"
	}
	// GATE-0 needs the vulnerable function ON the faulting thread, which is the instruction at the
	// fault PC — NOT a caller return address deeper in the backtrace. Prefer the kext range that
	// CONTAINS the fault PC ("at pc 0x…"). Only if the fault PC lands in no declared kext range do we
	// fall back to the first in-range `lr` frame, and we flag that attribution as weaker so a gate
	// does not mistake a caller return address for the faulting leaf.
	if pm := reKernelFaultPC.FindStringSubmatch(panicMsg); pm != nil {
		if addr, err := strconv.ParseUint(strings.TrimPrefix(pm[1], "0x"), 16, 64); err == nil {
			if leaf := kextRelativeForAddr(panicMsg, addr); leaf != "" {
				return leaf, "fault-pc"
			}
		}
	}
	if leaf := kernelKextRelativeFrame(panicMsg); leaf != "" {
		return leaf, "backtrace-return-address"
	}
	return "", ""
}

// isDefensiveLockAssertion reports whether a kernel panic string is XNU's own lock-invariant
// assertion firing — the kernel deliberately halting because it detected an inconsistent
// lock/ownership state (recoverable DoS), as opposed to a hardware fault or allocator guard that
// evidences memory corruption. Evidence anchor: submission 1790297205 (UDF getstreamdir race),
// captured panic "Mutex 0x… is unexpectedly owned by thread 0x… @lock_mtx.c:165", red-teamed to
// HOLD 2026-09-25 as recoverable-DoS, not the claimed UAF.
//
// Precedence is deliberate and GATE-0c-safe: if the panic ALSO carries a memory-corruption
// signature (data abort, KASan/sanitizer, allocator/zone guard, double-free, translation/instruction
// abort), we do NOT downgrade — a real corruption primitive must stay the convertible "kernel-panic"
// verdict even when a lock frame is in the message. Only a pure lock-invariant assertion, with no
// corruption evidence, is folded to the recoverable-DoS class.
// xnuPanicTrailerMarker is the fixed line XNU prints right after the panic message itself; every
// line from it on is the standard trailer (OS/kernel versions, "Zone info:", panicked task/thread,
// backtrace, kext list) that every panic carries regardless of cause.
const xnuPanicTrailerMarker = "\nDebugger message:"

// panicMessageSection returns the panic MESSAGE -- the "panic(cpu N caller ...): ..." headline plus
// any continuation lines (a data abort's register dump) -- without the standard trailer. A
// truncated panic with no marker is returned whole.
func panicMessageSection(panicMsg string) string {
	if i := strings.Index(panicMsg, xnuPanicTrailerMarker); i >= 0 {
		return panicMsg[:i]
	}
	return panicMsg
}

func isDefensiveLockAssertion(panicMsg string) bool {
	// Both signature sets are read from the panic MESSAGE only. The trailer is identical for every
	// panic and always contains "Zone info:", so scanning it matched the "zone" corruption word and
	// returned false for every full-length lock assertion (live 2026-12-13: the UDF lock_mtx.c:165
	// panic on 26C5056a classified as a bankable bare "kernel-panic").
	low := strings.ToLower(panicMessageSection(panicMsg))
	// Memory-corruption / hardware-fault signatures outrank the lock signature: never fold these.
	for _, corrupt := range []string{
		"data abort", "data_abort", "instruction abort", "translation fault",
		"kasan", "sanitizer", "zone", "zalloc", "corrupt",
		"freeing an already freed", "double free", "already-freed", "modified after free",
		"guard page", "pac failure", "invalid kernel", "kernheap",
	} {
		if strings.Contains(low, corrupt) {
			return false
		}
	}
	// Lock-invariant assertion signatures (XNU osfmk lock subsystem defensive checks).
	for _, sig := range []string{
		"@lock_mtx.c", "lock_mtx.c:", "@lck_mtx.c", "lck_mtx.c:", "@locks.c",
		"lck_mtx", "lck_rw", "lck_spin",
		"lck_mtx_assert", "lck_rw_assert",
		"is unexpectedly owned by thread", "not owned by", "mutex owned",
		"preemption level", "preemption_level",
	} {
		if strings.Contains(low, sig) {
			return true
		}
	}
	return false
}

var (
	// `com.apple.filesystems.nfs(1.0)[541F6EAB-…]@0xfffffe0013dbdac0->0xfffffe0013e5cf9f`, the
	// entry shape of the "Kernel Extensions in backtrace:" block (its `dependency:` lines carry
	// the same shape and are load ranges too, so a leaf inside a dependency attributes there).
	reKextRange = regexp.MustCompile(`([A-Za-z0-9][A-Za-z0-9_.\-]*)\([^)]*\)\[[0-9A-Fa-f\-]+\]@(0x[0-9a-fA-F]+)->(0x[0-9a-fA-F]+)`)
	// backtrace frame link registers, in call order
	reKernLR = regexp.MustCompile(`lr:\s*(0x[0-9a-fA-F]+)`)
	// the faulting program counter of a kernel data-abort panic: `... at pc 0xfffffe…`. This is the
	// address of the faulting instruction itself, distinct from the `lr:` caller return addresses.
	reKernelFaultPC = regexp.MustCompile(`\bat pc (0x[0-9a-fA-F]+)`)
)

type kextLoadRange struct {
	id        string
	base, end uint64
}

// parseKextRanges extracts the kext load ranges declared in a panic's "Kernel Extensions in
// backtrace:" block. Returns nil when the block is absent.
func parseKextRanges(panicMsg string) []kextLoadRange {
	i := strings.Index(panicMsg, "Kernel Extensions in backtrace")
	if i < 0 {
		return nil
	}
	var ranges []kextLoadRange
	for _, m := range reKextRange.FindAllStringSubmatch(panicMsg[i:], -1) {
		base, err1 := strconv.ParseUint(strings.TrimPrefix(m[2], "0x"), 16, 64)
		end, err2 := strconv.ParseUint(strings.TrimPrefix(m[3], "0x"), 16, 64)
		if err1 != nil || err2 != nil || end <= base {
			continue
		}
		ranges = append(ranges, kextLoadRange{id: m[1], base: base, end: end})
	}
	return ranges
}

// kextRelativeForAddr returns "<kextID>+0x<offset>" when addr falls inside a declared kext load
// range, else "". The offset is slide-invariant (addr minus load base).
func kextRelativeForAddr(panicMsg string, addr uint64) string {
	for _, kr := range parseKextRanges(panicMsg) {
		if addr >= kr.base && addr <= kr.end {
			return fmt.Sprintf("%s+0x%x", kr.id, addr-kr.base)
		}
	}
	return ""
}

// kernelKextRelativeFrame returns "<kextID>+0x<offset>" for the first backtrace `lr` frame that
// falls inside a kext load range declared by the panic's own "Kernel Extensions in backtrace:"
// block. Because the offset is frame-minus-load-base, the result is invariant across KASLR
// slides: the same bug captured at two different slides yields the same leaf, which is what
// makes it usable as a dedup signature. Returns "" when the block is absent or no frame lands
// in a parsed range.
func kernelKextRelativeFrame(panicMsg string) string {
	ranges := parseKextRanges(panicMsg)
	if len(ranges) == 0 {
		return "" // no kext load ranges declared: nothing to be relative to
	}
	// Frames come from the WHOLE panic string (the backtrace precedes the kext block), in call
	// order, so the first in-range frame is the innermost kext leaf.
	for _, fm := range reKernLR.FindAllStringSubmatch(panicMsg, -1) {
		addr, err := strconv.ParseUint(strings.TrimPrefix(fm[1], "0x"), 16, 64)
		if err != nil {
			continue
		}
		for _, kr := range ranges {
			if addr >= kr.base && addr <= kr.end {
				return fmt.Sprintf("%s+0x%x", kr.id, addr-kr.base)
			}
		}
	}
	return "" // fails closed: no fabricated leaf
}

var reProcPath = regexp.MustCompile(`"procPath"[ ]*:[ ]*"([^"]+)"`)

// --- faulting-thread-scoped JSON decode -------------------------------------
// A .ips is a one-line JSON header followed by a multi-line JSON body. FAR, ESR and the faulting
// function MUST be read from threads[faultingThread] — a whole-text first-match regex grabs whichever
// thread serializes first (usually a parked __semwait_signal_nocancel worker), which is how a TBB
// read-deref crash was mislabeled controlled-write-candidate (its real ESR 0x92000004 / WnR=0 on the
// faulting thread was never seen). This scoping is the master fix; the regexes stay as a fallback.

type jWord struct {
	Value uint64 `json:"value"`
}
type jFrame struct {
	ImageOffset uint64 `json:"imageOffset"`
	Symbol      string `json:"symbol"`
	ImageIndex  int    `json:"imageIndex"`
}
type jThreadState struct {
	Far *jWord `json:"far"`
	Esr *jWord `json:"esr"`
}
type jThread struct {
	Frames      []jFrame      `json:"frames"`
	ThreadState *jThreadState `json:"threadState"`
	Triggered   bool          `json:"triggered"`
}
type jImage struct {
	Name string `json:"name"`
}
type jBody struct {
	FaultingThread *int      `json:"faultingThread"`
	Threads        []jThread `json:"threads"`
	UsedImages     []jImage  `json:"usedImages"`
	Exception      struct {
		Subtype string `json:"subtype"`
	} `json:"exception"`
	OSVersion struct {
		Train string `json:"train"`
		Build string `json:"build"`
	} `json:"osVersion"`
}

// parseBody decodes the .ips JSON body and returns the faulting thread plus body context. Newer .ips
// producers sometimes omit the top-level faultingThread and mark the crashing thread with
// threads[].triggered instead; accept that typed producer signal before falling back to regex.
func parseBody(raw string) (jBody, jThread, bool) {
	var body jBody
	i := strings.IndexByte(raw, '\n')
	if i < 0 {
		return body, jThread{}, false // single-line (incl. unit-test inputs) → regex path
	}
	if err := json.Unmarshal([]byte(raw[i+1:]), &body); err != nil {
		return body, jThread{}, false
	}
	if body.FaultingThread != nil && *body.FaultingThread >= 0 && *body.FaultingThread < len(body.Threads) {
		return body, body.Threads[*body.FaultingThread], true
	}
	for _, thread := range body.Threads {
		if thread.Triggered {
			return body, thread, true
		}
	}
	return body, jThread{}, false
}

func faultingFnFromFrames(frames []jFrame, imgs []jImage) string {
	if len(frames) == 0 {
		return ""
	}
	f := frames[0] // frame 0 of the faulting thread is the leaf
	if strings.TrimSpace(f.Symbol) != "" {
		return f.Symbol
	}
	img := "?"
	if f.ImageIndex >= 0 && f.ImageIndex < len(imgs) && imgs[f.ImageIndex].Name != "" {
		img = imgs[f.ImageIndex].Name
	}
	return fmt.Sprintf("%s+0x%x", img, f.ImageOffset) // unsymbolicated leaf: image+offset
}

// Parse extracts the crash fields from raw .ips text (JSON or symbolicated).
var reUserIDJSON = regexp.MustCompile(`"userID"\s*:\s*(\d+)`)

// reportSimulated reads only top-level metadata from the IPS header/body JSON
// sequence. A nested field or quoted diagnostic text is not report metadata.
// Either document can mark a report simulated; a later zero cannot undo it.
func reportSimulated(raw string) bool {
	decoder := json.NewDecoder(strings.NewReader(raw))
	for {
		var metadata struct {
			Simulated json.RawMessage `json:"is_simulated"`
		}
		if decoder.Decode(&metadata) != nil {
			return false
		}
		value := strings.TrimSpace(string(metadata.Simulated))
		if value == "1" || value == "true" {
			return true
		}
	}
}

func Parse(raw string) Report {
	r := Report{Simulated: reportSimulated(raw)}
	// Kernel panic (bug_type 210 / panicString) has a wholly different shape from a userspace
	// EXC_BAD_ACCESS report — no procName/FAR/faultingThread — so the userspace extraction below
	// would yield Verdict="no-far" (SEV6: a captured guest .panic read as "no crash"). A guest
	// kernel panic IS a Gate-0 kernel crash artifact; triage it directly.
	if pm := rePanicString.FindStringSubmatch(raw); pm != nil || reBugType210.MatchString(raw) {
		r.Proc = "kernel"
		r.ExecDomain = ExecDomainKernel
		r.Verdict = "kernel-panic"
		if pm != nil {
			panicMsg := strings.ReplaceAll(strings.ReplaceAll(pm[1], "\\n", "\n"), "\\/", "/")
			if fn, attr := kernelFaultingFrame(panicMsg); fn != "" {
				r.FaultingFn = fn
				r.KernelFaultAttribution = attr
			}
			// A defensive kernel lock-invariant assertion (e.g. lck_mtx owner check firing on a
			// racing thread) is the kernel detecting an inconsistent lock state and halting SAFELY:
			// recoverable DoS (NEG), NOT a demonstrated memory-corruption primitive. Left as bare
			// "kernel-panic" it satisfies crashIPSProves() as a proven Gate-0 primitive and gets
			// packaged as a UAF/write finding — exactly the UDF getstreamdir over-claim (submission
			// 1790297205, HOLD 2026-09-25). Give it a distinct recoverable-DoS verdict. The
			// underlying race may still convert, so this verdict stays OUT of VerdictProvesNoPrimitive.
			if isDefensiveLockAssertion(panicMsg) {
				r.Verdict = "kernel-panic-assertion-dos"
				r.Reason = "defensive kernel lock-invariant assertion (lck_mtx/lock_mtx owner or ownership check): the kernel detected an inconsistent lock state and halted safely = recoverable DoS (NEG), NOT a demonstrated memory-corruption primitive; the underlying race may still convert — steer it to a data-abort/UAF write before claiming a primitive. panic: " + strings.TrimSpace(firstLine(panicMsg))
			} else {
				r.Reason = strings.TrimSpace(firstLine(panicMsg))
			}
			// Decode the kernel data-abort fault registers from the panicString so a kernel OOB-READ
			// panic can never be dressed as a controlled WRITE and vice versa (§9f for the kernel class).
			// FAR and WnR live only in the panicString register dump for a kernel panic — there is no
			// userspace threads[] body — so the userspace ESR/FAR extraction below never runs for panics.
			if fm := reFARKernel.FindStringSubmatch(panicMsg); fm != nil {
				r.FAR = fm[1]
			}
			if em := reESRKernel.FindStringSubmatch(panicMsg); em != nil {
				if esrVal, err := strconv.ParseUint(strings.TrimPrefix(em[1], "0x"), 16, 64); err == nil {
					r.FaultAccess = esrFaultAccess(esrVal, false)
					if isRead, known := esrReadFaultVal(esrVal); known {
						if isRead {
							r.KernelFaultAccess = "read"
						} else {
							r.KernelFaultAccess = "write"
						}
					}
				}
			}
		}
		if bm := reOSBuildJSON.FindStringSubmatch(raw); bm != nil {
			r.Build = first(bm)
		}
		return r
	}
	if m := reProcJSON.FindStringSubmatch(raw); m != nil {
		r.Proc = m[1]
	} else if m := reProcText.FindStringSubmatch(raw); m != nil {
		r.Proc = m[1]
	}
	if m := reParentProcJSON.FindStringSubmatch(raw); m != nil {
		r.ParentProc = m[1]
	}
	r.UserID = -1
	if m := reUserIDJSON.FindStringSubmatch(raw); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			r.UserID = n
		}
	}
	// Self-harness: the CRASHING EXECUTABLE (procPath) is one of OUR PoC binaries, not a real Apple
	// target. Keyed on procPath SPECIFICALLY (not a substring of the whole report) so a real Apple-
	// target crash whose report merely names a workspace INPUT file (e.g. qlmanage -t
	// .../appleworm/work/evil.exr) is NOT suppressed. Fail-open: no procPath parsed leaves
	// SelfHarness false, so a real Apple-target crash is never hidden.
	if m := reProcPath.FindStringSubmatch(raw); m != nil {
		// A JSON .ips encodes procPath with escaped slashes ("\/private\/tmp\/rb7"); unescape BEFORE the
		// prefix tests below, otherwise every real (JSON) report's procPath begins with "\/" and the
		// "/private/tmp/" | "/users/" | "/var/folders/" prefix checks all miss. That left SelfHarness
		// FALSE for the AppleH264SW rb7 self-crash (procName=rb7, procPath /private/tmp/rb7, 2026-06-14):
		// the explicit "appleworm" substring survives escaping (no slash), but the redaction-proof
		// userland-prefix fallback never fired on a JSON report — so the gate was effectively regex-only.
		r.ProcPath = strings.ReplaceAll(first(m), "\\/", "/")
		pp := strings.ToLower(r.ProcPath)
		// Explicit workspace match (non-redacted / symbolicated reports).
		self := strings.Contains(pp, "appleworm") || strings.Contains(pp, "appleworm-verify")
		// Redaction-proof fallback: Apple's crash reporter rewrites /Users/<name>/... to
		// /Users/USER/*/..., erasing the workspace dir name, so the substring test above misses every
		// real .ips. OE900000000025 shipped because the redacted procPath
		// /Users/USER/*/ext_chan_harness_nohandler left SelfHarness false. A crashing executable under
		// a user-writable prefix that is NOT an Apple system binary or a .app bundle is OUR bare CLI PoC
		// harness, not a distinct Apple target crossing a boundary.
		if !self && pp != "" {
			userland := strings.HasPrefix(pp, "/users/") || strings.HasPrefix(pp, "/private/tmp/") ||
				strings.HasPrefix(pp, "/tmp/") || strings.HasPrefix(pp, "/var/folders/") ||
				strings.HasPrefix(pp, "/private/var/folders/")
			appleOrBundle := strings.HasPrefix(pp, "/system/") || strings.HasPrefix(pp, "/usr/") ||
				strings.HasPrefix(pp, "/library/apple/") || strings.Contains(pp, ".app/contents/macos/")
			if userland && !appleOrBundle {
				self = true
			}
		}
		r.SelfHarness = self
	}
	if r.Proc != "" || r.ProcPath != "" {
		r.ExecDomain = execDomainForProcPath(r.ProcPath)
	}
	if m := reSigJSON.FindStringSubmatch(raw); m != nil {
		r.Signal = m[1]
	} else if m := reSigText.FindStringSubmatch(raw); m != nil {
		r.Signal = m[1]
	}
	if m := reExc.FindStringSubmatch(raw); m != nil {
		r.ExceptionType = first(m)
	}
	if m := reFAR.FindStringSubmatch(raw); m != nil {
		r.FAR = first(m)
	}
	// faulting function: symbolicated frame-0 first; else first JSON symbol (best-effort)
	fault := raw
	if i := strings.Index(fault, "Crashed:"); i >= 0 {
		fault = fault[i:]
	}
	if m := reFault0.FindStringSubmatch(fault); m != nil {
		r.FaultingFn = strings.TrimSpace(m[1])
	} else if m := reSymJSON.FindStringSubmatch(raw); m != nil {
		r.FaultingFn = m[1]
	}

	// Faulting-thread-scoped override (real .ips). When the JSON body parses, FAR / ESR / faulting fn
	// come from threads[faultingThread] — NOT a whole-text first match that lands on a parked thread.
	var esrVal uint64
	var esrKnown bool
	if body, ft, ok := parseBody(raw); ok {
		if ft.ThreadState != nil {
			if ft.ThreadState.Far != nil {
				r.FAR = fmt.Sprintf("0x%x", ft.ThreadState.Far.Value)
			}
			if ft.ThreadState.Esr != nil {
				esrVal, esrKnown = ft.ThreadState.Esr.Value, true
				r.FaultAccess = esrFaultAccess(esrVal, subtypeReportsPACFailure(body.Exception.Subtype))
			}
		}
		if fn := faultingFnFromFrames(ft.Frames, body.UsedImages); fn != "" {
			r.FaultingFn = fn
		}
		r.OSVersion = strings.TrimSpace(body.OSVersion.Train)
		r.Build = strings.TrimSpace(body.OSVersion.Build)
	}

	// A dyld halt is a LAUNCH failure, not a fault: dyld4::halt() -> abort_with_payload kills the
	// process before main() runs, and the .ips still reports far 0x0, which fell straight into the
	// `FAR < 0x1000` branch and was labelled null-deref-dos. Observed 2026-08-22: a stale
	// `DYLD_INSERT_LIBRARIES=/tmp/airdrop_legacy_hook.dylib` left in the user/501 launchd domain
	// aborted every mdworker_shared launch, and the loop banked 207 of the last 250 outcomes as
	// `crashed` on a Spotlight victim that had in fact never run. Classify by the STRUCTURED
	// termination namespace, before any FAR reasoning.
	r.TerminationNamespace = terminationNamespace(raw)
	if r.TerminationNamespace == "DYLD" {
		r.LaunchFailure = true
		r.Verdict = "launch-abort-dos"
		r.Reason = "termination.namespace=DYLD: the dynamic linker halted the process before its own code ran " +
			"(missing/unloadable library, typically a stale DYLD_INSERT_LIBRARIES in the launchd domain). " +
			"No target code executed, so FAR is meaningless and this is never a memory-safety fault or a " +
			"Gate-0 artifact — it is a HOST ENVIRONMENT defect breaking every experiment that uses this victim"
		return r
	}

	if m := reFARRegionArrow.FindStringSubmatch(raw); m != nil {
		r.FARRegionType = strings.TrimSpace(m[1])
	}

	r.Verdict, r.Reason = verdict(raw, r.FAR, r.ExceptionType, esrVal, esrKnown, r.FARRegionType)
	return r
}

// isStackGuardFault reports whether the fault landed on a thread's Stack Guard page, i.e. the
// process ran out of stack (unbounded recursion) and the guard page caught it.
//
// The address of a guard-page fault is decided by the RECURSION DEPTH, not by attacker bytes: the
// attacker cannot steer it at a target, and the store never lands anywhere mapped. Per CLAUDE.md
// TL;DR #7 that is a recoverable DoS = NEG, and it must never be reported as a Tier-A/B controlled
// write. Measured 2026-09-06 on five ImageIOXPCService reports (CoreSVG SVGReader::resolveDefinitions
// recursion): the FAR sat inside `Stack Guard`, but the single word "malloc" elsewhere in the report
// promoted all five to controlled-write-candidate.
//
// Primary signal is the typed FAR-containing region type. The exception message and isStackOverflow
// are cheap corroborators for reports whose vmRegionInfo is truncated or missing.
func isStackGuardFault(raw, farRegionType string) bool {
	if strings.EqualFold(farRegionType, "Stack Guard") {
		return true
	}
	low := strings.ToLower(raw)
	if strings.Contains(low, "could not determine thread index for stack guard region") {
		return true
	}
	return reStackOverflowFlag.MatchString(raw)
}

var reStackOverflowFlag = regexp.MustCompile(`"isStackOverflow"\s*:\s*true`)

// trapExceptionTypes are DELIBERATE traps, not memory faults. A trap carries no fault address, but
// the .ips still reports `far 0x0`, which used to fall straight into the `FAR < 0x1000` branch below
// and get labelled null-deref-dos. Observed 2026-07-31 on a real opendirectoryd .ips: an attacker
// NSPredicate reached +[_NSPredicateUtilities _predicateSecurityAction] in ROOT opendirectoryd and
// Apple's guard trapped it; the report read "FAR < 0x1000 = NULL pointer + small offset", which is
// factually wrong and points an analyst at a null-pointer bug that does not exist.
func isTrapException(excType string) bool {
	switch strings.ToUpper(strings.TrimSpace(excType)) {
	case "EXC_BREAKPOINT", "EXC_BAD_INSTRUCTION":
		return true
	}
	return false
}

// securityGuardTrapFrames are guards that fire BECAUSE attacker-influenced input reached a
// checked operation. The trap is the mitigation working, so it is not a controlled-write
// primitive — but it is materially different from an ordinary assert and must not be reported
// as a memory fault.
var securityGuardTrapFrames = []string{
	"_predicatesecurityaction",
	"__stack_chk_fail",
	"__chk_fail",
	"_swift_runtime_on_report",
	"swift_runtime_on_report",
	"_objc_fatal",
	"__abort_with_payload",
}

// verdict applies §9d using the FAR and the .ips vmRegionInfo / region map. esrKnown/esrVal carry the
// faulting-thread ESR when the JSON body parsed; otherwise verdict falls back to the whole-text regex.
func verdict(raw, far, excType string, esrVal uint64, esrKnown bool, farRegionType string) (string, string) {
	// A deliberate trap is classified by its trap FRAME, never by FAR — EXC_BREAKPOINT reports
	// far 0x0 and has no fault address at all, so the FAR rules below would misread every trap as a
	// null dereference.
	if isTrapException(excType) {
		low := strings.ToLower(raw)
		for _, guard := range securityGuardTrapFrames {
			if strings.Contains(low, guard) {
				return "mitigation-detected-dos", "deliberate " + strings.ToUpper(strings.TrimSpace(excType)) +
					" trap at security guard " + guard + "; the mitigation FIRED (attacker input reached a checked " +
					"operation and was blocked) — a boundary signal worth converting, but not a controlled write and " +
					"no fault address exists to classify"
			}
		}
		return "trap-abort-dos", "deliberate " + strings.ToUpper(strings.TrimSpace(excType)) +
			" trap (__builtin_trap/assert/runtime check); no fault address exists, so FAR is meaningless = recoverable DoS (NEG)"
	}
	if strings.TrimSpace(far) == "" {
		// No FAR = not an EXC_BAD_ACCESS memory fault. A SIGABRT/EXC_CRASH that unwinds through the C++
		// std::terminate / uncaught-exception path is a CLEAN abort (a typed-accessor type-mismatch, an
		// assert, an uncaught throw) = recoverable DoS (NEG), never a controlled-write primitive. But a
		// SIGABRT raised by a memory-safety mitigation FIRING -- __stack_chk_fail (stack canary), fortify
		// __chk_fail, or a malloc/free corruption abort -- IS real memory-safety evidence and must NOT be
		// downgraded. Gate on the abort reason, not the bare signal; the two frame-sets are disjoint.
		low := strings.ToLower(raw)
		mitigationAbort := strings.Contains(low, "__stack_chk_fail") || strings.Contains(low, "stack_chk") ||
			strings.Contains(low, "__chk_fail") || strings.Contains(low, "__chk_overflow") ||
			strings.Contains(low, "guardmalloc") || strings.Contains(low, "libgmalloc") ||
			(strings.Contains(low, "malloc") && strings.Contains(low, "corrupt")) ||
			(strings.Contains(low, "free") && strings.Contains(low, "corrupt"))
		terminateAbort := strings.Contains(low, "std::terminate") || strings.Contains(low, "__cxa_throw") ||
			strings.Contains(low, "terminate_handler") || strings.Contains(low, "_objc_terminate") ||
			strings.Contains(low, "libc++abi")
		if terminateAbort && !mitigationAbort {
			return "abort-dos", "SIGABRT via std::terminate / uncaught C++ exception (typed-accessor type-mismatch or assert); clean abort, no FAR = recoverable DoS (NEG), not a memory-safety primitive"
		}
		return "no-far", "no fault address parsed; cannot classify"
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(far), "0x"), 16, 64)
	if err == nil && n < 0x1000 {
		return "null-deref-dos", "FAR < 0x1000 = NULL pointer + small offset; DoS not a controlled write (NEG)"
	}
	// Every arm64 macOS userspace process reserves [0, 4 GiB) as __PAGEZERO: nothing can be mapped
	// there, so a FAR inside it is a NULL / small-integer base plus an offset, never an access
	// "adjacent to a MAPPED allocation". The whole-text adjacency arm below matched the "malloc" that
	// every report names in usedImages and promoted these to controlled-write-candidate (live
	// 2026-12-13: 12 mdworker_shared libarchive read_toc crashes, FAR 0x2672-0x2a42). A FAR whose low
	// 32 bits are an attacker byte pattern is a smuggled value used as a pointer (register-control
	// evidence, GATE 0c) and keeps falling through to the existing arms.
	if err == nil && n < userPageZeroEnd && !attackerPatternLow32(n) {
		return "null-deref-dos", "FAR inside the 4 GiB __PAGEZERO reservation (below the first mapping) = NULL/small-integer base + offset; " +
			"nothing is mapped there, so it is not a controlled write (NEG unless the base pointer itself is shown attacker-controlled)"
	}
	// §9f read-vs-write: a Data Abort with WnR=0 is a LOAD = out-of-bounds READ. It can never be a
	// controlled-write candidate no matter how the FAR sits relative to an allocation; gate it here
	// before the malloc-adjacency check so a guard-page `ldr` is not promoted to a write (the
	// OE900000000025 failure: Apple closed it "an out-of-bounds read rather than the controllable write").
	isRead, known := false, false
	if esrKnown {
		isRead, known = esrReadFaultVal(esrVal) // faulting-thread-scoped ESR
	} else {
		isRead, known = esrReadFault(raw) // regex fallback (symbolicated/redacted reports)
	}
	if known && isRead {
		if err == nil && attackerPatternFAR(n) {
			return "controlled-read-candidate", "ESR WnR=0: faulting instruction is a LOAD through an explicit repeated attacker-byte FAR; controlled-address read primitive, not a write candidate"
		}
		return "oob-read-dos", "ESR WnR=0: faulting instruction is a LOAD = out-of-bounds READ, not a controlled write (recoverable DoS / at most an info-leak; NEG as a write primitive)"
	}
	low := strings.ToLower(raw)
	if (esrKnown && esrInstructionAbortVal(esrVal)) ||
		strings.Contains(low, "pac_exception") ||
		(!esrKnown && (strings.Contains(low, "instruction abort") ||
			strings.Contains(low, "possible pointer authentication failure"))) {
		return "pac-control-flow-crash", "PAC / Instruction Abort control-flow failure: real crash signal, but FAR is a target PC/branch value, not evidence of a controlled data write; retain for conversion, do not promote as write primitive or Target Flag proof"
	}
	// vmRegionInfo around the FAR: "unmapped" / "--- gap" / "not in any region" = wilderness.
	if strings.Contains(low, "unmapped") || strings.Contains(low, "not in any") {
		// only call it wilderness if the unmapped note sits near the FAR mention (best-effort)
		if idx := strings.Index(low, "unmapped"); idx >= 0 {
			return "wilderness-dos", "FAR in an UNMAPPED region (vmRegionInfo); attacker-influenced but no target there = DoS unless groomed (usually NEG)"
		}
	}
	// Stack-guard exhaustion BEFORE the allocation-adjacency arm: the guard page is a mapped, named
	// region, so an unbounded-recursion fault would otherwise be promoted to a write candidate by any
	// stray "malloc" elsewhere in the report.
	if isStackGuardFault(raw, farRegionType) {
		return "stack-exhaustion-dos", "FAR inside a thread Stack Guard region: stack exhaustion / unbounded recursion caught by the guard page. " +
			"The fault address is set by recursion depth, not by attacker bytes, and nothing is written anywhere mapped, " +
			"so this is a recoverable DoS (NEG per TL;DR #7) and never a controlled write. " +
			"Convert only by proving a stack CLASH into an adjacent mapping, which needs a different artifact"
	}
	// FAR adjacent to a real allocation = controlled-write candidate. Disclose the read-vs-write
	// PROVENANCE in the reason: if the faulting-thread ESR decoded WnR=1 (`known` is true here — the
	// WnR=0 read case already returned at the §9f gate above), the store is CONFIRMED; if no ESR WnR was
	// parseable (`known` false — a redacted/symbolicated report with no faulting-thread threadState), the
	// write is UNCONFIRMED and read-vs-write was never decoded. The Trigger-2 quarantine audit and
	// apple-red-team read this reason to decide whether a "controlled-write" claim is backed by a WnR
	// decode or only by FAR adjacency; collapsing both into one string hid exactly the §9f distinction
	// (OE900000000025) on the write side. The verdict is identical either way; only the reason differs.
	if strings.Contains(low, "malloc") || strings.Contains(low, "__data") || strings.Contains(low, "tagcheck") || strings.Contains(low, "mte") {
		if known && !isRead {
			return "controlled-write-candidate", "ESR WnR=1: faulting instruction is a STORE, and the non-zero FAR is adjacent to a MAPPED/MTE-tagged allocation; CONFIRMED write fault = controlled OOB write candidate (Tier-A/B, verify the stored value is attacker-derived)"
		}
		return "controlled-write-candidate", "non-zero FAR adjacent to a MAPPED/MTE-tagged allocation, but read-vs-write was NOT decoded from this report (no faulting-thread ESR WnR); the write primitive is UNCONFIRMED until the faulting instruction is decoded (Tier-A/B candidate, verify both that it is a store and that the stored value is attacker-derived)"
	}
	if err == nil && n >= 0x8_0000_0000 {
		return "wilderness-dos", "FAR >= 32 GiB with no allocation adjacency = dimprod/OOM wilderness walk; attacker controls the written bytes but not the destination (forced into unmapped VA) = recoverable DoS (NEG)"
	}
	return "needs-triage", "non-zero FAR but no vmRegionInfo to place it; inspect the .ips region map before claiming a write primitive"
}

// IsWriteCandidate reports whether the verdict warrants a finding (vs DoS noise).
func (r Report) IsWriteCandidate() bool {
	return r.Verdict == "controlled-write-candidate" || r.Verdict == "needs-triage"
}

// VerdictProvesNoPrimitive reports whether a §9d/§9f faulting-thread verdict positively
// proves the crash carries NO convertible primitive, so a conversion-queue producer must not
// offer it as an upgradeable runtime artifact.
//
// Only verdicts whose own §9d reason states there is nothing to steer are listed:
//
//	launch-abort-dos  the victim was halted by dyld before executing one of its own
//	                  instructions, so no attacker input was ever parsed
//	null-deref-dos    FAR < 0x1000 = NULL + small offset; no attacker-controlled address
//	abort-dos         clean SIGABRT via std::terminate, no FAR at all
//	trap-abort-dos    deliberate trap, no fault address to steer
//
// Deliberately EXCLUDED, because each one is still convertible and CLAUDE.md forbids folding it:
//
//	oob-read-dos              TL;DR #12 / the OOB-read priority rule: a controlled OOB read is an
//	                          arbitrary-read primitive to steer at a secret, never "recoverable DoS"
//	wilderness-dos            attacker controls the written bytes; grooming can re-point the store
//	mitigation-detected-dos   a mitigation FIRED, which means the primitive reached it
//	pac-control-flow-crash    §9f explicitly says "retain for conversion"
//	controlled-read-candidate / controlled-write-candidate / kernel-panic  primitives already
//	needs-triage / no-far     unclassified, not disproved; GATE 0c forbids a dead verdict here
//
// This is the STRUCTURED predicate the conversion queue and the pipeline metrics both key off,
// so "is this crash worth converting" has exactly one definition in the tree.
func VerdictProvesNoPrimitive(verdict string) bool {
	switch strings.ToLower(strings.TrimSpace(verdict)) {
	case "launch-abort-dos", "null-deref-dos", "abort-dos", "trap-abort-dos":
		return true
	}
	return false
}
