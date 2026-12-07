package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Gate-0 crash-artifact admission must be TYPED (content class), never the evidence FILENAME.
//
// RED before the fix (deterministic, this host, lead yield:smbfs-xsym-shortread-uninit-tail,
// ignored rows 1788145399 / 1788145521 on SIP-on 27.0/26A5421a):
//
//	panic-full-2026-08-30-071851.0002.panic  577542 B  ips.Parse -> Verdict="kernel-panic" Proc="kernel"
//	  crashIPSProves=false  persistedCrashIPSEvidence=false  resolveCrashVerdict=""
//	  artifactRejectionReason="no runtime artifact: crash lacks a persisted distinct-victim .ips"
//
// The rejection was decided by strings.HasSuffix(evidence, ".ips") alone, so the entire kernel /
// filesystem-kext / IOKit lane -- the S/A payout tier -- could never register a Gate-0 artifact.

// panicFullFixture mirrors the real /Library/Logs/DiagnosticReports/panic-full-*.panic shape:
// a one-line JSON header (bug_type 210) followed by the JSON body carrying panicString.
const panicFullFixture = `{"bug_type":"210","timestamp":"2026-08-30 07:18:51.00 -0700","os_version":"macOS 27.0 (26A5421a)","roots_installed":0,"incident_id":"F4C26E2B-3373-4258-8039-1B15D2E46F87"}
{"crashReporterKey":"11F8A8F6-0E48-A60A-E3CA-DCD660937F76","product":"VirtualMac2,1","kernel":"Darwin Kernel Version 27.0.0: root:xnu-13432.1.9~3\/RELEASE_ARM64_VMAPPLE","panicString":"panic(cpu 3 caller 0xfffffe001cea1b1c): zone bound checks: buffer 0xfffffe2fb36b8910 of length 17 overflows object 0xfffffe2fb36b8910 of size 16 in zone 0xfffffe001d2268c0[data.kalloc.16] @zalloc.c:1272\nDebugger message: panic\nsecure boot?: YES\ncom.apple.filesystems.smbfs(7.0) SMBFS::smbfs_update_symlink_cache\n"}`

// panicContentsFixture mirrors the panic *contents* payload verify-vm persists alongside the
// .panic: snake_case panic_string, files_to_attach / log_path, and no bug_type header line.
const panicContentsFixture = `{"files_to_attach":["\/Library\/Logs\/DiagnosticReports\/panic-full-2026-08-30-200002.0002.panic"],"component_id":"1027414","log_path":"\/Library\/Logs\/DiagnosticReports\/panic-full-2026-08-30-200002.0002.panic","panic_string":"panic(cpu 3 caller 0xfffffe001bbadb1c): zone bound checks: buffer 0xfffffe30a624b1c0 of length 17 overflows object 0xfffffe30a624b1c0 of size 16 in zone 0xfffffe001bf328c0[data.kalloc.16] @zalloc.c:1272\nDebugger message: panic\nOS version: 26A5421a\nsecure boot?: YES\ncom.apple.filesystems.smbfs(7.0) SMBFS::smbfs_update_symlink_cache\n"}`

// distinctVictimIPS is the OPPOSITE-EDGE control: an unchanged userspace .ips that must keep banking.
const distinctVictimIPS = `{"procName":"HydraRenderingService","procPath":"\/System\/Library\/PrivateFrameworks\/Hydra.framework\/XPCServices\/HydraRenderingService.xpc\/Contents\/MacOS\/HydraRenderingService","faultingThread":0,"threads":[{"frames":[{"symbol":"Hydra::DecodeTile","imageIndex":0}],"threadState":{"far":{"value":5004853248},"esr":{"value":2449473542}}}],"usedImages":[{"name":"Hydra"}],"vmRegionInfo":"0x12a400000-0x12a500000 [ 1M] rw-\/rwx SM=PRV MALLOC_LARGE"}`

// selfHarnessIPS is the OPPOSITE-EDGE control: the OE900000000025 failure mode must stay rejected.
const selfHarnessIPS = `{"procName":"poc","procPath":"\/private\/tmp\/poc","faultingThread":0,"threads":[{"frames":[{"symbol":"Hydra::DecodeTile","imageIndex":0}],"threadState":{"far":{"value":5004853248},"esr":{"value":2449473542}}}],"usedImages":[{"name":"Hydra"}],"vmRegionInfo":"MALLOC_LARGE"}`

func writeArtifact(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClassifyCrashArtifactAdmitsKernelPanicByContentNotSuffix(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name     string
		file     string
		body     string
		wantKind crashArtifactKind
		why      string
	}{
		{"panic-full", "panic-full-2026-08-30-071851.0002.panic", panicFullFixture, crashArtifactKernelPanic,
			"kernel-written panic-full report is a Gate-0 artifact"},
		{"panic-contents-json", "panic-contents-26A5421a-smbfs-xsym.json", panicContentsFixture, crashArtifactKernelPanic,
			"verify-vm panic-contents payload is the same artifact under a .json name"},
		{"userspace-ips", "victim.ips", distinctVictimIPS, crashArtifactUserspaceIPS,
			"unchanged userspace producer shape"},
		// --- must still FAIL closed ---
		{"empty-panic-stub", "stub.panic", "", crashArtifactNone,
			"the real sibling panic-full-...-zonedesync.panic stub is exactly 0 bytes"},
		{"whitespace-panic-stub", "ws.panic", "   \n\t\n", crashArtifactNone,
			"a truncated panic must not admit on its name"},
		{"named-panic-but-not-a-panic", "notreally.panic", "this is a note about a panic, not a panic report", crashArtifactNone,
			"filename must never admit an artifact"},
		{"gzipped-panic", "kernel.panic.gz", "\x1f\x8b\x08\x00some-binary-gzip-bytes", crashArtifactNone,
			"content cannot be type-checked without decompression; admitting it restores a filename gate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeArtifact(t, dir, tc.file, tc.body)
			got, _ := classifyCrashArtifact(p)
			if got != tc.wantKind {
				t.Fatalf("classifyCrashArtifact(%s) = %q, want %q (%s)", tc.file, got, tc.wantKind, tc.why)
			}
			if gotPersist, want := persistedCrashArtifactEvidence(p), tc.wantKind != crashArtifactNone; gotPersist != want {
				t.Fatalf("persistedCrashArtifactEvidence(%s) = %v, want %v", tc.file, gotPersist, want)
			}
		})
	}
}

// A kernel panic is FAR-independent: crashIPSProves must bank it with no fault address at all.
func TestCrashIPSProvesBanksKernelPanicWithoutFAR(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		file string
		body string
	}{
		{"panic-full", "panic-full-2026-08-30-071851.0002.panic", panicFullFixture},
		{"panic-contents-json", "panic-contents-26A5421a-smbfs-xsym.json", panicContentsFixture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := writeArtifact(t, dir, tc.file, tc.body)
			if !crashIPSProves(p, "") {
				t.Fatalf("crashIPSProves(%s, \"\") = false, want true: a captured kernel panic is a Gate-0 artifact", tc.file)
			}
			if v := resolveCrashVerdict(AttemptResult{Outcome: "crashed", Evidence: p}); v != "kernel-panic" {
				t.Fatalf("resolveCrashVerdict = %q, want \"kernel-panic\": the typed verdict must land in the durable ledger column", v)
			}
		})
	}
}

func TestHasArtifactAcceptsKernelPanicRejectsStub(t *testing.T) {
	dir := t.TempDir()
	panicPath := writeArtifact(t, dir, "panic-full-2026-08-30-071851.0002.panic", panicFullFixture)
	stubPath := writeArtifact(t, dir, "stub.panic", "")

	// HasArtifact is the gate the ignored-submission audit reads: a valid kernel panic must never
	// reach artifactRejectionReason at all.
	panicRow := AttemptResult{Outcome: "crashed", Evidence: panicPath, Note: "guest kernel panic captured on SIP-on 26A5421a"}
	if !HasArtifact(panicRow) {
		t.Fatalf("HasArtifact(kernel panic) = false, want true; reason would be %q", artifactRejectionReason(panicRow))
	}
	stubRow := AttemptResult{Outcome: "crashed", Evidence: stubPath, Note: "guest kernel panic captured"}
	if HasArtifact(stubRow) {
		t.Fatal("HasArtifact(0-byte .panic stub) = true, want false: an empty artifact must fail closed")
	}
	if got := artifactRejectionReason(stubRow); !strings.Contains(got, "no runtime artifact") {
		t.Fatalf("artifactRejectionReason(0-byte .panic) = %q, want a no-runtime-artifact rejection", got)
	}
}

// OPPOSITE EDGE: nothing about the userspace judgment may move.
func TestUserspaceCrashJudgmentUnchanged(t *testing.T) {
	dir := t.TempDir()
	victim := writeArtifact(t, dir, "victim.ips", distinctVictimIPS)
	self := writeArtifact(t, dir, "self.ips", selfHarnessIPS)

	if !crashIPSProves(victim, "0x12a4c0000") {
		t.Fatal("distinct-victim userspace .ips must still bank")
	}
	if crashIPSProves(self, "0x12a4c0000") {
		t.Fatal("self-harness .ips must still be rejected (OE900000000025)")
	}
	if crashIPSProves(victim, "") {
		t.Fatal("userspace crash with no fault address must still be rejected: only kernel panics are FAR-independent")
	}
	// A .panic path outside work/ or / must still be rejected by the path-shape guard.
	if crashIPSProves("some prose about a panic", "") {
		t.Fatal("prose evidence must never bank")
	}
}

// A kernel panic must yield a real faulting frame and coverage location, not fall back to the
// slide-sensitive FAR signature.
func TestKernelPanicDerivesSignatureAndLocation(t *testing.T) {
	dir := t.TempDir()
	p := writeArtifact(t, dir, "panic-full-2026-08-30-071851.0002.panic", panicFullFixture)
	if fn := faultingFnFromEvidence(p); fn == "" {
		t.Fatal("faultingFnFromEvidence(kernel panic) = \"\", want the kext frame")
	}
	loc := inferCoverageLocation(AttemptResult{Outcome: "crashed", Evidence: p})
	if !strings.HasPrefix(loc, "kernel") {
		t.Fatalf("inferCoverageLocation(kernel panic) = %q, want a kernel:<frame> location", loc)
	}
}

// Unsymbolicated guest-panic fixtures: the SAME NFSv4.1 mbuf double-free captured at two KASLR
// slides, plus a DIFFERENT kext leaf on the same surface. Both shapes are what verify-vm actually
// persists from a RELEASE_ARM64_VMAPPLE guest.
const panicUnsymSlideA = `{"bug_type":"210","os_version":"macOS 27.0 (26A5425a)"}
{"panicString":"panic(cpu 2 caller 0xfffffe0014590070): m_free: freeing an already freed mbuf @uipc_mbuf.c:1601\n          lr: 0xfffffe0014590070  fp: 0xfffffe8fa2b3b340\n          lr: 0xfffffe0013e06f90  fp: 0xfffffe8fa2b3b3b0\nKernel Extensions in backtrace:\n         com.apple.filesystems.nfs(1.0)[541F6EAB-5A1B-3B22-9B78-C868E432AC22]@0xfffffe0013dbdac0->0xfffffe0013e5cf9f\n"}`

const panicUnsymSlideB = `{"bug_type":"210","os_version":"macOS 27.0 (26A5425a)"}
{"panicString":"panic(cpu 5 caller 0xfffffe001c180070): m_free: freeing an already freed mbuf @uipc_mbuf.c:1601\n          lr: 0xfffffe001c180070  fp: 0xfffffe8fa2b3b340\n          lr: 0xfffffe001b9f6f90  fp: 0xfffffe8fa2b3b3b0\nKernel Extensions in backtrace:\n         com.apple.filesystems.nfs(1.0)[541F6EAB-5A1B-3B22-9B78-C868E432AC22]@0xfffffe001b9adac0->0xfffffe001ba4cf9f\n"}`

// A DIFFERENT leaf in the same kext on the same surface: +0x1180, not +0x494d0.
const panicUnsymOtherLeaf = `{"bug_type":"210","os_version":"macOS 27.0 (26A5425a)"}
{"panicString":"panic(cpu 1 caller 0xfffffe0014590070): assert failed: slot_table @nfs4_subs.c:88\n          lr: 0xfffffe0013dbec40  fp: 0xfffffe8fa2b3b3b0\nKernel Extensions in backtrace:\n         com.apple.filesystems.nfs(1.0)[541F6EAB-5A1B-3B22-9B78-C868E432AC22]@0xfffffe0013dbdac0->0xfffffe0013e5cf9f\n"}`

// The defect this guards: an unsymbolicated panic yielded FaultingFn="", and an ASSERTION panic
// has no FAR by construction, so findingSig collapsed to "crash|<surface>|" for the whole surface.
// recordFinding's dedup loop then treated a DIFFERENT kext leaf as an already-banked duplicate and
// dropped it silently -- degrading the highest-payout class (kernel / filesystem-kext / IOKit).
// Measured 2026-09-03 on data/learning/findings.jsonl: sig = "crash|nfs-nfsv41-back-channel|".
func TestCrashSigSeparatesKextLeavesAndStaysSlideInvariant(t *testing.T) {
	dir := t.TempDir()
	const surface = "nfs-nfsv41-back-channel"
	sigFor := func(body, name string) string {
		p := writeArtifact(t, dir, name, body)
		fn := faultingFnFromEvidence(p)
		if fn == "" {
			t.Fatalf("%s: faultingFnFromEvidence returned no leaf; crash sig degenerates to crash|<surface>|", name)
		}
		return findingSig("lead-"+name, surface, "crash", "" /* assertion panic: no FAR */, "cb-sequence-poison", fn)
	}
	sigA := sigFor(panicUnsymSlideA, "a.panic")
	sigB := sigFor(panicUnsymSlideB, "b.panic")
	sigOther := sigFor(panicUnsymOtherLeaf, "other.panic")

	// Same bug, two KASLR slides => identical signature, so a re-fire still dedups.
	if sigA != sigB {
		t.Fatalf("same bug at two slides produced different sigs: %q vs %q", sigA, sigB)
	}
	// Different kext leaf on the same surface => DIFFERENT signature, so it is not shadowed.
	if sigOther == sigA {
		t.Fatalf("distinct kext leaf collided with %q: a second kernel bug on this surface would be deduped away", sigA)
	}
	// And no signature may be the degenerate surface-only form.
	for _, s := range []string{sigA, sigB, sigOther} {
		if strings.HasSuffix(s, "|") {
			t.Fatalf("degenerate crash sig %q (empty leaf AND empty FAR): every later panic on this surface collapses onto it", s)
		}
	}
}

// The heal must repair a legacy degenerate row from its OWN evidence, and must not touch anything
// else. Opposite edges included: a healthy leaf sig, a healthy FAR-page sig, a degenerate row whose
// evidence is gone, and a non-crash row must all pass through byte-identical.
func TestHealDegenerateCrashSigRepairsFromEvidenceAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	panicPath := writeArtifact(t, dir, "legacy.panic", panicUnsymSlideA)
	const surface = "nfs-nfsv41-back-channel"
	wantSig := findingSig("lead", surface, "crash", "", "cb-sequence-poison", "com.apple.filesystems.nfs+0x494d0")

	cases := []struct {
		name string
		in   Finding
		want string
		why  string
	}{
		{
			name: "legacy degenerate row is re-derived from its evidence",
			in:   Finding{Kind: "crash", Surface: surface, Lead: "lead", Strategy: "cb-sequence-poison", Evidence: panicPath, Sig: "crash|" + surface + "|"},
			want: wantSig,
			why:  "otherwise the next distinct NFS kernel panic dedups against this row and is dropped",
		},
		{
			name: "healthy leaf sig is untouched",
			in:   Finding{Kind: "crash", Surface: surface, Evidence: panicPath, Sig: "crash|" + surface + "|fn:someother+0x10"},
			want: "crash|" + surface + "|fn:someother+0x10",
			why:  "MUST NOT CHANGE: rewriting a healthy identity would re-collide banked rows",
		},
		{
			name: "healthy FAR-page sig is untouched",
			in:   Finding{Kind: "crash", Surface: surface, Evidence: panicPath, Sig: "crash|" + surface + "|1056f"},
			want: "crash|" + surface + "|1056f",
			why:  "MUST NOT CHANGE: a fault-page identity is a real identity",
		},
		{
			name: "degenerate row with unreachable evidence stays degenerate",
			in:   Finding{Kind: "crash", Surface: surface, Evidence: dir + "/gone.panic", Sig: "crash|" + surface + "|"},
			want: "crash|" + surface + "|",
			why:  "MUST FAIL CLOSED: no artifact means no identity may be fabricated",
		},
		{
			name: "non-crash row is untouched",
			in:   Finding{Kind: "leak", Surface: surface, Evidence: panicPath, Sig: "leak|lead:x|"},
			want: "leak|lead:x|",
			why:  "MUST NOT CHANGE: leak/flag identity is lead-keyed, not evidence-keyed",
		},
	}
	for _, tc := range cases {
		got := healDegenerateCrashSig(tc.in).Sig
		if got != tc.want {
			t.Errorf("%s: sig = %q, want %q (%s)", tc.name, got, tc.want, tc.why)
		}
	}
}

// udfLockAssertionPanic is the UDF getstreamdir race (submission 1790297205, HOLD 2026-09-25):
// XNU's own lock-invariant assertion firing = recoverable DoS, NOT a memory-corruption primitive.
// It is still a real kernel panic (artifact KIND = kernel-panic), but it must NOT bank via
// crashIPSProves the way a data-abort / zone-guard corruption panic does.
const udfLockAssertionPanic = `{"bug_type":"210","timestamp":"2026-09-24 18:09:49.00 -0700","os_version":"macOS 27.0 (26A428)","roots_installed":0}
{"crashReporterKey":"C1A7CCA2","product":"VirtualMac2,1","kernel":"Darwin Kernel Version 27.0.0: root:xnu-13432.1.9~1\/RELEASE_ARM64_VMAPPLE","panicString":"panic(cpu 0 caller 0xfffffe0018a64994): Mutex 0xfffffe315d823590 is unexpectedly owned by thread 0xfffffe2a8b65f530 @lock_mtx.c:165\nDebugger message: panic\nsecure boot?: YES\ncom.apple.filesystems.udf(2.5) UDFFileNode::FillFileEntry\n"}`

// A defensive lock-invariant assertion is a real kernel panic (KIND stays kernel-panic) but is a
// recoverable DoS: crashIPSProves must NOT bank it as a Gate-0 corruption primitive, while a
// genuine memory-corruption panic on the same lane still banks.
func TestCrashIPSProvesRejectsDefensiveLockAssertionButBanksRealCorruption(t *testing.T) {
	dir := t.TempDir()
	assertion := writeArtifact(t, dir, "panic-full-2026-09-24-180949.0001.panic", udfLockAssertionPanic)
	corruption := writeArtifact(t, dir, "panic-full-2026-08-30-071851.0002.panic", panicFullFixture)

	// It is still typed as a kernel panic (a panic did happen) ...
	if kind, _ := classifyCrashArtifact(assertion); kind != crashArtifactKernelPanic {
		t.Fatalf("classifyCrashArtifact(lock-assertion panic) = %q, want kernel-panic: a defensive assertion is still a panic", kind)
	}
	// ... but it must NOT bank as a proven Gate-0 corruption artifact.
	if crashIPSProves(assertion, "") {
		t.Fatal("crashIPSProves(defensive lock-invariant assertion) = true, want false: recoverable DoS is not a bankable memory-corruption primitive (UDF 1790297205 over-claim)")
	}
	// The real memory-corruption panic on the same lane must STILL bank (anti-fold / GATE 0c).
	if !crashIPSProves(corruption, "") {
		t.Fatal("crashIPSProves(zone-guard corruption panic) = false, want true: a real kernel corruption panic must still bank")
	}
}
