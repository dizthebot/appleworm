package learning

import (
	"path/filepath"
	"testing"
)

// Fixtures below mirror the real artifact shape captured on 27.0/26A5425a for lead
// ipsw-cross-version-diff:macos:ipswxd-c395251ecd2f6392: a uid=501 unentitled XPC client drives ROOT
// coresymbolicationd into an attacker-computed load in TMMapArchive::are_offsets_in_bounds.
// esr 0x92000006 = "(Data Abort) byte read Translation fault" => ips.Parse yields verdict
// "oob-read-dos" with a real (non-NULL-page) FAR.

const privilegedOOBReadIPSFixture = `{"app_name":"coresymbolicationd","bug_type":"309","os_version":"macOS 27.0 (26A5425a)"}
{"procName":"coresymbolicationd","procPath":"\/System\/Library\/PrivateFrameworks\/CoreSymbolication.framework\/coresymbolicationd","userID":0,"faultingThread":0,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"threads":[{"triggered":true,"id":1,"threadState":{"esr":{"value":2449473542,"description":"(Data Abort) byte read Translation fault"},"far":{"value":4429185024}},"frames":[{"imageIndex":0,"imageOffset":13384,"symbol":"TMMapArchive::are_offsets_in_bounds() const"}]}],"usedImages":[{"name":"CoreSymbolication"}]}`

const unprivilegedOOBReadIPSFixture = `{"app_name":"csdprobe","bug_type":"309","os_version":"macOS 27.0 (26A5425a)"}
{"procName":"csdprobe","procPath":"\/usr\/local\/bin\/csdprobe","userID":501,"faultingThread":0,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"threads":[{"triggered":true,"id":1,"threadState":{"esr":{"value":2449473542,"description":"(Data Abort) byte read Translation fault"},"far":{"value":4429185024}},"frames":[{"imageIndex":0,"imageOffset":13384,"symbol":"TMMapArchive::are_offsets_in_bounds() const"}]}],"usedImages":[{"name":"CoreSymbolication"}]}`

// Same privileged victim, but the fault address is inside the reserved low page: a NULL+offset
// deref, which is a genuine recoverable DoS and must stay unbankable.
const privilegedNullPageOOBReadIPSFixture = `{"app_name":"coresymbolicationd","bug_type":"309","os_version":"macOS 27.0 (26A5425a)"}
{"procName":"coresymbolicationd","procPath":"\/System\/Library\/PrivateFrameworks\/CoreSymbolication.framework\/coresymbolicationd","userID":0,"faultingThread":0,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"threads":[{"triggered":true,"id":1,"threadState":{"esr":{"value":2449473542,"description":"(Data Abort) byte read Translation fault"},"far":{"value":64}},"frames":[{"imageIndex":0,"imageOffset":13384,"symbol":"TMMapArchive::are_offsets_in_bounds() const"}]}],"usedImages":[{"name":"CoreSymbolication"}]}`

// Neighbouring verdict on the SAME privileged victim: a NULL deref stays NEG, so the carve-out is
// scoped to the OOB-READ verdict and did not widen the whole DoS class.
const privilegedNullDerefIPSFixture = `{"app_name":"coresymbolicationd","bug_type":"309","os_version":"macOS 27.0 (26A5425a)"}
{"procName":"coresymbolicationd","procPath":"\/System\/Library\/PrivateFrameworks\/CoreSymbolication.framework\/coresymbolicationd","userID":0,"faultingThread":0,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"threads":[{"triggered":true,"id":1,"threadState":{"far":{"value":24}},"frames":[{"imageIndex":0,"imageOffset":13384,"symbol":"TMMapArchive::are_offsets_in_bounds() const"}]}],"usedImages":[{"name":"CoreSymbolication"}]}`

// Privileged victim, real FAR, OOB read -- but the crash is in OUR harness. Gate-0's boundary clause
// still rejects it.
const selfHarnessOOBReadIPSFixture = `{"app_name":"poc_csd","bug_type":"309","os_version":"macOS 27.0 (26A5425a)"}
{"procName":"poc_csd","procPath":"\/private\/tmp\/poc_csd","userID":0,"faultingThread":0,"exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"threads":[{"triggered":true,"id":1,"threadState":{"esr":{"value":2449473542,"description":"(Data Abort) byte read Translation fault"},"far":{"value":4429185024}},"frames":[{"imageIndex":0,"imageOffset":13384,"symbol":"parse_archive"}]}],"usedImages":[{"name":"poc_csd"}]}`

// EXACT FAILURE REPRO: a controlled OOB read that faults inside a distinct ROOT victim is a
// submission-tier arbitrary-read primitive (CLAUDE.md TL;DR #12 / OOB-read priority rule), and
// ips.VerdictProvesNoPrimitive already excludes oob-read-dos for that reason. Before the fix,
// crashIPSProves' NEG switch contradicted that and the finding could never bank.
func TestPrivilegedVictimOOBReadBanks(t *testing.T) {
	p := writeFixtureIPS(t, "coresymbolicationd-oobread.ips", privilegedOOBReadIPSFixture)
	if !crashIPSProves(p, "0x0") {
		t.Fatalf("crashIPSProves = false; a distinct ROOT victim OOB read with a real FAR must register a finding")
	}
	if crashIPSNeg(p) {
		t.Fatalf("crashIPSNeg = true; the same artifact must not be scored invalid evidence for hot-target ranking")
	}
}

// OPPOSITE EDGE (must still fail): no privilege boundary. A uid=501 victim OOB read banks nothing.
func TestUnprivilegedVictimOOBReadStillFails(t *testing.T) {
	p := writeFixtureIPS(t, "csdprobe-oobread.ips", unprivilegedOOBReadIPSFixture)
	if crashIPSProves(p, "0x108000000") {
		t.Fatalf("crashIPSProves = true; a uid=501 victim crosses no privilege boundary and must not bank")
	}
	if !crashIPSNeg(p) {
		t.Fatalf("crashIPSNeg = false; an unprivileged OOB read is still NEG as a write claim")
	}
}

// OPPOSITE EDGE (must still fail): privileged victim but a NULL+offset fault address. FAR < 0x1000
// is a real recoverable DoS and the carve-out must not launder it.
func TestPrivilegedNullPageOOBReadStillFails(t *testing.T) {
	p := writeFixtureIPS(t, "coresymbolicationd-nullpage.ips", privilegedNullPageOOBReadIPSFixture)
	if crashIPSProves(p, "0x0") {
		t.Fatalf("crashIPSProves = true; FAR inside the reserved low page is NULL-deref DoS, not an arbitrary read")
	}
}

// OPPOSITE EDGE (must still fail): the carve-out is scoped to the oob-read-dos verdict only.
func TestPrivilegedNullDerefVerdictStillFails(t *testing.T) {
	p := writeFixtureIPS(t, "coresymbolicationd-nullderef.ips", privilegedNullDerefIPSFixture)
	if crashIPSProves(p, "0x108000000") {
		t.Fatalf("crashIPSProves = true; null-deref-dos on a root victim must stay NEG")
	}
	if !crashIPSNeg(p) {
		t.Fatalf("crashIPSNeg = false; null-deref-dos must stay NEG")
	}
}

// OPPOSITE EDGE (must still fail): Gate-0 boundary clause. Harness crash proves no boundary.
func TestSelfHarnessOOBReadStillFails(t *testing.T) {
	p := writeFixtureIPS(t, "poc_csd-oobread.ips", selfHarnessOOBReadIPSFixture)
	if crashIPSProves(p, "0x108000000") {
		t.Fatalf("crashIPSProves = true; a self-harness crash crosses no boundary regardless of uid")
	}
	if !crashIPSNeg(p) {
		t.Fatalf("crashIPSNeg = false; a self-harness crash is invalid boundary evidence")
	}
}

// MUST-STILL-FAIL missing-artifact test: the gate stays fail-closed. A self-asserted -far with no
// readable artifact is the static-only class the program was nearly removed for.
func TestMissingArtifactStillFailsPrivilegedOOBReadGate(t *testing.T) {
	if crashIPSProves(filepath.Join(t.TempDir(), "absent-oobread.ips"), "0x108000000") {
		t.Fatalf("crashIPSProves = true for a nonexistent .ips; the carve-out must not open a fail-open path")
	}
}
