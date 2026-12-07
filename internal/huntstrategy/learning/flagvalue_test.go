package learning

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFlagIPS(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "flag.ips")
	raw := `{"procName":"VTDecoderXPCService","procPath":"\/System\/Library\/Frameworks\/VideoToolbox.framework\/Versions\/A\/XPCServices\/VTDecoderXPCService.xpc\/Contents\/MacOS\/VTDecoderXPCService","faultingThread":0,"threads":[{"frames":[{"symbol":"target_leaf","imageIndex":0}],"threadState":{"far":{"value":1152921504606846976},"esr":{"value":2449473542}}}],"usedImages":[{"name":"VideoToolbox"}]}`
	if err := os.WriteFile(p, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeCrashIPS writes a distinct-victim, controlled-write crash .ips to t.TempDir() and returns its
// path — the runtime artifact a "crashed" observation now needs to clear crashIPSProves (fail-closed).
// It reuses writeFlagIPS's JSON shape (procName VTDecoderXPCService under a /System path, so
// ips.Parse gives SelfHarness=false + a distinct victim) but: (a) the faulting thread carries a real
// heap FAR (0x171dd8000 >= 0x1000, in a MALLOC_NANO region) and an ESR whose WnR bit = 1 (a store),
// so the §9d/§9f verdict is a controlled-write candidate, not a NULL-deref / OOB-read / wilderness DoS;
// (b) it is two lines (header + body) so ips.parseBody reads the threadState FAR rather than leaving it
// blank; (c) it carries NO symbolicated frame, so the crash signature falls back to the FAR page (see
// findingSig) and distinct-FAR crashes stay distinct instead of collapsing on a shared faulting fn.
func writeCrashIPS(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "crash.ips")
	raw := `{"bug_type":"309","incident_id":"TEST-CRASH"}` + "\n" +
		`{"procName":"VTDecoderXPCService","procPath":"\/System\/Library\/Frameworks\/VideoToolbox.framework\/Versions\/A\/XPCServices\/VTDecoderXPCService.xpc\/Contents\/MacOS\/VTDecoderXPCService","faultingThread":0,"threads":[{"threadState":{"far":{"value":6205308928},"esr":{"value":2449473606}}}],"usedImages":[{"name":"VideoToolbox"}],"vmRegionInfo":"0x171dd8000-0x171dd9000 [ 4K] rw-\/rwx SM=PRV MALLOC_NANO"}`
	if err := os.WriteFile(p, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeLeakFile writes a small, non-empty captured-bytes file to t.TempDir() and returns its path —
// the persisted, re-inspectable host file a "leaked" observation now needs to clear leakEvidenceOK
// (fail-closed; inline prose no longer banks).
func writeLeakFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "leak.bin")
	if err := os.WriteFile(p, []byte("baseline denied; daemon returned protected bytes: 41 42 43 44\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTCCFlagRequiresModifiedMarkerInEvidenceFile(t *testing.T) {
	if HasArtifact(AttemptResult{
		Outcome:  "flagged",
		Evidence: "/tmp/missing-tcc.log",
		Note:     "FLAG_CAPTURED=tcc:user\nUser: modified",
	}) {
		t.Fatalf("TCC flag must not pass from note text without a readable evidence file")
	}
	bad := writeTextEvidence(t, "tcc-bad.log", "tccutil flag check\nUser: unchanged\nSystem: unchanged\n")
	if HasArtifact(AttemptResult{
		Outcome:  "flagged",
		Evidence: bad,
		Note:     "FLAG_CAPTURED=tcc:user\nUser: modified",
	}) {
		t.Fatalf("TCC flag must require modified marker in evidence file, not just note")
	}
	good := writeTextEvidence(t, "tcc-good.log", "tccutil flag check\nUser: modified\nSystem: unchanged\n")
	if !HasArtifact(AttemptResult{
		Outcome:  "flagged",
		Evidence: good,
		Note:     "FLAG_CAPTURED=tcc:user",
	}) {
		t.Fatalf("TCC flag with modified marker in evidence file must pass")
	}
}

func writeTextEvidence(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Guards the commpage Target-Flag full-64-bit gate added 2026-06-11 after OE900000000025, where the
// loop banked reward-8 on a high-32-only "match".
func TestFlagCaptureValueMismatch(t *testing.T) {
	// caf: captured x6 differs from the declared target (only the high 32 bits coincide).
	cafNote := `FLAG_CAPTURED=commpage-user
_COMM_PAGE_ASB_TARGET_VALUE   @ 0xfffffc320 = 0x08acf5210b466b05
_COMM_PAGE_ASB_TARGET_ADDRESS @ 0xfffffc328 = 0x67e03bd12a4a594e
x6=0x08acf5210ccccccd which "exactly equals" _COMM_PAGE_ASB_TARGET_VALUE
far=0x103174000`
	if !flagCaptureValueMismatch(cafNote, "") {
		t.Fatalf("caf high-32 partial match must be a value mismatch")
	}
	if HasArtifact(AttemptResult{Outcome: "flagged", Evidence: "inline", Note: cafNote}) {
		t.Fatalf("caf flagged finding must NOT pass HasArtifact")
	}

	// Legit capture: far == x22 == declared target (full 64-bit). The cche commpage write-address shape.
	okNote := `FLAG_CAPTURED=commpage:write-address
COMMPAGEASBTARGET_ADDRESS = 0x67e03bd12a4a594e
far = 0x67e03bd12a4a594e
x22 = 0x67e03bd12a4a594e`
	if flagCaptureValueMismatch(okNote, "") {
		t.Fatalf("full-value far==x22==target capture must NOT be a mismatch")
	}
	if !HasArtifact(AttemptResult{Outcome: "flagged", Evidence: writeFlagIPS(t), Note: okNote}) {
		t.Fatalf("a legit full-value capture must pass HasArtifact")
	}
	if HasArtifact(AttemptResult{Outcome: "flagged", Evidence: writeFlagIPS(t), Note: okNote + "\nlocal direct evidence only"}) {
		t.Fatalf("local-direct lab capture must not pass as a confirmed Target Flag")
	}
	if !HasArtifact(AttemptResult{Outcome: "flagged", Evidence: writeFlagIPS(t), Note: okNote + "\nnot tcc; commpage proof only"}) {
		t.Fatalf("incidental tcc text must not force TCC flag evidence rules onto commpage proof")
	}

	// Fail-open: no ASB target declared = cannot compare = not rejected.
	if flagCaptureValueMismatch(`FLAG_CAPTURED=commpage-user far=0xdeadbeef00000000`, "") {
		t.Fatalf("no declared target must fail-open (not rejected)")
	}
}

// Guards the self-sourced-provenance gate added 2026-07-10 after OE9000000000024 (cche coeff_compose):
// the harness READS the ASB target from its own commpage and plants it, so even a full-64-bit match in
// a DISTINCT victim is a pointer the caller supplied to itself (Apple: "reads COMMPAGE_ASB_TARGET_VALUE
// and COMMPAGE_ASB_TARGET_ADDRESS directly from its own commpage and then plants that value"). This is
// what ips.Parse's SelfHarness (procPath-keyed) misses when a genuine Apple victim faults.
// TestFlagEvidenceRepoRelativePath locks the HEIFStereo structural downgrade: a real
// target-flag artifact persisted under submissions/... must be accepted even when the
// evidence path is repo-relative rather than absolute.
func TestFlagEvidenceRepoRelativePath(t *testing.T) {
	dir := t.TempDir()
	checkout := filepath.Join(dir, "appleworm")
	evDir := filepath.Join(checkout, "submissions", "pkg", "apple", "evidence", "target-flag")
	if err := os.MkdirAll(evDir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(evDir, "flag.ips")
	raw := `{"bug_type":"309","incident_id":"REPO-RELATIVE-FLAG"}` + "\n" +
		`{"procName":"ImageIOXPCService","procPath":"\/System\/Library\/Frameworks\/ImageIO.framework\/Versions\/A\/XPCServices\/ImageIOXPCService.xpc\/Contents\/MacOS\/ImageIOXPCService","faultingThread":0,"threads":[{"frames":[{"symbol":"target_leaf","imageIndex":0}],"threadState":{"far":{"value":1152921504606846976},"esr":{"value":2449473542}}}],"usedImages":[{"name":"ImageIO"}]}`
	if err := os.WriteFile(p, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(checkout)

	note := "FLAG_CAPTURED=commpage-user\nCOMMPAGEASBTARGET_ADDRESS = 0x1000000000000000\nfar = 0x1000000000000000"
	ev := "submissions/pkg/apple/evidence/target-flag/flag.ips"
	if !HasArtifact(AttemptResult{Outcome: "flagged", Evidence: ev, Note: note, Novel: true}) {
		t.Fatalf("repo-relative target-flag evidence path must be accepted")
	}
	if flagCaptureValueMismatch(note, ev) {
		t.Fatalf("repo-relative evidence must participate in value-mismatch check and not mismatch")
	}
	// Ensure the contrivance/value scanners also read the repo-relative evidence file.
	selfSourced := note + "\n*(volatile uint64_t *)&_COMM_PAGE_ASB_TARGET_ADDRESS"
	if !flagCaptureContrived(selfSourced, ev) {
		t.Fatalf("repo-relative evidence must be scanned for self-sourced provenance")
	}
}

func TestFlagCaptureSelfSourcedProvenance(t *testing.T) {
	// Baseline: a full-64-bit-match DECLARATION with a distinct-victim IPS is a legit capture and must
	// still pass — the fix must not downgrade a real capture that merely names the target.
	decl := `FLAG_CAPTURED=commpage:write-address
COMMPAGEASBTARGET_ADDRESS = 0x67e03bd12a4a594e
far = 0x67e03bd12a4a594e
x22 = 0x67e03bd12a4a594e`
	if flagCaptureContrived(decl, "") {
		t.Fatalf("a full-match DECLARATION without a commpage read must NOT be flagged contrived")
	}
	if !HasArtifact(AttemptResult{Outcome: "flagged", Evidence: writeFlagIPS(t), Note: decl}) {
		t.Fatalf("a legit full-match declaration with a distinct-victim IPS must still pass")
	}

	// Self-sourced in the note: the harness reads the ASB address off its own commpage and plants it.
	// Must be contrived, and must NOT pass HasArtifact even with a distinct-victim IPS.
	selfSourced := decl + "\nuint64_t asb = read_u64(_COMM_PAGE_ASB_TARGET_ADDRESS);\nptexts[0] = asb;"
	if !flagCaptureContrived(selfSourced, "") {
		t.Fatalf("harness reading _COMM_PAGE_ASB_TARGET off its own commpage must be contrived")
	}
	if HasArtifact(AttemptResult{Outcome: "flagged", Evidence: writeFlagIPS(t), Note: selfSourced}) {
		t.Fatalf("self-sourced commpage capture must NOT pass even with a distinct-victim IPS")
	}

	// The read-back can hide in the evidence file (C pointer deref) instead of the note.
	ev := writeTextEvidence(t, "cche_harness.c", "uint64_t v = *(volatile uint64_t *)_COMM_PAGE_ASB_TARGET_VALUE;\n")
	if !flagCaptureContrived("FLAG_CAPTURED=commpage-user", ev) {
		t.Fatalf("self-source pointer-deref read in the evidence file must be flagged contrived")
	}

	// dlsym-resolved ASB target then embedded is contrived too.
	if !flagCaptureContrived(`FLAG_CAPTURED=commpage-user resolved via dlsym(h,"asb_target_value") then embedded`, "") {
		t.Fatalf("dlsym-sourced ASB target must be flagged contrived")
	}
}
