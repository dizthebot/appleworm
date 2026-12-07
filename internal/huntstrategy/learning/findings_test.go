package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfirmedFindingsSink(t *testing.T) {
	SetDataRoot(t.TempDir())
	// Noise / unsubstantiated claims that must NOT land in the central sink:
	Observe(AttemptResult{Surface: "fuzz:exr", Strategy: "dimprod-canary", Outcome: "crashed", FAR: "0xacfa760020"}) // re-fire, not novel
	Observe(AttemptResult{Surface: "s", Strategy: "x", Outcome: "parsed"})
	Observe(AttemptResult{Surface: "s", Strategy: "x", Outcome: "rejected"})
	Observe(AttemptResult{Surface: "sideeffect:tcc", Strategy: "mdq", Outcome: "leaked", Evidence: "out.txt"})                                                                                                                        // re-confirm, not novel
	Observe(AttemptResult{Surface: "fuzz:k", Strategy: "d", Outcome: "crashed", Novel: true, FAR: "0x0"})                                                                                                                             // GATE: FAR=0 NULL-deref
	Observe(AttemptResult{Surface: "fuzz:k2", Strategy: "d", Outcome: "crashed", Novel: true})                                                                                                                                        // GATE: no FAR
	Observe(AttemptResult{Surface: "se:tcc", Strategy: "m", Outcome: "leaked", Novel: true})                                                                                                                                          // GATE: no evidence
	Observe(AttemptResult{Surface: "se:tcc-long", Strategy: "m", Outcome: "leaked", Novel: true, Note: "This is a detailed-looking autonomous note, but it has no persisted evidence path and must not become a confirmed finding."}) // GATE: prose is not evidence
	Observe(AttemptResult{Surface: "targetflag:commpage", Strategy: "pc", Outcome: "flagged", Novel: true})                                                                                                                           // GATE: no evidence
	Observe(AttemptResult{Surface: "targetflag:tcc", Strategy: "db", Outcome: "flagged", Novel: true, Evidence: "/tmp/tcc.log", Note: "modified but missing marker"})                                                                 // GATE: no FLAG_CAPTURED marker
	if got := ConfirmedFindings(); len(got) != 0 {
		t.Fatalf("sink should be empty after noise + gated claims, got %d: %+v", len(got), got)
	}
	// Substantiated new artifacts that MUST land:
	flagIPS := writeFlagIPS(t)
	gpsEvidence := writeTextEvidence(t, "gps.log", "baseline denied; mdquery returned GPS metadata\n")
	Observe(AttemptResult{Surface: "targetflag:commpage", Strategy: "pc", Outcome: "flagged", Novel: true, Evidence: flagIPS, Note: "FLAG_CAPTURED=commpage:pc pc=_COMM_PAGE_ASB_TARGET_ADDRESS"})
	Observe(AttemptResult{Surface: "fuzz:ktx", Strategy: "dimprod", Outcome: "crashed", Novel: true, FAR: "0x12340000", Evidence: writeCrashIPS(t)})
	Observe(AttemptResult{Surface: "sideeffect:tcc", Strategy: "mdquery-gps", Outcome: "leaked", Novel: true, Evidence: gpsEvidence})
	Observe(AttemptResult{Surface: "lead:exr", Strategy: "groom", Outcome: "crashed", Converted: true, FAR: "0xb0da6e8c", Evidence: writeCrashIPS(t)})
	got := ConfirmedFindings()
	if len(got) != 4 {
		t.Fatalf("sink should hold 4 confirmed (flag, FAR-backed crash, evidence-backed leak, converted crash), got %d", len(got))
	}
	if got[0].Kind != "flag" || got[1].Kind != "crash" || got[2].Kind != "leak" {
		t.Fatalf("unexpected kinds: %q %q %q", got[0].Kind, got[1].Kind, got[2].Kind)
	}
	if got[0].Evidence != flagIPS || got[2].Evidence != gpsEvidence {
		t.Fatalf("finding evidence was not persisted: flag=%q leak=%q", got[0].Evidence, got[2].Evidence)
	}
}

func TestNeedsAuditStatsMatchFindingCandidatesByStructuredTuple(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	t.Chdir(root)

	findingsPath := FindingsFile()
	if err := os.MkdirAll(filepath.Dir(findingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	openPkg := filepath.Join(root, "submissions", "nehelper-cycle9")
	suppressedPkg := filepath.Join(root, "submissions", "revisiond-sent-proof")
	inactiveNonAuditPkg := filepath.Join(root, "submissions", "333-audioaccessoryd")
	activeNonAuditPkg := filepath.Join(root, "submissions", "444-helpd")
	writePackageStatusForTest(t, suppressedPkg, "suppressed")
	writePackageStatusForTest(t, inactiveNonAuditPkg, "suppressed")
	writePackageStatusForTest(t, activeNonAuditPkg, "sent")
	writeJSONLine(t, findingsPath, Finding{
		Unix:     111,
		Surface:  "nehelper-CacheManager",
		Strategy: "cycle9",
		Kind:     "leak",
		Sig:      "leak|lead:nehelper",
	})
	writeJSONLine(t, findingsPath, Finding{
		Unix:     222,
		Surface:  "revisiond",
		Strategy: "sent-proof",
		Kind:     "leak",
		Sig:      "leak|lead:revisiond",
	})
	writeJSONLine(t, findingsPath, Finding{
		Unix:     333,
		Surface:  "audioaccessoryd",
		Strategy: "chain-only",
		Kind:     "leak",
		Sig:      "leak|lead:audioaccessoryd",
	})
	writeJSONLine(t, findingsPath, Finding{
		Unix:     444,
		Surface:  "helpd",
		Strategy: "sandbox-escape",
		Kind:     "leak",
		Sig:      "leak|lead:helpd",
	})
	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix:     111,
		Surface:  "nehelper-CacheManager",
		Strategy: "cycle9",
		Reason:   "loop pre-screen: reject-before-triage / do-not-package",
		Path:     openPkg,
	})
	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix:     222,
		Surface:  "revisiond",
		Strategy: "sent-proof",
		Reason:   "loop pre-screen: reject-before-triage / do-not-package",
		Path:     suppressedPkg,
	})

	st := NeedsAuditStatsForFindings(ConfirmedFindings())
	if st.Total != 2 || st.UnresolvedRows != 1 || st.ResolvedRows != 1 || st.MatchedFindingRows != 2 || st.MatchedUnresolvedFindingRows != 1 {
		t.Fatalf("stats total=%d unresolved=%d resolved=%d matched=%d unresolvedMatched=%d, want 2/1/1/2/1", st.Total, st.UnresolvedRows, st.ResolvedRows, st.MatchedFindingRows, st.MatchedUnresolvedFindingRows)
	}
	if got := st.ReasonCounts["loop pre-screen: reject-before-triage / do-not-package"]; got != 2 {
		t.Fatalf("reason count=%d, want 2", got)
	}
	if got := st.StatusCounts["missing-package-status"]; got != 1 {
		t.Fatalf("missing status count=%d, want 1", got)
	}
	if got := st.StatusCounts["suppressed"]; got != 1 {
		t.Fatalf("suppressed status count=%d, want 1", got)
	}
	if detail := st.Detail(2, 2); !strings.Contains(detail, "2 needs-audit row") || !strings.Contains(detail, "1 unresolved") || !strings.Contains(detail, "1 resolved") || !strings.Contains(detail, "1 unresolved overlap finding candidate") || !strings.Contains(detail, openPkg) {
		t.Fatalf("detail missing audit breakdown: %q", detail)
	}
	nonAudit := NonAuditFindingPackageStatusStats(ConfirmedFindings())
	if nonAudit.TotalNonAuditRows != 2 || nonAudit.ActiveRows != 1 || nonAudit.InactiveRows != 1 || nonAudit.AwaitingAppleOutcomeRows != 1 {
		t.Fatalf("non-audit package stats total=%d active=%d inactive=%d awaiting=%d, want 2/1/1/1", nonAudit.TotalNonAuditRows, nonAudit.ActiveRows, nonAudit.InactiveRows, nonAudit.AwaitingAppleOutcomeRows)
	}
	if got := nonAudit.StatusCounts["sent"]; got != 1 {
		t.Fatalf("sent non-audit status count=%d, want 1", got)
	}
	if got := nonAudit.StatusCounts["suppressed"]; got != 1 {
		t.Fatalf("suppressed non-audit status count=%d, want 1", got)
	}
}

func TestNeedsAuditStatsResolveStatusAfterPackageQuarantine(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	originalPkg := filepath.Join(root, "submissions", "1784000001-example")
	quarantinedPkg := filepath.Join(root, "submissions", "quarantine", "1784000001-example")
	writePackageStatusForTest(t, quarantinedPkg, "suppressed")
	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix: 1784000001, Surface: "example", Strategy: "quarantined", Path: originalPkg,
	})

	st := NeedsAuditStatsForFindings(nil)
	if st.UnresolvedRows != 0 || st.ResolvedRows != 1 {
		t.Fatalf("stats unresolved=%d resolved=%d, want 0/1", st.UnresolvedRows, st.ResolvedRows)
	}
	if got := st.StatusCounts["quarantined"]; got != 1 {
		t.Fatalf("quarantined status count=%d, want 1", got)
	}
}

func TestNeedsAuditStatsTreatQuarantineLocationAsResolvedDespiteStaleDraftStatus(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	quarantinedOriginal := filepath.Join(root, "submissions", "1784000002-quarantined-draft")
	quarantinedPkg := filepath.Join(root, "submissions", "quarantine", "1784000002-quarantined-draft")
	liveDraftPkg := filepath.Join(root, "submissions", "1784000003-live-draft")
	writePackageStatusForTest(t, quarantinedPkg, "draft")
	writePackageStatusForTest(t, liveDraftPkg, "draft")
	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix: 1784000002, Surface: "example", Strategy: "quarantined-draft", Path: quarantinedOriginal,
	})
	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix: 1784000003, Surface: "example", Strategy: "live-draft", Path: liveDraftPkg,
	})

	st := NeedsAuditStatsForFindings(nil)
	if st.UnresolvedRows != 1 || st.ResolvedRows != 1 {
		t.Fatalf("stats unresolved=%d resolved=%d, want 1/1", st.UnresolvedRows, st.ResolvedRows)
	}
	if got := st.StatusCounts["quarantined"]; got != 1 {
		t.Fatalf("quarantined status count=%d, want 1", got)
	}
	if got := st.StatusCounts["draft"]; got != 1 {
		t.Fatalf("live draft status count=%d, want 1", got)
	}
}

func TestNeedsAuditStatsResolveRenamedQuarantineByFindingTimestamp(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	originalPkg := filepath.Join(root, "submissions", "1784000004-original-name")
	renamedQuarantine := filepath.Join(root, "submissions", "quarantine", "1784000004-offsurface-evidence-renamed")
	if err := os.MkdirAll(renamedQuarantine, 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix: 1784000004, Surface: "example", Strategy: "renamed-quarantine", Path: originalPkg,
	})

	st := NeedsAuditStatsForFindings(nil)
	if st.UnresolvedRows != 0 || st.ResolvedRows != 1 {
		t.Fatalf("stats unresolved=%d resolved=%d, want 0/1", st.UnresolvedRows, st.ResolvedRows)
	}
	if got := st.StatusCounts["quarantined"]; got != 1 {
		t.Fatalf("quarantined status count=%d, want 1", got)
	}
}

func TestNeedsAuditStatsResolveCanonicalPackageByExactFindingArtifact(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	canonicalPkg := filepath.Join(root, "submissions", "1784000000-canonical")
	writePackageStatusForTest(t, canonicalPkg, "hold")
	if err := os.MkdirAll(filepath.Join(canonicalPkg, "apple"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(canonicalPkg, "apple", "EVIDENCE_MANIFEST.txt"), []byte(strings.Join([]string{
		"surface=cd9660:rrip_handler_length_trust",
		"strategy=device-served-parser",
		"Copied evidence files:",
		"- evidence/exact-kernel-oob.panic",
		"",
	}, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}

	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix: 1784000001, Surface: "cd9660:rrip_handler_length_trust", Strategy: "device-served-parser",
		Path: filepath.Join(root, "submissions", "1784000001-stale-planned-path"),
	})
	writeJSONLine(t, NeedsAuditFile(), NeedsAuditFinding{
		Unix: 1784000002, Surface: "cd9660:rrip_handler_length_trust", Strategy: "device-served-parser",
		Path: filepath.Join(root, "submissions", "1784000002-neighbor-planned-path"),
	})

	findings := []Finding{
		{Unix: 1784000001, Surface: "cd9660:rrip_handler_length_trust", Strategy: "device-served-parser", Evidence: filepath.Join(root, "evidence", "exact-kernel-oob.panic")},
		{Unix: 1784000002, Surface: "cd9660:rrip_handler_length_trust", Strategy: "device-served-parser", Evidence: filepath.Join(root, "evidence", "different-kernel-oob.panic")},
	}
	st := NeedsAuditStatsForFindings(findings)
	if st.UnresolvedRows != 1 || st.ResolvedRows != 1 {
		t.Fatalf("stats unresolved=%d resolved=%d, want 1/1", st.UnresolvedRows, st.ResolvedRows)
	}
	if got := st.StatusCounts["hold"]; got != 1 {
		t.Fatalf("canonical exact-artifact status count=%d, want 1", got)
	}
	if got := st.StatusCounts["missing-package-status"]; got != 1 {
		t.Fatalf("different-artifact sibling missing count=%d, want 1", got)
	}
}

func TestNeedsAuditNormalizePackageStatusMirrorsPackageStatusAliases(t *testing.T) {
	cases := map[string]string{
		"duplicate-submitted": "duplicate-sent",
		"follow-up":           "follow-up-evidence",
		"followup":            "follow-up-evidence",
		"addendum":            "addendum-ready",
	}
	for raw, want := range cases {
		if got := normalizePackageStatus(raw); got != want {
			t.Fatalf("normalizePackageStatus(%q)=%q, want %q", raw, got, want)
		}
	}
}

func writeJSONLine(t *testing.T, path string, row any) {
	t.Helper()
	b, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
}

func writePackageStatusForTest(t *testing.T, dir, status string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(map[string]string{
		"status": status,
		"note":   "test status",
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "PACKAGE_STATUS.json"), append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFindingsDedupBySignature(t *testing.T) {
	SetDataRoot(t.TempDir())
	// Same surface + same fault page (low 16 bits differ) = same bug → ONE finding (no 31-Hydra spam).
	Observe(AttemptResult{Surface: "crashwatch:Hydra", Strategy: "oop", Outcome: "crashed", Novel: true, FAR: "0xbeef0000c0de0000", Evidence: writeCrashIPS(t)})
	Observe(AttemptResult{Surface: "crashwatch:Hydra", Strategy: "oop", Outcome: "crashed", Novel: true, FAR: "0xbeef0000c0de1234", Evidence: writeCrashIPS(t)})
	Observe(AttemptResult{Surface: "crashwatch:Hydra", Strategy: "oop", Outcome: "crashed", Novel: true, FAR: "0xbeef0000c0de9999", Evidence: writeCrashIPS(t)})
	if got := ConfirmedFindings(); len(got) != 1 {
		t.Fatalf("same-page crash family must dedup to 1 finding, got %d", len(got))
	}
	// A different fault page IS a distinct bug.
	Observe(AttemptResult{Surface: "crashwatch:Hydra", Strategy: "oop", Outcome: "crashed", Novel: true, FAR: "0x1111222200000000", Evidence: writeCrashIPS(t)})
	if got := ConfirmedFindings(); len(got) != 2 {
		t.Fatalf("distinct fault page must add a finding, got %d", len(got))
	}
}

func TestLeakFindingsDedupByStableLeadAcrossStrategyRenames(t *testing.T) {
	SetDataRoot(t.TempDir())
	evidence := writeTextEvidence(t, "leak.log", "baseline denied; daemon returned protected value\n")

	Observe(AttemptResult{Lead: "vpn-cache-leak", Surface: "nehelper-CacheManager", Strategy: "fresh-runtime-proof", Outcome: "leaked", Novel: true, Evidence: evidence})
	Observe(AttemptResult{Lead: "vpn-cache-leak", Surface: "nehelper-CacheManager", Strategy: "fresh-owner-proof-cycle2", Outcome: "leaked", Novel: true, Evidence: evidence})
	if got := ConfirmedFindings(); len(got) != 1 {
		t.Fatalf("one stable lead must produce one finding despite strategy renames, got %d: %#v", len(got), got)
	}

	Observe(AttemptResult{Lead: "distinct-vpn-cache-leak", Surface: "nehelper-CacheManager", Strategy: "fresh-runtime-proof", Outcome: "leaked", Novel: true, Evidence: evidence})
	if got := ConfirmedFindings(); len(got) != 2 {
		t.Fatalf("distinct stable leads on one surface must remain distinct, got %d: %#v", len(got), got)
	}
}

func TestLeakFindingsMaterializeFallbackLeadAcrossStrategyRenames(t *testing.T) {
	SetDataRoot(t.TempDir())
	evidence := writeTextEvidence(t, "leak.log", "baseline denied; daemon returned protected value\n")

	Observe(AttemptResult{Surface: "nehelper-CacheManager", Strategy: "fresh-runtime-proof", Outcome: "leaked", Novel: true, Evidence: evidence})
	Observe(AttemptResult{Surface: "nehelper-CacheManager", Strategy: "fresh-owner-proof-cycle2", Outcome: "leaked", Converted: true, Evidence: evidence})
	got := ConfirmedFindings()
	if len(got) != 1 {
		t.Fatalf("fallback surface lead must dedup strategy-renamed observations, got %d: %#v", len(got), got)
	}
	if got[0].Lead != "nehelper-cachemanager" {
		t.Fatalf("finding must persist its resolved fallback lead, got %q", got[0].Lead)
	}
}

func TestLeakFindingsDedupLegacyStrategySignatureByCanonicalLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	evidence := writeTextEvidence(t, "leak.log", "baseline denied; daemon returned protected value\n")
	legacy := `{"unix":1,"surface":"nehelper-CacheManager","strategy":"fresh-runtime-proof","kind":"leak","reward":2,"evidence":"` + evidence + `","sig":"leak|nehelper-cachemanager|fresh-runtime-proof"}` + "\n"
	if err := os.WriteFile(FindingsFile(), []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}

	Observe(AttemptResult{Lead: "nehelper-cachemanager", Surface: "nehelper-CacheManager", Strategy: "fresh-owner-proof-cycle2", Outcome: "leaked", Converted: true, Evidence: evidence})
	if got := ConfirmedFindings(); len(got) != 1 {
		t.Fatalf("legacy strategy signature must dedup against canonical lead identity, got %d: %#v", len(got), got)
	}
}

func TestGateDowngradesUnsubstantiated(t *testing.T) {
	SetDataRoot(t.TempDir())
	// novel crash with FAR=0 → reward 0 (downgraded), not the +5 novel-crash reward
	if rw := Observe(AttemptResult{Surface: "s", Strategy: "x", Outcome: "crashed", Novel: true, FAR: "0x0"}); rw != 0 {
		t.Fatalf("FAR=0 novel crash must downgrade to reward 0, got %v", rw)
	}
	// novel crash with a real FAR but NO .ips → downgraded to 0 (fail-closed; a self-asserted FAR is the static-only class)
	if rw := Observe(AttemptResult{Surface: "s2", Strategy: "x", Outcome: "crashed", Novel: true, FAR: "0xdeadbeef"}); rw != 0 {
		t.Fatalf("high-FAR novel crash with no .ips must downgrade to 0, got %v", rw)
	}
	// novel crash with a real FAR AND a distinct-victim .ips → full novel reward
	if rw := Observe(AttemptResult{Surface: "s3", Strategy: "x", Outcome: "crashed", Novel: true, FAR: "0xdeadbeef", Evidence: writeCrashIPS(t)}); rw != RewardNovelCrash {
		t.Fatalf("FAR+.ips crash must score %v, got %v", RewardNovelCrash, rw)
	}
	// novel leak with no evidence → downgraded to 0
	if rw := Observe(AttemptResult{Surface: "se", Strategy: "x", Outcome: "leaked", Novel: true}); rw != 0 {
		t.Fatalf("evidence-less novel leak must downgrade to 0, got %v", rw)
	}
	// novel leak with only prose → downgraded to 0
	if rw := Observe(AttemptResult{Surface: "se-note", Strategy: "x", Outcome: "leaked", Novel: true, Note: "Long notes are useful context but are not runtime artifacts and cannot satisfy Gate 0."}); rw != 0 {
		t.Fatalf("prose-only novel leak must downgrade to 0, got %v", rw)
	}
	// novel leak with missing path-like evidence → downgraded 0
	if rw := Observe(AttemptResult{Surface: "se-missing-path", Strategy: "x", Outcome: "leaked", Novel: true, Evidence: "missing-leak-output.txt"}); rw != 0 {
		t.Fatalf("missing path-like leak evidence must downgrade 0, got %v", rw)
	}
	// novel leak with real evidence file → full reward
	if rw := Observe(AttemptResult{Surface: "se2", Strategy: "x", Outcome: "leaked", Novel: true, Evidence: writeTextEvidence(t, "leak.log", "baseline denied; daemon returned protected value\n")}); rw != RewardLeak {
		t.Fatalf("file-backed novel leak must score %v, got %v", RewardLeak, rw)
	}
	// novel leak with only inline prose (no persisted file) → downgraded to 0 (fail-closed; inline prose is not evidence)
	if rw := Observe(AttemptResult{Surface: "se-inline", Strategy: "x", Outcome: "leaked", Novel: true, Evidence: "baseline denied; daemon returned protected value"}); rw != 0 {
		t.Fatalf("inline-prose novel leak must downgrade to 0, got %v", rw)
	}
	// novel Target Flag with evidence + FLAG_CAPTURED marker → higher flag reward
	if rw := Observe(AttemptResult{Surface: "tf", Strategy: "x", Outcome: "flagged", Novel: true, Evidence: writeFlagIPS(t), Note: "FLAG_CAPTURED=commpage:register"}); rw != RewardTargetFlag {
		t.Fatalf("flag-backed finding must score %v, got %v", RewardTargetFlag, rw)
	}
}

func TestGateRejectsContrivedFlagCapture(t *testing.T) {
	SetDataRoot(t.TempDir())
	// In-process tagged-pointer obfuscator forge: FAR is self-manufactured, not attacker-reproducible.
	if HasArtifact(AttemptResult{Outcome: "flagged", Evidence: "/tmp/nope.ips", Note: "FLAG_CAPTURED=commpage:read-address FAR==ASB_TARGET_ADDRESS; value solved in-proc from objc obfuscator"}) {
		t.Fatalf("in-proc obfuscator forge must not count as a Target-Flag artifact")
	}
	if rw := Observe(AttemptResult{Surface: "targetflag:commpage", Strategy: "tc", Outcome: "flagged", Novel: true, Evidence: "/tmp/nope.ips", Note: "FLAG_CAPTURED=commpage:read-address tagged ptr forged via objc_debug_taggedpointer_obfuscator"}); rw != 0 {
		t.Fatalf("contrived flag capture must downgrade to reward 0, got %v", rw)
	}
	// Type confusion that only decodes with secure coding disabled is unreachable on real surfaces.
	if HasArtifact(AttemptResult{Outcome: "flagged", Evidence: "/tmp/nope.ips", Note: "FLAG_CAPTURED=commpage:read-address requiresSecureCoding=NO NSKeyedUnarchiver type confusion"}) {
		t.Fatalf("requiresSecureCoding=NO capture must not count as a Target-Flag artifact")
	}
	if got := ConfirmedFindings(); len(got) != 0 {
		t.Fatalf("contrived captures must not enter the findings sink, got %d", len(got))
	}
	// Control: a clean capture (no obfuscator, no secure-coding-off) still counts as an artifact.
	if !HasArtifact(AttemptResult{Outcome: "flagged", Evidence: writeFlagIPS(t), Note: "FLAG_CAPTURED=commpage:register pc=_COMM_PAGE_ASB_TARGET_ADDRESS"}) {
		t.Fatalf("clean Target-Flag capture must remain an artifact")
	}
}

func TestGateRejectsPolicyDeadLeakConfessions(t *testing.T) {
	SetDataRoot(t.TempDir())

	cases := []AttemptResult{
		{
			Surface:  "spoofed-injection",
			Strategy: "trustd-aia-caissuers-confused-deputy-egress",
			Outcome:  "leaked",
			Novel:    true,
			Evidence: "direct connect denied; trustd GET attacker path",
			Note:     "BY-DESIGN risk flagged for human red-team; egress contains only attacker-supplied bytes and SecTrustSetNetworkFetchAllowed(false) suppresses it",
		},
		{
			Surface:  "airportd",
			Strategy: "rememberwifiprofile-unentitled-persist",
			Outcome:  "leaked",
			Novel:    true,
			Evidence: "known network persisted",
			Note:     "same airportd class; API is soft-enforced warn-only and all entitlement requirements will be strictly enforced in a future release",
		},
		{
			Surface:  "sideeffect:tcc",
			Strategy: "fsevents-home-stream",
			Outcome:  "leaked",
			Novel:    true,
			Evidence: "paths streamed",
			Note:     "metadata-only path/activity leak; file metadata is not TCC-protected",
		},
	}
	for _, tc := range cases {
		if HasArtifact(tc) {
			t.Fatalf("policy-dead leak must not count artifact: %+v", tc)
		}
		if rw := Observe(tc); rw != 0 {
			t.Fatalf("policy-dead leak must downgrade reward 0, got %v for %+v", rw, tc)
		}
	}
	if got := ConfirmedFindings(); len(got) != 0 {
		t.Fatalf("policy-dead leaks must not enter findings sink, got %d", len(got))
	}

	control := AttemptResult{
		Surface:  "spoofed-injection",
		Strategy: "real-boundary-bypass",
		Outcome:  "leaked",
		Novel:    true,
		Evidence: writeLeakFile(t),
		Note:     "Why this is not by-design: caller cannot otherwise read the protected secret.",
	}
	if !HasArtifact(control) {
		t.Fatalf("not-by-design argument must not be mistaken for by-design confession")
	}
}

func TestGateAllowsAttackerSuppliedBytesAsPositiveBoundaryProof(t *testing.T) {
	SetDataRoot(t.TempDir())
	r := AttemptResult{
		Surface:  "xpc-daemon-boundary",
		Strategy: "runtime-trace",
		Outcome:  "leaked",
		Novel:    true,
		Evidence: writeTextEvidence(t, "dtrace.log", "dtrace: privileged leaf executed with attacker bytes marker=appleworm123\n"),
		Note:     "dtrace shows privileged side executed leaf with attacker-supplied bytes after sandboxed client delivery",
	}
	if !HasArtifact(r) {
		t.Fatalf("attacker-supplied bytes can be positive Gate-0 boundary proof, not policy-dead")
	}
	if rw := Observe(r); rw != RewardLeak {
		t.Fatalf("reward=%v, want RewardLeak for runtime-backed positive proof", rw)
	}
	if got := ConfirmedFindings(); len(got) != 1 || got[0].Surface != r.Surface {
		t.Fatalf("positive boundary proof should enter findings sink, got %#v", got)
	}
}

func TestConfirmedFindingsQuarantinesWeakLegacyFlags(t *testing.T) {
	SetDataRoot(t.TempDir())
	raw := `{"unix":1,"surface":"targetflag:commpage","strategy":"pc","kind":"flag","reward":8,"evidence":"/tmp/flag.ips","sig":"weak","note":"FLAG_CAPTURED=commpage-user: local direct evidence only"}`
	raw += "\n" + `{"unix":2,"surface":"fuzz:exr","strategy":"dimprod","kind":"crash","reward":5,"far":"0x12340000","sig":"crash"}`
	if err := os.WriteFile(FindingsFile(), []byte(raw+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := WeakConfirmedFindingCount(); got != 1 {
		t.Fatalf("weak legacy flag count = %d, want 1", got)
	}
	got := ConfirmedFindings()
	if len(got) != 1 || got[0].Kind != "crash" {
		t.Fatalf("weak flag row must be quarantined, got %#v", got)
	}
	Observe(AttemptResult{Surface: "targetflag:commpage", Strategy: "pc", Outcome: "flagged", Novel: true, Evidence: writeFlagIPS(t), Note: "FLAG_CAPTURED=commpage:pc pc=_COMM_PAGE_ASB_TARGET_ADDRESS"})
	got = ConfirmedFindings()
	if len(got) != 2 || got[1].Kind != "flag" {
		t.Fatalf("clean replacement flag must not be deduped by weak legacy row, got %#v", got)
	}
}

func TestFindingPackageStatusSearchesQuarantineAndSent(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	quarantinedPkg := filepath.Join(root, "submissions", "quarantine", "1785000001-gps-metadata")
	sentPkg := filepath.Join(root, "submissions", "sent", "1785000002-gps-metadata")
	writePackageStatusForTest(t, quarantinedPkg, "suppressed")
	writePackageStatusForTest(t, sentPkg, "sent")

	findingsPath := FindingsFile()
	if err := os.MkdirAll(filepath.Dir(findingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSONLine(t, findingsPath, Finding{
		Unix:     1785000001,
		Surface:  "mds-gps-leak",
		Strategy: "gps-metadata",
		Kind:     "leak",
		Sig:      "leak|lead:mds-gps",
	})
	writeJSONLine(t, findingsPath, Finding{
		Unix:     1785000002,
		Surface:  "mds-gps-leak",
		Strategy: "gps-metadata-sent",
		Kind:     "leak",
		Sig:      "leak|lead:mds-gps-sent",
	})

	st := NonAuditFindingPackageStatusStats(ConfirmedFindings())
	if st.TotalNonAuditRows != 2 {
		t.Fatalf("non-audit total=%d, want 2", st.TotalNonAuditRows)
	}
	if got := st.StatusCounts["suppressed"]; got != 1 {
		t.Fatalf("quarantined suppressed status count=%d, want 1", got)
	}
	if got := st.StatusCounts["sent"]; got != 1 {
		t.Fatalf("sent status count=%d, want 1", got)
	}
	if st.InactiveRows != 1 || st.ActiveRows != 1 || st.AwaitingAppleOutcomeRows != 1 {
		t.Fatalf("inactive=%d active=%d awaiting=%d, want 1/1/1", st.InactiveRows, st.ActiveRows, st.AwaitingAppleOutcomeRows)
	}
}

func TestFindingPackageStatusUsesStructuredJSONForAppleOutcomeDebt(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	findingsPath := FindingsFile()
	if err := os.MkdirAll(filepath.Dir(findingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSONLine(t, findingsPath, Finding{
		Unix:     1785000101,
		Surface:  "json-status",
		Strategy: "json-wins",
		Kind:     "leak",
		Sig:      "leak|json-status",
	})
	writeJSONLine(t, findingsPath, Finding{
		Unix:     1785000102,
		Surface:  "draft-status",
		Strategy: "draft-not-sent",
		Kind:     "leak",
		Sig:      "leak|draft-status",
	})
	writeJSONLine(t, findingsPath, Finding{
		Unix:     1785000103,
		Surface:  "missing-status",
		Strategy: "missing-not-sent",
		Kind:     "leak",
		Sig:      "leak|missing-status",
	})

	jsonPkg := filepath.Join(root, "submissions", "1785000101-json-status")
	if err := os.MkdirAll(jsonPkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jsonPkg, "PACKAGE_STATUS.json"), []byte(`{"status":"draft"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jsonPkg, "PACKAGE_STATUS.json"), []byte(`{"status":"sent"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusForTest(t, filepath.Join(root, "submissions", "1785000102-draft-status"), "draft")

	st := NonAuditFindingPackageStatusStats(ConfirmedFindings())
	if st.TotalNonAuditRows != 3 || st.ActiveRows != 3 || st.InactiveRows != 0 || st.AwaitingAppleOutcomeRows != 1 {
		t.Fatalf("total=%d active=%d inactive=%d awaiting=%d, want 3/3/0/1", st.TotalNonAuditRows, st.ActiveRows, st.InactiveRows, st.AwaitingAppleOutcomeRows)
	}
	if got := st.StatusCounts["sent"]; got != 1 {
		t.Fatalf("structured sent status count=%d, want 1", got)
	}
	if got := st.StatusCounts["draft"]; got != 1 {
		t.Fatalf("draft status count=%d, want 1", got)
	}
	if got := st.StatusCounts["missing-package-status"]; got != 1 {
		t.Fatalf("missing-package-status count=%d, want 1", got)
	}
}
