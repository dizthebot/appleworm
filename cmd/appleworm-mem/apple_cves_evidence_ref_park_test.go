package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// The evidence-audit park must be a TYPED substatus, not prose.
//
// RED before the fix: the park at fixAppleCVEMissingEvidence wrote only
// "missing evidence reference replaced by apple-cves audit; missing_ref_count=..." into
// diff_evidence, and repairAllAppleCVENeedsDiffCaches admitted a deferred row only when its
// prose matched appleCVELegacyMissingCacheBlockerText. So every evidence-audit park was
// invisible to the sweep forever and repair-cache returned Disposition="noop-status":
//
//	$ ./bin/appleworm-mem apple-cves repair-cache -lead apple-cve-cve-2026-43773-macos-26-6-hfs -json
//	{"cve":"CVE-2026-43773","status":"deferred","disposition":"noop-status"}
//
// That removed 758 macOS rows (217 at priority >= 90, 43 at CVSS >= 9.0, incl. CVE-2026-43773
// HFS CVSS 9.8 "mounting a maliciously crafted disk image may corrupt kernel memory") from the
// variant-diff queue, while same-advisory siblings carrying the legacy phrase were re-admitted.

// evidenceRefParkStore stages a diffable 26.3.2 -> 26.4 pair plus one deferred row and returns
// the opened store, mirroring the legacy missing-cache requeue fixture exactly so the only
// variable between the two tests below is WHICH park path last wrote the row.
func evidenceRefParkStore(t *testing.T, substatus, reason, diffEvidence string) (*intelligence.AppleCVEStore, intelligence.AppleCVEMatrixRow) {
	t.Helper()
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.4","build":"25E246"},
		{"version":"26.3.2","build":"25D2140"}
	]`)
	writeTestFile(t, filepath.Join(dir, "variant-diff", "old", "25D2140__MacOS", "dyld_shared_cache_arm64e"), "old cache")
	writeTestFile(t, filepath.Join(dir, "variant-diff", "old", "25E246__MacOS", "dyld_shared_cache_arm64e"), "new cache")
	// A DSC-resident carrier, so the staged pair above actually makes the row cache-ready.
	target := "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/LaunchServices"
	row := intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-43773",
		AdvisoryURL:     "https://support.apple.com/en-us/126794",
		ReleaseName:     "macOS Tahoe 26.4",
		Product:         "macOS",
		Version:         "26.4",
		Component:       "HFS",
		Impact:          "Mounting a maliciously crafted disk image may corrupt kernel memory",
		Category:        "memory_corruption",
		VulnClass:       "out-of-bounds write",
		Status:          "deferred",
		StatusSubstatus: substatus,
		StatusReason:    reason,
		Priority:        145,
		DiffEvidence:    diffEvidence,
		TargetImages:    []string{target},
		LeadKey:         "apple-cve-cve-2026-43773-macos-26-4-hfs",
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store, row
}

func evidenceRefParkRow(leadKey, substatus, reason, diffEvidence string) intelligence.AppleCVEMatrixRow {
	row := noSameLineRow("26.6", leadKey)
	row.Version = "26.6"
	row.ReleaseName = "macOS Tahoe 26.6"
	row.Status = "deferred"
	row.StatusSubstatus = substatus
	row.StatusReason = reason
	row.DiffEvidence = diffEvidence
	return row
}

// A row parked by the evidence audit must be re-admitted by the sweep with NO prose matching,
// and must reach the same disposition as its legacy-prose sibling on identical staged inputs.
func TestAppleCVERepairCacheAdmitsTypedEvidenceRefPark(t *testing.T) {
	// Reason prose deliberately says nothing any substring gate could match.
	store, row := evidenceRefParkStore(t, appleCVESubstatusEvidenceRefMissing,
		"parked by the evidence audit", "mapped target /System/Library/Frameworks/CoreServices.framework")
	if !appleCVEDeferredEvidenceRefMissing(row) {
		t.Fatal("typed evidence-ref park not recognised by its substatus enum")
	}
	if appleCVEDeferredMissingCacheBlocker(row) || appleCVEDeferredNoSameLinePredecessor(row) {
		t.Fatal("evidence-ref park must not be confused with the other two park shapes")
	}

	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 1 || result.CacheReady != 1 {
		t.Fatalf("result=%+v, want the evidence-ref park scanned and requeued cache-ready, not invisible to the sweep", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != "queued-diff" {
		t.Fatalf("stored row=%+v, want needs-diff/queued-diff after requeue", got)
	}
}

// Parity control: the legacy-prose sibling on identical inputs. Before the fix this row was
// requeued while the evidence-ref park above was not -- the only difference between the two was
// which park path last wrote their prose.
func TestAppleCVERepairCacheLegacyMissingCacheParkStillRequeues(t *testing.T) {
	stale := "blocker=missing input/cache: high-value mapped needs-diff row lacks exact old/new staged dyld pair"
	store, row := evidenceRefParkStore(t, "blocked", stale, stale)
	result, err := repairAllAppleCVENeedsDiffCaches(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 1 || result.CacheReady != 1 {
		t.Fatalf("result=%+v, want the legacy missing-cache park to keep requeuing", result)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" {
		t.Fatalf("stored row=%+v, want legacy park unchanged behaviour", got)
	}
}

// Legacy backfill: the 758 rows already on disk carry the park only as prose in diff_evidence.
// They must be admitted once so they self-drain into a typed substatus.
func TestAppleCVERepairCacheAdmitsLegacyEvidenceRefParkProse(t *testing.T) {
	row := evidenceRefParkRow("apple-cve-cve-2026-43682-macos-26-6-hfs", "blocked", "",
		"missing evidence reference replaced by apple-cves audit; missing_ref_count=3; missing_ref_sha256=deadbeef")
	if !appleCVEDeferredEvidenceRefMissing(row) {
		t.Fatal("legacy prose evidence-ref park must still be admitted for backfill")
	}
	// Same park recorded in status_reason instead of diff_evidence.
	row2 := evidenceRefParkRow("apple-cve-cve-2026-43682-macos-26-6-hfs-b", "blocked",
		"missing evidence reference replaced by apple-cves audit; missing_ref_count=1", "mapped target /x")
	if !appleCVEDeferredEvidenceRefMissing(row2) {
		t.Fatal("legacy prose park in status_reason must be admitted for backfill")
	}
}

// OPPOSITE EDGE: the widened admission must not swallow unrelated deferred rows. A terminal or
// unrelated park has no business re-entering the needs-diff sweep.
func TestAppleCVEEvidenceRefParkDoesNotAdmitUnrelatedDeferredRows(t *testing.T) {
	for name, row := range map[string]intelligence.AppleCVEMatrixRow{
		"unrelated-substatus": evidenceRefParkRow("a", "producer-absent", "exact required pair is absent", "mapped target /x"),
		"no-same-line-park":   evidenceRefParkRow("b", appleCVESubstatusNoSameLinePredecessor, "blocker=no-same-line-predecessor: version=26", "mapped target /x"),
		"empty-substatus":     evidenceRefParkRow("c", "", "deferred by operator", "mapped target /x"),
		"mentions-evidence":   evidenceRefParkRow("d", "blocked", "row has no evidence reference yet", "missing evidence for this row"),
	} {
		if appleCVEDeferredEvidenceRefMissing(row) {
			t.Fatalf("%s: unrelated deferred row wrongly admitted as an evidence-ref park", name)
		}
	}
	// A non-deferred row is never a park, whatever its substatus says.
	live := evidenceRefParkRow("e", appleCVESubstatusEvidenceRefMissing, "", "mapped target /x")
	live.Status = "needs-diff"
	if appleCVEDeferredEvidenceRefMissing(live) {
		t.Fatal("non-deferred row admitted as a park")
	}
}

// The park PRODUCER must write the typed substatus, or the next sweep re-orphans the row.
func TestAppleCVEEvidenceRefParkProducerWritesTypedSubstatus(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	row := noSameLineRow("26.6", "apple-cve-cve-2026-43773-macos-26-6-hfs")
	row.Status = "needs-diff"
	row.StatusSubstatus = "queued-diff"
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	audit := appleCVEAuditResult{Issues: []appleCVEAuditIssue{{
		Kind:    "missing-evidence-ref",
		LeadKey: row.LeadKey,
		Detail:  "work/leads/gone/evidence/missing.md",
	}}}
	if _, err := fixAppleCVEMissingEvidence(context.Background(), store, []intelligence.AppleCVEMatrixRow{row}, audit, ""); err != nil {
		t.Fatal(err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if got.StatusSubstatus != appleCVESubstatusEvidenceRefMissing {
		t.Fatalf("stored row status_substatus=%q, want typed %q", got.StatusSubstatus, appleCVESubstatusEvidenceRefMissing)
	}
	if !strings.Contains(got.StatusReason, "missing_ref_count=1") {
		t.Fatalf("status_reason=%q must keep the human-readable counts", got.StatusReason)
	}
	// The mapping artifact must survive the park; overwriting diff_evidence with park prose is
	// what destroyed these rows' target mapping in the first place.
	if !strings.Contains(got.DiffEvidence, "sharedfilelistd") {
		t.Fatalf("diff_evidence=%q, want the row's mapping artifact preserved", got.DiffEvidence)
	}
	if !appleCVEDeferredEvidenceRefMissing(got) {
		t.Fatal("row written by the producer is not re-admittable by the sweep predicate")
	}
}

func TestAppleCVEAuditDoesNotRealertTypedEvidenceRefPark(t *testing.T) {
	row := evidenceRefParkRow("apple-cve-cve-2026-84510-macos-27-exfat",
		appleCVESubstatusEvidenceRefMissing,
		"missing evidence reference replaced by apple-cves audit; missing_ref_count=1; missing_ref_sha256=deadbeef",
		"mapped target /System/Library/Filesystems/exfat.fs; prior stale artifact work/leads/gone/evidence/missing.md")
	if got := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row}); got.MissingEvidenceRefs != 0 {
		t.Fatalf("missing refs=%d issues=%+v, want typed evidence-ref park to stay quiet after repair", got.MissingEvidenceRefs, got.Issues)
	}

	row.StatusSubstatus = "blocked"
	row.StatusReason = "unrelated deferred state"
	if got := auditAppleCVERows([]intelligence.AppleCVEMatrixRow{row}); got.MissingEvidenceRefs != 1 {
		t.Fatalf("missing refs=%d issues=%+v, want unrelated deferred row to keep reporting the stale path", got.MissingEvidenceRefs, got.Issues)
	}
}

// markDiffedFixture stages a row in the needs-diff/queued-diff lifecycle state plus an evidence
// file whose body deliberately contains the literal word "blocker". The word is the exact prose
// that used to refuse a completed triage (measured on
// research-intel-apple-cve-variant-cve-2026-43775-macos-26-6-coremedia, whose evidence filename
// was cycle-28-carplay-endpoint-absent-hardware-blocker-26A5425a.md), so every assertion below
// also pins that the typed blocker code, not the prose, decides admission.
func markDiffedFixture(t *testing.T, leadKey string, stagePair bool) (*intelligence.AppleCVEStore, string) {
	t.Helper()
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"26.6","build":"25G72"},
		{"version":"26.5","build":"25F71"}
	]`)
	if stagePair {
		writeTestFile(t, filepath.Join(dir, "variant-diff", "old", "25F71__MacOS", "dyld_shared_cache_arm64e"), "old cache")
		writeTestFile(t, filepath.Join(dir, "variant-diff", "new", "25G72__MacOS", "dyld_shared_cache_arm64e"), "new cache")
	}
	row := noSameLineRow("26.6", leadKey)
	row.Status = "needs-diff"
	row.StatusSubstatus = "queued-diff"
	row.StatusReason = "exact staged variant inputs are cache-ready"
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	evidence := filepath.Join(dir, "cycle-28-endpoint-absent-hardware-blocker.md")
	writeTestFile(t, evidence, "mapped target /System/Library/CoreServices/sharedfilelistd\n"+
		"decoded fix; conversion blocker is the absent runtime prerequisite, not the diff inputs\n")
	return store, evidence
}

// RED before the fix: `mark -status diffed -blocker none` left status_substatus=queued-diff, so the
// row asserted "the diff is done" and "this row is queued for a diff" simultaneously, and every
// gate keying off the structured substatus read a false state. Measured on
// apple-cve-cve-2026-28886-macos-26-4-coreutils.
func TestAppleCVEMarkDiffedClearsStaleQueuedDiffSubstatus(t *testing.T) {
	lead := "apple-cve-cve-2026-28886-macos-26-6-sharedfilelist"
	store, evidence := markDiffedFixture(t, lead, true)
	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(context.Background(), store, lead,
		"diffed", evidence, appleCVEMarkStatusContextOverride{}, intelligence.AppleCVEBlockerNone); err != nil {
		t.Fatalf("diffed mark rejected: %v", err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "diffed" {
		t.Fatalf("stored status=%q, want diffed", got.Status)
	}
	if got.StatusSubstatus != "" || got.StatusReason != "" {
		t.Fatalf("stored substatus=%q reason=%q, want both cleared; a completed diff must never inherit the needs-diff lifecycle default",
			got.StatusSubstatus, got.StatusReason)
	}
}

// RED before the fix: the blocker enum described only variant-diff INPUT gaps, so a completed
// triage blocked on absent hardware could only claim -blocker none (false), and -status-substatus
// was refused for diffed, so the true state could not be written at all.
func TestAppleCVEMarkDiffedRecordsPostDiffBlockerAsTypedBlockedSubstatus(t *testing.T) {
	lead := "apple-cve-cve-2026-43775-macos-26-6-sharedfilelist"
	store, evidence := markDiffedFixture(t, lead, true)
	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(context.Background(), store, lead,
		"diffed", evidence, appleCVEMarkStatusContextOverride{}, intelligence.AppleCVEBlockerHardwareAbsent); err != nil {
		t.Fatalf("diffed mark with a post-diff blocker rejected: %v", err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "diffed" || got.StatusSubstatus != "blocked" {
		t.Fatalf("stored status=%q substatus=%q, want diffed/blocked", got.Status, got.StatusSubstatus)
	}
	if got.DiffBlockerCode != intelligence.AppleCVEBlockerHardwareAbsent {
		t.Fatalf("stored blocker_code=%q, want %q", got.DiffBlockerCode, intelligence.AppleCVEBlockerHardwareAbsent)
	}
	if !strings.Contains(got.StatusReason, intelligence.AppleCVEBlockerHardwareAbsent) {
		t.Fatalf("stored reason=%q, want it to name the typed post-diff blocker", got.StatusReason)
	}
}

// OPPOSITE EDGE: the needs-diff lifecycle that owns queued-diff/missing-version-cache must be
// untouched. Staged pair -> queued-diff; absent pair -> missing-version-cache.
func TestAppleCVEMarkNeedsDiffKeepsItsLifecycleSubstatuses(t *testing.T) {
	for name, staged := range map[string]bool{"staged-pair": true, "absent-pair": false} {
		t.Run(name, func(t *testing.T) {
			lead := "apple-cve-cve-2025-43369-macos-26-6-sharedfilelist"
			store, evidence := markDiffedFixture(t, lead, staged)
			if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(context.Background(), store, lead,
				"needs-diff", evidence, appleCVEMarkStatusContextOverride{}, ""); err != nil {
				t.Fatalf("needs-diff mark rejected: %v", err)
			}
			got, err := appleCVEFindLeadRow(context.Background(), store, lead)
			if err != nil {
				t.Fatal(err)
			}
			want := "missing-version-cache"
			if staged {
				want = "queued-diff"
			}
			if got.Status != "needs-diff" || got.StatusSubstatus != want {
				t.Fatalf("stored status=%q substatus=%q, want needs-diff/%s", got.Status, got.StatusSubstatus, want)
			}
			if strings.TrimSpace(got.StatusReason) == "" {
				t.Fatal("needs-diff mark must keep a non-empty status_reason")
			}
		})
	}
}

// MUST STILL FAIL: an INPUT blocker still refuses a diffed mark, an unknown code is still refused,
// and the diffed context override still accepts only the typed blocked substatus.
func TestAppleCVEMarkNeedsDiffHonorsChangedLeafOverrideWithStagedInputs(t *testing.T) {
	lead := "apple-cve-cve-2026-65360-macos-27-kernel"
	store, evidence := markDiffedFixture(t, lead, true)
	override := appleCVEMarkStatusContextOverride{
		Substatus: intelligence.AppleCVESubstatusChangedLeafRequired,
		Reason:    "candidate leaf requires reach/disasm enrichment",
	}
	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(context.Background(), store, lead,
		"needs-diff", evidence, override, ""); err != nil {
		t.Fatalf("needs-diff changed-leaf override rejected: %v", err)
	}
	got, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("stored status=%q substatus=%q, want needs-diff/%s", got.Status, got.StatusSubstatus, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	if got.StatusReason != override.Reason {
		t.Fatalf("stored reason=%q, want override reason %q", got.StatusReason, override.Reason)
	}
}

func TestAppleCVEMarkCLIHonorsChangedLeafOverrideWithStagedInputs(t *testing.T) {
	lead := "apple-cve-cve-2026-65360-macos-27-kernel"
	store, fixtureEvidence := markDiffedFixture(t, lead, true)
	artifact := filepath.Join(filepath.Dir(fixtureEvidence), "work/variant-kernel/diff/26A5425a__26A428.txt")
	writeTestFile(t, artifact, "changed leaf attribution\n")
	evidence := artifact + " (image=/System/Library/CoreServices/sharedfilelistd; candidate=kernel:_sched_perfcontrol_inherit_recommendation_from_tg; artifact_sha256=e02fe3fa94e715e97a749e7532fcd649726effc7c60d394c563780af66d21bb1)"
	reason := "candidate leaf requires reach/disasm enrichment"
	captureStdout(t, func() {
		cmdAppleCVEs([]string{
			"mark",
			"-lead", lead,
			"-status", "needs-diff",
			"-status-substatus", intelligence.AppleCVESubstatusChangedLeafRequired,
			"-status-reason", reason,
			"-evidence", evidence,
		})
	})
	got, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("stored status=%q substatus=%q, want needs-diff/%s", got.Status, got.StatusSubstatus, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	if got.StatusReason != reason {
		t.Fatalf("stored reason=%q, want override reason %q", got.StatusReason, reason)
	}
}

func TestAppleCVEMarkCLIKernelNeedsDiffHonorsChangedLeafOverrideWithStagedInputs(t *testing.T) {
	dir := t.TempDir()
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldwd) })
	setYieldNextFixtureEnv(t, dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[{"version":"27.0","build":"26A5425a"},{"version":"27.0","build":"26A428"}]`)
	writeTestMachOARM64(t, filepath.Join(dir, "work", "variant-kernel", "26A5425a", "kernelcache.release.vma2"))
	writeTestMachOARM64(t, filepath.Join(dir, "work", "variant-kernel", "26A428", "kernelcache.release.vma2"))

	lead := "apple-cve-cve-2026-65360-macos-27-kernel"
	row := intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-65360",
		AdvisoryURL:     "https://support.apple.com/en-us/149035",
		ReleaseName:     "macOS Golden Gate 27",
		Product:         "macOS",
		Version:         "27.0",
		Component:       "Kernel",
		Category:        "race_condition",
		VulnClass:       "race condition",
		Status:          "needs-diff",
		StatusSubstatus: "queued-diff",
		StatusReason:    "exact staged variant inputs are cache-ready",
		LeadKey:         lead,
		TargetImages:    []string{"com.apple.kernel"},
	}
	seedAppleCVERow(t, dir, row)
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })

	reason := "candidate leaf requires reach-disasm enrichment"
	evidence := "work/variant-kernel/diff/26A5425a__26A428.txt (image=com.apple.kernel; candidate=kernel:_sched_perfcontrol_inherit_recommendation_from_tg; artifact_sha256=e02fe3fa94e715e97a749e7532fcd649726effc7c60d394c563780af66d21bb1)"
	writeTestFile(t, filepath.Join(dir, "work/variant-kernel/diff/26A5425a__26A428.txt"), "changed leaf attribution\n")
	captureStdout(t, func() {
		cmdAppleCVEs([]string{
			"mark",
			"-lead", lead,
			"-status", "needs-diff",
			"-status-substatus", intelligence.AppleCVESubstatusChangedLeafRequired,
			"-status-reason", reason,
			"-target-images", "com.apple.kernel",
			"-evidence", evidence,
		})
	})
	got, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "needs-diff" || got.StatusSubstatus != intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("stored status=%q substatus=%q, want needs-diff/%s", got.Status, got.StatusSubstatus, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	if got.StatusReason != reason {
		t.Fatalf("stored reason=%q, want override reason %q", got.StatusReason, reason)
	}
}

func TestAppleCVEMarkDiffedStillRefusesInputBlockersAndUnknownCodes(t *testing.T) {
	lead := "apple-cve-cve-2026-43776-macos-26-6-sharedfilelist"
	store, evidence := markDiffedFixture(t, lead, true)
	for _, code := range []string{intelligence.AppleCVEBlockerMissingInput, intelligence.AppleCVEBlockerMissingPair,
		intelligence.AppleCVEBlockerExtraction, intelligence.AppleCVEBlockerCacheMiss} {
		if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(context.Background(), store, lead,
			"diffed", evidence, appleCVEMarkStatusContextOverride{}, code); err == nil {
			t.Fatalf("blocker %q must still refuse a diffed mark: the inputs are missing, so no diff happened", code)
		}
	}
	if _, err := intelligence.NormalizeAppleCVEBlockerCode("hardware-missing"); err == nil {
		t.Fatal("unknown blocker code accepted; the enum must stay closed")
	}
	if _, _, err := appleCVEMarkContextOverrideForStatus("diffed", evidence,
		appleCVEMarkStatusContextOverride{Substatus: "queued-diff", Reason: "r"}, nil); err == nil {
		t.Fatal("diffed override accepted queued-diff; the substatus it exists to clear must not be settable")
	}
	if _, _, err := appleCVEMarkContextOverrideForStatus("covered", evidence,
		appleCVEMarkStatusContextOverride{Substatus: "blocked", Reason: "r"}, nil); err == nil {
		t.Fatal("status context override accepted an unsupported status")
	}
}

// ANTI-DRIFT PIN: the post-diff codes exist to mirror the feedback observation failure_subtype
// vocabulary so one blocker means one thing across the CVE matrix and the learning ledger. A code
// added here without a matching subtype would split the taxonomy silently.
func TestAppleCVEPostDiffBlockerCodesMirrorFeedbackSubtypes(t *testing.T) {
	if len(intelligence.AppleCVEPostDiffBlockerCodes) == 0 {
		t.Fatal("post-diff blocker enum is empty")
	}
	for _, code := range intelligence.AppleCVEPostDiffBlockerCodes {
		if !bountyNoProgressPrerequisiteSubtype(code) {
			t.Fatalf("post-diff blocker %q has no matching feedback failure_subtype", code)
		}
		if intelligence.AppleCVEBlockerCodeBlocksDiff(code) {
			t.Fatalf("post-diff blocker %q must not block the diff it exists to certify", code)
		}
		if !intelligence.AppleCVEBlockerCodeStated(code) {
			t.Fatalf("post-diff blocker %q is not a stated verdict", code)
		}
	}
}
