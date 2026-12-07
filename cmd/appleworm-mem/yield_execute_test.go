package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestExecuteCVEMissReviewExactLead(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Chdir(dir)
	lead := "apple-cve-cve-2026-84580-macos-26-7-quarantine"
	seedAppleCVERow(t, dir, intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-84580", AdvisoryURL: "https://support.apple.com/en-us/149042", Product: "macOS", Version: "26.7",
		Component: "quarantine", Status: "deferred", MissReviewStatus: "in-progress", LeadKey: lead,
	})
	result, err := executeYieldIntentForLead(context.Background(), "cve-miss-review", lead, true, io.Discard, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if result.Kind != "cve-miss-review" || result.LeadKey != lead || result.Status != "in-progress" ||
		!strings.Contains(result.NextCommand, "apple-cves mark-miss-review") || !strings.Contains(result.NextCommand, lead) || result.Marked {
		t.Fatalf("dry-run must return exact review recipe without closing row: %+v", result)
	}
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	row, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil || row.MissReviewStatus != "in-progress" {
		t.Fatalf("dry-run changed review status: row=%+v err=%v", row, err)
	}
}

func TestYieldExecuteZeroClickScoutExactLead(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "intel.json"), researchIntelFixture(`{"id":"open-airdrop","title":"Open AirDrop zero-click lane","status":"needs-run","priority":98,"component":"AirDrop sharingd AWDL","boundary":"zero-click proximity","bug_class":"memory corruption","primitive":"parser primitive","attacker_model":"nearby attacker","artifact_requirement":"sharingd victim artifact","source_ids":["fixture"],"urls":["https://example.test/open"]}`))
	writeTestFile(t, filepath.Join(dir, "rewards.json"), bountyRewardsFixture(`{"id":"wireless-zero-click","scope":"macOS","entry_point":"wireless proximity","end_point":"code execution","max_reward_usd":1000000,"target_flag_required":false,"artifact":"victim artifact","match_any":["airdrop","zero-click"],"match_all":[],"upgrade":"distinct victim proof"}`))
	lead := "zero-click-scout:researchintelopenairdrop"
	result, err := executeYieldIntentForLead(context.Background(), "zero-click-scout", lead, true, io.Discard, io.Discard)
	if err != nil || result.LeadKey != lead || result.Kind != "zero-click-scout" || !strings.Contains(result.NextCommand, "llm-scout.mjs --validate-output") || !strings.Contains(result.NextCommand, "feedback observation") {
		t.Fatalf("exact lead must retain bounded scout and oracle command: result=%+v err=%v", result, err)
	}
	_, err = executeYieldIntentForLead(context.Background(), "zero-click-scout", "zero-click-scout:unrelated", true, io.Discard, io.Discard)
	var notRunnable *yieldIntentNotRunnableError
	if !errors.As(err, &notRunnable) {
		t.Fatalf("unrelated lead must not borrow another scout intent: %v", err)
	}
}

func TestExecuteCVEMissReviewCompletedIsNotRunnable(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Chdir(dir)
	lead := "apple-cve-complete-review"
	seedAppleCVERow(t, dir, intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-84581", AdvisoryURL: "https://support.apple.com/en-us/149042", Product: "macOS", Version: "26.7",
		Component: "quarantine", Status: "covered", MissReviewStatus: "complete", LeadKey: lead,
	})
	_, err := executeYieldIntentForLead(context.Background(), "cve-miss-review", lead, true, io.Discard, io.Discard)
	var notRunnable *yieldIntentNotRunnableError
	if !errors.As(err, &notRunnable) {
		t.Fatalf("complete review must not be offered again: %v", err)
	}
}

func TestExecuteAppleCVEVariantDiffPassesHardDeadlineWatchdog(t *testing.T) {
	dir, _, lead, artifact := variantDiffFinalizeFixture(t, `[]`)
	_ = dir

	origRun := runAppleCVEVariantDiffOptions
	t.Cleanup(func() { runAppleCVEVariantDiffOptions = origRun })

	var sawDeadline bool
	var sawWatchdog bool
	runAppleCVEVariantDiffOptions = func(opts diffCommandOptions, stdout, stderr io.Writer, watchdogExit func(int)) (diffRunResult, error) {
		sawDeadline = opts.Deadline > 0
		sawWatchdog = watchdogExit != nil
		return diffRunResult{CachePath: artifact}, nil
	}

	result, err := executeAppleCVEVariantDiffIntent(context.Background(), nil, &appleCVEVariantDiffIntent{
		LeadKey:         lead,
		Artifact:        artifact,
		DeadlineSeconds: 1,
	}, false, io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("execute rejected stubbed diff: %v", err)
	}
	if result.Status != "needs-diff/"+intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("status=%q, want needs-diff/%s", result.Status, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	if !sawDeadline || !sawWatchdog {
		t.Fatalf("variant-diff execute must pass both deadline and hard watchdog: deadline=%v watchdog=%v", sawDeadline, sawWatchdog)
	}
}

// TestExecuteAppleCVEVariantDiffNoLeafPersistsWithoutExit1 locks the structural
// fix: a dylib variant diff that completes WITHOUT a concrete changed leaf is a
// legitimate needs-diff/changed-leaf-required outcome and must persist cleanly
// (exit 0), not fail the mark-evidence validator and exit 1 -- which the runner
// (runner/hunt-orchestrator.mjs) misclassifies as invalid-command/invalid/modify and
// poisons a viable CVE lead (the accelerate-framework invalid-command recurring
// error). The finalize path must forward the intent's concrete target images to
// the needs-diff mark so hasConcreteTarget is satisfied by the targets it
// actually diffed, not by rewording the auto-generated artifact evidence.
func TestExecuteAppleCVEVariantDiffNoLeafPersistsWithoutExit1(t *testing.T) {
	_, store, lead, artifact := variantDiffFinalizeFixture(t, `[]`)
	concreteImage := "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices"

	// GREEN: with the concrete target image forwarded (as the real intent builder
	// guarantees), the no-leaf diff persists as needs-diff/changed-leaf-required.
	result := &yieldExecuteResult{}
	if err := finalizeAppleCVEVariantDiffIntentArtifact(context.Background(), store, &appleCVEVariantDiffIntent{
		LeadKey:  lead,
		Artifact: artifact,
		Images:   []string{concreteImage},
	}, result); err != nil {
		t.Fatalf("no-leaf diff with concrete target image must persist, got error: %v", err)
	}
	if !result.Marked {
		t.Fatalf("no-leaf diff with concrete target image must mark the lead, result=%+v", result)
	}
	row, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != "needs-diff" || row.StatusSubstatus != intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("stored status=%q substatus=%q, want needs-diff/%s", row.Status, row.StatusSubstatus, intelligence.AppleCVESubstatusChangedLeafRequired)
	}

	// RED guard (opposite edge): an intent with NO target images and a target-less
	// artifact must STILL be rejected, proving the fix forwards real targets rather
	// than weakening the evidence gate. The error is the exact validator message.
	rerr := finalizeAppleCVEVariantDiffIntentArtifact(context.Background(), store, &appleCVEVariantDiffIntent{
		LeadKey:  lead,
		Artifact: artifact,
	}, &yieldExecuteResult{})
	if rerr == nil {
		t.Fatalf("target-less no-leaf mark must still be rejected by the evidence validator")
	}
	if !strings.Contains(rerr.Error(), "must name a concrete target") {
		t.Fatalf("rejection must come from the concrete-target evidence gate, got: %v", rerr)
	}
}

func TestExecuteAppleCVEVariantDiffDryRunReportsBudget(t *testing.T) {
	result, err := executeAppleCVEVariantDiffIntent(context.Background(), nil, &appleCVEVariantDiffIntent{
		LeadKey:         "apple-cve-budget",
		Artifact:        "work/variant-diff/leads/apple-cve-budget.json",
		TimeoutSeconds:  300,
		DeadlineSeconds: 2700,
	}, true, io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("dry-run rejected budget intent: %v", err)
	}
	if result.TimeoutSeconds != 300 || result.DeadlineSeconds != 2700 {
		t.Fatalf("budget fields timeout=%d deadline=%d, want 300/2700", result.TimeoutSeconds, result.DeadlineSeconds)
	}
}

func TestExecuteAppleCVEKernelVariantDiffParksPairArtifactWithoutRowHit(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Chdir(dir)
	lead := "apple-cve-cve-2026-65360-macos-27-kernel"
	seedAppleCVERow(t, dir, intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-65360",
		AdvisoryURL:     "https://support.apple.com/en-us/149035",
		ReleaseName:     "macOS Golden Gate 27",
		Product:         "macOS",
		Version:         "27.0",
		Component:       "Kernel",
		Impact:          "An app may be able to cause unexpected system termination",
		Category:        "memory_corruption",
		VulnClass:       "kernel memory corruption",
		Status:          "needs-diff",
		StatusSubstatus: "queued-diff",
		StatusReason:    "exact staged kernel inputs are cache-ready",
		Priority:        100,
		TargetImages:    []string{"com.apple.kernel"},
		LeadKey:         lead,
	})
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	oldKC := filepath.Join("work", "variant-kernel", "26A5425a", "kernelcache.release.vma2")
	newKC := filepath.Join("work", "variant-kernel", "26A428", "kernelcache.release.vma2")
	writeTestMachOARM64(t, filepath.Join(dir, oldKC))
	writeTestMachOARM64(t, filepath.Join(dir, newKC))
	artifact := filepath.Join("work", "variant-kernel", "diff", "26A5425a__26A428.txt")
	origRun := runAppleCVEKernelVariantDiffScript
	t.Cleanup(func() { runAppleCVEKernelVariantDiffScript = origRun })
	runAppleCVEKernelVariantDiffScript = func(ctx context.Context, platform string) ([]byte, []byte, error) {
		if platform != "macos" {
			t.Fatalf("platform=%q, want macos", platform)
		}
		writeTestFile(t, filepath.Join(dir, artifact), "# appleworm-kernel-variant-diff\nKERNEL_FUNC_DIFF_SYMBOLIZED=1\n")
		return []byte(`{"platform":"macos","diffed_pairs":1,"marked_rows":0,"failed_pairs":[],"pairs":[{"pair":"26A5425a__26A428","artifact":"work/variant-kernel/diff/26A5425a__26A428.txt","diffed":true,"marked":[]}]}`), nil, nil
	}

	result, err := executeAppleCVEVariantDiffIntent(context.Background(), store, &appleCVEVariantDiffIntent{
		LeadKey:         lead,
		Artifact:        artifact,
		Kernel:          true,
		Platform:        "macos",
		OldBuild:        "26A5425a",
		NewBuild:        "26A428",
		OldCache:        oldKC,
		NewCache:        newKC,
		DeadlineSeconds: 1,
	}, false, io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("kernel execute rejected stubbed diff: %v", err)
	}
	if !result.Marked || result.Status != "needs-diff/"+intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("result=%+v, want marked needs-diff/%s", result, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	row, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != "needs-diff" || row.StatusSubstatus != intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("stored status=%q substatus=%q, want needs-diff/%s", row.Status, row.StatusSubstatus, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	for _, want := range []string{artifact, oldKC, newKC} {
		if !strings.Contains(row.DiffEvidence, want) {
			t.Fatalf("diff_evidence=%q missing %q", row.DiffEvidence, want)
		}
	}
}

func TestExecuteAppleCVEVariantMutationDryRunReportsRecipeState(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Chdir(dir)
	lead := "apple-cve-cve-2026-55569-macos-27-smb"
	compactRoot, _, runtimeArtifact := writeSMBGeneratedAxisMutationFixture(t, dir, lead)
	intent := &appleCVEVariantMutationIntent{
		LeadKey:              lead,
		SourceArtifact:       runtimeArtifact,
		MutationPlanArtifact: filepath.Join(compactRoot, "evidence", "APPLEWORM-VARIANT-MUTATION-PLAN.md"),
		Target:               "com.apple.filesystems.smbfs:_smb_get_sid_list",
		Boundary:             "SIP-on Tart VM SMB client boundary",
		MaxArtifactBytes:     1 << 20,
	}
	result, err := executeAppleCVEVariantMutationIntent(context.Background(), nil, intent, true, io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("dry-run rejected mutation intent: %v", err)
	}
	if result.Status != "mutation-plan-ready" ||
		result.MutationID == "" ||
		!strings.HasPrefix(result.RecipePath, "derived:") ||
		result.TimeoutSeconds == 0 {
		t.Fatalf("dry-run result=%+v, want selected derived mutation recipe", result)
	}
	if records := learning.FeedbackRecords(0); len(records) != 0 {
		t.Fatalf("dry-run wrote feedback records: %+v", records)
	}

	missingLead := "apple-cve-cve-2026-55570-macos-27-smb"
	missingArtifact := filepath.Join("work", "leads", compactLeadKey(missingLead), "evidence", "VERIFY-VM-SMB.log")
	writeTestFile(t, filepath.Join(dir, missingArtifact), "TARGET_TRIGGER_SENT=true\nVERIFY_VM_STATUS=completed_no_crash\n")
	missingResult, err := executeAppleCVEVariantMutationIntent(context.Background(), nil, &appleCVEVariantMutationIntent{
		LeadKey:              missingLead,
		SourceArtifact:       missingArtifact,
		MutationPlanArtifact: filepath.Join("work", "leads", compactLeadKey(missingLead), "evidence", "APPLEWORM-VARIANT-MUTATION-PLAN.md"),
		MaxArtifactBytes:     1 << 20,
	}, true, io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("dry-run rejected missing-recipe mutation intent: %v", err)
	}
	if missingResult.Status != "mutation-recipe-missing" || missingResult.MutationID != "" || missingResult.RecipePath != "" {
		t.Fatalf("missing dry-run result=%+v, want typed missing-recipe status without recipe", missingResult)
	}
	if records := learning.FeedbackRecords(0); len(records) != 0 {
		t.Fatalf("missing dry-run wrote feedback records: %+v", records)
	}
}

func TestAppleCVEVariantMutationDerivedGoPathsAvoidNestedGeneratedDirs(t *testing.T) {
	sourcePath := filepath.Join("work", "leads", "lead", "poc", ".appleworm-derived", "producer-first.go")
	nextSource, nextBinary := appleCVEVariantMutationDerivedGoPaths(sourcePath, "second")
	if strings.Contains(nextSource, filepath.Join(".appleworm-derived", ".appleworm-derived")) ||
		strings.Contains(nextBinary, filepath.Join(".appleworm-derived", ".appleworm-derived")) {
		t.Fatalf("derived paths nested generated dir: source=%s binary=%s", nextSource, nextBinary)
	}
	if got, want := filepath.Dir(nextSource), filepath.Dir(sourcePath); got != want {
		t.Fatalf("derived source dir=%s, want sibling dir=%s", got, want)
	}
}

func TestAppleCVEVariantMutationDerivedGoPathsBoundLongGeneratedBasename(t *testing.T) {
	dir := filepath.Join("work", "leads", "lead", "poc", ".appleworm-derived")
	longStem := strings.Repeat("smb1_posix_whoami_go-sidlist4096-subauth255-literal-axis-1-double-", 5)
	sourcePath := filepath.Join(dir, longStem+".go")
	value := "sidcount128-short-subauth4-literal-axis-0-zero"
	nextSource, nextBinary := appleCVEVariantMutationDerivedGoPaths(sourcePath, value)
	if got, want := filepath.Dir(nextSource), dir; got != want {
		t.Fatalf("derived source dir=%s, want sibling dir=%s", got, want)
	}
	if base := filepath.Base(nextSource); len(base) > appleCVEVariantMutationMaxDerivedBaseName+len(".go") {
		t.Fatalf("derived source basename len=%d exceeds bound %d: %s", len(base), appleCVEVariantMutationMaxDerivedBaseName+len(".go"), base)
	}
	if base := filepath.Base(nextBinary); len(base) > appleCVEVariantMutationMaxDerivedBaseName {
		t.Fatalf("derived binary basename len=%d exceeds bound %d: %s", len(base), appleCVEVariantMutationMaxDerivedBaseName, base)
	}
	if !strings.Contains(filepath.Base(nextSource), "sidcount128-short-subauth4") {
		t.Fatalf("bounded name lost mutation value context: %s", nextSource)
	}
	againSource, againBinary := appleCVEVariantMutationDerivedGoPaths(sourcePath, value)
	if nextSource != againSource || nextBinary != againBinary {
		t.Fatalf("bounded derived paths are not deterministic: %s/%s vs %s/%s", nextSource, nextBinary, againSource, againBinary)
	}
	otherSource, otherBinary := appleCVEVariantMutationDerivedGoPaths(sourcePath, "sidcount128-short-subauth4-literal-axis-0-plus1")
	if nextSource == otherSource || nextBinary == otherBinary {
		t.Fatalf("different mutation values collapsed to same bounded path: %s %s", nextSource, otherSource)
	}
}

func TestExecuteAppleCVEVariantDiffFinalizesConcreteLeafAsDiffed(t *testing.T) {
	dir, store, lead, artifact := variantDiffFinalizeFixture(t, `[
	  {
	    "id": "ipswxd-launchservices-leaf",
	    "lead_type": "patched_function",
	    "target_binary": "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices",
	    "target_function": "_LSParseURLClaims",
	    "hypothesis": "semantic guard added before trusting caller supplied URL state",
	    "evidence": "function-starts-body-hash changed: bounds/guard delta"
	  }
	]`)
	_ = dir

	result := yieldExecuteResult{Kind: "apple-cve-variant-diff", LeadKey: lead, Artifact: artifact, LeadCount: 1}
	if err := finalizeAppleCVEVariantDiffIntentArtifact(context.Background(), store, &appleCVEVariantDiffIntent{
		LeadKey:  lead,
		Artifact: artifact,
	}, &result); err != nil {
		t.Fatalf("finalize rejected concrete leaf artifact: %v", err)
	}
	if !result.Marked || result.Status != "diffed" {
		t.Fatalf("result=%+v, want marked diffed", result)
	}
	row, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != "diffed" || row.StatusSubstatus != "" {
		t.Fatalf("stored status=%q substatus=%q, want diffed with cleared substatus", row.Status, row.StatusSubstatus)
	}
	if row.DiffEvidence != artifact {
		t.Fatalf("diff_evidence=%q, want artifact %q", row.DiffEvidence, artifact)
	}
}

func TestExecuteAppleCVEVariantDiffParksNoLeafArtifactAndQueueWaitsForProgress(t *testing.T) {
	dir, store, lead, artifact := variantDiffFinalizeFixture(t, `[
	  {
	    "id": "ipswxd-launchservices-filehash",
	    "lead_type": "modified_surface_binary",
	    "target_binary": "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices",
	    "target_function": "standalone_binary_file_hash_diff",
	    "hypothesis": "component was rebuilt wholesale and carries no isolable changed leaf",
	    "evidence": "standalone component file sha256 changed",
	    "metadata": {
	      "target_function_source": "file-hash-marker",
	      "recompile_dominated": "true"
	    }
	  }
	]`)

	result := yieldExecuteResult{Kind: "apple-cve-variant-diff", LeadKey: lead, Artifact: artifact, LeadCount: 1}
	if err := finalizeAppleCVEVariantDiffIntentArtifact(context.Background(), store, &appleCVEVariantDiffIntent{
		LeadKey:  lead,
		Artifact: artifact,
	}, &result); err != nil {
		t.Fatalf("finalize rejected no-leaf artifact: %v", err)
	}
	if !result.Marked || result.Status != "needs-diff/"+intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("result=%+v, want marked needs-diff/%s", result, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	row, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != "needs-diff" || row.StatusSubstatus != intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("stored status=%q substatus=%q, want needs-diff/%s", row.Status, row.StatusSubstatus, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	if items := yieldNextFromAppleCVEs(yieldNextOptions{Limit: 5, MinReward: 100000, StaleDays: 3, PackageRoot: ""}); yieldNextHasLead(items, "variant-diff", lead) {
		t.Fatalf("typed changed-leaf-required row was re-served without progress: %+v", items)
	}

	progress := []learning.FeedbackRecord{{
		Unix:          row.UpdatedAt.Unix() + 10,
		Kind:          "observation",
		Lead:          lead,
		Outcome:       "runnable",
		FailureClass:  "none",
		NextAction:    "extend",
		ResourceDelta: true,
	}}
	if items := yieldNextFromAppleCVEs(yieldNextOptions{
		Limit: 5, MinReward: 100000, StaleDays: 3, PackageRoot: "",
		feedback: progress, bountyFeedback: progress, ledgersLoaded: true,
	}); !yieldNextHasLead(items, "variant-diff", lead) {
		t.Fatalf("newer typed progress did not re-admit changed-leaf-required row: %+v", items)
	}
	_ = dir
}

func TestExecuteAppleCVEVariantDiffParksGenericRemovedFunctionCensus(t *testing.T) {
	dir, store, lead, artifact := variantDiffFinalizeFixture(t, `[
	  {
	    "id": "ipswxd-authkit-removed-census",
	    "lead_type": "removed_function",
	    "target_binary": "/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit",
	    "target_function": "_AKLegacyCensusOnly",
	    "hypothesis": "removed function census row from scoped diff",
	    "evidence": "function is absent on the fixed side; generic removed-symbol census only"
	  }
	]`)

	result := yieldExecuteResult{Kind: "apple-cve-variant-diff", LeadKey: lead, Artifact: artifact, LeadCount: 1}
	if err := finalizeAppleCVEVariantDiffIntentArtifact(context.Background(), store, &appleCVEVariantDiffIntent{
		LeadKey:  lead,
		Artifact: artifact,
	}, &result); err != nil {
		t.Fatalf("finalize rejected generic removed-function artifact: %v", err)
	}
	if !result.Marked || result.Status != "needs-diff/"+intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("result=%+v, want marked needs-diff/%s", result, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	row, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != "needs-diff" || row.StatusSubstatus != intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("stored status=%q substatus=%q, want needs-diff/%s", row.Status, row.StatusSubstatus, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	_ = dir
}

func TestYieldNextAppleCVEVariantDiffParksTypedNoProgressUntilDelta(t *testing.T) {
	dir, _, lead, artifact := variantDiffFinalizeFixture(t, `[
	  {
	    "id": "ipswxd-launchservices-filehash",
	    "lead_type": "modified_surface_binary",
	    "target_binary": "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices",
	    "target_function": "standalone_binary_file_hash_diff",
	    "hypothesis": "component was rebuilt wholesale and carries no isolable changed leaf",
	    "evidence": "standalone component file sha256 changed",
	    "metadata": {
	      "target_function_source": "file-hash-marker",
	      "recompile_dominated": "true"
	    }
	  }
	]`)
	if err := os.Remove(artifact); err != nil {
		t.Fatal(err)
	}
	note := filepath.Join("work", "leads", compactLeadKey(lead), "notes", "cycle-1-scoped-diff-no-progress.txt")
	writeTestFile(t, filepath.Join(dir, note), "TARGET_TRIGGER_SENT=0\nGATE0_ARTIFACT=NONE\n")
	const blockerUnix int64 = 4102444800
	feedback := []learning.FeedbackRecord{
		{
			Unix:             blockerUnix - 1,
			ID:               "diff-no-progress",
			Kind:             "action",
			Lead:             lead,
			ActionType:       "diff",
			Target:           "CoreServices scoped images",
			Oracle:           "yield-plan execute output and raw scoped diff artifacts",
			ExpectedArtifact: "changed leaf artifact or typed blocker",
			StopRule:         "stop when scoped diff yields changed leaf or typed pre-target blocker",
		},
		{
			Unix:                blockerUnix,
			ID:                  "diff-no-progress",
			Kind:                "observation",
			Lead:                lead,
			Outcome:             "hold",
			OracleResult:        "exact pair present; scoped differ produced no artifact; zero progress; TARGET_TRIGGER_SENT=0",
			Artifact:            note,
			FailureClass:        "format-gate",
			NextAction:          "modify",
			PreTargetBlocked:    true,
			PreTargetBlockedSet: true,
		},
	}
	items := yieldNextFromAppleCVEs(yieldNextOptions{
		Limit: 5, MinReward: 100000, StaleDays: 3, PackageRoot: "",
		feedback: feedback, bountyFeedback: feedback, ledgersLoaded: true,
	})
	if yieldNextHasLead(items, "variant-diff", lead) {
		t.Fatalf("typed no-progress variant-diff row re-served without a delta: %+v", items)
	}

	progress := append([]learning.FeedbackRecord{}, feedback...)
	progress = append(progress, learning.FeedbackRecord{
		Unix:          blockerUnix + 1,
		Kind:          "observation",
		Lead:          lead,
		Outcome:       "runnable",
		FailureClass:  "none",
		NextAction:    "extend",
		ResourceDelta: true,
	})
	items = yieldNextFromAppleCVEs(yieldNextOptions{
		Limit: 5, MinReward: 100000, StaleDays: 3, PackageRoot: "",
		feedback: progress, bountyFeedback: progress, ledgersLoaded: true,
	})
	if !yieldNextHasLead(items, "variant-diff", lead) {
		t.Fatalf("newer typed progress did not re-admit no-progress variant-diff row: %+v", items)
	}
}

func TestExecuteAppleCVEVariantDiffSkipsDuplicateInProgressIntent(t *testing.T) {
	_, _, lead, artifact := variantDiffFinalizeFixture(t, `[]`)
	release, acquired, err := acquireYieldExecutionLock("apple-cve-variant-diff", lead)
	if err != nil {
		t.Fatal(err)
	}
	if !acquired {
		t.Fatal("test failed to acquire yield execution lock")
	}
	defer release()

	result, err := executeAppleCVEVariantDiffIntent(context.Background(), nil, &appleCVEVariantDiffIntent{
		LeadKey:  lead,
		Artifact: artifact,
	}, false, io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("duplicate in-progress execute returned error: %v", err)
	}
	if !result.Skipped || result.Status != "in-progress" {
		t.Fatalf("result=%+v, want skipped in-progress", result)
	}
	if result.Artifact != artifact {
		t.Fatalf("artifact=%q, want %q", result.Artifact, artifact)
	}
}

func variantDiffFinalizeFixture(t *testing.T, artifactBody string) (string, *intelligence.AppleCVEStore, string, string) {
	t.Helper()
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Chdir(dir)
	manifest := filepath.Join(dir, "data", "intel", "macos_variant_targets.json")
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	writeTestFile(t, manifest, `[
		{"version":"27.0","build":"26A428"},
		{"version":"27.0","build":"26A5425a"}
	]`)
	writeTestFile(t, filepath.Join(dir, "variant-diff", "old", "26A5425a__MacOS", "dyld_shared_cache_arm64e"), "old cache")
	writeTestFile(t, filepath.Join(dir, "variant-diff", "new", "26A428__MacOS", "dyld_shared_cache_arm64e"), "new cache")
	lead := "apple-cve-cve-2026-65382-macos-27-launchservices"
	artifact := filepath.Join(dir, "variant-diff", "leads", "26A5425a__26A428__arm64e__a07c02be.json")
	writeTestFile(t, artifact, artifactBody)
	seedAppleCVERow(t, dir, intelligence.AppleCVEMatrixRow{
		CVEID:           "CVE-2026-65382",
		AdvisoryURL:     "https://support.apple.com/en-us/149035",
		ReleaseName:     "macOS Golden Gate 27",
		Product:         "macOS",
		Version:         "27.0",
		Component:       "LaunchServices",
		Impact:          "An app may be able to bypass Privacy preferences",
		Category:        "privacy_bypass",
		VulnClass:       "privacy bypass",
		Status:          "needs-diff",
		StatusSubstatus: "queued-diff",
		StatusReason:    "exact staged variant inputs are cache-ready",
		Priority:        100,
		TargetImages: []string{
			"/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices",
		},
		LeadKey: lead,
	})
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return dir, store, lead, artifact
}

// TestYieldIntentNotRunnableErrorIsTypedAndDistinctFromUsage locks the
// structured signal the runner keys off. A "does not derive a runnable intent"
// condition must be matchable with errors.As (so cmdYieldExecute maps it to
// exitYieldIntentNotRunnable, exit 3), while a genuine usage error (empty kind,
// unsupported kind) must NOT match it (so it keeps the generic exit 1 and the
// runner still treats a real command defect as invalid-command).
func TestYieldIntentNotRunnableErrorIsTypedAndDistinctFromUsage(t *testing.T) {
	var notRunnable *yieldIntentNotRunnableError

	typed := &yieldIntentNotRunnableError{Kind: "apple-cve-variant-diff", Lead: "apple-cve-cve-x"}
	if !errors.As(error(typed), &notRunnable) {
		t.Fatalf("typed not-runnable error must match errors.As")
	}
	if got, want := typed.Error(), "lead apple-cve-cve-x does not derive a runnable apple-cve-variant-diff intent"; got != want {
		t.Fatalf("message drift: got %q want %q", got, want)
	}

	// Opposite edge: usage errors from executeYieldIntentForLead must NOT be the
	// typed not-runnable error, so they keep exit 1 (not exit 3) and the runner
	// classifies them invalid-command.
	for _, kind := range []string{"", "totally-unknown-kind"} {
		notRunnable = nil
		_, uerr := executeYieldIntentForLead(context.Background(), kind, "whatever", true, io.Discard, io.Discard)
		if uerr == nil {
			t.Fatalf("kind %q expected a usage error", kind)
		}
		if errors.As(uerr, &notRunnable) {
			t.Fatalf("usage error for kind %q must not be a not-runnable intent error", kind)
		}
	}
}

func TestVariantDiffDeadlineOverrideOnlyWidens(t *testing.T) {
	intent := &appleCVEVariantDiffIntent{DeadlineSeconds: 2700}
	applyVariantDiffDeadlineOverride(context.Background(), intent)
	if intent.DeadlineSeconds != 2700 {
		t.Fatalf("no override must keep derived deadline, got %d", intent.DeadlineSeconds)
	}
	applyVariantDiffDeadlineOverride(withVariantDiffDeadlineOverride(context.Background(), 5400), intent)
	if intent.DeadlineSeconds != 5400 {
		t.Fatalf("drain override must widen deadline to 5400, got %d", intent.DeadlineSeconds)
	}
	applyVariantDiffDeadlineOverride(withVariantDiffDeadlineOverride(context.Background(), 600), intent)
	if intent.DeadlineSeconds != 5400 {
		t.Fatalf("shorter override must be ignored, got %d", intent.DeadlineSeconds)
	}
	applyVariantDiffDeadlineOverride(withVariantDiffDeadlineOverride(context.Background(), -1), intent)
	if intent.DeadlineSeconds != 5400 {
		t.Fatalf("non-positive override must be ignored, got %d", intent.DeadlineSeconds)
	}
	if got := intent.diffOptions().Deadline; got != 5400*time.Second {
		t.Fatalf("diffOptions must carry widened deadline, got %s", got)
	}
}
