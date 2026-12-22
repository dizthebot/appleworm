package main

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func packageLintTestPath(pkg, name string) string {
	switch filepath.Base(name) {
	case packageStatusJSONFilename, packageQAStatusFilename, "COMPLETENESS.txt", "REDTEAM_CHECKLIST.txt", "REDTEAM.md":
		return filepath.Join(pkg, name)
	default:
		return filepath.Join(pkg, packageApplePayloadDir, name)
	}
}

func writePackageLintTestFile(t *testing.T, pkg, name string, data []byte, perm os.FileMode) error {
	t.Helper()
	path := packageLintTestPath(pkg, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

func TestPackageLintIssuesSkipNonPackageRuntimeDirectoryButKeepPackageFailures(t *testing.T) {
	runtimeDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(filepath.Join(runtimeDir, "learning"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "learning", "feedback.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := packageLintIssues(runtimeDir); len(issues) != 0 {
		t.Fatalf("non-package runtime directory must be skipped, got: %+v", issues)
	}

	pkg := filepath.Join(t.TempDir(), "1784000000-incomplete-package")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	issues := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(issues, "missing apple/ upload directory") {
		t.Fatalf("package-shaped directory must still fail closed, got:\n%s", issues)
	}
}

func TestPackageLintIssueRecordsClassifyTypedBlockers(t *testing.T) {
	records := packageLintIssueRecordsForMessages([]string{
		"target-flag: stale package status/checklist contradicts captured commpage-user evidence; audit capture provenance, remove old not_applicable/capture-required text, update package review docs, refresh ZIP only if report/manifest/README changed",
		"apple/REPORT.md: no Gate-0 runtime artifact named (.ips/.crash/.panic or marker-bearing log/txt/json/plist)",
		"package zip: missing root submission ZIP",
		"apple/REPORT.md: matches submitted/dead surface denylist",
	})
	got := map[packageLintIssueKind]packageLintIssue{}
	for _, rec := range records {
		got[rec.Code] = rec
	}
	for _, code := range []packageLintIssueKind{
		packageLintIssueTargetFlagStaleStatus,
		packageLintIssueNoRuntimeArtifact,
		packageLintIssueMissingRootZip,
		packageLintIssueSubmittedDeadSurface,
	} {
		if got[code].Code != code {
			t.Fatalf("missing typed lint issue code %q in %+v", code, records)
		}
	}
	if got[packageLintIssueTargetFlagStaleStatus].BlockerClass != "target-flag" ||
		got[packageLintIssueNoRuntimeArtifact].BlockerClass != "gate0-evidence" ||
		got[packageLintIssueMissingRootZip].Fixer != "package-lint -fix-zip-only" {
		t.Fatalf("typed blocker metadata not populated: %+v", records)
	}
	if !got[packageLintIssueSubmittedDeadSurface].Terminal ||
		got[packageLintIssueSubmittedDeadSurface].Status != "suppressed" {
		t.Fatalf("submitted/dead surface must be terminal suppressed: %+v", got[packageLintIssueSubmittedDeadSurface])
	}
	// A terminal suppressed issue must drive the package status to suppressed, even when
	// other non-terminal issues (missing artifact, missing zip) are present. Previously the
	// resolver collapsed every terminal issue into "hold", so duplicate/submitted-dead
	// residuals sat in human triage forever instead of being auto-suppressed.
	if got := packageProblematicStatusForIssueRecords(records); got != "suppressed" {
		t.Fatalf("terminal suppressed issue must resolve to suppressed, got %q", got)
	}
}

func TestPackageLintFeedbackLeadIdentityIncludesPackage(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "learning")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(dataDir)
	defer learning.SetDataRoot("data/learning")

	root := t.TempDir()
	recordPackageLintFeedbackIssues(filepath.Join(root, "submissions", "1784000001-first"), []string{"missing report"})
	recordPackageLintFeedbackIssues(filepath.Join(root, "submissions", "1784000002-second"), []string{"missing report"})

	leads := map[string]bool{}
	for _, rec := range learning.FeedbackRecords(0) {
		if rec.Kind == "observation" {
			leads[rec.Lead] = true
		}
	}
	if len(leads) != 2 {
		t.Fatalf("package feedback must use per-package lead identities, got: %+v", leads)
	}
	for _, name := range []string{"1784000001-first", "1784000002-second"} {
		found := false
		for lead := range leads {
			if strings.Contains(lead, name) {
				found = true
			}
		}
		if !found {
			t.Fatalf("feedback lead missing package identity %q: %+v", name, leads)
		}
	}
}

func TestPackageLintFeedbackCanonicalizesAbsolutePackageScope(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "learning")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(dataDir)
	defer learning.SetDataRoot("data/learning")

	root := t.TempDir()
	pkg := filepath.Join(root, "submissions", "1784000003-absolute")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	recordPackageLintFeedbackIssues(pkg, []string{"missing report"})

	var obs *learning.FeedbackRecord
	for _, rec := range learning.FeedbackRecords(0) {
		if rec.Kind == "observation" {
			rec := rec
			obs = &rec
		}
	}
	if obs == nil {
		t.Fatal("package-lint feedback observation missing")
	}
	wantScope := "submissions/1784000003-absolute"
	for _, text := range []string{obs.Lead, obs.Input, obs.OracleResult, obs.ResolutionKey, obs.Artifact, obs.StopRule} {
		if strings.Contains(text, root) {
			t.Fatalf("feedback leaked absolute temp root %q in %q", root, text)
		}
	}
	if !strings.Contains(obs.Input, "scope="+wantScope) || obs.ResolutionKey != "package-lint:"+wantScope {
		t.Fatalf("package feedback was not canonicalized: input=%q resolution=%q", obs.Input, obs.ResolutionKey)
	}
}

func TestPackageLintFeedbackIssuesSkipScratchScopes(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	recordPackageLintFeedbackIssues(".", []string{"apple/REPORT.md missing"})
	recordPackageLintFeedbackIssues(filepath.Join(t.TempDir(), "lint_edge"), []string{"apple/REPORT.md missing"})
	recordPackageLintFeedbackIssues("submissions", []string{"package zip: missing root submission ZIP"})
	recordPackageLintFeedbackIssues("submissions/data", []string{"package zip: missing root submission ZIP"})
	recordPackageLintFeedbackIssues("submissions/quarantine", []string{"REPORT.md missing"})
	recordPackageLintFeedbackIssues("submissions/quarantine/data", []string{"REPORT.md missing"})
	if rows := learning.FeedbackRecords(0); len(rows) != 0 {
		t.Fatalf("scratch package-lint scopes must not create durable feedback: %#v", rows)
	}
}

func TestPackageLintIssuesCleanPackage(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: proven sandboxed App Sandbox caller receives protected bytes.

Reproduction:
1. Build poc.m.
2. Run and inspect evidence_sandboxed.log.

Attached: poc.m, evidence_sandboxed.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "poc.m", []byte("int main(void){return 0;}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence_sandboxed.log", []byte("Gate-0 runtime artifact: protected side effect"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("protected-byte claim -> evidence_sandboxed.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}
	if issues := packageLintIssues(pkg); len(issues) != 0 {
		t.Fatalf("unexpected issues: %+v", issues)
	}
}

func TestPackageLintRejectsClaimedPackagedPoCWhenSourceIsAbsent(t *testing.T) {
	pkg := t.TempDir()
	report := `# Finding

## Reproduction
Use the build and run command documented in the packaged PoC source.

## Evidence Map
- evidence/runtime.log: runtime artifact from the victim.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "runtime.log"), []byte("runtime artifact: distinct victim side effect\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(issues, "claims a packaged PoC/reproducer but apple/ contains no PoC source") {
		t.Fatalf("expected missing packaged PoC source issue, got:\n%s", issues)
	}
	records := packageLintIssueRecords(pkg)
	foundTyped := false
	for _, record := range records {
		if record.Code == packageLintIssueMissingPoCSource {
			foundTyped = true
		}
	}
	if !foundTyped {
		t.Fatalf("expected typed missing-poc-source issue, got: %+v", records)
	}
}

func TestPackageLintRejectsExplicitNoPackagedPoCSource(t *testing.T) {
	pkg := t.TempDir()
	report := `# Finding

## Reproduction
No reproducer source is packaged.

## Evidence Map
- evidence/runtime.log: runtime artifact from the victim.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "runtime.log"), []byte("runtime artifact: distinct victim side effect\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(issues, "states no packaged PoC/reproducer source is present") {
		t.Fatalf("expected explicit no-PoC source issue, got:\n%s", issues)
	}
	records := packageLintIssueRecords(pkg)
	var found packageLintIssue
	for _, record := range records {
		if record.Code == packageLintIssueMissingPoCSource {
			found = record
			break
		}
	}
	if found.Code != packageLintIssueMissingPoCSource || found.BlockerClass != "poc-missing" {
		t.Fatalf("expected typed missing-poc-source issue, got: %+v", records)
	}
}

func TestPackageLintRejectsSentMissingOrEmptyTopLevelEvidenceManifest(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	cases := []struct {
		name         string
		status       string
		manifestName string
		manifestText string
		wantIssue    string
		wantCode     packageLintIssueKind
	}{
		{
			name:      "missing-sent",
			status:    "sent",
			wantIssue: "apple/EVIDENCE_MANIFEST.txt: missing:",
			wantCode:  packageLintIssueMissingManifest,
		},
		{
			name:         "empty-sent",
			status:       "sent",
			manifestName: "EVIDENCE_MANIFEST.txt",
			manifestText: " \n\t\n",
			wantIssue:    "apple/EVIDENCE_MANIFEST.txt: empty",
			wantCode:     packageLintIssueEmptyManifest,
		},
		{
			name:         "misnested-sent",
			status:       "sent",
			manifestName: filepath.Join("evidence", "EVIDENCE_MANIFEST.txt"),
			manifestText: "evidence/result.log: Gate-0 runtime artifact\n",
			wantIssue:    "apple/EVIDENCE_MANIFEST.txt: missing:",
			wantCode:     packageLintIssueMissingManifest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkg := filepath.Join(t.TempDir(), "1784000004-"+tc.name)
			report := `# Finding

Worst-case impact: proven sandboxed App Sandbox caller receives protected bytes.

Reproduction:
1. Build poc.m.
2. Run and inspect evidence/result.log.

Attached: poc.m, evidence/result.log
`
			writePackageStatusFile(pkg, tc.status, "already uploaded or upload-ready")
			if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := writePackageLintTestFile(t, pkg, "poc.m", []byte("int main(void){return 0;}"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "result.log"), []byte("Gate-0 runtime artifact: protected side effect"), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.manifestName != "" {
				if err := writePackageLintTestFile(t, pkg, tc.manifestName, []byte(tc.manifestText), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
				t.Fatal(err)
			}

			issues := packageLintIssues(pkg)
			if !containsIssue(issues, tc.wantIssue) {
				t.Fatalf("expected %q, got %+v", tc.wantIssue, issues)
			}
			records := packageLintIssueRecordsForMessages(issues)
			var found packageLintIssue
			for _, rec := range records {
				if rec.Code == tc.wantCode {
					found = rec
					break
				}
			}
			if found.Code != tc.wantCode || found.BlockerClass != "gate0-evidence" || found.RequiredArtifact != "non-empty apple/EVIDENCE_MANIFEST.txt with a bijective claim-to-evidence map" {
				t.Fatalf("typed manifest blocker not populated for %s: %+v", tc.wantIssue, records)
			}

			if tc.status == "sent" {
				recordPackageLintFeedbackIssues(pkg, []string{tc.wantIssue})
				if rows := learning.FeedbackRecords(0); len(rows) != 0 {
					t.Fatalf("sent package manifest lint must remain direct-audit only, got feedback rows: %#v", rows)
				}
			}
		})
	}

	t.Run("submit-ready-not-sent", func(t *testing.T) {
		pkg := filepath.Join(t.TempDir(), "1784000004-submit-ready-not-sent")
		report := `# Finding

Worst-case impact: proven sandboxed App Sandbox caller receives protected bytes.

Reproduction:
1. Build poc.m.
2. Run and inspect evidence/result.log.

Attached: poc.m, evidence/result.log
`
		writePackageStatusFile(pkg, "submit-ready", "ready for operator review")
		if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writePackageLintTestFile(t, pkg, "poc.m", []byte("int main(void){return 0;}"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "result.log"), []byte("Gate-0 runtime artifact: protected side effect"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
			t.Fatal(err)
		}
		if issues := packageLintIssues(pkg); containsIssue(issues, "apple/EVIDENCE_MANIFEST.txt: missing") || containsIssue(issues, "apple/EVIDENCE_MANIFEST.txt: empty") {
			t.Fatalf("submit-ready package is not yet sent; manifest-sent gate must not reorder readiness work, got %+v", issues)
		}
	})
}

func TestPackageLintFeedbackIssuesCoalesceByPackage(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	recordPackageLintFeedbackIssues("submissions/draft", []string{
		"apple/REPORT.md missing",
		"EVIDENCE_MANIFEST.txt missing",
		"",
		"COMPLETENESS.txt missing",
	})

	rows := learning.FeedbackRecords(0)
	if len(rows) != 2 {
		t.Fatalf("package lint issues should coalesce into one action+observation pair, got %d", len(rows))
	}
	if rows[1].FailureClass != "package-lint" {
		t.Fatalf("package lint issue failure class = %q", rows[1].FailureClass)
	}
	for _, row := range rows {
		if row.Lead != "appleworm-issue:package-lint-submission_package_lint:submissions_draft" {
			t.Fatalf("package lint issue lead = %q", row.Lead)
		}
		if !strings.Contains(row.Input, "scope=submissions/draft") {
			t.Fatalf("package lint issue missing scoped input: %+v", row)
		}
	}
	if !strings.Contains(rows[1].OracleResult, "apple/REPORT.md missing") ||
		!strings.Contains(rows[1].OracleResult, "EVIDENCE_MANIFEST.txt missing") ||
		!strings.Contains(rows[1].OracleResult, "COMPLETENESS.txt missing") {
		t.Fatalf("package lint observation should retain all failed rules: %+v", rows[1])
	}
	for _, row := range rows {
		if !strings.Contains(row.ExpectedArtifact, "QUARANTINE_META.json") || !strings.Contains(row.StopRule, "QUARANTINE_META.json") {
			t.Fatalf("package lint feedback must require structured quarantine metadata: %+v", row)
		}
	}

	recordPackageLintFeedbackIssues("submissions/draft", []string{"new sibling rule"})
	if rows := learning.FeedbackRecords(0); len(rows) != 2 {
		t.Fatalf("same package should dedupe within feedback issue window, got %d rows", len(rows))
	}

	recordPackageLintFeedbackIssues("submissions/other", []string{"apple/REPORT.md missing"})
	rows = learning.FeedbackRecords(0)
	if len(rows) != 4 {
		t.Fatalf("different package should get its own scoped repair lane, got %d rows", len(rows))
	}
	if rows[3].Lead != "appleworm-issue:package-lint-submission_package_lint:submissions_other" {
		t.Fatalf("second package lead = %q", rows[3].Lead)
	}
}

func TestPackageLintFeedbackSkipsInertScaffoldDraft(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := filepath.Join(t.TempDir(), "submissions", "1784354969-nehelper-scaffold")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "draft", "Gate-4 incomplete; see COMPLETENESS.txt")
	scaffoldIssues := []string{
		"apple/REPORT.md: contains EDIT placeholder",
		"apple/REPORT.md: exposes uncaptured/not-applicable Target Flag",
		"package zip: missing root submission ZIP",
		`xcode-poc/Sources/main.m: Xcode PoC source contains placeholder marker "replace this block"; scaffold must not count as App-Sandbox evidence`,
		`xcode-poc/Sources/main.swift: Xcode PoC source contains placeholder marker "TODO(agent)"; scaffold must not count as App-Sandbox evidence`,
		`xcode-poc/Sources/main.swift: Xcode PoC source contains placeholder marker "agent must implement"; scaffold must not count as App-Sandbox evidence`,
		`xcode-poc/Sources/main.swift: Xcode PoC source contains placeholder marker "scaffold"; scaffold must not count as App-Sandbox evidence`,
		"EVIDENCE_MANIFEST/report: uncurated strategy/work scratch evidence; attach only bijective on-surface package evidence",
		"analyst: risk=110 verdict=reject-before-triage; do not package; fix listed rejection grounds use chain component",
	}
	if !packageLintIssuesAreInertScaffoldDraft("draft", scaffoldIssues) {
		t.Fatalf("expected scaffold-only draft issues to be classified inert: %+v", packageLintIssueRecordsForMessages(scaffoldIssues))
	}
	recordPackageLintFeedbackIssues(pkg, scaffoldIssues)
	if rows := learning.FeedbackRecords(0); len(rows) != 0 {
		t.Fatalf("inert draft scaffold produced actionable feedback: %#v", rows)
	}

	mixedIssues := append(scaffoldIssues, "referenced file missing: evidence/runtime.log")
	if packageLintIssuesAreInertScaffoldDraft("draft", mixedIssues) {
		t.Fatal("mixed real package-lint issues must remain active")
	}
	recordPackageLintFeedbackIssues(pkg, mixedIssues)
	if rows := learning.FeedbackRecords(0); len(rows) != 2 {
		t.Fatalf("mixed draft issues should still produce one action+observation pair, got %d", len(rows))
	}
}

func TestPackageLintFeedbackSkipsChainComponentCleanup(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := filepath.Join(t.TempDir(), "submissions", "1784354970-chain-cleanup")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	issues := []string{
		"apple/REPORT.md: contains EDIT placeholder",
		"apple/REPORT.md: exposes uncaptured/not-applicable Target Flag",
		"package zip: missing root submission ZIP",
		"yield: do not package; use only as chain component; upgrade metadata/path/history to protected bytes",
	}
	if !packageLintIssuesAreNonActionableFeedback("", issues) {
		t.Fatal("expected chain-component cleanup issues to be non-actionable feedback")
	}
	recordPackageLintFeedbackIssues(pkg, issues)
	if rows := learning.FeedbackRecords(0); len(rows) != 0 {
		t.Fatalf("chain-component cleanup produced actionable feedback: %#v", rows)
	}
}

func TestPackageLintFeedbackIssuesSkipQuietTerminalPackage(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := filepath.Join(dataDir, "submissions", "suppressed-duplicate")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "suppressed", "duplicate of submitted ticket")

	recordPackageLintFeedbackIssues(pkg, []string{"REPORT contains EDIT placeholder"})
	if got := learning.FeedbackRecords(0); len(got) != 0 {
		t.Fatalf("suppressed package produced actionable lint feedback: %#v", got)
	}

	writePackageStatusFile(pkg, "sent", "already submitted")
	recordPackageLintFeedbackIssues(pkg, []string{"REPORT contains EDIT placeholder"})
	if got := learning.FeedbackRecords(0); len(got) != 0 {
		t.Fatalf("sent package produced actionable lint feedback: %#v", got)
	}

	writePackageStatusFile(pkg, "hold", "awaiting evidence")
	recordPackageLintFeedbackIssues(pkg, []string{"REPORT contains EDIT placeholder"})
	if got := learning.FeedbackRecords(0); len(got) != 2 {
		t.Fatalf("active HOLD package should still produce action+observation, got %#v", got)
	}
}

func TestPackageLintFeedbackIssuesSkipResolvedQuarantine(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := filepath.Join(dataDir, "submissions", "quarantine", "1784000003-bad-package")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "QUARANTINE_REASON.txt"), []byte("bijective evidence mapping failed: off-surface files attached\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, packageQuarantineMetaFilename), []byte(`{"cause":"bijective-evidence-mapping","trigger_rule":"1","package":"submissions/1784000003-bad-package","evidence":["submissions/quarantine/1784000003-bad-package/QUARANTINE_REASON.txt"]}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if len(issues) == 0 {
		t.Fatal("direct diagnostics should still report package issues for quarantined packages")
	}
	recordPackageLintFeedbackIssues(pkg, issues)
	if got := learning.FeedbackRecords(0); len(got) != 0 {
		t.Fatalf("resolved quarantine produced actionable lint feedback: %#v", got)
	}
}

func TestPackageLintSkipsAggregateSubmissionRoots(t *testing.T) {
	root := t.TempDir()
	submissions := filepath.Join(root, "submissions")
	quarantine := filepath.Join(submissions, "quarantine")
	if err := os.MkdirAll(quarantine, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(submissions, "report.txt"), []byte("legacy debris\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(quarantine, "REPORT.md"), []byte("quarantine index debris\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if packageLintTarget(submissions) {
		t.Fatal("submissions aggregate root must not be linted as a package")
	}
	if packageLintTarget(quarantine) {
		t.Fatal("submissions/quarantine aggregate root must not be linted as a package")
	}

	pkg := filepath.Join(submissions, "1784000001-real-package")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if !packageLintTarget(pkg) {
		t.Fatal("numbered submissions package must remain lintable")
	}
}

func TestPackageLintFeedbackIssuesSkipReasonOnlyNonPackageQuarantineDebris(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	debris := filepath.Join(dataDir, "submissions", "quarantine", "data-learning-store-artifact-20260703")
	if err := os.MkdirAll(filepath.Join(debris, "learning"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(debris, "QUARANTINE_REASON.txt"), []byte("scanner-visible data/learning state was moved out of package repair\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(debris, "learning", "leases.lock"), []byte("lock\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recordPackageLintFeedbackIssues(debris, []string{"apple/REPORT.md missing"})
	if got := learning.FeedbackRecords(0); len(got) != 0 {
		t.Fatalf("non-package quarantine debris produced actionable feedback: %#v", got)
	}

	pkg := filepath.Join(dataDir, "submissions", "quarantine", "1784000004-reason-only")
	if err := os.MkdirAll(filepath.Join(pkg, "apple"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "QUARANTINE_REASON.txt"), []byte("legacy reason without structured metadata\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recordPackageLintFeedbackIssues(pkg, []string{"apple/REPORT.md missing"})
	if got := learning.FeedbackRecords(0); len(got) == 0 {
		t.Fatal("package-shaped reason-only quarantine must keep actionable feedback until QUARANTINE_META.json exists")
	}
}

func TestPackageLintReadyishRejectsLegacyReportShape(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `Title: App Sandbox bypass

Impact
An App Sandbox process can read ANY document ever version-tracked by the system.

Verification
Full raw run: evidence/result.log
Gate-0 runtime artifact shows the read.

Suggested fix
Redact this path.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "result.log"), []byte("runtime artifact: protected side effect"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "triage-ready", "package claims ready-ish status")
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := strings.Join(packageLintIssues(pkg), "\n")
	for _, want := range []string{
		"missing required section ## Worst-Case Impact",
		"missing Platform metadata line",
		"legacy plaintext headings",
		"internal APPLEWORM/Gate terminology",
		"unbounded ANY/ever scope claim",
	} {
		if !strings.Contains(issues, want) {
			t.Fatalf("package-lint issues missing %q:\n%s", want, issues)
		}
	}
}

func TestPackageLintSubmitReadyRejectsAppleFacingInternalTemplateLanguage(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	tests := []struct {
		name string
		file string
		text string
		want string
	}{
		{"draft", "REPORT.md", "\nDRAFT\n", "DRAFT marker"},
		{"to-complete", "REPORT.md", "\nTO COMPLETE\n", "TO COMPLETE marker"},
		{"manifest-label", "EVIDENCE_MANIFEST.txt", "APPLEWORM evidence manifest\nevidence_sandboxed.log\n", "APPLEWORM evidence manifest label"},
		{"gate-4-readme", "README.txt", "Gate-4 complete\n", "Gate-4 terminology"},
		{"autonomous-heading", "REPORT.md", "\n## Autonomous Packaging Notes\n", "autonomous/internal template heading"},
		{"internal-heading-readme", "README.txt", "## Internal Template Checklist\n", "autonomous/internal template heading"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkg := t.TempDir()
			writeCleanPackageFixture(t, pkg)
			path := packageLintTestPath(pkg, tt.file)
			contents := []byte(tt.text)
			if tt.file == "REPORT.md" {
				existing, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				contents = append(existing, contents...)
			}
			if err := writePackageLintTestFile(t, pkg, tt.file, contents, 0o644); err != nil {
				t.Fatal(err)
			}
			writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
			if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
				t.Fatal(err)
			}

			issues := packageLintIssues(pkg)
			if !containsIssue(issues, "apple/"+tt.file+": exposes internal/template language: "+tt.want) {
				t.Fatalf("missing internal/template issue for %s: %+v", tt.file, issues)
			}
			if !packageLintIssueRecordsContain(packageLintIssueRecordsForMessages(issues), packageLintIssueInternalTerminology) {
				t.Fatalf("internal/template issue did not use existing taxonomy: %+v", packageLintIssueRecordsForMessages(issues))
			}
		})
	}
}

func TestPackageLintRejectsTokenCompressedAppleFacingText(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	t.Run("evidence bullet needs concrete claim", func(t *testing.T) {
		pkg := t.TempDir()
		writeCleanPackageFixture(t, pkg)
		manifestPath := packageLintTestPath(pkg, "EVIDENCE_MANIFEST.txt")
		manifest := "- `evidence/vm62007_udf_lockmtx165_panic_26A434_SIPON.panic`: lock_mtx line 165\n"
		if direct := packageAppleFacingReadabilityIssues("apple/EVIDENCE_MANIFEST.txt", manifest); !containsIssue(direct, "token-compressed Apple-facing text") {
			t.Fatalf("readability helper did not reject fragment: %+v", direct)
		}
		if err := os.WriteFile(manifestPath, []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
		writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
		if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
			t.Fatal(err)
		}

		issues := packageLintIssues(pkg)
		if !containsIssue(issues, "token-compressed Apple-facing text") {
			t.Fatalf("expected token-compressed readability issue, got %+v", issues)
		}
		var found packageLintIssue
		for _, rec := range packageLintIssueRecordsForMessages(issues) {
			if rec.Code == packageLintIssueAppleFacingFragment {
				found = rec
				break
			}
		}
		if found.Code != packageLintIssueAppleFacingFragment || found.BlockerClass != "report-structure" {
			t.Fatalf("expected typed report-structure fragment issue, got %+v", found)
		}
	})

	t.Run("report evidence map lead fragment is rejected", func(t *testing.T) {
		pkg := t.TempDir()
		report := `# Finding

Platform: macOS 27.0.1 (26A434), arm64.
Component: com.apple.filesystems.udf.
Tested: 2026-10-01, SIP enabled.

## Worst-Case Impact
A local unprivileged user can panic the kernel.

## Background
The filesystem driver handles attacker-controlled mounted UDF files.

## Root Cause
The race violates kernel lifetime state for the named stream.

## Reproduction
1. Run the reproducer and inspect ` + "`evidence/result.panic`" + `.

## Evidence Map
- ` + "`evidence/result.panic`" + `: primary current-build artifact. records SIP-enabled panic.

## Remediation
Synchronize named-stream lookup and reclaim before returning vnode state.
`
		if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "result.panic"), []byte("panicString: UDF lock panic\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("The evidence/result.panic file records the runtime panic artifact.\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
		if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
			t.Fatal(err)
		}

		issues := packageLintIssues(pkg)
		if !containsIssue(issues, "token-compressed Apple-facing text") {
			t.Fatalf("expected report evidence-map fragment issue, got %+v", issues)
		}
	})

	t.Run("complete evidence sentence passes", func(t *testing.T) {
		pkg := t.TempDir()
		writeCleanPackageFixture(t, pkg)
		manifestPath := packageLintTestPath(pkg, "EVIDENCE_MANIFEST.txt")
		manifest := "- `evidence/vm62007_udf_lockmtx165_panic_26A434_SIPON.panic`: This panic log proves the SIP-on kernel reached the UDF stream-directory race and stopped at lock_mtx line 165.\n"
		if err := os.WriteFile(manifestPath, []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
		writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
		if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
			t.Fatal(err)
		}
		if issues := packageLintIssues(pkg); containsIssue(issues, "token-compressed Apple-facing text") {
			t.Fatalf("complete evidence sentence must pass readability gate, got %+v", issues)
		}
	})
}

func TestPackageAppleFacingPureFileReferenceExemption(t *testing.T) {
	// Pure file-reference lines (README "Included files:" entries and bare
	// manifest bullets whose claim is on the next line) must NOT be flagged as
	// token-compressed prose.
	exempt := []string{
		"REPORT.md",
		"EVIDENCE_MANIFEST.txt",
		"  evidence/cycle-88-MTLCompilerService.ips",
		"  poc/cycle-88-inline-hook.m",
		"- `evidence/cycle-88-MTLCompilerService.ips`",
		"evidence/cycle-88-baseline.txt",
	}
	for _, line := range exempt {
		got := packageAppleFacingReadabilityIssues("apple/README.txt", line)
		if containsIssue(got, "token-compressed Apple-facing text") {
			t.Errorf("pure file reference %q must be exempt from readability gate, got %+v", line, got)
		}
	}

	// Opposite edge: genuine prose fragments and caption-only evidence bullets
	// must STILL be flagged, so the exemption did not weaken the gate.
	mustFail := []struct {
		name string
		text string
	}{
		{"apple/EVIDENCE_MANIFEST.txt", "- `evidence/result.panic`: lock_mtx line 165"},
		{"apple/EVIDENCE_MANIFEST.txt", "- `evidence/result.panic`: primary current-build artifact"},
		{"apple/EVIDENCE_MANIFEST.txt", "AppleLVMGroup::initializeVolumes"},
	}
	for _, tc := range mustFail {
		got := packageAppleFacingReadabilityIssues(tc.name, tc.text)
		if !containsIssue(got, "token-compressed Apple-facing text") {
			t.Errorf("fragment %q must still be flagged, got %+v", tc.text, got)
		}
	}

	// A lone word with trailing punctuation is not a file reference.
	if packageAppleFacingPureFileReference("crash.") {
		t.Error("lone word \"crash.\" must not be treated as a file reference")
	}
	if !packageAppleFacingPureFileReference("evidence/x/y.panic") {
		t.Error("path with separator must be a file reference")
	}
}

func TestPackageAppleFacingContentsListingExemption(t *testing.T) {
	// A README "Contents:" table-of-contents section lists package files with
	// terse descriptions. Those bullets are a file inventory, not Apple-facing
	// claim prose, so the sentence-completeness gate must NOT flag them. These
	// two lines previously flagged non-deterministically (only escaping when a
	// description happened to contain a verb-list word like "map"/"build").
	readme := "Submission Package: example finding\n\n" +
		"Contents:\n" +
		"- REPORT.md: impact, root cause, reproduction, evidence map, remediation.\n" +
		"- EVIDENCE_MANIFEST.txt: packaged evidence inventory.\n" +
		"- poc/: reproducer source and build/run driver.\n" +
		"- evidence/: SIP-on runtime kernel panic artifact for the race/UAF-class claim.\n"
	if got := packageAppleFacingReadabilityIssues("apple/README.txt", readme); containsIssue(got, "token-compressed Apple-facing text") {
		t.Fatalf("Contents listing bullets must be exempt from the readability gate, got %+v", got)
	}

	// Opposite edge #1: an EVIDENCE_MANIFEST evidence-claim bullet (under a
	// "Claim -> file mapping:" section, NOT a Contents TOC) must STILL be flagged
	// so the exemption did not weaken the evidence-claim gate.
	manifest := "Evidence Manifest\n\n" +
		"Claim -> file mapping:\n" +
		"- `evidence/result.panic`: lock_mtx line 165\n"
	if got := packageAppleFacingReadabilityIssues("apple/EVIDENCE_MANIFEST.txt", manifest); !containsIssue(got, "token-compressed Apple-facing text") {
		t.Fatalf("evidence-claim fragment under a non-TOC section must still be flagged, got %+v", got)
	}

	// Opposite edge #2: a bullet fragment that is NOT inside a Contents section
	// is ordinary body prose and must STILL be flagged; the blank line ends the
	// TOC section so section scoping is real.
	readmeAfterTOC := "Contents:\n- REPORT.md: the report.\n\nNotes:\n- AppleLVMGroup::initializeVolumes\n"
	if got := packageAppleFacingReadabilityIssues("apple/README.txt", readmeAfterTOC); !containsIssue(got, "token-compressed Apple-facing text") {
		t.Fatalf("fragment after the TOC section ends must still be flagged, got %+v", got)
	}
}

func TestPackageLintRejectsPartialMarkdownReportShape(t *testing.T) {
	pkg := t.TempDir()
	report := `# Kernel panic

Platform: macOS 27.0.1 (26A434), arm64
Component: com.apple.filesystems.udf
Tested: SIP enabled

## Worst-Case Impact demonstrated)
An unprivileged local user can panic the kernel.

## Background
UDF handles named streams.

## Root Cause
The report is sectioned but malformed and omits the exact required sections.

## Evidence Map
- The evidence/panic.panic file records a kernel panic.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "panic.panic"), []byte("panicString: com.apple.filesystems.udf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("evidence/panic.panic: runtime artifact\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := strings.Join(packageLintIssues(pkg), "\n")
	for _, want := range []string{
		"missing required section ## Worst-Case Impact",
		"missing required section ## Reproduction",
		"missing required section ## Remediation",
	} {
		if !strings.Contains(issues, want) {
			t.Fatalf("missing partial Markdown issue %q:\n%s", want, issues)
		}
	}
}

func TestPackageLintSubmitReadyRejectsPoCInternalBranding(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	pkg := t.TempDir()
	writeCleanPackageFixture(t, pkg)
	files := map[string]string{
		filepath.Join("poc", "trigger.c"):                   `const char *bundle_id = "com.appleworm.trigger";`,
		filepath.Join("xcode-poc", "Info.plist"):            `<string>research.appleworm.poc</string>`,
		filepath.Join("xcode-poc", "Sources", "main.swift"): `// APPLEWORM PoC scaffold`,
	}
	for name, text := range files {
		if err := writePackageLintTestFile(t, pkg, name, []byte(text+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := strings.Join(packageLintIssues(pkg), "\n")
	for _, want := range []string{
		"poc/trigger.c: exposes internal PoC branding: com.appleworm bundle identifier",
		"xcode-poc/Info.plist: exposes internal PoC branding: research.appleworm bundle identifier",
		"xcode-poc/Sources/main.swift: exposes internal PoC branding: APPLEWORM internal branding",
	} {
		if !strings.Contains(issues, want) {
			t.Fatalf("missing PoC branding issue %q:\n%s", want, issues)
		}
	}
}

func TestPackageStatusReadyishRejectsAutonomousFindingHeading(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	for _, status := range []string{"triage-ready", "gated-review", "submit-ready"} {
		t.Run(status, func(t *testing.T) {
			pkg := t.TempDir()
			writeCleanPackageFixture(t, pkg)
			reportPath := packageLintTestPath(pkg, "REPORT.md")
			report, err := os.ReadFile(reportPath)
			if err != nil {
				t.Fatal(err)
			}
			report = append(report, []byte("\n## What / why / attacker-gain (from the autonomous finding)\n")...)
			if err := os.WriteFile(reportPath, report, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
				t.Fatal(err)
			}

			issues := packageLintIssuesForStatus(pkg, status)
			if !containsIssue(issues, "apple/REPORT.md: exposes internal/template language: autonomous/internal template heading") {
				t.Fatalf("%s status did not reject autonomous finding heading: %+v", status, issues)
			}
		})
	}
}

func TestPackageLintRejectsZipWhoseReportBytesAreStale(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	pkg := t.TempDir()
	writeCleanPackageFixture(t, pkg)
	zipPath := filepath.Join(pkg, "submission.zip")
	if err := packageRefreshZip(pkg, zipPath); err != nil {
		t.Fatal(err)
	}
	reportPath := packageLintTestPath(pkg, "REPORT.md")
	report, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reportPath, append(report, []byte("\nEditorial correction.\n")...), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssuesForStatus(pkg, "triage-ready")
	want := "package zip stale: apple/REPORT.md content differs from ZIP; run package-lint -fix-zip-only"
	if !containsIssue(issues, want) {
		t.Fatalf("stale report bytes were not rejected: %+v", issues)
	}
}

func TestPackageLintSubmitReadyRejectsAppleEvidenceZipRootReference(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	pkg := t.TempDir()
	writeCleanPackageFixture(t, pkg)
	if err := writePackageLintTestFile(t, pkg, "README.txt", []byte("Runtime artifact: apple/evidence/sandbox_baseline.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	want := "package zip: reference uses apple/ source prefix instead ZIP-root path: apple/evidence/sandbox_baseline.log"
	if !containsIssue(issues, want) {
		t.Fatalf("missing ZIP-root reference issue: %+v", issues)
	}
	records := packageLintIssueRecordsForMessages(issues)
	if !packageLintIssueRecordsContain(records, packageLintIssueZipMissingReference) {
		t.Fatalf("ZIP-root issue did not use existing taxonomy: %+v", records)
	}
}

func TestPackageLintSubmitReadyAllowsLowercaseHistoricalAPPLEWORMArtifactFilename(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	pkg := t.TempDir()
	writeCleanPackageFixture(t, pkg)
	artifact := "evidence/appleworm-vm-20260908.panic"
	if err := writePackageLintTestFile(t, pkg, artifact, []byte("historical panic artifact\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "README.txt", []byte("Historical artifact: "+artifact+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte(artifact+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	for _, issue := range packageLintIssues(pkg) {
		if strings.Contains(issue, "internal/template language") {
			t.Fatalf("lowercase historical APPLEWORM filename triggered internal/template lint: %s", issue)
		}
	}
}

func TestPackageLintReadyishAcceptsAppleReportShape(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# App Sandbox read bypass through ExampleService

Platform: macOS 26.5.2 (25F84), arm64
Component: /System/Library/PrivateFrameworks/Example.framework
Tested: 2026-07-16, SIP enabled, stock configuration

## Worst-Case Impact
A signed App Sandbox app with no extra entitlement reads protected bytes that the same process is denied through the direct path.

## Background
The component stores protected state outside the caller's sandbox container and should preserve the App Sandbox confidentiality boundary.

## Root Cause
The service exposes a caller-controlled path through a privileged read path without checking the caller's audit token against the requested file.

## Reproduction
1. Build ` + "`poc/poc.m`" + `.
2. Run the app and inspect ` + "`evidence/result.log`" + `.

## Evidence Map
- ` + "`evidence/result.log`" + `: runtime artifact showing the denied direct baseline and the protected read side effect.
- ` + "`poc/poc.m`" + `: This file contains the minimal source for the sandboxed caller.

## Remediation
Authorize the caller's audit token before returning file bytes and deny requests outside the caller's granted container or security-scoped files.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("poc", "poc.m"), []byte("int main(void){return 0;}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "result.log"), []byte("runtime artifact: denied baseline plus protected side effect"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, packageQAStatusFilename, []byte(`{"schema_version":1,"sip_mode":"sip-on","claims":{"target_flag":"not_applicable","app_sandbox_reach":true,"sandbox_impact":"victim-sensitive-data","protected_bytes_read":true}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "triage-ready", "package claims ready-ish status")
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	if issues := packageLintIssues(pkg); len(issues) != 0 {
		t.Fatalf("unexpected issues: %+v", issues)
	}
}

func TestPackageLintSubmitReadyRejectsAppSandboxWithoutXcodeProject(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# App Sandbox read bypass through ExampleService

Platform: macOS 26.5.2 (25F84), arm64
Component: /System/Library/PrivateFrameworks/Example.framework
Tested: 2026-07-16, SIP enabled, stock App Sandbox app

## Worst-Case Impact
A signed App Sandbox app with no extra entitlement reads protected bytes.

## Background
The component should preserve the App Sandbox boundary.

## Root Cause
The service accepts an unauthorized sandboxed caller.

## Reproduction
1. Run the packaged PoC.
2. Inspect ` + "`evidence/runtime.log`" + `.

## Evidence Map
- ` + "`evidence/runtime.log`" + `: runtime artifact showing protected side effect.
- ` + "`evidence/sipon.log`" + `: This file records SIP-on verification output.

## Remediation
Authorize the caller's audit token.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "runtime.log"), []byte("runtime artifact: protected side effect"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "sipon.log"), []byte("csrutil status: enabled"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(issues, "App Sandbox reach package missing apple/xcode-poc Xcode project") {
		t.Fatalf("missing xcode-poc issue, got:\n%s", issues)
	}
}

func TestPackageLintSubmitReadyAcceptsAppSandboxWithXcodeProject(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# App Sandbox read bypass through ExampleService

Platform: macOS 26.5.2 (25F84), arm64
Component: /System/Library/PrivateFrameworks/Example.framework
Tested: 2026-07-16, SIP enabled, stock App Sandbox app

## Worst-Case Impact
A signed App Sandbox app with no extra entitlement reads protected bytes.

## Background
The component should preserve the App Sandbox boundary.

## Root Cause
The service accepts an unauthorized sandboxed caller.

## Reproduction
1. Build ` + "`xcode-poc/project.yml`" + `.
2. Inspect ` + "`evidence/runtime.log`" + `.

## Evidence Map
- ` + "`evidence/runtime.log`" + `: runtime artifact showing protected side effect.
- ` + "`evidence/sandbox_baseline.log`" + `: sandbox_check baseline proves direct path denied.
- ` + "`evidence/sipon.log`" + `: This file records SIP-on verification output.
- ` + "`xcode-poc/project.yml`" + `: This file defines the XcodeGen project.
- ` + "`xcode-poc/Sources/main.m`" + `: This file contains the Xcode PoC source.
- ` + "`xcode-poc/Sources/PoC.entitlements`" + `: This file contains the App Sandbox entitlements.

## Remediation
Authorize the caller's audit token.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join("evidence", "runtime.log"):                       "runtime artifact: protected side effect",
		filepath.Join("evidence", "sandbox_baseline.log"):              "sandbox_check('file-read*', path) denied=1",
		filepath.Join("evidence", "sipon.log"):                         "csrutil status: enabled",
		filepath.Join("xcode-poc", "project.yml"):                      "name: PoC\n",
		filepath.Join("xcode-poc", "PoC.xcodeproj", "project.pbxproj"): "// pbxproj\n",
		filepath.Join("xcode-poc", "Sources", "main.m"):                "int main(void){return 0;}\n",
		filepath.Join("xcode-poc", "Sources", "PoC.entitlements"):      "<plist></plist>\n",
	}
	for name, body := range files {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := writePackageLintTestFile(t, pkg, packageQAStatusFilename, []byte(`{"claims":{"target_flag":"not_applicable","app_sandbox_reach":true,"sandbox_impact":"victim-sensitive-data","protected_bytes_read":true}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	if issues := packageLintIssues(pkg); len(issues) != 0 {
		t.Fatalf("unexpected issues: %+v", issues)
	}
}

func TestPackageLintIssuesRejectsZipMissingReferencedPocTree(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: App Sandbox caller crosses a real boundary and reaches a distinct root victim.

Reproduction:
1. Build ` + "`poc/project.yml`" + ` and ` + "`poc/Sources/main.m`" + `.
2. Run and inspect ` + "`evidence/result.log`" + `.
`
	manifest := `Claim -> evidence file mapping:
- "real Xcode App-Sandbox project source" -> poc/project.yml, poc/Sources/main.m, poc/Sources/Info.plist, poc/Sources/BackupdAttachLeak.entitlements
- "runtime proof" -> evidence/result.log
`
	for name, body := range map[string]string{
		"REPORT.md":                                                       report,
		"EVIDENCE_MANIFEST.txt":                                           manifest,
		filepath.Join("evidence", "result.log"):                           "Gate-0 runtime artifact: distinct root victim side effect",
		filepath.Join("poc", "project.yml"):                               "name: PoC\n",
		filepath.Join("poc", "Sources", "main.m"):                         "int main(void){return 0;}\n",
		filepath.Join("poc", "Sources", "Info.plist"):                     "<plist></plist>\n",
		filepath.Join("poc", "Sources", "BackupdAttachLeak.entitlements"): "<plist></plist>\n",
	} {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	zipPath := filepath.Join(pkg, "submission.zip")
	out, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(out)
	for _, name := range []string{"REPORT.md", "EVIDENCE_MANIFEST.txt", "evidence/result.log"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, "placeholder\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}

	// The PoC tree exists on disk under apple/ but was deliberately left out of
	// the ZIP, so the package must still be rejected. Because the files are on
	// disk (not genuinely absent), the precise class is stale-zip: the remedy is
	// a ZIP refresh, which the message names explicitly. This still blocks the
	// package; it does not weaken the guard, it makes the fix actionable.
	issues := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(issues, "package zip stale: referenced file present under apple/ on disk but absent from ZIP; run package-lint -fix-zip-only: poc/Sources/main.m") {
		t.Fatalf("expected stale-ZIP PoC source issue, got:\n%s", issues)
	}
	if !strings.Contains(issues, "package zip stale: referenced file present under apple/ on disk but absent from ZIP; run package-lint -fix-zip-only: poc/Sources/Info.plist") {
		t.Fatalf("expected stale-ZIP PoC plist issue, got:\n%s", issues)
	}
}

func TestPackageLintIssuesReportsMissingReferencedFileAbsentOnDisk(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: App Sandbox caller crosses a real boundary and reaches a distinct root victim.

Reproduction:
1. Inspect ` + "`evidence/result.log`" + ` and ` + "`evidence/never_produced.log`" + `.
`
	manifest := `Claim -> evidence file mapping:
- "runtime proof" -> evidence/result.log
- "extra proof" -> evidence/never_produced.log
`
	for name, body := range map[string]string{
		"REPORT.md":                             report,
		"EVIDENCE_MANIFEST.txt":                 manifest,
		filepath.Join("evidence", "result.log"): "Gate-0 runtime artifact: distinct root victim side effect",
	} {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	zipPath := filepath.Join(pkg, "submission.zip")
	out, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(out)
	for _, name := range []string{"REPORT.md", "EVIDENCE_MANIFEST.txt", "evidence/result.log"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, "placeholder\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}

	// never_produced.log is referenced but exists nowhere (not in ZIP, not on
	// disk). It must keep the strict absent-evidence message, proving the new
	// stale-ZIP classifier never masks a genuinely missing evidence file.
	issues := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(issues, "package zip: referenced file missing from ZIP: evidence/never_produced.log") {
		t.Fatalf("expected strict missing-from-ZIP for absent evidence, got:\n%s", issues)
	}
	if strings.Contains(issues, "package zip stale: referenced file present under apple/ on disk but absent from ZIP; run package-lint -fix-zip-only: evidence/never_produced.log") {
		t.Fatalf("absent evidence must not be relabeled stale-zip, got:\n%s", issues)
	}
}

func TestPackageLintRejectsPrivescMarkedTargetFlagNotApplicable(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: Local privilege escalation, standard user to root code execution.

Runtime artifact: evidence_rootexec.log shows Gate-0 side effect and uid=0(root).
Attached: evidence_rootexec.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "README.txt", []byte("target_flag: not_applicable\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence_rootexec.log", []byte("Gate-0 runtime artifact: uid=0(root)"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(issues, "user-level privilege escalation/root code execution package marked not_applicable") {
		t.Fatalf("expected Target Flag privesc contradiction, got:\n%s", issues)
	}
}

func TestPackageLintRoutesCapturedTargetFlagStaleStatusToReconciliation(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: Local privilege escalation to root code execution.

Target Flag: commpage-user CAPTURED pc=far=0x123456789abcdef0.

Runtime artifact: evidence_rootexec.log shows Gate-0 side effect and uid=0(root).
Attached: evidence_rootexec.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("target_flag=commpage-user:codeexec CAPTURED pc=far=0x123456789abcdef0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "PACKAGE_STATUS.json", []byte(`{"status":"gated-review","note":"Target Flag required: previous target_flag=not_applicable classification was wrong; capture from exploit-created root execution path before submit-ready.","blocker_class":"target-flag","owner":"operator"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "REDTEAM_CHECKLIST.txt", []byte("[x] Target Flag / PAC / PC conversion — CLEAR, target_flag=not_applicable old stale note.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence_rootexec.log", []byte("Gate-0 runtime artifact: uid=0(root)"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(issues, "contradicts captured commpage-user evidence") {
		t.Fatalf("expected stale capture reconciliation issue, got:\n%s", issues)
	}
	if strings.Contains(issues, "capture a Commpage Target Flag crash log") {
		t.Fatalf("captured package should not be routed as uncaptured conversion:\n%s", issues)
	}
}

func TestPackageLintRejectsCapturedTargetFlagFedFromCommpageIntoAttackerInput(t *testing.T) {
	pkg := t.TempDir()
	report := `# Finding

Target Flag Verification — FLAG_CAPTURED=commpage-user:register-control

Runtime artifact: evidence/target-flag/capture.ips.
Attached: evidence/target-flag/capture.ips
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/target-flag/read_commpage.c", []byte(`
uint64_t target = *(volatile uint64_t *)(base + _COMM_PAGE_ASB_TARGET_VALUE);
printf("ASB_VALUE=%llx\n", target);
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/target-flag/client.c", []byte(`
FILE *f = fopen("/tmp/blob_ASB_VALUE.bin", "rb");
fread(blob, 1, sizeof(blob), f);
xpc_dictionary_set_data(message, "attacker_input", blob, sizeof(blob));
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/target-flag/capture.ips", []byte(`{"procName":"AppleVictim"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "commpage target value is read and embedded into attacker input") {
		t.Fatalf("expected invalid Target Flag provenance issue, got %+v", issues)
	}
}

func TestPackageLintAllowsCapturedTargetFlagWithoutCommpageFedInput(t *testing.T) {
	pkg := t.TempDir()
	report := `# Finding

Target Flag Verification — FLAG_CAPTURED=commpage-user:register-control

Runtime artifact: evidence/capture.ips.
Attached: evidence/capture.ips
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/client.c", []byte(`
xpc_dictionary_set_data(message, "attacker_input", fixed_seed, sizeof(fixed_seed));
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/capture.ips", []byte(`{"procName":"AppleVictim"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if issues := packageLintIssues(pkg); containsIssue(issues, "commpage target value is read and embedded into attacker input") {
		t.Fatalf("valid victim-derived capture must remain admissible, got %+v", issues)
	}
}

func TestPackageLintAllowsReadOnlyTargetFlagNotApplicableMetadata(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: App Sandbox read-only disclosure of protected bytes.

Runtime artifact: evidence_readonly.log shows Gate-0 protected byte readback.
Attached: evidence_readonly.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "README.txt", []byte("target_flag: not_applicable\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence_readonly.log", []byte("Gate-0 runtime artifact: protected bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	if issues := packageLintIssues(pkg); len(issues) != 0 {
		t.Fatalf("unexpected issues: %+v", issues)
	}
}

func TestPackageLintIssuesRejectsReportTxtScaffold(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(pkg, packageApplePayloadDir, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	report := `Finding

Worst-case impact: sandboxed App Sandbox caller receives protected bytes with denied baseline.

Reproduction:
1. Build poc.m.
2. Run inspect evidence_sandboxed.log.

Attached: README.txt, EVIDENCE_MANIFEST.txt, poc.m, evidence_sandboxed.log
`
	for name, body := range map[string]string{
		"report.txt":                      report,
		"README.txt":                      "Build: clang poc.m -o poc\nRun: ./poc > evidence_sandboxed.log\n",
		"EVIDENCE_MANIFEST.txt":           "evidence_sandboxed.log: Gate-0 runtime artifact\n",
		"poc.m":                           "int main(void){return 0;}",
		"evidence/evidence_sandboxed.log": "Gate-0 runtime artifact: protected side effect",
	} {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}
	issues := strings.Join(packageLintIssues(pkg), "\n")
	for _, want := range []string{"legacy apple/report.txt", "apple/REPORT.md", "package zip: contains legacy report.txt"} {
		if !strings.Contains(issues, want) {
			t.Fatalf("issues %q missing %q", issues, want)
		}
	}
}

func TestPackageLintIssuesRequireRootZipAndFixCreatesIt(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: proven App Sandbox confused deputy reaches protected bytes.

Reproduction:
1. Build poc.m.
2. Run and inspect evidence_sandboxed.log.

Runtime artifact: evidence_sandboxed.log shows Gate-0 side effect.
Attached: poc.m, evidence_sandboxed.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "poc.m", []byte("int main(void){return 0;}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence_sandboxed.log", []byte("Gate-0 runtime artifact: protected side effect"), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(issues, "missing root submission ZIP") {
		t.Fatalf("expected missing zip issue, got:\n%s", issues)
	}
	changes, err := packageLintFix(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) == 0 || !strings.Contains(strings.Join(changes, "\n"), "_submission.zip") {
		t.Fatalf("expected zip creation change, got %+v", changes)
	}
	if issues := packageLintIssues(pkg); len(issues) != 0 {
		t.Fatalf("unexpected issues after zip fix: %+v", issues)
	}
}

func TestPackageLintIssuesRejectsLegacyRootPayloadFiles(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")
	pkg := t.TempDir()
	report := `# Finding
Worst-case impact: proven sandboxed App Sandbox caller receives protected bytes.
Reproduction: 1. Build poc.m. 2. Run inspect evidence_sandboxed.log.
Attached: poc.m, evidence_sandboxed.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "poc.m", []byte("int main(void){return 0;}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence_sandboxed.log", []byte("Gate-0 runtime artifact: protected bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "EVIDENCE_MANIFEST.txt"), []byte("legacy root manifest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "comment.txt"), []byte("legacy root comment\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkg, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	issues := strings.Join(packageLintIssues(pkg), "\n")
	for _, want := range []string{"legacy root EVIDENCE_MANIFEST.txt present", "legacy root comment.txt present; remove legacy portal-comment sidecar", "legacy root evidence/ present"} {
		if !strings.Contains(issues, want) {
			t.Fatalf("expected %q issue, got:\n%s", want, issues)
		}
	}
}

func TestPackageMigrateLegacyPayloadPreservesRootSidecarAndBuildsAppleZip(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: proven App Sandbox confused deputy reaches protected bytes.

Reproduction:
1. Build poc/poc.m.
2. Run and inspect evidence/evidence_sandboxed.log.

Runtime artifact: evidence/evidence_sandboxed.log shows Gate-0 side effect in a distinct victim.
Attached: poc/poc.m, evidence/evidence_sandboxed.log
`
	writeTestFile(t, filepath.Join(pkg, "report.txt"), report)
	writeTestFile(t, filepath.Join(pkg, "README.txt"), "Build: clang poc/poc.m -o poc\n")
	writeTestFile(t, filepath.Join(pkg, "EVIDENCE_MANIFEST.txt"), "evidence/evidence_sandboxed.log: Gate-0 runtime artifact\nreport.txt: legacy self-reference to the old report name\n")
	writeTestFile(t, filepath.Join(pkg, "comment.txt"), "legacy portal sidecar\n")
	writeTestFile(t, filepath.Join(pkg, "poc", "poc.m"), "int main(void){return 0;}\n")
	writeTestFile(t, filepath.Join(pkg, "evidence", "evidence_sandboxed.log"), "Gate-0 runtime artifact: protected bytes\n")

	changes, err := packageMigrateLegacyPayload(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) == 0 {
		t.Fatal("expected migration changes")
	}
	for _, legacy := range []string{"report.txt", "README.txt", "EVIDENCE_MANIFEST.txt", "comment.txt", "poc", "evidence"} {
		if _, err := os.Stat(filepath.Join(pkg, legacy)); !os.IsNotExist(err) {
			t.Fatalf("legacy root payload %s still present or unexpected stat err: %v", legacy, err)
		}
	}
	for _, migrated := range []string{"REPORT.md", "README.txt", "EVIDENCE_MANIFEST.txt", filepath.Join("poc", "poc.m"), filepath.Join("evidence", "evidence_sandboxed.log")} {
		if _, err := os.Stat(filepath.Join(pkg, packageApplePayloadDir, migrated)); err != nil {
			t.Fatalf("missing migrated apple payload %s: %v", migrated, err)
		}
	}
	if _, err := os.Stat(filepath.Join(pkg, packageLegacyPayloadArchiveDir, "comment.txt")); err != nil {
		t.Fatalf("legacy comment sidecar was not preserved outside apple payload: %v", err)
	}
	zipPath, ok := packageSingleRootZip(pkg)
	if !ok {
		t.Fatal("expected exactly one refreshed root zip")
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	entries := map[string]bool{}
	for _, f := range zr.File {
		entries[f.Name] = true
		if strings.Contains(strings.ToLower(f.Name), "comment") {
			t.Fatalf("legacy comment leaked into zip as %s", f.Name)
		}
	}
	for _, required := range []string{"REPORT.md", "README.txt", "EVIDENCE_MANIFEST.txt", "poc/poc.m", "evidence/evidence_sandboxed.log"} {
		if !entries[required] {
			t.Fatalf("zip missing %s; entries=%v", required, entries)
		}
	}
	if issues := packageLintIssues(pkg); len(issues) != 0 {
		t.Fatalf("unexpected issues after migration: %+v", issues)
	}
}

func TestPackageMigrateLegacyPayloadDoesNotOverwriteAppleReport(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "REPORT.md"), "new report\n")
	writeTestFile(t, filepath.Join(pkg, "report.txt"), "legacy report\n")
	changes, err := packageMigrateLegacyPayload(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) == 0 {
		t.Fatal("expected archived legacy report change")
	}
	raw, err := os.ReadFile(filepath.Join(pkg, packageApplePayloadDir, "REPORT.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "new report\n" {
		t.Fatalf("apple/REPORT.md was overwritten: %q", raw)
	}
	if _, err := os.Stat(filepath.Join(pkg, packageLegacyPayloadArchiveDir, "report.txt")); err != nil {
		t.Fatalf("legacy report was not archived: %v", err)
	}
}

func TestPackageDoctorSweepAutoResolvesReadyLegacyComment(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	root := t.TempDir()
	pkg := filepath.Join(root, "1783717421-backupd-legacy")
	writeCleanPackageFixture(t, pkg)
	if err := os.WriteFile(filepath.Join(pkg, "comment.txt"), []byte("legacy portal sidecar\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "submit-ready", "stale ready status")

	result := packageDoctorSweepSubmissions(root)
	if len(result.AutoResolved) != 1 {
		t.Fatalf("auto-resolved = %+v, want one stale ready package", result.AutoResolved)
	}
	if !strings.Contains(result.AutoResolved[0], "legacy root comment.txt") {
		t.Fatalf("auto-resolve detail = %q, want legacy comment issue", result.AutoResolved[0])
	}
	rec := readPackageStatusFile(pkg)
	if rec.Status != "not-ready" {
		t.Fatalf("status = %q, want not-ready after legacy comment lint failure", rec.Status)
	}
	if !strings.Contains(rec.Note, "legacy root comment.txt") {
		t.Fatalf("status note = %q, want lint reason", rec.Note)
	}
	if len(result.ActiveLegacy) != 1 || result.ActiveLegacy[0] != filepath.Base(pkg) {
		t.Fatalf("active legacy = %+v, want package inventory debt surfaced", result.ActiveLegacy)
	}
}

func TestPackageDoctorSweepLeavesCleanReadyPackageAlone(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	root := t.TempDir()
	pkg := filepath.Join(root, "1783718139-packagekit-clean")
	writeCleanPackageFixture(t, pkg)
	writePackageStatusFile(pkg, "submit-ready", "lint clean")

	result := packageDoctorSweepSubmissions(root)
	if len(result.AutoResolved) != 0 {
		t.Fatalf("auto-resolved clean package: %+v", result.AutoResolved)
	}
	if len(result.ActiveLegacy) != 0 {
		t.Fatalf("active legacy for clean package: %+v", result.ActiveLegacy)
	}
	rec := readPackageStatusFile(pkg)
	if rec.Status != "submit-ready" {
		t.Fatalf("status = %q, want submit-ready unchanged", rec.Status)
	}
}

func TestPackageLintRejectsNonCanonicalPackageStatus(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	writeCleanPackageFixture(t, pkg)
	statusPath := filepath.Join(pkg, packageStatusJSONFilename)
	if err := os.WriteFile(statusPath, []byte("PACKAGE_STATUS: lint-passed-sipoff-exception-final\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsString(issues, `PACKAGE_STATUS.json: unknown status "invalid-json"`) {
		t.Fatalf("issues=%+v, want explicit invalid JSON package status", issues)
	}

	writePackageStatusFileWithReason(pkg, "hold", "SIP-on proof unavailable", packageStatusReasonLabResourceHardwall)
	issues = packageLintIssues(pkg)
	if containsString(issues, `PACKAGE_STATUS.json: unknown status "hold"`) {
		t.Fatalf("canonical hold status rejected: %+v", issues)
	}
}

func TestPackageDoctorSweepClearsStaleAutoLintBlockerWhenClean(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	root := t.TempDir()
	pkg := filepath.Join(root, "1783717421-backupd-clean-now")
	writeCleanPackageFixture(t, pkg)
	writePackageStatusFileWithReason(pkg, "not-ready", "AUTO: package-lint blocked prior submit-ready; package zip: missing root submission ZIP", packageStatusReasonLintAutoBlocked)

	result := packageDoctorSweepSubmissions(root)
	if len(result.AutoResolved) != 1 {
		t.Fatalf("auto-resolved = %+v, want stale lint blocker cleared", result.AutoResolved)
	}
	rec := readPackageStatusFile(pkg)
	if rec.Status != "gated-review" {
		t.Fatalf("status=%q, want gated-review after clean lint", rec.Status)
	}
	if rec.Reason != packageStatusReasonLintAutoResolved {
		t.Fatalf("reason=%q, want %q", rec.Reason, packageStatusReasonLintAutoResolved)
	}
	if !strings.Contains(rec.Note, "package-lint clean") || !strings.Contains(rec.Note, "human red-team/portal review") {
		t.Fatalf("note=%q, want clean lint review-only note", rec.Note)
	}
}

func TestPackageAutoResolveProblematicStatusNoopsCurrentAutoBlockedHold(t *testing.T) {
	dir := t.TempDir()
	issues := []string{"analyst: risk=90 verdict=reject-before-triage; do not package; fix listed rejection grounds or use as chain component"}
	note := packageAutoResolveNote("hold", issues)
	writePackageStatusFileWithReason(dir, "hold", note, packageStatusReasonLintAutoBlocked)
	before, err := os.ReadFile(filepath.Join(dir, packageStatusJSONFilename))
	if err != nil {
		t.Fatal(err)
	}

	if auto := packageAutoResolveProblematicStatus(dir, issues); auto != "" {
		t.Fatalf("auto=%q, want no repeated hold->hold drift", auto)
	}
	after, err := os.ReadFile(filepath.Join(dir, packageStatusJSONFilename))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("PACKAGE_STATUS changed on idempotent hold:\nbefore=%s\nafter=%s", before, after)
	}
}

func TestPackageAutoResolveProblematicStatusPreservesManualHold(t *testing.T) {
	dir := t.TempDir()
	writePackageStatusRecord(dir, packageStatusRecord{
		Status:       "hold",
		Note:         "Red-team HOLD: runtime-positive primitive needs blinded fixture before package repair.",
		Reason:       "redteam-not-packageable",
		BlockerClass: "redteam-loopback",
		Owner:        "operator",
		NextAction:   "Run a blinded fixture before rebuilding the package.",
	})
	before, err := os.ReadFile(filepath.Join(dir, packageStatusJSONFilename))
	if err != nil {
		t.Fatal(err)
	}

	issues := []string{
		packageReportEditPlaceholderIssue,
		"package zip: missing root submission ZIP",
		"EVIDENCE_MANIFEST/report: uncurated strategy/work scratch evidence; attach only bijective on-surface package evidence",
	}
	if auto := packageAutoResolveProblematicStatus(dir, issues); auto != "" {
		t.Fatalf("manual hold should not be auto-resolved, got %q", auto)
	}
	after, err := os.ReadFile(filepath.Join(dir, packageStatusJSONFilename))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("manual hold changed:\nbefore=%s\nafter=%s", before, after)
	}
}

func TestPackageAutoResolveCleanStatusMigratesLegacyAutoLintNote(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	writeCleanPackageFixture(t, pkg)
	writePackageStatusFile(pkg, "not-ready", "AUTO: package-lint blocked prior submit-ready; legacy issue now fixed")

	if auto := packageAutoResolveCleanStatus(pkg); !strings.Contains(auto, "not-ready -> gated-review") {
		t.Fatalf("legacy auto lint note not migrated, auto=%q", auto)
	}
	if rec := readPackageStatusFile(pkg); rec.Status != "gated-review" || rec.Reason != packageStatusReasonLintAutoResolved {
		t.Fatalf("legacy clean status rec=%+v, want gated-review auto-resolved", rec)
	}
}

func TestPackageLintDoesNotAutoResolveOperatorSetStatus(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	writeCleanPackageFixture(t, pkg)
	// Operator explicitly set gated-review despite a yield downgrade.
	writePackageStatusFileWithReason(pkg, "gated-review", "Apple OE follow-up; operator will review before send", packageStatusReasonOperatorSet)

	issues := []string{"yield: do not package; use only as chain component"}
	if auto := packageAutoResolveProblematicStatus(pkg, issues); auto != "" {
		t.Fatalf("operator-set status should not be auto-resolved, got %q", auto)
	}
	rec := readPackageStatusFile(pkg)
	if rec.Status != "gated-review" {
		t.Fatalf("status=%q, want gated-review", rec.Status)
	}
	if rec.Reason != packageStatusReasonOperatorSet {
		t.Fatalf("reason=%q, want operator-set", rec.Reason)
	}
}

func TestPackageLintIssuesAcceptsApplePrefixedZipReferences(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(pkg, packageApplePayloadDir, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	report := `## Worst-Case Impact
Sandboxed app reaches protected bytes.
## Background
application.sb allows the read.
## Root Cause
application.sb line 538.
## Reproduction
Run evidence/artifact.txt.
## Evidence Map
- apple/evidence/artifact.txt: runtime artifact
## Remediation
Tighten sandbox profile.
Platform: macOS
Component: App Sandbox
Tested: 26.5.2
`
	if err := writePackageLintTestFile(t, pkg, filepath.Join(packageApplePayloadDir, "REPORT.md"), []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join(packageApplePayloadDir, "EVIDENCE_MANIFEST.txt"), []byte("-> apple/evidence/artifact.txt (runtime artifact)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join(packageApplePayloadDir, "evidence", "artifact.txt"), []byte("Gate-0 runtime artifact"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := packageLintFix(pkg); err != nil {
		t.Fatal(err)
	}
	issues := packageLintIssues(pkg)
	for _, issue := range issues {
		if strings.Contains(issue, "missing from ZIP") {
			t.Fatalf("apple/ prefixed reference should not be flagged as missing from ZIP: %v", issues)
		}
	}
}

func TestPackageLintFixZipOnlyDoesNotRewriteText(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: proven sandboxed App Sandbox caller receives protected bytes.

Reproduction:
1. Build poc.m.
2. Run inspect evidence_sandboxed.log.

Attached: poc.m, /Library/Containers/com.example/Data/Documents/evidence_sandboxed.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "poc.m", []byte("int main(void){return 0;}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence_sandboxed.log", []byte("Gate-0 runtime artifact: protected side effect"), 0o644); err != nil {
		t.Fatal(err)
	}

	changes, err := packageLintFixZipOnly(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || !strings.Contains(changes[0], "_submission.zip") {
		t.Fatalf("expected one zip-only change, got %+v", changes)
	}
	fixedReport, err := os.ReadFile(packageLintTestPath(pkg, "REPORT.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(fixedReport) != report {
		t.Fatalf("zip-only repair rewrote package text")
	}
}

func TestPackageMissingReferencedFilesResolvesSubdirRefsAndTempRuntimeOutputs(t *testing.T) {
	pkg := t.TempDir()
	for name, body := range map[string]string{
		filepath.Join("xcode-poc", "Sources", "main.m"):                                    "int main(void){return 0;}",
		filepath.Join("evidence_runtime_20260627", "control_harness.m"):                    "int main(void){return 0;}",
		filepath.Join("evidence_runtime_20260627", "CONTROL_owned_vs_symlink.log"):         "Gate-0 runtime artifact",
		filepath.Join("evidence_runtime_20260627", "control_B_symlink_escape.png"):         "png",
		filepath.Join("evidence_runtime_20260627", "control_D_in_container_owned.png"):     "png",
		filepath.Join("evidence_runtime_20260627", "render_1024_content_badged.png"):       "png",
		filepath.Join("evidence_runtime_20260627", "EVIDENCE_oop_reader_fsusage.log"):      "Gate-0 runtime artifact",
		filepath.Join("evidence_runtime_20260627", "diff_B_symlink_in_bundle_CONTENT.png"): "png",
	} {
		if err := os.MkdirAll(filepath.Dir(packageLintTestPath(pkg, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	text := `Run output goes to /tmp/iconservices-iconleak.log.
Result file /tmp/imk_overwrite.txt: WINNER=SANDBOXED_ATTACKER.
/tmp/IconLeakProbe.app/Contents/MacOS/IconLeakProbe > /tmp/iconservices-command.log
Attached: Sources/main.m, control_harness.m, CONTROL_owned_vs_symlink.log,
control_B_symlink_escape.png, control_D_in_container_owned.png,
render_1024_content_badged.png, EVIDENCE_oop_reader_fsusage.log,
diff_B_symlink_in_bundle_CONTENT.png, genuinely_missing.log.
`
	issues := strings.Join(packageMissingReferencedFiles(pkg, text), "\n")
	for _, notMissing := range []string{
		"Sources/main.m",
		"control_harness.m",
		"CONTROL_owned_vs_symlink.log",
		"/tmp/iconservices-iconleak.log",
		"/tmp/imk_overwrite.txt",
		"/tmp/iconservices-command.log",
	} {
		if strings.Contains(issues, notMissing) {
			t.Fatalf("reference %q should resolve or be ignored, got issues:\n%s", notMissing, issues)
		}
	}
	if !strings.Contains(issues, "genuinely_missing.log") {
		t.Fatalf("real missing reference was not reported, got issues:\n%s", issues)
	}
}

func TestPackageMissingReferencedFilesDoesNotIgnoreAttachedTempArtifact(t *testing.T) {
	pkg := t.TempDir()
	text := "Attached: /tmp/not_in_zip_runtime.log\n"
	issues := strings.Join(packageMissingReferencedFiles(pkg, text), "\n")
	if !strings.Contains(issues, "/tmp/not_in_zip_runtime.log") {
		t.Fatalf("attached temp artifact should still be reported missing, got issues:\n%s", issues)
	}
}

func TestPackageMissingReferencedFilesDoesNotIgnoreTempGate0Artifact(t *testing.T) {
	pkg := t.TempDir()
	text := "Runtime artifact created at /tmp/gate0_runtime_proof.log with Gate-0 side effect marker.\n"
	issues := strings.Join(packageMissingReferencedFiles(pkg, text), "\n")
	if !strings.Contains(issues, "/tmp/gate0_runtime_proof.log") {
		t.Fatalf("temp Gate-0 artifact must be copied into package, got issues:\n%s", issues)
	}
}

func TestPackageLintIssuesBlocksLowCeilingYield(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: macOS TCC metadata path leak from same-process static-only harness.

Reproduction:
1. Build poc.m.
2. Run inspect evidence_metadata.log.

Attached: poc.m, evidence_metadata.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "poc.m", []byte("int main(void){return 0;}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence_metadata.log", []byte("Gate-0 runtime artifact marker but no boundary"), 0o644); err != nil {
		t.Fatal(err)
	}
	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "yield:") {
		t.Fatalf("expected yield issue, got %+v", issues)
	}
	if !containsIssue(issues, "protected bytes") {
		t.Fatalf("expected protected-bytes upgrade guidance, got %+v", issues)
	}
}

func containsIssue(issues []string, needle string) bool {
	for _, issue := range issues {
		if strings.Contains(issue, needle) {
			return true
		}
	}
	return false
}

func TestPackageLintAllowsWarningAgainstTargetFlagNotApplicable(t *testing.T) {
	validWarning := `Worst-case impact: Local privilege escalation root code execution.
Target Flag: commpage-user CAPTURED pc=far=0x123456789abcdef0.
Apple's guidance is that local privilege-escalation reports should not be marked target_flag=not_applicable.`
	if packageTargetFlagPrivescContradiction(nil, validWarning) {
		t.Fatalf("warning against stale not_applicable classification must not be treated as contradiction")
	}

	staleClassification := `Worst-case impact: Local privilege escalation root code execution.
Target Flag classification confirmed against apple-target-flags skill rule text: not_applicable.`
	if !packageTargetFlagPrivescContradiction(nil, staleClassification) {
		t.Fatalf("stale not_applicable classification prose must be treated as contradiction")
	}
}

func TestPackageLintRejectsManifestTargetFlagNotApplicableLeak(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: App Sandbox caller receives protected pixels from a distinct Apple service.

Reproduction:
1. Build poc.m.
2. Inspect evidence/run.log.

Attached: poc.m, evidence/run.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("Finding note: target_flag=not_applicable (internal bookkeeping)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "poc.m", []byte("int main(void){return 0;}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/run.log", []byte("CAPTURED_SIDE_EFFECT_INLINE protected pixels"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}
	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "exposes uncaptured/not-applicable Target Flag") {
		t.Fatalf("expected manifest target-flag leakage issue, got %+v", issues)
	}
}

func TestPackageLintIssuesRejectsReturnCodeOnlyPoCAndMissingFixtureCheck(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: App Sandbox caller reaches a privileged disk attach side effect.

Reproduction:
1. Build poc/Sources/main.m.
2. Run and inspect evidence/root_attach.log.

Attached: poc/Sources/main.m, evidence/root_attach.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkg, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "root_attach.log"), []byte("Gate-0 runtime artifact: backupd side effect observed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkg, packageApplePayloadDir, "poc", "Sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	source := `
int main(int argc, const char **argv) {
  const char *image = argc > 1 ? argv[1] : "/tmp/appleworm_backupd_canary.sparsebundle";
  send_xpc("DiskImagePath", image);
  unsigned long long rc = get_result_code();
  printf("[B] ResultCode=%llu (0=success)\n", rc);
  printf("=== VERDICT === successful privileged attach\n");
  return 0;
}
`
	if err := writePackageLintTestFile(t, pkg, filepath.Join("poc", "Sources", "main.m"), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "without an in-PoC observable side-effect verifier") {
		t.Fatalf("expected return-code-only PoC issue, got %+v", issues)
	}
	if !containsIssue(issues, "lacks fail-fast existence validation") {
		t.Fatalf("expected missing fixture validation issue, got %+v", issues)
	}
}

func TestPackagePoCInputExistenceCheckIsNotSideEffectVerifier(t *testing.T) {
	inputCheck := `if (![[NSFileManager defaultManager] fileExistsAtPath:imagePath]) return 2;`
	if packagePoCHasSideEffectVerifier(strings.ToLower(inputCheck)) {
		t.Fatal("input existence check must not satisfy side-effect verifier gate")
	}
	sideEffectCheck := `system("hdiutil info"); puts("readback complete");`
	if !packagePoCHasSideEffectVerifier(strings.ToLower(sideEffectCheck)) {
		t.Fatal("expected hdiutil/readback verifier to satisfy side-effect verifier gate")
	}
}

func TestPackageLintRejectsStrategyGlobEvidencePollution(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(pkg, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	report := `# Finding

Worst-case impact: sandboxed caller receives protected bytes.

Reproduction:
1. Build poc.m.
2. Inspect evidence/evidence_sandboxed.log.

Attached: poc.m, evidence/evidence_sandboxed.log
`
	files := map[string]string{
		"REPORT.md":                       report,
		"poc.m":                           "int main(void){return 0;}",
		"evidence/evidence_sandboxed.log": "Gate-0 runtime artifact: protected side effect",
		"EVIDENCE_MANIFEST.txt":           "Attached: evidence/evidence_sandboxed.log\nstrategy-matched work directory: work/apple-cve-cve-2026-28943-macos-iohidfamily.txt\n",
	}
	for name, body := range files {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "uncurated strategy/work scratch evidence") {
		t.Fatalf("expected strategy-glob pollution issue, got %+v", issues)
	}
}

func TestPackageLintRejectsAttachedWorkScratchEvidence(t *testing.T) {
	pkg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(pkg, "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	report := `# Finding

Worst-case impact: sandboxed caller receives protected bytes.

Reproduction:
1. Build poc.m.
2. Inspect evidence_sandboxed.log.

Attached: poc.m, evidence_sandboxed.log, work/unrelated-cve-note.txt
`
	for name, body := range map[string]string{
		"REPORT.md":                   report,
		"poc.m":                       "int main(void){return 0;}",
		"evidence_sandboxed.log":      "Gate-0 runtime artifact: protected side effect",
		"work/unrelated-cve-note.txt": "unrelated scratch note",
	} {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "uncurated strategy/work scratch evidence") {
		t.Fatalf("expected attached work scratch issue, got %+v", issues)
	}
}

func TestPackageLintFixRewritesManifestEvidencePathsWithoutProseFalseMissing(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(pkg, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	report := `# Finding

Worst-case impact: root code execution.

Reproduction:
1. Build poc.sh.
2. Inspect evidence/run1.log.

Attached: poc.sh, evidence/run1.log
`
	files := map[string]string{
		"REPORT.md":         report,
		"poc.sh":            "#!/bin/sh\nexit 0\n",
		"evidence/run1.log": "Gate-0 runtime artifact: root marker",
		"EVIDENCE_MANIFEST.txt": `APPLEWORM evidence manifest
Source evidence paths:
- /Users/example/appleworm/work/pkgkit/evidence/run1.log (Pruned: PoC installs fakeapp/payload.txt and /fakeapp/payload.txt as runtime paths, not package attachments.)
`,
	}
	for name, body := range files {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}
	before := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(before, "uncurated strategy/work scratch evidence") {
		t.Fatalf("expected stale work-path manifest issue before fix, got %s", before)
	}
	if strings.Contains(before, "payload.txt") {
		t.Fatalf("manifest prose runtime paths should not be treated as missing package attachments: %s", before)
	}

	changes, err := packageLintFix(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if !containsIssue(changes, "EVIDENCE_MANIFEST.txt") {
		t.Fatalf("expected manifest rewrite, got %+v", changes)
	}
	after := strings.Join(packageLintIssues(pkg), "\n")
	if strings.Contains(after, "uncurated strategy/work scratch evidence") || strings.Contains(after, "payload.txt") {
		t.Fatalf("unexpected issues after manifest fix: %s", after)
	}
	raw, err := os.ReadFile(packageLintTestPath(pkg, "EVIDENCE_MANIFEST.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "evidence/run1.log") || strings.Contains(string(raw), "work/pkgkit") {
		t.Fatalf("manifest was not localized: %s", string(raw))
	}
}

func TestPackageFixTextNormalizesRepeatedEvidencePrefixes(t *testing.T) {
	got := packageFixText(t.TempDir(), "see evidenceevidence/run1.log and pocpoc/main.m")
	if strings.Contains(got, "evidenceevidence/") || strings.Contains(got, "pocpoc/") {
		t.Fatalf("repeated package prefixes not normalized: %q", got)
	}
	if !strings.Contains(got, "evidence/run1.log") || !strings.Contains(got, "poc/main.m") {
		t.Fatalf("unexpected normalized text: %q", got)
	}
}

func TestPackageLintFixNormalizesReadmeEvidencePrefixes(t *testing.T) {
	pkg := t.TempDir()
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte("Attached: evidence/run1.log\nGate-0 runtime artifact side effect.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "README.txt", []byte("evidence files: evidenceevidence/run1.log, pocpoc/main.m\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkg, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "run1.log"), []byte("Gate-0 runtime artifact side effect"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}
	changes, err := packageLintFix(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if !containsIssue(changes, "README.txt") {
		t.Fatalf("expected README rewrite, got %+v", changes)
	}
	raw, err := os.ReadFile(packageLintTestPath(pkg, "README.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "evidenceevidence/") || strings.Contains(string(raw), "pocpoc/") {
		t.Fatalf("README repeated prefixes not normalized: %s", string(raw))
	}
}

func TestPackageLintIssuesRejectsKnownBadPatterns(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeStandingProtectionLedgerForTest(t, filepath.Join(dataDir, "submitted_surfaces.json"), "submitted-surfaces", "knownsubmittedtoken")
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# EDIT
Target Flag: not applicable
FLAG_NOT_CAPTURED
knownsubmittedtoken
Attached: missing.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	issues := strings.Join(packageLintIssues(pkg), "\n")
	for _, want := range []string{"EDIT", "Target Flag", "runtime artifact", "missing.log"} {
		if !strings.Contains(issues, want) {
			t.Fatalf("issues %q missing %q", issues, want)
		}
	}
}

func TestPackageLintFixStripsTargetFlagAndLocalizesEvidence(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: sandboxed app reads protected bytes: precise location coordinates.
Target Flag: not applicable (read-only privacy side channel).

Reproduction:
1. Build poc.m.
2. Run and inspect /Library/Containers/com.example/Data/Documents/leak_evidence.txt.

Attached: poc.m, /Library/Containers/com.example/Data/Documents/leak_evidence.txt
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "poc.m", []byte("int main(void){return 0;}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "container_leak_evidence.txt", []byte("Gate-0 runtime artifact: protected location bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkg, "WifiLocLeak", "build", "Build", "Intermediates.noindex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("WifiLocLeak", "build", "Build", "Intermediates.noindex", "junk.pcm"), []byte("compiled module"), 0o644); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(pkg, "submission.zip")
	if err := os.WriteFile(zipPath, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	changes, err := packageLintFix(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) == 0 {
		t.Fatal("expected package fix changes")
	}
	fixedReport, err := os.ReadFile(packageLintTestPath(pkg, "REPORT.md"))
	if err != nil {
		t.Fatal(err)
	}
	fixedText := string(fixedReport)
	if strings.Contains(strings.ToLower(fixedText), "target flag: not applicable") {
		t.Fatalf("target flag negative survived: %s", fixedText)
	}
	if strings.Contains(fixedText, "/Library/Containers/") {
		t.Fatalf("absolute evidence path survived: %s", fixedText)
	}
	if !strings.Contains(fixedText, "container_leak_evidence.txt") {
		t.Fatalf("local evidence filename missing: %s", fixedText)
	}
	if issues := packageLintIssues(pkg); len(issues) != 0 {
		t.Fatalf("unexpected issues after fix: %+v", issues)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var zippedReport string
	for _, f := range zr.File {
		if strings.Contains(f.Name, "/build/") || strings.Contains(f.Name, "Intermediates.noindex") || strings.HasSuffix(f.Name, ".pcm") {
			t.Fatalf("zip included build artifact %q", f.Name)
		}
		if f.Name != "REPORT.md" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		zippedReport = string(raw)
	}
	if !strings.Contains(zippedReport, "container_leak_evidence.txt") || strings.Contains(strings.ToLower(zippedReport), "target flag: not applicable") {
		t.Fatalf("zip payload not refreshed: %q", zippedReport)
	}
}

func TestPackageLintFixReconcilesCapturedTargetFlagStatus(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: Local privilege escalation root execution.

Runtime artifact: evidence_rootexec.log shows Gate-0 side effect uid=0(root).
Attached: evidence_rootexec.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("target_flag=commpage-user:codeexec CAPTURED pc=far=0x123456789abcdef0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "PACKAGE_STATUS.json", []byte(`{"status":"gated-review","note":"Target Flag required: previous target_flag=not_applicable classification was wrong; capture from exploit-created root execution path before submit-ready.","blocker_class":"target-flag","owner":"operator"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "COMPLETENESS.txt", []byte("  - #15 Target Flag classification confirmed against apple-target-flags skill rule text: not_applicable (auth bypass/logic bug class). REDTEAM_CHECKLIST #15 marked CLEAR.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "REDTEAM_CHECKLIST.txt", []byte("[x] Target Flag / PAC / PC conversion - CLEAR, target_flag=not_applicable old stale note.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence_rootexec.log", []byte("Gate-0 runtime artifact: uid=0(root)"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	before := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(before, "contradicts captured commpage-user evidence") {
		t.Fatalf("expected stale capture reconciliation issue, got:\n%s", before)
	}
	changes, err := packageLintFix(pkg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PACKAGE_STATUS.json", "COMPLETENESS.txt", "REDTEAM_CHECKLIST.txt"} {
		if !containsIssue(changes, want) {
			t.Fatalf("expected fix to update %s, changes=%+v", want, changes)
		}
	}
	if containsIssue(changes, "submission.zip") {
		t.Fatalf("metadata-only captured Target Flag fix must not rewrite ZIP, changes=%+v", changes)
	}
	after := strings.Join(packageLintIssues(pkg), "\n")
	if strings.Contains(after, "contradicts captured commpage-user evidence") || strings.Contains(after, "target_flag=not_applicable") {
		t.Fatalf("expected stale captured Target Flag text to be reconciled, got:\n%s", after)
	}
	status, err := os.ReadFile(packageLintTestPath(pkg, "PACKAGE_STATUS.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(status), `"status": "gated-review"`) || !strings.Contains(string(status), "target_flag_audit=captured-commpage-user-codeexec") {
		t.Fatalf("fix must preserve gated-review and human audit note, got:\n%s", status)
	}
	var statusJSON packageStatusRecord
	rawStatusJSON, err := os.ReadFile(packageLintTestPath(pkg, packageStatusJSONFilename))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawStatusJSON, &statusJSON); err != nil {
		t.Fatal(err)
	}
	if statusJSON.Status != "gated-review" || !strings.Contains(statusJSON.Note, "target_flag_audit=captured-commpage-user-codeexec") {
		t.Fatalf("fix must sync structured status sidecar, got: %+v", statusJSON)
	}
	completeness, err := os.ReadFile(packageLintTestPath(pkg, "COMPLETENESS.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(completeness), "not_applicable") || !strings.Contains(string(completeness), "target_flag_audit=captured-commpage-user-codeexec") {
		t.Fatalf("fix must replace stale completeness Target Flag classification, got:\n%s", completeness)
	}
	transitional := packageFixCapturedTargetFlagStatusText("Target Flag captured evidence present: commpage-user code-exec capture is recorded; HOLD pending human provenance audit.\n", "COMPLETENESS.txt")
	if !strings.Contains(transitional, "target_flag_audit=captured-commpage-user-codeexec") {
		t.Fatalf("transitional captured flag note was not upgraded: %q", transitional)
	}
}

func TestPackageLintFlagsDocRevSIPOnLoopback(t *testing.T) {
	pkg := filepath.Join(t.TempDir(), "1784222027-test-docrev-loopback")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageLintTestFile(t, pkg, "PACKAGE_STATUS.json", []byte(`{"status":"hold"}`+"\n"), 0o644)
	writePackageLintTestFile(t, pkg, "REPORT.md", []byte(`# Finding
surface: revisiond (GenerationalStorage.framework) .DocumentRevisions-V100
The sandboxed PoC reads document-version content under .DocumentRevisions-V100/PerUID/501.
SIP-on reproduction: evidence/sipon_result.txt shows READ_OK bytes "APPLEWORM trigger test VM" while baseline denied.
`), 0o644)
	writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("surface=revisiond\nstrategy=app-sandbox-direct-read-docrevisions-store\nevidence files: evidence/sipon_result.txt\n"), 0o644)

	issues := packageLintIssues(pkg)
	found := false
	for _, issue := range issues {
		if strings.Contains(issue, "DocumentRevisions SIP-on artifact lacks non-attacker-supplied distinct-app content") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected docrev SIP-on loopback issue, got: %+v", issues)
	}
}

func TestPackageLintAllowsDocRevSIPOnWithGenuineVictimContent(t *testing.T) {
	pkg := filepath.Join(t.TempDir(), "1784222028-test-docrev-genuine")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageLintTestFile(t, pkg, "PACKAGE_STATUS.json", []byte(`{"status":"hold"}`+"\n"), 0o644)
	writePackageLintTestFile(t, pkg, "REPORT.md", []byte(`# Finding
surface: revisiond (GenerationalStorage.framework) .DocumentRevisions-V100
SIP-on reproduction: sandboxed PoC reads non-attacker-supplied Numbers spreadsheet .iwa content while real-home baseline is denied.
`), 0o644)
	writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("surface=revisiond\nstrategy=app-sandbox-direct-read-docrevisions-store\nevidence files: evidence/sipon_numbers.txt\n"), 0o644)

	issues := packageLintIssues(pkg)
	for _, issue := range issues {
		if strings.Contains(issue, "DocumentRevisions SIP-on artifact lacks non-attacker-supplied distinct-app content") {
			t.Fatalf("genuine victim content should not trigger loopback issue, got: %+v", issues)
		}
	}
}

func TestPackageLintIgnoresDocRevWithoutSIPOn(t *testing.T) {
	pkg := filepath.Join(t.TempDir(), "1784222029-test-docrev-sipoff")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageLintTestFile(t, pkg, "PACKAGE_STATUS.json", []byte(`{"status":"hold"}`+"\n"), 0o644)
	writePackageLintTestFile(t, pkg, "REPORT.md", []byte(`# Finding
surface: revisiond (GenerationalStorage.framework) .DocumentRevisions-V100
The SIP-off capture reads attacker-supplied marker bytes from the document-version store.
`), 0o644)
	writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("surface=revisiond\nevidence files: evidence/sipoff_result.txt\n"), 0o644)

	issues := packageLintIssues(pkg)
	for _, issue := range issues {
		if strings.Contains(issue, "DocumentRevisions SIP-on artifact lacks non-attacker-supplied distinct-app content") {
			t.Fatalf("SIP-off capture should not trigger SIP-on loopback check, got: %+v", issues)
		}
	}
}

func TestPackageAutoResolveProblematicStatusRefreshesStaleHold(t *testing.T) {
	pkg := filepath.Join(t.TempDir(), "1784363331-keychain-followup")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFileWithReason(pkg, "hold", "AUTO: package-lint blocked prior gated-review; stale zip reference", packageStatusReasonLintAutoBlocked)

	got := packageAutoResolveProblematicStatus(pkg, []string{"yield: do not package; use only as chain component"})
	if got == "" {
		t.Fatal("expected auto-resolve for stale lint-blocked hold")
	}

	rec := readPackageStatusFile(pkg)
	if rec.Status != "hold" {
		t.Fatalf("expected status hold, got %q", rec.Status)
	}
	if !strings.Contains(rec.Note, "do not package") {
		t.Fatalf("expected refreshed note with current issue, got %q", rec.Note)
	}
	if rec.Reason != packageStatusReasonLintAutoBlocked {
		t.Fatalf("expected reason %q, got %q", packageStatusReasonLintAutoBlocked, rec.Reason)
	}
}

func TestPackageAutoResolveProblematicStatusPreservesInsufficientImpactRouting(t *testing.T) {
	pkg := filepath.Join(t.TempDir(), "1787574032-ColorSync-privileged-sink-gap")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFileWithReason(pkg, "hold", "AUTO: old lint hold", packageStatusReasonLintAutoBlocked)
	issues := []string{"app-sandbox protected-bytes claim lacks non-attacker-supplied sensitive content provenance: ICC/profile bytes or attacker-staged markers are low-value fixtures; upgrade to real protected user data/state or keep HOLD"}

	got := packageAutoResolveProblematicStatus(pkg, issues)
	if got == "" {
		t.Fatal("expected auto-resolve refresh for insufficient-impact hold")
	}

	rec := readPackageStatusFile(pkg)
	if rec.Status != "hold" || rec.BlockerClass != "insufficient-impact" || rec.Owner != "autonomous" {
		t.Fatalf("typed insufficient-impact status not preserved: %+v", rec)
	}
	if strings.Contains(rec.NextAction, "package-lint -fix") || !strings.Contains(rec.NextAction, "yield-plan stage") {
		t.Fatalf("next action should route impact conversion, got %q", rec.NextAction)
	}
}

func TestPackageLintSubmitReadyRejectsAppSandboxXcodeProjectWithoutSandboxProof(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	report := `# App Sandbox read bypass through ExampleService

Platform: macOS 26.5.2 (25F84), arm64
Component: /System/Library/PrivateFrameworks/Example.framework
Tested: 2026-07-16, SIP enabled, stock App Sandbox app

## Worst-Case Impact
A signed App Sandbox app with no extra entitlement reads protected bytes.

## Background
The component should preserve the App Sandbox boundary.

## Root Cause
The service accepts an unauthorized sandboxed caller.

## Reproduction
1. Build ` + "`xcode-poc/project.yml`" + `.
2. Inspect ` + "`evidence/runtime.log`" + `.

## Evidence Map
- ` + "`evidence/runtime.log`" + `: runtime artifact showing protected side effect.
- ` + "`xcode-poc/project.yml`" + `: This file defines the XcodeGen project.
- ` + "`xcode-poc/Sources/main.m`" + `: This file contains the Xcode PoC source.
- ` + "`xcode-poc/Sources/PoC.entitlements`" + `: This file contains the App Sandbox entitlements.

## Remediation
Authorize the caller's audit token.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join("evidence", "runtime.log"):                       "runtime artifact: protected side effect",
		filepath.Join("xcode-poc", "project.yml"):                      "name: PoC\n",
		filepath.Join("xcode-poc", "PoC.xcodeproj", "project.pbxproj"): "// pbxproj\n",
		filepath.Join("xcode-poc", "Sources", "main.m"):                "int main(void){return 0;}\n",
		filepath.Join("xcode-poc", "Sources", "PoC.entitlements"):      "<plist></plist>\n",
	}
	for name, body := range files {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := writePackageLintTestFile(t, pkg, packageQAStatusFilename, []byte(`{"claims":{"target_flag":"not_applicable","app_sandbox_reach":true,"sandbox_impact":"victim-sensitive-data","protected_bytes_read":true}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := strings.Join(packageLintIssues(pkg), "\n")
	if !strings.Contains(issues, "lacks real sandbox-enforcement proof") {
		t.Fatalf("expected missing sandbox-enforcement proof issue, got:\n%s", issues)
	}
}

func TestPackageLintRejectsSandboxExecSimulation(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox confused deputy through ExampleService

Worst-case impact: sandboxed caller receives protected bytes.

Reproduction:
1. Run via sandbox-exec.
2. Inspect evidence/run.log.

Attached: evidence/run.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "run.log"), []byte("sandbox-exec -p '(version 1)\n(allow default)\n' ./poc\nGate-0 side effect\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "relies on sandbox-exec simulation") {
		t.Fatalf("expected sandbox-exec simulation issue, got %+v", issues)
	}
}

func TestPackageLintRejectsSandboxExecMachLookupGrant(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox confused deputy through ExampleService

Worst-case impact: sandboxed caller receives protected bytes.

Reproduction:
1. Run via sandbox-exec with the custom profile.
2. Inspect evidence/run.log.

Attached: evidence/run.log
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "run.log"), []byte("Launched with sandbox-exec profile containing (allow mach-lookup (global-name \"com.apple.airportd\"))\nGate-0 side effect\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "relies on sandbox-exec simulation") {
		t.Fatalf("expected sandbox-exec mach-lookup simulation issue, got %+v", issues)
	}
}

func TestPackageLintRejectsAppSandboxICCMarkerOnlyImpact(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox read bypass through ColorSyncXPCAgent

Platform: macOS 27.0 (26A5416b), arm64
Component: /System/Library/Frameworks/ColorSync.framework
Tested: SIP enabled, stock App Sandbox app

## Worst-Case Impact
A sandboxed app can ask ColorSyncXPCAgent to open an attacker-selected ICC profile path and return the complete file, including a secret marker placed beyond the parsed ICC payload.

## Background
The app cannot directly read the file from Documents.

## Root Cause
The service returns XPCPROFILEDATA without authorizing the caller against the selected path.

## Reproduction
1. Run xcode-poc/setup_victim_profile.sh.
2. Launch the app and inspect evidence/SIPON_LEAK_CAPTURED_26A5416b.txt.

## Evidence Map
- evidence/SIPON_LEAK_CAPTURED_26A5416b.txt: runtime artifact showing EPERM followed by XPCPROFILEDATA bytes and BYTE_IDENTICAL=1.
- xcode-poc/setup_victim_profile.sh: copies sRGB Profile.icc and appends a fixed marker.

## Remediation
Authorize the caller audit token before returning file bytes.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "SIPON_LEAK_CAPTURED_26A5416b.txt"), []byte("DIRECT_OPEN=DENIED errno=1\nXPCPROFILEDATA=PRESENT bytes=3675\nBYTE_IDENTICAL=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("xcode-poc", "setup_victim_profile.sh"), []byte("marker=${COLORSYNC_MARKER:-\"APPLEWORM_COLORSYNC_MARKER_20260824XY\"}\ndd if=\"$tmp_marker\" bs=1 count=\"$append_bytes\" >> \"$target\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "lacks non-attacker-supplied sensitive content provenance") {
		t.Fatalf("expected low-value ICC marker-only impact issue, got %+v", issues)
	}
	records := packageLintIssueRecordsForMessages(issues)
	var found packageLintIssue
	for _, rec := range records {
		if rec.Code == packageLintIssueInsufficientImpact {
			found = rec
			break
		}
	}
	if found.Code != packageLintIssueInsufficientImpact || found.BlockerClass != "insufficient-impact" || found.Status != "hold" {
		t.Fatalf("insufficient-impact typed blocker not populated: %+v", records)
	}
}

func TestPackageLintAllowsAppSandboxICCWithNonAttackerSensitiveProvenance(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox read bypass through ColorSyncXPCAgent

Platform: macOS 27.0 (26A5416b), arm64
Component: /System/Library/Frameworks/ColorSync.framework
Tested: SIP enabled, stock App Sandbox app

## Worst-Case Impact
A sandboxed app reads protected bytes from a pre-existing non-attacker-supplied private ICC calibration file containing vendor private tag calibration data.

## Background
The app cannot directly read the file from Documents.

## Root Cause
The service returns XPCPROFILEDATA without authorizing the caller against the selected path.

## Reproduction
1. Launch the app and inspect evidence/user_profile_leak.txt.

## Evidence Map
- evidence/user_profile_leak.txt: runtime artifact showing EPERM followed by XPCPROFILEDATA bytes and non-attacker-supplied private calibration data.

## Remediation
Authorize the caller audit token before returning file bytes.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "user_profile_leak.txt"), []byte("DIRECT_OPEN=DENIED errno=1\nXPCPROFILEDATA=PRESENT\nnon-attacker-supplied private calibration data\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if containsIssue(issues, "lacks non-attacker-supplied sensitive content provenance") {
		t.Fatalf("genuine ICC sensitive provenance should not trigger low-value impact issue, got %+v", issues)
	}
}

func TestPackageLintRejectsStructuredAppSandboxImpactWithoutSecurityEffect(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox typed impact regression

Platform: macOS 27.0, arm64
Component: Generic service
Tested: SIP enabled, stock App Sandbox app

## Worst-Case Impact
The runtime artifact proves the service was reached from a sandboxed caller, but does not include any qualifying security effect.

## Evidence Map
- evidence/readback.log: denied baseline followed by local fixture readback.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "QA_STATUS.json", []byte(`{"schema_version":1,"sip_mode":"sip-on","claims":{"app_sandbox_reach":true,"sandbox_impact":"boundary-only","protected_bytes_read":false,"target_flag":"not_applicable"}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "readback.log"), []byte("DIRECT_READ=DENIED\nSERVICE_REACHED=1\nREADBACK=local fixture\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, `app-sandbox impact "boundary-only" is insufficient`) {
		t.Fatalf("expected structured App Sandbox insufficient-impact issue, got %+v", issues)
	}
	records := packageLintIssueRecordsForMessages(issues)
	var found packageLintIssue
	for _, rec := range records {
		if rec.Code == packageLintIssueInsufficientImpact {
			found = rec
			break
		}
	}
	if found.Code != packageLintIssueInsufficientImpact || found.BlockerClass != "insufficient-impact" || found.Status != "hold" {
		t.Fatalf("structured App Sandbox impact blocker not populated: %+v", records)
	}
}

func TestPackageLintAllowsStructuredAppSandboxSecurityEffect(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox typed impact accepted

Platform: macOS 27.0, arm64
Component: Generic service
Tested: SIP enabled, stock App Sandbox app

## Worst-Case Impact
The runtime artifact proves a sandboxed caller receives non-attacker-supplied user data.

## Evidence Map
- evidence/readback.log: denied baseline followed by victim data.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "QA_STATUS.json", []byte(`{"schema_version":1,"sip_mode":"sip-on","claims":{"app_sandbox_reach":true,"sandbox_impact":"victim-sensitive-data","protected_bytes_read":true,"target_flag":"not_applicable"}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "readback.log"), []byte("DIRECT_READ=DENIED\nSERVICE_REACHED=1\nnon-attacker-supplied private data\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if containsIssue(issues, "app-sandbox impact") {
		t.Fatalf("valid structured App Sandbox impact should not trigger impact gate, got %+v", issues)
	}
}

func TestPackageLintRequiresStructuredAppSandboxImpactEnum(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox typed impact required

Platform: macOS 27.0, arm64
Component: Generic service
Tested: SIP enabled, stock App Sandbox app

## Worst-Case Impact
The runtime artifact proves the service was reached from a sandboxed caller.

## Evidence Map
- evidence/readback.log: denied baseline followed by service readback.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "QA_STATUS.json", []byte(`{"schema_version":1,"sip_mode":"sip-on","claims":{"app_sandbox_reach":true,"protected_bytes_read":false,"target_flag":"not_applicable"}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "readback.log"), []byte("DIRECT_READ=DENIED\nSERVICE_REACHED=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "app-sandbox impact claim missing structured sandbox_impact") {
		t.Fatalf("expected missing sandbox_impact issue, got %+v", issues)
	}
}

func TestPackageLintDoesNotInferAppSandboxImpactFromSurfaceProse(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox prose-only regression

Platform: macOS 27.0, arm64
Component: sharedfilelistd / LSSharedFileList
Tested: SIP enabled, stock App Sandbox app

## Worst-Case Impact
A sandboxed app reaches per-user list metadata and inserts APPLEWORM_ALIAS_INJECT.

## Evidence Map
- evidence/readback.log: canonical denied count=0, alias read names count=5.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "readback.log"), []byte("DIRECT_READ=DENIED\nREADBACK=names count=5\nAPPLEWORM_ALIAS_INJECT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if containsIssue(issues, "LSSharedFileList") || containsIssue(issues, "sharedfilelistd") || containsIssue(issues, "app-sandbox impact") {
		t.Fatalf("surface prose must not drive App Sandbox impact classification, got %+v", issues)
	}
}

func TestPackageLintAppSandboxTypedImpactGateUsesOnlyStructuredImpact(t *testing.T) {
	raw, err := os.ReadFile("package_lint.go")
	if err != nil {
		t.Fatal(err)
	}
	source := string(raw)
	start := strings.Index(source, "func packageAppSandboxTypedImpactIssues(payloadDir, text string) []string {")
	if start < 0 {
		t.Fatal("packageAppSandboxTypedImpactIssues missing")
	}
	end := strings.Index(source[start:], "func packageHasIndependentSandboxImpact(impact packageMetadataImpact) bool {")
	if end < 0 {
		t.Fatal("packageAppSandboxTypedImpactIssues end anchor missing")
	}
	body := source[start : start+end]

	for _, required := range []string{"reach.Structured", "claims.SandboxImpact", "packageNormalizeSandboxImpact", "packageSandboxImpactSubmissionProven"} {
		if !strings.Contains(body, required) {
			t.Fatalf("typed App Sandbox impact gate missing structured invariant %q:\n%s", required, body)
		}
	}
	for _, forbidden := range []string{
		"packageLowValueImpactEvidenceText",
		"packageEvidenceFilesText",
		"containsAny(",
		"strings.Contains",
		"regexp.",
		"REPORT.md",
		"EVIDENCE",
		"LSSharedFileList",
		"sharedfilelistd",
		"lssharedfilelist",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("typed App Sandbox impact gate must not infer impact from prose/evidence/surface marker %q:\n%s", forbidden, body)
		}
	}
}

func TestPackageLintRejectsAppSandboxStoreKitAttackerFixtureImpact(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox confused deputy through ASOctaneSupportXPCService

Platform: macOS 26.6 (25G72), arm64
Component: ASOctaneSupportXPCService
Tested: SIP enabled, stock App Sandbox app

## Worst-Case Impact
A sandboxed app receives synthetic transaction data parsed from Configuration.storekit, which it cannot directly read.

## Root Cause
The local development testing service reads a caller-selected StoreKit configuration directory.

## Reproduction
1. Run setup_deputy_read.sh to create the test configuration.
2. Launch the app and inspect evidence/storekit_readback.txt.

## Evidence Map
- evidence/storekit_readback.txt: direct read denied followed by the configured synthetic product ID and price.
- setup_deputy_read.sh: creates Configuration.storekit with the test product.

## Remediation
Authorize the caller against the selected directory.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "storekit_readback.txt"), []byte("DIRECT_READ=DENIED\nPRODUCT_ID=com.appleworm.deputy.leak\nPRICE=123.45\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "setup_deputy_read.sh", []byte("cat > Configuration.storekit <<'EOF'\nsynthetic product\nEOF\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "lacks non-attacker-supplied sensitive content provenance") {
		t.Fatalf("expected StoreKit attacker-fixture impact issue, got %+v", issues)
	}
}

func TestPackageLintAllowsAppSandboxStoreKitVictimSensitiveData(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox confused deputy through ExampleStoreKitService

Platform: macOS 26.6 (25G72), arm64
Component: ExampleStoreKitService
Tested: SIP enabled, stock App Sandbox app

## Worst-Case Impact
A sandboxed app reads protected user data from a pre-existing non-attacker-supplied private StoreKit configuration owned by a distinct app.

## Root Cause
The service returns file contents without authorizing the caller against the selected path.

## Reproduction
1. Launch the app and inspect evidence/victim_storekit_readback.txt.

## Evidence Map
- evidence/victim_storekit_readback.txt: direct read denied followed by non-attacker-supplied private data from the distinct app.

## Remediation
Authorize the caller against the selected directory.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "victim_storekit_readback.txt"), []byte("DIRECT_READ=DENIED\nnon-attacker-supplied private data\ndistinct app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if containsIssue(issues, "lacks non-attacker-supplied sensitive content provenance") {
		t.Fatalf("genuine StoreKit victim-data sandbox escape must remain admissible, got %+v", issues)
	}
}

func TestPackageLintAllowsStoreKitFixtureWithIndependentSandboxRCE(t *testing.T) {
	root := t.TempDir()
	pkg := filepath.Join(root, "apple")
	report := `# App Sandbox code execution through ExampleStoreKitService

Platform: macOS 26.6 (25G72), arm64
Component: ExampleStoreKitService
Tested: SIP enabled, stock App Sandbox app

## Worst-Case Impact
A sandboxed app triggers code execution in the unsandboxed service while it parses Configuration.storekit, which the app cannot directly read.

## Root Cause
The service has a memory-corruption flaw in its StoreKit configuration parser.

## Reproduction
1. Launch the app and inspect evidence/service_crash.ips.

## Evidence Map
- evidence/service_crash.ips: distinct-victim crash in the unsandboxed service.

## Remediation
Validate the parser input before use.
`
	metadata := `{"schema_version":"1","surface":"ExampleStoreKitService","component":"ExampleStoreKitService","status":"triage-ready","impact":{"memory_corruption":true,"distinct_victim":true,"rce":true,"sandbox_escape":true}}`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, packageMetadataFilename), []byte(metadata), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "service_crash.ips"), []byte("distinct victim crash"), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := packageAppSandboxLowValueProtectedBytesIssues(pkg, report)
	if len(issues) != 0 {
		t.Fatalf("independently proven sandbox RCE must not be blocked by fixture carrier, got %+v", issues)
	}
}

func TestPackageLintRejectsXcodePoCPlaceholder(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox read bypass through ExampleService

Worst-case impact: sandboxed caller receives protected bytes.

Reproduction:
1. Build ` + "`xcode-poc/project.yml`" + `.
2. Inspect evidence/runtime.log.

Attached: evidence/runtime.log, xcode-poc/Sources/main.m
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("evidence", "runtime.log"), []byte("sandbox_check denied=1\nGate-0 side effect\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("xcode-poc", "project.yml"), []byte("name: PoC\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("xcode-poc", "PoC.xcodeproj", "project.pbxproj"), []byte("// pbxproj\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("xcode-poc", "Sources", "main.m"), []byte("int main(void) {\n    // TODO(agent): implement XPC call\n    return 0;\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("xcode-poc", "Sources", "PoC.entitlements"), []byte("<plist></plist>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "TODO(agent)") || !containsIssue(issues, "scaffold must not count") {
		t.Fatalf("expected placeholder issue, got %+v", issues)
	}
}

func TestPackageLintAcceptsAppSandboxApplicationSBAllowListNote(t *testing.T) {
	pkg := t.TempDir()
	report := `# App Sandbox read bypass through ExampleService

Platform: macOS 26.5.2 (25F84), arm64
Component: /System/Library/PrivateFrameworks/Example.framework
Tested: 2026-07-16, SIP enabled, stock App Sandbox app

## Worst-Case Impact
A signed App Sandbox app with no extra entitlement reads protected bytes.

## Background
The reached service is in the real application.sb allow-list.

## Root Cause
The service accepts an unauthorized sandboxed caller.

## Reproduction
1. Build ` + "`xcode-poc/project.yml`" + `.
2. Inspect ` + "`evidence/runtime.log`" + `.

## Evidence Map
- ` + "`evidence/runtime.log`" + `: runtime artifact showing protected side effect.
- ` + "`xcode-poc/project.yml`" + `: This file defines the XcodeGen project.
- ` + "`xcode-poc/Sources/main.m`" + `: This file contains the Xcode PoC source.
- ` + "`xcode-poc/Sources/PoC.entitlements`" + `: This file contains the App Sandbox entitlements.

## Remediation
Authorize the caller's audit token.
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join("evidence", "runtime.log"):                       "runtime artifact: protected side effect",
		filepath.Join("xcode-poc", "project.yml"):                      "name: PoC\n",
		filepath.Join("xcode-poc", "PoC.xcodeproj", "project.pbxproj"): "// pbxproj\n",
		filepath.Join("xcode-poc", "Sources", "main.m"):                "int main(void){return 0;}\n",
		filepath.Join("xcode-poc", "Sources", "PoC.entitlements"):      "<plist></plist>\n",
	}
	for name, body := range files {
		if err := writePackageLintTestFile(t, pkg, name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := writePackageLintTestFile(t, pkg, packageQAStatusFilename, []byte(`{"claims":{"target_flag":"not_applicable","app_sandbox_reach":true,"sandbox_impact":"victim-sensitive-data","protected_bytes_read":true}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "submit-ready", "human red-team cleared")
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	if issues := packageLintIssues(pkg); len(issues) != 0 {
		t.Fatalf("unexpected issues: %+v", issues)
	}
}

// Structural regression for the substring-matching defect that blocked
// submissions/1788060133-ScreenSharing-RemoteManagement-sibling-missing-cal:
// packageTempRuntimeReferenceAllowed decided a runtime output path purely from
// report PROSE, so the allow token "writes to" missed the report's "writes it
// to" and package-lint reported `referenced file missing:
// /tmp/ssdaemon_probe_log.txt` for a path the SHIPPED PoC source provably
// creates. CLAUDE.md forbids gating on free-text substrings; the structured
// signal is the packaged PoC source itself naming the literal path.
func TestPackageMissingReferencedFilesAllowsPoCProducedTempPathRegardlessOfProse(t *testing.T) {
	pkg := t.TempDir()
	poc := "static const char *out_log = \"/tmp/ssdaemon_probe_log.txt\";\nint main(void){ FILE *f = fopen(out_log, \"w\"); return f ? 0 : 1; }\n"
	if err := os.MkdirAll(packageLintTestPath(pkg, filepath.Join("xcode-poc", "Sources")), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("xcode-poc", "Sources", "main.m"), []byte(poc), 0o644); err != nil {
		t.Fatal(err)
	}
	text := "4. The probe captures the screensharingd log stream and writes it to `/tmp/ssdaemon_probe_log.txt`.\n" +
		"5. Verify: `grep SSDaemon_LoginwindowLogoutNotification /tmp/ssdaemon_probe_log.txt` shows the logged value.\n"
	issues := strings.Join(packageMissingReferencedFiles(pkg, text), "\n")
	if strings.Contains(issues, "/tmp/ssdaemon_probe_log.txt") {
		t.Fatalf("runtime path produced by the packaged PoC source must not be reported missing, got issues:\n%s", issues)
	}
}

// Opposite edge 1: the structured producer oracle may not become a blanket
// amnesty for absolute temp paths. Same prose, no packaged producer -> still a
// missing-evidence blocker.
func TestPackageMissingReferencedFilesFlagsTempPathNoPackagedPoCProduces(t *testing.T) {
	pkg := t.TempDir()
	if err := os.MkdirAll(packageLintTestPath(pkg, filepath.Join("xcode-poc", "Sources")), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("xcode-poc", "Sources", "main.m"), []byte("int main(void){return 0;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	text := "4. The probe captures the log stream and writes it to `/tmp/never_produced_runtime.txt`.\n"
	issues := strings.Join(packageMissingReferencedFiles(pkg, text), "\n")
	if !strings.Contains(issues, "/tmp/never_produced_runtime.txt") {
		t.Fatalf("temp path no packaged PoC produces must still be reported missing, got issues:\n%s", issues)
	}
}

// Opposite edge 2: a path the PoC writes is STILL a blocker when the package
// claims it as attached evidence. Gate 4 requires evidence under apple/, so the
// producer oracle must not override the attachment rejection.
func TestPackageMissingReferencedFilesFlagsPoCProducedTempPathClaimedAsAttachment(t *testing.T) {
	pkg := t.TempDir()
	poc := "static const char *out_log = \"/tmp/poc_written_evidence.log\";\n"
	if err := os.MkdirAll(packageLintTestPath(pkg, filepath.Join("xcode-poc", "Sources")), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("xcode-poc", "Sources", "main.m"), []byte(poc), 0o644); err != nil {
		t.Fatal(err)
	}
	text := "Attached: /tmp/poc_written_evidence.log\n"
	issues := strings.Join(packageMissingReferencedFiles(pkg, text), "\n")
	if !strings.Contains(issues, "/tmp/poc_written_evidence.log") {
		t.Fatalf("temp path claimed as attached evidence must still be reported missing, got issues:\n%s", issues)
	}
}

// Opposite edge 3: neighboring valid behavior. A RELATIVE in-package evidence
// reference is not a runtime output path, so a PoC source mentioning it may not
// launder a genuinely absent evidence file.
func TestPackageMissingReferencedFilesStillFlagsRelativeRefNamedByPoCSource(t *testing.T) {
	pkg := t.TempDir()
	poc := "// reads evidence/runtime.log\nint main(void){return 0;}\n"
	if err := os.MkdirAll(packageLintTestPath(pkg, filepath.Join("xcode-poc", "Sources")), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, filepath.Join("xcode-poc", "Sources", "main.m"), []byte(poc), 0o644); err != nil {
		t.Fatal(err)
	}
	text := "The harness writes it to evidence/runtime.log for review.\n"
	issues := strings.Join(packageMissingReferencedFiles(pkg, text), "\n")
	if !strings.Contains(issues, "evidence/runtime.log") {
		t.Fatalf("absent relative evidence file must still be reported missing, got issues:\n%s", issues)
	}
}

func TestPackageMissingReferencedFilesIgnoresPanicSourceLocation(t *testing.T) {
	pkg := t.TempDir()
	text := "The panic says `Mutex is unexpectedly owned @lock_mtx.c:165`.\n"
	if issues := packageMissingReferencedFiles(pkg, text); len(issues) != 0 {
		t.Fatalf("panic source location is not an attachment: %v", issues)
	}
}

func TestPackageMissingReferencedFilesStillFlagsMissingSourceAttachment(t *testing.T) {
	pkg := t.TempDir()
	text := "Attached source: `poc/lock_mtx.c`.\n"
	issues := strings.Join(packageMissingReferencedFiles(pkg, text), "\n")
	if !strings.Contains(issues, "referenced file missing: poc/lock_mtx.c") {
		t.Fatalf("missing source attachment must remain blocked: %s", issues)
	}
}

// TestPackageFixDraftHoldBanner locks the DRAFT-hold-banner normalization: an honest hold
// banner must become lint-clean HOLD wording, while a bare or non-hold DRAFT token must
// keep failing the Apple-facing template gate.
func TestPackageFixDraftHoldBanner(t *testing.T) {
	rewrites := []struct {
		name string
		in   string
		want string
	}{
		{"draft hold comma", "DRAFT - HOLD, not submission-ready\n", "HOLD - not submission-ready\n"},
		{"draft not submitted", "DRAFT - human red-team required; NOT submitted\n", "HOLD - human red-team required; NOT submitted\n"},
		{"draft colon hold", "DRAFT: HOLD\n", "HOLD\n"},
	}
	for _, tc := range rewrites {
		got := packageFixDraftHoldBanner(tc.in)
		if got != tc.want {
			t.Fatalf("%s: packageFixDraftHoldBanner(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
		if issues := packageAppleFacingTemplateIssues("apple/REPORT.md", got); len(issues) != 0 {
			t.Fatalf("%s: rewritten banner still flagged: %v", tc.name, issues)
		}
	}

	// Opposite edge: the gate must still fail for DRAFT text that does not declare a hold.
	unchanged := []string{
		"\nDRAFT\n",
		"DRAFT - pending evidence\n",
		"This section is a DRAFT of the exploit chain.\n",
	}
	for _, in := range unchanged {
		got := packageFixDraftHoldBanner(in)
		if got != in {
			t.Fatalf("packageFixDraftHoldBanner(%q) rewrote non-hold DRAFT text to %q", in, got)
		}
		issues := packageAppleFacingTemplateIssues("apple/REPORT.md", got)
		if len(issues) == 0 {
			t.Fatalf("non-hold DRAFT text %q must still fail the template gate", in)
		}
	}
}

// TestPackageFixLegacyTemplateLabels locks the legacy-scaffolder label migration: the
// retired producer's Apple-facing branding lines must become lint-clean, while real
// incompleteness markers and genuinely internal headings must keep failing the gate.
func TestPackageFixLegacyTemplateLabels(t *testing.T) {
	rewrites := []struct {
		name string
		in   string
		want string
	}{
		{"manifest title", "APPLEWORM evidence manifest\n", "Evidence Manifest\n"},
		{"manifest title with suffix", "APPLEWORM evidence manifest — bijective claim-to-file map\n", "Evidence Manifest — bijective claim-to-file map\n"},
		{"contents gate-4", "Contents (Gate-4)\n", "Contents\n"},
		{"contents gate 4", "Contents (Gate 4)\n", "Contents\n"},
		{"autonomous heading suffix", "## What / why / attacker-gain (from the autonomous finding)\n", "## What / why / attacker-gain\n"},
	}
	for _, tc := range rewrites {
		got := packageFixLegacyTemplateLabels(tc.in)
		if got != tc.want {
			t.Fatalf("%s: packageFixLegacyTemplateLabels(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
		if issues := packageAppleFacingTemplateIssues("apple/REPORT.md", got); len(issues) != 0 {
			t.Fatalf("%s: rewritten legacy label still flagged: %v", tc.name, issues)
		}
	}

	// Opposite edge: markers that describe real package state must survive untouched and
	// must keep failing the Apple-facing template gate.
	unchanged := []string{
		"TO COMPLETE before bundle triage-ready (Gate-4): see COMPLETENESS.txt.\n",
		"\nDRAFT\n",
		"## Internal notes\n",
	}
	for _, in := range unchanged {
		got := packageFixLegacyTemplateLabels(in)
		if got != in {
			t.Fatalf("packageFixLegacyTemplateLabels(%q) rewrote state-bearing text to %q", in, got)
		}
		if issues := packageAppleFacingTemplateIssues("apple/REPORT.md", got); len(issues) == 0 {
			t.Fatalf("state-bearing text %q must still fail the template gate", in)
		}
	}
}

// TestPackageLintFixClearsLegacyScaffolderBoilerplate is the end-to-end guarantee behind the
// package-repair queue row: running package-lint -fix on a package carrying the retired
// scaffolder's boilerplate must clear the internal/template rows, while a package whose only
// marker is a real TO COMPLETE placeholder must still fail after -fix.
func TestPackageLintFixClearsLegacyScaffolderBoilerplate(t *testing.T) {
	legacyReadme := "Submission bundle: Example\n\nAutonomous DRAFT — a human must clear the red-team checklist before submission. NEVER auto-submitted.\n\nContents (Gate-4)\n- REPORT.md\n"

	t.Run("legacy boilerplate is cleared", func(t *testing.T) {
		pkg := t.TempDir()
		writeCleanPackageFixture(t, pkg)
		reportPath := packageLintTestPath(pkg, "REPORT.md")
		report, err := os.ReadFile(reportPath)
		if err != nil {
			t.Fatal(err)
		}
		report = append(report, []byte("\n## What / why / attacker-gain (from the autonomous finding)\nReach is proven by the packaged runtime artifact.\n")...)
		if err := os.WriteFile(reportPath, report, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writePackageLintTestFile(t, pkg, "README.txt", []byte(legacyReadme), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("APPLEWORM evidence manifest\n\nComponent: Example\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
			t.Fatal(err)
		}
		before := packageLintIssues(pkg)
		if !anyIssueContains(before, "internal/template language") {
			t.Fatalf("fixture did not reproduce the legacy template rows: %+v", before)
		}
		if _, err := packageLintFix(pkg); err != nil {
			t.Fatal(err)
		}
		after := packageLintIssues(pkg)
		if anyIssueContains(after, "internal/template language") {
			t.Fatalf("package-lint -fix left internal/template rows: %+v", after)
		}
	})

	t.Run("real TO COMPLETE placeholder still fails", func(t *testing.T) {
		pkg := t.TempDir()
		writeCleanPackageFixture(t, pkg)
		reportPath := packageLintTestPath(pkg, "REPORT.md")
		report, err := os.ReadFile(reportPath)
		if err != nil {
			t.Fatal(err)
		}
		report = append(report, []byte("\nTO COMPLETE before bundle triage-ready (Gate-4): see COMPLETENESS.txt.\n")...)
		if err := os.WriteFile(reportPath, report, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
			t.Fatal(err)
		}
		if _, err := packageLintFix(pkg); err != nil {
			t.Fatal(err)
		}
		after := packageLintIssues(pkg)
		if !anyIssueContains(after, "internal/template language: TO COMPLETE marker") {
			t.Fatalf("package-lint -fix must not clear a real TO COMPLETE placeholder: %+v", after)
		}
	})
}

func anyIssueContains(issues []string, want string) bool {
	for _, issue := range issues {
		if strings.Contains(issue, want) {
			return true
		}
	}
	return false
}

// A claimed commpage capture whose value is a static constant of the shipping kernel image is
// not a capture at all: every machine of that build carries the same word and any local process
// can read it without the primitive. Measured on 27.0/26A5425a (commpage 0x320-0x338 words occur
// verbatim in /System/Library/Kernels/kernel).
func TestPackageLintRejectsCapturedTargetFlagValueThatIsAKernelBuildConstant(t *testing.T) {
	kernel := filepath.Join(t.TempDir(), "kernel")
	// 0x67dfbbd12c4a594e little-endian, surrounded by unrelated bytes.
	blob := append([]byte("pad-before"), []byte{0x4e, 0x59, 0x4a, 0x2c, 0xd1, 0xbb, 0xdf, 0x67}...)
	blob = append(blob, []byte("pad-after")...)
	if err := os.WriteFile(kernel, blob, 0o644); err != nil {
		t.Fatal(err)
	}
	prev := targetFlagKernelImagePaths
	targetFlagKernelImagePaths = func() []string { return []string{kernel} }
	defer func() { targetFlagKernelImagePaths = prev }()

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: FLAG_CAPTURED=commpage-user:arbitrary-read; full64=0x67dfbbd12c4a594e; distinct victim pid=434.

Runtime artifact: evidence/capture.txt
Attached: evidence/capture.txt
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/capture.txt", []byte("CAPTURED_VALUE=0x67dfbbd12c4a594e\nFLAG_CAPTURED=commpage-user:arbitrary-read\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	issues := packageLintIssues(pkg)
	if !containsIssue(issues, "non-unique flag value") {
		t.Fatalf("expected non-unique flag value rejection, got:\n%s", strings.Join(issues, "\n"))
	}
	var rec packageLintIssue
	for _, issue := range issues {
		if strings.Contains(issue, "non-unique flag value") {
			rec = packageLintIssueRecordFor(issue)
			break
		}
	}
	if rec.Code != packageLintIssueTargetFlagNonUniqueValue || rec.BlockerClass != "target-flag-invalid" || rec.Status != "hold" {
		t.Fatalf("issue must classify as a typed held target-flag-invalid blocker, got %+v", rec)
	}
}

// Regression for the sent pkg 1789022490/OE9000000000073 shape: REPORT.md states
// FLAG_CAPTURED=commpage-user WITHOUT the value inline, and the actual leaked value lives only in
// the auto-capture trace under canonical keys (LEAKED_TARGET_ADDRESS=, value= on a
// TARGET_ADDRESS_FILE_READ line). Before the harvester recognized those keys the uniqueness guard
// never saw the value, so a kernel-constant capture shipped unaudited.
func TestPackageLintRejectsKernelConstantCapturedValueInCaptureTraceKeysOnly(t *testing.T) {
	kernel := filepath.Join(t.TempDir(), "kernel")
	// 0x67dfbbd12c4a594e little-endian, surrounded by unrelated bytes.
	blob := append([]byte("pad-before"), []byte{0x4e, 0x59, 0x4a, 0x2c, 0xd1, 0xbb, 0xdf, 0x67}...)
	blob = append(blob, []byte("pad-after")...)
	if err := os.WriteFile(kernel, blob, 0o644); err != nil {
		t.Fatal(err)
	}
	prev := targetFlagKernelImagePaths
	targetFlagKernelImagePaths = func() []string { return []string{kernel} }
	defer func() { targetFlagKernelImagePaths = prev }()

	pkg := t.TempDir()
	// Report claims the flag but never prints the 64-bit value inline (the sent-package shape).
	report := `# Finding

Target Flag: FLAG_CAPTURED=commpage-user; see evidence/flag-r1/PRIMITIVE_TRACE.txt

Runtime artifact: evidence/flag-r1/PRIMITIVE_TRACE.txt
Attached: evidence/flag-r1/PRIMITIVE_TRACE.txt
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	// Value only present under the canonical capture-trace keys, never on a FLAG_CAPTURED line.
	trace := "TARGET_ADDRESS_FILE_READ=1 waited=8 value=0x67dfbbd12c4a594e\nLEAKED_TARGET_ADDRESS=0x67dfbbd12c4a594e\n"
	if err := writePackageLintTestFile(t, pkg, "evidence/flag-r1/PRIMITIVE_TRACE.txt", []byte(trace), 0o644); err != nil {
		t.Fatal(err)
	}
	if !containsIssue(packageLintIssues(pkg), "non-unique flag value") {
		t.Fatalf("kernel-constant value in capture-trace keys must be rejected, got:\n%s", strings.Join(packageLintIssues(pkg), "\n"))
	}
}

// Opposite edge: a captured value that is NOT a kernel constant must still pass, and a package
// with no captured-flag claim must never be audited for flag uniqueness at all.
func TestPackageLintAllowsCapturedTargetFlagValueAbsentFromKernelImage(t *testing.T) {
	kernel := filepath.Join(t.TempDir(), "kernel")
	if err := os.WriteFile(kernel, []byte("no flag constants in here at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	prev := targetFlagKernelImagePaths
	targetFlagKernelImagePaths = func() []string { return []string{kernel} }
	defer func() { targetFlagKernelImagePaths = prev }()

	pkg := t.TempDir()
	report := `# Finding

Worst-case impact: FLAG_CAPTURED=commpage-user:arbitrary-read; full64=0x67dfbbd12c4a594e; distinct victim pid=434.

Runtime artifact: evidence/capture.txt
Attached: evidence/capture.txt
`
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/capture.txt", []byte("CAPTURED_VALUE=0x67dfbbd12c4a594e\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := packageLintIssues(pkg); containsIssue(issues, "non-unique flag value") {
		t.Fatalf("value absent from the kernel image must not be flagged:\n%s", strings.Join(issues, "\n"))
	}

	// Must-still-not-fire edge: the same constant present in the kernel image, but the package
	// makes no captured-flag claim.
	kernel2 := filepath.Join(t.TempDir(), "kernel")
	if err := os.WriteFile(kernel2, []byte{0x4e, 0x59, 0x4a, 0x2c, 0xd1, 0xbb, 0xdf, 0x67}, 0o644); err != nil {
		t.Fatal(err)
	}
	targetFlagKernelImagePaths = func() []string { return []string{kernel2} }
	pkg2 := t.TempDir()
	if err := writePackageLintTestFile(t, pkg2, "REPORT.md", []byte("# Finding\n\nTarget Flag: target_flag=not_applicable.\n\nCrash faulted at 0x67dfbbd12c4a594e.\n\nRuntime artifact: evidence/crash.ips\nAttached: evidence/crash.ips\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg2, "evidence/crash.ips", []byte(`{"procName":"AppleVictim"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if issues := packageLintIssues(pkg2); containsIssue(issues, "non-unique flag value") {
		t.Fatalf("no captured-flag claim must not trigger the uniqueness audit:\n%s", strings.Join(issues, "\n"))
	}
}

func TestPackageLintCompletenessMissingBlocksReadyishStatus(t *testing.T) {
	pkg := filepath.Join(t.TempDir(), "submissions", "1791590486-qlgenerator-completeness")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "gated-review", "awaiting red-team")
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte("# Finding\n\nImpact: out-of-bounds read.\n\nRuntime artifact: evidence/crash.ips\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("- evidence/crash.ips: crash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/crash.ips", []byte(`{"procName":"QuickLookSatellite"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "COMPLETENESS.txt", []byte("APPLEWORM package completeness — INCOMPLETE\n\nMISSING (agent must complete before red-team):\n  - PoC build/run command (REPORT.md, README.txt, manifest, or source comment)\n  - referenced runtime artifact\n\nGate-4 set: REPORT.md + README.txt + PoC source + build cmd + runtime artifact.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssuesForStatus(pkg, "gated-review")
	if !containsIssue(issues, "COMPLETENESS.txt MISSING (PoC blocker)") {
		t.Fatalf("expected COMPLETENESS.txt MISSING PoC blocker issue, got:\n%s", strings.Join(issues, "\n"))
	}

	recs := packageLintIssueRecordsForMessages(issues)
	found := false
	for _, r := range recs {
		if r.Code == packageLintIssueMissingPoCSource && r.BlockerClass == "poc-missing" && strings.Contains(r.RequiredArtifact, "PoC source") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected structured missing-poc issue record, got: %+v", recs)
	}

	// Draft status should not be nagged about COMPLETENESS incompleteness.
	writePackageStatusFile(pkg, "draft", "work in progress")
	if draftIssues := packageLintIssuesForStatus(pkg, "draft"); containsIssue(draftIssues, "COMPLETENESS.txt MISSING") {
		t.Fatalf("draft package should not be blocked by COMPLETENESS.txt MISSING items, got: %v", draftIssues)
	}
}

func TestPackageLintDuplicateAppleReportSuppresses(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	ledger := learning.StandingProtectionLedger{
		Version: 1,
		Kind:    "submitted-surfaces",
		Entries: []learning.StandingProtectionEntry{
			{
				Token:  "security qlgenerator parsedunicodestrings",
				Ticket: "OE9000000000070",
				Reason: "Duplicate of Apple report OE9000000000070",
			},
		},
	}
	ledgerRaw, _ := json.Marshal(ledger)
	if err := os.WriteFile(filepath.Join(dataDir, "submitted_surfaces.json"), ledgerRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	pkg := filepath.Join(t.TempDir(), "submissions", "1791590486-qlgenerator-dup")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "gated-review", "Possible duplicate of OE9000000000070")
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte("# Finding\n\nImpact: out-of-bounds read in Security.qlgenerator.\n\nRuntime artifact: evidence/crash.ips\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("- evidence/crash.ips: crash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/crash.ips", []byte(`{"procName":"QuickLookSatellite"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	issues := packageLintIssuesForStatus(pkg, "gated-review")
	if !containsIssue(issues, "already-submitted Apple report OE9000000000070") {
		t.Fatalf("expected duplicate Apple report issue, got:\n%s", strings.Join(issues, "\n"))
	}
	recs := packageLintIssueRecordsForMessages(issues)
	var found bool
	for _, r := range recs {
		if r.Code == packageLintIssueDuplicateAppleReport && r.Terminal && r.Status == "suppressed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected terminal suppressed duplicate-apple-report record, got: %+v", recs)
	}
}

// TestPackageLintReadyishStatusContradictingRedteamHoldDecisionIsFlagged locks the
// cross-artifact consistency check (structural fix 5): a package whose PACKAGE_STATUS
// claims a ready-ish state while its REDTEAM_CHECKLIST still records Decision: HOLD is
// drift and must be flagged before it can present as review-ready.
func TestPackageLintReadyishStatusContradictingRedteamHoldDecisionIsFlagged(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	pkg := t.TempDir()
	writeCleanPackageFixture(t, pkg)
	if err := writePackageLintTestFile(t, pkg, "REDTEAM_CHECKLIST.txt", []byte("Tier: Tier C/D information-disclosure.\nDecision: HOLD (chain-component, not standalone SUBMIT).\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "triage-ready", "package claims ready-ish status")

	issues := packageLintIssuesForStatus(pkg, "triage-ready")
	want := "status=triage-ready contradicts REDTEAM_CHECKLIST.txt Decision: HOLD"
	if !containsIssue(issues, want) {
		t.Fatalf("ready-ish status contradicting red-team HOLD decision was not flagged: %+v", issues)
	}
}

// TestPackageLintReadyishStatusWithoutTypedImpactIsBlocked is a regression lock for
// structural fix 1: the typed-impact gate must fire for triage-ready, not only
// submit-ready, so an artifact-complete package with no proven impact cannot sit green.
func TestPackageLintReadyishStatusWithoutTypedImpactIsBlocked(t *testing.T) {
	dataDir := t.TempDir()
	learningDir := filepath.Join(dataDir, "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	pkg := t.TempDir()
	writeCleanPackageFixture(t, pkg)
	if err := writePackageLintTestFile(t, pkg, "QA_STATUS.json", []byte(`{"claims":{"target_flag":"not_applicable"}}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "triage-ready", "package claims ready-ish status")

	issues := packageLintIssuesForStatus(pkg, "triage-ready")
	want := "missing typed security-impact claim"
	if !containsIssue(issues, want) {
		t.Fatalf("triage-ready package without typed impact was not blocked: %+v", issues)
	}
}
func TestPackageLintCompletenessStaleMissingItemsRederived(t *testing.T) {
	pkg := filepath.Join(t.TempDir(), "submissions", "1799000001-stale-completeness-parrot")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "gated-review", "awaiting red-team")
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte("# Finding\n\nImpact: sandbox escape.\n\nRuntime artifact: evidence/crash.ips\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "EVIDENCE_MANIFEST.txt", []byte("- evidence/crash.ips: crash\n- poc/exploit.zsh: poc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "evidence/crash.ips", []byte(`{"procName":"APPLEWORMVictim"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "poc/exploit.zsh", []byte("#!/bin/zsh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePackageLintTestFile(t, pkg, "COMPLETENESS.txt", []byte("APPLEWORM package completeness — INCOMPLETE\n\nMISSING (agent must complete before red-team):\n  - PoC source (apple/poc)\n  - referenced runtime artifact\n  - apple/evidence/crash.ips\n\nGate-4 set: REPORT.md + PoC source + runtime artifact.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	issues := packageLintIssuesForStatus(pkg, "gated-review")
	if containsIssue(issues, "COMPLETENESS.txt MISSING") {
		t.Fatalf("stale COMPLETENESS.txt MISSING lines whose live items now exist must not block, got:\n%s", strings.Join(issues, "\n"))
	}

	// Opposite edge: genuinely missing referenced file must still block, exactly once for that item.
	if err := os.RemoveAll(packageLintTestPath(pkg, "evidence/crash.ips")); err != nil {
		t.Fatal(err)
	}
	issues = packageLintIssuesForStatus(pkg, "gated-review")
	found, n := false, 0
	for _, issue := range issues {
		if strings.HasPrefix(issue, "COMPLETENESS.txt MISSING") {
			n++
			found = found || strings.Contains(issue, "apple/evidence/crash.ips")
		}
	}
	if !found || n != 1 {
		t.Fatalf("expected exactly one stale-parrot issue for the missing referenced file, got %d:\n%s", n, strings.Join(issues, "\n"))
	}
}

func TestPackagePoCSourceExtsMatchSharedConfig(t *testing.T) {
	raw, err := os.ReadFile("../../config/poc-source-exts.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Exts []string `json:"exts"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, e := range cfg.Exts {
		if !packagePoCSourceFile("x" + e) {
			t.Fatalf("shared ext %s not accepted by package-lint", e)
		}
	}
	for _, e := range []string{".c", ".cc", ".cpp", ".m", ".mm", ".swift", ".py", ".sh", ".zsh", ".txt", ".log"} {
		want := false
		for _, c := range cfg.Exts {
			want = want || c == e
		}
		if packagePoCSourceFile("x"+e) != want {
			t.Fatalf("ext %s: lint=%v shared=%v", e, !want, want)
		}
	}
}

func TestTriageReadyRequiresPatchSufficiencyForCVELead(t *testing.T) {
	learningDir := filepath.Join(t.TempDir(), "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	defer learning.SetDataRoot("data/learning")

	pkg := t.TempDir()
	if err := writePackageLintTestFile(t, pkg, "REPORT.md", []byte("# Finding\n\nProven sandbox escape; see evidence.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "PACKAGE_STATUS.json"), []byte(`{"status":"gated-review","lead":"cve-2022-26712","required_build":"26C5056a"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	const want = "patched-dup lineage"
	// Case A: CVE-id lead, no sufficient patch-sufficiency row -> promotion holds.
	if issues := packageLintIssuesForStatus(pkg, "gated-review"); !containsIssue(issues, want) {
		t.Fatalf("expected patch-sufficiency hold for CVE lead with no row; issues=%v", issues)
	}
	// Case B: a sufficient current-build row clears the gate (single source: learning ledger).
	if _, err := learning.RecordPatchSufficiency(learning.PatchSufficiencyRecord{
		Lead:               "cve-2022-26712",
		TargetBuild:        "26C5056a",
		Verdict:            "sufficient",
		PatchPresent:       true,
		IncompleteFixSwept: true,
	}); err != nil {
		t.Fatal(err)
	}
	if issues := packageLintIssuesForStatus(pkg, "gated-review"); containsIssue(issues, want) {
		t.Fatalf("expected gate cleared after sufficient row; issues=%v", issues)
	}
	// Case C: a draft (not review-ready) is never patch-sufficiency gated.
	if issues := packageLintIssuesForStatus(pkg, "draft"); containsIssue(issues, want) {
		t.Fatalf("draft must not be patch-sufficiency gated; issues=%v", issues)
	}
}

func TestPackageReportGuidelineRejectsOverlongTitle(t *testing.T) {
	long := "# " + strings.Repeat("x", packageReportMaxTitleLen+5) + "\n\n## Worst-Case Impact\n"
	gotLong := false
	for _, is := range packageReportGuidelineIssues(long) {
		if strings.Contains(is, "title too long") {
			gotLong = true
		}
	}
	if !gotLong {
		t.Fatalf("expected title-too-long issue for a %d-char title", packageReportMaxTitleLen+5)
	}
	if packageLintIssueKindFor("apple/REPORT.md: title too long (207 chars > 140); use one scannable line") != packageLintIssueReportTitleTooLong {
		t.Fatalf("title-too-long issue did not map to its typed kind")
	}
	short := "# Malicious SMB server reads and writes the client's local files outside the mounted share (macOS 27.3 symlink regression)\n"
	for _, is := range packageReportGuidelineIssues(short) {
		if strings.Contains(is, "title too long") {
			t.Fatalf("a tight %d-char title was wrongly flagged: %q", len(short)-3, is)
		}
	}
}
