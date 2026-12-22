package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/ips"
)

const packageQAStatusFilename = "QA_STATUS.json"
const packageApplePayloadDir = "apple"
const packageReportEditPlaceholderIssue = "apple/REPORT.md: contains EDIT placeholder"
const packageStatusReasonLintAutoBlocked = "package-lint-auto-blocked"
const packageStatusReasonLintAutoResolved = "package-lint-auto-resolved"

func cmdPackageLint(args []string) {
	fs := flag.NewFlagSet("package-lint", flag.ExitOnError)
	dir := fs.String("dir", ".", "submission package directory")
	jsonOut := fs.Bool("json", false, "emit JSON")
	structuredJSONOut := fs.Bool("structured-json", false, "emit structured JSON issue records")
	fix := fs.Bool("fix", false, "apply safe mechanical report fixes and refresh the package zip")
	fixZipOnly := fs.Bool("fix-zip-only", false, "only create or refresh the root submission ZIP; do not rewrite package text")
	migrateLegacy := fs.Bool("migrate-legacy", false, "move legacy root upload payload into apple/ without overwriting existing apple files")
	_ = fs.Parse(args)
	if *fix && *fixZipOnly {
		fmt.Fprintln(os.Stderr, "package-lint: use only one of -fix or -fix-zip-only")
		os.Exit(2)
	}
	if !packageLintTarget(*dir) {
		if *structuredJSONOut {
			_ = json.NewEncoder(os.Stdout).Encode([]packageLintIssue{})
		} else if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode([]string{})
		} else {
			fmt.Println("package-lint: SKIP non-package directory (no package markers)")
		}
		return
	}
	if *fixZipOnly {
		changes, err := packageLintFixZipOnly(*dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "package-lint -fix-zip-only:", err)
			os.Exit(1)
		}
		if !*jsonOut && !*structuredJSONOut {
			for _, change := range changes {
				fmt.Println("fix:", change)
			}
			if len(changes) == 0 {
				fmt.Println("fix: no changes")
			}
		}
	}
	if *migrateLegacy {
		changes, err := packageMigrateLegacyPayload(*dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "package-lint -migrate-legacy:", err)
			os.Exit(1)
		}
		if !*jsonOut && !*structuredJSONOut {
			for _, change := range changes {
				fmt.Println("fix:", change)
			}
			if len(changes) == 0 {
				fmt.Println("fix: no changes")
			}
		}
	}
	if *fix {
		changes, err := packageLintFix(*dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "package-lint -fix:", err)
			os.Exit(1)
		}
		if !*jsonOut && !*structuredJSONOut {
			for _, change := range changes {
				fmt.Println("fix:", change)
			}
			if len(changes) == 0 {
				fmt.Println("fix: no changes")
			}
		}
	}
	issues := packageLintIssues(*dir)
	if !*jsonOut && !*structuredJSONOut {
		for _, advisory := range packageLintClaimDriftAdvisories(*dir) {
			fmt.Fprintln(os.Stderr, "package-lint advisory: "+advisory)
		}
	}
	if *structuredJSONOut {
		_ = json.NewEncoder(os.Stdout).Encode(packageLintIssueRecordsForMessages(issues))
	} else if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(issues)
	} else if len(issues) == 0 {
		fmt.Println("package-lint: OK")
		if auto := packageAutoResolveCleanStatus(*dir); auto != "" {
			fmt.Println(auto)
		}
	} else {
		for _, issue := range issues {
			fmt.Println(issue)
		}
	}
	if len(issues) > 0 {
		auto := packageAutoResolveProblematicStatus(*dir, issues)
		if auto != "" && !*jsonOut && !*structuredJSONOut {
			fmt.Println(auto)
		}
		recordPackageLintFeedbackIssues(*dir, issues)
		os.Exit(1)
	}
}

func packageAutoResolveProblematicStatus(dir string, issues []string) string {
	if len(issues) == 0 {
		return ""
	}
	rec := readPackageStatusFile(dir)
	oldStatus := strings.TrimSpace(strings.ToLower(rec.Status))
	switch oldStatus {
	case "submit-ready", "triage-ready", "gated-review", "hold":
	default:
		return ""
	}
	if oldStatus == "hold" && !packageStatusWasAutoLintBlocked(rec) {
		return ""
	}
	// If an operator explicitly set this status, do not auto-downgrade it behind
	// their back; the operator may be preserving an exception (e.g. Apple-requested
	// follow-up) while mechanical issues are fixed.
	if strings.TrimSpace(rec.Reason) == packageStatusReasonOperatorSet {
		return ""
	}
	records := packageLintIssueRecordsForMessages(issues)
	newStatus := packageProblematicStatusForIssueRecords(records)
	if newStatus == "" {
		// Non-blocking warnings (e.g., walled-package warning) do not force a status change.
		return ""
	}
	note := packageAutoResolveNote(oldStatus, issues)
	if oldStatus == newStatus &&
		strings.TrimSpace(rec.Reason) == packageStatusReasonLintAutoBlocked &&
		strings.TrimSpace(rec.Note) == note {
		return ""
	}
	blockerClass := firstNonEmpty([]string{packageLintIssueRecordsPrimaryBlockerClass(records), rec.BlockerClass}, "")
	nextAction := rec.NextAction
	if strings.TrimSpace(rec.BlockerClass) != blockerClass {
		nextAction = ""
	}
	nextRec := packageStatusRecord{
		Status:       newStatus,
		Note:         note,
		Reason:       packageStatusReasonLintAutoBlocked,
		BlockerClass: blockerClass,
		Owner:        firstNonEmpty([]string{rec.Owner, packageLintIssueRecordsOwner(records)}, ""),
		NextAction:   nextAction,
	}
	normalizePackageStatusRecord(dir, &nextRec)
	if oldStatus == newStatus &&
		strings.TrimSpace(rec.Reason) == nextRec.Reason &&
		strings.TrimSpace(rec.Note) == nextRec.Note &&
		strings.TrimSpace(rec.BlockerClass) == nextRec.BlockerClass &&
		strings.TrimSpace(rec.Owner) == nextRec.Owner &&
		strings.TrimSpace(rec.NextAction) == nextRec.NextAction {
		return ""
	}
	writePackageStatusRecord(dir, nextRec)
	return fmt.Sprintf("package-status: auto-resolved %s -> %s (%s)", oldStatus, newStatus, packageLintIssueSummary(issues, 1))
}

func packageAutoResolveCleanStatus(dir string) string {
	rec := readPackageStatusFile(dir)
	oldStatus := strings.TrimSpace(strings.ToLower(rec.Status))
	if oldStatus != "not-ready" && oldStatus != "hold" {
		return ""
	}
	if !packageStatusWasAutoLintBlocked(rec) {
		return ""
	}
	if issues := packageLintIssuesForStatus(dir, "gated-review"); len(issues) > 0 {
		return ""
	}
	note := "AUTO: Gate-4 content complete: package-lint clean after prior package-lint QA hold; human red-team/portal review required before submit-ready"
	writePackageStatusFileWithReason(dir, "gated-review", note, packageStatusReasonLintAutoResolved)
	return fmt.Sprintf("package-status: auto-resolved %s -> gated-review (package-lint clean)", oldStatus)
}

func packageStatusWasAutoLintBlocked(rec packageStatusRecord) bool {
	if strings.TrimSpace(rec.Reason) == packageStatusReasonLintAutoBlocked {
		return true
	}
	return packageStatusLegacyAutoLintBlocked(rec.Note)
}

func packageStatusLegacyAutoLintBlocked(note string) bool {
	return strings.HasPrefix(strings.TrimSpace(note), "AUTO: package-lint blocked prior ")
}

type packageDoctorSweepResult struct {
	CheckedReady    int
	AutoResolved    []string
	ActiveLegacy    []string
	ScanUnavailable string
}

func (r packageDoctorSweepResult) readyDetail() string {
	if r.ScanUnavailable != "" {
		return r.ScanUnavailable
	}
	if len(r.AutoResolved) == 0 {
		return fmt.Sprintf("checked %d ready-ish package(s); 0 stale ready status", r.CheckedReady)
	}
	return fmt.Sprintf("checked %d ready-ish package(s); auto-resolved %d stale package(s): %s", r.CheckedReady, len(r.AutoResolved), strings.Join(r.AutoResolved, ", "))
}

func (r packageDoctorSweepResult) legacyDetail() string {
	if r.ScanUnavailable != "" {
		return r.ScanUnavailable
	}
	if len(r.ActiveLegacy) == 0 {
		return "0 active legacy package payload(s)"
	}
	return fmt.Sprintf("%d active legacy package payload(s): %s", len(r.ActiveLegacy), strings.Join(r.ActiveLegacy, ", "))
}

func packageDoctorSweepSubmissions(root string) packageDoctorSweepResult {
	var result packageDoctorSweepResult
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			result.ScanUnavailable = root + " absent"
			return result
		}
		result.ScanUnavailable = fmt.Sprintf("%s: %v", root, err)
		return result
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == "quarantine" {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		rec := readPackageStatusFile(dir)
		status := strings.TrimSpace(strings.ToLower(rec.Status))
		if auto := packageAutoResolveCleanStatus(dir); auto != "" {
			result.AutoResolved = append(result.AutoResolved, fmt.Sprintf("%s %s", entry.Name(), strings.TrimPrefix(auto, "package-status: ")))
			rec = readPackageStatusFile(dir)
			status = strings.TrimSpace(strings.ToLower(rec.Status))
		}
		if packageReadyishStatus(status) {
			result.CheckedReady++
			// Operator-set statuses may intentionally overrule mechanical lint
			// (e.g. Apple-requested follow-up that must stay in gated-review).
			// Skip auto-downgrade so the operator's decision is preserved.
			if strings.TrimSpace(rec.Reason) == packageStatusReasonOperatorSet {
				continue
			}
			if issues := packageLintIssuesForStatus(dir, status); len(issues) > 0 {
				if newStatus := packageProblematicStatusForIssues(issues); newStatus != "" {
					result.AutoResolved = append(result.AutoResolved, fmt.Sprintf("%s -> %s (%s)", entry.Name(), newStatus, packageLintIssueSummary(issues, 1)))
					_ = packageAutoResolveProblematicStatus(dir, issues)
				}
			}
		}
		// Refresh stale package-lint-auto-blocked hold notes so operator holds and
		// chain-component classifications are current instead of frozen to an old run.
		if status == "hold" && packageStatusWasAutoLintBlocked(rec) {
			if issues := packageLintIssuesForStatus(dir, status); len(issues) > 0 {
				if auto := packageAutoResolveProblematicStatus(dir, issues); auto != "" {
					result.AutoResolved = append(result.AutoResolved, fmt.Sprintf("%s %s", entry.Name(), strings.TrimPrefix(auto, "package-status: ")))
				}
			}
		}
		if packageActiveStatus(status) && packageHasLegacyPayloadShape(dir) {
			result.ActiveLegacy = append(result.ActiveLegacy, entry.Name())
		}
	}
	sort.Strings(result.AutoResolved)
	sort.Strings(result.ActiveLegacy)
	return result
}

func packageReadyishStatus(status string) bool {
	switch strings.TrimSpace(strings.ToLower(status)) {
	case "submit-ready", "triage-ready", "gated-review":
		return true
	default:
		return false
	}
}

var packageRedteamHoldDecisionRE = regexp.MustCompile(`(?im)^\s*Decision:\s*(HOLD|REJECT)\b`)

// packageReadinessDecisionConsistencyIssues flags status/red-team drift: a package
// whose PACKAGE_STATUS claims a ready-ish state (triage-ready/submit-ready) while its
// REDTEAM_CHECKLIST still records Decision: HOLD/REJECT. This is the cycle-f/cycle-h
// failure mode where a status cycle flips a package green while the red-team decision
// line still says hold. gated-review is deliberately excluded: it is itself a held
// "human decision needed" state, so a HOLD decision there is not a contradiction.
// Absence-safe: no checklist, or a SUBMIT/absent Decision line, yields no issue.
func packageReadinessDecisionConsistencyIssues(dir, status string) []string {
	switch strings.TrimSpace(strings.ToLower(status)) {
	case "triage-ready", "submit-ready":
	default:
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, "REDTEAM_CHECKLIST.txt"))
	if err != nil {
		return nil
	}
	m := packageRedteamHoldDecisionRE.FindStringSubmatch(string(raw))
	if m == nil {
		return nil
	}
	return []string{fmt.Sprintf(
		"REDTEAM_CHECKLIST.txt: PACKAGE_STATUS.json status=%s contradicts REDTEAM_CHECKLIST.txt Decision: %s; reconcile the red-team decision with the package status before a ready-ish state",
		strings.TrimSpace(strings.ToLower(status)), strings.ToUpper(m[1]))}
}

func packageActiveStatus(status string) bool {
	switch strings.TrimSpace(strings.ToLower(status)) {
	case "", "sent", "suppressed":
		return false
	default:
		return true
	}
}

func packageHasLegacyPayloadShape(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "report.txt")); err == nil {
		return true
	}
	if issues := packageLegacyRootPayloadIssues(dir); len(issues) > 0 {
		return true
	}
	if _, issues := packagePayloadDir(dir); len(issues) > 0 {
		return true
	}
	return false
}

func packageProblematicStatusForIssues(issues []string) string {
	return packageProblematicStatusForIssueRecords(packageLintIssueRecordsForMessages(issues))
}

func packageProblematicStatusForIssueRecords(records []packageLintIssue) string {
	if packageIssueRecordsAreNonBlockingWarnings(records) {
		return ""
	}
	// Terminal issues carry their own terminal status (suppressed, analyst-reject, etc.).
	// Respect that status instead of forcing everything into a human hold. A duplicate or
	// submitted-dead surface is not waiting on a human upload; it should be suppressed.
	for _, rec := range records {
		if rec.Terminal && rec.Status != "" {
			return rec.Status
		}
	}
	for _, rec := range records {
		if rec.Status == "hold" {
			return "hold"
		}
	}
	return "not-ready"
}

func packageIssuesAreNonBlockingWarnings(issues []string) bool {
	return packageIssueRecordsAreNonBlockingWarnings(packageLintIssueRecordsForMessages(issues))
}

func packageIssueRecordsAreNonBlockingWarnings(records []packageLintIssue) bool {
	if len(records) == 0 {
		return false
	}
	for _, rec := range records {
		if rec.Severity != "warning" {
			return false
		}
	}
	return true
}

func packageAutoResolveNote(oldStatus string, issues []string) string {
	return fmt.Sprintf("AUTO: package-lint blocked prior %s; %s", oldStatus, packageLintIssueSummary(issues, 3))
}

func packageLintIssueSummary(issues []string, limit int) string {
	if limit <= 0 || limit > len(issues) {
		limit = len(issues)
	}
	var parts []string
	for _, issue := range issues[:limit] {
		parts = append(parts, strings.TrimSpace(issue))
	}
	if len(issues) > limit {
		parts = append(parts, fmt.Sprintf("+%d more", len(issues)-limit))
	}
	return strings.Join(parts, "; ")
}

func recordPackageLintFeedbackIssues(dir string, issues []string) {
	cleanDir := filepath.Clean(dir)
	issueScope, ok := packageLintFeedbackIssueScopeDir(cleanDir)
	if !ok {
		return
	}
	// Quiet terminal packages are intentionally inactive (sent submissions,
	// duplicates, or policy-walled claims). Keep lint diagnostics visible to
	// direct audits, but do not turn expected incompleteness into repair debt.
	statusRec := readPackageStatusFile(cleanDir)
	status := statusRec.Status
	if packageStatusSuppressesPackageWork(statusRec) {
		return
	}
	if packageQuarantineResolved(cleanDir) {
		return
	}
	if packageQuarantineReasonOnlyNonPackageDir(cleanDir) {
		return
	}
	var cleanIssues []string
	for _, issue := range issues {
		issue = strings.TrimSpace(issue)
		if issue == "" {
			continue
		}
		cleanIssues = append(cleanIssues, issue)
	}
	if len(cleanIssues) == 0 {
		return
	}
	if packageLintIssuesAreNonActionableFeedback(status, cleanIssues) {
		return
	}
	_, _ = learning.RecordFeedbackIssue(learning.FeedbackIssue{
		Source:        "package-lint",
		Severity:      "FAIL",
		Label:         "submission package lint",
		Scope:         issueScope,
		Detail:        fmt.Sprintf("%s: %s", issueScope, packageLintIssueSummary(cleanIssues, 8)),
		Fingerprint:   "package:" + issueScope,
		ResolutionKey: "package-lint:" + issueScope,
		Context:       "Submission/package lint failed one or more rules. APPLEWORM must preserve every failing rule summarized in detail, inspect referenced evidence files, then either repair the bundle, quarantine it with a concrete reason plus structured metadata, or record why the issue is not auto-resolvable.",
		Reproduce:     fmt.Sprintf("appleworm-mem package-lint -dir %s", shellQuote(issueScope)),
		Resolver:      "inspect apple/REPORT.md, apple/EVIDENCE_MANIFEST.txt, apple/evidence/, COMPLETENESS.txt, and existing quarantine sidecars if present; repair missing or contradictory submission evidence or move to submissions/quarantine/<name>/ with QUARANTINE_REASON.txt plus QUARANTINE_META.json cause enum",
		Verify:        fmt.Sprintf("appleworm-mem package-lint -dir %s exits zero, or submissions/quarantine/<name>/QUARANTINE_REASON.txt names the failed rule evidence and QUARANTINE_META.json records the structured cause", shellQuote(issueScope)),
		Evidence:      packageLintEvidence(issueScope),
	})
}

func packageLintFeedbackIssueScope(dir string) bool {
	_, ok := packageLintFeedbackIssueScopeDir(dir)
	return ok
}

func packageLintFeedbackIssueScopeDir(dir string) (string, bool) {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "." || clean == "" {
		return "", false
	}
	parts := strings.Split(filepath.ToSlash(clean), "/")
	for i, part := range parts {
		if part != "submissions" {
			continue
		}
		if i+1 >= len(parts) {
			return "", false
		}
		if parts[i+1] == "quarantine" {
			if i+2 < len(parts) && i+3 == len(parts) && packageLintFeedbackPackageName(parts[i+2]) {
				return strings.Join(parts[i:i+3], "/"), true
			}
			return "", false
		}
		if i+2 == len(parts) && packageLintFeedbackPackageName(parts[i+1]) {
			return strings.Join(parts[i:i+2], "/"), true
		}
		return "", false
	}
	return "", false
}

func packageLintFeedbackPackageName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		return false
	}
	switch name {
	case "data", "learning", "quarantine", "work", "logs", "tmp":
		return false
	default:
		return true
	}
}

func packageQuarantineResolved(dir string) bool {
	if strings.TrimSpace(packageOptionalText(filepath.Join(dir, "QUARANTINE_REASON.txt"))) == "" {
		return false
	}
	if !packageQuarantineMetaFileValid(filepath.Join(dir, packageQuarantineMetaFilename)) {
		return false
	}
	for _, part := range strings.Split(filepath.ToSlash(filepath.Clean(dir)), "/") {
		if part == "quarantine" {
			return true
		}
	}
	return false
}

func packageQuarantineReasonOnlyNonPackageDir(dir string) bool {
	if !packageQuarantinePath(dir) {
		return false
	}
	if strings.TrimSpace(packageOptionalText(filepath.Join(dir, "QUARANTINE_REASON.txt"))) == "" {
		return false
	}
	return !packageQuarantineDirLooksLikePackage(dir)
}

func packageQuarantinePath(dir string) bool {
	for _, part := range strings.Split(filepath.ToSlash(filepath.Clean(dir)), "/") {
		if part == "quarantine" {
			return true
		}
	}
	return false
}

func packageLintEvidence(dir string) string {
	parts := []string{
		dir,
		filepath.Join(dir, packageApplePayloadDir),
		filepath.Join(dir, packageApplePayloadDir, "REPORT.md"),
		filepath.Join(dir, packageApplePayloadDir, "EVIDENCE_MANIFEST.txt"),
		filepath.Join(dir, packageQAStatusFilename),
		filepath.Join(dir, "COMPLETENESS.txt"),
		filepath.Join(dir, packageApplePayloadDir, "evidence"),
		filepath.Join(dir, "QUARANTINE_REASON.txt"),
		filepath.Join(dir, packageQuarantineMetaFilename),
	}
	return strings.Join(parts, "; ")
}

func packageLintIssues(dir string) []string {
	return packageLintIssuesForStatus(dir, "")
}

// packageIdentityMatchesSubmittedSurface decides terminal duplicate-suppression from the
// package TYPED identity only -- the submission directory base name plus the
// EVIDENCE_MANIFEST surface/strategy fields -- never the report body. Scanning REPORT.md
// prose (strings.Contains over the full text, or feeding it to the surface matcher)
// terminally suppressed a structurally DISTINCT finding merely because its report CITED a
// sibling ticket/package to argue non-duplication (ImageIO ETC OOB-write vs the sent ETC
// OOB-read). Per the HARD RULE a dedup gate keys off structured identity, not substrings.
func packageIdentityMatchesSubmittedSurface(dir string) bool {
	base := filepath.Base(dir)
	if i := strings.Index(base, "-"); i > 0 && len(base) > i+1 && submissionIDRe.MatchString(base[:i]) {
		base = base[i+1:]
	}
	// TYPED identity only: submission-dir base name + EVIDENCE_MANIFEST surface/strategy
	// fields. The report BODY is deliberately excluded -- scanning REPORT.md prose for a
	// submitted token terminally suppressed a distinct finding that merely CITED a sibling
	// ticket to argue non-duplication (ImageIO ETC OOB-write vs the sent ETC OOB-read).
	identity := strings.Join(append([]string{base}, packageStructuredIdentity(dir)...), "\n")
	return learning.IsSubmittedSurface(learning.AttemptResult{Surface: identity}) ||
		learning.IsSuppressedLead(learning.AttemptResult{Surface: identity, Note: identity}) ||
		packageTextMatchesDenylist(identity)
}

func packageLintIssuesForStatus(dir, statusOverride string) []string {
	return packageLintIssuesForStatusLead(dir, statusOverride, "")
}

// packageLintIssuesForStatusLead is packageLintIssuesForStatus with an explicit
// effective lead (the -lead a package-status write is about to persist), so the
// dedup-key guards evaluate the record being written, not the stale on-disk one.
func packageLintIssuesForStatusLead(dir, statusOverride, leadOverride string) []string {
	if !packageLintTarget(dir) {
		return nil
	}
	var issues []string
	payloadDir, payloadIssues := packagePayloadDir(dir)
	issues = append(issues, payloadIssues...)
	if _, err := os.Stat(filepath.Join(dir, "report.txt")); err == nil {
		issues = append(issues, "legacy root report.txt present; migrate upload content to apple/REPORT.md and refresh ZIP")
	}
	if _, err := os.Stat(filepath.Join(payloadDir, "report.txt")); err == nil {
		issues = append(issues, "legacy apple/report.txt present; migrate to apple/REPORT.md and refresh ZIP")
	}
	issues = append(issues, packageLegacyRootPayloadIssues(dir)...)
	reportPath, _ := packageReportPath(payloadDir)
	reportBytes, err := os.ReadFile(reportPath)
	if err != nil {
		issues = append(issues, fmt.Sprintf("apple/REPORT.md: %v", err))
		issues = append(issues, packageRootZipIssues(dir)...)
		return issues
	}
	report := string(reportBytes)
	combined := report
	manifestPath := filepath.Join(payloadDir, "EVIDENCE_MANIFEST.txt")
	manifestBytes, manifestErr := os.ReadFile(manifestPath)
	manifest := string(manifestBytes)
	manifestStatus := strings.TrimSpace(statusOverride)
	if manifestStatus == "" {
		manifestStatus = readPackageStatusFile(dir).Status
	}
	if strings.EqualFold(manifestStatus, "sent") {
		if manifestErr != nil {
			issues = append(issues, fmt.Sprintf("apple/EVIDENCE_MANIFEST.txt: missing: %v", manifestErr))
		} else if strings.TrimSpace(manifest) == "" {
			issues = append(issues, "apple/EVIDENCE_MANIFEST.txt: empty")
		}
	}
	if regexp.MustCompile(`\bEDIT\b`).MatchString(combined) {
		issues = append(issues, packageReportEditPlaceholderIssue)
	}
	// Claim guard: every other check here is structural (files exist, ZIP present, manifest
	// bijective). project_kctl_reg_list_kaslr_leak passed all of them and was still false. Read the
	// evidence files and test the report's claims against them.
	issues = append(issues, ClaimGuardIssues(report, packageEvidenceText(payloadDir))...)
	// Lead-key dedup integrity (2026-12-17): packageLeadKeys dedups packages by the
	// Lead field, so a Lead that is a package-dir path (submissions/<id>-... or a bare
	// <mint-id>- basename) is never a valid dedup key -- it is unique per package and
	// silently defeats dedup, which is how one PackageKit finding got packaged five times.
	// Surface it (default-open) instead of letting it rot as a silent dedup miss.
	effLead := strings.TrimSpace(leadOverride)
	if effLead == "" {
		effLead = strings.TrimSpace(readPackageStatusFile(dir).Lead)
	}
	if lead := effLead; packageLeadKeyIsDirPath(lead) {
		issues = append(issues, fmt.Sprintf("PACKAGE_STATUS.json: Lead %q is a package-dir path, not a semantic lead key; packageLeadKeys dedups on Lead, so a path value defeats dedup (one finding packaged N times). Set a semantic lead key (reachable-parser:... or the finding stable slug).", lead))
	}

	payloadText := combined + "\n" + manifest
	low := strings.ToLower(payloadText)
	if strings.Contains(payloadText, "FLAG_NOT_CAPTURED") || strings.Contains(low, "target flag: not applicable") || strings.Contains(low, "target_flag=not_applicable") {
		issues = append(issues, "apple/REPORT.md: exposes uncaptured/not-applicable Target Flag")
	}
	status := strings.TrimSpace(statusOverride)
	if status == "" {
		statusRec := readPackageStatusFile(dir)
		status = statusRec.Status
		if statusRec.RawStatus != "" && statusRec.Status == "" {
			issues = append(issues, fmt.Sprintf("PACKAGE_STATUS.json: unknown status %q", statusRec.RawStatus))
		}
	}
	issues = append(issues, packageReadyLabResourceRequirementIssues(readPackageStatusFile(dir), status)...)
	if packageReadyishStatus(status) {
		// Gate #2 (patch-sufficiency on promotion): a finding whose lead carries a CVE id is a
		// patched-dup-lineage candidate; a review-ready promotion must not proceed without a
		// sufficient current-build patch-sufficiency row -- the SAME typed gate escalate-submit
		// enforces (single source: learning.PatchSufficiency*), extended to this transition.
		// A CVE number is not a patch check. Non-disruptive: only CVE-lead packages trip it.
		if effLead != "" && learning.PatchSufficiencyGateApplies(effLead, false) {
			psBuild := strings.TrimSpace(readPackageStatusFile(dir).RequiredBuild)
			if psBuild == "" {
				psBuild = learning.CurrentHostBuild()
			}
			if ok, _ := learning.PatchSufficiencyVerified(effLead, psBuild); !ok {
				issues = append(issues, fmt.Sprintf("PACKAGE_STATUS.json: lead %q carries a CVE id (patched-dup lineage) but has no sufficient patch-sufficiency row on build %q; record one (appleworm-mem patch-sufficiency record -lead %s -build %s -verdict sufficient -patch-present -incomplete-fix-swept) before promotion -- a CVE number is not a patch check.", effLead, psBuild, effLead, psBuild))
			}
		}
		if zipPath, ok := packageSingleRootZip(dir); ok {
			issues = append(issues, packageZipPayloadParityIssues(dir, zipPath)...)
		}
	}
	issues = append(issues, packageEvidenceManifestIssues(payloadDir, status)...)
	// A wall on the lead must reach the package: the escalation ledger and the package are
	// separate stores, so a walled lead used to leave its package sitting at gated-review.
	issues = append(issues, WalledPackageIssues(dir, filepath.Base(strings.TrimRight(dir, "/")), status,
		learning.ListEscalations("walled"))...)
	issues = append(issues, packageReportGuidelineIssues(report)...)
	issues = append(issues, packageOverclaimImpactIssues("apple/REPORT.md", report, packageClaimsForPayload(payloadDir))...)
	issues = append(issues, packageAppleFacingTemplateIssues("apple/EVIDENCE_MANIFEST.txt", manifest)...)
	issues = append(issues, packageAppleFacingReadabilityIssues("apple/EVIDENCE_MANIFEST.txt", manifest)...)
	referenceText := combined + "\n" + manifest
	for _, name := range []string{"README.md", "README.txt"} {
		readmeBytes, readErr := os.ReadFile(filepath.Join(payloadDir, name))
		if readErr != nil {
			continue
		}
		readme := string(readmeBytes)
		issues = append(issues, packageAppleFacingTemplateIssues("apple/"+name, readme)...)
		issues = append(issues, packageAppleFacingReadabilityIssues("apple/"+name, readme)...)
		issues = append(issues, packageOverclaimImpactIssues("apple/"+name, readme, packageClaimsForPayload(payloadDir))...)
		issues = append(issues, packageHedgedImpactIssues("apple/"+name, readme)...)
		referenceText += "\n" + readme
	}
	issues = append(issues, packageAppleFacingPoCBrandingIssues(payloadDir)...)
	issues = append(issues, packageAppSandboxXcodeProjectIssues(payloadDir, combined+"\n"+manifest, status)...)
	issues = append(issues, packageAppSandboxDocRevLoopbackIssues(payloadDir, combined+"\n"+manifest)...)
	issues = append(issues, packageAppSandboxLowValueProtectedBytesIssues(payloadDir, combined+"\n"+manifest)...)
	issues = append(issues, packageAppSandboxTypedImpactIssues(payloadDir, combined+"\n"+manifest)...)
	issues = append(issues, packageSandboxExecSimulationIssues(payloadDir, combined+"\n"+manifest)...)
	issues = append(issues, packageXcodePoCPlaceholderIssues(payloadDir, combined+"\n"+manifest)...)
	reviewText := packageLintReviewText(dir, payloadDir, combined, manifest)
	if packageTargetFlagPrivescContradiction(packageClaimsForPayload(payloadDir), reviewText) {
		if packageHasCapturedTargetFlag(packageClaimsForPayload(payloadDir), reviewText) {
			issues = append(issues, "target-flag: stale package status/checklist contradicts captured commpage-user evidence; audit capture provenance, remove old not_applicable/capture-required text, update package review docs, refresh ZIP only if report/manifest/README changed")
		} else {
			issues = append(issues, "target-flag: user-level privilege escalation/root code execution package marked not_applicable; capture a Commpage Target Flag crash log or record an explicit lower-tier exception")
		}
	}
	issues = append(issues, packageCrashArtifactIssues(payloadDir)...)
	issues = append(issues, packageTargetFlagRungDomainIssues(dir, payloadDir, packageClaimsForPayload(payloadDir), reviewText)...)
	issues = append(issues, packageRecoverableDoSNegIssues(payloadDir, packageClaimsForPayload(payloadDir))...)
	if packageHasCapturedTargetFlag(packageClaimsForPayload(payloadDir), reviewText) {
		if bad, why := packageTargetFlagSelfReadFabrication(payloadDir); bad {
			issues = append(issues, "target-flag INVALID (self-read fabrication): "+why)
		}
		if packageTargetFlagCommpageFedInput(payloadDir) {
			issues = append(issues, "target-flag INVALID (invalid provenance): commpage target value is read and embedded into attacker input")
		}
		issues = append(issues, packageTargetFlagNonUniqueValueIssues(payloadDir)...)
	}
	if !packageTextNamesRuntimeArtifact(combined) {
		issues = append(issues, "apple/REPORT.md: no Gate-0 runtime artifact named (.ips/.crash/.panic or marker-bearing log/txt/json/plist)")
	}
	issues = append(issues, packageRootZipIssues(dir)...)
	issues = append(issues, packageEvidencePollutionIssues(manifest, combined)...)
	issues = append(issues, packageMissingReferencedFiles(payloadDir, combined)...)
	issues = append(issues, packageMissingManifestReferencedFiles(payloadDir, manifest)...)
	issues = append(issues, packageZipReferencedFileIssues(dir, referenceText)...)
	issues = append(issues, packageClaimedPoCSourceIssues(payloadDir, report)...)
	issues = append(issues, packagePoCProofIssues(payloadDir)...)
	issues = append(issues, packageCompletenessMissingIssues(dir, status)...)
	if packageStatusRequiresValidation(status) {
		issues = append(issues, packageSubmitReadyQAIssues(dir, combined, manifest)...)
	}
	issues = append(issues, packageReadinessDecisionConsistencyIssues(dir, status)...)
	addendumIssues, addendumBaseValid := packageAddendumBaseIssues(dir, status)
	issues = append(issues, addendumIssues...)
	if !addendumBaseValid {
		issues = append(issues, packageDuplicateAppleReportIssues(dir, status, combined)...)
	}
	if packageIdentityMatchesSubmittedSurface(dir) && !addendumBaseValid {
		issues = append(issues, "apple/REPORT.md: matches submitted/dead surface denylist")
	}
	if issue := packageYieldIssueForDir(dir, combined); issue != "" {
		issues = append(issues, issue)
	}
	if issue := packageAnalystIssue(payloadDir, combined); issue != "" {
		issues = append(issues, issue)
	}
	return issues
}

func packageLintTarget(dir string) bool {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return true
	}
	if packageLintAggregateRoot(dir) {
		return false
	}
	if regexp.MustCompile(`^\d{10,}-`).MatchString(filepath.Base(filepath.Clean(dir))) {
		return true
	}
	for _, marker := range []string{
		packageApplePayloadDir,
		packageStatusJSONFilename,
		packageQAStatusFilename,
		"COMPLETENESS.txt",
		"REPORT.md",
		"report.txt",
		"EVIDENCE_MANIFEST.txt",
		"QUARANTINE_REASON.txt",
		packageQuarantineMetaFilename,
	} {
		if _, err := os.Lstat(filepath.Join(dir, marker)); err == nil {
			return true
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.EqualFold(filepath.Ext(entry.Name()), ".zip") {
			return true
		}
	}
	return false
}

func packageLintAggregateRoot(dir string) bool {
	parts := strings.Split(filepath.ToSlash(filepath.Clean(strings.TrimSpace(dir))), "/")
	if len(parts) == 0 {
		return false
	}
	last := parts[len(parts)-1]
	if last == "submissions" {
		return true
	}
	return last == "quarantine" && len(parts) >= 2 && parts[len(parts)-2] == "submissions"
}

func packagePayloadDir(dir string) (string, []string) {
	payloadDir := filepath.Join(dir, packageApplePayloadDir)
	info, err := os.Stat(payloadDir)
	if err != nil {
		return payloadDir, []string{"package payload: missing apple/ upload directory"}
	}
	if !info.IsDir() {
		return payloadDir, []string{"package payload: apple/ is not a directory"}
	}
	return payloadDir, nil
}

func packageEvidenceManifestIssues(payloadDir, status string) []string {
	switch strings.TrimSpace(strings.ToLower(status)) {
	case "sent":
	default:
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(payloadDir, "EVIDENCE_MANIFEST.txt"))
	if err != nil {
		return []string{"EVIDENCE_MANIFEST.txt missing"}
	}
	if strings.TrimSpace(string(raw)) == "" {
		return []string{"EVIDENCE_MANIFEST.txt empty"}
	}
	return nil
}

func packageLegacyRootPayloadIssues(dir string) []string {
	var issues []string
	for _, name := range []string{"REPORT.md", "README.md", "README.txt", "EVIDENCE_MANIFEST.txt", "comment.txt"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			if name == "comment.txt" {
				issues = append(issues, "legacy root comment.txt present; remove legacy portal-comment sidecar and refresh ZIP")
				continue
			}
			issues = append(issues, fmt.Sprintf("legacy root %s present; move Apple-facing upload content under apple/ and refresh ZIP", name))
		}
	}
	for _, name := range []string{"evidence", "poc", "xcode-poc"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && info.IsDir() {
			issues = append(issues, fmt.Sprintf("legacy root %s/ present; move Apple-facing upload content under apple/%s/ and refresh ZIP", name, name))
		}
	}
	return issues
}

func packageOptionalText(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

func packageLintReviewText(dir, payloadDir, combined, manifest string) string {
	parts := []string{combined, manifest}
	// QA_STATUS.json is deliberately NOT scanned as prose. It is the STRUCTURED claims
	// source, already parsed by packageClaimsForPayload, and its own key names collide
	// with the keyword matchers below: a package that honestly declares
	// "user_privesc": false made packageClaimsUserLevelPrivescProse match on the
	// substring "privesc" inside the key, so declaring a claim truthfully FIRED the gate
	// while declaring nothing passed it. Feeding a structured file back through a
	// substring scan defeats the point of having the structured field.
	for _, name := range []string{"README.md", "README.txt", "COMPLETENESS.txt", "REDTEAM_CHECKLIST.txt", packageStatusJSONFilename} {
		if text := packageOptionalText(filepath.Join(dir, name)); text != "" {
			parts = append(parts, text)
		}
		if text := packageOptionalText(filepath.Join(payloadDir, name)); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n")
}

func packageTargetFlagPrivescContradiction(claims *packageClaims, text string) bool {
	low := strings.ToLower(text)
	if !packageTextHasTargetFlagNotApplicable(claims, low) {
		return false
	}
	return packageClaimsUserLevelPrivesc(claims, low).Value
}

// packageTargetFlagState resolves the package's Target-Flag state from the typed
// claims.target_flag enum (captured | not_applicable | not_captured), falling back to the
// prose scans. Wording used to be the only source, so a report that said "captured" in a
// sentence about something else tripped the captured gate, and a reworded disposition
// silently stopped tripping the not_applicable gate.
func packageTargetFlagState(claims *packageClaims, text string) (captured, notApplicable packageClaimResolution) {
	low := strings.ToLower(text)
	var capPtr, naPtr *bool
	if claims != nil {
		switch strings.ToLower(strings.TrimSpace(claims.TargetFlag)) {
		case "captured":
			t, f := true, false
			capPtr, naPtr = &t, &f
		case "not_applicable", "not-applicable", "not applicable":
			f, t := false, true
			capPtr, naPtr = &f, &t
		case "not_captured", "not-captured", "not captured":
			f1, f2 := false, false
			capPtr, naPtr = &f1, &f2
		}
	}
	captured = packageResolveClaim(capPtr, packageHasCapturedTargetFlagProse(text), "target_flag=captured")
	notApplicable = packageResolveClaim(naPtr, packageTextHasTargetFlagNotApplicableProse(low), "target_flag=not_applicable")
	return captured, notApplicable
}

func packageHasCapturedTargetFlag(claims *packageClaims, text string) bool {
	captured, _ := packageTargetFlagState(claims, text)
	return captured.Value
}

func packageTextHasTargetFlagNotApplicable(claims *packageClaims, low string) bool {
	_, na := packageTargetFlagState(claims, low)
	return na.Value
}

func packageTextHasTargetFlagNotApplicableProse(low string) bool {
	for _, line := range strings.Split(low, "\n") {
		if packageLineSaysTargetFlagNotApplicable(line) {
			return true
		}
	}
	return false
}

func packageLineSaysTargetFlagNotApplicable(low string) bool {
	if packageLineWarnsAgainstTargetFlagNotApplicable(low) {
		return false
	}
	return regexp.MustCompile(`\btarget[_ -]?flag\s*[:=]\s*not[_ -]?applicable\b`).MatchString(low) ||
		packageLineHasTargetFlagNotApplicable(low)
}

func packageLineHasTargetFlagNotApplicable(low string) bool {
	return containsAny(low, "target flag", "target_flag", "target-flag") &&
		containsAny(low, "not_applicable", "not applicable", "not-applicable")
}

func packageLineWarnsAgainstTargetFlagNotApplicable(low string) bool {
	return containsAny(low,
		"should not be marked",
		"should not marked",
		"must not be marked",
		"must not marked",
		"do not mark",
		"don't mark",
		"not be marked",
		"never mark",
	)
}

// packageCrashArtifactIssues validates EVERY crash artifact in the payload with the shared
// IPS parser, keyed off its structured fields rather than the artifact's filename.
//
// A submission shipped a Gate-0 crash that was the PoC's own harness faulting at 0x3ca, and
// Apple closed it: the crash faulted in the harness, not in a distinct victim across a
// boundary. Both defects were already computable here - ips.Parse reports SelfHarness=true
// and Verdict="null-deref-dos" for that exact file - but the only self-inflicted check was
// reached via strings.Contains(filename, "targetflag"), so an artifact named crash_<n>.ips
// was never examined. Gating on a filename substring instead of the parsed artifact is the
// defect the core rulebook forbids; this is the structured replacement.
func packageCrashArtifactIssues(payloadDir string) []string {
	var issues []string
	for _, a := range packageParsedCrashArtifacts(payloadDir) {
		r := a.Report
		if r.SelfHarness {
			issues = append(issues, fmt.Sprintf(
				"%s: crash artifact faults inside our own harness (procName=%q procPath=%q); Gate-0 needs a DISTINCT victim that received the input across a boundary",
				a.Rel, r.Proc, r.ProcPath))
		}
		if ips.VerdictProvesNoPrimitive(r.Verdict) {
			issues = append(issues, fmt.Sprintf(
				"%s: crash artifact is %s (far=%s) - %s; it cannot back a memory-corruption claim",
				a.Rel, r.Verdict, r.FAR, r.Reason))
		}
	}
	sort.Strings(issues)
	return issues
}

// packageTargetFlagSelfReadFabrication auto-detects the GATE-0b-banned commpage "self-read
// jump" fabrication: a claimed commpage-user code-exec Target Flag whose crash faults inside a
// binary the PoC ITSELF built (the .ips procName equals a `-o <name>` compile target in the
// package's own evidence), reading _COMM_PAGE_ASB_TARGET_ADDRESS in-process and jumping. A
// valid ASB code-exec capture must fault inside a REAL victim hijacked via a primitive, never
// the attacker's own payload (PackageKit asb_jump_root, 2026-07-16; cf. OE900000000026/cche).
func packageTargetFlagSelfReadFabrication(payloadDir string) (bool, string) {
	evDir := filepath.Join(payloadDir, "evidence")
	entries, err := os.ReadDir(evDir)
	if err != nil {
		return false, ""
	}
	procRe := regexp.MustCompile(`"procName"\s*:\s*"([^"]+)"`)
	builtRe := regexp.MustCompile(`-o\s+([A-Za-z0-9_./-]+)`)
	var procNames []string
	built := map[string]bool{}
	commpageSelfRead := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		b, rerr := os.ReadFile(filepath.Join(evDir, e.Name()))
		if rerr != nil {
			continue
		}
		text := string(b)
		if strings.HasSuffix(name, ".ips") {
			for _, m := range procRe.FindAllStringSubmatch(text, -1) {
				procNames = append(procNames, m[1])
			}
		}
		if strings.HasSuffix(name, ".c") || strings.HasSuffix(name, ".sh") || strings.HasSuffix(name, ".txt") {
			for _, m := range builtRe.FindAllStringSubmatch(text, -1) {
				built[filepath.Base(m[1])] = true
			}
			low := strings.ToLower(text)
			if containsAny(low, "_comm_page_asb_target_address", "0xfffffc328", "commpage") &&
				containsAny(low, "jump", "function pointer", "casts/jumps", "dereferenc") {
				commpageSelfRead = true
			}
		}
	}
	for _, pn := range procNames {
		lpn := strings.ToLower(pn)
		if built[pn] || built[filepath.Base(pn)] {
			return true, fmt.Sprintf("commpage-user code-exec flag faults in the PoC's OWN built binary %q (self-inflicted, not a distinct hijacked victim); GATE-0b self-read fabrication - set target_flag=not_applicable", pn)
		}
		if (strings.HasPrefix(lpn, "asb_") || strings.HasPrefix(lpn, "targetflag")) && commpageSelfRead {
			return true, fmt.Sprintf("commpage-user code-exec flag faults in attacker payload %q reading _COMM_PAGE_ASB_TARGET_ADDRESS in-process and jumping; GATE-0b self-read fabrication - set target_flag=not_applicable", pn)
		}
	}
	return false, ""
}

// targetFlagKernelImagePaths returns the shipping kernel images the uniqueness audit scans.
// Overridable in tests; never hardcodes a build or a flag value.
var targetFlagKernelImagePaths = defaultTargetFlagKernelImagePaths

func defaultTargetFlagKernelImagePaths() []string {
	var out []string
	if info, err := os.Stat("/System/Library/Kernels/kernel"); err == nil && !info.IsDir() {
		out = append(out, "/System/Library/Kernels/kernel")
	}
	matches, _ := filepath.Glob("/System/Volumes/Preboot/*/restore/kernelcache.release*")
	for _, m := range matches {
		if info, err := os.Stat(m); err == nil && !info.IsDir() {
			out = append(out, m)
		}
	}
	return out
}

var targetFlagClaimedValueRe = regexp.MustCompile(`0x([0-9a-fA-F]{16})\b`)

// packageTargetFlagClaimedValues harvests the 64-bit values a package presents as the captured
// Target Flag. Only hex tokens on a flag-bearing line are considered, so unrelated addresses in
// a crash log are not audited as flag values. The token set must include the canonical
// capture-trace keys the auto-capture audit emits (LEAKED_TARGET_ADDRESS=, PRIMITIVE_LEAKED_ADDRESS=,
// and the `value=` on a TARGET_ADDRESS_FILE_READ line): those files carry the actual leaked value,
// while REPORT.md may state FLAG_CAPTURED=commpage-user WITHOUT the value inline. Omitting them let
// a kernel-constant capture ship unaudited (sent pkg 1789022490/OE9000000000073, whose value lived
// only in flag-r*/PRIMITIVE_TRACE.txt), since the uniqueness guard never saw the value at all.
// These are specific key names, not generic address tokens, so .ips crash addresses stay unaudited.
func packageTargetFlagClaimedValues(payloadDir string) []uint64 {
	seen := map[uint64]bool{}
	var out []uint64
	consider := func(text string) {
		for _, line := range strings.Split(text, "\n") {
			low := strings.ToLower(line)
			if !containsAny(low, "flag_captured", "captured_value", "full64", "target_value", "target flag", "target-flag", "leaked=", "asb_target", "leaked_target_address", "primitive_leaked_address", "target_address_file_read") {
				continue
			}
			for _, m := range targetFlagClaimedValueRe.FindAllStringSubmatch(line, -1) {
				var v uint64
				if _, err := fmt.Sscanf(m[1], "%x", &v); err != nil {
					continue
				}
				// Uniform/degenerate words carry no provenance signal.
				if v == 0 || v == ^uint64(0) {
					continue
				}
				if !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
		}
	}
	_ = filepath.WalkDir(payloadDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".md", ".txt", ".log", ".json", ".c", ".sh", ".zsh":
		default:
			return nil
		}
		info, statErr := entry.Info()
		if statErr != nil || info.Size() > 8<<20 {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr == nil {
			consider(string(raw))
		}
		return nil
	})
	return out
}

// packageTargetFlagNonUniqueValueIssues rejects a claimed commpage Target Flag whose value is a
// STATIC CONSTANT of the shipping kernel image. Apple's capture semantics require a value the
// attacker could not otherwise obtain; a word that is compiled into /System/Library/Kernels/kernel
// is identical on every machine of that build and is readable by any local process (and by the
// triager) without any primitive at all, so matching it proves nothing about a boundary-crossing
// read. Measured on 27.0/26A5425a: the four words at _COMM_PAGE 0x320-0x338 on a bare-metal host
// occur verbatim in the kernel Mach-O, and one of them equals a packaged "FLAG_CAPTURED" value
// captured inside a separate VM guest. This is the OE900000000026 rejection class expressed as a
// non-unique flag rather than an embedded one; the loopback/self-read detectors cannot see it.
func packageTargetFlagNonUniqueValueIssues(payloadDir string) []string {
	values := packageTargetFlagClaimedValues(payloadDir)
	if len(values) == 0 {
		return nil
	}
	images := targetFlagKernelImagePaths()
	if len(images) == 0 {
		return nil
	}
	needles := map[uint64][][]byte{}
	for _, v := range values {
		le := make([]byte, 8)
		be := make([]byte, 8)
		for i := 0; i < 8; i++ {
			le[i] = byte(v >> (8 * i))
			be[i] = byte(v >> (8 * (7 - i)))
		}
		needles[v] = [][]byte{le, be}
	}
	var issues []string
	reported := map[uint64]bool{}
	for _, img := range images {
		data, err := os.ReadFile(img)
		if err != nil {
			continue
		}
		for v, cands := range needles {
			if reported[v] {
				continue
			}
			for _, needle := range cands {
				if bytes.Contains(data, needle) {
					reported[v] = true
					issues = append(issues, fmt.Sprintf("target-flag INVALID (non-unique flag value): claimed captured value 0x%016x occurs verbatim as a static constant in the shipping kernel image %s, so it is identical on every machine of this build and readable by any local process without the primitive; capture a per-target/per-boot unique flag or set target_flag=not_applicable and rest the finding on the underlying primitive", v, img))
					break
				}
			}
		}
	}
	sort.Strings(issues)
	return issues
}

func packageTargetFlagCommpageFedInput(payloadDir string) bool {
	var evidenceText strings.Builder
	for _, root := range []string{filepath.Join(payloadDir, "evidence"), filepath.Join(payloadDir, "poc")} {
		_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return nil
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".c", ".cc", ".cpp", ".m", ".mm", ".sh", ".txt":
			default:
				return nil
			}
			info, statErr := entry.Info()
			if statErr != nil || info.Size() > 2<<20 {
				return nil
			}
			raw, readErr := os.ReadFile(path)
			if readErr == nil {
				evidenceText.WriteString(strings.ToLower(filepath.Base(path)))
				evidenceText.WriteByte('\n')
				evidenceText.Write(raw)
				evidenceText.WriteByte('\n')
			}
			return nil
		})
	}
	low := strings.ToLower(evidenceText.String())
	readsTarget := containsAny(low,
		"_comm_page_asb_target_value",
		"base + 0x320",
		"base+0x320",
		"0xfffffc320",
	)
	embedsTarget := containsAny(low, "asb_value", "asb target value") &&
		containsAny(low, "xpc_dictionary_set_data", "fread(", "memcpy(", "write(")
	return readsTarget && embedsTarget
}

func packageHasCapturedTargetFlagProse(text string) bool {
	low := strings.ToLower(text)
	if strings.Contains(low, "flag_captured") {
		return true
	}
	if !strings.Contains(low, "captured") {
		return false
	}
	return regexp.MustCompile(`\btarget[_ -]?flag\s*[:=]\s*(?:commpage[_ -]?user|commpage-user|commpage)\b`).MatchString(low) ||
		strings.Contains(low, "target flag capture") ||
		strings.Contains(low, "target-flag capture")
}

// packageClaimsUserLevelPrivesc prefers the package's structured claim and falls back to the prose scan.
// The fallback is reported by packageClaimDriftIssues so the producer gets a typed field.
func packageClaimsUserLevelPrivesc(claims *packageClaims, text string) packageClaimResolution {
	var structured *bool
	if claims != nil {
		structured = claims.UserPrivesc
	}
	return packageResolveClaim(structured, packageClaimsUserLevelPrivescProse(text), "user_privesc")
}

func packageClaimsUserLevelPrivescProse(low string) bool {
	// Defence in depth: strip the structured claim key names before keyword matching. If any
	// caller ever feeds QA_STATUS.json / APPLEWORM_PACKAGE.json text in here again, the key
	// "user_privesc" must not match the "privesc" keyword below -- otherwise declaring a
	// claim HONESTLY as false fires the gate while declaring nothing passes it.
	for _, k := range []string{"user_privesc", "\"user_privesc\"", "app_sandbox_reach", "protected_bytes_read", "impact_ceiling_reached"} {
		low = strings.ReplaceAll(low, k, "")
	}
	return containsAny(low,
		"local privilege escalation",
		"privilege escalation",
		"privesc",
		"standard user -> root",
		"standard user to root",
		"uid=0(root)",
		"root code execution",
		"root-code-exec",
		"root code-exec",
		"/library/launchdaemons",
		"launchdaemon",
		"elevation privilege",
	)
}

// packageCaptureSIPModeQAIssues resolves the SIP-on QA gate from the typed capture_sip_mode
// field. It returns decided=false when the package predates the field so the prose fallback
// still runs.
func packageCaptureSIPModeQAIssues(dir string) ([]string, bool) {
	status, ok := packageSIPOffOnlyWaiverStatus(dir)
	if !ok {
		return nil, false
	}
	switch strings.ToLower(strings.TrimSpace(status.CaptureSIPMode)) {
	case "conflicted":
		return []string{"submit-ready: QA_STATUS.json capture_sip_mode=conflicted; packaged runtime evidence disagrees on the capture-run SIP posture, resolve it before submit"}, true
	case "sip-on":
		if !packageZipHasSIPOnQAEvidence(dir) {
			return []string{"submit-ready: root ZIP missing SIP-on QA evidence; refresh ZIP after adding the SIP-enabled verification artifact"}, true
		}
		// A SIP-on heap-disclosure claim (protected_bytes_read) is submit-ready only if the SIP-on
		// run reproduced the IMPACT, not just the primitive. The guard-fill oracle the capture
		// scripts emit records FOREIGN_MARKER_HIT=<n>; a present-but-zero marker means only the
		// attacker's own oversized filler (loopback) came back under SIP-on.
		if status.Claims != nil && packageBoolClaimTrue(status.Claims.ProtectedBytesRead) {
			if confirmed, decided, _ := packageSIPOnLeakImpactConfirmed(dir, status.Claims); decided && !confirmed {
				return []string{"submit-ready: SIP-on capture reproduced the primitive but not the impact — protected_bytes_read is claimed but the SIP-on run did not capture attacker-disjoint foreign content (e.g. FOREIGN_MARKER_HIT=0, only the oversized-field loopback reproduced under SIP-on); set claims.sipon_impact_confirmed=true only once a SIP-on run captures foreign heap"}, true
			}
		}
		return nil, true
	}
	return nil, false
}

// packageSIPOnLeakImpactConfirmed decides whether a SIP-on capture reproduced the leak/disclosure
// IMPACT (attacker-disjoint foreign content), not merely the primitive. The structured claim wins;
// the fallback reads the guard-fill oracle marker the capture scripts already emit
// (FOREIGN_MARKER_HIT=<n>): any n>=1 confirms, a present-but-zero marker refutes, and no marker at
// all is unknown (decided=false) so legacy packages that proved SIP-on impact another way do not
// regress.
func packageSIPOnLeakImpactConfirmed(dir string, claims *packageClaims) (confirmed, decided, structured bool) {
	if claims != nil && claims.SIPOnImpactConfirmed != nil {
		return *claims.SIPOnImpactConfirmed, true, true
	}
	hit, zero := packageForeignMarkerSignal(packageSubmissionQAText(dir))
	switch {
	case hit:
		return true, true, false
	case zero:
		return false, true, false
	default:
		return false, false, false
	}
}

// packageForeignMarkerSignal scans capture evidence for the guard-fill oracle's typed
// FOREIGN_MARKER_HIT=<n> line. hit is true when any occurrence is >=1; zero is true when the marker
// appears only with the value 0 (SIP-on primitive reproduced, impact did not).
func packageForeignMarkerSignal(text string) (hit, zero bool) {
	for _, seg := range strings.Split(strings.ToLower(text), "foreign_marker_hit=")[1:] {
		n := 0
		for n < len(seg) && seg[n] >= '0' && seg[n] <= '9' {
			n++
		}
		if n == 0 {
			continue
		}
		if seg[:n] == "0" {
			zero = true
		} else {
			hit = true
		}
	}
	if hit {
		zero = false
	}
	return
}

func packageSubmitReadyQAIssues(dir, combined, manifest string) []string {
	var issues []string
	issues = append(issues, packageSubmitReadyImpactClaimIssues(dir)...)
	// Structured signal first: the packager records the capture RUN's SIP posture as a typed
	// field. Prose scanning stays only as the fallback for packages written before that field.
	if sipIssues, decided := packageCaptureSIPModeQAIssues(dir); decided {
		return append(issues, sipIssues...)
	}
	qaText := combined + "\n" + manifest + "\n" + packageSubmissionQAText(dir)
	if packageHasSIPOnQAEvidenceText(qaText) {
		if !packageZipHasSIPOnQAEvidence(dir) {
			issues = append(issues, "submit-ready: root ZIP missing SIP-on QA evidence; refresh ZIP after adding the SIP-enabled verification artifact")
		}
		return issues
	}
	if waiverIssues := packageSIPOffOnlyWaiverIssues(dir); len(waiverIssues) == 0 {
		status, ok := packageSIPOffOnlyWaiverStatus(dir)
		if !ok || !packageZipHasSIPOffOnlyWaiverEvidence(dir, status) {
			issues = append(issues, "submit-ready: root ZIP missing SIP-off-only waiver Evidence artifact(s); refresh ZIP after adding the referenced evidence")
		}
		return issues
	} else {
		issues = append(issues, waiverIssues...)
	}
	if len(issues) == 0 {
		issues = append(issues, "submit-ready: root ZIP missing SIP-on QA evidence; refresh ZIP after adding the SIP-enabled verification artifact")
	}
	return issues
}

type packageQAStatus struct {
	SIPMode string `json:"sip_mode"`
	// CaptureSIPMode is the SIP posture of the RUN that produced the runtime artifact
	// (sip-on | sip-off | conflicted | unknown), derived by the packager from typed markers in
	// the packaged evidence. It is deliberately separate from the packaging host's posture:
	// the runtime host packages with SIP off while verify-vm guests capture with SIP on, so a
	// host-derived stamp made every VM capture read as SIP-disabled against its own evidence.
	CaptureSIPMode       string         `json:"capture_sip_mode,omitempty"`
	SIPModeSource        string         `json:"sip_mode_source,omitempty"`
	PackagingHostSIPMode string         `json:"packaging_host_sip_mode,omitempty"`
	Reason               string         `json:"reason,omitempty"`
	Evidence             []string       `json:"evidence,omitempty"`
	Claims               *packageClaims `json:"claims,omitempty"`
}

// packageClaims is the STRUCTURED declaration of what a submission asserts. The gates below
// used to decide tier, Target-Flag state and boundary by matching phrases in REPORT.md prose,
// which the core rulebook forbids: reword the report and the gate silently stops firing.
//
// A package declares its claims here; the gate reads the typed field. Prose remains only as a
// fallback so no existing package regresses, and every fallback emits a drift issue naming the
// field to add, so producers get fixed rather than the gate staying wording-dependent.
type packageClaims struct {
	// TargetFlag is captured | not_applicable | not_captured.
	TargetFlag         string `json:"target_flag,omitempty"`
	UserPrivesc        *bool  `json:"user_privesc,omitempty"`
	AppSandboxReach    *bool  `json:"app_sandbox_reach,omitempty"`
	SandboxImpact      string `json:"sandbox_impact,omitempty"`
	DocumentRevisions  *bool  `json:"document_revisions_reach,omitempty"`
	ProtectedBytesRead *bool  `json:"protected_bytes_read,omitempty"`
	// SIPOnImpactConfirmed records that the SIP-on run reproduced the disclosure IMPACT
	// (attacker-disjoint foreign content), not merely the primitive (an oversized field).
	SIPOnImpactConfirmed      *bool  `json:"sipon_impact_confirmed,omitempty"`
	DaemonCacheStateMutation  *bool  `json:"daemon_cache_state_mutation,omitempty"`
	SIPOnCacheDeletion        *bool  `json:"sip_on_cache_deletion,omitempty"`
	SecurityDecisionImpact    *bool  `json:"security_decision_impact,omitempty"`
	ControlEquivalentBehavior *bool  `json:"control_equivalent_behavior,omitempty"`
	ControlArtifact           string `json:"control_artifact,omitempty"`
	// VictimProc is the process the Gate-0 artifact must fault in.
	VictimProc string `json:"victim_proc,omitempty"`
	// DistinctVictim is the typed GATE-0 boundary signal: true iff the impact was proven in a
	// DISTINCT victim process that received attacker input across a boundary. The producer sets
	// it; when absent, the gate falls back to victim_proc (empty or self-admitting no distinct
	// victim == no boundary). A cross-boundary impact claim is not shippable without it.
	DistinctVictim *bool `json:"distinct_victim,omitempty"`
	// TargetFlagKind is the captured flag family (ips.TargetFlagKind*). It must match the privilege
	// domain the Gate-0 artifact faulted in; see packageTargetFlagRungDomainIssues.
	TargetFlagKind string `json:"target_flag_kind,omitempty"`
	// PrimitiveRung is the claimed rung on Apple's primitive ladder (ips.Rung*).
	PrimitiveRung string `json:"primitive_rung,omitempty"`
	// HigherRungWall records a failed same-victim conversion above register control. Only a
	// complete record lets a register-control capture ship without the conversion.
	HigherRungWall *packageHigherRungWall `json:"higher_rung_wall,omitempty"`
}

// packageHigherRungWall is the GATE 0c hard-wall record for a conversion above register control.
// Evidence is a crash artifact path relative to the package root (outside the apple/ payload,
// because a failed conversion is red-team material, not Apple-facing content).
type packageHigherRungWall struct {
	Evidence          string `json:"evidence,omitempty"`
	AlternateShapings int    `json:"alternate_shapings,omitempty"`
	RootCause         string `json:"root_cause,omitempty"`
}

// packageClaimResolution records how a single claim was decided, so the caller can surface
// drift without changing the verdict.
type packageClaimResolution struct {
	Value      bool
	Structured bool
	Field      string
}

// packageResolveClaim prefers the structured field and falls back to the prose scan.
// packageClaimsForPayload loads the structured claims sidecar that sits beside the payload
// (QA_STATUS.json lives at the package root, the payload at <root>/apple). Returns nil when the
// package declares none, which makes every gate fall back to its prose scan unchanged.
func packageClaimsForPayload(payloadDir string) *packageClaims {
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(payloadDir), packageQAStatusFilename))
	if err != nil {
		return nil
	}
	var st packageQAStatus
	if json.Unmarshal(raw, &st) != nil {
		return nil
	}
	return st.Claims
}

func packageResolveClaim(structured *bool, prose bool, field string) packageClaimResolution {
	if structured != nil {
		return packageClaimResolution{Value: *structured, Structured: true, Field: field}
	}
	return packageClaimResolution{Value: prose, Structured: false, Field: field}
}

// packageNoDistinctVictimAdmissions are the legacy-fallback self-admissions for packages
// whose producer predates the typed claims.distinct_victim field. Mirrors the small,
// documented self-identifier set the pocrunner VictimProcGate already uses; the typed field
// is the primary signal, this only catches older packages that spelled the absence into
// victim_proc prose.
var packageNoDistinctVictimAdmissions = []string{
	"no distinct victim",
	"no victim process",
	"self-contained",
	"self contained",
	"same-process",
	"same process",
	"self-inflicted",
	"self inflicted",
	"in-process",
	"in process",
}

// packageClaimsHaveDistinctVictim reports whether an impact claim is backed by a distinct
// victim process (GATE 0 boundary clause). Structured signal first (claims.distinct_victim);
// fallback to victim_proc, which must be non-empty and must not self-admit the absence of a
// distinct victim. A self-contained/same-process effect is not a security boundary.
func packageClaimsHaveDistinctVictim(claims *packageClaims) bool {
	if claims == nil {
		return true
	}
	if claims.DistinctVictim != nil {
		return *claims.DistinctVictim
	}
	// Legacy fallback (producer predates distinct_victim): block ONLY on an affirmative
	// self-admission in victim_proc. Emptiness is default-open — many real impact flows
	// (TCC.db write, denied-baseline differential, metadata disclosure) legitimately do not
	// name a crashing process, so blocking on an empty victim_proc would false-fire on them.
	vp := strings.ToLower(strings.TrimSpace(claims.VictimProc))
	if vp == "" {
		return true
	}
	for _, admission := range packageNoDistinctVictimAdmissions {
		if strings.Contains(vp, admission) {
			return false
		}
	}
	return true
}

// packageDistinctVictimIssue returns a blocker when a package claims cross-boundary security
// impact but cannot name a distinct victim process, else "".
func packageDistinctVictimIssue(claims *packageClaims) string {
	if packageClaimsHaveDistinctVictim(claims) {
		return ""
	}
	vp := strings.TrimSpace(claims.VictimProc)
	if vp == "" {
		vp = "(victim_proc empty)"
	}
	return "submit-ready: security-impact claim asserts a cross-boundary effect but names no distinct victim process [" + vp + "] (GATE 0 boundary clause). Set claims.distinct_victim=true naming a real victim process, or demote to chain-component/HOLD — a self-contained/same-process/attacker-wrote-the-victim effect is not a security boundary."
}

func packageSubmitReadyImpactClaimIssues(dir string) []string {
	claims := packageClaimsForPayload(filepath.Join(dir, packageApplePayloadDir))
	if issue := packageSubmitReadyNoImpactOracleIssue(claims); issue != "" {
		return []string{issue}
	}
	if packageClaimsSubmitReadySecurityImpact(claims) {
		// GATE 0 boundary clause: a cross-boundary impact claim is only real if the impact was
		// proven in a DISTINCT victim process. Without one it is a self-contained/same-process
		// effect — the attacker reading something its own setup wrote — which is not a boundary
		// and must never auto-promote to triage-ready and ping a human.
		if issue := packageDistinctVictimIssue(claims); issue != "" {
			return []string{issue}
		}
		// info-leak-aslr §3a: a leak / memory-disclosure claim needs LEAK_ORACLE_VALID — the
		// returned bytes proven attacker-disjoint (guard-fill differential), not merely different
		// from the fill. Reuse the same oracle signal the SIP-on gate consumes; here it is required
		// regardless of SIP posture, because loopback is SIP-independent. No oracle at all is a
		// HOLD, not a pass — package 1793867873 auto-promoted on a thumbnail histogram with none.
		if issue := packageLeakOracleIssue(dir, claims); issue != "" {
			return []string{issue}
		}
		return nil
	}
	required := "target_flag=captured, user_privesc=true, app_sandbox_reach=true, document_revisions_reach=true, protected_bytes_read=true, or security_decision_impact=true"
	if packageHasTypedRootDaemonStateMutation(dir) {
		return []string{"submit-ready: daemon_cache_state_mutation/sip_on_cache_deletion is a chain component without typed security impact; set " + required + " only after evidence proves that impact"}
	}
	return []string{"submit-ready: missing typed security-impact claim; set " + required + " or keep package as a chain component"}
}

// packageClaimsRequireLeakOracle reports whether an impact claim is a heap/uninitialized
// memory-disclosure leak, the class whose returned bytes must be proven attacker-disjoint by a
// guard-fill oracle (info-leak-aslr §3a). This is NARROWER than packageClaimsDeclareReadBack:
// sandbox_impact=memory-disclosure always qualifies, and a bare protected_bytes_read (no impact
// classification) defaults in conservatively. A protected_bytes_read that names a different
// sandbox_impact (victim-sensitive-data, etc.) is reading genuinely sensitive data across a
// boundary, not a heap-adjacency leak, so the loopback/guard-fill concern does not apply.
func packageClaimsRequireLeakOracle(claims *packageClaims) bool {
	if claims == nil {
		return false
	}
	if packageNormalizeSandboxImpact(claims.SandboxImpact) == packageSandboxImpactMemoryDisclosure {
		return true
	}
	return packageBoolClaimTrue(claims.ProtectedBytesRead) && strings.TrimSpace(claims.SandboxImpact) == ""
}

// packageLeakOracleIssue returns a HOLD blocker when a package claims a leak / memory-disclosure
// impact without a valid leak oracle. Leak-class is the same read-back signal the rung-domain gate
// keys on (protected_bytes_read or sandbox_impact=memory-disclosure). The oracle is confirmed by
// the typed claims.sipon_impact_confirmed=true or a FOREIGN_MARKER_HIT>=1 line in the packaged QA
// text; an undecided oracle (no marker, no field) or a refuted one (confirmed=false) blocks.
func packageLeakOracleIssue(dir string, claims *packageClaims) string {
	if !packageClaimsRequireLeakOracle(claims) {
		return ""
	}
	confirmed, _, _ := packageSIPOnLeakImpactConfirmed(dir, claims)
	if confirmed {
		return ""
	}
	return "submit-ready: leak/memory-disclosure claim lacks a valid leak oracle (info-leak-aslr §3a) — the returned bytes are not proven attacker-disjoint. Record claims.sipon_impact_confirmed=true (or emit a guard-fill FOREIGN_MARKER_HIT>=1 differential) from a run that guard-fills every attacker-controlled byte and shows disjoint foreign content, or keep the finding as a HOLD/chain-component. \"Different from my fill byte\" is not proof."
}

func packageSubmitReadyNoImpactOracleIssue(claims *packageClaims) string {
	if claims == nil || !packageBoolClaimTrue(claims.ControlEquivalentBehavior) {
		return ""
	}
	artifact := strings.TrimSpace(claims.ControlArtifact)
	if artifact == "" {
		artifact = "missing control_artifact"
	} else {
		artifact = "control_artifact=" + artifact
	}
	return "submit-ready: control_equivalent_behavior=true (" + artifact + ") means the trigger reproduces baseline/control behavior; keep HOLD/chain-component until a new panic, leak, code-exec, protected-state mutation, or security-decision delta proves distinct impact"
}

func packageClaimsSubmitReadySecurityImpact(claims *packageClaims) bool {
	if claims == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(claims.TargetFlag), "captured") {
		return true
	}
	return packageBoolClaimTrue(claims.UserPrivesc) ||
		packageBoolClaimTrue(claims.AppSandboxReach) ||
		packageBoolClaimTrue(claims.DocumentRevisions) ||
		packageBoolClaimTrue(claims.ProtectedBytesRead) ||
		packageBoolClaimTrue(claims.SecurityDecisionImpact)
}

func packageBoolClaimTrue(v *bool) bool {
	return v != nil && *v
}

// packageClaimDriftIssues lists claims a package decided by prose rather than by a typed field.
// Reported only when the prose scan actually fired, so a package that makes no such claim is
// not nagged about fields it does not need.
func packageClaimDriftIssues(rs ...packageClaimResolution) []string {
	var issues []string
	for _, r := range rs {
		if r.Structured || !r.Value {
			continue
		}
		issues = append(issues, fmt.Sprintf(
			"%s: claim decided by matching REPORT.md prose; declare it structurally in %s as claims.%s so the gate does not depend on wording",
			packageQAStatusFilename, packageQAStatusFilename, r.Field))
	}
	sort.Strings(issues)
	return issues
}

// packageLintClaimDriftAdvisories is deliberately separate from packageLintIssues: queue,
// metrics, and overseer code use the latter as a pure predicate. Only the plain CLI renders
// these producer-migration advisories, so machine-readable and in-process scans stay quiet.
func packageLintClaimDriftAdvisories(dir string) []string {
	if !packageLintTarget(dir) {
		return nil
	}
	payloadDir, _ := packagePayloadDir(dir)
	reportPath, _ := packageReportPath(payloadDir)
	reportBytes, err := os.ReadFile(reportPath)
	if err != nil {
		return nil
	}
	manifestBytes, _ := os.ReadFile(filepath.Join(payloadDir, "EVIDENCE_MANIFEST.txt"))
	report := string(reportBytes)
	manifest := string(manifestBytes)
	reviewText := packageLintReviewText(dir, payloadDir, report, manifest)
	claims := packageClaimsForPayload(payloadDir)
	return packageClaimDriftIssues(
		packageClaimsAppSandboxReach(claims, reviewText),
		packageClaimsDocumentRevisionsReach(claims, reviewText),
		packageClaimsProtectedBytesRead(claims, reviewText),
		packageClaimsUserLevelPrivesc(claims, strings.ToLower(reviewText)),
	)
}

func packageSIPOffOnlyWaiverIssues(dir string) []string {
	status, ok := packageSIPOffOnlyWaiverStatus(dir)
	if !ok {
		return []string{"submit-ready: missing SIP-on QA evidence; only SIP-disabled-only submissions may waive this with QA_STATUS.json containing sip_mode=sip-off-only, reason, and evidence"}
	}
	payloadDir, _ := packagePayloadDir(dir)
	return packageSIPOffOnlyWaiverStatusIssues(status, func(ref string) bool {
		return packageReferencedFileExists(payloadDir, ref)
	})
}

func packageSIPOffOnlyWaiverStatus(dir string) (packageQAStatus, bool) {
	raw, err := os.ReadFile(filepath.Join(dir, packageQAStatusFilename))
	if err != nil {
		return packageQAStatus{}, false
	}
	var status packageQAStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		return packageQAStatus{}, true
	}
	status.SIPMode = strings.ToLower(strings.TrimSpace(status.SIPMode))
	return status, true
}

func splitPackageQARefs(val string) []string {
	var refs []string
	for _, part := range regexp.MustCompile(`[,\s;]+`).Split(val, -1) {
		part = strings.TrimSpace(part)
		if part != "" {
			refs = append(refs, strings.TrimPrefix(part, "./"))
		}
	}
	return refs
}

func packageSIPOffOnlyWaiverStatusIssues(status packageQAStatus, exists func(string) bool) []string {
	var issues []string
	if status.SIPMode != "sip-off-only" {
		issues = append(issues, "submit-ready: QA_STATUS.json must set sip_mode=sip-off-only to waive SIP-on QA")
	}
	if len(strings.TrimSpace(status.Reason)) < 20 {
		issues = append(issues, "submit-ready: QA_STATUS.json SIP-off-only waiver needs a concrete reason")
	}
	if len(status.Evidence) == 0 {
		issues = append(issues, "submit-ready: QA_STATUS.json SIP-off-only waiver needs evidence path(s)")
	}
	for _, ref := range status.Evidence {
		if !exists(ref) {
			issues = append(issues, fmt.Sprintf("submit-ready: QA_STATUS.json waiver evidence missing: %s", ref))
		}
	}
	return issues
}

func packageZipHasSIPOffOnlyWaiverEvidence(dir string, status packageQAStatus) bool {
	zipPath, ok := packageSingleRootZip(dir)
	if !ok {
		return false
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return false
	}
	defer zr.Close()
	entries := map[string]*zip.File{}
	for _, f := range zr.File {
		entries[filepath.ToSlash(filepath.Clean(f.Name))] = f
	}
	return len(packageSIPOffOnlyWaiverStatusIssues(status, func(ref string) bool {
		return packageZipContainsReferenceMap(entries, ref)
	})) == 0
}

func packageZipContainsReferenceMap(entries map[string]*zip.File, ref string) bool {
	refSlash := filepath.ToSlash(filepath.Clean(ref))
	hasPath := strings.Contains(refSlash, "/")
	base := filepath.Base(refSlash)
	baseMatches := 0
	for entry := range entries {
		if entry == refSlash || (hasPath && strings.HasSuffix(entry, "/"+refSlash)) {
			return true
		}
		if !hasPath && filepath.Base(entry) == base {
			baseMatches++
		}
	}
	return !hasPath && baseMatches == 1
}

func packageSubmissionQAText(dir string) string {
	var parts []string
	// QA_STATUS.json is deliberately NOT scanned as prose. See packageLintReviewText.
	for _, name := range []string{"README.md", "README.txt", "COMPLETENESS.txt", "REDTEAM_CHECKLIST.txt", packageStatusJSONFilename} {
		if text := packageOptionalText(filepath.Join(dir, name)); text != "" {
			parts = append(parts, name+"\n"+text)
		}
	}
	payloadDir, payloadIssues := packagePayloadDir(dir)
	parts = append(parts, strings.Join(payloadIssues, "\n"))
	_ = filepath.WalkDir(payloadDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || packageZipSkipFile(d.Name()) || strings.EqualFold(filepath.Ext(d.Name()), ".zip") {
			return nil
		}
		rel, err := filepath.Rel(payloadDir, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		parts = append(parts, rel)
		if !packageTextEvidenceFile(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err == nil {
			parts = append(parts, string(raw))
		}
		return nil
	})
	return strings.Join(parts, "\n")
}

func packageZipHasSIPOnQAEvidence(dir string) bool {
	zipPath, ok := packageSingleRootZip(dir)
	if !ok {
		return false
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return false
	}
	defer zr.Close()
	for _, f := range zr.File {
		if packageHasSIPOnQAEvidenceText(f.Name) {
			return true
		}
		if !packageTextEvidenceFile(f.Name) || f.UncompressedSize64 > 1<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, 1<<20))
		_ = rc.Close()
		if err == nil && packageHasSIPOnQAEvidenceText(string(raw)) {
			return true
		}
	}
	return false
}

func packageTextEvidenceFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".txt", ".log", ".json", ".plist", ".md", ".ips", ".crash", ".panic":
		return true
	default:
		return false
	}
}

func packageHasSIPOnQAEvidenceText(text string) bool {
	low := strings.ToLower(text)
	return containsAny(low,
		"local_sipon",
		"sip-on",
		"sip on",
		"sip_enabled\": true",
		"sip_enabled: true",
		"csrutil status: enabled",
		"system integrity protection status: enabled",
		"sip enabled",
		"verify-vm",
		"tart",
	)
}

func packageReportPath(dir string) (string, string) {
	return filepath.Join(dir, "REPORT.md"), "REPORT.md"
}

// packageReportMaxTitleLen caps the REPORT.md H1 length (chars). Single source of truth
// for the title-length gate in packageReportGuidelineIssues.
const packageReportMaxTitleLen = 140

func packageReportGuidelineIssues(report string) []string {
	issues := packageAppleFacingTemplateIssues("apple/REPORT.md", report)
	// Pipeline-internal identifiers must never reach an Apple-facing report. Observed
	// 2026-09-11: a package shipped its own scorer-tuning note ("Rewrote REPORT.md to
	// name the runtime artifact ... phrasing the yield-plan analyst heuristic ... can
	// see ... analyst risk 45->0, yield-score 50->100, package_block false") inside
	// Worst-Case Impact and Root Cause. These are APPLEWORM command/ledger/field names, not
	// vulnerability vocabulary.
	if label := packageInternalPipelineTerm(report); label != "" {
		issues = append(issues, "apple/REPORT.md: exposes internal pipeline terminology: "+label)
	}
	issues = append(issues, packageAppleFacingReadabilityIssues("apple/REPORT.md", report)...)

	// Title (H1) must be one scannable line. Apple triagers skim ~10 min/report; a
	// run-on title (observed 2026-12-22: a 207-char H1 stapling two clauses with an
	// em-dash) buries the impact. Enforce a hard length ceiling on the first-level heading.
	if m := regexp.MustCompile(`(?m)^#[ \t]+(.+?)[ \t]*$`).FindStringSubmatch(report); m != nil {
		if title := m[1]; len(title) > packageReportMaxTitleLen {
			issues = append(issues, fmt.Sprintf("apple/REPORT.md: title too long (%d chars > %d); use one scannable line naming attacker, impact, and component", len(title), packageReportMaxTitleLen))
		}
	}
	legacyPlaintext := regexp.MustCompile(`(?im)^\s*(title|impact|verification|suggested fix)\s*$`).MatchString(report) ||
		regexp.MustCompile(`(?im)^\s*title:\s+`).MatchString(report)
	unboundedScope := regexp.MustCompile(`(?is)\bany\b.{0,80}\bever\b`).MatchString(report)
	sectionedMarkdown := regexp.MustCompile(`(?m)^##\s+`).MatchString(report)
	shapeAlreadyBlocked := len(issues) > 0
	if !legacyPlaintext && !unboundedScope && (!sectionedMarkdown || shapeAlreadyBlocked) {
		return issues
	}
	requiredHeaders := []string{
		"## Worst-Case Impact",
		"## Background",
		"## Root Cause",
		"## Reproduction",
		"## Evidence Map",
		"## Remediation",
	}
	for _, header := range requiredHeaders {
		if !regexp.MustCompile(`(?im)^` + regexp.QuoteMeta(header) + `\s*$`).MatchString(report) {
			issues = append(issues, fmt.Sprintf("apple/REPORT.md: missing required section %s", header))
		}
	}
	requiredMetadata := []string{"Platform", "Component", "Tested"}
	for _, key := range requiredMetadata {
		if !regexp.MustCompile(`(?im)^` + regexp.QuoteMeta(key) + `:\s*\S`).MatchString(report) {
			issues = append(issues, fmt.Sprintf("apple/REPORT.md: missing %s metadata line", key))
		}
	}
	if regexp.MustCompile(`(?im)^\s*(title|impact|verification|suggested fix)\s*$`).MatchString(report) {
		issues = append(issues, "apple/REPORT.md: uses legacy plaintext headings instead of Apple package Markdown sections")
	}
	if legacyPlaintext && (regexp.MustCompile(`(?i)\bgate[- ]?\d+[a-z]?\b`).MatchString(report) || regexp.MustCompile(`(?i)\bAPPLEWORM\b`).MatchString(report)) {
		issues = append(issues, "apple/REPORT.md: exposes internal APPLEWORM/Gate terminology")
	}
	if regexp.MustCompile(`(?is)\bany\b.{0,80}\bever\b`).MatchString(report) {
		issues = append(issues, "apple/REPORT.md: contains unbounded ANY/ever scope claim; narrow to proven evidence")
	}
	return issues
}

// packageInternalPipelineTerm reports the first APPLEWORM pipeline-internal identifier found
// in Apple-facing report text. Each term is an APPLEWORM command, ledger field, or queue
// status name; none is vulnerability vocabulary, so a match means internal state leaked
// into the submission document.
func packageInternalPipelineTerm(text string) string {
	for _, term := range []struct {
		re    *regexp.Regexp
		label string
	}{
		{regexp.MustCompile(`(?i)\byield-(?:plan|score|next)\b`), "yield-plan/yield-score pipeline command"},
		{regexp.MustCompile(`(?i)\bpackage-lint\b`), "package-lint command"},
		{regexp.MustCompile(`(?i)\bPACKAGE_STATUS\b`), "PACKAGE_STATUS ledger field"},
		{regexp.MustCompile(`(?i)\bpackage_block\b`), "package_block scorer field"},
		{regexp.MustCompile(`(?i)\banalyst\s+risk\b`), "analyst risk score"},
	} {
		if term.re.MatchString(text) {
			return term.label
		}
	}
	return ""
}

func packageAppleFacingTemplateIssues(name, text string) []string {
	checks := []struct {
		re    *regexp.Regexp
		label string
	}{
		{regexp.MustCompile(`\bDRAFT\b`), "DRAFT marker"},
		{regexp.MustCompile(`\bTO\s+COMPLETE\b`), "TO COMPLETE marker"},
		{regexp.MustCompile(`(?i)\bAPPLEWORM\s+evidence\s+manifest\b`), "APPLEWORM evidence manifest label"},
		{regexp.MustCompile(`(?i)\bGate[- ]?4\b`), "Gate-4 terminology"},
		{regexp.MustCompile(`(?im)^\s{0,3}#{1,6}\s+.*\b(?:autonomous|internal)\b.*$`), "autonomous/internal template heading"},
	}
	var issues []string
	for _, check := range checks {
		if check.re.MatchString(text) {
			issues = append(issues, fmt.Sprintf("%s: exposes internal/template language: %s", name, check.label))
		}
	}
	return issues
}

func packageAppleFacingReadabilityIssues(name, text string) []string {
	var issues []string
	inFence := false
	inTOC := false
	reportOnly := name == "apple/REPORT.md"
	for i, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		// A blank line ends a listing section; a Contents / Included-files
		// header opens one. These are tracked before the skip/exempt checks so
		// the table-of-contents exemption below has an accurate section flag.
		if trimmed == "" {
			inTOC = false
			continue
		}
		if packageAppleFacingTOCListingHeader(trimmed) {
			inTOC = true
			continue
		}
		if inFence || packageAppleFacingReadabilitySkipLine(trimmed) {
			continue
		}
		prose := packageAppleFacingStripListMarker(trimmed)
		if prose == "" || packageAppleFacingReadabilityExempt(prose) {
			continue
		}
		// A bulleted entry inside a Contents / Included-files table-of-contents
		// section is a file-inventory listing (e.g. "- EVIDENCE_MANIFEST.txt:
		// packaged evidence inventory."), not an Apple-facing claim, so the
		// sentence-completeness gate does not apply. Scoped to a TOC section and
		// to non-REPORT files, so the EVIDENCE_MANIFEST evidence-claim gate
		// (bullets under "Claim -> file mapping:") and the REPORT.md evidence-map
		// gate are untouched.
		if inTOC && !reportOnly && regexp.MustCompile(`^\s*[-*+]\s`).MatchString(line) {
			continue
		}
		// A line that is nothing but a file-reference token (a README "Included
		// files:" table-of-contents entry, or a bare manifest bullet whose claim
		// sentence lives on the following line) is a listing entry, not
		// Apple-facing prose, so the sentence-completeness gate does not apply.
		// This never exempts an evidence-claim bullet of the form
		// "`evidence/x`: caption" — that still carries a colon-description and is
		// judged by the intentional evidence-claim gate below.
		if packageAppleFacingPureFileReference(prose) {
			continue
		}
		bareFragment := packageAppleFacingBareFragment(prose)
		if bareFragment ||
			packageAppleFacingEvidenceBulletWithoutClaim(trimmed, prose) ||
			packageAppleFacingEvidenceLeadFragment(prose) ||
			(!reportOnly && packageAppleFacingColonFragment(prose)) {
			issues = append(issues, fmt.Sprintf("%s:%d: token-compressed Apple-facing text; rewrite as a complete sentence with subject, verb, and concrete claim: %q", name, i+1, truncate(prose, 120)))
		}
	}
	return issues
}

// packageAppleFacingTOCListingHeader reports whether a line is the header of a
// package table-of-contents / file-inventory section ("Contents", "Package
// Contents", "Included files", optionally with a trailing colon or a "(Gate-4)"
// qualifier). Bullets under such a header are file listings, not claim prose.
var packageAppleFacingTOCHeaderRe = regexp.MustCompile(`(?i)^(?:package\s+)?(?:contents|included\s+files)(?:\s*\(gate[- ]?4\))?\s*:?\s*$`)

func packageAppleFacingTOCListingHeader(trimmed string) bool {
	return packageAppleFacingTOCHeaderRe.MatchString(trimmed)
}

func packageAppleFacingReadabilitySkipLine(trimmed string) bool {
	if trimmed == "" {
		return true
	}
	if strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "|") ||
		strings.HasPrefix(trimmed, "---") ||
		strings.HasPrefix(trimmed, "<!--") {
		return true
	}
	return false
}

func packageAppleFacingStripListMarker(line string) string {
	line = strings.TrimSpace(line)
	line = regexp.MustCompile(`^\s*(?:[-*+]\s+|\d+[.)]\s+)`).ReplaceAllString(line, "")
	return strings.TrimSpace(line)
}

func packageAppleFacingReadabilityExempt(prose string) bool {
	low := strings.ToLower(strings.TrimSpace(prose))
	if low == "" {
		return true
	}
	for _, phrase := range []string{
		"runtime artifact",
		"poc source",
		"self-reference",
	} {
		if strings.Contains(low, phrase) {
			return true
		}
	}
	for _, prefix := range []string{
		"platform:",
		"component:",
		"tested:",
		"target flag:",
		"target_flag:",
		"cve:",
		"title:",
		"reporter:",
		"credit:",
		"sha256:",
		"reproduction:",
		"attached:",
		"contents:",
		"build:",
		"run:",
	} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

// packageAppleFacingPureFileReference reports whether prose (already stripped of
// any leading list marker) is a single file-reference token and nothing else:
// optional wrapping backticks/quotes around one path/filename, with no spaces,
// no colon-description, and no surrounding words. Such a line is a contents
// listing or a manifest bullet whose claim is carried elsewhere, not a sentence
// that can be rewritten with a subject and verb. A lone word (e.g. "crash.") is
// not a file reference: a match requires a path separator or a real extension.
func packageAppleFacingPureFileReference(prose string) bool {
	tok := strings.TrimSpace(prose)
	// Drop one layer of wrapping backticks or quotes.
	for _, q := range []string{"`", "\"", "'"} {
		if strings.HasPrefix(tok, q) && strings.HasSuffix(tok, q) && len(tok) >= 2*len(q) {
			tok = strings.TrimSpace(tok[len(q) : len(tok)-len(q)])
			break
		}
	}
	// Drop a single trailing sentence punctuation mark.
	tok = strings.TrimRight(tok, ".,;:")
	if tok == "" || strings.ContainsAny(tok, " \t") {
		return false
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_./@+-]+$`).MatchString(tok) {
		return false
	}
	// Require a path separator or a short real extension so a bare word is not
	// mistaken for a file reference.
	if strings.Contains(tok, "/") {
		return true
	}
	return regexp.MustCompile(`\.[A-Za-z0-9]{1,6}$`).MatchString(tok)
}

func packageAppleFacingBareFragment(prose string) bool {
	low := strings.ToLower(strings.TrimSpace(prose))
	if packageAppleFacingHasVerb(low) {
		return false
	}
	if regexp.MustCompile("^[`\"'[:alnum:]_./@:+-]+\\.(?:ips|crash|panic|log|txt|json|plist|c|m|mm|swift|py|sh|zip)[`\"',.;:]*$").MatchString(prose) {
		return true
	}
	if regexp.MustCompile(`^[A-Za-z0-9_.$:+-]+(?:\(.*\))?(?:\s+line\s+\d+)?$`).MatchString(prose) &&
		(strings.ContainsAny(prose, "_.$:") || strings.Contains(low, " line ")) {
		return true
	}
	return false
}

func packageAppleFacingEvidenceBulletWithoutClaim(line, prose string) bool {
	if !regexp.MustCompile(`^\s*(?:[-*+]\s+|\d+[.)]\s+)`).MatchString(line) {
		return false
	}
	low := strings.ToLower(prose)
	if !strings.Contains(low, "evidence/") && !strings.Contains(low, "poc/") && !strings.Contains(low, "xcode-poc/") {
		return false
	}
	return !packageAppleFacingHasVerb(low)
}

func packageAppleFacingEvidenceLeadFragment(prose string) bool {
	colon := strings.Index(prose, ":")
	if colon < 0 || colon == len(prose)-1 {
		return false
	}
	beforeLow := strings.ToLower(strings.TrimSpace(prose[:colon]))
	if !strings.Contains(beforeLow, "evidence/") {
		return false
	}
	lead := strings.TrimSpace(prose[colon+1:])
	if dot := strings.Index(lead, "."); dot >= 0 {
		lead = strings.TrimSpace(lead[:dot])
	}
	if lead == "" {
		return true
	}
	leadLow := strings.ToLower(lead)
	verbProbe := strings.ReplaceAll(leadLow, "current-build", "current")
	verbProbe = strings.ReplaceAll(verbProbe, "current build", "current")
	if packageAppleFacingHasVerb(verbProbe) {
		return false
	}
	if strings.HasPrefix(leadLow, "this ") || strings.HasPrefix(leadLow, "the ") || strings.HasPrefix(leadLow, "it ") {
		return false
	}
	return true
}

func packageAppleFacingColonFragment(prose string) bool {
	low := strings.ToLower(prose)
	if packageAppleFacingHasVerb(low) {
		return false
	}
	before, after, ok := strings.Cut(prose, ":")
	if !ok || strings.TrimSpace(after) == "" {
		return false
	}
	beforeLow := strings.ToLower(strings.TrimSpace(before))
	if strings.HasPrefix(beforeLow, "http") {
		return false
	}
	afterLow := strings.ToLower(after)
	if strings.Contains(beforeLow, "/") ||
		strings.Contains(beforeLow, ".") ||
		strings.Contains(beforeLow, "_") ||
		strings.Contains(afterLow, "evidence/") ||
		strings.Contains(afterLow, "poc/") {
		return true
	}
	return false
}

// packageOverclaimImpactIssues flags Apple-facing text that claims a high-tier
// primitive the structured QA_STATUS impact does not support, so a mid-tier
// authorization/logic finding cannot ship dressed as a sandbox escape, arbitrary
// read/write, code execution, or kernel/PAC primitive. Structured-only: it reads
// QA_STATUS claims, never the prose, so writing the words cannot satisfy it.
func packageOverclaimImpactIssues(name, text string, claims *packageClaims) []string {
	if claims == nil {
		claims = &packageClaims{}
	}
	privesc := packageBoolClaimTrue(claims.UserPrivesc)
	readPrim := packageBoolClaimTrue(claims.ProtectedBytesRead)
	flag := strings.EqualFold(strings.TrimSpace(claims.TargetFlag), "captured")
	si := strings.ToLower(strings.TrimSpace(claims.SandboxImpact))
	memDisc := si == packageSandboxImpactMemoryDisclosure
	rules := []struct {
		re        *regexp.Regexp
		label     string
		justified bool
		needs     string
		// negatable silences the rule when its ONLY occurrences are cancelled by a
		// leading negative qualifier, so prose like "not kernel R/W, PAC/PC" (a
		// target_flag: not_applicable justification) does not read as an overclaim.
		negatable bool
	}{
		{regexp.MustCompile(`(?i)\bsandbox escape\b`), "sandbox escape", privesc || flag, "user_privesc=true or a captured Target Flag (code execution outside the sandbox)", false},
		{regexp.MustCompile(`(?i)\b(?:remote|arbitrary)\s+code execution\b|\bRCE\b`), "code execution", privesc || flag, "user_privesc=true or a captured Target Flag", false},
		{regexp.MustCompile(`(?i)\barbitrary\s+(?:read|write|read[\s/-]*write)\b`), "arbitrary read/write", memDisc || readPrim || flag, "memory-disclosure/protected_bytes_read or a captured Target Flag", false},
		{regexp.MustCompile(`(?i)\bkernel\s+(?:read|write|code execution|r/?w)\b`), "kernel primitive", flag, "a captured kernel Target Flag", true},
		{regexp.MustCompile(`(?i)\bPAC\s+bypass\b`), "PAC bypass", flag, "a captured PAC/Target Flag artifact", true},
	}
	var issues []string
	for _, r := range rules {
		if r.justified || !r.re.MatchString(text) {
			continue
		}
		if r.negatable && !packageOverclaimPositiveMatch(r.re, text) {
			continue
		}
		issues = append(issues, fmt.Sprintf("%s: claims %q but QA_STATUS impact does not support it (sandbox_impact=%q, user_privesc=%v, target_flag=%q); downgrade the claim or record %s", name, r.label, claims.SandboxImpact, privesc, claims.TargetFlag, r.needs))
	}
	return issues
}

// packageOverclaimPositiveMatch reports whether re matches text at an occurrence
// not cancelled by an immediately preceding negative qualifier ("not", "no").
// A rule fires only when at least one occurrence is un-negated, so "not kernel
// R/W" is silenced while a genuine "kernel read" in the same text still trips.
func packageOverclaimPositiveMatch(re *regexp.Regexp, text string) bool {
	for _, loc := range re.FindAllStringIndex(text, -1) {
		if !packageOverclaimNegatedAt(text, loc[0]) {
			return true
		}
	}
	return false
}

func packageOverclaimNegatedAt(text string, idx int) bool {
	start := idx - 16
	if start < 0 {
		start = 0
	}
	win := " " + strings.ToLower(text[start:idx])
	return strings.Contains(win, " not ") || strings.Contains(win, " no ")
}

func packageAppleFacingHasVerb(low string) bool {
	verbRe := regexp.MustCompile(`\b(is|are|was|were|be|being|been|has|have|had|can|cannot|does|do|did|proves|prove|shows|show|showing|demonstrates|demonstrate|triggers|trigger|reads|read|writes|write|returns|return|leaks|leak|panics|mounts|mount|opens|open|runs|run|builds|build|attaches|attach|contains|contain|defines|define|installs|install|maps|map|captures|capture|records|record|validates|validate|crosses|cross|receives|receive|uses|use|checks|check|rejects|reject|allows|allow|bypasses|bypass|authorizes|authorize|loads|load|parses|parse|copies|copy|overflows|overflow|corrupts|corrupt|calls|call|fails|fail|crashes|crash|inspects|inspect|launches|launch)\b`)
	return verbRe.MatchString(low)
}

func packageAppleFacingPoCBrandingIssues(payloadDir string) []string {
	var issues []string
	checks := []struct {
		re    *regexp.Regexp
		label string
	}{
		{regexp.MustCompile(`(?i)\bresearch\.appleworm(?:\.|\b)`), "research.appleworm bundle identifier"},
		{regexp.MustCompile(`(?i)\bcom\.appleworm(?:\.|\b)`), "com.appleworm bundle identifier"},
		{regexp.MustCompile(`(?i)\bAPPLEWORM\b`), "APPLEWORM internal branding"},
	}
	for _, root := range []string{"poc", "xcode-poc"} {
		rootDir := filepath.Join(payloadDir, root)
		_ = filepath.WalkDir(rootDir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if path != rootDir && packageZipSkipDir(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			info, serr := d.Info()
			if serr != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
				return nil
			}
			if !packageAppleFacingPoCBrandingFile(d.Name()) {
				return nil
			}
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			text := string(raw)
			rel, _ := filepath.Rel(payloadDir, path)
			rel = filepath.ToSlash(rel)
			for _, check := range checks {
				if check.re.MatchString(text) {
					issues = append(issues, fmt.Sprintf("%s: exposes internal PoC branding: %s", rel, check.label))
				}
			}
			return nil
		})
	}
	return issues
}

func packageAppleFacingPoCBrandingFile(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	if base == "makefile" || base == "project.pbxproj" {
		return true
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".c", ".cc", ".cpp", ".h", ".hpp", ".m", ".mm", ".swift", ".go", ".py", ".sh", ".plist", ".entitlements", ".yml", ".yaml", ".json", ".txt", ".md":
		return true
	default:
		return false
	}
}

// packageXcodePoCPlaceholderIssues catches generated Xcode project scaffolding that still
// contains agent implementation placeholders. A placeholder-bearing project must not count as
// evidence of a real App-Sandbox .app, because it has not actually been implemented.
func packageXcodePoCPlaceholderIssues(payloadDir string, text string) []string {
	if !packageClaimsAppSandboxReach(packageClaimsForPayload(payloadDir), text).Value {
		return nil
	}
	var issues []string
	markers := []string{
		"TODO(agent)",
		"replace this block",
		"agent must implement",
		"FIXME",
		"stub",
		"scaffold",
	}
	for _, root := range []string{"xcode-poc", "poc"} {
		srcDir := filepath.Join(payloadDir, root, "Sources")
		_ = filepath.WalkDir(srcDir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			info, serr := d.Info()
			if serr != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
				return nil
			}
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			low := strings.ToLower(string(raw))
			rel, _ := filepath.Rel(payloadDir, path)
			rel = filepath.ToSlash(rel)
			for _, m := range markers {
				if strings.Contains(low, strings.ToLower(m)) {
					issues = append(issues, fmt.Sprintf("%s: Xcode PoC source contains placeholder marker %q; scaffold must not count as App-Sandbox evidence", rel, m))
				}
			}
			return nil
		})
	}
	return issues
}

func packageAppSandboxXcodeProjectIssues(payloadDir, text, status string) []string {
	if !strings.EqualFold(strings.TrimSpace(status), "submit-ready") {
		return nil
	}
	if !packageClaimsAppSandboxReach(packageClaimsForPayload(payloadDir), text).Value {
		return nil
	}
	if !packageHasAppleXcodeProject(payloadDir) {
		return []string{"submit-ready: App Sandbox reach package missing apple/xcode-poc Xcode project with project.yml, generated .xcodeproj, source, entitlements, and build/run evidence"}
	}
	if packageHasAppSandboxEnforcementProof(payloadDir, text) {
		return nil
	}
	return []string{"submit-ready: App Sandbox reach claim has Xcode project but lacks real sandbox-enforcement proof (sandbox_check denied=1, DIRECT_READ DENIED, EPERM/EACCES/permission-denied in evidence) or an explicit application.sb allow-list note"}
}

// packageClaimsAppSandboxReach prefers the package's structured claim and falls back to the prose scan.
// The fallback is reported by packageClaimDriftIssues so the producer gets a typed field.
func packageClaimsAppSandboxReach(claims *packageClaims, text string) packageClaimResolution {
	var structured *bool
	if claims != nil {
		structured = claims.AppSandboxReach
	}
	return packageResolveClaim(structured, packageClaimsAppSandboxReachProse(text), "app_sandbox_reach")
}

func packageClaimsAppSandboxReachProse(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, "app sandbox") ||
		strings.Contains(low, "com.apple.security.app-sandbox") ||
		strings.Contains(low, "sandboxed app") ||
		strings.Contains(low, "sandboxed reader") ||
		strings.Contains(low, "sandboxed caller")
}

// packageHasAppSandboxEnforcementProof returns true when the package contains either
// (a) an evidence file with a sandbox-denial marker, or (b) a documented note that the
// reached service is in the real application.sb allow-list. Merely building an Xcode
// project is not enough — the package must prove the sandbox actually enforced.
func packageHasAppSandboxEnforcementProof(payloadDir, text string) bool {
	low := strings.ToLower(text)
	if containsAny(low, "application.sb allow-list", "application.sb allows", "application.sb entry", "real application.sb") {
		return true
	}
	evText := packageEvidenceFilesText(payloadDir)
	lowEv := strings.ToLower(evText)
	return containsAny(lowEv,
		"sandbox_check", "denied=1", "direct_read", "denied",
		"eperm", "eacces", "permission denied", "you don’t have permission", "you don't have permission",
	)
}

// packageSandboxExecSimulationIssues flags App-Sandbox reach claims whose evidence relies
// on a hand-rolled sandbox-exec profile. A real App Store app cannot add arbitrary services
// to its allow-list, so sandbox-exec with (allow default) or an explicit mach-lookup grant
// is simulation, not proof.
func packageSandboxExecSimulationIssues(payloadDir, text string) []string {
	if !packageClaimsAppSandboxReach(packageClaimsForPayload(payloadDir), text).Value {
		return nil
	}
	var issues []string
	_ = filepath.WalkDir(filepath.Join(payloadDir, "evidence"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, serr := d.Info()
		if serr != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		low := strings.ToLower(string(raw))
		if !strings.Contains(low, "sandbox-exec") {
			return nil
		}
		if strings.Contains(low, "(allow default)") || strings.Contains(low, "allow mach-lookup") {
			rel, _ := filepath.Rel(payloadDir, path)
			issues = append(issues, fmt.Sprintf("%s: App-Sandbox reach claim relies on sandbox-exec simulation; require a real codesigned App-Sandbox .app run or application.sb allow-list proof", filepath.ToSlash(rel)))
		}
		return nil
	})
	return issues
}

// packageEvidenceFilesText returns the concatenated lowercase text of all regular evidence
// files under payloadDir/evidence, bounded to avoid runaway scans.
func packageEvidenceFilesText(payloadDir string) string {
	var b strings.Builder
	_ = filepath.WalkDir(filepath.Join(payloadDir, "evidence"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, serr := d.Info()
		if serr != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return nil
		}
		if !packageTextEvidenceFile(d.Name()) {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		b.Write(raw)
		b.WriteByte('\n')
		return nil
	})
	return b.String()
}

func packageHasAppleXcodeProject(payloadDir string) bool {
	for _, name := range []string{"xcode-poc", "poc"} {
		if packageHasXcodeProjectInDir(filepath.Join(payloadDir, name)) {
			return true
		}
	}
	return false
}

// packageClaimsDocumentRevisionsReach detects packages that claim an App Sandbox
// read escape through the macOS document-version store.
// packageClaimsDocumentRevisionsReach prefers the package's structured claim and falls back to the prose scan.
// The fallback is reported by packageClaimDriftIssues so the producer gets a typed field.
func packageClaimsDocumentRevisionsReach(claims *packageClaims, text string) packageClaimResolution {
	var structured *bool
	if claims != nil {
		structured = claims.DocumentRevisions
	}
	return packageResolveClaim(structured, packageClaimsDocumentRevisionsReachProse(text), "document_revisions_reach")
}

func packageClaimsDocumentRevisionsReachProse(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, ".documentrevisions-v100") ||
		strings.Contains(low, "documentrevisions-v100") ||
		strings.Contains(low, "generationalstorage") ||
		strings.Contains(low, "revisiond") ||
		strings.Contains(low, "docrev") ||
		strings.Contains(low, "document version store") ||
		strings.Contains(low, "document-version store")
}

// packageAppSandboxDocRevLoopbackIssues enforces the red-team rule that a SIP-on
// DocumentRevisions read artifact must contain non-attacker-supplied bytes from a
// distinct app/consumer, not just attacker-controlled markers created by a helper
// process. Without this check the autonomous loop treated any READ_OK as a
// successful SIP-on reproduction.
func packageAppSandboxDocRevLoopbackIssues(payloadDir, text string) []string {
	if !packageClaimsDocumentRevisionsReach(packageClaimsForPayload(payloadDir), text).Value {
		return nil
	}
	low := strings.ToLower(text)
	if !strings.Contains(low, "sip-on") && !strings.Contains(low, "sipon") && !strings.Contains(low, "sip enabled") {
		return nil
	}
	// Strong evidence that the readable bytes come from a real victim app/consumer.
	hasDistinctVictimContent := containsAny(low,
		"non-attacker-supplied",
		"genuine other-app",
		"distinct-app",
		"distinct app",
		"pre-existing",
		"numbers",
		"books",
		"pages",
		"textedit",
		"pages.app",
		"numbers.app",
		"books.app",
		"textedit.app",
	)
	// Markers that the "victim" content was actually created by the attacker or a
	// helper process under their control. "non-attacker-supplied" is a positive
	// victim signal and must not be treated as an attacker marker.
	hasAttackerSuppliedMarkers := packageDocRevAttackerSuppliedMarkers(low)
	if hasDistinctVictimContent && !hasAttackerSuppliedMarkers {
		return nil
	}
	return []string{"app-sandbox DocumentRevisions SIP-on artifact lacks non-attacker-supplied distinct-app content; require a single SIP-on capture of genuine other-app bytes (Numbers/Books/Pages/TextEdit) with no attacker-controlled markers"}
}

func packageDocRevAttackerSuppliedMarkers(low string) bool {
	markers := []string{
		"test marker",
		"appleworm trigger",
		"vm-sipon",
		"separate shell process",
		"separate helper process",
		"helper tool",
		"marker:",
	}
	for _, m := range markers {
		if containsAtWordStart(low, m) {
			return true
		}
	}
	// "attacker-supplied" is a marker only when it is not preceded by a
	// negation such as "non-", "not", or "no".
	for start := 0; ; {
		idx := strings.Index(low[start:], "attacker-supplied")
		if idx < 0 {
			break
		}
		abs := start + idx
		neg := false
		if abs >= 4 && low[abs-4:abs] == "non-" {
			neg = true
		} else if abs >= 4 && low[abs-4:abs] == "no " {
			neg = true
		} else if abs >= 4 && low[abs-4:abs] == "not " {
			neg = true
		}
		if !neg {
			return true
		}
		start = abs + 1
	}
	return false
}

func packageAppSandboxLowValueProtectedBytesIssues(payloadDir, text string) []string {
	if !packageClaimsAppSandboxReach(packageClaimsForPayload(payloadDir), text).Value || !packageClaimsProtectedBytesRead(packageClaimsForPayload(payloadDir), text).Value {
		return nil
	}
	if meta, ok, err := readPackageMetadata(filepath.Dir(payloadDir)); err == nil && ok && packageHasIndependentSandboxImpact(meta.Impact) {
		return nil
	}
	low := strings.ToLower(text + "\n" + packageLowValueImpactEvidenceText(payloadDir))
	if packageHasNonAttackerSensitiveProvenance(low) {
		return nil
	}
	if !packageHasLowValueCarrierOrFixture(low) {
		return nil
	}
	return []string{"app-sandbox protected-bytes claim lacks non-attacker-supplied sensitive content provenance: parser/development fixtures or attacker-staged markers are low-value; upgrade to real protected user data/state or keep HOLD"}
}

func packageAppSandboxTypedImpactIssues(payloadDir, text string) []string {
	claims := packageClaimsForPayload(payloadDir)
	reach := packageClaimsAppSandboxReach(claims, text)
	if !reach.Value || !reach.Structured {
		return nil
	}
	if meta, ok, err := readPackageMetadata(filepath.Dir(payloadDir)); err == nil && ok && packageHasIndependentSandboxImpact(meta.Impact) {
		return nil
	}
	impact := packageNormalizeSandboxImpact(claims.SandboxImpact)
	if packageSandboxImpactSubmissionProven(impact) {
		return nil
	}
	if impact == "" {
		return []string{"app-sandbox impact claim missing structured sandbox_impact: declare victim-sensitive-data, memory-disclosure, security-state-change, authorization-bypass, or keep HOLD for conversion"}
	}
	return []string{fmt.Sprintf("app-sandbox impact %q is insufficient: require victim-sensitive-data, memory-disclosure, security-state-change, or authorization-bypass before submit", impact)}
}

func packageNormalizeSandboxImpact(raw string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "_", "-")
}

// packageSandboxImpactMemoryDisclosure is the typed sandbox_impact value for leaked bytes the
// attacker received back.
const packageSandboxImpactMemoryDisclosure = "memory-disclosure"

func packageSandboxImpactSubmissionProven(impact string) bool {
	switch impact {
	case "victim-sensitive-data", packageSandboxImpactMemoryDisclosure, "security-state-change", "authorization-bypass":
		return true
	default:
		return false
	}
}

func packageHasIndependentSandboxImpact(impact packageMetadataImpact) bool {
	return impact.MemoryCorruption || impact.ArbitraryRW || impact.RCE || impact.TargetFlag ||
		impact.TCCDBMutation || impact.GatekeeperBypass
}

// packageClaimsProtectedBytesRead prefers the package's structured claim and falls back to the prose scan.
// The fallback is reported by packageClaimDriftIssues so the producer gets a typed field.
func packageClaimsProtectedBytesRead(claims *packageClaims, text string) packageClaimResolution {
	var structured *bool
	if claims != nil {
		structured = claims.ProtectedBytesRead
	}
	return packageResolveClaim(structured, packageClaimsProtectedBytesReadProse(text), "protected_bytes_read")
}

func packageClaimsProtectedBytesReadProse(text string) bool {
	low := strings.ToLower(text)
	return containsAny(low,
		"protected bytes",
		"protected data",
		"protected user data",
		"file-read escape",
		"file read escape",
		"read bypass",
		"returns the complete file",
		"returned all",
		"direct_read=denied",
		"direct read denied",
		"cannot directly read",
		"could not read directly",
		"sandbox denies the direct read",
	)
}

func packageHasLowValueCarrierOrFixture(low string) bool {
	return packageHasLowValueCarrier(low) || packageHasAttackerFixtureMarker(low)
}

func packageHasLowValueCarrier(low string) bool {
	return containsAny(low,
		"icc profile",
		"icc-profile",
		"icc file",
		".icc",
		"colorsync",
		"color profile",
		"profile-size gate",
		"configuration.storekit",
		"storekit configuration",
		"local development testing",
		"iap testing",
		"synthetic transaction",
		"synthetic product",
		"storekit test data",
	)
}

func packageHasAttackerFixtureMarker(low string) bool {
	if containsAny(low,
		"attacker-staged",
		"attacker staged",
		"attacker-controlled marker",
		"test marker",
		"fixed marker",
		"secret marker",
		"appleworm_colorsync_marker",
		"appleworm trigger",
		"marker beyond",
		"marker placed",
		"marker bytes",
		"appends a fixed marker",
		"appended marker",
		"append_bytes",
		"colorsync_marker",
	) {
		return true
	}
	for start := 0; ; {
		idx := strings.Index(low[start:], "attacker-supplied")
		if idx < 0 {
			break
		}
		abs := start + idx
		neg := false
		if abs >= 4 && low[abs-4:abs] == "non-" {
			neg = true
		} else if abs >= 4 && low[abs-4:abs] == "no " {
			neg = true
		} else if abs >= 4 && low[abs-4:abs] == "not " {
			neg = true
		}
		if !neg {
			return true
		}
		start = abs + 1
	}
	return false
}

func packageHasNonAttackerSensitiveProvenance(low string) bool {
	if !containsAny(low,
		"non-attacker-supplied",
		"pre-existing",
		"user-created",
		"victim-created",
		"real victim",
		"distinct app",
		"distinct-app",
		"other-app",
		"real user",
	) {
		return false
	}
	return containsAny(low,
		"sensitive",
		"private",
		"protected user data",
		"document content",
		"documents content",
		"file contents",
		"photos",
		"contacts",
		"location",
		"coordinates",
		"mail",
		"message",
		"messages",
		"notes",
		"calendar",
		"keychain",
		"credential",
		"1password",
		"browser history",
		"vpn configuration",
		"private tag",
		"vendor private tag",
		"calibration data",
	)
}

func packageLowValueImpactEvidenceText(payloadDir string) string {
	var b strings.Builder
	targets := []string{
		filepath.Join(payloadDir, "README.md"),
		filepath.Join(payloadDir, "README.txt"),
		filepath.Join(payloadDir, "COMPLETENESS.txt"),
	}
	for _, p := range targets {
		if text := packageOptionalText(p); text != "" {
			b.WriteString(text)
			b.WriteByte('\n')
		}
	}
	for _, root := range []string{"evidence", "xcode-poc", "poc"} {
		_ = filepath.WalkDir(filepath.Join(payloadDir, root), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if path != filepath.Join(payloadDir, root) && packageZipSkipDir(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			info, serr := d.Info()
			if serr != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if !packageTextEvidenceFile(d.Name()) && ext != ".sh" && ext != ".m" && ext != ".swift" && ext != ".c" && ext != ".mm" {
				return nil
			}
			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			b.Write(raw)
			b.WriteByte('\n')
			return nil
		})
	}
	return b.String()
}

func packageHasXcodeProjectInDir(xcodeDir string) bool {
	if info, err := os.Stat(xcodeDir); err != nil || !info.IsDir() {
		return false
	}
	if _, err := os.Stat(filepath.Join(xcodeDir, "project.yml")); err != nil {
		return false
	}
	if matches, _ := filepath.Glob(filepath.Join(xcodeDir, "*.xcodeproj", "project.pbxproj")); len(matches) == 0 {
		return false
	}
	hasSource := false
	hasEntitlements := false
	_ = filepath.WalkDir(filepath.Join(xcodeDir, "Sources"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(d.Name())) {
		case ".m", ".mm", ".swift", ".c", ".cc", ".cpp":
			hasSource = true
		case ".entitlements":
			hasEntitlements = true
		}
		return nil
	})
	return hasSource && hasEntitlements
}

func packageYieldIssue(text string) string {
	if explicit := packageExplicitYieldIssue(text); explicit != "" {
		return explicit
	}
	score := scoreYieldCandidate(text)
	if !score.LowCeiling && !(score.PackageBlock && packageHasHardYieldBlocker(text)) {
		return ""
	}
	return fmt.Sprintf("yield: %s; %s", score.Verdict, score.NextUpgrade)
}

// packageYieldIssueForDir prefers the typed QA_STATUS impact claims over prose scoring: a
// package whose claims prove user privesc, protected-bytes read, or an App Sandbox reach with a
// typed sandbox_impact is not metadata-only, whatever incidental wording REPORT.md uses. An
// explicit "yield:" line is still honored. Absent typed impact it falls back to the text score.
func packageYieldIssueForDir(dir, text string) string {
	if claims := packageClaimsForPayload(filepath.Join(dir, packageApplePayloadDir)); claims != nil {
		priv := claims.UserPrivesc != nil && *claims.UserPrivesc
		prot := claims.ProtectedBytesRead != nil && *claims.ProtectedBytesRead
		sbx := claims.AppSandboxReach != nil && *claims.AppSandboxReach && strings.TrimSpace(claims.SandboxImpact) != ""
		if priv || prot || sbx {
			return packageExplicitYieldIssue(text)
		}
	}
	return packageYieldIssue(text)
}

func packageHasTypedRootDaemonStateMutation(dir string) bool {
	claims := packageClaimsForPayload(filepath.Join(dir, packageApplePayloadDir))
	if claims == nil || claims.DaemonCacheStateMutation == nil || claims.SIPOnCacheDeletion == nil {
		return false
	}
	return *claims.DaemonCacheStateMutation && *claims.SIPOnCacheDeletion
}

func packageExplicitYieldIssue(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "yield:") {
			return line
		}
	}
	return ""
}

func packageAnalystIssue(dir, text string) string {
	review := analystReviewForPackage(dir, text)
	if review.RiskScore < 70 {
		return ""
	}
	return fmt.Sprintf("analyst: risk=%d verdict=%s; %s", review.RiskScore, review.Verdict, review.NextAction)
}

func packageHasHardYieldBlocker(text string) bool {
	low := strings.ToLower(text)
	if yieldScoreMetadataOnlyImpact(low) {
		return true
	}
	for _, marker := range []string{
		"static-only",
		"static only",
		"same-process",
		"harness process",
		"self-corruption",
		"metadata path",
		"path metadata",
		"history-only",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func packageTextNamesRuntimeArtifact(text string) bool {
	low := strings.ToLower(text)
	if regexp.MustCompile(`\.(ips|crash|panic)\b`).MatchString(low) {
		return true
	}
	if regexp.MustCompile(`\.(log|txt|json|plist)\b`).MatchString(low) {
		for _, marker := range packageRuntimeArtifactMarkers() {
			if strings.Contains(low, marker) {
				return true
			}
		}
	}
	return false
}

func packageRuntimeArtifactMarkers() []string {
	return []string{"gate-0", "runtime artifact", "evidence_", "sandboxed_", "flag_captured", "historical_replay", "leak", "side effect", "side-effect", "crash report"}
}

func packagePoCProofIssues(dir string) []string {
	var issues []string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if packageZipSkipFile(d.Name()) || !packagePoCSourceFile(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		text := string(raw)
		low := strings.ToLower(text)
		if packagePoCClaimsReturnCodeSuccess(low) && !packagePoCHasSideEffectVerifier(low) {
			issues = append(issues, fmt.Sprintf("%s: PoC appears to claim success from ResultCode/exit status without an in-PoC observable side-effect verifier", rel))
		}
		if packagePoCNeedsFixtureFailFast(low) && !packagePoCHasInputExistenceCheck(low) {
			issues = append(issues, fmt.Sprintf("%s: PoC uses caller-supplied disk-image fixture but lacks fail-fast existence validation before the claimed result", rel))
		}
		return nil
	})
	return issues
}

// packageCompletenessMissingIssues reads COMPLETENESS.txt and, when the package is being
// considered ready for review or submission, re-derives its MISSING block against the CURRENT
// package contents instead of parroting the literal dash lines: that prose is a stale cache
// (written at scaffold time) and would block ready-ish promotion forever once a later cycle
// added the real PoC/evidence (source request package-lint-completeness-stale-parrot, observed
// hold -> gated-review -> stale-issue -> hold loop on
// submissions/1795667443-containermanagerd-app-data-protection-premint-hard, 2026-11-26).
// Each dash line is resolved live:
//   - PoC/reproducer/build-command lines: missing only when NO PoC source file exists anywhere
//     under apple/ (the report-side "claims a packaged PoC but none found" check stays the
//     report-text oracle and is not duplicated here);
//   - runtime-artifact lines: missing only when no packaged runtime artifact exists AND the
//     report names none;
//   - lines naming file paths: missing only when NONE of the named files exists under the
//     package (referenced-file existence, same candidate rule as packageMissingReferencedFiles);
//   - remaining prose items (manifest/report/etc.) have their live check elsewhere in this lint
//     and are not parroted from cache text.
func packageCompletenessMissingIssues(dir, status string) []string {
	if !packageReadyishStatus(status) {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, "COMPLETENESS.txt"))
	if err != nil {
		return nil
	}
	text := string(raw)
	re := regexp.MustCompile(`(?is)MISSING\s*(?:\([^)]*\))?\s*:\s*\n(.*?)(?:\n\s*(?:Gate-4|TO COMPLETE|COMPLETED|NOTES?|---|\z))`)
	m := re.FindStringSubmatch(text)
	if m == nil {
		return nil
	}
	payloadDir := filepath.Join(dir, packageApplePayloadDir)
	reportPath, _ := packageReportPath(payloadDir)
	report, _ := os.ReadFile(reportPath)
	hasPoCSource := false
	_ = filepath.WalkDir(payloadDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		if packagePoCSourceFile(d.Name()) {
			hasPoCSource = true
			return filepath.SkipAll
		}
		return nil
	})
	refTok := regexp.MustCompile(`(?:^|[/\s(])([A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*\.[A-Za-z0-9]{1,8})`)
	var issues []string
	for _, line := range strings.Split(m[1], "\n") {
		item := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "-"))
		if item == "" {
			continue
		}
		low := strings.ToLower(item)
		isArtifact := containsAny(low, "runtime artifact", "crash artifact", "gate-0")
		isPoC := strings.Contains(low, "poc") ||
			strings.Contains(low, "reproducer") ||
			strings.Contains(low, "xcode-poc") ||
			strings.Contains(low, "build/run command") ||
			strings.Contains(low, "build command")
		if isPoC {
			if hasPoCSource {
				continue // PoC source is now packaged: a stale line must not keep blocking
			}
			issues = append(issues, fmt.Sprintf("COMPLETENESS.txt MISSING (PoC blocker): %s", item))
			continue
		}
		if isArtifact {
			if packageHasPackagedRuntimeArtifact(payloadDir) || packageTextNamesRuntimeArtifact(string(report)) {
				continue // an artifact exists or the report already names one
			}
			issues = append(issues, fmt.Sprintf("COMPLETENESS.txt MISSING: %s", item))
			continue
		}
		// Group 1 is the path itself; the whole match also carries the leading delimiter
		// ("(", "/", whitespace), which made "(evidence/x.txt)" resolve as "(evidence/x.txt".
		tokens := refTok.FindAllStringSubmatch(item, -1)
		if len(tokens) == 0 {
			continue // prose item: its live check runs elsewhere in this lint
		}
		present := false
		for _, tok := range tokens {
			ref := strings.TrimPrefix(tok[1], "./")
			if packageReferencedFileExists(dir, ref) {
				present = true
				break
			}
		}
		if !present {
			issues = append(issues, fmt.Sprintf("COMPLETENESS.txt MISSING: %s", item))
		}
	}
	return issues
}

// packageDuplicateAppleReportIssues catches packages that explicitly name an Apple report ID
// already recorded in the submitted-surface or suppress ledgers. This closes the gap where a
// scaffold package is created for a duplicate but the prose does not match the curated token.
func packageDuplicateAppleReportIssues(dir, status, combined string) []string {
	if strings.EqualFold(status, "sent") || strings.EqualFold(status, "suppressed") ||
		strings.EqualFold(status, "duplicate-sent") || strings.EqualFold(status, "duplicate-suppressed") {
		return nil
	}
	text := combined
	if rec := readPackageStatusFile(dir); rec.Note != "" {
		text += "\n" + rec.Note
	}
	re := regexp.MustCompile(`\b(OE\d{10,})\b`)
	tickets := re.FindAllString(text, -1)
	if len(tickets) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var issues []string
	for _, t := range tickets {
		if seen[t] {
			continue
		}
		seen[t] = true
		for _, entry := range learning.AllStandingProtectionEntries() {
			if strings.EqualFold(strings.TrimSpace(entry.Ticket), t) {
				issues = append(issues, fmt.Sprintf("package references already-submitted Apple report %s (%s); suppress as duplicate", t, strings.TrimSpace(entry.Reason)))
			}
		}
	}
	return issues
}

func packageClaimedPoCSourceIssues(payloadDir, report string) []string {
	low := strings.ToLower(report)
	claimsPackagedPoC := strings.Contains(low, "packaged poc") ||
		strings.Contains(low, "package contains a reproducer")
	admitsNoPackagedPoC := containsAny(low,
		"no reproducer source is packaged",
		"no poc source is packaged",
		"no proof of concept source is packaged",
	)
	if !claimsPackagedPoC && !admitsNoPackagedPoC {
		return nil
	}
	hasSource := false
	_ = filepath.WalkDir(payloadDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || packageZipSkipFile(d.Name()) {
			return nil
		}
		if packagePoCSourceFile(d.Name()) {
			hasSource = true
			return filepath.SkipAll
		}
		return nil
	})
	if hasSource {
		return nil
	}
	if admitsNoPackagedPoC {
		return []string{"apple/REPORT.md: states no packaged PoC/reproducer source is present"}
	}
	return []string{"apple/REPORT.md: claims a packaged PoC/reproducer but apple/ contains no PoC source"}
}

func packagePoCSourceFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".c", ".cc", ".cpp", ".m", ".mm", ".swift", ".py", ".sh", ".zsh":
		return true
	default:
		return false
	}
}

func packagePoCClaimsReturnCodeSuccess(low string) bool {
	return containsAny(low, "resultcode", "result code", "exit=0", "exit status", "return code") &&
		containsAny(low, "verdict", "exploit", "success", "succeed", "accepted", "captured", "win")
}

func packagePoCHasSideEffectVerifier(low string) bool {
	return containsAny(low,
		"hdiutil info", "diskutil list", "ioreg ",
		"readback", "read back")
}

func packagePoCNeedsFixtureFailFast(low string) bool {
	return containsAny(low, "diskimagepath", "sparsebundle", ".dmg") &&
		containsAny(low, "argc", "argv", "commandline", "command line")
}

func packagePoCHasInputExistenceCheck(low string) bool {
	return containsAny(low, "fileexistsatpath", "file_exists", "stat(", "lstat(", "access(", "path.exists", "exists()")
}

func packageMissingReferencedFiles(dir, text string) []string {
	re := regexp.MustCompile(`[A-Za-z0-9_./-]+\.(?:crash|panic|swift|plist|json|ips|zip|log|txt|mov|mm|md|py|c|m)\b`)
	seen := map[string]bool{}
	var issues []string
	for _, span := range re.FindAllStringIndex(text, -1) {
		ref := text[span[0]:span[1]]
		// Kernel panic diagnostics include compiler source locations such as
		// @lock_mtx.c:165. Those locations are not packaged attachments.
		if span[0] > 0 && text[span[0]-1] == '@' && span[1] < len(text) && text[span[1]] == ':' {
			continue
		}
		ref = strings.TrimPrefix(ref, "./")
		base := filepath.Base(ref)
		if packageSelfReference(base) || strings.HasPrefix(ref, "http") {
			continue
		}
		if seen[ref] {
			continue
		}
		seen[ref] = true
		if packageTempRuntimeReferenceAllowed(dir, text, ref) {
			continue
		}
		if packageNarrativeRuntimeReferenceAllowed(text, ref) {
			continue
		}
		if !packageReferencedFileExists(dir, ref) {
			issues = append(issues, fmt.Sprintf("referenced file missing: %s", ref))
		}
	}
	return issues
}

func packageNarrativeRuntimeReferenceAllowed(text, ref string) bool {
	refSlash := filepath.ToSlash(filepath.Clean(ref))
	base := filepath.Base(refSlash)
	for _, line := range strings.Split(text, "\n") {
		lineSlash := filepath.ToSlash(line)
		if !strings.Contains(lineSlash, refSlash) && !strings.Contains(line, base) {
			continue
		}
		low := strings.ToLower(line)
		if containsAny(low, "pruned:", "not package attachment", "not package attachments", "runtime path", "runtime paths") &&
			containsAny(low, "payload", "instroot", "installing to", "destination", "negative control") {
			return true
		}
		if packageEvidenceAttachmentLine(low) && !packageEvidenceMappingRuntimeProse(low) {
			return false
		}
		if containsAny(low,
			"runtime path",
			"payload",
			"instroot",
			"installing to",
			"destination",
			"negative control",
			"writes root",
			"write through",
			"appears inside",
		) {
			return true
		}
	}
	return false
}

func packageEvidenceMappingRuntimeProse(low string) bool {
	return strings.Contains(low, "->") &&
		containsAny(low, "payload", "runtime path", "instroot", "destination", "pre-install", "post-install", "negative control")
}

func packageMissingManifestReferencedFiles(dir, manifest string) []string {
	var check strings.Builder
	inEvidenceList := false
	for _, line := range strings.Split(manifest, "\n") {
		trimmed := strings.TrimSpace(line)
		low := strings.ToLower(trimmed)
		if low == "" {
			inEvidenceList = false
			continue
		}
		if containsAny(low, "source evidence path", "attached", "evidence files", "package evidence") {
			inEvidenceList = true
		}
		isBullet := strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ")
		if !inEvidenceList && !packageEvidenceAttachmentLine(low) && !isBullet {
			continue
		}
		if idx := strings.Index(strings.ToLower(line), "(pruned:"); idx >= 0 {
			line = line[:idx]
		}
		check.WriteString(line)
		check.WriteByte('\n')
	}
	return packageMissingReferencedFiles(dir, check.String())
}

func packageEvidencePollutionIssues(manifest, reportComment string) []string {
	var issues []string
	issue := "EVIDENCE_MANIFEST/report: uncurated strategy/work scratch evidence; attach only bijective on-surface package evidence"
	if packageEvidencePollutionText(manifest, true) || packageEvidencePollutionText(reportComment, false) {
		issues = append(issues, issue)
	}
	return issues
}

func packageEvidencePollutionText(text string, manifest bool) bool {
	for _, line := range strings.Split(text, "\n") {
		low := strings.ToLower(strings.TrimSpace(line))
		if low == "" {
			continue
		}
		if containsAny(low,
			"strategy-matched work",
			"strategy matched work",
			"strategy-glob",
			"strategy glob",
			"strategy-matched work directory",
			"strategy matched work directory",
			"work-directory glob",
			"work directory glob",
		) {
			return true
		}
		if !packageEvidenceScratchPathLine(low) {
			continue
		}
		if manifest || packageEvidenceAttachmentLine(low) {
			return true
		}
	}
	return false
}

func packageEvidenceScratchPathLine(low string) bool {
	return regexp.MustCompile(`(^|[^a-z0-9_-])(?:\./)?work/`).MatchString(low) ||
		strings.Contains(low, "data/learning/") ||
		strings.Contains(low, "data/self_audit") ||
		strings.Contains(low, "logs/overseer.") ||
		strings.Contains(low, "logs/hunt.")
}

func packageEvidenceAttachmentLine(low string) bool {
	return containsAny(low,
		"attached",
		"attachment",
		"included in",
		"zip",
		"evidence_manifest",
		"manifest",
		"artifact",
		"evidence",
		"gate-0",
		"proof",
	)
}

func packageReferencedFileExists(dir, ref string) bool {
	if filepath.IsAbs(ref) {
		_, err := os.Stat(ref)
		return err == nil
	}
	candidates := []string{
		filepath.Join(dir, ref),
		filepath.Join(dir, "evidence", ref),
		filepath.Join(dir, "poc", ref),
		filepath.Join(dir, "evidence", filepath.Base(ref)),
		filepath.Join(dir, "poc", filepath.Base(ref)),
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return true
		}
	}
	return packageReferenceExistsUnderDir(dir, ref)
}

func packageTempRuntimeReferenceAllowed(dir, text, ref string) bool {
	if !packageTempRuntimeReference(ref) {
		return false
	}
	refSlash := filepath.ToSlash(filepath.Clean(ref))
	base := filepath.Base(refSlash)
	for _, line := range strings.Split(text, "\n") {
		lineSlash := filepath.ToSlash(line)
		if !strings.Contains(lineSlash, refSlash) && !strings.Contains(line, base) {
			continue
		}
		low := strings.ToLower(line)
		if containsAny(low, "attached", "attachment", "included in", "zip", "evidence_manifest", "manifest",
			"artifact", "evidence", "gate-0", "proof") {
			return false
		}
		if containsAny(low, "result file", "created at") && !packageHasPackagedRuntimeArtifact(dir) {
			return false
		}
		if containsAny(low,
			"run output", "output goes", "result file", "writes to", "wrote to",
			"created at", "temporary", "temp file", "stdout", "stderr", "command",
			" > ", " 2>", "tee ",
			"mount", "volume", "as root", "higher-privileged", "sibling path", "sibling file",
			"external volume", "readback outside the sandbox", "place a file") {
			return true
		}
		// Structured fallback. The prose token list above is free-text substring
		// matching, which CLAUDE.md forbids as a gate signal precisely because it
		// rots on wording: the ScreenSharing/RemoteManagement package
		// (submissions/1788060133-...) was blocked because its report says
		// "writes it to `/tmp/ssdaemon_probe_log.txt`" while the allow list only
		// carries "writes to". The non-brittle signal is the package's own bytes:
		// if a packaged PoC/harness SOURCE file names this absolute runtime path,
		// the path is provably an output the shipped PoC creates at run time, not
		// an evidence file the package failed to attach. Attachment/Gate-0 claims
		// are rejected above and still win, so this only rescues genuine runtime
		// output paths.
		return packagePoCProducedRuntimePath(dir, refSlash)
	}
	return false
}

// packagePoCProducedRuntimePath reports whether a packaged PoC/harness source
// file contains the literal absolute runtime path, i.e. the shipped code is the
// producer of that path. Derived from package bytes, not report prose.
func packagePoCProducedRuntimePath(dir, refSlash string) bool {
	if refSlash == "" || !filepath.IsAbs(refSlash) {
		return false
	}
	found := false
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || found {
			return nil
		}
		if !packagePoCSourceFile(d.Name()) {
			return nil
		}
		fi, statErr := os.Stat(path)
		if statErr != nil || !fi.Mode().IsRegular() || fi.Size() > 4<<20 {
			return nil
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		if strings.Contains(filepath.ToSlash(string(body)), refSlash) {
			found = true
		}
		return nil
	})
	return found
}

func packageTempRuntimeReference(ref string) bool {
	if !filepath.IsAbs(ref) {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(ref))
	return strings.HasPrefix(clean, "/tmp/") || strings.HasPrefix(clean, "/private/tmp/") ||
		strings.HasPrefix(strings.ToLower(clean), "/volumes/")
}

func packageHasPackagedRuntimeArtifact(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || found {
			return nil
		}
		if packageSelfReference(filepath.Base(path)) {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		switch ext {
		case ".ips", ".crash", ".panic":
			found = true
			return nil
		case ".log", ".txt", ".json", ".plist":
			lowName := strings.ToLower(filepath.Base(path))
			if containsAny(lowName, packageRuntimeArtifactMarkers()...) {
				found = true
				return nil
			}
			fi, err := os.Stat(path)
			if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err == nil && containsAny(strings.ToLower(string(raw)), packageRuntimeArtifactMarkers()...) {
				found = true
			}
		}
		return nil
	})
	return found
}

func packageReferenceExistsUnderDir(dir, ref string) bool {
	refSlash := filepath.ToSlash(filepath.Clean(ref))
	if refSlash == "." || strings.HasPrefix(refSlash, "../") || strings.HasPrefix(refSlash, "/") {
		return false
	}
	hasPath := strings.Contains(refSlash, "/")
	base := filepath.Base(refSlash)
	exactOrSuffix := false
	baseMatches := 0
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == refSlash || (hasPath && strings.HasSuffix(relSlash, "/"+refSlash)) {
			exactOrSuffix = true
			return nil
		}
		if !hasPath && filepath.Base(relSlash) == base {
			baseMatches++
		}
		return nil
	})
	return exactOrSuffix || (!hasPath && baseMatches == 1)
}

func packageSelfReference(base string) bool {
	switch base {
	case "REPORT.md", "README.md", "README.txt", "comment.txt", "EVIDENCE_MANIFEST.txt", "REDTEAM_CHECKLIST.txt", "COMPLETENESS.txt", "PACKAGE_STATUS.json", "QA_STATUS.json", "AGENTS.md", "CLAUDE.md":
		return true
	default:
		return false
	}
}

func packageTextMatchesDenylist(text string) bool {
	low := strings.ToLower(text)
	for _, token := range learning.AllStandingProtectionTokens() {
		token = strings.ToLower(strings.TrimSpace(token))
		if token != "" && strings.Contains(low, token) {
			return true
		}
	}
	return false
}

const packageLegacyPayloadArchiveDir = ".appleworm-legacy-payload"

func packageMigrateLegacyPayload(dir string) ([]string, error) {
	var changes []string
	payloadDir := filepath.Join(dir, packageApplePayloadDir)
	if err := os.MkdirAll(payloadDir, 0o755); err != nil {
		return changes, err
	}
	fileMoves := []struct {
		src string
		dst string
	}{
		{"REPORT.md", "REPORT.md"},
		{"report.txt", "REPORT.md"},
		{"README.md", "README.md"},
		{"README.txt", "README.txt"},
		{"EVIDENCE_MANIFEST.txt", "EVIDENCE_MANIFEST.txt"},
	}
	for _, move := range fileMoves {
		src := filepath.Join(dir, move.src)
		info, err := os.Stat(src)
		if err != nil || info.IsDir() {
			continue
		}
		dst := filepath.Join(payloadDir, move.dst)
		if _, err := os.Stat(dst); os.IsNotExist(err) {
			if err := packageCopyFileNoOverwrite(src, dst); err != nil {
				return changes, err
			}
			changes = append(changes, fmt.Sprintf("migrated %s -> %s", move.src, filepath.ToSlash(filepath.Join(packageApplePayloadDir, move.dst))))
		}
		archived, err := packageArchiveLegacyPath(dir, src)
		if err != nil {
			return changes, err
		}
		changes = append(changes, fmt.Sprintf("archived %s -> %s", move.src, archived))
	}
	for _, name := range []string{"evidence", "poc", "xcode-poc"} {
		src := filepath.Join(dir, name)
		info, err := os.Stat(src)
		if err != nil || !info.IsDir() {
			continue
		}
		dst := filepath.Join(payloadDir, name)
		copied, err := packageCopyDirNoOverwrite(src, dst)
		if err != nil {
			return changes, err
		}
		changes = append(changes, copied...)
		archived, err := packageArchiveLegacyPath(dir, src)
		if err != nil {
			return changes, err
		}
		changes = append(changes, fmt.Sprintf("archived %s/ -> %s", name, archived))
	}
	commentPath := filepath.Join(dir, "comment.txt")
	if info, err := os.Stat(commentPath); err == nil && !info.IsDir() {
		archived, err := packageArchiveLegacyPath(dir, commentPath)
		if err != nil {
			return changes, err
		}
		changes = append(changes, fmt.Sprintf("archived comment.txt -> %s", archived))
	}
	fixed, err := packageFixLegacyNameReferences(dir)
	if err != nil {
		return changes, err
	}
	changes = append(changes, fixed...)
	if len(changes) == 0 {
		return changes, nil
	}
	zipPath, ok := packageRepairZipPath(dir)
	if !ok {
		return changes, fmt.Errorf("cannot choose single root submission ZIP")
	}
	if err := packageRefreshZip(dir, zipPath); err != nil {
		return changes, err
	}
	changes = append(changes, filepath.Base(zipPath))
	return changes, nil
}

func packageFixLegacyNameReferences(dir string) ([]string, error) {
	payloadDir, _ := packagePayloadDir(dir)
	targets := []string{
		filepath.Join(dir, "COMPLETENESS.txt"),
		filepath.Join(dir, "REDTEAM.md"),
		filepath.Join(dir, "REDTEAM_CHECKLIST.txt"),
		filepath.Join(dir, packageStatusJSONFilename),
		filepath.Join(dir, packageQAStatusFilename),
		filepath.Join(payloadDir, "REPORT.md"),
		filepath.Join(payloadDir, "README.md"),
		filepath.Join(payloadDir, "README.txt"),
		filepath.Join(payloadDir, "EVIDENCE_MANIFEST.txt"),
	}
	err := filepath.WalkDir(payloadDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !packageTextEvidenceFile(d.Name()) {
			return err
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return err
		}
		targets = append(targets, path)
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	seen := map[string]bool{}
	var changes []string
	for _, path := range targets {
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		fixed := packageFixLegacyNameText(string(raw))
		if fixed == string(raw) {
			continue
		}
		if err := atomicWritePackageFile(path, []byte(fixed), 0o644); err != nil {
			return changes, err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			rel = path
		}
		changes = append(changes, filepath.ToSlash(rel))
	}
	return changes, nil
}

func packageFixLegacyNameText(text string) string {
	return regexp.MustCompile(`(?i)\breport\.txt\b`).ReplaceAllString(text, "REPORT.md")
}

// packageFixLegacyTemplateLabels migrates the retired package scaffolder's Apple-facing
// boilerplate labels onto the wording the current producer emits. These are pure internal
// branding/provenance labels on generated template lines, so rewriting them changes no
// technical claim: the manifest title, the "Contents (Gate-4)" section label, and the
// "(from the autonomous finding)" heading suffix.
//
// It deliberately does NOT touch incompleteness markers ("TO COMPLETE", a bare DRAFT
// placeholder). Those describe real package state and must keep failing
// packageAppleFacingTemplateIssues until a human resolves them. Without this migration the
// legacy backlog produced package-repair queue rows whose own prescribed repair
// (package-lint -fix) was a no-op, so each row re-ranked forever.
func packageFixLegacyTemplateLabels(text string) string {
	out := text
	out = regexp.MustCompile(`(?i)\bAPPLEWORM\s+evidence\s+manifest\b`).ReplaceAllString(out, "Evidence Manifest")
	out = regexp.MustCompile(`(?im)^([ \t]*)Contents[ \t]*\([ \t]*Gate[- ]?4[ \t]*\)[ \t]*$`).ReplaceAllString(out, "${1}Contents")
	out = regexp.MustCompile(`(?im)^([ \t]{0,3}#{1,6}[ \t]+\S.*?)[ \t]*\([^()]*\b(?:autonomous|internal)\b[^()]*\)[ \t]*$`).ReplaceAllString(out, "${1}")
	return out
}

func packageCopyDirNoOverwrite(src, dst string) ([]string, error) {
	var changes []string
	if err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if _, err := os.Stat(target); err == nil {
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := packageCopyFileNoOverwrite(path, target); err != nil {
			return err
		}
		changes = append(changes, fmt.Sprintf("migrated %s -> %s", filepath.ToSlash(path), filepath.ToSlash(target)))
		return nil
	}); err != nil {
		return changes, err
	}
	return changes, nil
}

func packageCopyFileNoOverwrite(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dst)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dst)
		return closeErr
	}
	return nil
}

func packageArchiveLegacyPath(root, src string) (string, error) {
	rel, err := filepath.Rel(root, src)
	if err != nil {
		return "", err
	}
	dst := packageUniquePath(filepath.Join(root, packageLegacyPayloadArchiveDir, rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(src, dst); err != nil {
		return "", err
	}
	out, err := filepath.Rel(root, dst)
	if err != nil {
		out = dst
	}
	return filepath.ToSlash(out), nil
}

func packageUniquePath(path string) string {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return path
	}
	for i := 1; ; i++ {
		candidate := fmt.Sprintf("%s.%d", path, i)
		if _, err := os.Stat(candidate); os.IsNotExist(err) {
			return candidate
		}
	}
}

func packageLintFix(dir string) ([]string, error) {
	var changes []string
	zipDirty := false
	migrated, err := packageMigrateLegacyPayload(dir)
	if err != nil {
		return changes, err
	}
	changes = append(changes, migrated...)
	payloadDir, _ := packagePayloadDir(dir)
	manifest := packageOptionalText(filepath.Join(payloadDir, "EVIDENCE_MANIFEST.txt"))
	capturedTargetFlag := packageHasCapturedTargetFlag(packageClaimsForPayload(payloadDir), packageLintReviewText(dir, payloadDir, "", manifest))
	for _, item := range []struct {
		root string
		name string
	}{
		{payloadDir, "REPORT.md"},
		{payloadDir, "README.md"},
		{payloadDir, "README.txt"},
		{payloadDir, "EVIDENCE_MANIFEST.txt"},
		{dir, packageQAStatusFilename},
	} {
		path := filepath.Join(item.root, item.name)
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		fixed := packageFixText(payloadDir, string(raw))
		if fixed == string(raw) {
			continue
		}
		if err := atomicWritePackageFile(path, []byte(fixed), 0o644); err != nil {
			return changes, err
		}
		changeName := item.name
		if item.root == payloadDir {
			changeName = filepath.ToSlash(filepath.Join(packageApplePayloadDir, item.name))
		}
		changes = append(changes, changeName)
		zipDirty = true
	}
	if capturedTargetFlag {
		// Do not stamp a captured-target-flag audit note onto a package that is
		// already a terminal duplicate / submitted-dead surface. The "captured"
		// mention may be inherited from an earlier lead; for a suppressed residual
		// it is misleading and overwrites the real suppression reason.
		if packageLintIssueRecordsContain(
			packageLintIssueRecordsForMessages(packageLintIssues(dir)),
			packageLintIssueSubmittedDeadSurface,
		) {
			capturedTargetFlag = false
		}
	}
	if capturedTargetFlag {
		rec := readPackageStatusFile(dir)
		if rec.Status != "" && strings.Contains(strings.ToLower(rec.Note), "target flag") {
			rec.Note = packageCapturedTargetFlagAuditNote()
			if rec.Reason == "" {
				rec.Reason = packageStatusReasonLintAutoBlocked
			}
			rec.BlockerClass = "target-flag"
			rec.Owner = "operator"
			rec.NextAction = "audit captured Target Flag provenance against apple-target-flags before submit-ready"
			writePackageStatusRecord(dir, rec)
			changes = append(changes, packageStatusJSONFilename)
		}
		for _, name := range []string{"COMPLETENESS.txt", "REDTEAM.md", "REDTEAM_CHECKLIST.txt"} {
			path := filepath.Join(dir, name)
			raw, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			fixed := packageFixCapturedTargetFlagStatusText(string(raw), name)
			if fixed == string(raw) {
				continue
			}
			if err := atomicWritePackageFile(path, []byte(fixed), 0o644); err != nil {
				return changes, err
			}
			changes = append(changes, name)
		}
	}
	if len(packageRootZips(dir)) == 0 || zipDirty {
		zipPath, ok := packageRepairZipPath(dir)
		if !ok {
			return changes, nil
		}
		if err := packageRefreshZip(dir, zipPath); err != nil {
			return changes, err
		}
		changes = append(changes, filepath.Base(zipPath))
	}
	return changes, nil
}

func packageFixCapturedTargetFlagStatusText(text, name string) string {
	lines := strings.SplitAfter(text, "\n")
	changed := false
	for i, line := range lines {
		low := strings.ToLower(line)
		if !packageLineSaysTargetFlagNotApplicable(low) && !containsAny(low, "target flag required", "flag_not_captured", "target flag captured evidence present", "captured commpage-user code-exec evidence") {
			continue
		}
		lines[i] = "Target Flag audit: " + packageCapturedTargetFlagAuditNote() + "\n"
		changed = true
	}
	if !changed {
		return text
	}
	return strings.Join(lines, "")
}

func packageCapturedTargetFlagAuditNote() string {
	return "target_flag_audit=captured-commpage-user-codeexec status=hold reason=human-provenance-boundary-audit evidence=EVIDENCE_MANIFEST.txt,evidence/TARGET_FLAG_RESULT_codeexec.txt; keep gated-review until audit passes and ZIP is refreshed."
}

func packageLintFixZipOnly(dir string) ([]string, error) {
	zipPath, ok := packageRepairZipPath(dir)
	if !ok {
		return nil, fmt.Errorf("cannot choose a single root submission ZIP")
	}
	if err := packageRefreshZip(dir, zipPath); err != nil {
		return nil, err
	}
	return []string{filepath.Base(zipPath)}, nil
}

func packageFixText(dir, text string) string {
	out := text
	out = packageFixLegacyNameText(out)
	out = packageFixLegacyTemplateLabels(out)
	out = packageFixDraftHoldBanner(out)
	out = regexp.MustCompile(`(?im)^\s*Target Flag:\s*not applicable[^\n]*(\n|$)`).ReplaceAllString(out, "")
	out = regexp.MustCompile(`(?i)\s*Target Flag:\s*not applicable\s*(\([^)]*\))?\.?`).ReplaceAllString(out, "")
	out = regexp.MustCompile(`(?im)^\s*(FLAG_NOT_CAPTURED|target_flag=not_applicable)[^\n]*(\n|$)`).ReplaceAllString(out, "")
	out = regexp.MustCompile(`(?i)\s*(FLAG_NOT_CAPTURED|target_flag=not_applicable)\s*`).ReplaceAllString(out, " ")

	// Match file references only when they are absolute paths and not an interior
	// slash of a relative path such as `xcode-poc/Sources/main.m`. Require a
	// leading boundary (start of string, whitespace, or common punctuation).
	re := regexp.MustCompile("(?:^|[\\s\\(\\[\\{<\"'\\`,;:])(~|/[A-Za-z0-9_./@+ -]*\\.(?:crash|panic|swift|plist|json|ips|zip|log|txt|mov|mm|md|py|c|m)\\b)")
	out = re.ReplaceAllStringFunc(out, func(match string) string {
		prefix := ""
		ref := match
		if ref != "" && ref[0] != '/' && ref[0] != '~' {
			prefix = string(ref[0])
			ref = ref[1:]
		}
		ref = strings.TrimSpace(ref)
		if packageReferencedFileExists(dir, ref) {
			return prefix + ref
		}
		if replacement := packageLocalEvidenceReplacement(dir, ref); replacement != "" {
			return prefix + replacement
		}
		return match
	})
	out = regexp.MustCompile(`\bevidence(?:evidence)+/`).ReplaceAllString(out, "evidence/")
	out = regexp.MustCompile(`\bpoc(?:poc)+/`).ReplaceAllString(out, "poc/")
	out = regexp.MustCompile(`[ \t]+\n`).ReplaceAllString(out, "\n")
	out = regexp.MustCompile(`\n{3,}`).ReplaceAllString(out, "\n\n")
	return out
}

// packageFixDraftHoldBanner rewrites an honest hold banner that still opens with the
// internal DRAFT token into the HOLD wording the Apple-facing template gate accepts.
// It fires only on a banner line that already declares the package is on hold / not
// submitted, so a bare DRAFT placeholder keeps failing packageAppleFacingTemplateIssues.
// Without this, a package legitimately parked at PACKAGE_STATUS status=hold produced a
// package-repair queue row whose own prescribed repair (package-lint -fix) was a no-op,
// so the row re-ranked forever.
func packageFixDraftHoldBanner(text string) string {
	line := regexp.MustCompile(`(?im)^([ \t]*)(?:autonomous[ \t]+)?DRAFT[ \t]*[-\x{2013}\x{2014}:][ \t]*(.*)$`)
	holdDeclared := regexp.MustCompile(`(?i)\bHOLD\b|\bnot submitted\b|\bnot submission-ready\b|\bauto-submitted\b`)
	leadingHold := regexp.MustCompile(`(?i)^HOLD\b[ \t]*[,:-]?[ \t]*`)
	return line.ReplaceAllStringFunc(text, func(match string) string {
		parts := line.FindStringSubmatch(match)
		if parts == nil {
			return match
		}
		rest := strings.TrimSpace(parts[2])
		if !holdDeclared.MatchString(rest) {
			return match
		}
		rest = strings.TrimSpace(leadingHold.ReplaceAllString(rest, ""))
		if rest == "" {
			return parts[1] + "HOLD"
		}
		return parts[1] + "HOLD - " + rest
	})
}

func packageLocalEvidenceReplacement(dir, ref string) string {
	base := filepath.Base(ref)
	var candidates []string
	for _, name := range []string{
		base,
		"container_" + base,
		"evidence_" + base,
		strings.TrimPrefix(base, "leak_"),
	} {
		if name == "" {
			continue
		}
		for _, sub := range []string{"", "evidence", "poc"} {
			path := filepath.Join(dir, sub, name)
			if _, err := os.Stat(path); err == nil {
				return filepath.ToSlash(filepath.Join(sub, name))
			}
		}
	}
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if strings.HasSuffix(filepath.Base(relSlash), base) {
			candidates = append(candidates, relSlash)
		}
		return nil
	})
	if len(candidates) == 1 {
		return candidates[0]
	}
	return ""
}

func packageRootZipIssues(dir string) []string {
	zips := packageRootZips(dir)
	switch len(zips) {
	case 0:
		return []string{"package zip: missing root submission ZIP"}
	case 1:
		return packageZipContentIssues(zips[0])
	default:
		return []string{"package zip: multiple root ZIPs; keep exactly one submission ZIP"}
	}
}

func packageZipPayloadParityIssues(dir, zipPath string) []string {
	payloadDir, payloadIssues := packagePayloadDir(dir)
	if len(payloadIssues) > 0 {
		return nil
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil
	}
	defer zr.Close()

	zipFiles := make(map[string]*zip.File)
	for _, file := range zr.File {
		if file.FileInfo().IsDir() {
			continue
		}
		zipFiles[filepath.ToSlash(filepath.Clean(file.Name))] = file
	}

	expected := make(map[string]bool)
	var issues []string
	_ = filepath.WalkDir(payloadDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		name := entry.Name()
		if name == ".DS_Store" || strings.HasPrefix(name, ".") {
			if entry.IsDir() && path != payloadDir {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() && packageZipSkipDir(name) {
			return filepath.SkipDir
		}
		if entry.IsDir() || packageZipSkipFile(name) {
			return nil
		}
		rel, relErr := filepath.Rel(payloadDir, path)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		expected[rel] = true
		zipFile, ok := zipFiles[rel]
		if !ok {
			issues = append(issues, fmt.Sprintf("package zip stale: apple/%s is absent from ZIP; run package-lint -fix-zip-only", rel))
			return nil
		}
		diskBytes, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		reader, openErr := zipFile.Open()
		if openErr != nil {
			return nil
		}
		zipBytes, zipReadErr := io.ReadAll(reader)
		_ = reader.Close()
		if zipReadErr == nil && !bytes.Equal(diskBytes, zipBytes) {
			issues = append(issues, fmt.Sprintf("package zip stale: apple/%s content differs from ZIP; run package-lint -fix-zip-only", rel))
		}
		return nil
	})
	for name := range zipFiles {
		if !expected[name] {
			issues = append(issues, fmt.Sprintf("package zip stale: ZIP contains obsolete %s absent from apple/; run package-lint -fix-zip-only", name))
		}
	}
	sort.Strings(issues)
	return issues
}

func packageZipContentIssues(zipPath string) []string {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return []string{fmt.Sprintf("package zip: unreadable %s: %v", filepath.Base(zipPath), err)}
	}
	defer zr.Close()
	entries := map[string]bool{}
	var issues []string
	for _, f := range zr.File {
		name := filepath.ToSlash(filepath.Clean(f.Name))
		entries[name] = true
		if strings.EqualFold(filepath.Base(name), "report.txt") {
			issues = append(issues, "package zip: contains legacy report.txt; migrate to REPORT.md and refresh ZIP")
		}
		if packageZipInternalControlFile(filepath.Base(name)) {
			issues = append(issues, fmt.Sprintf("package zip: contains internal QA/review file %s; refresh ZIP", name))
		}
	}
	if !entries["REPORT.md"] {
		issues = append(issues, "package zip: missing REPORT.md")
	}
	return issues
}

func packageZipReferencedFileIssues(dir, text string) []string {
	zipPath, ok := packageSingleRootZip(dir)
	if !ok {
		return nil
	}
	entries, err := packageZipEntryNames(zipPath)
	if err != nil {
		return nil
	}
	// On-disk payload names let us distinguish two very different failure
	// classes that used to share one opaque "missing from ZIP" message:
	//   - stale-zip: the referenced evidence EXISTS under apple/ on disk but the
	//     root ZIP was built before it was written -> mechanical, auto-fixable
	//     with `package-lint -fix-zip-only`.
	//   - absent-evidence: the referenced file exists nowhere -> a real defect
	//     that requires producing the evidence.
	// Conflating them made the overseer/operator treat a stale ZIP as if the
	// evidence were never captured. The distinct messages name the exact remedy.
	payloadEntries := packagePayloadEntryNames(dir)
	re := regexp.MustCompile(`[A-Za-z0-9_./-]+\.(?:crash|panic|swift|plist|json|ips|zip|log|txt|mov|mm|md|py|c|m)\b`)
	seen := map[string]bool{}
	var issues []string
	for _, ref := range re.FindAllString(text, -1) {
		ref = strings.TrimPrefix(ref, "./")
		if strings.HasPrefix(filepath.ToSlash(ref), "apple/evidence/") {
			issues = append(issues, fmt.Sprintf("package zip: reference uses apple/ source prefix instead ZIP-root path: %s", ref))
			continue
		}
		// Keep legacy normalization for other apple/ references after rejecting
		// evidence paths that are not rooted correctly for the upload ZIP.
		ref = strings.TrimPrefix(filepath.ToSlash(ref), "apple/")
		base := filepath.Base(ref)
		if packageSelfReference(base) || strings.HasPrefix(ref, "http") || filepath.IsAbs(ref) {
			continue
		}
		if seen[ref] {
			continue
		}
		seen[ref] = true
		if packageNarrativeRuntimeReferenceAllowed(text, ref) {
			continue
		}
		if packageZipContainsReference(entries, ref) {
			continue
		}
		if packageZipContainsReference(payloadEntries, ref) {
			issues = append(issues, fmt.Sprintf("package zip stale: referenced file present under apple/ on disk but absent from ZIP; run package-lint -fix-zip-only: %s", ref))
			continue
		}
		issues = append(issues, fmt.Sprintf("package zip: referenced file missing from ZIP: %s", ref))
	}
	return issues
}

func packageZipEntryNames(zipPath string) ([]string, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	var names []string
	for _, f := range zr.File {
		names = append(names, filepath.ToSlash(filepath.Clean(f.Name)))
	}
	sort.Strings(names)
	return names, nil
}

// packagePayloadEntryNames returns the files under the apple/ upload payload as
// payload-root-relative slash paths (e.g. "evidence/foo.txt"), matching how the
// ZIP is built by packageRefreshZip. It lets the reference check distinguish a
// stale ZIP (file on disk, not yet zipped) from genuinely absent evidence. On
// any error it returns nil, so the caller falls back to the strict "missing
// from ZIP" message rather than silently passing.
func packagePayloadEntryNames(dir string) []string {
	payloadDir, payloadIssues := packagePayloadDir(dir)
	if len(payloadIssues) > 0 {
		return nil
	}
	var names []string
	_ = filepath.WalkDir(payloadDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(payloadDir, path)
		if relErr != nil {
			return nil
		}
		names = append(names, filepath.ToSlash(filepath.Clean(rel)))
		return nil
	})
	sort.Strings(names)
	return names
}

func packageZipContainsReference(entries []string, ref string) bool {
	refSlash := filepath.ToSlash(filepath.Clean(ref))
	hasPath := strings.Contains(refSlash, "/")
	base := filepath.Base(refSlash)
	baseMatches := 0
	for _, entry := range entries {
		if entry == refSlash || (hasPath && strings.HasSuffix(entry, "/"+refSlash)) {
			return true
		}
		if !hasPath && filepath.Base(entry) == base {
			baseMatches++
		}
	}
	return !hasPath && baseMatches == 1
}

func packageRootZips(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var zips []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".zip") {
			zips = append(zips, filepath.Join(dir, entry.Name()))
		}
	}
	sort.Strings(zips)
	return zips
}

func packageRepairZipPath(dir string) (string, bool) {
	zips := packageRootZips(dir)
	switch len(zips) {
	case 0:
		name := strings.TrimSpace(filepath.Base(dir))
		if name == "" || name == "." || name == string(filepath.Separator) {
			name = "submission"
		}
		return filepath.Join(dir, name+"_submission.zip"), true
	case 1:
		return zips[0], true
	default:
		return "", false
	}
}

func packageSingleRootZip(dir string) (string, bool) {
	zips := packageRootZips(dir)
	if len(zips) != 1 {
		return "", false
	}
	return zips[0], true
}

func packageRefreshZip(dir, zipPath string) error {
	var files []string
	payloadDir, payloadIssues := packagePayloadDir(dir)
	if len(payloadIssues) > 0 {
		return fmt.Errorf("%s", strings.Join(payloadIssues, "; "))
	}
	if err := filepath.WalkDir(payloadDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == zipPath {
			return nil
		}
		name := d.Name()
		if name == ".DS_Store" || strings.HasPrefix(name, ".") {
			if d.IsDir() && path != dir {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() && packageZipSkipDir(name) {
			return filepath.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		if packageZipSkipFile(name) {
			return nil
		}
		files = append(files, path)
		return nil
	}); err != nil {
		return err
	}
	sort.Strings(files)
	tmp := zipPath + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(out)
	for _, path := range files {
		if err := packageZipAddFile(zw, payloadDir, path); err != nil {
			_ = zw.Close()
			_ = out.Close()
			_ = os.Remove(tmp)
			return err
		}
	}
	if err := zw.Close(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, zipPath)
}

func packageZipSkipDir(name string) bool {
	low := strings.ToLower(name)
	switch low {
	case "build", "deriveddata", "intermediates.noindex", "products", "indexes", "xcuserdata":
		return true
	default:
		return strings.HasSuffix(low, ".noindex") || strings.HasSuffix(low, ".app")
	}
}

func packageZipSkipFile(name string) bool {
	low := strings.ToLower(name)
	if packageZipInternalControlFile(low) {
		return true
	}
	return strings.HasSuffix(low, ".tmp") ||
		strings.HasSuffix(low, ".d") ||
		strings.HasSuffix(low, ".dia") ||
		strings.HasSuffix(low, ".pcm") ||
		strings.HasSuffix(low, ".scan") ||
		strings.HasSuffix(low, ".o")
}

func packageZipInternalControlFile(name string) bool {
	switch strings.ToLower(name) {
	case "package_status.txt", "qa_status.txt", "completeness.txt", "redteam_checklist.txt", "redteam.md", "comment.txt", "apple_reply_draft.txt":
		return true
	default:
		return false
	}
}

func packageZipAddFile(zw *zip.Writer, root, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	header, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return err
	}
	header.Name = filepath.ToSlash(rel)
	header.Method = zip.Deflate
	writer, err := zw.CreateHeader(header)
	if err != nil {
		return err
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	_, err = io.Copy(writer, in)
	return err
}

// packageDirLeadRe matches a package-dir mint-id basename used (wrongly) as a lead key.
var packageDirLeadRe = regexp.MustCompile(`^(?:submissions/)?[0-9]{10}-`)

// packageLeadKeyIsDirPath reports whether a package Lead value is actually a package
// directory path rather than a semantic dedup key. Such values (submissions/<id>-...,
// or a bare <10-digit mint-id>- basename) are unique per package and silently break
// packageLeadKeys dedup. Single source of truth for the "invalid lead" definition:
// both the lint guard and any future lead canonicalizer derive it from here.
// resolvePackageLead picks the dedup key to persist: the precise -lead, unless it is empty or a
// package-dir path (a re-mint echoing an existing submissions/<dir> back as the lead -- the
// PackageKit x5 / mediaremoted x3 chain bug), in which case a semantic -lead-fallback takes
// over. A fallback that is itself a dir path is rejected, leaving the path lead for the gate
// to flag. Single source of the dir-path test: packageLeadKeyIsDirPath.
func resolvePackageLead(lead, fallback string) string {
	lead = strings.TrimSpace(lead)
	if fb := strings.TrimSpace(fallback); fb != "" && !packageLeadKeyIsDirPath(fb) {
		if lead == "" || packageLeadKeyIsDirPath(lead) {
			return fb
		}
	}
	return lead
}

func packageLeadKeyIsDirPath(lead string) bool {
	lead = strings.TrimSpace(lead)
	if lead == "" {
		return false
	}
	return strings.HasPrefix(lead, "submissions/") || packageDirLeadRe.MatchString(lead)
}
