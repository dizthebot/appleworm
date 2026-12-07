package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// cmdPackageQuarantineRepair attempts to repair a recoverable quarantined package and,
// if package-lint passes, promote it back to submissions/ so it re-enters the normal
// package pipeline. This gives the autonomous loop a path to clear recoverable
// bijective-evidence-mapping / package-lint-blocker quarantines instead of leaving
// them in limbo.
//
// If the remaining blocker is a content placeholder or missing evidence that
// package-lint -fix cannot produce mechanically, the command records the attempt.
// After a small number of failed attempts it marks the package terminal so the
// yield queue stops starving on unresolvable quarantine content debt.
func cmdPackageQuarantineRepair(args []string) {
	fs := flag.NewFlagSet("package-quarantine-repair", flag.ExitOnError)
	dir := fs.String("dir", "", "quarantined package directory")
	dryRun := fs.Bool("dry-run", false, "preview changes without moving files")
	_ = fs.Parse(args)

	if strings.TrimSpace(*dir) == "" {
		fmt.Fprintln(os.Stderr, "package-quarantine-repair: -dir required")
		os.Exit(2)
	}
	promoted, issues, err := runPackageQuarantineRepair(*dir, *dryRun)
	if err != nil {
		fmt.Fprintln(os.Stderr, "package-quarantine-repair:", err)
		os.Exit(1)
	}
	if !promoted {
		fmt.Printf("package-quarantine-repair: %d issue(s) remain after fix; package stays in quarantine\n", len(issues))
		for _, issue := range issues {
			fmt.Println(" -", issue)
		}
		os.Exit(1)
	}
}

// runPackageQuarantineRepair performs the repair work and returns whether the
// package was promoted, the remaining lint issues (if any), and any hard error.
// It does not call os.Exit so tests can inspect the outcome.
func runPackageQuarantineRepair(dir string, dryRun bool) (bool, []string, error) {
	cleanDir, err := filepath.Abs(dir)
	if err != nil {
		return false, nil, err
	}
	if !packageIsQuarantineDir(cleanDir) {
		return false, nil, fmt.Errorf("dir is not under submissions/quarantine/")
	}

	if !dryRun {
		// First migrate any legacy root payload into apple/; packageLintFix only
		// repairs text inside an existing apple/ tree and refreshes the ZIP.
		if _, err := packageMigrateLegacyPayload(cleanDir); err != nil {
			return false, nil, fmt.Errorf("migrate-legacy error: %w", err)
		}
		if _, err := packageLintFix(cleanDir); err != nil {
			return false, nil, fmt.Errorf("fix error: %w", err)
		}
	}
	after := packageLintIssues(cleanDir)

	if len(after) > 0 {
		if !dryRun {
			recordPackageQuarantineRepairAttempt(cleanDir, after)
		}
		return false, after, nil
	}

	// Lint clean: promote back to submissions/.
	statusRec := readPackageStatusFile(cleanDir)
	base := filepath.Base(cleanDir)
	dst := filepath.Join(filepath.Dir(filepath.Dir(cleanDir)), base)
	if _, err := os.Stat(dst); err == nil {
		return false, nil, fmt.Errorf("target already exists: %s", dst)
	}
	if dryRun {
		fmt.Printf("package-quarantine-repair: would move %s -> %s\n", cleanDir, dst)
		return true, nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, nil, err
	}
	if err := os.Rename(cleanDir, dst); err != nil {
		return false, nil, fmt.Errorf("move failed: %w", err)
	}
	if strings.TrimSpace(statusRec.Status) != "" {
		statusRec.Path = ""
		statusRec.JSONPath = ""
		if err := os.Remove(filepath.Join(dst, packageStatusJSONFilename)); err != nil && !os.IsNotExist(err) {
			return false, nil, fmt.Errorf("rewrite status after promotion: %w", err)
		}
		writePackageStatusRecord(dst, statusRec)
	} else {
		writePackageStatusFile(dst, "draft", fmt.Sprintf("promoted from quarantine at %s", time.Now().UTC().Format(time.RFC3339)))
	}
	fmt.Printf("package-quarantine-repair: promoted %s -> %s\n", cleanDir, dst)
	return true, nil, nil
}

func packageIsQuarantineDir(dir string) bool {
	parts := strings.Split(filepath.ToSlash(filepath.Clean(dir)), "/")
	for i := 1; i < len(parts); i++ {
		if parts[i-1] == "submissions" && parts[i] == "quarantine" {
			return true
		}
	}
	return false
}

const maxQuarantineRepairAttempts = 3

func recordPackageQuarantineRepairAttempt(dir string, issues []string) {
	metaPath := filepath.Join(dir, packageQuarantineMetaFilename)
	meta, _ := readPackageQuarantineMeta(metaPath)
	reason := packageOptionalText(filepath.Join(dir, "QUARANTINE_REASON.txt"))
	packageQuarantineMetaEnsureValid(&meta, dir, reason, "package-lint-blocker", "repair-attempt")
	meta.RepairAttempts++
	meta.LastRepairAttempt = time.Now().UTC().Format(time.RFC3339)

	if meta.RepairAttempts >= maxQuarantineRepairAttempts && packageIssuesAreContentOnlyBlockers(issues) {
		meta.Terminal = true
		meta.TerminalReason = fmt.Sprintf("repair exhausted after %d attempts; remaining blockers are content placeholders or missing evidence that package-lint cannot generate mechanically: %s", meta.RepairAttempts, packageLintIssueSummary(issues, 5))
		// Packaging debt is NOT an impact verdict. "insufficient-impact" is a member of
		// leadManifestTerminalHardWallFailureClasses, so recording it here settled the whole LEAD
		// permanently because package-lint could not mechanically synthesize a PoC file or a cited
		// transcript. That buried the ImageIOXPCService commpage capture whose runtime transcript
		// was on disk with a matching sha256. The cause of an exhausted repair is the packaging
		// blocker that could not be repaired; the finding's impact was never assessed here.
		meta.Cause = "package-lint-blocker"
		meta.TriggerRule = "repair-exhausted"
		if err := writePackageQuarantineMeta(metaPath, meta); err == nil {
			writePackageStatusFile(dir, "hold", fmt.Sprintf("AUTO: quarantine repair exhausted (%d attempts); terminal content blocker; %s", meta.RepairAttempts, meta.TerminalReason))
		}
		return
	}

	_ = writePackageQuarantineMeta(metaPath, meta)
}

func packageIssuesAreContentOnlyBlockers(issues []string) bool {
	if len(issues) == 0 {
		return false
	}
	for _, rec := range packageLintIssueRecordsForMessages(issues) {
		switch rec.Code {
		case packageLintIssueEditPlaceholder,
			packageLintIssueMissingReferencedFile,
			packageLintIssueMissingManifestReference,
			packageLintIssueZipMissingReference,
			packageLintIssueNoRuntimeArtifact,
			packageLintIssueMissingPoCSource,
			packageLintIssueReportMissingSection,
			packageLintIssueReportMissingMetadata,
			packageLintIssueLegacyLayout,
			packageLintIssueZipLegacyLayout,
			packageLintIssueStaleZip,
			packageLintIssueZipInternalControlFile,
			packageLintIssueClaimContradiction,
			packageLintIssueLegacyPlaintextHeadings:
			continue
		default:
			return false
		}
	}
	return true
}
