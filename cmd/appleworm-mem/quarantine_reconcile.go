package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// quarantineDuplicateCanonicalRefs matches free-text quarantine reasons that explicitly
// admit the package is a duplicate/supersession of a canonical submission package.
var quarantineDuplicateCanonicalRefs = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:stale\s+)?duplicate\s+of\s+(?:the\s+)?canonical\s+package\s+submissions/((?:\d{10})-[^\s\n]+)`),
	regexp.MustCompile(`(?i)\bduplicate\s+of\s+submissions/((?:\d{10})-[^\s\n]+)`),
	regexp.MustCompile(`(?i)\bsubmitted-surface\s+duplicate\b`),
	regexp.MustCompile(`(?i)\bsuperseded\b.*\bcanonical\s+package\s+submissions/((?:\d{10})-[^\s\n]+)`),
}

var submissionIDRe = regexp.MustCompile(`178\d{7}`)

// packageStatusReasonQuarantineTwinTerminal marks a LIVE submissions/<id>-<slug>/ directory whose
// same-id quarantined twin carries a terminal structured cause. Quarantine MOVES the artifact, so
// the live copy is left with an empty apple/evidence/ and package-lint reports "referenced file
// missing" forever. Without this propagation the live dir re-ranks as an unsatisfiable
// kind=package-repair row at its frozen priority every cycle: its own reject_if forbids the only
// "repair" it admits (re-arming the ZIP with the exact artifact the quarantine rejected).
const packageStatusReasonQuarantineTwinTerminal = "quarantine-twin-terminal"

// packageQuarantineTerminalCauses are the structured QUARANTINE_META.json causes that are a
// JUDGMENT ABOUT THE FINDING, not a packaging accident. A live twin under one of these can never be
// repaired into a submission, so it must be marked terminal rather than re-served for repair.
//
// Deliberately EXCLUDED (genuinely repairable packaging defects whose live twin must stay
// actionable): bijective-evidence-mapping, package-lint-blocker, and other. Read the structured
// `cause` field; never infer this from QUARANTINE_REASON.txt prose.
var packageQuarantineTerminalCauses = map[string]bool{
	"self-harness":             true,
	"contrived-runtime":        true,
	"policy-dead":              true,
	"insufficient-impact":      true,
	"invalid-provenance":       true,
	"submitted-duplicate":      true,
	"submission-scanner-noise": true,
}

var quarantineLeadingSubmissionIDRe = regexp.MustCompile(`^(\d{10})-`)

func cmdQuarantineReconcile(args []string) {
	fs := flag.NewFlagSet("quarantine-reconcile", flag.ExitOnError)
	root := fs.String("root", filepath.Join("submissions", "quarantine"), "quarantine root directory")
	dryRun := fs.Bool("dry-run", false, "print what would change without writing")
	jsonOut := fs.Bool("json", false, "emit JSON summary")
	_ = fs.Parse(args)

	result, err := reconcileQuarantineDuplicates(*root, *dryRun)
	if err != nil {
		fmt.Fprintln(os.Stderr, "quarantine-reconcile:", err)
		os.Exit(1)
	}
	// Every quarantine cause (not just the duplicate case) must settle its LIVE twin, otherwise the
	// live dir keeps re-ranking as an unsatisfiable package-repair row.
	twins, err := reconcileQuarantineLiveTwins(*root, *dryRun)
	if err != nil {
		fmt.Fprintln(os.Stderr, "quarantine-reconcile:", err)
		os.Exit(1)
	}
	result.LiveTwinsSuppressed = twins.Suppressed
	result.LiveTwinsAlreadyTerminal = twins.AlreadyTerminal
	result.LiveTwinsRepairable = twins.Repairable
	result.LiveTwins = twins.Resolved

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return
	}
	fmt.Printf("quarantine-reconcile: scanned=%d duplicate-sent=%d duplicate-suppressed=%d already-terminal=%d not-duplicate=%d live-twins-suppressed=%d live-twins-repairable=%d\n",
		result.Scanned, result.DuplicateSent, result.DuplicateSuppressed, result.AlreadyTerminal, result.NotDuplicate,
		result.LiveTwinsSuppressed, result.LiveTwinsRepairable)
	for _, r := range result.Resolved {
		fmt.Printf("  resolved %s -> %s (canonical=%s)\n", r.Package, r.Disposition, r.Canonical)
	}
	for _, r := range result.LiveTwins {
		fmt.Printf("  live-twin %s -> suppressed (cause=%s quarantine=%s)\n", r.LivePackage, r.Cause, r.QuarantinePackage)
	}
}

type quarantineReconcileResult struct {
	Scanned                  int                        `json:"scanned"`
	DuplicateSent            int                        `json:"duplicate_sent"`
	DuplicateSuppressed      int                        `json:"duplicate_suppressed"`
	AlreadyTerminal          int                        `json:"already_terminal"`
	NotDuplicate             int                        `json:"not_duplicate"`
	Resolved                 []quarantineResolution     `json:"resolved,omitempty"`
	LiveTwinsSuppressed      int                        `json:"live_twins_suppressed"`
	LiveTwinsAlreadyTerminal int                        `json:"live_twins_already_terminal"`
	LiveTwinsRepairable      int                        `json:"live_twins_repairable"`
	LiveTwins                []quarantineLiveTwinResult `json:"live_twins,omitempty"`
}

type quarantineLiveTwinResult struct {
	LivePackage       string `json:"live_package"`
	QuarantinePackage string `json:"quarantine_package"`
	SubmissionID      string `json:"submission_id"`
	Cause             string `json:"cause"`
	TriggerRule       string `json:"trigger_rule,omitempty"`
	PriorStatus       string `json:"prior_status,omitempty"`
}

type quarantineLiveTwinReconcileResult struct {
	Suppressed      int
	AlreadyTerminal int
	Repairable      int
	Resolved        []quarantineLiveTwinResult
}

type quarantineResolution struct {
	Package         string `json:"package"`
	Canonical       string `json:"canonical"`
	CanonicalStatus string `json:"canonical_status"`
	Disposition     string `json:"disposition"`
	Note            string `json:"note"`
}

func reconcileQuarantineDuplicates(root string, dryRun bool) (quarantineReconcileResult, error) {
	result := quarantineReconcileResult{}
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return result, nil
		}
		return result, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		if !packageQuarantineDirLooksLikePackage(dir) {
			continue
		}
		result.Scanned++

		statusRec := readPackageStatusFile(dir)
		if packageStatusSuppressesPackageWork(statusRec) {
			result.AlreadyTerminal++
			continue
		}

		reasonPath := filepath.Join(dir, "QUARANTINE_REASON.txt")
		reason := packageOptionalText(reasonPath)
		if strings.TrimSpace(reason) == "" {
			result.NotDuplicate++
			continue
		}

		canonical, canonicalStatus, disposition, note := classifyQuarantineDuplicate(dir, reason)
		if disposition == "" {
			result.NotDuplicate++
			continue
		}

		res := quarantineResolution{
			Package:         filepath.ToSlash(dir),
			Canonical:       canonical,
			CanonicalStatus: canonicalStatus,
			Disposition:     disposition,
			Note:            note,
		}

		if !dryRun {
			now := time.Now().UTC()
			statusNote := fmt.Sprintf("%s; canonical=%s; reconciled=%s", note, canonical, now.Format(time.RFC3339))
			writePackageStatusFile(dir, disposition, statusNote)
			metaPath := filepath.Join(dir, packageQuarantineMetaFilename)
			if meta, ok := readPackageQuarantineMeta(metaPath); ok {
				packageQuarantineMetaEnsureValid(&meta, dir, reason, "submitted-duplicate", "duplicate-reconcile")
				meta.Cause = "submitted-duplicate"
				_ = writePackageQuarantineMeta(metaPath, meta)
			}
		}

		result.Resolved = append(result.Resolved, res)
		if disposition == "duplicate-sent" {
			result.DuplicateSent++
		} else {
			result.DuplicateSuppressed++
		}
	}
	return result, nil
}

// reconcileQuarantineLiveTwins propagates a quarantined package's TERMINAL structured cause onto
// its same-id live submissions/ twin.
//
// Root cause this closes: quarantine moves the artifact out of the live dir, so package-lint reports
// "referenced file missing" on the live copy forever and yield_next re-serves it as package-repair at
// its frozen priority. The row is unsatisfiable by construction. Before this, only the duplicate
// cause was reconciled, and only via regexes over QUARANTINE_REASON.txt free text, so every other
// cause fell through with zero effect on the live twin.
//
// Safety rules:
//   - Decide from the structured QUARANTINE_META.json `cause`, never from reason prose.
//   - Repairable causes (bijective-evidence-mapping, package-lint-blocker, other) are left alone.
//   - When several quarantine dirs share one submission id, the live twin is only marked terminal if
//     EVERY sibling is terminal; one repairable sibling keeps the live dir actionable.
//   - A live twin that is already terminal is never rewritten.
func reconcileQuarantineLiveTwins(root string, dryRun bool) (quarantineLiveTwinReconcileResult, error) {
	result := quarantineLiveTwinReconcileResult{}
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return result, nil
		}
		return result, err
	}

	// Group quarantine dirs by submission id so mixed-cause siblings can veto suppression.
	type quarantineSibling struct {
		dir  string
		meta packageQuarantineMeta
	}
	byID := map[string][]quarantineSibling{}
	var order []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		base := entry.Name()
		m := quarantineLeadingSubmissionIDRe.FindStringSubmatch(base)
		if len(m) < 2 {
			continue // non-id quarantine dir has no addressable live twin
		}
		dir := filepath.Join(root, base)
		if !packageQuarantineDirLooksLikePackage(dir) {
			continue
		}
		meta, ok := readPackageQuarantineMeta(filepath.Join(dir, packageQuarantineMetaFilename))
		if !ok {
			continue // no structured cause: stay silent rather than guess from prose
		}
		id := m[1]
		if _, seen := byID[id]; !seen {
			order = append(order, id)
		}
		byID[id] = append(byID[id], quarantineSibling{dir: dir, meta: meta})
	}
	sort.Strings(order)

	for _, id := range order {
		siblings := byID[id]
		terminal := true
		for _, s := range siblings {
			if !packageQuarantineTerminalCauses[strings.ToLower(strings.TrimSpace(s.meta.Cause))] {
				terminal = false
				break
			}
		}

		liveDirs, err := filepath.Glob(filepath.Join("submissions", id+"-*"))
		if err != nil {
			continue
		}
		sort.Strings(liveDirs)
		for _, live := range liveDirs {
			info, statErr := os.Stat(live)
			if statErr != nil || !info.IsDir() {
				continue
			}
			if !terminal {
				result.Repairable++
				continue
			}
			rec := readPackageStatusFile(live)
			if packageStatusSuppressesPackageWork(rec) {
				result.AlreadyTerminal++
				continue
			}

			src := siblings[0]
			cause := strings.ToLower(strings.TrimSpace(src.meta.Cause))
			res := quarantineLiveTwinResult{
				LivePackage:       filepath.ToSlash(live),
				QuarantinePackage: filepath.ToSlash(src.dir),
				SubmissionID:      id,
				Cause:             cause,
				TriggerRule:       strings.TrimSpace(src.meta.TriggerRule),
				PriorStatus:       strings.TrimSpace(rec.Status),
			}

			if !dryRun {
				note := fmt.Sprintf(
					"quarantine twin %s is terminal (cause=%s trigger_rule=%s); the evidence artifact moved to the quarantine copy, so this live dir cannot be repaired into a submission. Reconciled=%s.",
					filepath.ToSlash(src.dir), cause, strings.TrimSpace(src.meta.TriggerRule), time.Now().UTC().Format(time.RFC3339))
				writePackageStatusRecord(live, packageStatusRecord{
					Status:       "suppressed",
					Note:         note,
					Reason:       packageStatusReasonQuarantineTwinTerminal,
					BlockerClass: cause,
					Owner:        "autonomous",
					NextAction:   "none; reopen only with a new artifact from a distinct victim across a real boundary",
				})
			}

			result.Resolved = append(result.Resolved, res)
			result.Suppressed++
		}
	}
	return result, nil
}

func classifyQuarantineDuplicate(dir, reason string) (canonical, canonicalStatus, disposition, note string) {
	low := strings.ToLower(reason)

	// Strong explicit duplicate-of-canonical patterns.
	for _, re := range quarantineDuplicateCanonicalRefs {
		if m := re.FindStringSubmatch(reason); len(m) > 1 {
			canonical = strings.TrimSpace(m[1])
			break
		}
	}

	// Fallback 1: any submission ID in the reason that names a sent package.
	if canonical == "" {
		for _, id := range extractQuarantineSubmissionIDs(reason) {
			if status, ok := quarantineCanonicalStatus(id); ok && status == "sent" {
				canonical = id
				break
			}
		}
	}

	// Fallback 2: quarantine dir basename matches an active submissions/ dir with a
	// terminal status (sent/suppressed). This catches stale duplicate copies that
	// were left behind after the canonical was re-submitted or moved.
	if canonical == "" {
		base := filepath.Base(dir)
		if status, ok := quarantineCanonicalStatusByDir(base); ok && (status == "sent" || status == "suppressed") {
			canonical = base
		}
	}

	if canonical == "" {
		return "", "", "", ""
	}

	status, ok := quarantineCanonicalStatus(canonical)
	if !ok {
		return "", "", "", ""
	}
	if status == "sent" {
		return canonical, status, "duplicate-sent", "quarantine auto-reconcile: explicit duplicate of sent canonical"
	}
	if status == "suppressed" || strings.Contains(low, "suppressed") {
		return canonical, status, "duplicate-suppressed", "quarantine auto-reconcile: explicit duplicate of suppressed canonical"
	}
	return "", "", "", ""
}

func readPackageQuarantineMeta(path string) (packageQuarantineMeta, bool) {
	body, err := os.ReadFile(path)
	if err != nil {
		return packageQuarantineMeta{}, false
	}
	var meta packageQuarantineMeta
	if err := json.Unmarshal(body, &meta); err != nil {
		return packageQuarantineMeta{}, false
	}
	return meta, true
}

func writePackageQuarantineMeta(path string, meta packageQuarantineMeta) error {
	body, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	return atomicWritePackageFile(path, body, 0o644)
}

var quarantineSubmissionIDRe = regexp.MustCompile(`178\d{7}`)

func extractQuarantineSubmissionIDs(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range quarantineSubmissionIDRe.FindAllString(s, -1) {
		if seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	return out
}

func quarantineCanonicalStatus(id string) (string, bool) {
	dir := filepath.Join("submissions", id+"-*")
	matches, err := filepath.Glob(dir)
	if err != nil {
		return "", false
	}
	for _, m := range matches {
		rec := readPackageStatusFile(m)
		status := strings.ToLower(strings.TrimSpace(rec.Status))
		if status != "" {
			return status, true
		}
	}
	return "", false
}

// quarantineCanonicalStatusByDir looks for an active submissions/ directory whose
// basename matches the quarantine directory basename (e.g. a stale duplicate copy
// left behind after promotion). It returns the canonical package's terminal status
// if one exists.
func quarantineCanonicalStatusByDir(base string) (string, bool) {
	matches, err := filepath.Glob(filepath.Join("submissions", base+"*"))
	if err != nil {
		return "", false
	}
	for _, m := range matches {
		if filepath.Base(m) == base {
			continue // the quarantine dir itself, if somehow under submissions/
		}
		rec := readPackageStatusFile(m)
		status := strings.ToLower(strings.TrimSpace(rec.Status))
		if status != "" {
			return status, true
		}
	}
	return "", false
}
