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
)

const packageQuarantineMetaFilename = "QUARANTINE_META.json"

var packageQuarantineNonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

var packageQuarantineCauseEnums = map[string]bool{
	"bijective-evidence-mapping": true,
	"invalid-provenance":         true,
	"self-harness":               true,
	"contrived-runtime":          true,
	"submitted-duplicate":        true,
	"package-lint-blocker":       true,
	"policy-dead":                true,
	"insufficient-impact":        true,
	"submission-scanner-noise":   true,
	"other":                      true,
}

type packageQuarantineMeta struct {
	Cause             string   `json:"cause"`
	TriggerRule       string   `json:"trigger_rule"`
	Package           string   `json:"package"`
	Evidence          []string `json:"evidence"`
	Source            string   `json:"source,omitempty"`
	RepairAttempts    int      `json:"repair_attempts,omitempty"`
	LastRepairAttempt string   `json:"last_repair_attempt,omitempty"`
	Terminal          bool     `json:"terminal,omitempty"`
	TerminalReason    string   `json:"terminal_reason,omitempty"`
}

type packageQuarantineMetaBackfillResult struct {
	Root                 string   `json:"root"`
	Scanned              int      `json:"scanned"`
	ValidMeta            int      `json:"valid_meta"`
	InvalidMeta          int      `json:"invalid_meta"`
	MissingMeta          int      `json:"missing_meta"`
	MissingReason        int      `json:"missing_reason"`
	Written              int      `json:"written"`
	WrittenReason        int      `json:"written_reason"`
	WouldWrite           int      `json:"would_write"`
	WrittenSamples       []string `json:"written_samples,omitempty"`
	InvalidSamples       []string `json:"invalid_samples,omitempty"`
	MissingReasonSamples []string `json:"missing_reason_samples,omitempty"`
}

func cmdPackageQuarantineMeta(args []string) {
	fs := flag.NewFlagSet("package-quarantine-meta", flag.ExitOnError)
	root := fs.String("root", filepath.Join("submissions", "quarantine"), "quarantine directory root")
	write := fs.Bool("write", false, "write missing legacy QUARANTINE_META.json sidecars")
	jsonOut := fs.Bool("json", false, "emit JSON")
	cause := fs.String("cause", "other", "cause enum to use for legacy backfill")
	_ = fs.Parse(args)

	result, err := packageQuarantineMetaBackfill(*root, *write, *cause)
	if err != nil {
		fmt.Fprintln(os.Stderr, "package-quarantine-meta:", err)
		os.Exit(1)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
		return
	}
	action := "would write"
	count := result.WouldWrite
	if *write {
		action = "wrote"
		count = result.Written
	}
	fmt.Printf("package-quarantine-meta: scanned=%d valid=%d invalid=%d missing_meta=%d missing_reason=%d %s=%d\n",
		result.Scanned, result.ValidMeta, result.InvalidMeta, result.MissingMeta, result.MissingReason, action, count)
}

func packageQuarantineMetaBackfill(root string, write bool, cause string) (packageQuarantineMetaBackfillResult, error) {
	cause = normalizePackageQuarantineCause(cause)
	if cause == "" {
		return packageQuarantineMetaBackfillResult{}, fmt.Errorf("unknown quarantine cause enum")
	}
	cleanRoot := filepath.Clean(root)
	result := packageQuarantineMetaBackfillResult{Root: cleanRoot}
	entries, err := os.ReadDir(cleanRoot)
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
		dir := filepath.Join(cleanRoot, entry.Name())
		if !packageQuarantineDirLooksLikePackage(dir) {
			continue
		}
		result.Scanned++
		metaPath := filepath.Join(dir, packageQuarantineMetaFilename)
		reasonPath := filepath.Join(dir, "QUARANTINE_REASON.txt")
		reason := packageOptionalText(reasonPath)

		if packageQuarantineMetaFileValid(metaPath) {
			result.ValidMeta++
			continue
		}

		metaExists := false
		if _, err := os.Stat(metaPath); err == nil {
			metaExists = true
			result.InvalidMeta++
			appendSample(&result.InvalidSamples, filepath.ToSlash(metaPath))
		} else if !os.IsNotExist(err) {
			return result, err
		} else {
			result.MissingMeta++
			result.WouldWrite++
		}

		if strings.TrimSpace(reason) == "" {
			result.MissingReason++
			appendSample(&result.MissingReasonSamples, filepath.ToSlash(dir))
			if write {
				reason = "legacy quarantine predates structured quarantine sidecars; no QUARANTINE_REASON.txt was present; cause=other pending manual reclassification\n"
				if err := atomicWritePackageFile(reasonPath, []byte(reason), 0o644); err != nil {
					return result, err
				}
				result.WrittenReason++
			} else {
				continue
			}
		}
		if !write {
			continue
		}

		meta, _ := readPackageQuarantineMeta(metaPath)
		defaultTrigger := "legacy-backfill"
		if metaExists {
			defaultTrigger = "invalid-meta-backfill"
		}
		packageQuarantineMetaEnsureValid(&meta, dir, reason, cause, defaultTrigger)
		if meta.Source == "" {
			meta.Source = "package-quarantine-meta legacy backfill; cause intentionally conservative"
		}
		body, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			return result, err
		}
		body = append(body, '\n')
		if err := atomicWritePackageFile(metaPath, body, 0o644); err != nil {
			return result, err
		}
		result.Written++
		appendSample(&result.WrittenSamples, filepath.ToSlash(metaPath))
	}
	return result, nil
}

func packageQuarantineDirLooksLikePackage(dir string) bool {
	for _, marker := range []string{"REPORT.md", "EVIDENCE_MANIFEST.txt", "apple", "evidence", "xcode-poc"} {
		if _, err := os.Stat(filepath.Join(dir, marker)); err == nil {
			return true
		}
	}
	matches, err := filepath.Glob(filepath.Join(dir, "*.zip"))
	return err == nil && len(matches) > 0
}

func packageQuarantineMetaFileValid(path string) bool {
	body, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var meta packageQuarantineMeta
	if err := json.Unmarshal(body, &meta); err != nil {
		return false
	}
	if normalizePackageQuarantineCause(meta.Cause) == "" {
		return false
	}
	if strings.TrimSpace(meta.TriggerRule) == "" || strings.TrimSpace(meta.Package) == "" {
		return false
	}
	return len(meta.Evidence) > 0
}

func normalizePackageQuarantineCause(cause string) string {
	key := strings.ToLower(strings.TrimSpace(cause))
	key = packageQuarantineNonAlnum.ReplaceAllString(key, "-")
	key = strings.Trim(key, "-")
	if packageQuarantineCauseEnums[key] {
		return key
	}
	return ""
}

// packageQuarantineCauseFromReason maps a prose QUARANTINE_REASON.txt to the best-fitting
// structured cause enum. It returns "other" when no keyword matches, so callers can still
// use it as a safe default after normalizing.
func packageQuarantineCauseFromReason(reason string) string {
	low := strings.ToLower(reason)
	switch {
	case strings.Contains(low, "duplicate"), strings.Contains(low, "superseded"):
		return "submitted-duplicate"
	case strings.Contains(low, "bijective"):
		return "bijective-evidence-mapping"
	case strings.Contains(low, "self-harness"), strings.Contains(low, "self harness"):
		return "self-harness"
	case strings.Contains(low, "contrived runtime"), strings.Contains(low, "contrived-runtime"):
		return "contrived-runtime"
	case strings.Contains(low, "package-lint"), strings.Contains(low, "lint blocker"),
		strings.Contains(low, "edit placeholder"), strings.Contains(low, "legacy root"):
		return "package-lint-blocker"
	case strings.Contains(low, "policy-dead"), strings.Contains(low, "policy dead"):
		return "policy-dead"
	case strings.Contains(low, "insufficient-impact"), strings.Contains(low, "insufficient impact"),
		strings.Contains(low, "content blocker"), strings.Contains(low, "terminal wall"):
		return "insufficient-impact"
	case strings.Contains(low, "submission-scanner"), strings.Contains(low, "scanner noise"):
		return "submission-scanner-noise"
	case strings.Contains(low, "invalid-provenance"), strings.Contains(low, "invalid provenance"):
		return "invalid-provenance"
	default:
		return "other"
	}
}

// packageQuarantineMetaEnsureValid fills in required QUARANTINE_META.json fields when they
// are missing or invalid. It never overwrites non-empty, valid values, so repair/reconcile
// callers can safely call it before mutating or persisting metadata.
func packageQuarantineMetaEnsureValid(meta *packageQuarantineMeta, dir, reason, defaultCause, defaultTrigger string) {
	if strings.TrimSpace(meta.Package) == "" {
		meta.Package = packageQuarantineDirToOriginalPackage(dir)
	}
	if len(meta.Evidence) == 0 {
		meta.Evidence = []string{packageQuarantineDirToEvidence(dir)}
	}
	if strings.TrimSpace(meta.TriggerRule) == "" {
		meta.TriggerRule = defaultTrigger
	}
	if normalizePackageQuarantineCause(meta.Cause) == "" {
		cause := packageQuarantineCauseFromReason(reason)
		if cause == "" || normalizePackageQuarantineCause(cause) == "" {
			cause = defaultCause
		}
		if normalizePackageQuarantineCause(cause) == "" {
			cause = "other"
		}
		meta.Cause = cause
	}
}

func packageQuarantineDirToOriginalPackage(dir string) string {
	clean := filepath.ToSlash(filepath.Clean(dir))
	base := filepath.Base(clean)
	parent := filepath.ToSlash(filepath.Dir(clean))
	if strings.HasSuffix(parent, "submissions/quarantine") {
		return filepath.ToSlash(filepath.Join("submissions", base))
	}
	return clean
}

func packageQuarantineDirToEvidence(dir string) string {
	clean := filepath.ToSlash(filepath.Clean(dir))
	base := filepath.Base(clean)
	parent := filepath.ToSlash(filepath.Dir(clean))
	if strings.HasSuffix(parent, "submissions/quarantine") {
		return filepath.ToSlash(filepath.Join("submissions", "quarantine", base, "QUARANTINE_REASON.txt"))
	}
	return filepath.ToSlash(filepath.Join(clean, "QUARANTINE_REASON.txt"))
}

func packageQuarantineOriginalPackage(root, name string) string {
	clean := filepath.ToSlash(filepath.Clean(root))
	if strings.HasSuffix(clean, "submissions/quarantine") {
		return filepath.ToSlash(filepath.Join("submissions", name))
	}
	return filepath.ToSlash(filepath.Join(root, name))
}

func packageQuarantineEvidencePath(root, name, file string) string {
	clean := filepath.ToSlash(filepath.Clean(root))
	if strings.HasSuffix(clean, "submissions/quarantine") {
		return filepath.ToSlash(filepath.Join("submissions", "quarantine", name, file))
	}
	return filepath.ToSlash(filepath.Join(root, name, file))
}

func appendSample(samples *[]string, sample string) {
	if len(*samples) < 5 {
		*samples = append(*samples, sample)
	}
}
