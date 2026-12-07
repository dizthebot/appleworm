package learning

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// NeedsAuditFinding is a loop-rejected finding candidate. These rows are
// structured audit debt, not confirmed Apple-ready findings.
type NeedsAuditFinding struct {
	Unix     int64   `json:"unix"`
	Surface  string  `json:"surface"`
	Strategy string  `json:"strategy"`
	Reward   float64 `json:"reward,omitempty"`
	Reason   string  `json:"reason,omitempty"`
	Path     string  `json:"path,omitempty"`
	Note     string  `json:"note,omitempty"`
	// Disposition is the TYPED terminal audit verdict for this row. It is the
	// only resolution path that does not require a package directory on disk,
	// which is what blank-Path rows need (runner/notify.mjs:needsAuditPackageFields
	// blanks Path by design for a never-materialized package dir). Only values in
	// NeedsAuditTerminalDispositions resolve the row; anything else, including an
	// "upgradeable real candidate" classification, deliberately keeps it unresolved.
	Disposition string `json:"disposition,omitempty"`
}

// NeedsAuditTerminalDispositions is the typed enum of terminal audit verdicts a
// finding-audit cycle may stamp on a needs_audit row. These mirror the classes
// the finding-audit yield row's oracle asks for. "upgradeable real candidate" is
// intentionally absent: an upgradeable row is still live audit debt.
func NeedsAuditTerminalDispositions() []string {
	return []string{
		"prescreen-reject",
		"rechallenge-refuted",
		"invalid-gate0",
		"duplicate-suppressed",
		"already-sent",
	}
}

func needsAuditTerminalDisposition(disposition string) bool {
	d := strings.ToLower(strings.TrimSpace(disposition))
	if d == "" {
		return false
	}
	for _, allowed := range NeedsAuditTerminalDispositions() {
		if d == allowed {
			return true
		}
	}
	return false
}

// SetNeedsAuditDisposition stamps a typed terminal disposition on every ledger
// row matching (unix, surface, strategy) and rewrites the ledger. It returns the
// number of rows updated. A disposition outside NeedsAuditTerminalDispositions is
// rejected so a typo cannot silently clear audit debt.
func SetNeedsAuditDisposition(unix int64, surface, strategy, disposition string) (int, error) {
	d := strings.ToLower(strings.TrimSpace(disposition))
	if !needsAuditTerminalDisposition(d) {
		return 0, fmt.Errorf("disposition %q is not one of %s", disposition, strings.Join(NeedsAuditTerminalDispositions(), "|"))
	}
	needsAuditMu.Lock()
	defer needsAuditMu.Unlock()
	rows := readNeedsAuditUnlocked()
	if len(rows) == 0 {
		return 0, fmt.Errorf("no needs_audit rows in %s", NeedsAuditFile())
	}
	want := needsAuditKey(unix, surface, strategy)
	updated := 0
	var buf strings.Builder
	for i := range rows {
		if needsAuditKey(rows[i].Unix, rows[i].Surface, rows[i].Strategy) == want {
			rows[i].Disposition = d
			updated++
		}
		line, err := json.Marshal(rows[i])
		if err != nil {
			return 0, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if updated == 0 {
		return 0, fmt.Errorf("no needs_audit row matches unix=%d surface=%q strategy=%q", unix, surface, strategy)
	}
	if err := atomicWriteFile(NeedsAuditFile(), []byte(buf.String()), 0o644); err != nil {
		return 0, err
	}
	return updated, nil
}

type NeedsAuditStats struct {
	Total                         int
	UnresolvedRows                int
	ResolvedRows                  int
	MatchedFindingRows            int
	MatchedUnresolvedFindingRows  int
	ReasonCounts                  map[string]int
	StatusCounts                  map[string]int
	LatestPackagePaths            []string
	LatestUnresolvedPackagePaths  []string
	LatestFindingTuples           []string
	LatestUnresolvedFindingTuples []string
}

type FindingPackageStatusStats struct {
	TotalNonAuditRows        int
	ActiveRows               int
	InactiveRows             int
	AwaitingAppleOutcomeRows int
	StatusCounts             map[string]int
}

var needsAuditMu sync.Mutex

func NeedsAuditFile() string { return dataPath("needs_audit.jsonl") }

func ListNeedsAuditFindings(limit int) []NeedsAuditFinding {
	needsAuditMu.Lock()
	defer needsAuditMu.Unlock()
	rows := readNeedsAuditUnlocked()
	if limit > 0 && len(rows) > limit {
		rows = rows[len(rows)-limit:]
	}
	return rows
}

func NeedsAuditStatsForFindings(findings []Finding) NeedsAuditStats {
	rows := ListNeedsAuditFindings(0)
	st := NeedsAuditStats{
		Total:               len(rows),
		ReasonCounts:        map[string]int{},
		StatusCounts:        map[string]int{},
		LatestPackagePaths:  latestNeedsAuditPaths(rows, 6),
		LatestFindingTuples: latestNeedsAuditTuples(rows, 6),
	}
	auditKeys := map[string]bool{}
	unresolvedAuditKeys := map[string]bool{}
	findingsByKey := map[string]Finding{}
	for _, finding := range findings {
		findingsByKey[needsAuditKey(finding.Unix, finding.Surface, finding.Strategy)] = finding
	}
	weakProofKeys := weakProofFindingKeys()
	var unresolvedRows []NeedsAuditFinding
	for _, row := range rows {
		reason := strings.TrimSpace(row.Reason)
		if reason == "" {
			reason = "(missing reason)"
		}
		st.ReasonCounts[reason]++
		status := needsAuditRowStatus(row, findingsByKey, weakProofKeys)
		st.StatusCounts[status]++
		key := needsAuditKey(row.Unix, row.Surface, row.Strategy)
		auditKeys[key] = true
		if needsAuditStatusUnresolved(status) {
			st.UnresolvedRows++
			unresolvedRows = append(unresolvedRows, row)
			unresolvedAuditKeys[key] = true
		} else {
			st.ResolvedRows++
		}
	}
	st.LatestUnresolvedPackagePaths = latestNeedsAuditPaths(unresolvedRows, 6)
	st.LatestUnresolvedFindingTuples = latestNeedsAuditTuples(unresolvedRows, 6)
	for _, finding := range findings {
		key := needsAuditKey(finding.Unix, finding.Surface, finding.Strategy)
		if auditKeys[key] {
			st.MatchedFindingRows++
		}
		if unresolvedAuditKeys[key] {
			st.MatchedUnresolvedFindingRows++
		}
	}
	return st
}

// needsAuditRowStatus resolves a needs_audit row to a package-like status. It
// layers the two resolution paths a package directory cannot provide on top of
// needsAuditPackageStatusForFinding:
//
//  1. a typed terminal Disposition written by an audit cycle, and
//  2. the retroactive external-research-corpus exclusion. findingHasWeakProof
//     drops those rows from ConfirmedFindings() (correctly — a talk transcript is
//     not proof), but that also removed the only key the finding-side fallback
//     could match, so the row stayed "missing-package-status" forever. Its own
//     comment promises these rows "must not sit in the finding-audit backlog
//     forever"; this branch is what makes that true.
func needsAuditRowStatus(row NeedsAuditFinding, findingsByKey map[string]Finding, weakProofKeys map[string]bool) string {
	status := needsAuditPackageStatusForFinding(row, findingsByKey)
	if !needsAuditStatusUnresolved(status) {
		return status
	}
	if needsAuditTerminalDisposition(row.Disposition) {
		return "dispositioned-" + strings.ToLower(strings.TrimSpace(row.Disposition))
	}
	if weakProofKeys[needsAuditKey(row.Unix, row.Surface, row.Strategy)] {
		return "suppressed-weak-proof"
	}
	return status
}

func needsAuditPackageStatusForFinding(row NeedsAuditFinding, findingsByKey map[string]Finding) string {
	status := needsAuditPackageStatus(row.Path)
	if status != "missing-package-status" && status != "blank-package-status" {
		return status
	}
	finding, ok := findingsByKey[needsAuditKey(row.Unix, row.Surface, row.Strategy)]
	if !ok {
		return status
	}
	evidenceName := strings.ToLower(filepath.Base(strings.TrimSpace(finding.Evidence)))
	if evidenceName == "" || evidenceName == "." {
		return status
	}
	for _, base := range []string{"submissions", "submissions/quarantine", "submissions/sent"} {
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			candidate := filepath.Join(base, entry.Name())
			if packageManifestMatchesFindingArtifact(candidate, finding.Surface, finding.Strategy, evidenceName) {
				if candidateStatus := needsAuditPackageStatus(candidate); candidateStatus != "missing-package-status" && candidateStatus != "blank-package-status" {
					return candidateStatus
				}
			}
		}
	}
	return status
}

func packageManifestMatchesFindingArtifact(packageDir, surface, strategy, evidenceName string) bool {
	for _, rel := range []string{filepath.Join("apple", "EVIDENCE_MANIFEST.txt"), "EVIDENCE_MANIFEST.txt"} {
		raw, err := os.ReadFile(filepath.Join(packageDir, rel))
		if err != nil {
			continue
		}
		manifestSurface := ""
		manifestStrategy := ""
		artifactMatched := false
		for _, line := range strings.Split(strings.ToLower(string(raw)), "\n") {
			if value, ok := strings.CutPrefix(line, "surface="); ok {
				manifestSurface = strings.TrimSpace(value)
			}
			if value, ok := strings.CutPrefix(line, "strategy="); ok {
				manifestStrategy = strings.TrimSpace(value)
			}
			for _, field := range strings.Fields(line) {
				field = strings.Trim(field, "-()[]{}:,;\"'")
				if filepath.Base(field) == evidenceName {
					artifactMatched = true
				}
			}
		}
		return manifestSurface == strings.ToLower(strings.TrimSpace(surface)) &&
			manifestStrategy == strings.ToLower(strings.TrimSpace(strategy)) && artifactMatched
	}
	return false
}

func (s NeedsAuditStats) Detail(reasonLimit int, pathLimit int) string {
	if s.Total == 0 {
		return "0 needs-audit rows"
	}
	parts := []string{
		fmt.Sprintf("%d needs-audit row(s)", s.Total),
		fmt.Sprintf("%d unresolved", s.UnresolvedRows),
		fmt.Sprintf("%d resolved", s.ResolvedRows),
	}
	if s.MatchedFindingRows > 0 {
		parts = append(parts, fmt.Sprintf("%d overlap finding candidate row(s)", s.MatchedFindingRows))
	}
	if s.MatchedUnresolvedFindingRows > 0 {
		parts = append(parts, fmt.Sprintf("%d unresolved overlap finding candidate row(s)", s.MatchedUnresolvedFindingRows))
	}
	if status := s.StatusSummary(4); status != "" {
		parts = append(parts, "status="+status)
	}
	if reasons := s.ReasonSummary(reasonLimit); reasons != "" {
		parts = append(parts, "reasons="+reasons)
	}
	if paths := s.UnresolvedPathSummary(pathLimit); paths != "" {
		parts = append(parts, "latest_unresolved="+paths)
	} else if paths := s.PathSummary(pathLimit); paths != "" {
		parts = append(parts, "latest="+paths)
	}
	return strings.Join(parts, "; ")
}

func (s NeedsAuditStats) ReasonSummary(limit int) string {
	return needsAuditCountSummary(s.ReasonCounts, limit)
}

func (s NeedsAuditStats) StatusSummary(limit int) string {
	return needsAuditCountSummary(s.StatusCounts, limit)
}

func (s FindingPackageStatusStats) StatusSummary(limit int) string {
	return needsAuditCountSummary(s.StatusCounts, limit)
}

func NonAuditFindingPackageStatusStats(findings []Finding) FindingPackageStatusStats {
	auditKeys := map[string]bool{}
	for _, row := range ListNeedsAuditFindings(0) {
		auditKeys[needsAuditKey(row.Unix, row.Surface, row.Strategy)] = true
	}
	st := FindingPackageStatusStats{StatusCounts: map[string]int{}}
	for _, finding := range findings {
		if auditKeys[needsAuditKey(finding.Unix, finding.Surface, finding.Strategy)] {
			continue
		}
		st.TotalNonAuditRows++
		status := findingPackageStatus(finding)
		st.StatusCounts[status]++
		if findingPackageStatusInactive(status) {
			st.InactiveRows++
		} else {
			st.ActiveRows++
		}
		if findingPackageStatusAwaitingAppleOutcome(status) {
			st.AwaitingAppleOutcomeRows++
		}
	}
	return st
}

func (s NeedsAuditStats) PathSummary(limit int) string {
	paths := s.LatestPackagePaths
	if len(paths) == 0 {
		paths = s.LatestFindingTuples
	}
	if limit > 0 && len(paths) > limit {
		paths = paths[:limit]
	}
	return strings.Join(paths, ",")
}

func (s NeedsAuditStats) UnresolvedPathSummary(limit int) string {
	paths := s.LatestUnresolvedPackagePaths
	if len(paths) == 0 {
		paths = s.LatestUnresolvedFindingTuples
	}
	if limit > 0 && len(paths) > limit {
		paths = paths[:limit]
	}
	return strings.Join(paths, ",")
}

func readNeedsAuditUnlocked() []NeedsAuditFinding {
	f, err := os.Open(NeedsAuditFile())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []NeedsAuditFinding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev NeedsAuditFinding
		if json.Unmarshal([]byte(line), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

func latestNeedsAuditPaths(rows []NeedsAuditFinding, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for i := len(rows) - 1; i >= 0; i-- {
		p := strings.TrimSpace(rows[i].Path)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func latestNeedsAuditTuples(rows []NeedsAuditFinding, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for i := len(rows) - 1; i >= 0; i-- {
		key := needsAuditKey(rows[i].Unix, rows[i].Surface, rows[i].Strategy)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func needsAuditPackageStatus(packagePath string) string {
	p := strings.TrimSpace(packagePath)
	if p == "" {
		return "missing-package-status"
	}
	if raw, err := os.ReadFile(filepath.Join(p, "PACKAGE_STATUS.json")); err == nil {
		var rec struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(raw, &rec) == nil {
			if status := normalizePackageStatus(rec.Status); status != "" {
				return status
			}
		}
		return "blank-package-status"
	}
	quarantineDir := filepath.Join(filepath.Dir(p), "quarantine")
	quarantined := filepath.Join(quarantineDir, filepath.Base(p))
	if info, statErr := os.Stat(quarantined); statErr == nil && info.IsDir() {
		return "quarantined"
	}
	if unixPrefix, _, ok := strings.Cut(filepath.Base(p), "-"); ok {
		matches, _ := filepath.Glob(filepath.Join(quarantineDir, unixPrefix+"-*"))
		for _, match := range matches {
			if info, statErr := os.Stat(match); statErr == nil && info.IsDir() {
				return "quarantined"
			}
		}
	}
	return "missing-package-status"
}

func findingPackageStatus(f Finding) string {
	bases := []string{"submissions", "submissions/quarantine", "submissions/sent"}
	var matches []string
	for _, base := range bases {
		pattern := filepath.Join(base, strconv.FormatInt(f.Unix, 10)+"-*")
		m, _ := filepath.Glob(pattern)
		matches = append(matches, m...)
	}
	if len(matches) == 0 {
		return "missing-package-status"
	}
	sort.Strings(matches)
	best := "missing-package-status"
	for _, match := range matches {
		status := needsAuditPackageStatus(match)
		if status != "missing-package-status" && status != "blank-package-status" {
			return status
		}
		best = status
	}
	return best
}

func normalizePackageStatus(status string) string {
	s := strings.ToLower(strings.TrimSpace(status))
	s = strings.NewReplacer("_", "-", " ", "-").Replace(s)
	fields := strings.Fields(s)
	if len(fields) > 0 {
		s = fields[0]
	}
	switch s {
	case "submit", "submission-ready", "ready-to-submit", "submit-ready-followup", "submit-ready-follow-up", "followup-ready", "follow-up-ready":
		return "submit-ready"
	case "review-ready":
		return "triage-ready"
	case "gated", "blocked":
		return "gated-review"
	case "submitted", "apple-submitted":
		return "sent"
	case "duplicate-submitted":
		return "duplicate-sent"
	case "quarantine":
		return "quarantined"
	case "follow-up", "followup", "follow-up-evidence":
		return "follow-up-evidence"
	case "addendum", "addendum-ready":
		return "addendum-ready"
	default:
		return s
	}
}

func findingPackageStatusInactive(status string) bool {
	switch strings.TrimSpace(strings.ToLower(status)) {
	case "suppressed", "not-ready", "hold", "quarantined":
		return true
	default:
		return false
	}
}

func findingPackageStatusAwaitingAppleOutcome(status string) bool {
	switch normalizePackageStatus(status) {
	case "sent":
		return true
	default:
		return false
	}
}

func needsAuditStatusUnresolved(status string) bool {
	switch normalizePackageStatus(status) {
	case "", "draft", "missing-package-status", "blank-package-status":
		return true
	default:
		return false
	}
}

func needsAuditCountSummary(counts map[string]int, limit int) string {
	if len(counts) == 0 {
		return ""
	}
	type countRow struct {
		key   string
		count int
	}
	rows := make([]countRow, 0, len(counts))
	for key, count := range counts {
		rows = append(rows, countRow{key: key, count: count})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].count != rows[j].count {
			return rows[i].count > rows[j].count
		}
		return rows[i].key < rows[j].key
	})
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	parts := make([]string, 0, len(rows))
	for _, row := range rows {
		parts = append(parts, fmt.Sprintf("%s=%d", row.key, row.count))
	}
	return strings.Join(parts, ",")
}

func needsAuditKey(unix int64, surface, strategy string) string {
	return strings.Join([]string{
		strconv.FormatInt(unix, 10),
		strings.TrimSpace(surface),
		strings.TrimSpace(strategy),
	}, "\x00")
}
