package learning

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/appleworm/internal/ips"
)

const (
	defaultCrashAuditLimit    = 250
	defaultCrashAuditMaxFiles = 6000
	maxCrashAuditReadBytes    = 8 * 1024 * 1024
)

var crashAuditMu sync.Mutex

type CrashCorpusAuditOptions struct {
	Roots    []string
	Limit    int
	MaxFiles int
}

type CrashCorpusAuditRow struct {
	RowKey        string   `json:"row_key"`
	Path          string   `json:"path"`
	EvidencePaths []string `json:"evidence_paths,omitempty"`
	Count         int      `json:"count"`
	LatestUnix    int64    `json:"latest_unix,omitempty"`
	Proc          string   `json:"proc,omitempty"`
	ProcPath      string   `json:"proc_path,omitempty"`
	FaultingFn    string   `json:"faulting_fn,omitempty"`
	FAR           string   `json:"far,omitempty"`
	Signal        string   `json:"signal,omitempty"`
	ExceptionType string   `json:"exception_type,omitempty"`
	OSVersion     string   `json:"os_version,omitempty"`
	Build         string   `json:"build,omitempty"`
	Verdict       string   `json:"verdict"`
	Reason        string   `json:"reason,omitempty"`
	Signals       []string `json:"signals,omitempty"`
}

type CrashCorpusAuditSummary struct {
	Total      int                   `json:"total"`
	Scanned    int                   `json:"scanned"`
	Suspicious int                   `json:"suspicious"`
	Resolved   int                   `json:"resolved,omitempty"`
	// EvidenceMissing lists resolved rows whose cited path no longer exists on
	// disk; a resolution without its artifact is surfaced, never silently trusted.
	EvidenceMissing []CrashCorpusAuditResolution `json:"evidence_missing,omitempty"`
	Roots      []string              `json:"roots,omitempty"`
	Rows       []CrashCorpusAuditRow `json:"rows,omitempty"`
}

type CrashCorpusAuditResolution struct {
	RowKey       string `json:"row_key,omitempty"`
	Path         string `json:"path,omitempty"`
	Proc         string `json:"proc,omitempty"`
	FaultingFn   string `json:"faulting_fn,omitempty"`
	Verdict      string `json:"verdict,omitempty"`
	Disposition  string `json:"disposition"`
	Note         string `json:"note"`
	ResolvedUnix int64  `json:"resolved_unix"`
}

func CrashCorpusAuditFile() string {
	return dataPath("crash_corpus_audit.jsonl")
}

func AuditCrashCorpus(opts CrashCorpusAuditOptions) CrashCorpusAuditSummary {
	if opts.Limit <= 0 {
		opts.Limit = defaultCrashAuditLimit
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = crashAuditMaxFilesFromEnv()
	}
	roots := crashAuditRoots(opts.Roots)
	out := CrashCorpusAuditSummary{Roots: roots}
	files := crashAuditFiles(roots, opts.MaxFiles)
	out.Total = len(files)
	resolved := crashAuditResolutionKeys()
	resolvedSeen := map[string]bool{}
	groups := map[string]*CrashCorpusAuditRow{}
	for _, f := range files {
		raw, err := readCrashAuditFile(f.Path)
		if err != nil {
			continue
		}
		out.Scanned++
		report := ips.Parse(raw)
		row, ok := crashAuditRowForReport(f.Path, f.ModTime.Unix(), report, raw)
		if !ok {
			continue
		}
		if _, ok := resolved[row.RowKey]; ok {
			if !resolvedSeen[row.RowKey] {
				out.Resolved++
				resolvedSeen[row.RowKey] = true
			}
			continue
		}
		pathKey := crashAuditPathKey(row.Path)
		if _, ok := resolved[pathKey]; ok {
			if !resolvedSeen[pathKey] {
				out.Resolved++
				resolvedSeen[pathKey] = true
			}
			continue
		}
		if prev := groups[row.RowKey]; prev != nil {
			prev.Count++
			prev.EvidencePaths = appendCrashAuditEvidence(prev.EvidencePaths, row.Path)
			if row.LatestUnix > prev.LatestUnix {
				prev.LatestUnix = row.LatestUnix
				prev.Path = row.Path
				prev.FAR = row.FAR
				prev.Reason = row.Reason
			}
			continue
		}
		cp := row
		groups[row.RowKey] = &cp
	}
	rows := make([]CrashCorpusAuditRow, 0, len(groups))
	for _, row := range groups {
		rows = append(rows, *row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].LatestUnix != rows[j].LatestUnix {
			return rows[i].LatestUnix > rows[j].LatestUnix
		}
		return rows[i].RowKey < rows[j].RowKey
	})
	out.EvidenceMissing = crashAuditMissingEvidence()
	out.Suspicious = len(rows)
	if len(rows) > opts.Limit {
		rows = rows[:opts.Limit]
	}
	out.Rows = rows
	return out
}

func CrashCorpusAuditResolutions() []CrashCorpusAuditResolution {
	crashAuditMu.Lock()
	defer crashAuditMu.Unlock()
	f, err := os.Open(CrashCorpusAuditFile())
	if err != nil {
		return []CrashCorpusAuditResolution{}
	}
	defer f.Close()
	var out []CrashCorpusAuditResolution
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var ev CrashCorpusAuditResolution
		if json.Unmarshal(sc.Bytes(), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

func RecordCrashCorpusAuditResolution(r CrashCorpusAuditResolution) error {
	r.RowKey = strings.TrimSpace(r.RowKey)
	r.Path = strings.TrimSpace(r.Path)
	r.Proc = strings.TrimSpace(r.Proc)
	r.FaultingFn = strings.TrimSpace(r.FaultingFn)
	r.Verdict = strings.TrimSpace(r.Verdict)
	r.Disposition = strings.TrimSpace(strings.ToLower(r.Disposition))
	r.Note = strings.TrimSpace(r.Note)
	if r.RowKey == "" && r.Path == "" {
		return fmt.Errorf("crash audit resolution requires -row-key or -path")
	}
	if !validCrashAuditDisposition(r.Disposition) {
		return fmt.Errorf("invalid crash audit disposition %q", r.Disposition)
	}
	if r.Note == "" {
		return fmt.Errorf("crash audit resolution requires -note")
	}
	if r.RowKey == "" {
		r.RowKey = crashAuditPathKey(r.Path)
	}
	if r.ResolvedUnix == 0 {
		r.ResolvedUnix = time.Now().Unix()
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	crashAuditMu.Lock()
	defer crashAuditMu.Unlock()
	return appendLineLocked(CrashCorpusAuditFile(), append(line, '\n'))
}

func (s CrashCorpusAuditSummary) Detail(maxRows int) string {
	if s.Suspicious == 0 {
		if len(s.EvidenceMissing) > 0 {
			return fmt.Sprintf("0 suspicious crash signature(s); %d resolved; %d evidence-missing; scanned=%d total=%d", s.Resolved, len(s.EvidenceMissing), s.Scanned, s.Total)
		}
		if s.Resolved > 0 {
			return fmt.Sprintf("0 suspicious crash signature(s); %d resolved; scanned=%d total=%d", s.Resolved, s.Scanned, s.Total)
		}
		return fmt.Sprintf("0 suspicious crash signature(s); scanned=%d total=%d", s.Scanned, s.Total)
	}
	rows := s.Rows
	if maxRows > 0 && len(rows) > maxRows {
		rows = rows[:maxRows]
	}
	parts := []string{}
	for _, row := range rows {
		label := strings.TrimSpace(row.Proc)
		if label == "" {
			label = filepath.Base(row.Path)
		}
		if row.FaultingFn != "" {
			label += ":" + row.FaultingFn
		}
		parts = append(parts, fmt.Sprintf("%s(%s x%d)", label, strings.Join(row.Signals, "+"), row.Count))
	}
	suffix := ""
	if maxRows > 0 && s.Suspicious > maxRows {
		suffix = fmt.Sprintf("; +%d more", s.Suspicious-maxRows)
	}
	resolved := ""
	if s.Resolved > 0 {
		resolved = fmt.Sprintf("; %d resolved", s.Resolved)
	}
	if len(s.EvidenceMissing) > 0 {
		resolved += fmt.Sprintf("; %d evidence-missing", len(s.EvidenceMissing))
	}
	return fmt.Sprintf("%d suspicious crash signature(s): %s%s%s; scanned=%d total=%d", s.Suspicious, strings.Join(parts, ", "), suffix, resolved, s.Scanned, s.Total)
}

func (s CrashCorpusAuditSummary) ResolutionKey() string {
	if len(s.Rows) == 0 {
		return "crash-audit:empty"
	}
	keys := make([]string, 0, len(s.Rows))
	for _, row := range s.Rows {
		keys = append(keys, strings.TrimSpace(row.RowKey))
	}
	sort.Strings(keys)
	sum := sha256.Sum256([]byte(strings.Join(keys, "\n")))
	return fmt.Sprintf("crash-audit:%d:%x", len(keys), sum[:8])
}

type crashAuditFileInfo struct {
	Path    string
	ModTime time.Time
}

func crashAuditFiles(roots []string, maxFiles int) []crashAuditFileInfo {
	seen := map[string]bool{}
	var files []crashAuditFileInfo
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d == nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				switch name {
				case ".git", "node_modules", ".cache", ".gocache", ".gocache-overseer":
					return filepath.SkipDir
				}
				return nil
			}
			low := strings.ToLower(d.Name())
			if !strings.HasSuffix(low, ".ips") && !strings.HasSuffix(low, ".crash") {
				return nil
			}
			clean := filepath.Clean(path)
			if seen[clean] {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			seen[clean] = true
			files = append(files, crashAuditFileInfo{Path: clean, ModTime: info.ModTime()})
			return nil
		})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].ModTime.Equal(files[j].ModTime) {
			return files[i].Path < files[j].Path
		}
		return files[i].ModTime.After(files[j].ModTime)
	})
	if maxFiles > 0 && len(files) > maxFiles {
		return files[:maxFiles]
	}
	return files
}

func crashAuditRoots(roots []string) []string {
	if len(roots) == 0 {
		if env := strings.TrimSpace(os.Getenv("APPLEWORM_CRASH_AUDIT_ROOTS")); env != "" {
			roots = strings.Split(env, string(os.PathListSeparator))
		} else {
			roots = defaultCrashAuditRoots()
		}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		root = filepath.Clean(root)
		if seen[root] {
			continue
		}
		if st, err := os.Stat(root); err != nil || !st.IsDir() {
			continue
		}
		seen[root] = true
		out = append(out, root)
	}
	return out
}

func defaultCrashAuditRoots() []string {
	runtimeRoot := crashAuditRuntimeRoot()
	roots := []string{
		filepath.Join(runtimeRoot, "work"),
		filepath.Join(runtimeRoot, "submissions"),
		filepath.Join(runtimeRoot, "logs"),
	}
	if crashAuditIncludeHomeReports() {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			roots = append(roots, filepath.Join(home, "Library", "Logs", "DiagnosticReports"))
		}
	}
	return roots
}

func crashAuditRuntimeRoot() string {
	dr := filepath.Clean(root())
	if dr == "." || dr == "" {
		return "."
	}
	if !filepath.IsAbs(dr) {
		if dr == filepath.Join("data", "learning") {
			return "."
		}
		return filepath.Dir(dr)
	}
	parent := filepath.Dir(dr)
	if filepath.Base(dr) == "learning" && filepath.Base(parent) == "data" {
		return filepath.Dir(parent)
	}
	if filepath.Base(dr) == "learning" {
		return parent
	}
	return filepath.Dir(dr)
}

func crashAuditIncludeHomeReports() bool {
	env := strings.TrimSpace(strings.ToLower(os.Getenv("APPLEWORM_CRASH_AUDIT_INCLUDE_HOME")))
	switch env {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	}
	return filepath.Clean(root()) == filepath.Join("data", "learning")
}

func crashAuditMaxFilesFromEnv() int {
	env := strings.TrimSpace(os.Getenv("APPLEWORM_CRASH_AUDIT_MAX_FILES"))
	if env == "" {
		return defaultCrashAuditMaxFiles
	}
	n, err := strconv.Atoi(env)
	if err != nil || n <= 0 {
		return defaultCrashAuditMaxFiles
	}
	return n
}

func readCrashAuditFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCrashAuditReadBytes+1))
	if err != nil {
		return "", err
	}
	raw := string(b)
	if len(raw) > maxCrashAuditReadBytes {
		raw = raw[:maxCrashAuditReadBytes]
	}
	return raw, nil
}

func crashAuditRowForReport(path string, modUnix int64, report ips.Report, raw string) (CrashCorpusAuditRow, bool) {
	if !crashAuditInteresting(report, raw) {
		return CrashCorpusAuditRow{}, false
	}
	signals := crashAuditSignals(report, raw)
	key := crashAuditKey(report)
	row := CrashCorpusAuditRow{
		RowKey:        key,
		Path:          path,
		EvidencePaths: []string{path},
		Count:         1,
		LatestUnix:    modUnix,
		Proc:          report.Proc,
		ProcPath:      report.ProcPath,
		FaultingFn:    report.FaultingFn,
		FAR:           report.FAR,
		Signal:        report.Signal,
		ExceptionType: report.ExceptionType,
		OSVersion:     report.OSVersion,
		Build:         report.Build,
		Verdict:       report.Verdict,
		Reason:        report.Reason,
		Signals:       signals,
	}
	return row, true
}

func crashAuditInteresting(report ips.Report, raw string) bool {
	if report.SelfHarness {
		return false
	}
	if !crashAuditAppleTarget(report) {
		return false
	}
	if report.IsWriteCandidate() || report.Verdict == "pac-control-flow-crash" {
		return true
	}
	return report.Verdict == "no-far" && crashAuditMitigationAbort(raw)
}

func crashAuditSignals(report ips.Report, raw string) []string {
	signals := []string{"apple-victim", report.Verdict}
	if report.IsWriteCandidate() {
		signals = append(signals, "write-candidate")
	}
	if report.Verdict == "pac-control-flow-crash" {
		signals = append(signals, "pac-hold")
	}
	if crashAuditMitigationAbort(raw) {
		signals = append(signals, "mitigation-abort")
	}
	sort.Strings(signals)
	return signals
}

func crashAuditAppleTarget(report ips.Report) bool {
	pp := strings.ToLower(strings.TrimSpace(report.ProcPath))
	if pp != "" {
		switch {
		case strings.HasPrefix(pp, "/system/"):
			return true
		case strings.HasPrefix(pp, "/usr/"):
			return true
		case strings.HasPrefix(pp, "/library/apple/"):
			return true
		case strings.HasPrefix(pp, "/applications/safari.app/"):
			return true
		case strings.HasPrefix(pp, "/applications/preview.app/"):
			return true
		case strings.HasPrefix(pp, "/applications/photos.app/"):
			return true
		case strings.HasPrefix(pp, "/applications/mail.app/"):
			return true
		case strings.HasPrefix(pp, "/applications/messages.app/"):
			return true
		case strings.HasPrefix(pp, "/applications/quicktime player.app/"):
			return true
		case strings.HasPrefix(pp, "/applications/xcode.app/"):
			return true
		}
		return false
	}
	proc := strings.ToLower(strings.TrimSpace(report.Proc))
	if proc == "" {
		return false
	}
	appleProcs := map[string]bool{
		"usdcat":                   true,
		"qlmanage":                 true,
		"quicklookthumbnailing":    true,
		"quicklookthumbnailsagent": true,
		"mdworker":                 true,
		"mdworker_shared":          true,
		"mds":                      true,
		"tccd":                     true,
		"securityd":                true,
		"sharingd":                 true,
		"rapportd":                 true,
		"bluetoothd":               true,
		"wirelessproxd":            true,
		"imagent":                  true,
		"blastdoor":                true,
		"webkitwebcontent":         true,
		"gpu":                      true,
	}
	return appleProcs[proc]
}

func crashAuditMitigationAbort(raw string) bool {
	low := strings.ToLower(raw)
	return strings.Contains(low, "__stack_chk_fail") ||
		strings.Contains(low, "stack_chk") ||
		strings.Contains(low, "__chk_fail") ||
		strings.Contains(low, "__chk_overflow") ||
		(strings.Contains(low, "malloc") && strings.Contains(low, "corrupt")) ||
		(strings.Contains(low, "free") && strings.Contains(low, "corrupt"))
}

func crashAuditKey(report ips.Report) string {
	proc := strings.ToLower(strings.TrimSpace(report.Proc))
	procPath := strings.ToLower(strings.TrimSpace(report.ProcPath))
	verdict := strings.ToLower(strings.TrimSpace(report.Verdict))
	fn := strings.ToLower(strings.TrimSpace(report.FaultingFn))
	farKey := ""
	if fn == "" {
		farKey = crashAuditFARPage(report.FAR)
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{proc, procPath, verdict, fn, farKey}, "\n")))
	return fmt.Sprintf("crash:%x", sum[:12])
}

func crashAuditPathKey(path string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(strings.TrimSpace(path))))
	return fmt.Sprintf("crash-path:%x", sum[:12])
}

func crashAuditFARPage(far string) string {
	n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(far)), "0x"), 16, 64)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("0x%x", n&^uint64(0xffff))
}

func appendCrashAuditEvidence(paths []string, path string) []string {
	if path == "" {
		return paths
	}
	for _, prev := range paths {
		if prev == path {
			return paths
		}
	}
	return append(paths, path)
}

func crashAuditResolutionKeys() map[string]CrashCorpusAuditResolution {
	out := map[string]CrashCorpusAuditResolution{}
	for _, r := range CrashCorpusAuditResolutions() {
		if r.RowKey != "" {
			out[r.RowKey] = r
		}
		if r.Path != "" {
			out[crashAuditPathKey(r.Path)] = r
		}
	}
	return out
}

// crashAuditMissingEvidence returns the latest resolution per row whose cited
// path is set but absent on disk (default-open: no whitelist of path shapes).
func crashAuditMissingEvidence() []CrashCorpusAuditResolution {
	latest := map[string]CrashCorpusAuditResolution{}
	for _, r := range CrashCorpusAuditResolutions() {
		if r.RowKey != "" {
			latest[r.RowKey] = r
		}
	}
	var out []CrashCorpusAuditResolution
	for _, r := range latest {
		if r.Path == "" {
			continue
		}
		if _, err := os.Stat(r.Path); err != nil && os.IsNotExist(err) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RowKey < out[j].RowKey })
	return out
}

func validCrashAuditDisposition(d string) bool {
	switch strings.TrimSpace(strings.ToLower(d)) {
	case "invalid-gate0", "duplicate-sent", "duplicate-suppressed", "chain-only", "reopened-hold", "reopened-escalation", "converted-finding":
		return true
	default:
		return false
	}
}
