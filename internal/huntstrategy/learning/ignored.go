package learning

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// IgnoredSubmission records a would-be submission candidate that was downgraded
// before it could enter the confirmed findings sink.
type IgnoredSubmission struct {
	Unix              int64  `json:"unix"`
	Surface           string `json:"surface"`
	Strategy          string `json:"strategy"`
	Outcome           string `json:"outcome"`
	ReasonClass       string `json:"reason_class,omitempty"`
	Reason            string `json:"reason"`
	Evidence          string `json:"evidence,omitempty"`
	EvidenceSHA256    string `json:"evidence_sha256,omitempty"`
	EvidenceMtimeUnix int64  `json:"evidence_mtime_unix,omitempty"`
	FAR               string `json:"far,omitempty"`
	Lead              string `json:"lead,omitempty"`
	Note              string `json:"note,omitempty"`
}

type IgnoredSubmissionAuditRow struct {
	Unix        int64    `json:"unix"`
	RowKey      string   `json:"row_key,omitempty"`
	Surface     string   `json:"surface"`
	Strategy    string   `json:"strategy"`
	Outcome     string   `json:"outcome"`
	ReasonClass string   `json:"reason_class,omitempty"`
	Reason      string   `json:"reason"`
	Evidence    string   `json:"evidence,omitempty"`
	FAR         string   `json:"far,omitempty"`
	Lead        string   `json:"lead,omitempty"`
	Note        string   `json:"note,omitempty"`
	Signals     []string `json:"signals,omitempty"`
}

type IgnoredSubmissionAuditSummary struct {
	Total      int                         `json:"total"`
	Suspicious int                         `json:"suspicious"`
	Resolved   int                         `json:"resolved,omitempty"`
	Rows       []IgnoredSubmissionAuditRow `json:"rows,omitempty"`
}

type IgnoredSubmissionAuditResolution struct {
	Unix         int64  `json:"unix"`
	RowKey       string `json:"row_key,omitempty"`
	Lead         string `json:"lead,omitempty"`
	Surface      string `json:"surface,omitempty"`
	Strategy     string `json:"strategy,omitempty"`
	Evidence     string `json:"evidence,omitempty"`
	Disposition  string `json:"disposition"`
	Note         string `json:"note"`
	ResolvedUnix int64  `json:"resolved_unix"`
}

var ignoredMu sync.Mutex

func IgnoredSubmissionsFile() string {
	return dataPath("ignored_submissions.jsonl")
}

func IgnoredSubmissionAuditFile() string {
	return dataPath("ignored_submissions_audit.jsonl")
}

func ListIgnoredSubmissions(limit int) []IgnoredSubmission {
	ignoredMu.Lock()
	defer ignoredMu.Unlock()
	if limit > 0 {
		out := make([]IgnoredSubmission, 0, limit)
		for _, line := range readRecentJSONLLines(IgnoredSubmissionsFile(), recentJSONLScanLimit(limit)) {
			var ev IgnoredSubmission
			if json.Unmarshal(line, &ev) == nil {
				out = append(out, ev)
			}
		}
		if len(out) > limit {
			out = out[len(out)-limit:]
		}
		return out
	}
	f, err := os.Open(IgnoredSubmissionsFile())
	if err != nil {
		return []IgnoredSubmission{}
	}
	defer f.Close()
	var out []IgnoredSubmission
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var ev IgnoredSubmission
		if json.Unmarshal(sc.Bytes(), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

func AuditIgnoredSubmissions(limit int) IgnoredSubmissionAuditSummary {
	rows := ListIgnoredSubmissions(limit)
	out := IgnoredSubmissionAuditSummary{Total: len(rows)}
	resolved := ignoredSubmissionAuditResolutionKeys()
	for _, row := range rows {
		if ignoredSubmissionAuditResolved(row, resolved) {
			out.Resolved++
			continue
		}
		audit, ok := auditIgnoredSubmission(row)
		if !ok {
			continue
		}
		out.Suspicious++
		out.Rows = append(out.Rows, audit)
	}
	sort.SliceStable(out.Rows, func(i, j int) bool {
		return containsString(out.Rows[i].Signals, "verdict-flipped-on-current-evidence") &&
			!containsString(out.Rows[j].Signals, "verdict-flipped-on-current-evidence")
	})
	return out
}

func IgnoredSubmissionAuditResolutions() []IgnoredSubmissionAuditResolution {
	ignoredMu.Lock()
	defer ignoredMu.Unlock()
	f, err := os.Open(IgnoredSubmissionAuditFile())
	if err != nil {
		return []IgnoredSubmissionAuditResolution{}
	}
	defer f.Close()
	var out []IgnoredSubmissionAuditResolution
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var ev IgnoredSubmissionAuditResolution
		if json.Unmarshal(sc.Bytes(), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

func RecordIgnoredSubmissionAuditResolution(r IgnoredSubmissionAuditResolution) error {
	r.Disposition = strings.TrimSpace(strings.ToLower(r.Disposition))
	r.Note = strings.TrimSpace(r.Note)
	r.Lead = strings.TrimSpace(r.Lead)
	r.Surface = strings.TrimSpace(r.Surface)
	r.Strategy = strings.TrimSpace(r.Strategy)
	r.Evidence = strings.TrimSpace(r.Evidence)
	if r.Unix <= 0 {
		return fmt.Errorf("ignored audit resolution requires -unix")
	}
	if !validIgnoredAuditDisposition(r.Disposition) {
		return fmt.Errorf("invalid ignored audit disposition %q", r.Disposition)
	}
	if r.Note == "" {
		return fmt.Errorf("ignored audit resolution requires -note")
	}
	if r.Lead == "" && r.Surface == "" {
		return fmt.Errorf("ignored audit resolution requires -lead or -surface")
	}
	if r.ResolvedUnix == 0 {
		r.ResolvedUnix = time.Now().Unix()
	}
	if r.RowKey == "" {
		r.RowKey = ignoredAuditKey(r.Unix, r.Lead, r.Surface, r.Strategy, r.Evidence)
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	ignoredMu.Lock()
	defer ignoredMu.Unlock()
	return appendLineLocked(IgnoredSubmissionAuditFile(), append(line, '\n'))
}

func (s IgnoredSubmissionAuditSummary) Detail(maxRows int) string {
	if s.Suspicious == 0 {
		if s.Resolved > 0 {
			return fmt.Sprintf("0 suspicious row(s); %d resolved", s.Resolved)
		}
		return "0 suspicious row(s)"
	}
	parts := []string{}
	rows := s.Rows
	if maxRows > 0 && len(rows) > maxRows {
		rows = rows[:maxRows]
	}
	for _, row := range rows {
		lead := strings.TrimSpace(row.Lead)
		if lead == "" {
			lead = strings.TrimSpace(row.Surface)
		}
		parts = append(parts, lead+"("+strings.Join(row.Signals, "+")+")")
	}
	suffix := ""
	if maxRows > 0 && s.Suspicious > maxRows {
		suffix = fmt.Sprintf("; +%d more", s.Suspicious-maxRows)
	}
	resolved := ""
	if s.Resolved > 0 {
		resolved = fmt.Sprintf("; %d resolved", s.Resolved)
	}
	return fmt.Sprintf("%d suspicious ignored row(s): %s%s%s", s.Suspicious, strings.Join(parts, ", "), suffix, resolved)
}

func (s IgnoredSubmissionAuditSummary) ResolutionKey() string {
	if len(s.Rows) == 0 {
		return "ignored-audit:empty"
	}
	keys := make([]string, 0, len(s.Rows))
	for _, row := range s.Rows {
		key := strings.TrimSpace(row.RowKey)
		if key == "" {
			key = ignoredAuditKey(row.Unix, row.Lead, row.Surface, row.Strategy, row.Evidence)
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	sum := sha256.Sum256([]byte(strings.Join(keys, "\n")))
	return fmt.Sprintf("ignored-audit:%d:%x", len(keys), sum[:8])
}

func auditIgnoredSubmission(row IgnoredSubmission) (IgnoredSubmissionAuditRow, bool) {
	outcome := strings.ToLower(strings.TrimSpace(row.Outcome))
	if outcome != "flagged" && outcome != "crashed" && outcome != "leaked" {
		return IgnoredSubmissionAuditRow{}, false
	}
	reasonClass := strings.TrimSpace(row.ReasonClass)
	if reasonClass == "" {
		reasonClass = ignoredReasonClass(row.Reason)
	}
	var signals []string
	switch reasonClass {
	case "no-runtime-artifact":
		signals = append(signals, "no-runtime-artifact")
	case "pac-control-flow-hold":
		signals = append(signals, "pac-control-flow-hold")
	case "duplicate-submitted":
		signals = append(signals, "duplicate-submitted")
	case "duplicate-suppressed":
		signals = append(signals, "duplicate-suppressed")
	}
	if ignoredEvidenceExists(row.Evidence) {
		signals = append(signals, "evidence-present")
	}
	if ignoredNoteDescribesArtifact(row.Note) {
		signals = append(signals, "note-describes-artifact")
	}
	currentSHA, currentMtime := ignoredEvidenceIdentity(row.Evidence)
	mutated := row.EvidenceSHA256 != "" && currentSHA != "" && currentSHA != row.EvidenceSHA256
	if !mutated && row.EvidenceMtimeUnix > 0 && currentMtime > row.EvidenceMtimeUnix {
		mutated = true
	}
	// Legacy rows predate judgement-time hashes. A newer evidence mtime is still a
	// deterministic stale-verdict signal, but never by itself flips the verdict.
	if !mutated && row.EvidenceSHA256 == "" && currentMtime > row.Unix {
		mutated = true
	}
	if mutated {
		signals = append(signals, "evidence-mutated-since-judgement")
		if HasArtifact(AttemptResult{
			Surface: row.Surface, Strategy: row.Strategy, Outcome: row.Outcome,
			Evidence: row.Evidence, FAR: row.FAR, Lead: row.Lead, Note: row.Note,
		}) {
			signals = append(signals, "verdict-flipped-on-current-evidence")
		}
	}
	sort.Strings(signals)
	evidenceBackedAudit := containsString(signals, "evidence-present") && (containsString(signals, "no-runtime-artifact") || containsString(signals, "duplicate-submitted") || containsString(signals, "duplicate-suppressed"))
	artifactDescribedAudit := containsString(signals, "note-describes-artifact") && containsString(signals, "no-runtime-artifact")
	if !(containsString(signals, "pac-control-flow-hold") || evidenceBackedAudit || artifactDescribedAudit) {
		return IgnoredSubmissionAuditRow{}, false
	}
	return IgnoredSubmissionAuditRow{
		Unix:        row.Unix,
		RowKey:      ignoredAuditKeyForRow(row),
		Surface:     row.Surface,
		Strategy:    row.Strategy,
		Outcome:     row.Outcome,
		ReasonClass: reasonClass,
		Reason:      row.Reason,
		Evidence:    row.Evidence,
		FAR:         row.FAR,
		Lead:        row.Lead,
		Note:        row.Note,
		Signals:     signals,
	}, true
}

func ignoredReasonClass(reason string) string {
	low := strings.ToLower(strings.TrimSpace(reason))
	switch {
	case strings.HasPrefix(low, "invalid gate-0:") || strings.HasPrefix(low, "invalid gate0:") || strings.HasPrefix(low, "invalid-gate0:"):
		return "invalid-gate0"
	case strings.HasPrefix(low, "no runtime artifact:"):
		return "no-runtime-artifact"
	case strings.HasPrefix(low, "auto-triage neg:") && strings.Contains(low, "pac-control-flow-crash"):
		return "pac-control-flow-hold"
	case strings.HasPrefix(low, "already-submitted/dead lead matched"):
		return "duplicate-suppressed"
	case strings.HasPrefix(low, "already-submitted surface matched"):
		return "duplicate-submitted"
	default:
		return ""
	}
}

func ignoredSubmissionAuditResolutionKeys() map[string]IgnoredSubmissionAuditResolution {
	out := map[string]IgnoredSubmissionAuditResolution{}
	for _, r := range IgnoredSubmissionAuditResolutions() {
		if r.RowKey != "" {
			out[r.RowKey] = r
		}
		if r.Unix > 0 && strings.TrimSpace(r.Lead) != "" {
			out[ignoredAuditLeadKey(r.Unix, r.Lead)] = r
		}
	}
	return out
}

func ignoredSubmissionAuditResolved(row IgnoredSubmission, resolutions map[string]IgnoredSubmissionAuditResolution) bool {
	if len(resolutions) == 0 {
		return false
	}
	if _, ok := resolutions[ignoredAuditKeyForRow(row)]; ok {
		return true
	}
	if row.Unix > 0 && strings.TrimSpace(row.Lead) != "" {
		_, ok := resolutions[ignoredAuditLeadKey(row.Unix, row.Lead)]
		return ok
	}
	return false
}

func ignoredAuditKeyForRow(row IgnoredSubmission) string {
	return ignoredAuditKey(row.Unix, row.Lead, row.Surface, row.Strategy, row.Evidence)
}

func ignoredAuditKey(unix int64, lead, surface, strategy, evidence string) string {
	return strings.Join([]string{
		fmt.Sprintf("%d", unix),
		strings.ToLower(strings.TrimSpace(lead)),
		strings.ToLower(strings.TrimSpace(surface)),
		strings.ToLower(strings.TrimSpace(strategy)),
		strings.TrimSpace(evidence),
	}, "\x00")
}

func ignoredAuditLeadKey(unix int64, lead string) string {
	return strings.Join([]string{
		fmt.Sprintf("%d", unix),
		"lead",
		strings.ToLower(strings.TrimSpace(lead)),
	}, "\x00")
}

func validIgnoredAuditDisposition(disposition string) bool {
	switch disposition {
	case "invalid-gate0", "duplicate-sent", "duplicate-suppressed", "chain-only", "reopened-hold", "reopened-escalation":
		return true
	default:
		return false
	}
}

// ReconcileIgnoredAuditAutoResolutions records deterministic resolutions for ignored-audit
// rows that are clearly already-handled duplicates. This keeps the suspicious queue focused
// on genuinely new findings without requiring an LLM cycle for obvious cases.
func ReconcileIgnoredAuditAutoResolutions(limit int) (int, error) {
	resolved := 0
	audit := AuditIgnoredSubmissions(limit)
	resolutions := ignoredSubmissionAuditResolutionKeys()
	for _, row := range audit.Rows {
		if ignoredSubmissionAuditResolved(IgnoredSubmission{
			Unix:     row.Unix,
			Lead:     row.Lead,
			Surface:  row.Surface,
			Strategy: row.Strategy,
			Evidence: row.Evidence,
		}, resolutions) {
			continue
		}
		r := AttemptResult{
			Surface:  row.Surface,
			Strategy: row.Strategy,
			Lead:     row.Lead,
			Note:     row.Note,
		}
		disposition := ""
		note := ""
		if IsSubmittedSurface(r) {
			disposition = "duplicate-suppressed"
			note = "auto-resolved: surface+strategy matches data/submitted_surfaces.json denylist"
		} else if noteAdmitsSubmittedDuplicate(row.Note) {
			disposition = "duplicate-suppressed"
			note = "auto-resolved: note self-admits already-submitted/rejected duplicate"
		} else if status, ok := IgnoredRowMatchesSentSubmission(row); ok {
			if status == "sent" || status == "duplicate-sent" {
				disposition = "duplicate-sent"
			} else {
				disposition = "duplicate-suppressed"
			}
			note = "auto-resolved: lead matches existing submission directory with status=" + status
		} else if esc, ok := openEscalationForLead(row.Lead); ok {
			// The finding is not dropped: its lead is an open escalation the loop is actively converting,
			// so the re-observed crash/leak is the same tracked bug, not a new ignored Gate-0 artifact.
			disposition = "reopened-escalation"
			note = "auto-resolved: lead has an open escalation at stage " + string(esc.Stage) + " being actively worked"
		}
		if disposition == "" {
			continue
		}
		res := IgnoredSubmissionAuditResolution{
			Unix:        row.Unix,
			Lead:        row.Lead,
			Surface:     row.Surface,
			Strategy:    row.Strategy,
			Evidence:    row.Evidence,
			Disposition: disposition,
			Note:        note,
		}
		if err := RecordIgnoredSubmissionAuditResolution(res); err != nil {
			return resolved, err
		}
		resolved++
		// Refresh resolution keys so a later row in the same batch is not double-counted.
		resolutions[ignoredAuditKeyForRow(IgnoredSubmission{
			Unix:     row.Unix,
			Lead:     row.Lead,
			Surface:  row.Surface,
			Strategy: row.Strategy,
			Evidence: row.Evidence,
		})] = res
	}
	return resolved, nil
}

// IgnoredRowMatchesSentSubmission checks whether an ignored row's lead or evidence points at an
// existing submissions/ directory whose PACKAGE_STATUS.json is terminal/closed.
func IgnoredRowMatchesSentSubmission(row IgnoredSubmissionAuditRow) (string, bool) {
	candidates := []string{row.Lead, row.Surface, row.Evidence}
	for _, c := range candidates {
		for _, p := range extractSubmissionIDs(c) {
			status, ok := submissionStatus(p)
			if !ok {
				continue
			}
			switch status {
			case "sent", "suppressed", "duplicate-sent", "duplicate-suppressed", "quarantined":
				return status, true
			}
		}
	}
	if lead := strings.TrimSpace(row.Lead); lead != "" {
		if status, ok := submissionStatusForLead(lead); ok {
			return status, true
		}
	}
	return "", false
}

func submissionStatusForLead(lead string) (string, bool) {
	statuses, err := filepath.Glob(filepath.Join("submissions", "*", "PACKAGE_STATUS.json"))
	if err != nil {
		return "", false
	}
	want := strings.ToLower(strings.TrimSpace(lead))
	for _, statusPath := range statuses {
		b, err := os.ReadFile(statusPath)
		if err != nil {
			continue
		}
		var rec struct {
			Status string `json:"status"`
			Lead   string `json:"lead"`
		}
		if json.Unmarshal(b, &rec) != nil || strings.ToLower(strings.TrimSpace(rec.Lead)) != want {
			continue
		}
		status := normalizePackageStatus(rec.Status)
		switch status {
		case "sent", "suppressed", "duplicate-sent", "duplicate-suppressed", "quarantined":
			return status, true
		}
	}
	return "", false
}

var submissionIDRe = regexp.MustCompile(`178\d{7}`)

func extractSubmissionIDs(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range submissionIDRe.FindAllString(s, -1) {
		if seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	return out
}

func submissionStatus(id string) (string, bool) {
	dir := filepath.Join("submissions", id+"-*")
	matches, err := filepath.Glob(dir)
	if err != nil {
		return "", false
	}
	for _, m := range matches {
		b, err := os.ReadFile(filepath.Join(m, "PACKAGE_STATUS.json"))
		if err != nil {
			continue
		}
		var rec struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(b, &rec) == nil {
			if status := normalizePackageStatus(rec.Status); status != "" {
				return status, true
			}
		}
	}
	return "", false
}

func ignoredEvidenceExists(evidence string) bool {
	// An empty (0-byte) file at the recorded evidence path is a stub/truncated
	// artifact placeholder, not a runtime artifact. Counting it as present made a
	// row judged "no-runtime-artifact" against its own stub flip suspicious later,
	// permanently wedging the doctor WARN (doctor-ignored-submission
	// suspicious-row class, e.g. a 0-byte a.ips written by a dead cycle).
	for _, p := range ignoredEvidencePaths(evidence) {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if fi.IsDir() || (fi.Mode().IsRegular() && fi.Size() > 0) {
			return true
		}
	}
	return false
}

// ignoredNoteDescribesArtifact returns true when an ignored row's free-form note
// still contains concrete runtime artifact markers even though the on-disk
// evidence path is gone. This prevents APPLEWORM from silently dropping real
// findings just because a scratch work directory was cleaned up.
func ignoredNoteDescribesArtifact(note string) bool {
	low := strings.ToLower(note)
	score := 0
	// Strong markers: each is essentially proof of a real runtime artifact.
	strong := []string{
		"flag_captured",
		"marker_root_codeexec",
		"sip-on",
		"sip-on ",
		"register-patch",
		"pc==far==",
	}
	// Regular markers: concrete observables that, in combination, describe a
	// real cross-boundary effect rather than a theoretical/disasm-only claim.
	regular := []string{
		"pid",
		"uid=0",
		"root-privileged",
		"distinct victim",
		"distinct-victim",
		".ips",
		"far=",
		"launchctl bootstrap",
		"confused-deputy",
		"cross-port",
		"ssrf",
		"fs_usage",
		"lldb",
		"crash exc_bad_access",
		"codeexec",
		"code exec",
		"rce",
		"rce-equivalent",
		"exfil",
		"live victim",
		"real /dev/disk",
		"over-the-air",
		"ioreturn=0x0",
		"procname=",
		"reached via real",
	}
	for _, s := range strong {
		if strings.Contains(low, s) {
			score += 2
		}
	}
	for _, s := range regular {
		if strings.Contains(low, s) {
			score++
		}
	}
	return score >= 2
}

func ignoredEvidencePaths(evidence string) []string {
	whole := strings.TrimSpace(evidence)
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	add(whole)
	for _, p := range strings.FieldsFunc(whole, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t'
	}) {
		add(p)
	}
	return out
}

func containsString(items []string, needle string) bool {
	for _, item := range items {
		if item == needle {
			return true
		}
	}
	return false
}

func recordIgnoredSubmission(r AttemptResult, reason string) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return
	}
	evidenceSHA, evidenceMtime := ignoredEvidenceIdentity(r.Evidence)
	ev := IgnoredSubmission{
		Unix:              time.Now().Unix(),
		Surface:           r.Surface,
		Strategy:          r.Strategy,
		Outcome:           r.Outcome,
		ReasonClass:       ignoredReasonClass(reason),
		Reason:            reason,
		Evidence:          r.Evidence,
		EvidenceSHA256:    evidenceSHA,
		EvidenceMtimeUnix: evidenceMtime,
		FAR:               r.FAR,
		Lead:              r.Lead,
		Note:              r.Note,
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	ignoredMu.Lock()
	defer ignoredMu.Unlock()
	_ = appendLineLocked(IgnoredSubmissionsFile(), append(line, '\n'))
}

func ignoredEvidenceIdentity(evidence string) (string, int64) {
	p := strings.TrimSpace(evidence)
	if p == "" || strings.ContainsAny(p, " \t\r\n") {
		return "", 0
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() >= 4<<20 {
		return "", 0
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", 0
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum[:]), fi.ModTime().Unix()
}
