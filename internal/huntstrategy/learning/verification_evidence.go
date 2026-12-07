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
	"time"
)

const verificationEvidenceFileName = "verification_evidence.jsonl"

// VerificationEvidenceRecord is a passive ledger entry for self-change or
// control-plane verification. It records what external command was observed; it
// does not run that command.
type VerificationEvidenceRecord struct {
	Unix             int64    `json:"unix"`
	ID               string   `json:"id,omitempty"`
	SessionID        string   `json:"session_id,omitempty"`
	Root             string   `json:"root,omitempty"`
	CWD              string   `json:"cwd,omitempty"`
	Command          string   `json:"command"`
	Argv             []string `json:"argv,omitempty"`
	CanonicalCommand string   `json:"canonical_command"`
	Kind             string   `json:"kind"`
	Scope            string   `json:"scope,omitempty"`
	Status           string   `json:"status"` // passed | failed | rejected
	ExitCode         int      `json:"exit_code"`
	OutputSummary    string   `json:"output_summary,omitempty"`
	RejectReason     string   `json:"reject_reason,omitempty"`
}

type VerificationCommandAnalysis struct {
	CanonicalCommand string
	Kind             string
	Safe             bool
	RejectReason     string
	UsesAndChain     bool
}

type VerificationEvidenceStats struct {
	Total    int
	Passed   int
	Failed   int
	Rejected int
	ByKind   map[string]int
	LastUnix int64
	Recent   []VerificationEvidenceRecord
}

func verificationEvidencePath() string {
	return dataPath(verificationEvidenceFileName)
}

// AnalyzeVerificationCommand classifies a shell command line without executing
// it. Only commands whose verifier exit status is attributable are safe to count.
func AnalyzeVerificationCommand(command string, exitCode int) VerificationCommandAnalysis {
	segments, ops, err := parseVerificationShell(command)
	if err != nil {
		return VerificationCommandAnalysis{Safe: false, RejectReason: err.Error()}
	}
	if len(segments) == 0 {
		return VerificationCommandAnalysis{Safe: false, RejectReason: "empty command"}
	}
	for _, op := range ops {
		if op != "&&" {
			return VerificationCommandAnalysis{Safe: false, RejectReason: fmt.Sprintf("masked shell operator %q is not countable verification evidence", op)}
		}
	}
	kind := verificationKind(segments[len(segments)-1])
	if kind == "unknown" {
		return VerificationCommandAnalysis{
			CanonicalCommand: canonicalVerificationCommand(segments, ops),
			Kind:             kind,
			Safe:             false,
			RejectReason:     "final command is not a recognized verifier",
			UsesAndChain:     len(ops) > 0,
		}
	}
	if len(ops) > 0 && exitCode != 0 {
		return VerificationCommandAnalysis{
			CanonicalCommand: canonicalVerificationCommand(segments, ops),
			Kind:             kind,
			Safe:             false,
			RejectReason:     "nonzero && chain does not prove the verifier command ran",
			UsesAndChain:     true,
		}
	}
	return VerificationCommandAnalysis{
		CanonicalCommand: canonicalVerificationCommand(segments, ops),
		Kind:             kind,
		Safe:             true,
		UsesAndChain:     len(ops) > 0,
	}
}

// AnalyzeVerificationArgv classifies a single executed process without shell
// parsing. This is the preferred path for new callers because the process exit
// status is directly attributable to argv.
func AnalyzeVerificationArgv(argv []string) VerificationCommandAnalysis {
	argv = cleanArgv(argv)
	if len(argv) == 0 {
		return VerificationCommandAnalysis{Safe: false, RejectReason: "empty argv"}
	}
	if isShellWrapper(argv[0]) {
		return VerificationCommandAnalysis{
			CanonicalCommand: canonicalArgv(argv),
			Kind:             "unknown",
			Safe:             false,
			RejectReason:     "shell wrapper argv is not attributable; record the verifier argv directly",
		}
	}
	kind := verificationKind(argv)
	analysis := VerificationCommandAnalysis{
		CanonicalCommand: canonicalArgv(argv),
		Kind:             kind,
	}
	if kind == "unknown" {
		analysis.RejectReason = "argv is not a recognized verifier"
		return analysis
	}
	analysis.Safe = true
	return analysis
}

// RecordVerificationEvidence appends one verifier evidence record. Unsafe shell
// lines are recorded as rejected rows so masked-success attempts remain visible.
func RecordVerificationEvidence(rec VerificationEvidenceRecord) (VerificationEvidenceRecord, error) {
	rec.Command = strings.TrimSpace(rec.Command)
	rec.Argv = cleanArgv(rec.Argv)
	if rec.Command == "" && len(rec.Argv) == 0 {
		return VerificationEvidenceRecord{}, fmt.Errorf("verification evidence: command or argv required")
	}
	if rec.Unix <= 0 {
		rec.Unix = time.Now().Unix()
	}
	if rec.CWD == "" {
		if cwd, err := os.Getwd(); err == nil {
			rec.CWD = cwd
		}
	}
	if rec.Root == "" {
		rec.Root = filepath.Dir(root())
	}
	var analysis VerificationCommandAnalysis
	if len(rec.Argv) > 0 {
		analysis = AnalyzeVerificationArgv(rec.Argv)
		if rec.Command == "" {
			rec.Command = analysis.CanonicalCommand
		}
	} else {
		analysis = AnalyzeVerificationCommand(rec.Command, rec.ExitCode)
	}
	rec.CanonicalCommand = analysis.CanonicalCommand
	if rec.Kind == "" {
		rec.Kind = analysis.Kind
	}
	if analysis.Safe {
		if rec.Status == "" {
			if rec.ExitCode == 0 {
				rec.Status = "passed"
			} else {
				rec.Status = "failed"
			}
		}
	} else {
		rec.Status = "rejected"
		rec.RejectReason = analysis.RejectReason
	}
	rec.Status = strings.ToLower(strings.TrimSpace(rec.Status))
	switch rec.Status {
	case "passed", "failed", "rejected":
	default:
		return VerificationEvidenceRecord{}, fmt.Errorf("verification evidence: status must be passed, failed, or rejected")
	}
	if rec.Status == "passed" && !analysis.Safe {
		rec.Status = "rejected"
		rec.RejectReason = analysis.RejectReason
	}
	if rec.Status == "passed" && rec.ExitCode != 0 {
		return VerificationEvidenceRecord{}, fmt.Errorf("verification evidence: passed status requires exit_code=0")
	}
	if strings.TrimSpace(rec.ID) == "" {
		rec.ID = verificationEvidenceID(rec)
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return VerificationEvidenceRecord{}, err
	}
	line = append(line, '\n')
	if err := appendLineLocked(verificationEvidencePath(), line); err != nil {
		return VerificationEvidenceRecord{}, err
	}
	return rec, nil
}

func VerificationEvidenceStatsFor(limit int) VerificationEvidenceStats {
	records := ReadVerificationEvidence()
	stats := VerificationEvidenceStats{ByKind: map[string]int{}}
	for _, rec := range records {
		stats.Total++
		switch rec.Status {
		case "passed":
			stats.Passed++
		case "failed":
			stats.Failed++
		case "rejected":
			stats.Rejected++
		}
		if rec.Kind != "" {
			stats.ByKind[rec.Kind]++
		}
		if rec.Unix > stats.LastUnix {
			stats.LastUnix = rec.Unix
		}
	}
	if limit <= 0 || limit > len(records) {
		limit = len(records)
	}
	if limit > 0 {
		stats.Recent = append(stats.Recent, records[len(records)-limit:]...)
	}
	return stats
}

func ReadVerificationEvidence() []VerificationEvidenceRecord {
	f, err := os.Open(verificationEvidencePath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []VerificationEvidenceRecord
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec VerificationEvidenceRecord
		if err := json.Unmarshal([]byte(line), &rec); err == nil {
			out = append(out, rec)
		}
	}
	return out
}

func parseVerificationShell(command string) ([][]string, []string, error) {
	var segments [][]string
	var ops []string
	var cur []string
	var token strings.Builder
	var quote rune
	escape := false
	flushToken := func() {
		if token.Len() > 0 {
			cur = append(cur, token.String())
			token.Reset()
		}
	}
	flushSegment := func(op string) error {
		flushToken()
		if len(cur) == 0 {
			return fmt.Errorf("empty command segment before %q", op)
		}
		segments = append(segments, cur)
		cur = nil
		ops = append(ops, op)
		return nil
	}
	runes := []rune(command)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if escape {
			token.WriteRune(r)
			escape = false
			continue
		}
		if r == '\\' {
			escape = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
				continue
			}
			token.WriteRune(r)
			continue
		}
		switch r {
		case '\'', '"':
			quote = r
		case ' ', '\t':
			flushToken()
		case '\n', ';':
			if err := flushSegment(string(r)); err != nil {
				return nil, nil, err
			}
		case '&':
			if i+1 < len(runes) && runes[i+1] == '&' {
				if err := flushSegment("&&"); err != nil {
					return nil, nil, err
				}
				i++
			} else {
				if err := flushSegment("&"); err != nil {
					return nil, nil, err
				}
			}
		case '|':
			if i+1 < len(runes) && runes[i+1] == '|' {
				if err := flushSegment("||"); err != nil {
					return nil, nil, err
				}
				i++
			} else {
				if err := flushSegment("|"); err != nil {
					return nil, nil, err
				}
			}
		default:
			token.WriteRune(r)
		}
	}
	if escape {
		token.WriteRune('\\')
	}
	if quote != 0 {
		return nil, nil, fmt.Errorf("unterminated quote in command")
	}
	flushToken()
	if len(cur) > 0 {
		segments = append(segments, cur)
	} else if len(ops) > 0 {
		return nil, nil, fmt.Errorf("empty trailing command segment")
	}
	return segments, ops, nil
}

func verificationKind(tokens []string) string {
	tokens = trimEnvAssignments(tokens)
	if len(tokens) == 0 {
		return "unknown"
	}
	cmd := filepath.Base(tokens[0])
	if cmd == "go" && len(tokens) > 1 {
		switch tokens[1] {
		case "test":
			return "go-test"
		case "vet":
			return "go-vet"
		}
	}
	if cmd == "pytest" {
		return "pytest"
	}
	if (cmd == "python" || cmd == "python3") && len(tokens) > 2 && tokens[1] == "-m" && tokens[2] == "pytest" {
		return "pytest"
	}
	if cmd == "npm" && len(tokens) > 1 && (tokens[1] == "test" || (tokens[1] == "run" && len(tokens) > 2 && strings.Contains(tokens[2], "test"))) {
		return "node-test"
	}
	if (cmd == "pnpm" || cmd == "yarn") && len(tokens) > 1 && strings.Contains(tokens[1], "test") {
		return "node-test"
	}
	if cmd == "node" && len(tokens) > 1 && tokens[1] == "--test" {
		return "node-test"
	}
	if cmd == "make" && len(tokens) > 1 && strings.Contains(tokens[1], "test") {
		return "make-test"
	}
	if cmd == "appleworm-mem" || cmd == "appleworm-mem.test" || strings.HasSuffix(tokens[0], "/appleworm-mem") {
		if len(tokens) > 1 {
			switch tokens[1] {
			case "doctor":
				return "doctor"
			case "package-lint":
				return "package-lint"
			case "skill-index":
				return "skill-index"
			}
		}
	}
	if cmd == "self_audit.py" || strings.HasSuffix(tokens[0], "/self_audit.py") {
		return "self-audit"
	}
	return "unknown"
}

func trimEnvAssignments(tokens []string) []string {
	for len(tokens) > 0 {
		if tokens[0] == "env" {
			tokens = tokens[1:]
			continue
		}
		if strings.Contains(tokens[0], "=") && !strings.HasPrefix(tokens[0], "-") {
			parts := strings.SplitN(tokens[0], "=", 2)
			if parts[0] != "" && !strings.ContainsAny(parts[0], "/.") {
				tokens = tokens[1:]
				continue
			}
		}
		break
	}
	return tokens
}

func cleanArgv(argv []string) []string {
	out := make([]string, 0, len(argv))
	for _, arg := range argv {
		arg = strings.TrimSpace(arg)
		if arg != "" {
			out = append(out, arg)
		}
	}
	return out
}

func isShellWrapper(cmd string) bool {
	switch filepath.Base(strings.TrimSpace(cmd)) {
	case "sh", "bash", "zsh", "fish", "dash", "ksh":
		return true
	default:
		return false
	}
}

func canonicalVerificationCommand(segments [][]string, ops []string) string {
	var out []string
	for i, segment := range segments {
		if i > 0 {
			out = append(out, ops[i-1])
		}
		var toks []string
		for _, tok := range segment {
			toks = append(toks, shellQuoteToken(tok))
		}
		out = append(out, strings.Join(toks, " "))
	}
	return strings.Join(out, " ")
}

func canonicalArgv(argv []string) string {
	var toks []string
	for _, tok := range argv {
		toks = append(toks, shellQuoteToken(tok))
	}
	return strings.Join(toks, " ")
}

func shellQuoteToken(tok string) string {
	if tok == "" {
		return "''"
	}
	if strings.ContainsAny(tok, " \t\n'\"\\;&|") {
		return strconv.Quote(tok)
	}
	return tok
}

func verificationEvidenceID(rec VerificationEvidenceRecord) string {
	base := strings.Join([]string{
		strconv.FormatInt(rec.Unix, 10),
		rec.SessionID,
		rec.CanonicalCommand,
		rec.Status,
		strconv.Itoa(rec.ExitCode),
	}, "|")
	sum := fnv64a(base)
	return fmt.Sprintf("verify-%x", sum)
}

func fnv64a(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

func VerificationEvidenceSummary(limit int) string {
	stats := VerificationEvidenceStatsFor(limit)
	var b strings.Builder
	fmt.Fprintf(&b, "VERIFICATION EVIDENCE LEDGER total=%d passed=%d failed=%d rejected=%d\n", stats.Total, stats.Passed, stats.Failed, stats.Rejected)
	var kinds []string
	for kind := range stats.ByKind {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	for _, kind := range kinds {
		fmt.Fprintf(&b, "kind %s=%d\n", kind, stats.ByKind[kind])
	}
	for _, rec := range stats.Recent {
		fmt.Fprintf(&b, "- %s status=%s exit=%d kind=%s cmd=%s\n", rec.ID, rec.Status, rec.ExitCode, rec.Kind, rec.CanonicalCommand)
		if rec.RejectReason != "" {
			fmt.Fprintf(&b, "  reject=%s\n", rec.RejectReason)
		}
	}
	return b.String()
}
