package learning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const leadWorkspaceManifestVersion = 1

// leadStatusCooledNoProgress is a REVERSIBLE backoff, not a wall. A lead that keeps
// stopping before the Apple target trigger (pre_target_blocked, TARGET_TRIGGER_SENT=0)
// is making no Gate-0 progress no matter how its free-text note is reworded, so the
// actionability ranker and depth-first scheduler must stop re-leasing it every cycle.
// It is NOT dead: the next attempt that actually reaches the target (pre_target_blocked
// false) resets the counter and re-opens the lead, so GATE 0c (don't fold early) holds.
const leadStatusCooledNoProgress = "cooled-no-progress"

// leadCooledNoProgressThreshold matches the consecutive-no-progress slack the chain
// conversion lane already uses (recentNoProgressChainAttemptFromEvents >= 3) so the two
// backoff paths agree.
const leadCooledNoProgressThreshold = 3

const leadWorkspaceEvidenceCopyLimit = 100 << 20
const leadWorkspaceDirComponentMax = 180

var leadWorkspaceMu sync.Mutex

type LeadWorkspaceInfo struct {
	LeadKey      string `json:"lead_key"`
	Root         string `json:"root"`
	RunID        string `json:"run_id"`
	RunRoot      string `json:"run_root"`
	TmpDir       string `json:"tmp_dir"`
	RunTmpDir    string `json:"run_tmp_dir"`
	EvidenceDir  string `json:"evidence_dir"`
	NotesDir     string `json:"notes_dir"`
	ManifestPath string `json:"manifest_path"`
}

type LeadWorkspaceManifest struct {
	Version       int                     `json:"version"`
	LeadKey       string                  `json:"lead_key"`
	Surface       string                  `json:"surface,omitempty"`
	Strategy      string                  `json:"strategy,omitempty"`
	Class         string                  `json:"class,omitempty"`
	Method        string                  `json:"method,omitempty"`
	Location      string                  `json:"location,omitempty"`
	Status        string                  `json:"status"`
	CloseReason   string                  `json:"close_reason,omitempty"`
	OpenedUnix    int64                   `json:"opened_unix"`
	UpdatedUnix   int64                   `json:"updated_unix"`
	ClosedUnix    int64                   `json:"closed_unix,omitempty"`
	CurrentRun    string                  `json:"current_run,omitempty"`
	Paths         LeadWorkspaceInfo       `json:"paths"`
	AttemptCount  int                     `json:"attempt_count"`
	OutcomeCounts map[string]int          `json:"outcome_counts,omitempty"`
	LastOutcome   string                  `json:"last_outcome,omitempty"`
	LastEvidence  string                  `json:"last_evidence,omitempty"`
	LastNote      string                  `json:"last_note,omitempty"`
	RelatedLeads  []string                `json:"related_leads,omitempty"`
	Facts         []LeadWorkspaceFact     `json:"facts,omitempty"`
	Evidence      []LeadWorkspaceEvidence `json:"evidence,omitempty"`
	Recent        []LeadWorkspaceAttempt  `json:"recent,omitempty"`
	FAR           string                  `json:"far,omitempty"`
	NextMutation  string                  `json:"next_mutation,omitempty"`
	ShapingTried  []string                `json:"shaping_tried,omitempty"`
	// ConsecutiveNoProgressHolds counts attempts in a row that stopped before the Apple
	// target trigger (pre_target_blocked). Keyed off the STRUCTURED field, never note prose,
	// so a lead cannot evade the cooldown by rewording its hold note each cycle.
	ConsecutiveNoProgressHolds int    `json:"consecutive_no_progress_holds,omitempty"`
	CoolReason                 string `json:"cool_reason,omitempty"`
}

type LeadWorkspaceFact struct {
	Unix   int64  `json:"unix"`
	Text   string `json:"text"`
	Source string `json:"source,omitempty"`
	RunID  string `json:"run_id,omitempty"`
}

type LeadWorkspaceEvidence struct {
	Unix   int64  `json:"unix"`
	Source string `json:"source"`
	Path   string `json:"path,omitempty"`
	Note   string `json:"note,omitempty"`
}

type LeadWorkspaceAttempt struct {
	Unix      int64   `json:"unix"`
	Outcome   string  `json:"outcome"`
	Strategy  string  `json:"strategy,omitempty"`
	Reward    float64 `json:"reward"`
	Evidence  string  `json:"evidence,omitempty"`
	Note      string  `json:"note,omitempty"`
	Converted bool    `json:"converted,omitempty"`
	Novel     bool    `json:"novel,omitempty"`
	RunID     string  `json:"run_id,omitempty"`
}

type LeadWorkspaceSearchResult struct {
	LeadKey  string  `json:"lead_key"`
	Root     string  `json:"root"`
	Status   string  `json:"status,omitempty"`
	Surface  string  `json:"surface,omitempty"`
	Strategy string  `json:"strategy,omitempty"`
	Fact     string  `json:"fact,omitempty"`
	Note     string  `json:"note,omitempty"`
	Evidence string  `json:"evidence,omitempty"`
	Score    float64 `json:"score"`
	Updated  int64   `json:"updated_unix,omitempty"`
}

func LeadWorkspaceForKey(key string) (LeadWorkspaceInfo, error) {
	rawKey := strings.TrimSpace(key)
	if rawKey == "" {
		return LeadWorkspaceInfo{}, fmt.Errorf("empty lead key")
	}
	dirName := leadWorkspaceDirComponent(rawKey)
	runID := safeName(strings.TrimSpace(os.Getenv("APPLEWORM_WORKER")))
	if runID == "" || runID == "unknown" {
		runID = "manual"
	}
	root := leadWorkPath(dirName)
	runRoot := filepath.Join(root, "runs", runID)
	return LeadWorkspaceInfo{
		LeadKey:      rawKey,
		Root:         root,
		RunID:        runID,
		RunRoot:      runRoot,
		TmpDir:       filepath.Join(root, "tmp"),
		RunTmpDir:    filepath.Join(runRoot, "tmp"),
		EvidenceDir:  filepath.Join(root, "evidence"),
		NotesDir:     filepath.Join(root, "notes"),
		ManifestPath: filepath.Join(root, "manifest.json"),
	}, nil
}

func leadWorkspaceDirComponent(key string) string {
	safe := safeName(key)
	if len(safe) <= leadWorkspaceDirComponentMax {
		return safe
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(key)))
	suffix := "--" + hex.EncodeToString(sum[:])[:16]
	prefixMax := leadWorkspaceDirComponentMax - len(suffix)
	if prefixMax < 8 {
		prefixMax = 8
	}
	if prefixMax > len(safe) {
		prefixMax = len(safe)
	}
	prefix := strings.Trim(safe[:prefixMax], "_-")
	if prefix == "" {
		prefix = "lead"
	}
	return prefix + suffix
}

func EnsureLeadWorkspace(r AttemptResult) (LeadWorkspaceInfo, error) {
	key := leadKey(r)
	info, err := LeadWorkspaceForKey(key)
	if err != nil {
		return info, err
	}
	for _, dir := range []string{info.Root, info.TmpDir, info.RunRoot, info.RunTmpDir, info.EvidenceDir, info.NotesDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return info, err
		}
	}
	return info, nil
}

func RecordLeadWorkspace(r AttemptResult, reward float64) error {
	if strings.TrimSpace(r.Lead) == "" {
		return nil
	}
	info, err := EnsureLeadWorkspace(r)
	if err != nil {
		return err
	}
	leadWorkspaceMu.Lock()
	defer leadWorkspaceMu.Unlock()

	now := time.Now().Unix()
	m := readLeadManifest(info)
	if m.Version == 0 {
		m.Version = leadWorkspaceManifestVersion
		m.LeadKey = info.LeadKey
		m.Status = "open"
		m.OpenedUnix = now
	}
	m.Paths = info
	m.Surface = firstNonEmpty(r.Surface, m.Surface)
	m.Strategy = firstNonEmpty(r.Strategy, m.Strategy)
	m.Class = firstNonEmpty(r.Class, m.Class)
	m.Method = firstNonEmpty(r.Method, m.Method)
	m.Location = firstNonEmpty(r.Location, m.Location)
	m.FAR = firstNonEmpty(r.FAR, m.FAR)
	m.UpdatedUnix = now
	m.CurrentRun = info.RunID
	m.AttemptCount++
	if m.OutcomeCounts == nil {
		m.OutcomeCounts = map[string]int{}
	}
	outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
	if outcome == "" {
		outcome = "unknown"
	}
	m.OutcomeCounts[outcome]++
	m.LastOutcome = outcome
	m.LastEvidence = r.Evidence
	m.LastNote = r.Note
	if ev := copyLeadEvidence(info, r.Evidence, r.Note, now); ev.Source != "" {
		m.Evidence = append(m.Evidence, ev)
	}
	m.Recent = append(m.Recent, LeadWorkspaceAttempt{
		Unix: now, Outcome: outcome, Strategy: r.Strategy, Reward: reward,
		Evidence: r.Evidence, Note: r.Note, Converted: r.Converted, Novel: r.Novel, RunID: info.RunID,
	})
	if len(m.Recent) > 30 {
		m.Recent = m.Recent[len(m.Recent)-30:]
	}
	// Stateful crash->primitive dossier: accumulate the shaping already TRIED (deduped, capped)
	// and the next-step hint, so a resuming cycle continues the conversion instead of re-deriving
	// context and re-crashing (the escalation churn-graveyard the memcorrupt review found).
	if r.Strategy != "" || r.Method != "" || r.FAR != "" {
		shap := strings.TrimSpace(firstNonEmpty(r.Strategy, "?") + "/" + firstNonEmpty(r.Method, "?") + " -> " + outcome)
		if r.FAR != "" {
			shap += " far=" + r.FAR
		}
		seen := false
		for _, s := range m.ShapingTried {
			if s == shap {
				seen = true
				break
			}
		}
		if !seen {
			m.ShapingTried = append(m.ShapingTried, shap)
			if len(m.ShapingTried) > 40 {
				m.ShapingTried = m.ShapingTried[len(m.ShapingTried)-40:]
			}
		}
	}
	if n := strings.TrimSpace(r.Note); n != "" && (outcome == "hold" || outcome == "crashed" || outcome == "leaked") {
		m.NextMutation = n
	}
	// Structured no-progress cooldown (feedback-loop-optimizer progress-marker rule, enforced
	// at the dossier lifecycle authority so EVERY downstream consumer -- actionability ranker,
	// yield/bounty selection, hunt-prompt recall -- backs off together). A pre_target_blocked
	// attempt sent no target trigger, so it earns no Gate-0 progress; count those off the typed
	// field and cool the lead once they pass the threshold. Live defect this closes:
	// yield:necp-stats-arena-defunct burned 15 consecutive pre-target holds (each reworded) and
	// a recurring-error alert while its dossier stayed status=open. Reversible: a later attempt
	// that reaches the target resets the counter and re-opens the lead (GATE 0c preserved).
	if attemptStoppedPreTarget(r) {
		m.ConsecutiveNoProgressHolds++
	} else {
		m.ConsecutiveNoProgressHolds = 0
		if strings.EqualFold(strings.TrimSpace(m.Status), leadStatusCooledNoProgress) {
			m.Status = "open"
			m.CoolReason = ""
		}
	}
	if m.ConsecutiveNoProgressHolds >= leadCooledNoProgressThreshold {
		switch strings.ToLower(strings.TrimSpace(m.Status)) {
		case "open", leadStatusCooledNoProgress:
			m.Status = leadStatusCooledNoProgress
			m.CoolReason = fmt.Sprintf("%d consecutive pre-target-blocked holds (TARGET_TRIGGER_SENT=0); re-opens on an attempt that reaches the target", m.ConsecutiveNoProgressHolds)
		}
	}
	if closed, reason := leadAttemptClosesWorkspace(r); closed {
		m.Status = "closed"
		m.CloseReason = reason
		m.ClosedUnix = now
	}
	if err := writeLeadManifest(info, m); err != nil {
		return err
	}
	if m.Status == "closed" {
		return cleanupLeadTemp(info)
	}
	return nil
}

// inheritLeadWorkspaceMethod preserves the typed method already established for
// a lead before coverage inference examines strategy or note text. Without this,
// a method-omitted observation can fabricate a different campaign type (notably
// structure-preserving-fuzz from parser wording) and overwrite the dossier.
func inheritLeadWorkspaceMethod(r AttemptResult) AttemptResult {
	if strings.TrimSpace(r.Lead) == "" || strings.TrimSpace(r.Method) != "" {
		return r
	}
	info, err := LeadWorkspaceForKey(r.Lead)
	if err != nil {
		return r
	}
	leadWorkspaceMu.Lock()
	m := readLeadManifest(info)
	leadWorkspaceMu.Unlock()
	if method := strings.TrimSpace(m.Method); CoverageMethods[method] {
		r.Method = method
	}
	return r
}

// LeadDossierFor returns the persisted per-lead manifest (the crash->primitive dossier: FAR,
// shaping already tried, next mutation, recent attempts) so a resuming cycle continues the
// conversion instead of re-deriving context. ok=false when no manifest exists yet.
func LeadDossierFor(info LeadWorkspaceInfo) (LeadWorkspaceManifest, bool) {
	leadWorkspaceMu.Lock()
	defer leadWorkspaceMu.Unlock()
	m := readLeadManifest(info)
	if m.Version == 0 {
		return LeadWorkspaceManifest{}, false
	}
	return m, true
}

func CloseLeadWorkspace(key, reason string) error {
	for _, lifecycleKey := range leadWorkspaceLifecycleKeys(key) {
		if lifecycleKey != strings.TrimSpace(key) {
			info, err := LeadWorkspaceForKey(lifecycleKey)
			if err != nil {
				return err
			}
			if _, ok := LeadDossierFor(info); !ok {
				continue
			}
		}
		if err := closeLeadWorkspaceOnce(lifecycleKey, reason); err != nil {
			return err
		}
	}
	// Structural twin-closure (hard rule: keyed off structured fields only -- no prose match):
	// when a lead is walled with a hard_wall: close_reason, wall its open, no-FAR, same-class
	// siblings named in the structured related_leads array so the loop does not spend more
	// crash-production cycles re-deriving the same wall across twin leads. Reversible via
	// escalate-reopen; propagated closes carry the distinct hard_wall_propagated: reason.
	if strings.HasPrefix(strings.TrimSpace(reason), "hard_wall:") {
		propagateHardWallTwins(key)
	}
	return nil
}

func ReopenLeadWorkspace(key, reason string) error {
	for _, lifecycleKey := range leadWorkspaceLifecycleKeys(key) {
		if err := reopenLeadWorkspaceOnce(lifecycleKey, reason); err != nil {
			return err
		}
	}
	return nil
}

func reopenLeadWorkspaceOnce(key, reason string) error {
	info, err := LeadWorkspaceForKey(key)
	if err != nil {
		return err
	}
	leadWorkspaceMu.Lock()
	defer leadWorkspaceMu.Unlock()
	now := time.Now().Unix()
	m := readLeadManifest(info)
	if m.Version == 0 || !strings.EqualFold(strings.TrimSpace(m.Status), "closed") {
		return nil
	}
	m.Paths = info
	m.Status = "open"
	m.CloseReason = ""
	m.ClosedUnix = 0
	m.UpdatedUnix = now
	if n := strings.TrimSpace(reason); n != "" {
		m.NextMutation = n
	}
	return writeLeadManifest(info, m)
}

// leadWorkspaceLifecycleKeys returns the exact canonical/yield alias pair used
// by escalation resource-state routing. These are two spellings of one lead,
// so terminal/open lifecycle mutations must never leave their dossiers split.
func leadWorkspaceLifecycleKeys(key string) []string {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}
	if canonical := strings.TrimPrefix(key, "yield:"); canonical != key && canonical != "" {
		return []string{key, canonical}
	}
	return []string{key, "yield:" + key}
}

func closeLeadWorkspaceOnce(key, reason string) error {
	info, err := LeadWorkspaceForKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(info.Root, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(info.NotesDir, 0o755); err != nil {
		return err
	}
	leadWorkspaceMu.Lock()
	defer leadWorkspaceMu.Unlock()
	now := time.Now().Unix()
	m := readLeadManifest(info)
	if m.Version == 0 {
		m.Version = leadWorkspaceManifestVersion
		m.LeadKey = info.LeadKey
		m.OpenedUnix = now
	}
	m.Paths = info
	m.Status = "closed"
	m.CloseReason = strings.TrimSpace(reason)
	m.UpdatedUnix = now
	m.ClosedUnix = now
	if err := writeLeadManifest(info, m); err != nil {
		return err
	}
	return cleanupLeadTemp(info)
}

// WalledTwinClose records a sibling lead closed by structural hard-wall propagation.
type WalledTwinClose struct {
	Twin   string `json:"twin"`
	Origin string `json:"origin"`
	Class  string `json:"class"`
}

// ReconcileWalledTwinsResult is the structured outcome of a backlog twin-closure pass.
type ReconcileWalledTwinsResult struct {
	OriginsScanned int               `json:"origins_scanned"`
	Applied        bool              `json:"applied"`
	Closed         []WalledTwinClose `json:"closed"`
}

// closeQualifyingTwins walls the open, no-FAR, same-class siblings named in origin.RelatedLeads.
// Every gate is a structured field (Status enum, FAR field, Class field, RelatedLeads array) --
// no substring/prose matching. seen (optional) dedups twins across origins in a backlog pass.
func closeQualifyingTwins(origin LeadWorkspaceManifest, apply bool, seen map[string]bool) []WalledTwinClose {
	var closed []WalledTwinClose
	for _, twinKey := range origin.RelatedLeads {
		tk := strings.TrimSpace(twinKey)
		if tk == "" || tk == origin.LeadKey {
			continue
		}
		if seen != nil && seen[tk] {
			continue
		}
		tInfo, err := LeadWorkspaceForKey(tk)
		if err != nil {
			continue
		}
		twin := readLeadManifest(tInfo)
		if twin.Version == 0 || twin.LeadKey == "" { // no such workspace
			continue
		}
		if twin.Status == "closed" { // idempotent
			continue
		}
		if strings.TrimSpace(twin.FAR) != "" { // real memory-safety signal -- never auto-close
			continue
		}
		if twin.Class == "" || twin.Class != origin.Class { // same bug-class only (conservative)
			continue
		}
		if twin.OutcomeCounts["crashed"] > 0 { // live memory-safety signal -- never auto-close
			continue
		}
		// The sibling's hard wall only provably binds a twin that is itself stuck on the same gate:
		// HOLD must be the dominant outcome. A parsed-dominated twin is actively reaching code (the
		// wall does not bind it); protect it and any crash-bearing twin. Structured outcome_counts.
		holds := twin.OutcomeCounts["hold"]
		if !(holds > 0 && holds > twin.OutcomeCounts["parsed"] && holds >= twin.OutcomeCounts["rejected"]) {
			continue
		}
		if seen != nil {
			seen[tk] = true
		}
		closed = append(closed, WalledTwinClose{Twin: tk, Origin: origin.LeadKey, Class: origin.Class})
		if apply {
			reason := fmt.Sprintf("hard_wall_propagated:%s; twin of hard-walled sibling; class=%s; no independent FAR (structural twin-closure)", origin.LeadKey, origin.Class)
			_ = closeLeadWorkspaceOnce(tk, reason)
		}
	}
	return closed
}

// propagateHardWallTwins is the in-close hook: after a hard_wall: close it walls qualifying
// siblings immediately. Uses closeLeadWorkspaceOnce (not the public wrapper) so a propagated
// close never re-triggers propagation.
func propagateHardWallTwins(originKey string) {
	oInfo, err := LeadWorkspaceForKey(originKey)
	if err != nil {
		return
	}
	origin := readLeadManifest(oInfo)
	if origin.LeadKey == "" || origin.Class == "" || len(origin.RelatedLeads) == 0 {
		return
	}
	closeQualifyingTwins(origin, true, nil)
}

// ReconcileWalledTwins scans every closed hard_wall: lead and walls its qualifying open twins.
// Backlog + on-demand counterpart to the in-close hook (which only fires on future closes).
// apply=false is a dry-run preview.
func ReconcileWalledTwins(apply bool) ReconcileWalledTwinsResult {
	res := ReconcileWalledTwinsResult{Applied: apply}
	entries, err := os.ReadDir(leadRoot())
	if err != nil {
		return res
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		oInfo, err := LeadWorkspaceForKey(e.Name())
		if err != nil {
			continue
		}
		origin := readLeadManifest(oInfo)
		if origin.LeadKey == "" || origin.Status != "closed" {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(origin.CloseReason), "hard_wall:") {
			continue
		}
		if origin.Class == "" || len(origin.RelatedLeads) == 0 {
			continue
		}
		res.OriginsScanned++
		res.Closed = append(res.Closed, closeQualifyingTwins(origin, apply, seen)...)
	}
	return res
}

func AddLeadWorkspaceFact(key, text, source string, related []string) error {
	info, err := EnsureLeadWorkspace(AttemptResult{Lead: key})
	if err != nil {
		return err
	}
	text = strings.TrimSpace(text)
	if text == "" && len(related) == 0 {
		return nil
	}
	leadWorkspaceMu.Lock()
	defer leadWorkspaceMu.Unlock()
	now := time.Now().Unix()
	m := readLeadManifest(info)
	if m.Version == 0 {
		m.Version = leadWorkspaceManifestVersion
		m.LeadKey = info.LeadKey
		m.Status = "open"
		m.OpenedUnix = now
	}
	m.Paths = info
	m.UpdatedUnix = now
	m.CurrentRun = info.RunID
	if text != "" {
		m.Facts = append(m.Facts, LeadWorkspaceFact{
			Unix: now, Text: text, Source: strings.TrimSpace(source), RunID: info.RunID,
		})
	}
	m.RelatedLeads = mergeLeadList(m.RelatedLeads, related)
	return writeLeadManifest(info, m)
}

func SearchLeadWorkspaces(query string, limit int) []LeadWorkspaceSearchResult {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return nil
	}
	if limit <= 0 {
		limit = 20
	}
	tokens := strings.Fields(query)
	entries, err := os.ReadDir(leadRoot())
	if err != nil {
		return nil
	}
	var out []LeadWorkspaceSearchResult
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		info, err := LeadWorkspaceForKey(e.Name())
		if err != nil {
			continue
		}
		m := readLeadManifest(info)
		if m.LeadKey == "" {
			continue
		}
		res, ok := matchLeadManifest(m, tokens)
		if ok {
			out = append(out, res)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Updated > out[j].Updated
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func readLeadManifest(info LeadWorkspaceInfo) LeadWorkspaceManifest {
	var m LeadWorkspaceManifest
	b, err := os.ReadFile(info.ManifestPath)
	if err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func matchLeadManifest(m LeadWorkspaceManifest, tokens []string) (LeadWorkspaceSearchResult, bool) {
	hayParts := []string{m.LeadKey, m.Surface, m.Strategy, m.Class, m.Method, m.Location, m.LastNote, m.LastEvidence}
	for _, r := range m.RelatedLeads {
		hayParts = append(hayParts, r)
	}
	for _, f := range m.Facts {
		hayParts = append(hayParts, f.Text, f.Source)
	}
	for _, e := range m.Evidence {
		hayParts = append(hayParts, e.Source, e.Path, e.Note)
	}
	for _, r := range m.Recent {
		hayParts = append(hayParts, r.Note, r.Evidence, r.Strategy, r.Outcome)
	}
	hay := strings.ToLower(strings.Join(hayParts, "\n"))
	score := 0.0
	for _, tok := range tokens {
		if !strings.Contains(hay, tok) {
			return LeadWorkspaceSearchResult{}, false
		}
		score += 1
	}
	res := LeadWorkspaceSearchResult{
		LeadKey: m.LeadKey, Root: m.Paths.Root, Status: m.Status, Surface: m.Surface,
		Strategy: m.Strategy, Evidence: m.LastEvidence, Note: m.LastNote,
		Score: score, Updated: m.UpdatedUnix,
	}
	if len(m.Facts) > 0 {
		res.Fact = m.Facts[len(m.Facts)-1].Text
	}
	return res, true
}

func mergeLeadList(existing, add []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(existing, add...) {
		k := safeName(strings.TrimSpace(s))
		if k == "" || k == "unknown" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func writeLeadManifest(info LeadWorkspaceInfo, m LeadWorkspaceManifest) error {
	if err := os.MkdirAll(info.Root, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	return atomicWriteFile(info.ManifestPath, b, 0o644)
}

func copyLeadEvidence(info LeadWorkspaceInfo, evidence, note string, now int64) LeadWorkspaceEvidence {
	src := strings.TrimSpace(evidence)
	if src == "" {
		return LeadWorkspaceEvidence{}
	}
	st, err := os.Stat(src)
	if err != nil || st.IsDir() || st.Size() > leadWorkspaceEvidenceCopyLimit {
		return LeadWorkspaceEvidence{Unix: now, Source: src, Note: note}
	}
	absSrc, _ := filepath.Abs(src)
	absEvidence, _ := filepath.Abs(info.EvidenceDir)
	if strings.HasPrefix(absSrc, absEvidence+string(os.PathSeparator)) {
		return LeadWorkspaceEvidence{Unix: now, Source: src, Path: src, Note: note}
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o755); err != nil {
		return LeadWorkspaceEvidence{Unix: now, Source: src, Note: note}
	}
	dst := filepath.Join(info.EvidenceDir, fmt.Sprintf("%d-%s", time.Now().UnixNano(), filepath.Base(src)))
	if err := copyFile(dst, src); err != nil {
		return LeadWorkspaceEvidence{Unix: now, Source: src, Note: note}
	}
	return LeadWorkspaceEvidence{Unix: now, Source: src, Path: dst, Note: note}
}

func copyFile(dst, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func cleanupLeadTemp(info LeadWorkspaceInfo) error {
	var firstErr error
	for _, dir := range []string{info.TmpDir} {
		if err := os.RemoveAll(dir); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	runsDir := filepath.Join(info.Root, "runs")
	entries, err := os.ReadDir(runsDir)
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if err := os.RemoveAll(filepath.Join(runsDir, e.Name(), "tmp")); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func leadAttemptClosesWorkspace(r AttemptResult) (bool, string) {
	note := strings.ToLower(strings.TrimSpace(r.Note))
	outcome := strings.ToLower(strings.TrimSpace(r.Outcome))
	// TYPED opt-in only. The dossier is the CANONICAL lifecycle authority (escalationLifecycleEligible
	// retires an open escalation row once it reads closed, and package-lint refuses a package whose
	// lead is closed/walled), so deriving this close from `hard_wall:` prose in a free-text note was
	// the more damaging half of the 2026-09-02 defect: an observation describing a walled CEILING ARM
	// closed the whole converted lead. isRealHardWall still VALIDATES the five wall fields; WallLead
	// decides whether this observation is asserting a lead wall at all.
	if r.WallLead && isRealHardWall(r.Note) {
		return true, strings.TrimSpace(r.Note)
	}
	if r.Walled && (outcome == "rejected" || outcome == "parsed") {
		return true, strings.TrimSpace(r.Note)
	}
	if outcome == "rejected" && (strings.Contains(note, "policy-dead") ||
		strings.Contains(note, "already-submitted") ||
		strings.Contains(note, "duplicate") ||
		strings.Contains(note, "dead lead")) {
		return true, strings.TrimSpace(r.Note)
	}
	// Proven duplicate close: a confirmed runtime WIN (leaked/crashed/flagged) whose surface/strategy
	// matches a SCOPED already-submitted or suppressed ledger row is the same bug already sent to Apple.
	// The reward gate in learning.go banks such an artifact 0 and de-ranks the bandit arm, but it left
	// r.Outcome as the win and this predicate only recognized the rejected-outcome duplicate form, so the
	// dossier stayed status=open. An open proven-duplicate lead kept being re-selected every cycle --
	// re-running verify-vm and re-emitting recurring transient-infra holds (xpc_privileged_sink-
	// keyboardservices_textreplacement-xpc_spoof was the live offender: last_outcome=leaked, status=open,
	// 4x of the top recurring-error signature). Closing it here lets the already-landed status=closed
	// suppressors (yield-plan / research-intel / bounty-rank) stop re-scheduling it. Keyed off the
	// STRUCTURED ledger match, never prose, and gated on m.Scoped so a structurally distinct NEW primitive
	// sitting behind a blanket single-token needle is NOT closed (the CoreSymbolication blanket-token trap).
	if outcome == "leaked" || outcome == "crashed" || outcome == "flagged" {
		if m, ok := SubmittedSurfaceMatch(r); ok && m.Scoped {
			return true, "duplicate-submitted: " + m.String()
		}
		if m, ok := SuppressedLeadMatch(r); ok && m.Scoped {
			return true, "duplicate-submitted: " + m.String()
		}
	}
	return false, ""
}

func firstNonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
