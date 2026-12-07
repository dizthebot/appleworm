package leadindex

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Index is the persisted lead summary consumed by the Slack bot and web UI.
type Index struct {
	UpdatedAt        string    `json:"updated_at"`
	LeadCount        int       `json:"lead_count"`
	ReactivatedCount int       `json:"reactivated_count"`
	Leads            []Entry   `json:"leads"`
	Clusters         []Cluster `json:"clusters"`
}

// Entry is a single indexed lead.
type Entry struct {
	ID              string   `json:"id"`
	Path            string   `json:"path"`
	Title           string   `json:"title"`
	Status          string   `json:"status"`
	PriorityScore   int      `json:"priority_score"`
	PriorityTier    string   `json:"priority_tier"`
	PriorityReasons []string `json:"priority_reasons"`
	ModifiedAt      string   `json:"modified_at"`
	Tags            []string `json:"tags"`
	Targets         []string `json:"targets"`
}

// Cluster groups related leads into a concise dashboard summary.
type Cluster struct {
	ID               string   `json:"id"`
	Topic            string   `json:"topic"`
	PayoutTier       string   `json:"payout_tier"`
	Status           string   `json:"status"`
	PriorityScore    int      `json:"priority_score"`
	LeadCount        int      `json:"lead_count"`
	BlockedCount     int      `json:"blocked_count"`
	UserBlockedCount int      `json:"user_blocked_count"`
	LeadTitles       []string `json:"lead_titles"`
	Tags             []string `json:"tags"`
	Targets          []string `json:"targets"`
	Reasons          []string `json:"reasons"`
}

type findingStore struct {
	FindingCount int             `json:"finding_count"`
	Results      []findingResult `json:"results"`
}

type findingResult struct {
	CellID    string         `json:"cell_id"`
	Provider  string         `json:"provider"`
	Model     string         `json:"model"`
	Status    string         `json:"status"`
	StartTime time.Time      `json:"start_time"`
	EndTime   time.Time      `json:"end_time"`
	Findings  []findingEntry `json:"findings"`
}

type findingEntry struct {
	ID                    string    `json:"id"`
	CellID                string    `json:"cell_id"`
	Timestamp             time.Time `json:"timestamp"`
	Type                  string    `json:"type"`
	Severity              string    `json:"severity"`
	Description           string    `json:"description"`
	Evidence              string    `json:"evidence"`
	IsPromising           bool      `json:"is_promising"`
	Tags                  []string  `json:"tags"`
	VerificationStatus    string    `json:"verification_status"`
	SIPVerificationStatus string    `json:"sip_verification_status"`
	AppleSubmissionReady  bool      `json:"apple_submission_ready"`
	PayoutTier            string    `json:"payout_tier"`
	PayoutEstimate        string    `json:"apple_payout_estimate"`
	Blockers              []string  `json:"blockers"`
	NextSteps             []string  `json:"next_steps"`
}

var (
	blockedLeadPattern = regexp.MustCompile(`(?i)\b(blocked|defer|deferred|hold|nogo|no-go|waiting|manual|review|needs)\b`)
	userLeadPattern    = regexp.MustCompile(`(?i)\b(user|manual|review|approve|approval|hardware|dfu|tadfu|cynthion|iphone|device|display|portal|passkey)\b`)
)

// Refresh rebuilds the lead index from every persisted findings.json file and
// atomically writes the result to outputDir/state/lead_index.json.
func Refresh(outputDir string) (Index, error) {
	idx, err := Build(outputDir)
	if err != nil {
		return idx, err
	}
	if err := writeIndex(outputDir, idx); err != nil {
		return Index{}, err
	}
	return idx, nil
}

// Build constructs the current index without writing it.
func Build(outputDir string) (Index, error) {
	idx := Index{
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if strings.TrimSpace(outputDir) == "" {
		return idx, fmt.Errorf("output_dir is required")
	}

	byFingerprint := map[string]Entry{}
	for _, lead := range buildLedgerLeads(outputDir) {
		key := leadFingerprint(lead)
		if existing, ok := byFingerprint[key]; !ok || lead.PriorityScore > existing.PriorityScore ||
			(lead.PriorityScore == existing.PriorityScore && parseAnyTime(lead.ModifiedAt).After(parseAnyTime(existing.ModifiedAt))) {
			byFingerprint[key] = lead
		}
	}

	files, _ := filepath.Glob(filepath.Join(outputDir, "*", "findings.json"))
	sort.Strings(files)
	for _, path := range files {
		store, err := readStore(path)
		if err != nil {
			continue
		}
		sessionID := filepath.Base(filepath.Dir(path))
		for _, result := range store.Results {
			for i, finding := range result.Findings {
				if !isLeadCandidate(finding) {
					continue
				}
				lead := buildLead(outputDir, sessionID, result, finding, i)
				key := leadFingerprint(lead)
				if existing, ok := byFingerprint[key]; !ok || lead.PriorityScore > existing.PriorityScore ||
					(lead.PriorityScore == existing.PriorityScore && parseAnyTime(lead.ModifiedAt).After(parseAnyTime(existing.ModifiedAt))) {
					byFingerprint[key] = lead
				}
			}
		}
	}

	idx.Leads = make([]Entry, 0, len(byFingerprint))
	for _, lead := range byFingerprint {
		idx.Leads = append(idx.Leads, lead)
	}
	sort.SliceStable(idx.Leads, func(i, j int) bool {
		if idx.Leads[i].PriorityScore != idx.Leads[j].PriorityScore {
			return idx.Leads[i].PriorityScore > idx.Leads[j].PriorityScore
		}
		return parseAnyTime(idx.Leads[i].ModifiedAt).After(parseAnyTime(idx.Leads[j].ModifiedAt))
	})

	idx.LeadCount = len(idx.Leads)
	idx.Clusters = buildClusters(idx.Leads)
	return idx, nil
}

func buildLedgerLeads(outputDir string) []Entry {
	entries, _ := readLedgerFindings(outputDir)
	leads := make([]Entry, 0, len(entries))
	for i, finding := range entries {
		lead, ok := buildLedgerLead(outputDir, finding, i)
		if !ok {
			continue
		}
		leads = append(leads, lead)
	}
	return leads
}

func readLedgerFindings(outputDir string) ([]learning.Finding, error) {
	path := ledgerFindingsPath(outputDir)
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []learning.Finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var finding learning.Finding
		if err := json.Unmarshal([]byte(line), &finding); err != nil {
			continue
		}
		out = append(out, finding)
	}
	return out, sc.Err()
}

func ledgerFindingsPath(outputDir string) string {
	candidates := []string{
		filepath.Join(outputDir, "findings.jsonl"),
		filepath.Join(outputDir, "learning", "findings.jsonl"),
		filepath.Join(filepath.Dir(outputDir), "learning", "findings.jsonl"),
		filepath.Join(outputDir, "data", "learning", "findings.jsonl"),
		filepath.Join(filepath.Dir(outputDir), "data", "learning", "findings.jsonl"),
	}
	for _, path := range candidates {
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

func buildLedgerLead(outputDir string, finding learning.Finding, findingIndex int) (Entry, bool) {
	title := ledgerTitle(finding)
	evidence := ledgerEvidence(finding)
	if strings.TrimSpace(title) == "" {
		title = strings.TrimSpace(finding.Kind)
	}
	if strings.TrimSpace(title) == "" {
		title = "confirmed finding"
	}
	if strings.TrimSpace(evidence) == "" {
		evidence = title
	}
	severity := ledgerSeverity(finding)
	tags := ledgerTags(finding)
	artifactPath := syntheticLedgerPath(outputDir, finding, findingIndex, title, tags)
	ts := time.Unix(finding.Unix, 0).UTC()
	if finding.Unix <= 0 {
		ts = time.Now().UTC()
	}
	synthetic := findingEntry{
		ID:                    nonEmpty(strings.TrimSpace(finding.Sig), leadID(outputDir, "ledger", finding.Surface, findingEntry{Description: title, Evidence: evidence, Type: finding.Kind, Severity: severity}, findingIndex, title, artifactPath)),
		CellID:                "learning-ledger",
		Timestamp:             ts,
		Type:                  nonEmpty(strings.TrimSpace(finding.Kind), "signal"),
		Severity:              severity,
		Description:           title,
		Evidence:              evidence,
		IsPromising:           true,
		Tags:                  tags,
		VerificationStatus:    "verified",
		SIPVerificationStatus: "verified",
		AppleSubmissionReady:  strings.EqualFold(strings.TrimSpace(finding.Kind), "flag"),
	}
	result := findingResult{
		CellID:    "learning-ledger",
		Provider:  "learning",
		Model:     "ledger",
		Status:    "confirmed",
		StartTime: ts,
		EndTime:   ts,
	}
	lead := buildLead(outputDir, "ledger", result, synthetic, findingIndex)
	if strings.TrimSpace(lead.Title) == "" {
		lead.Title = title
	}
	if lead.Status == "" {
		lead.Status = "verified"
	}
	if finding.Sig != "" {
		lead.ID = "lead-" + hashShort(finding.Sig)
	}
	lead.PriorityReasons = compactStrings(append([]string{
		"confirmed finding ledger",
		fmt.Sprintf("kind %s", nonEmpty(strings.TrimSpace(finding.Kind), "signal")),
		fmt.Sprintf("reward %.0f", finding.Reward),
	}, lead.PriorityReasons...))
	return lead, isLeadCandidate(synthetic)
}

func syntheticLedgerPath(outputDir string, finding learning.Finding, findingIndex int, title string, tags []string) string {
	slug := slugify(strings.Join([]string{
		title,
		finding.Kind,
		finding.Surface,
		finding.Strategy,
		strings.Join(tags, " "),
		finding.Sig,
		fmt.Sprintf("%d", findingIndex+1),
	}, " "))
	if slug == "" {
		slug = fmt.Sprintf("finding-%d", findingIndex+1)
	}
	return filepath.Join(outputDir, "hunts", slug+".md")
}

func ledgerTitle(finding learning.Finding) string {
	note := strings.TrimSpace(finding.Note)
	if note == "" {
		return strings.TrimSpace(strings.Join(compactStrings([]string{finding.Kind, finding.Surface, finding.Strategy}), " · "))
	}
	if m := regexp.MustCompile(`(?i)FLAG_CAPTURED=([A-Za-z0-9._:-]+)`).FindStringSubmatch(note); len(m) == 2 {
		return "FLAG_CAPTURED: " + m[1]
	}
	return trimText(note, 140)
}

func ledgerEvidence(finding learning.Finding) string {
	note := strings.TrimSpace(finding.Note)
	if note != "" {
		return note
	}
	return strings.Join(compactStrings([]string{finding.Surface, finding.Strategy, finding.Sig}), " · ")
}

func ledgerSeverity(finding learning.Finding) string {
	switch {
	case strings.EqualFold(strings.TrimSpace(finding.Kind), "flag"):
		return "high"
	case strings.EqualFold(strings.TrimSpace(finding.Kind), "crash"):
		return "high"
	case finding.Reward >= 5:
		return "medium"
	case finding.Reward > 0:
		return "low"
	default:
		return "low"
	}
}

func ledgerTags(finding learning.Finding) []string {
	tags := []string{}
	tags = appendUnique(tags, finding.Kind, finding.Surface, finding.Strategy)
	hay := strings.ToLower(strings.Join([]string{finding.Note, finding.Surface, finding.Strategy, finding.Kind}, " "))
	for _, term := range []string{"tcc", "sandbox", "xpc", "kernel", "iokit", "usb", "dfu", "cve", "variant", "commpage", "sip", "flag", "crash", "leak", "user"} {
		if strings.Contains(hay, term) {
			tags = appendUnique(tags, term)
		}
	}
	return compactStrings(tags)
}

func trimText(value string, limit int) string {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\n", " "))
	if limit <= 0 || len(value) <= limit {
		return value
	}
	if limit <= 1 {
		return value[:limit]
	}
	if limit <= 3 {
		return strings.TrimSpace(value[:limit])
	}
	return strings.TrimSpace(value[:limit-3]) + "..."
}

func hashShort(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:6])
}

func writeIndex(outputDir string, idx Index) error {
	stateDir := filepath.Join(outputDir, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(stateDir, "lead_index.json.tmp")
	final := filepath.Join(stateDir, "lead_index.json")
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, final)
}

func readStore(path string) (findingStore, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return findingStore{}, err
	}
	var store findingStore
	if err := json.Unmarshal(data, &store); err != nil {
		return findingStore{}, err
	}
	return store, nil
}

func isLeadCandidate(f findingEntry) bool {
	if strings.TrimSpace(f.Description) == "" || strings.TrimSpace(f.Evidence) == "" {
		return false
	}
	if strings.Contains(strings.ToLower(f.Description), " is absent ") {
		return false
	}
	if !f.IsPromising && severityRank(f.Severity) < severityRank("medium") {
		return false
	}
	return severityRank(f.Severity) >= severityRank("low")
}

func buildLead(outputDir, sessionID string, result findingResult, finding findingEntry, findingIndex int) Entry {
	title := strings.TrimSpace(finding.Description)
	if title == "" {
		title = strings.TrimSpace(finding.Type)
	}
	if title == "" {
		title = "lead"
	}

	evidencePath := firstEvidencePath(finding.Evidence)
	artifactPath := syntheticLeadPath(outputDir, sessionID, result.CellID, finding, findingIndex)

	modified := finding.Timestamp
	if modified.IsZero() {
		modified = result.EndTime
	}
	if modified.IsZero() {
		modified = result.StartTime
	}
	if modified.IsZero() {
		modified = time.Now().UTC()
	}

	status := leadStatus(finding)
	tags := mergeTags(append([]string{}, finding.Tags...)...)
	tags = mergeTags(append(tags, finding.Type, finding.Severity, finding.VerificationStatus, finding.SIPVerificationStatus)...)
	targets := compactStrings([]string{evidencePath, artifactPath})
	score, reasons := scoreLead(finding, artifactPath, evidencePath, tags)

	return Entry{
		ID:              leadID(outputDir, sessionID, result.CellID, finding, findingIndex, title, artifactPath),
		Path:            artifactPath,
		Title:           title,
		Status:          status,
		PriorityScore:   score,
		PriorityTier:    scoreTier(score),
		PriorityReasons: reasons,
		ModifiedAt:      modified.UTC().Format(time.RFC3339),
		Tags:            tags,
		Targets:         targets,
	}
}

func leadID(outputDir, sessionID, cellID string, finding findingEntry, findingIndex int, title, artifactPath string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		outputDir,
		sessionID,
		cellID,
		finding.ID,
		title,
		artifactPath,
		strings.ToLower(finding.Description),
		strings.ToLower(finding.Type),
	}, "|")))
	return "lead-" + hex.EncodeToString(sum[:6])
}

func leadFingerprint(lead Entry) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		strings.ToLower(strings.TrimSpace(lead.Title)),
		strings.ToLower(strings.TrimSpace(lead.Path)),
		strings.ToLower(strings.Join(lead.Tags, ",")),
		strings.ToLower(strings.Join(lead.Targets, ",")),
	}, "|")))
	return hex.EncodeToString(sum[:])
}

func syntheticLeadPath(outputDir, sessionID, cellID string, finding findingEntry, findingIndex int) string {
	slug := slugify(strings.Join([]string{
		finding.Description,
		finding.Type,
		strings.Join(finding.Tags, " "),
		cellID,
		fmt.Sprintf("%d", findingIndex+1),
	}, " "))
	if slug == "" {
		slug = fmt.Sprintf("%s-%d", nonEmpty(sessionID, "session"), findingIndex+1)
	}
	return filepath.Join(outputDir, "hunts", slug+".md")
}

func buildClusters(leads []Entry) []Cluster {
	if len(leads) == 0 {
		return nil
	}
	type builder struct {
		Cluster
		verifiedCount int
		leadIDs       map[string]bool
	}
	byTopic := map[string]*builder{}
	for _, lead := range leads {
		topic, payoutTier, reason := clusterTopic(lead)
		key := strings.ToLower(topic)
		b := byTopic[key]
		if b == nil {
			b = &builder{
				Cluster: Cluster{
					ID:         slugify(topic),
					Topic:      topic,
					PayoutTier: payoutTier,
					Status:     "open",
				},
				leadIDs: map[string]bool{},
			}
			byTopic[key] = b
		}
		b.LeadCount++
		if lead.PriorityScore > b.PriorityScore {
			b.PriorityScore = lead.PriorityScore
		}
		if isBlockedLead(lead) {
			b.BlockedCount++
		}
		if requiresUserInteraction(lead) {
			b.UserBlockedCount++
		}
		if lead.Status == "verified" {
			b.verifiedCount++
		}
		if lead.PriorityTier != "" && (b.PayoutTier == "" || payoutTierRank(lead.PriorityTier) > payoutTierRank(b.PayoutTier)) {
			b.PayoutTier = lead.PriorityTier
		}
		if len(b.LeadTitles) < 3 {
			b.LeadTitles = append(b.LeadTitles, lead.Title)
		}
		b.Tags = appendUnique(b.Tags, lead.Tags...)
		b.Targets = appendUnique(b.Targets, lead.Targets...)
		b.Reasons = appendUnique(b.Reasons, reason)
		b.Reasons = appendUnique(b.Reasons, lead.PriorityReasons...)
	}
	clusters := make([]Cluster, 0, len(byTopic))
	for _, b := range byTopic {
		switch {
		case b.verifiedCount > 0:
			b.Status = "active"
		case b.BlockedCount > 0 && b.BlockedCount == b.LeadCount:
			b.Status = "blocked"
		default:
			b.Status = "open"
		}
		b.Reasons = compactStrings(b.Reasons)
		b.Tags = compactStrings(b.Tags)
		b.Targets = compactStrings(b.Targets)
		clusters = append(clusters, b.Cluster)
	}
	sort.SliceStable(clusters, func(i, j int) bool {
		if clusters[i].PriorityScore != clusters[j].PriorityScore {
			return clusters[i].PriorityScore > clusters[j].PriorityScore
		}
		return clusters[i].LeadCount > clusters[j].LeadCount
	})
	return clusters
}

func clusterStatus(leads []Entry) string {
	if len(leads) == 0 {
		return "unknown"
	}
	blocked := 0
	verified := 0
	for _, lead := range leads {
		if isBlockedLead(lead) {
			blocked++
		}
		if lead.Status == "verified" {
			verified++
		}
	}
	switch {
	case verified > 0:
		return "active"
	case blocked == len(leads):
		return "blocked"
	default:
		return "open"
	}
}

func isBlockedLead(lead Entry) bool {
	status := strings.ToLower(lead.Status)
	if strings.Contains(status, "blocked") || strings.Contains(status, "defer") || strings.Contains(status, "hold") || strings.Contains(status, "manual") || strings.Contains(status, "waiting") {
		return true
	}
	return blockedLeadPattern.MatchString(lead.Title + " " + lead.Path + " " + strings.Join(lead.Tags, " "))
}

func requiresUserInteraction(lead Entry) bool {
	return userLeadPattern.MatchString(lead.Title + " " + lead.Path + " " + strings.Join(lead.Tags, " ") + " " + strings.Join(lead.Targets, " "))
}

func clusterTopic(lead Entry) (string, string, string) {
	hay := strings.ToLower(strings.Join([]string{
		lead.Title,
		lead.Path,
		strings.Join(lead.Tags, " "),
		strings.Join(lead.Targets, " "),
	}, " "))

	switch {
	case containsAny(hay, []string{"dockchannel", "usb", "dfu", "cynthion", "hardware"}):
		return "Hardware / USB", "high", "hardware-gated surface"
	case containsAny(hay, []string{"tcc", "sandbox"}):
		return "TCC / Sandbox boundary", "high", "permission boundary lead"
	case containsAny(hay, []string{"xpc", "mach", "service"}):
		return "XPC / service boundary", "high", "ipc/service boundary lead"
	case containsAny(hay, []string{"kernel", "iokit", "panic"}):
		return "Kernel / IOKit", "critical", "kernel or iokit surface"
	case containsAny(hay, []string{"webkit", "quicklook", "mdimporter", "imageio", "modelio"}):
		return "Parser / App surface", "medium", "parser or app surface lead"
	case containsAny(hay, []string{"variant", "cve"}):
		return "CVE variant analysis", "medium", "variant analysis lead"
	default:
		return "General lead", "medium", "general actionable lead"
	}
}

func leadStatus(f findingEntry) string {
	status := strings.ToLower(strings.TrimSpace(f.VerificationStatus))
	switch {
	case f.AppleSubmissionReady:
		return "verified"
	case strings.Contains(status, "verified"):
		return "verified"
	case strings.Contains(status, "blocked"):
		return "blocked"
	case len(f.Blockers) > 0:
		return "blocked"
	case strings.Contains(strings.ToLower(f.SIPVerificationStatus), "blocked"):
		return "blocked"
	default:
		return "open"
	}
}

func scoreLead(f findingEntry, artifactPath, evidencePath string, tags []string) (int, []string) {
	score := severityRank(f.Severity) * 20
	reasons := []string{fmt.Sprintf("severity %s", nonEmpty(strings.ToLower(strings.TrimSpace(f.Severity)), "unknown"))}
	if f.IsPromising {
		score += 20
		reasons = append(reasons, "promising signal")
	}
	if f.AppleSubmissionReady {
		score += 40
		reasons = append(reasons, "submission ready")
	}
	if strings.Contains(strings.ToLower(f.VerificationStatus), "verified") {
		score += 30
		reasons = append(reasons, "verified")
	}
	if strings.Contains(strings.ToLower(f.SIPVerificationStatus), "verified") {
		score += 15
		reasons = append(reasons, "sip verified")
	}
	if evidencePath != "" {
		score += 8
		reasons = append(reasons, "evidence path parsed")
	}
	hay := strings.ToLower(strings.Join([]string{
		f.Description,
		f.Type,
		strings.Join(tags, " "),
		artifactPath,
	}, " "))
	for _, term := range []string{"kernel", "iokit", "sip", "system integrity", "tcc", "sandbox", "xpc", "tadfu", "dfu", "dockchannel", "usb", "webkit", "quicklook", "mdimporter", "variant", "poc", "chain"} {
		if strings.Contains(hay, term) {
			score += 8
			reasons = appendIfMissing(reasons, term)
		}
	}
	if strings.HasSuffix(strings.ToLower(artifactPath), ".md") {
		score += 6
		reasons = append(reasons, "markdown lead artifact")
	}
	return score, compactStrings(reasons)
}

func scoreTier(score int) string {
	switch {
	case score >= 140:
		return "critical"
	case score >= 110:
		return "high"
	case score >= 80:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "unknown"
	}
}

func payoutTierRank(tier string) int {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func mergeTags(parts ...string) []string {
	out := []string{}
	for _, part := range parts {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" {
			continue
		}
		if strings.Contains(part, "_") {
			for _, token := range strings.Split(part, "_") {
				out = appendUnique(out, token)
			}
		} else {
			out = appendUnique(out, part)
		}
	}
	return compactStrings(out)
}

func appendUnique(dst []string, values ...string) []string {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		seen := false
		for _, existing := range dst {
			if strings.EqualFold(existing, value) {
				seen = true
				break
			}
		}
		if !seen {
			dst = append(dst, value)
		}
	}
	return dst
}

func appendIfMissing(values []string, value string) []string {
	for _, existing := range values {
		if strings.EqualFold(existing, value) {
			return values
		}
	}
	return append(values, value)
}

func compactStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if !containsStringFold(out, value) {
			out = append(out, value)
		}
	}
	return out
}

func containsStringFold(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}

func containsAny(hay string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(hay, needle) {
			return true
		}
	}
	return false
}

func firstEvidencePath(evidence string) string {
	for _, line := range strings.Split(evidence, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PATH:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "PATH:"))
		}
	}
	return ""
}

func parseAnyTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, time.DateTime, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t
		}
	}
	return time.Time{}
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func nonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func slugify(value string) string {
	value = strings.ToLower(value)
	var b strings.Builder
	lastDash := false
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return ""
	}
	return slug
}
