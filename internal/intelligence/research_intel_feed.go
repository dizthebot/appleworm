package intelligence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const DefaultAppleResearchFeedsPath = "data/intel/apple_research_feeds.json"
const DefaultAppleCVEResearchSourceID = "apple-cve-matrix"
const DefaultAppleCVEResearchSourceURL = "data/intel/cve.db#apple_cve_matrix"

// ResearchIntelFeedConfig describes external sources APPLEWORM can poll for new
// research ideas (RSS/Atom feeds or single HTML pages/writeups).
type ResearchIntelFeedConfig struct {
	Version   string                    `json:"version"`
	UpdatedAt string                    `json:"updated_at"`
	Sources   []ResearchIntelFeedSource `json:"sources"`
}

// ResearchIntelFeedSource is one external source.
type ResearchIntelFeedSource struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	URL           string   `json:"url"`
	Type          string   `json:"type"` // "rss", "atom", "page", "github", or "github-search"
	ManifestType  string   `json:"manifest_type,omitempty"`
	Trust         string   `json:"trust"` // "high", "medium", "low"
	Refresh       string   `json:"refresh,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	CueTags       []string `json:"cue_tags,omitempty"`
	ItemMatchAny  []string `json:"item_match_any,omitempty"`
	ItemMatchAll  []string `json:"item_match_all,omitempty"`
	ItemRejectAny []string `json:"item_reject_any,omitempty"`
	MinScore      float64  `json:"min_score,omitempty"`
	Notes         string   `json:"notes,omitempty"`
}

// ResearchIntelFeedItem is a normalized item from any supported source.
type ResearchIntelFeedItem struct {
	Title      string   `json:"title"`
	Link       string   `json:"link"`
	Summary    string   `json:"summary"`
	Published  string   `json:"published,omitempty"`
	Categories []string `json:"categories,omitempty"`
}

// ResearchIntelFeedIngestResult is the output of a feed ingestion run.
type ResearchIntelFeedIngestResult struct {
	SourcesFetched int                   `json:"sources_fetched"`
	ItemsSeen      int                   `json:"items_seen"`
	RowsSeen       int                   `json:"rows_seen,omitempty"`
	Unclassified   int                   `json:"unclassified,omitempty"`
	Sources        []ResearchIntelSource `json:"sources,omitempty"`
	NewCues        []ResearchIntelCue    `json:"new_cues"`
	// Merge churn, reported separately from the emitted set. A generator over a PERMANENT
	// corpus can rewrite every cue it owns while adding none -- an apple-cves reprojection
	// that only refreshes existing cues' statuses is the normal, healthy case. `new_cues`
	// alone cannot show that: a full status resync and a pass that did nothing both look
	// like an empty diff, which is how the manifest silently stopped reprojecting for hours
	// on 2026-10-27 while cve.db kept advancing (179 cues stuck at the old generator status
	// `new` after their rows moved to `diffed`). These are the typed counters a scheduled
	// lane (and its no-change observation) must read instead of inferring from new_cues.
	CuesAdded   int `json:"cues_added"`
	CuesUpdated int `json:"cues_updated"`
	CuesRetired int `json:"cues_retired"`
	// RetiredCueIDs names cues whose backing row was examined this pass and no longer
	// qualifies. Merge drops them only while they are at an untouched generator status.
	RetiredCueIDs []string                   `json:"retired_cue_ids,omitempty"`
	Ledger        ResearchIntelRefreshLedger `json:"ledger"`
	Errors        []string                   `json:"errors,omitempty"`
}

// LoadResearchIntelFeedConfig loads the feed source list.
func LoadResearchIntelFeedConfig(path string) (*ResearchIntelFeedConfig, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultAppleResearchFeedsPath
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg ResearchIntelFeedConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse research feeds %s: %w", path, err)
	}
	return &cfg, nil
}

// SaveResearchIntelFeedConfig writes the feed source list.
func SaveResearchIntelFeedConfig(path string, cfg *ResearchIntelFeedConfig) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultAppleResearchFeedsPath
	}
	if cfg == nil {
		cfg = &ResearchIntelFeedConfig{}
	}
	cfg.Version = "1"
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteResearchIntelFile(path, append(raw, '\n'), 0o640)
}

// ResearchIntelFeedIngester fetches configured sources and turns items into cues.
type ResearchIntelFeedIngester struct {
	Client          *http.Client
	MaxSummaryLen   int
	MinScore        float64
	ExistingCueURLs map[string]bool
}

// NewResearchIntelFeedIngester creates an ingester with defaults.
func NewResearchIntelFeedIngester() *ResearchIntelFeedIngester {
	return &ResearchIntelFeedIngester{
		Client:          &http.Client{Timeout: 30 * time.Second},
		MaxSummaryLen:   2000,
		MinScore:        20,
		ExistingCueURLs: map[string]bool{},
	}
}

// Ingest fetches every configured source and returns candidate cues.
func (fi *ResearchIntelFeedIngester) Ingest(ctx context.Context, cfg *ResearchIntelFeedConfig) (*ResearchIntelFeedIngestResult, error) {
	result := &ResearchIntelFeedIngestResult{
		Ledger: ResearchIntelRefreshLedger{
			Version:   "1",
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
			Entries:   []ResearchIntelRefreshRow{},
		},
		NewCues: []ResearchIntelCue{},
	}
	if cfg == nil {
		return result, nil
	}
	for _, source := range cfg.Sources {
		items, err := fi.fetchSource(ctx, source)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("source %q: %v", source.ID, err))
			continue
		}
		result.SourcesFetched++
		result.ItemsSeen += len(items)
		row := ResearchIntelRefreshRow{
			SourceID:      source.ID,
			URL:           source.URL,
			LastFetched:   time.Now().UTC().Format(time.RFC3339),
			Trust:         strings.ToLower(strings.TrimSpace(source.Trust)),
			HumanApproved: false,
		}
		for _, item := range items {
			// official-advisory-index pages are consumed by the apple-cves
			// pipeline as typed rows; the ledger row stays, no cue is emitted.
			if isAdvisoryIndexSource(source) {
				break
			}
			link := strings.TrimSpace(item.Link)
			if link == "" {
				continue
			}
			if fi.ExistingCueURLs[link] {
				continue
			}
			if !feedItemMatchesSourcePolicy(item, source) {
				continue
			}
			cue := fi.itemToCue(item, source)
			if ScoreResearchIntelFeedCue(cue) < fi.minScoreForSource(source) {
				continue
			}
			result.NewCues = append(result.NewCues, cue)
			row.ExtractedCues = append(row.ExtractedCues, cue.ID)
			fi.ExistingCueURLs[link] = true
		}
		result.Ledger.Entries = append(result.Ledger.Entries, row)
	}
	return result, nil
}

func isAdvisoryIndexSource(source ResearchIntelFeedSource) bool {
	return strings.EqualFold(strings.TrimSpace(source.ManifestType), "official-advisory-index")
}

func (fi *ResearchIntelFeedIngester) fetchSource(ctx context.Context, source ResearchIntelFeedSource) ([]ResearchIntelFeedItem, error) {
	switch strings.ToLower(strings.TrimSpace(source.Type)) {
	case "rss", "atom":
		return fi.fetchRSS(ctx, source)
	case "page":
		return fi.fetchPage(ctx, source)
	case "github":
		return fi.fetchGitHub(ctx, source)
	case "github-search":
		return fi.fetchGitHubSearch(ctx, source)
	default:
		return nil, fmt.Errorf("unsupported feed type %q", source.Type)
	}
}

func (fi *ResearchIntelFeedIngester) fetchRSS(ctx context.Context, source ResearchIntelFeedSource) ([]ResearchIntelFeedItem, error) {
	body, err := fi.fetchBody(ctx, source.URL)
	if err != nil {
		return nil, err
	}
	typ := strings.ToLower(strings.TrimSpace(source.Type))
	if typ == "atom" {
		return parseAtomFeed(body), nil
	}
	return parseRSSFeed(body), nil
}

func (fi *ResearchIntelFeedIngester) fetchPage(ctx context.Context, source ResearchIntelFeedSource) ([]ResearchIntelFeedItem, error) {
	body, err := fi.fetchBody(ctx, source.URL)
	if err != nil {
		return nil, err
	}
	item, err := extractPageFeedItem(body, source.URL)
	if err != nil {
		return nil, err
	}
	return []ResearchIntelFeedItem{item}, nil
}

// fetchGitHub treats a GitHub repository root URL as a source directory and
// returns one cue per top-level directory that contains a markdown file.
func (fi *ResearchIntelFeedIngester) fetchGitHub(ctx context.Context, source ResearchIntelFeedSource) ([]ResearchIntelFeedItem, error) {
	body, err := fi.fetchBody(ctx, source.URL)
	if err != nil {
		return nil, err
	}
	dirs, err := extractGitHubRepoDirs(body, source.URL)
	if err != nil {
		return nil, err
	}
	var items []ResearchIntelFeedItem
	seen := map[string]bool{}
	for _, d := range dirs {
		if seen[d.HTMLURL] {
			continue
		}
		seen[d.HTMLURL] = true
		rawURL := d.RawREADMEURL
		mdBody, err := fi.fetchBody(ctx, rawURL)
		if err != nil {
			// README.md missing; look for any markdown file in the directory.
			dirBody, err := fi.fetchBody(ctx, d.HTMLURL)
			if err != nil {
				continue
			}
			alt, ok := extractGitHubDirMarkdownFile(dirBody, d.HTMLURL)
			if !ok {
				continue
			}
			mdBody, err = fi.fetchBody(ctx, alt.RawURL)
			if err != nil {
				continue
			}
			rawURL = alt.RawURL
		}
		items = append(items, extractGitHubReadmeItem(mdBody, d.HTMLURL))
	}
	if len(items) == 0 {
		// fallback to a single page cue
		item, err := extractPageFeedItem(body, source.URL)
		if err != nil {
			return nil, err
		}
		return []ResearchIntelFeedItem{item}, nil
	}
	return items, nil
}

// gitHubSearchResponse is the subset of GET /search/repositories the ingester reads.
type gitHubSearchResponse struct {
	Items []struct {
		FullName    string   `json:"full_name"`
		HTMLURL     string   `json:"html_url"`
		Description string   `json:"description"`
		Fork        bool     `json:"fork"`
		CreatedAt   string   `json:"created_at"`
		Topics      []string `json:"topics"`
	} `json:"items"`
}

// fetchGitHubSearch polls the GitHub repository search API, the only source type that can
// discover research from an author no curated source follows (2026-10-21: a new SPTM
// patch-diff repo from an unknown account was invisible to every other type). The query
// lives in source.URL. Forks are skipped on the typed fork field: a fork republishes an
// existing repository, not new research.
func (fi *ResearchIntelFeedIngester) fetchGitHubSearch(ctx context.Context, source ResearchIntelFeedSource) ([]ResearchIntelFeedItem, error) {
	u, err := url.Parse(source.URL)
	if err != nil {
		return nil, err
	}
	if u.Path != "/search/repositories" || strings.TrimSpace(u.Query().Get("q")) == "" {
		return nil, fmt.Errorf("github-search source url must be https://api.github.com/search/repositories?q=<query>")
	}
	body, err := fi.fetchBody(ctx, source.URL)
	if err != nil {
		return nil, err
	}
	var resp gitHubSearchResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parse github search response: %w", err)
	}
	items := make([]ResearchIntelFeedItem, 0, len(resp.Items))
	for _, repo := range resp.Items {
		name := strings.TrimSpace(repo.FullName)
		link := strings.TrimSpace(repo.HTMLURL)
		if repo.Fork || name == "" || link == "" {
			continue
		}
		title, summary := name, name
		if desc := strings.TrimSpace(repo.Description); desc != "" {
			title, summary = name+": "+desc, desc
		}
		items = append(items, ResearchIntelFeedItem{
			Title:      title,
			Link:       link,
			Summary:    summary,
			Published:  strings.TrimSpace(repo.CreatedAt),
			Categories: repo.Topics,
		})
	}
	return items, nil
}

type gitHubDir struct {
	HTMLURL      string
	RawREADMEURL string
}

type gitHubMarkdownFile struct {
	HTMLURL string
	RawURL  string
}

func extractGitHubRepoDirs(body []byte, sourceURL string) ([]gitHubDir, error) {
	u, err := url.Parse(sourceURL)
	if err != nil {
		return nil, err
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) < 2 {
		return nil, fmt.Errorf("github source url must be https://github.com/<owner>/<repo>")
	}
	owner, repo := segs[0], segs[1]
	re := regexp.MustCompile(fmt.Sprintf(
		`href="/%s/%s/tree/([^"/]+)/([^"/]+)"`,
		regexp.QuoteMeta(owner),
		regexp.QuoteMeta(repo),
	))
	seen := map[string]bool{}
	var dirs []gitHubDir
	for _, m := range re.FindAllStringSubmatch(string(body), -1) {
		branch, name := m[1], m[2]
		key := branch + "/" + name
		if seen[key] {
			continue
		}
		seen[key] = true
		dirs = append(dirs, gitHubDir{
			HTMLURL:      fmt.Sprintf("https://github.com/%s/%s/tree/%s/%s", owner, repo, branch, name),
			RawREADMEURL: fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s/%s/README.md", owner, repo, branch, name),
		})
	}
	return dirs, nil
}

func extractGitHubDirMarkdownFile(body []byte, dirHTMLURL string) (gitHubMarkdownFile, bool) {
	u, err := url.Parse(dirHTMLURL)
	if err != nil {
		return gitHubMarkdownFile{}, false
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) < 4 {
		return gitHubMarkdownFile{}, false
	}
	owner, repo, branch := segs[0], segs[1], segs[3]
	dirPath := strings.Join(segs[4:], "/")
	re := regexp.MustCompile(fmt.Sprintf(
		`href="/%s/%s/blob/%s/%s/([^"]+\.md)"`,
		regexp.QuoteMeta(owner),
		regexp.QuoteMeta(repo),
		regexp.QuoteMeta(branch),
		regexp.QuoteMeta(dirPath),
	))
	for _, m := range re.FindAllStringSubmatch(string(body), -1) {
		file := m[1]
		return gitHubMarkdownFile{
			HTMLURL: fmt.Sprintf("https://github.com/%s/%s/blob/%s/%s/%s", owner, repo, branch, dirPath, file),
			RawURL:  fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s/%s/%s", owner, repo, branch, dirPath, file),
		}, true
	}
	return gitHubMarkdownFile{}, false
}

func extractGitHubReadmeItem(body []byte, htmlURL string) ResearchIntelFeedItem {
	lines := strings.Split(string(body), "\n")
	title := ""
	var summary string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if title == "" && strings.HasPrefix(trimmed, "# ") {
			title = strings.TrimSpace(strings.TrimPrefix(trimmed, "# "))
			continue
		}
		if title != "" && trimmed == "" {
			continue
		}
		if title != "" && strings.HasPrefix(trimmed, "#") {
			continue
		}
		if title != "" {
			summary = cleanMarkdownLinks(trimmed)
			break
		}
	}
	if title == "" {
		title = path.Base(htmlURL)
	}
	if summary == "" {
		summary = title
	}
	return ResearchIntelFeedItem{
		Title:   title,
		Link:    htmlURL,
		Summary: summary,
	}
}

func cleanMarkdownLinks(s string) string {
	re := regexp.MustCompile(`!?\[([^\]]*)\]\([^)]+\)`)
	s = re.ReplaceAllString(s, "$1")
	s = strings.ReplaceAll(s, "`", "")
	return strings.Join(strings.Fields(s), " ")
}

func (fi *ResearchIntelFeedIngester) fetchBody(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "APPLEWORM-Autonomous/1.0 Research-Intel-Feed")
	resp, err := fi.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 2<<20))
}

func (fi *ResearchIntelFeedIngester) itemToCue(item ResearchIntelFeedItem, source ResearchIntelFeedSource) ResearchIntelCue {
	text := strings.ToLower(item.Title + " " + item.Summary + " " + strings.Join(item.Categories, " "))
	component := inferFeedComponent(text)
	bugClass := inferFeedBugClass(text)
	boundary := inferFeedBoundary(component, bugClass)
	link := strings.TrimSpace(item.Link)
	id := feedCueID(source.ID, link)
	trustBoost := feedTrustBoost(source.Trust)
	tags := append([]string{"feed"}, source.CueTags...)
	if len(source.CueTags) == 0 {
		tags = append(tags, source.Tags...)
	}
	bugClassSource := ""
	if bugClass != "" {
		bugClassSource = "title-inferred"
	}
	return ResearchIntelCue{
		ID:                  id,
		Title:               strings.TrimSpace(item.Title),
		BugClassSource:      bugClassSource,
		Status:              "new",
		Priority:            30 + trustBoost,
		Component:           component,
		Boundary:            boundary,
		BugClass:            bugClass,
		Primitive:           truncate(strings.TrimSpace(item.Summary), 240),
		AttackerModel:       "malicious app / local attacker",
		Preconditions:       "stock macOS, SIP enabled",
		HarnessIdea:         truncate(strings.TrimSpace(item.Summary), fi.MaxSummaryLen),
		ArtifactRequirement: "Gate-0 runtime artifact proving the primitive crosses a boundary",
		RejectionRisk:       "writeup may describe a patched surface or lack default-runtime proof",
		SourceIDs:           []string{source.ID},
		URLs:                []string{link},
		Tags:                uniqueLowerStrings(tags),
		UpdatedAt:           time.Now().UTC().Format(time.RFC3339),
	}
}

func (fi *ResearchIntelFeedIngester) minScoreForSource(source ResearchIntelFeedSource) float64 {
	if source.MinScore > 0 {
		return source.MinScore
	}
	return fi.MinScore
}

func feedItemMatchesSourcePolicy(item ResearchIntelFeedItem, source ResearchIntelFeedSource) bool {
	text := strings.ToLower(strings.Join([]string{
		item.Title,
		item.Link,
		item.Summary,
		strings.Join(item.Categories, " "),
	}, " "))
	if containsConfiguredTerm(text, source.ItemRejectAny) {
		return false
	}
	if len(source.ItemMatchAll) > 0 {
		for _, term := range source.ItemMatchAll {
			term = strings.ToLower(strings.TrimSpace(term))
			if term == "" {
				continue
			}
			if !strings.Contains(text, term) {
				return false
			}
		}
	}
	if len(source.ItemMatchAny) > 0 && !containsConfiguredTerm(text, source.ItemMatchAny) {
		return false
	}
	return true
}

func containsConfiguredTerm(text string, terms []string) bool {
	for _, term := range terms {
		term = strings.ToLower(strings.TrimSpace(term))
		if term != "" && strings.Contains(text, term) {
			return true
		}
	}
	return false
}

// ScoreResearchIntelFeedCue scores a cue produced from a feed/page.
func ScoreResearchIntelFeedCue(cue ResearchIntelCue) float64 {
	low := strings.ToLower(strings.Join([]string{
		cue.Title,
		cue.Component,
		cue.Boundary,
		cue.BugClass,
		cue.Primitive,
		cue.HarnessIdea,
		strings.Join(cue.Tags, " "),
		strings.Join(cue.URLs, " "),
	}, " "))
	score := 30.0
	if containsAny(low, "kernel", "xnu", "iokit", "driver", "kext") {
		score += 20
	}
	if containsAny(low, "sandbox escape", "sandbox breakout", "outside the sandbox") {
		score += 15
	}
	if containsAny(low, "webkit", "safari", "webcontent", "javascriptcore", "jsc") {
		score += 15
	}
	if containsAny(low, "tcc", "privacy", "protected data", "camera", "microphone", "photos", "contacts", "location") {
		score += 15
	}
	if containsAny(low, "privilege escalation", "root", "auth bypass", "authorization") {
		score += 10
	}
	if containsAny(low, "0-click", "zero-click", "one-shot", "imessage", "blastdoor", "airdrop") {
		score += 10
	}
	if containsAny(low, "pac bypass", "pac", "mie", "mte", "jop") {
		score += 10
	}
	if containsAny(low, "target flag", "flag_captured", "flag_not_captured") {
		score += 10
	}
	if containsAny(low, "cve-") {
		score += 5
	}
	if score > 95 {
		score = 95
	}
	return score
}

type AppleCVEResearchIntelOptions struct {
	SourceID  string
	SourceURL string
	Product   string
}

func AppleCVEResearchIntelSource(opts AppleCVEResearchIntelOptions) ResearchIntelSource {
	sourceID := strings.TrimSpace(opts.SourceID)
	if sourceID == "" {
		sourceID = DefaultAppleCVEResearchSourceID
	}
	sourceURL := strings.TrimSpace(opts.SourceURL)
	if sourceURL == "" {
		sourceURL = DefaultAppleCVEResearchSourceURL
	}
	return ResearchIntelSource{
		ID:       sourceID,
		Name:     "Apple CVE matrix",
		URL:      sourceURL,
		Type:     "sqlite-feed",
		Trust:    "primary-structured",
		Refresh:  "after-apple-cves-sync",
		Tags:     []string{"apple", "apple-cve", "patch-diff", "variant-hunt"},
		Notes:    "Generated from structured apple_cve_matrix rows; unresolved taxonomy/target mapping becomes overseer repair work, not a keyword fallback.",
		LastSeen: time.Now().UTC().Format(time.RFC3339),
	}
}

func AppleCVEResearchIntelFromRows(rows []AppleCVEMatrixRow, opts AppleCVEResearchIntelOptions) *ResearchIntelFeedIngestResult {
	source := AppleCVEResearchIntelSource(opts)
	now := time.Now().UTC().Format(time.RFC3339)
	result := &ResearchIntelFeedIngestResult{
		SourcesFetched: 1,
		ItemsSeen:      len(rows),
		RowsSeen:       len(rows),
		Sources:        []ResearchIntelSource{source},
		NewCues:        []ResearchIntelCue{},
		Ledger: ResearchIntelRefreshLedger{
			Version:   "1",
			UpdatedAt: now,
			Entries: []ResearchIntelRefreshRow{{
				SourceID:         source.ID,
				URL:              source.URL,
				LastFetched:      now,
				Trust:            source.Trust,
				HumanApproved:    false,
				MachineGenerated: true,
				Notes:            "Machine-generated from structured Apple CVE SQLite rows. Human review is not required for ingestion; Gate-0 proof is still required before any submission.",
			}},
		},
	}
	examined := map[string]bool{}
	// Dedup by cue ID at the producer: one CVE cross-listed across two advisories
	// (e.g. CVE-2026-114015 in iOS 150281 AND Safari 150293) yields two matrix rows
	// that collapse to the SAME cue ID. Appending both put a duplicate ID into the
	// manifest, which validation rejects -- aborting `apple-cves sync` and blocking
	// ingest of the whole wave. Keep the first (newest-first ordered) occurrence.
	emittedCueID := map[string]bool{}
	appendCue := func(cue ResearchIntelCue) {
		if emittedCueID[cue.ID] {
			return
		}
		emittedCueID[cue.ID] = true
		result.NewCues = append(result.NewCues, cue)
		result.Ledger.Entries[0].ExtractedCues = append(result.Ledger.Entries[0].ExtractedCues, cue.ID)
	}
	for _, row := range rows {
		if strings.TrimSpace(row.LeadKey) == "" {
			row.LeadKey = AppleCVELeadKey(row)
		}
		for _, kind := range appleCVEResearchCueKinds {
			examined[appleCVEResearchCueID(row, kind)] = true
		}
		if appleCVEUnclassified(row) {
			result.Unclassified++
		}
		if appleCVEMissReviewOpen(row) {
			appendCue(appleCVEMissReviewResearchCue(row, source.ID, now))
		}
		if !appleCVERowFeedsResearchIntel(row) {
			continue
		}
		appendCue(appleCVERowToResearchIntelCue(row, source.ID, now))
	}
	result.Ledger.Entries[0].ExtractedCues = uniqueStrings(result.Ledger.Entries[0].ExtractedCues)
	emitted := make(map[string]bool, len(result.NewCues))
	for _, cue := range result.NewCues {
		emitted[cue.ID] = true
	}
	for id := range examined {
		if !emitted[id] {
			result.RetiredCueIDs = append(result.RetiredCueIDs, id)
		}
	}
	sort.Strings(result.RetiredCueIDs)
	return result
}

// appleCVEResearchCueKinds is every cue kind AppleCVEResearchIntelFromRows can derive
// from one row; an examined row that no longer emits a kind retires that cue ID.
var appleCVEResearchCueKinds = []string{"miss-review", "variant", "historical-victim", "taxonomy-repair", "target-map"}

func appleCVERowFeedsResearchIntel(row AppleCVEMatrixRow) bool {
	if appleCVETerminalStatus(row.Status) {
		return false
	}
	status := strings.ToLower(strings.TrimSpace(row.Status))
	substatus := strings.ToLower(strings.TrimSpace(row.StatusSubstatus))
	if status == "deferred" && !appleCVEDeferredRowNeedsRuntimeResourceCue(row) {
		return false
	}
	if status == "needs-diff" && substatus == "missing-version-cache" {
		return false
	}
	return strings.TrimSpace(row.CVEID) != "" || strings.TrimSpace(row.LeadKey) != ""
}

func appleCVERowToResearchIntelCue(row AppleCVEMatrixRow, sourceID, now string) ResearchIntelCue {
	if strings.TrimSpace(row.LeadKey) == "" {
		row.LeadKey = AppleCVELeadKey(row)
	}
	if strings.TrimSpace(row.Status) == "" {
		row.Status = appleCVEInitialStatusForRow(row)
	}
	if strings.TrimSpace(row.StatusSubstatus) == "" || strings.TrimSpace(row.StatusReason) == "" {
		row.StatusSubstatus, row.StatusReason = appleCVEStatusContext(row)
	}
	if appleCVEUnclassified(row) {
		return appleCVEUnclassifiedResearchCue(row, sourceID, now)
	}
	if appleCVEDeferredRowNeedsRuntimeResourceCue(row) {
		return appleCVEHistoricalVictimResearchCue(row, sourceID, now)
	}
	if strings.ToLower(strings.TrimSpace(row.StatusSubstatus)) == "needs-target-map" ||
		strings.ToLower(strings.TrimSpace(row.Status)) == "unmapped" {
		return appleCVETargetMapResearchCue(row, sourceID, now)
	}
	tags := []string{
		"apple-cve",
		"variant-hunt",
		"patch-diff",
		"gate0",
		"status-" + sanitizeFeedID(row.Status),
		"substatus-" + sanitizeFeedID(row.StatusSubstatus),
	}
	if tag := appleCVEResearchCategoryTag(row.Category); tag != "" {
		tags = append(tags, tag)
	}
	if tag := appleCVEResearchVulnClassTag(row.VulnClass); tag != "" {
		tags = append(tags, tag)
	}
	if row.Status == "deferred" {
		tags = append(tags, "blocked-input")
	}
	artifactRequirement := "CVE-specific changed leaf, N-1/N patch diff, concrete target image, and Gate-0 runtime artifact in the real Apple victim/privileged side"
	if AppleCVEPublicResearchHasPOC(row) {
		tags = append(tags, "public-poc")
		if row.PublicResearch != nil && row.PublicResearch.StrongPOCCount > 0 {
			tags = append(tags, "strong-public-poc")
		}
		artifactRequirement += "; refresh the public PoC against the current target and record exact-fixed-CVE replay vs residual current-build variant before submission work"
	}
	return ResearchIntelCue{
		ID:                  appleCVEResearchCueID(row, "variant"),
		Title:               appleCVEResearchTitle(row, "variant hunt"),
		Status:              appleCVEResearchStatus(row),
		Priority:            appleCVEResearchPriority(row),
		Component:           nonEmptyAppleCVEField(row.Component, "Apple CVE component"),
		Boundary:            appleCVEResearchBoundary(row),
		BugClass:            appleCVEResearchBugClass(row),
		Primitive:           appleCVEResearchPrimitive(row),
		AttackerModel:       appleCVEResearchAttackerModel(row),
		Preconditions:       "shipping Apple target, SIP enabled, exact affected/fixed release pair staged",
		HarnessIdea:         appleCVEResearchHarness(row),
		ArtifactRequirement: artifactRequirement,
		RejectionRisk:       appleCVEResearchRejectionRisk(row),
		SourceIDs:           []string{sourceID},
		URLs:                appleCVEResearchURLs(row),
		Tags:                uniqueLowerStrings(tags),
		UpdatedAt:           now,
	}
}

func appleCVEMissReviewOpen(row AppleCVEMatrixRow) bool {
	switch strings.ToLower(strings.TrimSpace(row.MissReviewStatus)) {
	case "", "required", "in-progress":
		return true
	default:
		return false
	}
}

func appleCVEMissReviewResearchCue(row AppleCVEMatrixRow, sourceID, now string) ResearchIntelCue {
	status := strings.ToLower(strings.TrimSpace(row.MissReviewStatus))
	if status == "" {
		status = "required"
	}
	return ResearchIntelCue{
		ID:                  appleCVEResearchCueID(row, "miss-review"),
		Title:               appleCVEResearchTitle(row, "miss review"),
		Status:              "needs-run",
		Priority:            maxFloat64(appleCVEResearchPriority(row), 120),
		Component:           nonEmptyAppleCVEField(row.Component, "Apple CVE component"),
		Boundary:            "APPLEWORM retrospective control plane for every published Apple CVE",
		BugClass:            appleCVEResearchBugClass(row),
		Primitive:           appleCVEResearchPrimitive(row),
		AttackerModel:       "APPLEWORM asks why this published CVE was not found internally, records typed root cause, then changes source/skills/intel/coverage queue or records a typed no-change justification",
		Preconditions:       "apple_cve_matrix row has miss_review_status=required or in-progress; variant status is independent and cannot close this lane",
		HarnessIdea:         appleCVEMissReviewHarness(row),
		ArtifactRequirement: "source/skill/rulebook/intel patch, coverage requeue, lab-resource escalation, or explicit no-change justification; close only with apple-cves mark-miss-review typed root-cause + appleworm-change + evidence",
		RejectionRisk:       "covered/dead/deferred variant rows remain incomplete until miss_review_status is complete or not-applicable",
		SourceIDs:           []string{sourceID},
		URLs:                appleCVEResearchURLs(row),
		Tags: uniqueLowerStrings([]string{
			"apple-cve", "miss-review", "overseer-repair", "self-improvement",
			"miss-review-" + sanitizeFeedID(status),
			"status-" + sanitizeFeedID(row.Status), "substatus-" + sanitizeFeedID(row.StatusSubstatus),
		}),
		UpdatedAt: now,
	}
}

func appleCVEMissReviewHarness(row AppleCVEMatrixRow) string {
	return "Review " + row.LeadKey + ": compare published root cause against prior APPLEWORM coverage/dead verdicts/skills; classify root cause as no-prior-coverage, coverage-gap, methodology-gap, target-map-gap, cache-gap, infra-gap, triage-fold, duplicate-suppression, stale-negative, already-found, external-upstream, not-apple-delivered, not-bounty-scope, or source-unavailable; implement the durable APPLEWORM change, then close with ./bin/appleworm-mem apple-cves mark-miss-review -lead " + row.LeadKey + " -status complete -root-cause <typed-root-cause> -appleworm-change <typed-change> -evidence <path-or-note>."
}

func appleCVEDeferredRowNeedsRuntimeResourceCue(row AppleCVEMatrixRow) bool {
	return strings.EqualFold(strings.TrimSpace(row.Status), "deferred") &&
		strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), "historical-victim-required") &&
		len(row.TargetImages) > 0
}

func appleCVEHistoricalVictimResearchCue(row AppleCVEMatrixRow, sourceID, now string) ResearchIntelCue {
	return ResearchIntelCue{
		ID:                  appleCVEResearchCueID(row, "historical-victim"),
		Title:               appleCVEResearchTitle(row, "historical victim unblock"),
		Status:              "needs-run",
		Priority:            maxFloat64(appleCVEResearchPriority(row), 110),
		Component:           nonEmptyAppleCVEField(row.Component, "Apple CVE component"),
		Boundary:            "APPLEWORM lab-resource escalation for an exact affected-build Apple victim",
		BugClass:            appleCVEResearchBugClass(row),
		Primitive:           appleCVEResearchPrimitive(row),
		AttackerModel:       "APPLEWORM operator/runtime provisions an exact historical victim lane before any panic-class trigger runs",
		Preconditions:       "apple_cve_matrix row is deferred with status_substatus=historical-victim-required and concrete target_images",
		HarnessIdea:         appleCVEHistoricalVictimHarness(row),
		ArtifactRequirement: "typed lab-resource record or explicit operator blocker for the exact affected build; do not re-pin live Tart SIP bases away from the runtime-host build",
		RejectionRisk:       "without a concrete historical victim lane, the changed leaf stays static-only and must remain HOLD/retry-later",
		SourceIDs:           []string{sourceID},
		URLs:                appleCVEResearchURLs(row),
		Tags: uniqueLowerStrings([]string{
			"apple-cve", "overseer-repair", "historical-victim", "runtime-resource",
			"status-" + sanitizeFeedID(row.Status), "substatus-" + sanitizeFeedID(row.StatusSubstatus),
		}),
		UpdatedAt: now,
	}
}

func appleCVEHistoricalVictimHarness(row AppleCVEMatrixRow) string {
	targets := strings.Join(row.TargetImages, ",")
	if targets == "" {
		targets = "mapped Apple target image"
	}
	return "Unblock " + row.LeadKey + ": preserve the live runtime-host Tart bases at the current host build, then provision or attach an explicit exact affected-build victim lane for " + row.Version + " targeting " + targets + "; record typed provenance and replay the existing diff evidence before any verify-vm trigger."
}

func appleCVEUnclassifiedResearchCue(row AppleCVEMatrixRow, sourceID, now string) ResearchIntelCue {
	return ResearchIntelCue{
		ID:                  appleCVEResearchCueID(row, "taxonomy-repair"),
		Title:               appleCVEResearchTitle(row, "taxonomy repair"),
		Status:              "needs-run",
		Priority:            maxFloat64(appleCVEResearchPriority(row), 60),
		Component:           nonEmptyAppleCVEField(row.Component, "unclassified Apple CVE component"),
		Boundary:            "APPLEWORM structured CVE taxonomy control plane",
		BugClass:            "taxonomy repair",
		Primitive:           "category/vuln_class unresolved",
		AttackerModel:       "APPLEWORM overseer LLM repairs structured taxonomy before queue admission",
		Preconditions:       "apple_cve_matrix row has category=other or vuln_class=unknown",
		HarnessIdea:         appleCVEResearchRepairHarness(row, "update classifyAppleCVE/TargetImagesForAppleComponent using structured test fixtures"),
		ArtifactRequirement: "source patch and regression test that populate category, vuln_class, status_substatus, status_reason, and target_images without substring-based queue gates",
		RejectionRisk:       "unclassified CVE rows must not be treated as normal hunt leads until taxonomy and target mapping are structured",
		SourceIDs:           []string{sourceID},
		URLs:                appleCVEResearchURLs(row),
		Tags:                uniqueLowerStrings([]string{"apple-cve", "overseer-repair", "unclassified-taxonomy", "structured-taxonomy", "status-" + sanitizeFeedID(row.Status)}),
		UpdatedAt:           now,
	}
}

func appleCVETargetMapResearchCue(row AppleCVEMatrixRow, sourceID, now string) ResearchIntelCue {
	return ResearchIntelCue{
		ID:                  appleCVEResearchCueID(row, "target-map"),
		Title:               appleCVEResearchTitle(row, "target-map repair"),
		Status:              "needs-run",
		Priority:            maxFloat64(appleCVEResearchPriority(row), 55),
		Component:           nonEmptyAppleCVEField(row.Component, "unmapped Apple CVE component"),
		Boundary:            "APPLEWORM structured CVE target mapping control plane",
		BugClass:            "target mapping",
		Primitive:           appleCVEResearchBugClass(row),
		AttackerModel:       "APPLEWORM overseer LLM maps affected component to concrete Apple binaries/frameworks/kexts",
		Preconditions:       "apple_cve_matrix row has no target_images",
		HarnessIdea:         appleCVEResearchRepairHarness(row, "add deterministic component-to-target mapping and backfill the SQLite row"),
		ArtifactRequirement: "source patch and regression test that produce concrete target_images plus status_substatus/status_reason before leasing variant diff work",
		RejectionRisk:       "unmapped CVE rows cannot be leased because the variant diff has no concrete target image",
		SourceIDs:           []string{sourceID},
		URLs:                appleCVEResearchURLs(row),
		Tags:                uniqueLowerStrings([]string{"apple-cve", "overseer-repair", "target-map", "structured-targets", "status-" + sanitizeFeedID(row.Status)}),
		UpdatedAt:           now,
	}
}

func appleCVEResearchCueID(row AppleCVEMatrixRow, kind string) string {
	base := strings.TrimSpace(row.LeadKey)
	if base == "" {
		base = AppleCVELeadKey(row)
	}
	if base == "" {
		base = strings.Join([]string{row.CVEID, row.Product, row.Version, row.Component}, "-")
	}
	return "apple-cve-" + sanitizeAppleLeadKey(kind+"-"+strings.TrimPrefix(base, "apple-cve-"))
}

func appleCVEResearchTitle(row AppleCVEMatrixRow, suffix string) string {
	parts := []string{strings.TrimSpace(row.CVEID)}
	release := strings.TrimSpace(strings.Join(nonEmptyStringsForAppleCVE(row.Product, row.Version), " "))
	if release != "" {
		parts = append(parts, release)
	}
	if strings.TrimSpace(row.Component) != "" {
		parts = append(parts, row.Component)
	}
	if suffix != "" {
		parts = append(parts, suffix)
	}
	return strings.Join(parts, " · ")
}

func appleCVEResearchStatus(row AppleCVEMatrixRow) string {
	switch strings.ToLower(strings.TrimSpace(row.Status)) {
	case "needs-diff", "unmapped":
		return "new"
	case "diffed":
		return "researching"
	case "deferred":
		return "deferred"
	default:
		return normalizeResearchIntelStatus(row.Status)
	}
}

func appleCVEResearchPriority(row AppleCVEMatrixRow) float64 {
	base := row.Priority
	if base <= 0 {
		base = appleCVEPriority(row.Category, row.VulnClass, row.Component, row.Impact)
	}
	return base + float64(AppleCVEVulnLookupPriorityBoost(row))
}

func appleCVEResearchBugClass(row AppleCVEMatrixRow) string {
	if strings.TrimSpace(row.Category) != "" && strings.TrimSpace(row.VulnClass) != "" {
		return row.Category + "/" + row.VulnClass
	}
	if strings.TrimSpace(row.Category) != "" {
		return row.Category
	}
	return nonEmptyAppleCVEField(row.VulnClass, "unknown")
}

func appleCVEResearchPrimitive(row AppleCVEMatrixRow) string {
	if strings.TrimSpace(row.VulnClass) != "" {
		return row.VulnClass
	}
	return nonEmptyAppleCVEField(row.Category, "unclassified CVE primitive")
}

func appleCVEResearchBoundary(row AppleCVEMatrixRow) string {
	switch strings.TrimSpace(row.Category) {
	case "remote_code_execution":
		return "remote content to Apple parser/browser victim"
	case "privilege_escalation":
		switch strings.TrimSpace(row.VulnClass) {
		case "kernel", "kernel code execution":
			return "unprivileged app to kernel"
		case "auth bypass":
			return "local user/app to Apple authorization boundary"
		default:
			return "local app/user to higher-privileged Apple service"
		}
	case "sandbox_escape":
		return "App Sandbox to user/system boundary"
	case "privacy_bypass":
		return "App Sandbox to protected user data/TCC boundary"
	case "gatekeeper_bypass":
		return "downloaded app to Gatekeeper/quarantine policy boundary"
	case "network_policy_bypass":
		return "app to NetworkExtension/network policy boundary"
	case "security_policy_bypass":
		return "attacker-controlled trust material to Apple security policy boundary"
	case "ui_spoofing":
		return "attacker-controlled UI/content to Apple user-consent boundary"
	case "information_disclosure":
		switch strings.TrimSpace(row.VulnClass) {
		case "kernel memory disclosure":
			return "unprivileged app to kernel information-disclosure boundary"
		default:
			return "attacker-controlled input to Apple victim memory disclosure"
		}
	case "memory_corruption":
		return "attacker-controlled input to Apple parser/service memory-safety boundary"
	case "race_condition":
		return "attacker-controlled timing across Apple privilege/state boundary"
	case "file-read/traversal":
		return "attacker-controlled path to Apple file access boundary"
	default:
		return "Apple CVE variant boundary pending structured taxonomy"
	}
}

func appleCVEResearchAttackerModel(row AppleCVEMatrixRow) string {
	switch strings.TrimSpace(row.Category) {
	case "remote_code_execution":
		return "remote content or malicious file delivered to the affected Apple consumer"
	case "privilege_escalation", "sandbox_escape", "privacy_bypass", "gatekeeper_bypass", "network_policy_bypass", "security_policy_bypass", "ui_spoofing":
		return "local malicious app or user-controlled input crossing the affected Apple boundary"
	default:
		return "attacker-controlled input reaching the affected Apple component"
	}
}

func appleCVEResearchHarness(row AppleCVEMatrixRow) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Diff %s against the vulnerable predecessor for %s %s.", nonEmptyAppleCVEField(row.Component, "the affected component"), row.Product, row.Version)
	if len(row.TargetImages) > 0 {
		fmt.Fprintf(&b, " Target images: %s.", strings.Join(row.TargetImages, ", "))
	}
	if len(row.BugzillaIDs) > 0 {
		fmt.Fprintf(&b, " WebKit Bugzilla IDs: %s.", strings.Join(row.BugzillaIDs, ", "))
	}
	if strings.TrimSpace(row.StatusReason) != "" {
		fmt.Fprintf(&b, " Current status reason: %s.", row.StatusReason)
	}
	return b.String()
}

func appleCVEResearchRepairHarness(row AppleCVEMatrixRow, action string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Repair structured Apple CVE row %s (%s %s, component=%s): %s.",
		nonEmptyAppleCVEField(row.CVEID, "unknown-cve"), row.Product, row.Version, nonEmptyAppleCVEField(row.Component, "unknown"), action)
	if strings.TrimSpace(row.StatusReason) != "" {
		fmt.Fprintf(&b, " Current reason: %s.", row.StatusReason)
	}
	return b.String()
}

func appleCVEResearchRejectionRisk(row AppleCVEMatrixRow) string {
	switch strings.ToLower(strings.TrimSpace(row.StatusSubstatus)) {
	case "blocked":
		return "blocked until the structured input/cache prerequisite in status_reason is resolved"
	case "queued-diff":
		return "patch diff is lead-shaping only; static reach is not proof and Gate-0 runtime artifact is mandatory"
	case "needs-triage":
		return "diff exists but exploitability still needs real-victim runtime proof"
	default:
		return "Apple advisory metadata is not vulnerability proof; do not submit without Gate-0 artifact"
	}
}

func appleCVEResearchURLs(row AppleCVEMatrixRow) []string {
	var urls []string
	if strings.TrimSpace(row.AdvisoryURL) != "" {
		urls = append(urls, strings.TrimSpace(row.AdvisoryURL))
	}
	if row.VulnLookup != nil && strings.TrimSpace(row.VulnLookup.SourceURL) != "" {
		urls = append(urls, strings.TrimSpace(row.VulnLookup.SourceURL))
	}
	urls = append(urls, AppleCVEPublicResearchPOCURLs(row)...)
	if len(urls) == 0 {
		urls = append(urls, DefaultAppleCVEResearchSourceURL)
	}
	return uniqueStrings(urls)
}

func appleCVEResearchCategoryTag(category string) string {
	switch strings.TrimSpace(category) {
	case "remote_code_execution":
		return "remote-code-execution"
	case "privilege_escalation":
		return "privilege-escalation"
	case "sandbox_escape":
		return "sandbox"
	case "privacy_bypass":
		return "tcc"
	case "gatekeeper_bypass":
		return "gatekeeper"
	case "network_policy_bypass":
		return "network-policy"
	case "security_policy_bypass":
		return "security-policy"
	case "ui_spoofing":
		return "ui-spoofing"
	case "information_disclosure":
		return "information-disclosure"
	case "memory_corruption":
		return "memory-corruption"
	case "race_condition":
		return "race"
	case "file-read/traversal":
		return "file-read"
	default:
		return ""
	}
}

func appleCVEResearchVulnClassTag(vulnClass string) string {
	switch strings.TrimSpace(vulnClass) {
	case "kernel", "kernel code execution", "kernel memory disclosure":
		return "kernel"
	case "auth bypass", "authorization bypass":
		return "auth-bypass"
	case "sandbox escape", "sandbox file read":
		return "sandbox"
	case "tracking protection bypass":
		return "tracking-protection"
	case "secure prompt clickjacking":
		return "clickjacking"
	case "certificate validation bypass":
		return "certificate-validation"
	case "memory safety":
		return "memory-corruption"
	case "xss":
		return "xss"
	case "path handling":
		return "file-read"
	case "policy bypass":
		return "policy-bypass"
	default:
		return ""
	}
}

func nonEmptyAppleCVEField(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func nonEmptyStringsForAppleCVE(in ...string) []string {
	var out []string
	for _, value := range in {
		value = strings.TrimSpace(value)
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

func maxFloat64(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func inferFeedComponent(text string) string {
	text = strings.ToLower(text)
	type match struct {
		component   string
		alias       string
		specificity int
		idx         int
	}
	var matches []match
	for i, c := range feedComponentList {
		for _, alias := range c.aliases {
			alias = strings.ToLower(alias)
			if strings.Contains(text, alias) {
				matches = append(matches, match{component: c.component, alias: alias, specificity: c.specificity, idx: i})
			}
		}
	}
	if len(matches) == 0 {
		return "Apple"
	}
	// Prefer the most specific match. Within the same specificity, prefer the
	// longest matched alias; if those tie too, keep the first listed component.
	best := matches[0]
	for _, m := range matches[1:] {
		if m.specificity > best.specificity {
			best = m
		} else if m.specificity == best.specificity {
			if len(m.alias) > len(best.alias) {
				best = m
			} else if len(m.alias) == len(best.alias) && m.idx < best.idx {
				best = m
			}
		}
	}
	return best.component
}

func inferFeedBugClass(text string) string {
	switch {
	case containsAny(text, "remote code execution", " rce ", "zero-click", "0-click", "pre-authentication", "pre-auth"):
		return "remote code execution"
	case containsAny(text, "sandbox escape", "break out of sandbox", "outside sandbox"):
		return "sandbox escape"
	case containsAny(text, "cross-site scripting", " xss "):
		return "xss"
	case containsAny(text, "kernel memory disclosure", "kaslr", "information disclosure", "memory disclosure"):
		return AppleCVEVulnClassKernelMemoryDisclosure
	case containsAny(text, "credential theft", "token theft", "token replay", "keychain", "passwords.app", "plaintext icloud secrets", "secrets in memory"):
		return "credential leak"
	case containsAny(text, "privilege escalation", "root", "auth bypass", "authorization bypass", "authorization deadline", "authorization cache"):
		return "auth bypass"
	case containsAny(text, "tcc bypass", "privacy bypass", "private data", "protected data", "lock-state", "face id", "broken access control", "idor", "data leak", "data leakage", "ip leak", "dns leak", "private relay", "proxy bypass"):
		return "privacy bypass"
	case containsAny(text, "differential privacy", "privacy guarantee", "secure aggregation", "pre-aggregation"):
		return "privacy bypass"
	case containsAny(text, "memory corruption", "use after free", "use-after-free", "heap overflow", "out-of-bounds", "oob", "type confusion"):
		return "memory corruption"
	case containsAny(text, "race condition", "toctou"):
		return "race condition"
	case containsAny(text, "path traversal", "file read", "directory traversal"):
		return "path traversal"
	}
	if containsAny(text, "kernel", "xnu", "iokit") {
		return "kernel"
	}
	return "unknown"
}

func inferFeedBoundary(component, bugClass string) string {
	low := strings.ToLower(component + " " + bugClass)
	switch {
	case strings.Contains(low, "commcenter") || strings.Contains(low, "baseband") || strings.Contains(low, "ari"):
		return "cellular baseband or radio interface to Apple CommCenter/userspace daemons"
	case strings.Contains(low, "kernel"):
		return "unprivileged app to kernel"
	case strings.Contains(low, "airdrop") || strings.Contains(low, "awdl") || strings.Contains(low, "find my") || strings.Contains(low, "bluetooth"):
		return "wireless proximity input to Apple daemon or privacy service"
	case strings.Contains(low, "apple intelligence") || strings.Contains(low, "pcc") || strings.Contains(low, "siri"):
		return "user/context data to Apple Intelligence, Siri, or PCC service boundary"
	case strings.Contains(low, "keychain") || strings.Contains(low, "credential"):
		return "local app or compromised device state to Apple credential storage boundary"
	case strings.Contains(low, "archive utility") || strings.Contains(low, "desktopservices"):
		return "local app/user-intent grant to App Sandbox/TCC file-access boundary"
	case strings.Contains(low, "xpc") || strings.Contains(low, "libdispatch") || strings.Contains(low, "gcd"):
		return "sandboxed or unprivileged client to Apple XPC/Mach service state boundary"
	case strings.Contains(low, "sandbox escape"):
		return "app sandbox to user/system"
	case strings.Contains(low, "browser") || strings.Contains(low, "webkit") || strings.Contains(low, "safari"):
		return "web content to browser/chrome boundary"
	case strings.Contains(low, "tcc") || strings.Contains(low, "privacy"):
		return "app sandbox to protected user data"
	case strings.Contains(low, "auth bypass") || strings.Contains(low, "privilege escalation"):
		return "user to root via Apple authorization boundary"
	default:
		return "local app to Apple service"
	}
}

func feedTrustBoost(trust string) float64 {
	switch strings.ToLower(strings.TrimSpace(trust)) {
	case "high":
		return 15
	case "medium":
		return 5
	default:
		return 0
	}
}

func feedCueID(sourceID, link string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(link))))
	slug := sanitizeFeedID(sourceID)
	return fmt.Sprintf("feed-%s-%s", slug, hex.EncodeToString(h[:])[:12])
}

func sanitizeFeedID(s string) string {
	re := regexp.MustCompile(`[^a-z0-9]+`)
	return strings.Trim(re.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// feedComponentList maps common aliases to canonical component names.
// Specificity ranks how precise a component identifier is: generic categories
// like "kernel" or "browser" should not overwrite concrete product names such
// as "cd9660" or "IOHIDFamily" when both appear in the same text.
type feedComponent struct {
	component   string
	aliases     []string
	specificity int
}

var feedComponentList = []feedComponent{
	{"kernel", []string{"kernel", "xnu", "iokit"}, 1},
	{"WebKit", []string{"webkit", "webcontent", "safari", "javascriptcore", "jsc"}, 2},
	{"XPC / libdispatch", []string{"xpc", "libdispatch", "grand central dispatch", "gcd", "dispatch queue", "dispatch queues"}, 2},
	{"Apple Intelligence / PCC", []string{"apple intelligence", "private cloud compute", "pcc", "chatgpt"}, 3},
	{"Siri / Shortcuts", []string{"siri", "shortcuts", "speak screen", "face id", "lock screen", "lock-state"}, 3},
	{"DifferentialPrivacy.framework", []string{"differentialprivacy", "differential privacy", "count median sketch", "hadamard-cms", "secure aggregation", "prio-style"}, 3},
	{"CommCenter / ARI / baseband", []string{"commcenter", "apple remote invocation", "remote invocation", "aristoteles", " ari ", "baseband", "cellular"}, 3},
	{"Find My / Offline Finding", []string{"find my", "offline finding", "airtag", "tracker", "bluetooth tracking"}, 3},
	{"EndpointSecurity", []string{"endpoint security", "endpointsecurity", "esf", "tcc event monitoring", "authorization deadline", "mute inversion"}, 3},
	{"Keychain / Passwords", []string{"keychain", "keychained", "passwords.app", "passkeys", "icloud secrets", "circle of trust"}, 3},
	{"Screen Sharing", []string{"screen sharing", "screen sharing server", "screensharingd", "remote management", "rfb", "vnc"}, 3},
	{"Metal / GPU", []string{"metal", "gpu", "iosurface"}, 3},
	{"AirDrop / sharingd", []string{"airdrop", "awdl", "sharingd", "dvzip", "ukey2", "nearby sharing", "network.framework"}, 3},
	{"Archive Utility / BOM", []string{"archive utility", "archive service", "com.apple.archiveutility", "security-scoped bookmark", "drag and drop", "drag-and-drop"}, 3},
	{"nehelper", []string{"nehelper", "networkextension"}, 3},
	{"PackageKit", []string{"packagekit"}, 3},
	{"cd9660", []string{"cd9660", "iso 9660"}, 3},
	{"Maps", []string{"maps", "mapkit", "geoservices"}, 3},
	{"IOHIDFamily", []string{"iohidfamily"}, 3},
	{"ImageIO", []string{"imageio", "heif", "jpeg", "png", "tiff"}, 3},
	{"CoreGraphics", []string{"coregraphics", "windowserver"}, 3},
	{"CoreText", []string{"coretext", "font"}, 3},
	{"AudioToolbox", []string{"audiotoolbox", "coreaudio"}, 3},
	{"ModelIO", []string{"modelio", "usd", "usdz"}, 3},
	{"QuickLook", []string{"quicklook", "thumbnailsagent"}, 3},
	{"libarchive", []string{"libarchive", "archive", "zip", "tar"}, 3},
	{"libxml2", []string{"libxml", "libxslt"}, 3},
	{"Security", []string{"corecrypto", "security", "certificate"}, 3},
	{"mDNSResponder", []string{"mdnsresponder"}, 3},
	{"CUPS", []string{"cups", "printing"}, 3},
	{"Gatekeeper", []string{"gatekeeper", "quarantine", "notarization"}, 3},
	{"Spotlight", []string{"spotlight", "mdworker", "metadata"}, 3},
}

// --- RSS/Atom parsing ---

type rssFeed struct {
	XMLName xml.Name   `xml:"rss"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Items []rssItem `xml:"item"`
}

type rssItem struct {
	Title       feedXMLText `xml:"title"`
	Link        string      `xml:"link"`
	Description feedXMLText `xml:"description"`
	PubDate     string      `xml:"pubDate"`
	Categories  []string    `xml:"category"`
}

type atomFeed struct {
	XMLName xml.Name    `xml:"feed"`
	Entries []atomEntry `xml:"entry"`
}

type atomEntry struct {
	Title      feedXMLText    `xml:"title"`
	Link       atomLink       `xml:"link"`
	Summary    feedXMLText    `xml:"summary"`
	Content    feedXMLText    `xml:"content"`
	Published  string         `xml:"published"`
	Updated    string         `xml:"updated"`
	Categories []atomCategory `xml:"category"`
}

// feedXMLText captures the full inner XML of an element so that HTML markup
// nested inside RSS/Atom text fields is preserved for later text extraction.
type feedXMLText struct {
	Content []byte `xml:",innerxml"`
}

func (x feedXMLText) String() string {
	return string(x.Content)
}

type atomLink struct {
	Href string `xml:"href,attr"`
}

type atomCategory struct {
	Term  string `xml:"term,attr"`
	Label string `xml:"label,attr"`
	Text  string `xml:",chardata"`
}

func parseRSSFeed(body []byte) []ResearchIntelFeedItem {
	var feed rssFeed
	if err := xml.Unmarshal(body, &feed); err != nil {
		return nil
	}
	out := make([]ResearchIntelFeedItem, 0, len(feed.Channel.Items))
	for _, it := range feed.Channel.Items {
		out = append(out, ResearchIntelFeedItem{
			Title:      cleanFeedText(it.Title.String()),
			Link:       strings.TrimSpace(it.Link),
			Summary:    cleanFeedText(it.Description.String()),
			Published:  it.PubDate,
			Categories: it.Categories,
		})
	}
	return out
}

func parseAtomFeed(body []byte) []ResearchIntelFeedItem {
	var feed atomFeed
	if err := xml.Unmarshal(body, &feed); err != nil {
		return nil
	}
	out := make([]ResearchIntelFeedItem, 0, len(feed.Entries))
	for _, e := range feed.Entries {
		summary := e.Summary.String()
		if summary == "" {
			summary = e.Content.String()
		}
		pub := e.Published
		if pub == "" {
			pub = e.Updated
		}
		out = append(out, ResearchIntelFeedItem{
			Title:      cleanFeedText(e.Title.String()),
			Link:       strings.TrimSpace(e.Link.Href),
			Summary:    cleanFeedText(summary),
			Published:  pub,
			Categories: atomCategoriesToStrings(e.Categories),
		})
	}
	return out
}

func atomCategoriesToStrings(categories []atomCategory) []string {
	var out []string
	for _, c := range categories {
		for _, value := range []string{c.Term, c.Label, c.Text} {
			value = strings.TrimSpace(value)
			if value != "" {
				out = append(out, value)
				break
			}
		}
	}
	return out
}

func cleanFeedText(s string) string {
	s = strings.TrimSpace(s)
	re := regexp.MustCompile(`<[^>]+>`)
	s = re.ReplaceAllString(s, " ")
	fields := strings.Fields(s)
	return strings.Join(fields, " ")
}

// --- HTML page extraction ---

func extractPageFeedItem(body []byte, pageURL string) (ResearchIntelFeedItem, error) {
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return ResearchIntelFeedItem{}, err
	}
	title := extractPageTitle(doc)
	contentNode := findPageContentNode(doc)
	summary := ""
	if contentNode != nil {
		summary = truncate(strings.Join(strings.Fields(feedHTMLText(contentNode)), " "), 4000)
	}
	if summary == "" {
		summary = title
	}
	return ResearchIntelFeedItem{
		Title:   title,
		Link:    pageURL,
		Summary: summary,
	}, nil
}

func extractPageTitle(doc *html.Node) string {
	var title, h1 string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "title" && title == "" {
				title = strings.TrimSpace(feedHTMLText(n))
			}
			if n.Data == "h1" && h1 == "" {
				h1 = strings.TrimSpace(feedHTMLText(n))
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if h1 != "" {
		return h1
	}
	return title
}

func findPageContentNode(doc *html.Node) *html.Node {
	var candidates []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "article" || n.Data == "main" {
				candidates = append(candidates, n)
			} else if n.Data == "div" {
				id := strings.ToLower(getAttr(n, "id"))
				cls := strings.ToLower(getAttr(n, "class"))
				if strings.Contains(id, "article") || strings.Contains(id, "post") || strings.Contains(id, "content") ||
					strings.Contains(cls, "article") || strings.Contains(cls, "post-content") || strings.Contains(cls, "post") ||
					strings.Contains(cls, "content") || strings.Contains(cls, "prose") || strings.Contains(cls, "entry") {
					candidates = append(candidates, n)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if len(candidates) == 0 {
		return doc
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return textLength(candidates[i]) > textLength(candidates[j])
	})
	best := candidates[0]
	if textLength(best) < 200 && len(candidates) > 1 {
		return candidates[1]
	}
	return best
}

func feedHTMLText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && (n.Data == "script" || n.Data == "style" || n.Data == "nav" || n.Data == "footer" || n.Data == "header") {
			return
		}
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
			b.WriteByte(' ')
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func textLength(n *html.Node) int {
	return len(strings.Fields(feedHTMLText(n)))
}

func getAttr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func uniqueLowerStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func containsAny(text string, terms ...string) bool {
	low := strings.ToLower(text)
	for _, t := range terms {
		if strings.Contains(low, strings.ToLower(t)) {
			return true
		}
	}
	return false
}

// resolveURL resolves a possibly-relative href against base.
func resolveURL(base, href string) string {
	base = strings.TrimSpace(base)
	href = strings.TrimSpace(href)
	if href == "" {
		return ""
	}
	if u, err := url.Parse(href); err == nil && u.IsAbs() {
		return u.String()
	}
	b, err := url.Parse(base)
	if err != nil {
		return href
	}
	u, err := url.Parse(href)
	if err != nil {
		return href
	}
	return b.ResolveReference(u).String()
}
