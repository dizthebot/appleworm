package intelligence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultAppleCVEPublicResearchURL = "https://apple-cve.com/api/index.json"

type AppleCVEPublicResearchLink struct {
	Kind     string `json:"kind"`
	URL      string `json:"url"`
	Title    string `json:"title,omitempty"`
	Stars    int    `json:"stars,omitempty"`
	Strong   bool   `json:"strong"`
	Source   string `json:"source,omitempty"`
	Artifact string `json:"artifact,omitempty"`
}

type AppleCVEPublicResearch struct {
	CVEID           string                       `json:"cve_id"`
	SourceURL       string                       `json:"source_url"`
	FetchedAt       string                       `json:"fetched_at"`
	RawSHA256       string                       `json:"raw_sha256"`
	Schema          int                          `json:"schema"`
	Generated       string                       `json:"generated,omitempty"`
	Links           []AppleCVEPublicResearchLink `json:"links,omitempty"`
	POCCount        int                          `json:"poc_count,omitempty"`
	StrongPOCCount  int                          `json:"strong_poc_count,omitempty"`
	WriteupCount    int                          `json:"writeup_count,omitempty"`
	SlidesCount     int                          `json:"slides_count,omitempty"`
	SuspiciousCount int                          `json:"suspicious_count,omitempty"`
}

type AppleCVEPublicResearchSyncOptions struct {
	URL    string
	DryRun bool
}

type AppleCVEPublicResearchSyncResult struct {
	URL       string                   `json:"url"`
	Fetched   int                      `json:"fetched"`
	Stored    int                      `json:"stored"`
	Pruned    int                      `json:"pruned,omitempty"`
	DryRun    bool                     `json:"dry_run,omitempty"`
	Generated string                   `json:"generated,omitempty"`
	RawSHA256 string                   `json:"raw_sha256"`
	Rows      []AppleCVEPublicResearch `json:"rows,omitempty"`
}

type appleCVEPublicResearchDB struct {
	Meta struct {
		Generated string `json:"generated"`
		Source    string `json:"source"`
		Schema    int    `json:"schema"`
	} `json:"meta"`
	CVEs     []string          `json:"cves"`
	Research []json.RawMessage `json:"research"`
}

type appleCVEPublicResearchAPIIndex struct {
	Years []string          `json:"years"`
	Files map[string]string `json:"files"`
}

type appleCVEPublicResearchAPIRow struct {
	CVE      string `json:"cve"`
	Research []struct {
		Kind  string `json:"kind"`
		URL   string `json:"url"`
		Title string `json:"title"`
	} `json:"research"`
}

func (s *AppleCVEStore) ensurePublicResearchTable() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS apple_cve_public_research (
	cve_id TEXT PRIMARY KEY,
	source_url TEXT NOT NULL DEFAULT '',
	fetched_at TEXT NOT NULL DEFAULT '',
	raw_sha256 TEXT NOT NULL DEFAULT '',
	schema_version INTEGER NOT NULL DEFAULT 0,
	generated TEXT NOT NULL DEFAULT '',
	links TEXT NOT NULL DEFAULT '[]',
	poc_count INTEGER NOT NULL DEFAULT 0,
	strong_poc_count INTEGER NOT NULL DEFAULT 0,
	writeup_count INTEGER NOT NULL DEFAULT 0,
	slides_count INTEGER NOT NULL DEFAULT 0,
	suspicious_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_apple_cve_public_research_poc ON apple_cve_public_research(strong_poc_count, poc_count);
`)
	return err
}

func (s *AppleCVEStore) SyncPublicResearch(ctx context.Context, opts AppleCVEPublicResearchSyncOptions) (*AppleCVEPublicResearchSyncResult, error) {
	if s == nil && !opts.DryRun {
		return nil, fmt.Errorf("apple CVE store is nil")
	}
	rawURL := strings.TrimSpace(opts.URL)
	if rawURL == "" {
		rawURL = DefaultAppleCVEPublicResearchURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/javascript, application/json;q=0.9")
	req.Header.Set("User-Agent", "APPLEWORM-Autonomous/1.0 public-CVE-research-intake")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	rows, generated, rawSHA, err := ParseAppleCVEPublicResearch(body, rawURL)
	if err != nil {
		return s.syncPublicResearchAPI(ctx, rawURL, body, opts.DryRun)
	}
	return s.storePublicResearchRows(ctx, rawURL, generated, rawSHA, rows, opts.DryRun)
}

func (s *AppleCVEStore) storePublicResearchRows(ctx context.Context, rawURL, generated, rawSHA string, rows []AppleCVEPublicResearch, dryRun bool) (*AppleCVEPublicResearchSyncResult, error) {
	result := &AppleCVEPublicResearchSyncResult{
		URL:       rawURL,
		Fetched:   len(rows),
		DryRun:    dryRun,
		Generated: generated,
		RawSHA256: rawSHA,
	}
	if dryRun {
		result.Rows = rows
		return result, nil
	}
	for _, row := range rows {
		if err := s.StorePublicResearch(ctx, row); err != nil {
			return result, err
		}
		result.Stored++
	}
	pruned, err := s.prunePublicResearchNotInSnapshot(ctx, rawURL, rawSHA)
	if err != nil {
		return result, err
	}
	result.Pruned = pruned
	return result, nil
}

func (s *AppleCVEStore) syncPublicResearchAPI(ctx context.Context, indexURL string, indexBody []byte, dryRun bool) (*AppleCVEPublicResearchSyncResult, error) {
	var index appleCVEPublicResearchAPIIndex
	if err := json.Unmarshal(bytes.TrimSpace(indexBody), &index); err != nil {
		return nil, err
	}
	if len(index.Files) == 0 {
		return nil, fmt.Errorf("apple-cve.com API index has no files")
	}
	indexSHA := sha256.Sum256(indexBody)
	result := &AppleCVEPublicResearchSyncResult{
		URL:       indexURL,
		DryRun:    dryRun,
		RawSHA256: hex.EncodeToString(indexSHA[:]),
	}
	client := &http.Client{Timeout: 30 * time.Second}
	for _, year := range index.Years {
		ref := strings.TrimSpace(index.Files[year])
		if ref == "" {
			continue
		}
		fileURL := resolveAppleCVEPublicResearchFileURL(indexURL, ref)
		body, err := fetchAppleCVEPublicResearchURL(ctx, client, fileURL)
		if err != nil {
			return result, err
		}
		rows, rawSHA, err := ParseAppleCVEPublicResearchAPIYear(body, fileURL)
		if err != nil {
			return result, err
		}
		result.Fetched += len(rows)
		if dryRun {
			result.Rows = append(result.Rows, rows...)
			continue
		}
		for _, row := range rows {
			if err := s.StorePublicResearch(ctx, row); err != nil {
				return result, err
			}
			result.Stored++
		}
		pruned, err := s.prunePublicResearchNotInSnapshot(ctx, fileURL, rawSHA)
		if err != nil {
			return result, err
		}
		result.Pruned += pruned
	}
	return result, nil
}

func fetchAppleCVEPublicResearchURL(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, application/javascript;q=0.9")
	req.Header.Set("User-Agent", "APPLEWORM-Autonomous/1.0 public-CVE-research-intake")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func ParseAppleCVEPublicResearch(body []byte, sourceURL string) ([]AppleCVEPublicResearch, string, string, error) {
	trimmed := bytes.TrimSpace(body)
	trimmed = bytes.TrimPrefix(trimmed, []byte("window.APPLE_CVE_DB="))
	trimmed = bytes.TrimSuffix(trimmed, []byte(";"))
	var db appleCVEPublicResearchDB
	if err := json.Unmarshal(trimmed, &db); err != nil {
		return nil, "", "", err
	}
	if db.Meta.Schema != 1 {
		return nil, "", "", fmt.Errorf("unsupported apple-cve.com schema %d", db.Meta.Schema)
	}
	sum := sha256.Sum256(body)
	rawSHA := hex.EncodeToString(sum[:])
	fetchedAt := time.Now().UTC().Format(time.RFC3339)
	limit := len(db.CVEs)
	if len(db.Research) < limit {
		limit = len(db.Research)
	}
	rows := make([]AppleCVEPublicResearch, 0)
	for i := 0; i < limit; i++ {
		cveID, err := NormalizeVulnLookupCVEID(db.CVEs[i])
		if err != nil {
			continue
		}
		links := parseAppleCVEPublicResearchLinks(db.Research[i])
		if len(links) == 0 {
			continue
		}
		row := AppleCVEPublicResearch{
			CVEID:     cveID,
			SourceURL: sourceURL,
			FetchedAt: fetchedAt,
			RawSHA256: rawSHA,
			Schema:    db.Meta.Schema,
			Generated: db.Meta.Generated,
			Links:     links,
		}
		row.computeCounts()
		rows = append(rows, row)
	}
	return rows, db.Meta.Generated, rawSHA, nil
}

func ParseAppleCVEPublicResearchAPIYear(body []byte, sourceURL string) ([]AppleCVEPublicResearch, string, error) {
	var apiRows []appleCVEPublicResearchAPIRow
	if err := json.Unmarshal(bytes.TrimSpace(body), &apiRows); err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(body)
	rawSHA := hex.EncodeToString(sum[:])
	fetchedAt := time.Now().UTC().Format(time.RFC3339)
	rows := make([]AppleCVEPublicResearch, 0)
	for _, apiRow := range apiRows {
		cveID, err := NormalizeVulnLookupCVEID(apiRow.CVE)
		if err != nil {
			continue
		}
		links := make([]AppleCVEPublicResearchLink, 0, len(apiRow.Research))
		for _, rawLink := range apiRow.Research {
			link := AppleCVEPublicResearchLink{
				Kind:   strings.TrimSpace(rawLink.Kind),
				URL:    strings.TrimSpace(rawLink.URL),
				Title:  strings.TrimSpace(rawLink.Title),
				Strong: true,
			}
			if link.Kind == "" || link.URL == "" {
				continue
			}
			links = append(links, link)
		}
		if len(links) == 0 {
			continue
		}
		row := AppleCVEPublicResearch{
			CVEID:     cveID,
			SourceURL: sourceURL,
			FetchedAt: fetchedAt,
			RawSHA256: rawSHA,
			Schema:    2,
			Links:     links,
		}
		row.computeCounts()
		rows = append(rows, row)
	}
	return rows, rawSHA, nil
}

func resolveAppleCVEPublicResearchFileURL(indexURL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if u, err := url.Parse(ref); err == nil && u.IsAbs() {
		return u.String()
	}
	base, err := url.Parse(indexURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return ref
	}
	cleanRef := strings.TrimPrefix(ref, "/")
	return (&url.URL{Scheme: base.Scheme, Host: base.Host, Path: "/" + cleanRef}).String()
}

func parseAppleCVEPublicResearchLinks(raw json.RawMessage) []AppleCVEPublicResearchLink {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("0")) || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	var tuples []json.RawMessage
	if err := json.Unmarshal(raw, &tuples); err != nil {
		return nil
	}
	out := make([]AppleCVEPublicResearchLink, 0, len(tuples))
	for _, tupleRaw := range tuples {
		link, ok := parseAppleCVEPublicResearchLink(tupleRaw)
		if ok {
			out = append(out, link)
		}
	}
	return out
}

func parseAppleCVEPublicResearchLink(raw json.RawMessage) (AppleCVEPublicResearchLink, bool) {
	var fields []json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) < 7 {
		return AppleCVEPublicResearchLink{}, false
	}
	var kindID int
	var url, title, source, artifact string
	var stars int
	var strongInt int
	_ = json.Unmarshal(fields[0], &kindID)
	_ = json.Unmarshal(fields[1], &url)
	_ = json.Unmarshal(fields[2], &title)
	_ = json.Unmarshal(fields[3], &stars)
	_ = json.Unmarshal(fields[4], &strongInt)
	_ = json.Unmarshal(fields[5], &source)
	_ = json.Unmarshal(fields[6], &artifact)
	url = strings.TrimSpace(url)
	if url == "" {
		return AppleCVEPublicResearchLink{}, false
	}
	return AppleCVEPublicResearchLink{
		Kind:     appleCVEPublicResearchKind(kindID),
		URL:      url,
		Title:    strings.TrimSpace(title),
		Stars:    stars,
		Strong:   strongInt != 0,
		Source:   strings.TrimSpace(source),
		Artifact: strings.TrimSpace(artifact),
	}, true
}

func appleCVEPublicResearchKind(kindID int) string {
	switch kindID {
	case 0:
		return "poc"
	case 1:
		return "writeup"
	case 2:
		return "slides"
	default:
		return "unknown"
	}
}

func (r *AppleCVEPublicResearch) computeCounts() {
	if r == nil {
		return
	}
	r.POCCount = 0
	r.StrongPOCCount = 0
	r.WriteupCount = 0
	r.SlidesCount = 0
	r.SuspiciousCount = 0
	for _, link := range r.Links {
		switch strings.ToLower(strings.TrimSpace(link.Kind)) {
		case "poc":
			r.POCCount++
			if link.Strong {
				r.StrongPOCCount++
			}
		case "writeup":
			if link.Strong {
				r.WriteupCount++
			}
		case "slides":
			if link.Strong {
				r.SlidesCount++
			}
		}
		if strings.EqualFold(strings.TrimSpace(link.Artifact), "binary") {
			r.SuspiciousCount++
		}
	}
}

func (s *AppleCVEStore) StorePublicResearch(ctx context.Context, research AppleCVEPublicResearch) error {
	if s == nil {
		return fmt.Errorf("apple CVE store is nil")
	}
	cveID, err := NormalizeVulnLookupCVEID(research.CVEID)
	if err != nil {
		return err
	}
	research.CVEID = cveID
	if strings.TrimSpace(research.FetchedAt) == "" {
		research.FetchedAt = time.Now().UTC().Format(time.RFC3339)
	}
	research.computeCounts()
	links, err := json.Marshal(research.Links)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO apple_cve_public_research (
	cve_id, source_url, fetched_at, raw_sha256, schema_version, generated, links,
	poc_count, strong_poc_count, writeup_count, slides_count, suspicious_count
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cve_id) DO UPDATE SET
	source_url=excluded.source_url,
	fetched_at=excluded.fetched_at,
	raw_sha256=excluded.raw_sha256,
	schema_version=excluded.schema_version,
	generated=excluded.generated,
	links=excluded.links,
	poc_count=excluded.poc_count,
	strong_poc_count=excluded.strong_poc_count,
	writeup_count=excluded.writeup_count,
	slides_count=excluded.slides_count,
	suspicious_count=excluded.suspicious_count`,
		research.CVEID, research.SourceURL, research.FetchedAt, research.RawSHA256, research.Schema, research.Generated, string(links),
		research.POCCount, research.StrongPOCCount, research.WriteupCount, research.SlidesCount, research.SuspiciousCount)
	return err
}

func (s *AppleCVEStore) prunePublicResearchNotInSnapshot(ctx context.Context, sourceURL, rawSHA string) (int, error) {
	if s == nil {
		return 0, fmt.Errorf("apple CVE store is nil")
	}
	sourceURL = strings.TrimSpace(sourceURL)
	rawSHA = strings.TrimSpace(rawSHA)
	if sourceURL == "" || rawSHA == "" {
		return 0, nil
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM apple_cve_public_research WHERE source_url = ? AND raw_sha256 <> ?`, sourceURL, rawSHA)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *AppleCVEStore) LookupPublicResearch(ctx context.Context, cveID string) (*AppleCVEPublicResearch, error) {
	if s == nil {
		return nil, fmt.Errorf("apple CVE store is nil")
	}
	cveID, err := NormalizeVulnLookupCVEID(cveID)
	if err != nil {
		return nil, err
	}
	var out AppleCVEPublicResearch
	var links string
	err = s.db.QueryRowContext(ctx, `
SELECT cve_id, source_url, fetched_at, raw_sha256, schema_version, generated, links,
	poc_count, strong_poc_count, writeup_count, slides_count, suspicious_count
FROM apple_cve_public_research WHERE cve_id=?`, cveID).Scan(
		&out.CVEID, &out.SourceURL, &out.FetchedAt, &out.RawSHA256, &out.Schema, &out.Generated, &links,
		&out.POCCount, &out.StrongPOCCount, &out.WriteupCount, &out.SlidesCount, &out.SuspiciousCount)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") || errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(links), &out.Links)
	return &out, nil
}

func (s *AppleCVEStore) attachPublicResearch(ctx context.Context, rows []AppleCVEMatrixRow) error {
	if s == nil || len(rows) == 0 {
		return nil
	}
	byCVE := map[string][]int{}
	var cveIDs []string
	for i, row := range rows {
		cveID, err := NormalizeVulnLookupCVEID(row.CVEID)
		if err != nil {
			continue
		}
		if len(byCVE[cveID]) == 0 {
			cveIDs = append(cveIDs, cveID)
		}
		byCVE[cveID] = append(byCVE[cveID], i)
	}
	for start := 0; start < len(cveIDs); start += 500 {
		end := start + 500
		if end > len(cveIDs) {
			end = len(cveIDs)
		}
		if err := s.attachPublicResearchChunk(ctx, rows, byCVE, cveIDs[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func (s *AppleCVEStore) attachPublicResearchChunk(ctx context.Context, rows []AppleCVEMatrixRow, byCVE map[string][]int, cveIDs []string) error {
	if len(cveIDs) == 0 {
		return nil
	}
	placeholders := make([]string, len(cveIDs))
	args := make([]any, len(cveIDs))
	for i, cveID := range cveIDs {
		placeholders[i] = "?"
		args[i] = cveID
	}
	q := `SELECT cve_id, source_url, fetched_at, raw_sha256, schema_version, generated, links,
	poc_count, strong_poc_count, writeup_count, slides_count, suspicious_count
FROM apple_cve_public_research WHERE cve_id IN (` + strings.Join(placeholders, ",") + `)`
	rs, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return nil
		}
		return err
	}
	defer rs.Close()
	for rs.Next() {
		var out AppleCVEPublicResearch
		var links string
		if err := rs.Scan(&out.CVEID, &out.SourceURL, &out.FetchedAt, &out.RawSHA256, &out.Schema, &out.Generated, &links,
			&out.POCCount, &out.StrongPOCCount, &out.WriteupCount, &out.SlidesCount, &out.SuspiciousCount); err != nil {
			return err
		}
		_ = json.Unmarshal([]byte(links), &out.Links)
		for _, idx := range byCVE[out.CVEID] {
			research := out
			rows[idx].PublicResearch = &research
		}
	}
	return rs.Err()
}

func AppleCVEPublicResearchPriorityBoost(row AppleCVEMatrixRow) int {
	r := row.PublicResearch
	if r == nil {
		return 0
	}
	boost := 0
	if r.StrongPOCCount > 0 {
		boost += 14
	} else if r.POCCount > 0 {
		boost += 4
	}
	if r.WriteupCount > 0 {
		boost += 5
	}
	if r.SlidesCount > 0 {
		boost += 2
	}
	if r.SuspiciousCount > 0 && r.StrongPOCCount == 0 {
		boost -= 4
	}
	if boost < 0 {
		return 0
	}
	if boost > 18 {
		return 18
	}
	return boost
}

func AppleCVEPublicResearchHasPOC(row AppleCVEMatrixRow) bool {
	r := row.PublicResearch
	if r == nil {
		return false
	}
	return r.StrongPOCCount > 0 || r.POCCount > 0
}

func AppleCVEPublicResearchPOCURLs(row AppleCVEMatrixRow) []string {
	r := row.PublicResearch
	if r == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	appendMatching := func(strongOnly bool) {
		for _, link := range r.Links {
			if !strings.EqualFold(strings.TrimSpace(link.Kind), "poc") {
				continue
			}
			if strongOnly && !link.Strong {
				continue
			}
			u := strings.TrimSpace(link.URL)
			if u == "" || seen[u] {
				continue
			}
			seen[u] = true
			out = append(out, u)
		}
	}
	appendMatching(true)
	appendMatching(false)
	return out
}
