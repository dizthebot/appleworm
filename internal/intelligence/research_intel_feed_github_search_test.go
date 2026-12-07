package intelligence

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Trimmed GET /search/repositories response: only the fields the ingester reads. The first
// row is the 2026-10-21 SPTM repo that APPLEWORM missed because no source could discover a new
// repository from an unknown author.
const gitHubSearchFixture = `{
  "total_count": 3,
  "incomplete_results": false,
  "items": [
    {"full_name": "IvanIVGrozny/iOS27.0.1-SPTM-Research",
     "html_url": "https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research",
     "description": "Summary of the SPTM research on iOS 27.0.1, iPhone Air",
     "fork": false, "created_at": "2026-10-21T10:44:59Z", "pushed_at": "2026-10-21T13:40:43Z",
     "topics": ["ios", "sptm"]},
    {"full_name": "someone/iOS27.0.1-SPTM-Research",
     "html_url": "https://github.com/someone/iOS27.0.1-SPTM-Research",
     "description": "Summary of the SPTM research on iOS 27.0.1, iPhone Air",
     "fork": true, "created_at": "2026-10-21T15:00:00Z", "pushed_at": "2026-10-21T15:00:00Z",
     "topics": []},
    {"full_name": "other/txm-notes",
     "html_url": "https://github.com/other/txm-notes",
     "description": null,
     "fork": false, "created_at": "2026-10-20T08:00:00Z", "pushed_at": "2026-10-20T08:00:00Z"}
  ]
}`

func TestFeedIngesterGitHubSearchTurnsNewReposIntoCues(t *testing.T) {
	var gotPath, gotQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(gitHubSearchFixture))
	}))
	defer server.Close()

	cfg := &ResearchIntelFeedConfig{Sources: []ResearchIntelFeedSource{{
		ID:      "github-search-monitors",
		Name:    "GitHub repository search",
		URL:     server.URL + "/search/repositories?q=sptm+in:name,description&sort=updated&order=desc",
		Type:    "github-search",
		Trust:   "low",
		CueTags: []string{"github-search", "unvetted-external"},
	}}}
	result, err := NewResearchIntelFeedIngester().Ingest(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("errors=%v", result.Errors)
	}
	if gotPath != "/search/repositories" || gotQuery != "sptm in:name,description" {
		t.Fatalf("request path=%q q=%q", gotPath, gotQuery)
	}
	// The fork carries the typed fork=true field and is not new research.
	if result.ItemsSeen != 2 {
		t.Fatalf("items=%d want 2 (fork skipped)", result.ItemsSeen)
	}
	if len(result.NewCues) != 2 {
		t.Fatalf("cues=%d want 2: %+v", len(result.NewCues), result.NewCues)
	}
	byURL := map[string]ResearchIntelCue{}
	for _, cue := range result.NewCues {
		byURL[cue.URLs[0]] = cue
	}
	sptm, ok := byURL["https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research"]
	if !ok {
		t.Fatalf("SPTM repo cue missing: %+v", result.NewCues)
	}
	if !strings.Contains(sptm.Title, "IvanIVGrozny/iOS27.0.1-SPTM-Research") {
		t.Errorf("title=%q", sptm.Title)
	}
	if !strings.Contains(sptm.HarnessIdea, "SPTM research on iOS 27.0.1") {
		t.Errorf("summary not carried: %q", sptm.HarnessIdea)
	}
	if len(sptm.SourceIDs) != 1 || sptm.SourceIDs[0] != "github-search-monitors" {
		t.Errorf("source_ids=%v", sptm.SourceIDs)
	}
	if !researchIntelCueHasTagForTest(sptm, "unvetted-external") {
		t.Errorf("tags=%v", sptm.Tags)
	}
	bare, ok := byURL["https://github.com/other/txm-notes"]
	if !ok || strings.TrimSpace(bare.Title) == "" {
		t.Fatalf("repo without description must still yield a titled cue: %+v", bare)
	}
	if len(result.Ledger.Entries) != 1 || len(result.Ledger.Entries[0].ExtractedCues) != 2 {
		t.Fatalf("ledger=%+v", result.Ledger)
	}
}

func TestFeedIngesterGitHubSearchRejectsNonSearchEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(gitHubSearchFixture))
	}))
	defer server.Close()

	cfg := &ResearchIntelFeedConfig{Sources: []ResearchIntelFeedSource{{
		ID:    "github-search-misconfigured",
		URL:   server.URL + "/repos/IvanIVGrozny/iOS27.0.1-SPTM-Research",
		Type:  "github-search",
		Trust: "low",
	}}}
	result, err := NewResearchIntelFeedIngester().Ingest(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.NewCues) != 0 {
		t.Fatalf("misconfigured source produced cues: %+v", result.NewCues)
	}
	if len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "/search/repositories") {
		t.Fatalf("errors=%v", result.Errors)
	}
}

func TestAppendFeedCuesKeepsCuratedSourcesAndCues(t *testing.T) {
	m := &ResearchIntelManifest{
		Version: "1",
		Sources: []ResearchIntelSource{{ID: "curated", Name: "Curated", URL: "https://example.test/curated", Type: "official-advisory", Trust: "high", Refresh: "stable"}},
		Cues: []ResearchIntelCue{{
			ID: "curated-cue", Title: "Curated", Status: "needs-diff", Component: "WebKit",
			ArtifactRequirement: "Gate-0", SourceIDs: []string{"curated"}, URLs: []string{"https://example.test/curated/1"},
		}},
	}
	sources := []ResearchIntelSource{
		// Same id as a curated source but different metadata: the curated entry must win.
		{ID: "curated", Name: "Feed copy", URL: "https://example.test/feed", Type: "page", Trust: "low"},
		{ID: "github-search-monitors", Name: "GitHub search", URL: "https://api.github.com/search/repositories?q=sptm", Type: "github-search", Trust: "low"},
	}
	cues := []ResearchIntelCue{
		{ID: "curated-cue", Title: "Feed rewrite", Status: "new", Component: "Apple", ArtifactRequirement: "x", SourceIDs: []string{"curated"}},
		{ID: "feed-github-search-monitors-1", Title: "IvanIVGrozny/iOS27.0.1-SPTM-Research", Status: "new", Component: "Apple", ArtifactRequirement: "Gate-0", SourceIDs: []string{"github-search-monitors"}, URLs: []string{"https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research"}},
	}
	sourcesAdded, cuesAdded, err := m.AppendFeedCues(sources, cues)
	if err != nil {
		t.Fatal(err)
	}
	if sourcesAdded != 1 || cuesAdded != 1 {
		t.Fatalf("sourcesAdded=%d cuesAdded=%d want 1/1", sourcesAdded, cuesAdded)
	}
	if m.Sources[0].Type != "official-advisory" || m.Sources[0].URL != "https://example.test/curated" {
		t.Fatalf("curated source overwritten: %+v", m.Sources[0])
	}
	if m.Cues[0].Title != "Curated" || m.Cues[0].Status != "needs-diff" {
		t.Fatalf("curated cue overwritten: %+v", m.Cues[0])
	}
	if len(m.Cues) != 2 || m.Cues[1].ID != "feed-github-search-monitors-1" {
		t.Fatalf("cues=%+v", m.Cues)
	}
	// A cue naming a source that is neither curated nor offered is rejected, not appended.
	if _, _, err := m.AppendFeedCues(nil, []ResearchIntelCue{{ID: "orphan", Title: "o", Component: "Apple", ArtifactRequirement: "x", SourceIDs: []string{"nowhere"}}}); err == nil {
		t.Fatal("orphan cue accepted")
	}
	if len(m.Cues) != 2 {
		t.Fatalf("failed append mutated manifest: %d cues", len(m.Cues))
	}
}

func TestMergeFeedLedgerRowsPreservesHumanApprovedRows(t *testing.T) {
	l := &ResearchIntelRefreshLedger{Version: "1", Entries: []ResearchIntelRefreshRow{{
		SourceID: "curated", URL: "https://example.test/curated", LastFetched: "2026-10-01T00:00:00Z",
		Trust: "high", ExtractedCues: []string{"curated-cue"}, HumanApproved: true,
	}}}
	rows := []ResearchIntelRefreshRow{
		{SourceID: "curated", URL: "https://example.test/feed", LastFetched: "2026-10-22T08:00:00Z", Trust: "low", ExtractedCues: []string{"feed-curated-2"}},
		// A dedup-only run extracts nothing; the row must still be recordable.
		{SourceID: "github-search-monitors", URL: "https://api.github.com/search/repositories?q=sptm", LastFetched: "2026-10-22T08:00:00Z", Trust: "low"},
	}
	if err := l.MergeFeedRows(rows); err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 2 {
		t.Fatalf("entries=%+v", l.Entries)
	}
	cur := l.Entries[0]
	if !cur.HumanApproved || cur.URL != "https://example.test/curated" || cur.Trust != "high" {
		t.Fatalf("human-approved row rewritten: %+v", cur)
	}
	if cur.LastFetched != "2026-10-22T08:00:00Z" || len(cur.ExtractedCues) != 2 {
		t.Fatalf("human-approved row did not record the fetch: %+v", cur)
	}
	gh := l.Entries[1]
	if !gh.MachineGenerated || gh.HumanApproved {
		t.Fatalf("feed row must be machine-generated: %+v", gh)
	}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
}
