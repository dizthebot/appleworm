package intelligence

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestParseAppleCVEPublicResearchDBJS(t *testing.T) {
	body := []byte(`window.APPLE_CVE_DB={"meta":{"generated":"2026-10-02T11:21:19+00:00","source":"https://support.apple.com/en-us/100100","schema":1},"cves":["CVE-2026-84543","CVE-2026-43786"],"research":[[[0,"https://github.com/petermalone/CVE-2026-84543","Technical PoC CVE-2026-84543",37,1,"GitHub PoC-in-GitHub","code"],[1,"https://www.zerodayinitiative.com/blog/2026/9/16/the-apple-security-update-review-for-september-2026","ZDI review",0,1,"ZDI blog",""]],0]};`)

	rows, generated, sha, err := ParseAppleCVEPublicResearch(body, "https://apple-cve.com/data/db.js")
	if err != nil {
		t.Fatal(err)
	}
	if generated != "2026-10-02T11:21:19+00:00" || sha == "" {
		t.Fatalf("bad provenance generated=%q sha=%q", generated, sha)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want 1: %+v", len(rows), rows)
	}
	got := rows[0]
	if got.CVEID != "CVE-2026-84543" || got.POCCount != 1 || got.StrongPOCCount != 1 || got.WriteupCount != 1 {
		t.Fatalf("bad parsed counts: %+v", got)
	}
	if got.Links[0].Kind != "poc" || !got.Links[0].Strong || got.Links[0].Artifact != "code" {
		t.Fatalf("bad poc link tuple: %+v", got.Links[0])
	}
}

func TestAppleCVEMatrixAttachesPublicResearch(t *testing.T) {
	ctx := context.Background()
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-84543",
		AdvisoryURL: "https://support.apple.com/en-us/149035",
		ReleaseName: "macOS 27",
		ReleaseDate: "2026-09-14",
		Product:     "macOS",
		Version:     "27",
		Component:   "SMB",
		Impact:      "A remote attacker may be able to cause arbitrary code execution",
		Description: "test fixture",
		Status:      "needs-diff",
		Priority:    120,
		LeadKey:     "apple-cve-cve-2026-84543-macos-27-smb",
		UpdatedAt:   time.Now(),
	}
	if err := store.UpsertMatrixRow(ctx, row); err != nil {
		t.Fatal(err)
	}
	if err := store.StorePublicResearch(ctx, AppleCVEPublicResearch{
		CVEID:     "CVE-2026-84543",
		SourceURL: DefaultAppleCVEPublicResearchURL,
		Schema:    1,
		Generated: "2026-10-02T11:21:19+00:00",
		Links: []AppleCVEPublicResearchLink{{
			Kind:     "poc",
			URL:      "https://github.com/petermalone/CVE-2026-84543",
			Title:    "Technical PoC CVE-2026-84543",
			Stars:    37,
			Strong:   true,
			Source:   "GitHub PoC-in-GitHub",
			Artifact: "code",
		}},
	}); err != nil {
		t.Fatal(err)
	}

	rows, err := store.Matrix(ctx, AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want 1: %+v", len(rows), rows)
	}
	if rows[0].PublicResearch == nil || rows[0].PublicResearch.StrongPOCCount != 1 {
		t.Fatalf("public research not attached: %+v", rows[0])
	}
	if urls := AppleCVEPublicResearchPOCURLs(rows[0]); len(urls) != 1 || urls[0] != "https://github.com/petermalone/CVE-2026-84543" {
		t.Fatalf("typed PoC URLs=%v, want public PoC URL", urls)
	}
	if boost := AppleCVEPublicResearchPriorityBoost(rows[0]); boost != 14 {
		t.Fatalf("boost=%d, want 14", boost)
	}
}

func TestSyncAppleCVEPublicResearchAPIIndex(t *testing.T) {
	ctx := context.Background()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/index.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"years":["2026"],"count":1,"files":{"2026":"api/cves-2026.json"}}`))
	})
	mux.HandleFunc("/api/cves-2026.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"cve":"CVE-2026-86950","research":[{"kind":"poc","title":"Technical PoC","url":"https://github.com/example/CVE-2026-86950"},{"kind":"writeup","title":"Analysis","url":"https://example.com/writeup"}]}]`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	result, err := store.SyncPublicResearch(ctx, AppleCVEPublicResearchSyncOptions{
		URL: server.URL + "/api/index.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Fetched != 1 || result.Stored != 1 {
		t.Fatalf("sync result fetched/stored=%d/%d, want 1/1", result.Fetched, result.Stored)
	}
	got, err := store.LookupPublicResearch(ctx, "CVE-2026-86950")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.POCCount != 1 || got.StrongPOCCount != 1 || got.WriteupCount != 1 {
		t.Fatalf("bad stored public research: %+v", got)
	}
	if got.SourceURL != server.URL+"/api/cves-2026.json" || got.RawSHA256 == "" {
		t.Fatalf("bad source provenance: %+v", got)
	}
}
