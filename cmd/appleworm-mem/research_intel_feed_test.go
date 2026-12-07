package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestAppleCVEResearchFeedRetiresOnlyEvaluatedClosedMissReviews(t *testing.T) {
	directory := t.TempDir()
	store, err := intelligence.NewAppleCVEStore(filepath.Join(directory, "cves.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	row := intelligence.AppleCVEMatrixRow{
		CVEID: "CVE-2026-90001", AdvisoryURL: "https://support.apple.com/en-us/900001",
		ReleaseName: "macOS test", Product: "macOS", Version: "26.6", Component: "Kernel",
		Status: "covered", MissReviewStatus: "required",
	}
	outside := row
	outside.CVEID = "CVE-2026-90002"
	outside.Product = "iOS"
	outside.ReleaseName = "iOS test"
	for _, fixture := range []intelligence.AppleCVEMatrixRow{row, outside} {
		if err := store.UpsertMatrixRow(ctx, fixture); err != nil {
			t.Fatal(err)
		}
	}
	opts := appleCVEResearchFeedSyncOptions{
		ManifestPath: filepath.Join(directory, "intel.json"), LedgerPath: filepath.Join(directory, "ledger.json"),
	}
	initial, err := syncAppleCVEResearchIntelFeed(ctx, store, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(initial.NewCues) != 2 {
		t.Fatalf("initial cues=%+v, want both miss reviews", initial.NewCues)
	}
	const prescribedKey = "kernel-reviewed:exact-obligation"
	if err := os.WriteFile(filepath.Join(directory, "reachable.tsv"), []byte("fixture\t"+prescribedKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkMissReview(ctx, "", row.CVEID, "", row.Product, "", "complete", "already-found", "no-change-justified", "regression fixture reviewed", "reachable.tsv", prescribedKey, directory); err != nil {
		t.Fatal(err)
	}
	opts.Product = "macOS"
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := syncAppleCVEResearchIntelFeed(ctx, store, opts); err != nil {
			t.Fatal(err)
		}
		manifest, err := intelligence.LoadResearchIntel(opts.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if len(manifest.Cues) != 1 || manifest.Cues[0].ID != "apple-cve-miss-review-cve-2026-90002-ios-26-6-kernel" {
			t.Fatalf("attempt %d cues=%+v, want only unexamined iOS cue", attempt, manifest.Cues)
		}
	}
}

func TestResearchIntelExistingCueURLs(t *testing.T) {
	manifest := &intelligence.ResearchIntelManifest{
		Cues: []intelligence.ResearchIntelCue{
			{ID: "a", URLs: []string{"https://example.test/a", "https://example.test/a2"}},
			{ID: "b", URLs: []string{"  https://example.test/b  "}},
			{ID: "c"},
		},
	}
	seen := researchIntelExistingCueURLs(manifest)
	if !seen["https://example.test/a"] {
		t.Error("expected a")
	}
	if !seen["https://example.test/b"] {
		t.Error("expected trimmed b")
	}
	if len(seen) != 3 {
		t.Errorf("seen count=%d", len(seen))
	}
}

func TestResearchIntelFeedSourcesToManifestSources(t *testing.T) {
	in := []intelligence.ResearchIntelFeedSource{
		{ID: "s1", Name: "One", URL: "https://one", Type: "rss", ManifestType: "public-research", Trust: "high", Refresh: "stable", Tags: []string{"a"}, Notes: "note"},
	}
	out := feedSourcesToManifestSources(in)
	if len(out) != 1 {
		t.Fatalf("out=%d", len(out))
	}
	if out[0].ID != "s1" || out[0].Type != "public-research" || out[0].Trust != "high" || out[0].Refresh != "stable" {
		t.Errorf("source mismatch: %+v", out[0])
	}
}

func TestResearchIntelFeedCLIDryRun(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?>
<rss version="2.0"><channel>
<item>
  <title>Kernel memory disclosure in cd9660</title>
  <link>https://security.example.test/2026/64698</link>
  <description>A kernel memory disclosure in cd9660 ISO parser.</description>
</item>
</channel></rss>`))
	}))
	defer server.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "feeds.json")
	writeTestFile(t, cfgPath, `{
  "sources": [
    {"id": "cli-rss", "name": "CLI RSS", "url": "`+server.URL+`", "type": "rss", "trust": "high"}
  ]
}`)

	out := captureStdout(t, func() {
		cmdResearchIntelFeed([]string{"-config", cfgPath, "-dry-run"}, &intelligence.ResearchIntelManifest{})
	})
	if !strings.Contains(out, "cd9660") {
		t.Errorf("dry-run output missing cue title: %s", out)
	}
	if !strings.Contains(out, "component=\"cd9660\"") {
		t.Errorf("dry-run output missing component: %s", out)
	}
	if !strings.Contains(out, "new cue(s)") {
		t.Errorf("dry-run output missing summary: %s", out)
	}
}

func TestResearchIntelFeedCLIWritesOutAndLedger(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <title>MapKit sandbox escape</title>
    <link href="https://security.example.test/2026/64738"/>
    <summary>App Sandbox escape via Maps/MapKit confused deputy.</summary>
    <published>2026-06-02T00:00:00Z</published>
  </entry>
</feed>`))
	}))
	defer server.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "feeds.json")
	outPath := filepath.Join(dir, "out.json")
	ledgerPath := filepath.Join(dir, "ledger.json")
	writeTestFile(t, cfgPath, `{
  "sources": [
    {"id": "cli-atom", "name": "CLI Atom", "url": "`+server.URL+`", "type": "atom", "trust": "high"}
  ]
}`)

	captureStdout(t, func() {
		cmdResearchIntelFeed([]string{"-config", cfgPath, "-out", outPath, "-ledger", ledgerPath}, &intelligence.ResearchIntelManifest{})
	})

	outRaw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest intelligence.ResearchIntelManifest
	if err := json.Unmarshal(outRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cues) != 1 {
		t.Fatalf("cues=%d want 1", len(manifest.Cues))
	}
	if manifest.Cues[0].Component != "Maps" {
		t.Errorf("component=%q want Maps", manifest.Cues[0].Component)
	}
	if err := manifest.Validate(); err != nil {
		t.Fatal(err)
	}

	ledgerRaw, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	var ledger intelligence.ResearchIntelRefreshLedger
	if err := json.Unmarshal(ledgerRaw, &ledger); err != nil {
		t.Fatal(err)
	}
	if len(ledger.Entries) != 1 {
		t.Fatalf("ledger entries=%d", len(ledger.Entries))
	}
	if ledger.Entries[0].HumanApproved {
		t.Error("ledger entry should not be human-approved")
	}
	if len(ledger.Entries[0].ExtractedCues) != 1 {
		t.Errorf("extracted cues=%v", ledger.Entries[0].ExtractedCues)
	}
}

func TestResearchIntelFeedCLIDedupFromManifest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?>
<rss version="2.0"><channel>
<item><title>Old</title><link>https://example.test/old</link><description>x</description></item>
<item><title>New</title><link>https://example.test/new</link><description>y</description></item>
</channel></rss>`))
	}))
	defer server.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "feeds.json")
	outPath := filepath.Join(dir, "out.json")
	writeTestFile(t, cfgPath, `{
  "sources": [
    {"id": "dedup-rss", "name": "Dedup RSS", "url": "`+server.URL+`", "type": "rss", "trust": "medium"}
  ]
}`)

	existing := &intelligence.ResearchIntelManifest{
		Cues: []intelligence.ResearchIntelCue{
			{ID: "existing", URLs: []string{"https://example.test/old"}},
		},
	}

	captureStdout(t, func() {
		cmdResearchIntelFeed([]string{"-config", cfgPath, "-out", outPath}, existing)
	})

	outRaw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest intelligence.ResearchIntelManifest
	if err := json.Unmarshal(outRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cues) != 1 {
		t.Fatalf("cues=%d want 1", len(manifest.Cues))
	}
	if manifest.Cues[0].Title != "New" {
		t.Errorf("title=%q want New", manifest.Cues[0].Title)
	}
}

func TestAppleCVESyncUpsertsResearchIntelFeedByDefault(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`
<html><body><table>
<tr><th>Name and information link</th><th>Available for</th><th>Release date</th></tr>
<tr><td><a href="/advisory">macOS Tahoe 26.6</a></td><td>macOS Tahoe</td><td>28 Jul 2026</td></tr>
</table></body></html>`))
	})
	mux.HandleFunc("/advisory", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`
<html><body>
<h1>About the security content of macOS Tahoe 26.6</h1>
<h2>macOS Tahoe 26.6</h2>
<p>Released July 28, 2026</p>
<h3>WebKit</h3>
<p>Available for: macOS Tahoe</p>
<p>Impact: Processing maliciously crafted web content may lead to arbitrary code execution</p>
<p>Description: A memory corruption issue was addressed with improved checks.</p>
<p>CVE-2026-64731: Example Researcher</p>
</body></html>`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	dir := t.TempDir()
	t.Setenv("APPLEWORM_INTEL_DB", filepath.Join(dir, "cve.db"))
	t.Setenv("APPLEWORM_RESEARCH_INTEL", filepath.Join(dir, "apple_research_intel.json"))
	t.Setenv("APPLEWORM_RESEARCH_INTEL_REFRESH_LEDGER", filepath.Join(dir, "apple_research_refresh_ledger.json"))

	out := captureStdout(t, func() {
		cmdAppleCVEs([]string{"sync", "-index-url", server.URL + "/index", "-product", "macOS", "-limit-releases", "1", "-cvss=false"})
	})
	if !strings.Contains(out, "apple-cves feed:") {
		t.Fatalf("sync output missing feed summary:\n%s", out)
	}
	manifest, err := intelligence.LoadResearchIntel(filepath.Join(dir, "apple_research_intel.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cues) != 2 {
		t.Fatalf("manifest cues=%d want 2: %+v", len(manifest.Cues), manifest.Cues)
	}
	seenVariant := false
	seenMissReview := false
	for _, cue := range manifest.Cues {
		switch cue.ID {
		case "apple-cve-variant-cve-2026-64731-macos-26-6-webkit":
			seenVariant = strings.Contains(cue.ArtifactRequirement, "CVE-specific changed leaf")
		case "apple-cve-miss-review-cve-2026-64731-macos-26-6-webkit":
			seenMissReview = strings.Contains(cue.ArtifactRequirement, "typed root-cause")
		}
	}
	if !seenVariant || !seenMissReview {
		t.Fatalf("generated cues=%+v", manifest.Cues)
	}
	ledger, err := intelligence.LoadResearchIntelRefreshLedger(filepath.Join(dir, "apple_research_refresh_ledger.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.Entries) != 1 || !ledger.Entries[0].MachineGenerated || len(ledger.Entries[0].ExtractedCues) != 2 {
		t.Fatalf("ledger=%+v", ledger)
	}
}

// The scheduled discovery path: -merge must append newly discovered items to the on-disk
// manifest (not the caller's in-memory copy), leave curated rows untouched, record the fetch
// in the refresh ledger, and dedupe on the next pass.
func TestResearchIntelFeedCLIMergeAppendsDiscoveredRepoToManifestAndLedger(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"full_name":"IvanIVGrozny/iOS27.0.1-SPTM-Research","html_url":"https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research","description":"Summary of the SPTM research on iOS 27.0.1, iPhone Air","fork":false,"created_at":"2026-10-21T10:44:59Z"}]}`))
	}))
	defer server.Close()

	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "apple_research_intel.json")
	ledgerPath := filepath.Join(dir, "apple_research_refresh_ledger.json")
	t.Setenv("APPLEWORM_RESEARCH_INTEL", manifestPath)
	t.Setenv("APPLEWORM_RESEARCH_INTEL_REFRESH_LEDGER", ledgerPath)
	writeTestFile(t, manifestPath, `{"version":"1","sources":[{"id":"curated","name":"Curated","url":"https://example.test/c","type":"official-advisory","trust":"high","refresh":"stable"}],"cues":[{"id":"curated-cue","title":"Curated","status":"needs-diff","priority":90,"component":"WebKit","artifact_requirement":"Gate-0","source_ids":["curated"],"urls":["https://example.test/c/1"]}]}`)
	cfgPath := filepath.Join(dir, "feeds.json")
	writeTestFile(t, cfgPath, `{"sources":[{"id":"github-search-test","name":"GitHub search","url":"`+server.URL+`/search/repositories?q=sptm","type":"github-search","trust":"low","refresh":"feed-ingest","cue_tags":["github-search","unvetted-external"]}]}`)

	for run := 0; run < 2; run++ {
		captureStdout(t, func() {
			cmdResearchIntelFeed([]string{"-config", cfgPath, "-merge"}, &intelligence.ResearchIntelManifest{})
		})
	}

	manifest, err := intelligence.LoadResearchIntel(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Cues) != 2 {
		t.Fatalf("cues=%d want 2 (curated + one discovered, second pass deduped): %+v", len(manifest.Cues), manifest.Cues)
	}
	if manifest.Cues[0].ID != "curated-cue" || manifest.Cues[0].Status != "needs-diff" {
		t.Fatalf("curated cue changed: %+v", manifest.Cues[0])
	}
	discovered := manifest.Cues[1]
	if len(discovered.URLs) != 1 || discovered.URLs[0] != "https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research" {
		t.Fatalf("discovered cue=%+v", discovered)
	}
	if len(manifest.Sources) != 2 || manifest.Sources[1].ID != "github-search-test" {
		t.Fatalf("sources=%+v", manifest.Sources)
	}
	ledger, err := intelligence.LoadResearchIntelRefreshLedger(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.Entries) != 1 {
		t.Fatalf("ledger=%+v", ledger)
	}
	row := ledger.Entries[0]
	if row.SourceID != "github-search-test" || !row.MachineGenerated || len(row.ExtractedCues) != 1 || row.ExtractedCues[0] != discovered.ID {
		t.Fatalf("ledger row=%+v", row)
	}
}

// The projection lane (`apple-cves` rows -> apple-cve-matrix cues) is a DERIVED CACHE of the CVE
// store. It shipped reachable only from `apple-cves sync`, whose only scheduler
// (overseer advisoryIngestAutoSync) early-returns when the advisory index is neither missing nor
// stale. On M2 that gate was CLOSED (missing=0 stale=0) while cve.db kept advancing, so the
// manifest stopped reprojecting for hours: 179 cues sat at the old generator status (new) while
// their rows had moved to `diffed` (projecting to researching). `research-intel leads` filters on
// that status, so the drift silently changed the queue.
//
// This asserts the CLI projection lane is exercisable on its own (not only inside a network
// `sync`) and that it reconciles an EXISTING cue's status from its row, which is the part a
// "new cues only" reader would miss.
func TestResearchIntelFeedAppleCVEsProjectionReconcilesExistingCueStatus(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "apple_research_intel.json")
	ledgerPath := filepath.Join(dir, "apple_research_refresh_ledger.json")
	t.Setenv("APPLEWORM_INTEL_DB", filepath.Join(dir, "cve.db"))
	t.Setenv("APPLEWORM_RESEARCH_INTEL", manifestPath)
	t.Setenv("APPLEWORM_RESEARCH_INTEL_REFRESH_LEDGER", ledgerPath)

	row := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-90001",
		AdvisoryURL:  "https://support.apple.com/en-us/1",
		ReleaseName:  "macOS Tahoe 27.2",
		Product:      "macOS",
		Version:      "27.2",
		Component:    "Kernel",
		Category:     "memory-corruption",
		Status:       "diffed",
		Priority:     120,
		TargetImages: []string{"macos-27.2"},
		LeadKey:      "apple-cve-cve-2026-90001-macos-27-2-kernel",
	}
	seedAppleCVERow(t, dir, row)

	cueID := "apple-cve-variant-cve-2026-90001-macos-27-2-kernel"

	// Pre-seed the manifest holding the STALE generator status, exactly as drift leaves it.
	// The generator source must already be declared: a projection rewrites an EXISTING derived
	// cache, it does not mint the source row anew on every pass.
	writeTestFile(t, manifestPath, `{"version":"1","sources":[{"id":"curated","name":"Curated","url":"https://example.test/c","type":"official-advisory","trust":"high","refresh":"stable"},{"id":"apple-cve-matrix","name":"Apple CVE matrix","url":"https://example.test/m","type":"sqlite-feed","trust":"primary-structured","refresh":"after-apple-cves-sync"}],"cues":[{"id":"`+cueID+`","title":"stale","status":"new","priority":10,"component":"Kernel","artifact_requirement":"Gate-0","source_ids":["apple-cve-matrix"],"urls":["https://example.test/c/1"]}]}`)

	captureStdout(t, func() {
		cmdResearchIntelFeed([]string{"-source", "apple-cves"}, &intelligence.ResearchIntelManifest{})
	})

	manifest, err := intelligence.LoadResearchIntel(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var got *intelligence.ResearchIntelCue
	for i := range manifest.Cues {
		if manifest.Cues[i].ID == cueID {
			got = &manifest.Cues[i]
		}
	}
	if got == nil {
		t.Fatalf("projection dropped the existing cue %s; cues=%d", cueID, len(manifest.Cues))
	}
	if got.Status != "researching" {
		t.Errorf("existing cue status=%q want researching (reconciled from row status=diffed); the projection must rewrite owned cues, not only add new ones", got.Status)
	}
	if len(manifest.Sources) < 2 {
		t.Errorf("projection must declare the generator source alongside curated ones; sources=%d", len(manifest.Sources))
	}
}

// The scheduled projector must report the CHURN it caused, not just rows read. A pass that
// rewrites 179 existing cues while adding 0 new ones reported only `cues=...` before, which is
// the silent fingerprint that let this rot for hours.
func TestResearchIntelFeedAppleCVEsProjectionReportsUpdatedAndAdded(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "apple_research_intel.json")
	t.Setenv("APPLEWORM_INTEL_DB", filepath.Join(dir, "cve.db"))
	t.Setenv("APPLEWORM_RESEARCH_INTEL", manifestPath)
	t.Setenv("APPLEWORM_RESEARCH_INTEL_REFRESH_LEDGER", filepath.Join(dir, "ledger.json"))

	row := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-90002",
		AdvisoryURL:  "https://support.apple.com/en-us/2",
		ReleaseName:  "macOS Tahoe 27.2",
		Product:      "macOS",
		Version:      "27.2",
		Component:    "Kernel",
		Category:     "memory-corruption",
		Status:       "diffed",
		Priority:     120,
		TargetImages: []string{"macos-27.2"},
		LeadKey:      "apple-cve-cve-2026-90002-macos-27-2-kernel",
	}
	seedAppleCVERow(t, dir, row)
	writeTestFile(t, manifestPath, `{"version":"1","sources":[],"cues":[]}`)

	out := captureStdout(t, func() {
		cmdResearchIntelFeed([]string{"-source", "apple-cves", "-json"}, &intelligence.ResearchIntelManifest{})
	})
	var doc map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &doc); err != nil {
		t.Fatalf("projection JSON unparseable: %v\n%s", err, out)
	}
	if _, ok := doc["cues_added"]; !ok {
		t.Errorf("projection JSON missing cues_added: %v", doc)
	}
	if _, ok := doc["cues_updated"]; !ok {
		t.Errorf("projection JSON missing cues_updated: %v", doc)
	}
}
