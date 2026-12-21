package intelligence

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseRSSFeed(t *testing.T) {
	body := `<?xml version="1.0"?>
<rss version="2.0">
  <channel>
    <item>
      <title>cd9660 Kernel Memory Disclosure</title>
      <link>https://security.example.test/2026/64698</link>
      <description>A memory disclosure bug in <b>cd9660</b> ISO parser.</description>
      <category>kernel</category>
      <category>memory disclosure</category>
      <pubDate>Mon, 01 Jun 2026 00:00:00 GMT</pubDate>
    </item>
    <item>
      <title>Maps Sandbox Escape</title>
      <link>https://security.example.test/2026/64738</link>
      <description>App Sandbox escape via MapKit confused deputy.</description>
    </item>
  </channel>
</rss>`
	items := parseRSSFeed([]byte(body))
	if len(items) != 2 {
		t.Fatalf("items=%d want 2", len(items))
	}
	if items[0].Title != "cd9660 Kernel Memory Disclosure" {
		t.Errorf("title=%q want cd9660 Kernel Memory Disclosure", items[0].Title)
	}
	if items[0].Link != "https://security.example.test/2026/64698" {
		t.Errorf("link=%q", items[0].Link)
	}
	if !strings.Contains(items[0].Summary, "cd9660") {
		t.Errorf("summary stripped HTML: %q", items[0].Summary)
	}
	if len(items[0].Categories) != 2 {
		t.Errorf("categories=%v", items[0].Categories)
	}
	if items[1].Title != "Maps Sandbox Escape" {
		t.Errorf("title=%q", items[1].Title)
	}
}

func TestParseAtomFeed(t *testing.T) {
	body := `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <title>Apple MIE Exploitation Challenge</title>
    <link href="https://blog.calif.io/p/apple-mie-exploitation-challenge"/>
    <summary>PAC-MIE bypass writeup for Apple Silicon.</summary>
    <category term="exploit"/>
    <published>2026-07-01T00:00:00Z</published>
  </entry>
</feed>`
	items := parseAtomFeed([]byte(body))
	if len(items) != 1 {
		t.Fatalf("items=%d want 1", len(items))
	}
	if items[0].Title != "Apple MIE Exploitation Challenge" {
		t.Errorf("title=%q", items[0].Title)
	}
	if items[0].Link != "https://blog.calif.io/p/apple-mie-exploitation-challenge" {
		t.Errorf("link=%q", items[0].Link)
	}
	if items[0].Published != "2026-07-01T00:00:00Z" {
		t.Errorf("published=%q", items[0].Published)
	}
	if len(items[0].Categories) != 1 || items[0].Categories[0] != "exploit" {
		t.Errorf("categories=%v want [exploit]", items[0].Categories)
	}
}

func TestExtractPageFeedItem(t *testing.T) {
	html := `<!doctype html>
<html>
<head><title>Apple MIE Writeup</title></head>
<body>
<nav>Home About</nav>
<article class="post-content prose">
  <h1>Apple MIE Exploitation Challenge</h1>
  <p>This post describes a PAC bypass on Apple Silicon using the MIE exception model.</p>
  <p>We demonstrate arbitrary code execution from an unprivileged app.</p>
</article>
<footer>copyright</footer>
</body>
</html>`
	item, err := extractPageFeedItem([]byte(html), "https://blog.calif.io/p/apple-mie-exploitation-challenge")
	if err != nil {
		t.Fatal(err)
	}
	if item.Title != "Apple MIE Exploitation Challenge" {
		t.Errorf("title=%q want h1", item.Title)
	}
	if item.Link != "https://blog.calif.io/p/apple-mie-exploitation-challenge" {
		t.Errorf("link=%q", item.Link)
	}
	if !strings.Contains(item.Summary, "PAC bypass") {
		t.Errorf("summary missing content: %q", item.Summary)
	}
	if strings.Contains(item.Summary, "copyright") {
		t.Errorf("summary should exclude footer: %q", item.Summary)
	}
}

func TestFeedIngesterDedup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?>
<rss version="2.0"><channel>
<item><title>A</title><link>https://example.test/a</link><description>desc</description></item>
<item><title>B</title><link>https://example.test/b</link><description>desc</description></item>
</channel></rss>`))
	}))
	defer server.Close()

	cfg := &ResearchIntelFeedConfig{
		Sources: []ResearchIntelFeedSource{
			{ID: "dedup-test", Name: "Dedup", URL: server.URL, Type: "rss", Trust: "medium"},
		},
	}

	ingester := NewResearchIntelFeedIngester()
	ingester.ExistingCueURLs["https://example.test/a"] = true

	result, err := ingester.Ingest(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if result.SourcesFetched != 1 {
		t.Errorf("sources=%d", result.SourcesFetched)
	}
	if result.ItemsSeen != 2 {
		t.Errorf("items=%d", result.ItemsSeen)
	}
	if len(result.NewCues) != 1 {
		t.Fatalf("new cues=%d want 1", len(result.NewCues))
	}
	if result.NewCues[0].Title != "B" {
		t.Errorf("kept cue=%q want B", result.NewCues[0].Title)
	}
}

func TestScoreResearchIntelFeedCue(t *testing.T) {
	high := ResearchIntelCue{
		Title:     "Kernel PAC bypass sandbox escape",
		Component: "kernel",
		Boundary:  "unprivileged app to kernel",
		BugClass:  "memory corruption",
		Tags:      []string{"feed"},
		URLs:      []string{"https://example.test/1"},
	}
	low := ResearchIntelCue{
		Title:     "Some notes",
		Component: "Apple",
		Boundary:  "local app to Apple service",
		BugClass:  "unknown",
		Tags:      []string{"feed"},
		URLs:      []string{"https://example.test/2"},
	}
	if s := ScoreResearchIntelFeedCue(high); s < 70 {
		t.Errorf("high score=%.0f", s)
	}
	if s := ScoreResearchIntelFeedCue(low); s > 40 {
		t.Errorf("low score=%.0f", s)
	}
}

func TestFeedCueComponentInference(t *testing.T) {
	cases := []struct {
		text      string
		component string
		bugClass  string
	}{
		{"cd9660 kernel memory disclosure", "cd9660", "kernel memory disclosure"},
		{"MapKit sandbox escape via confused deputy", "Maps", "sandbox escape"},
		{"IOHIDFamily use-after-free in queue token", "IOHIDFamily", "memory corruption"},
		{"WebKit heap overflow in JavaScriptCore", "WebKit", "memory corruption"},
		{"WebKit iCloud Private Relay proxy bypass DNS leak", "WebKit", "privacy bypass"},
		{"GCD XPC race condition in dispatch queue authorization", "XPC / libdispatch", "race condition"},
		{"Apple Intelligence PCC token replay data leak", "Apple Intelligence / PCC", "credential leak"},
		{"Siri Shortcuts lock-state Face ID race condition", "Siri / Shortcuts", "privacy bypass"},
		{"DifferentialPrivacy framework secure aggregation exposes pre-aggregation private data", "DifferentialPrivacy.framework", "privacy bypass"},
		{"ARIstoteles baseband CommCenter remote code execution attack surface", "CommCenter / ARI / baseband", "remote code execution"},
		{"Find My offline finding tracker brute-force privacy bypass", "Find My / Offline Finding", "privacy bypass"},
		{"Endpoint Security authorization deadline caching pitfall", "EndpointSecurity", "auth bypass"},
		{"Passwords.app plaintext iCloud secrets in Keychain memory", "Keychain / Passwords", "credential leak"},
		{"Archive Utility drag and drop TCC bypass", "Archive Utility / BOM", "privacy bypass"},
		{"Memory Laundering via Metal GPU visibility gap", "Metal / GPU", "unknown"},
		{"unknown generic text", "Apple", "unknown"},
	}
	for _, tc := range cases {
		comp := inferFeedComponent(tc.text)
		if comp != tc.component {
			t.Errorf("inferFeedComponent(%q)=%q want %q", tc.text, comp, tc.component)
		}
		bc := inferFeedBugClass(tc.text)
		if bc != tc.bugClass {
			t.Errorf("inferFeedBugClass(%q)=%q want %q", tc.text, bc, tc.bugClass)
		}
	}
}

func TestLoadSaveResearchIntelFeedConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "feeds.json")
	cfg := &ResearchIntelFeedConfig{
		Sources: []ResearchIntelFeedSource{
			{
				ID:            "calif",
				Name:          "Calif.io",
				URL:           "https://blog.calif.io/p/apple-mie-exploitation-challenge",
				Type:          "page",
				ManifestType:  "public-research",
				Trust:         "high",
				Refresh:       "stable",
				Tags:          []string{"source-inventory", "conference"},
				CueTags:       []string{"mie", "pac"},
				ItemMatchAny:  []string{"apple", "macos"},
				ItemMatchAll:  []string{"mie"},
				ItemRejectAny: []string{"windows"},
				MinScore:      55,
				Notes:         "note",
			},
		},
	}
	if err := SaveResearchIntelFeedConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadResearchIntelFeedConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Sources) != 1 {
		t.Fatalf("sources=%d", len(loaded.Sources))
	}
	if loaded.Sources[0].ID != "calif" {
		t.Errorf("id=%q", loaded.Sources[0].ID)
	}
	source := loaded.Sources[0]
	if source.ManifestType != "public-research" || source.Refresh != "stable" || source.MinScore != 55 {
		t.Errorf("source policy fields not preserved: %+v", source)
	}
	if len(source.CueTags) != 2 || source.CueTags[0] != "mie" || len(source.ItemMatchAny) != 2 || len(source.ItemMatchAll) != 1 || len(source.ItemRejectAny) != 1 {
		t.Errorf("source filter fields not preserved: %+v", source)
	}
	if loaded.Version != "1" {
		t.Errorf("version=%q", loaded.Version)
	}
}

func TestFeedIngesterSourcePolicyFiltersMixedFeed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?>
<rss version="2.0"><channel>
<item>
  <title>macOS WebKit Private Relay leak</title>
  <link>https://security.example.test/apple</link>
  <description>Safari WebKit privacy bypass leaks real IP despite proxy settings.</description>
</item>
<item>
  <title>Windows kernel exploit</title>
  <link>https://security.example.test/windows</link>
  <description>Kernel RCE in Windows.</description>
</item>
<item>
  <title>Linux cloud auth bypass</title>
  <link>https://security.example.test/linux</link>
  <description>Cloud identity issue unrelated to Apple.</description>
</item>
</channel></rss>`))
	}))
	defer server.Close()

	cfg := &ResearchIntelFeedConfig{
		Sources: []ResearchIntelFeedSource{{
			ID:            "mixed-conf",
			Name:          "Mixed conference",
			URL:           server.URL,
			Type:          "rss",
			Trust:         "high",
			Tags:          []string{"apple", "kernel", "conference"},
			CueTags:       []string{"apple-public-intel", "webkit"},
			ItemMatchAny:  []string{"apple", "macos", "ios", "webkit", "safari", "tcc"},
			ItemRejectAny: []string{"windows", "linux"},
			MinScore:      45,
		}},
	}
	ingester := NewResearchIntelFeedIngester()
	result, err := ingester.Ingest(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.NewCues) != 1 {
		t.Fatalf("cues=%d want 1: %+v", len(result.NewCues), result.NewCues)
	}
	cue := result.NewCues[0]
	if cue.Title != "macOS WebKit Private Relay leak" {
		t.Fatalf("kept cue=%q", cue.Title)
	}
	if researchIntelCueHasTagForTest(cue, "kernel") || researchIntelCueHasTagForTest(cue, "conference") {
		t.Fatalf("source inventory tags leaked into cue routing tags: %+v", cue.Tags)
	}
	if !researchIntelCueHasTagForTest(cue, "webkit") {
		t.Fatalf("cue_tags missing from cue: %+v", cue.Tags)
	}
}

func TestResearchIntelFeedIngestProducesValidManifest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/atom+xml")
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <title>cd9660 Kernel Memory Disclosure</title>
    <link href="https://security.example.test/2026/64698"/>
    <summary>Kernel memory disclosure in cd9660 ISO 9660 parser.</summary>
    <published>2026-06-01T00:00:00Z</published>
  </entry>
</feed>`))
	}))
	defer server.Close()

	cfg := &ResearchIntelFeedConfig{
		Sources: []ResearchIntelFeedSource{
			{ID: "atom-test", Name: "Atom Test", URL: server.URL, Type: "atom", Trust: "high"},
		},
	}
	ingester := NewResearchIntelFeedIngester()
	result, err := ingester.Ingest(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.NewCues) != 1 {
		t.Fatalf("cues=%d want 1", len(result.NewCues))
	}
	cue := result.NewCues[0]
	if cue.Component != "cd9660" {
		t.Errorf("component=%q want cd9660", cue.Component)
	}
	if cue.BugClass != "kernel memory disclosure" {
		t.Errorf("bugClass=%q", cue.BugClass)
	}
	if !strings.Contains(cue.Boundary, "kernel") {
		t.Errorf("boundary=%q", cue.Boundary)
	}

	manifest := ResearchIntelManifest{
		Version: "1",
		Sources: feedSourcesToManifestSourcesForTest(cfg.Sources),
		Cues:    result.NewCues,
	}
	if err := manifest.Validate(); err != nil {
		t.Fatal(err)
	}

	raw, _ := json.MarshalIndent(result.Ledger, "", "  ")
	if !strings.Contains(string(raw), "human_approved") {
		t.Errorf("ledger missing human_approved: %s", raw)
	}
}

func TestAppleCVEResearchIntelFeedGeneratesStructuredVariantCue(t *testing.T) {
	rows := []AppleCVEMatrixRow{{
		CVEID:           "CVE-2026-64731",
		AdvisoryURL:     "https://support.apple.com/en-us/128067",
		ReleaseName:     "macOS Tahoe 26.6",
		Product:         "macOS",
		Version:         "26.6",
		Component:       "WebKit",
		Category:        "memory_corruption",
		VulnClass:       "memory safety",
		TargetImages:    []string{"/System/Library/Frameworks/WebKit.framework/WebKit"},
		Status:          "needs-diff",
		StatusSubstatus: "queued-diff",
		StatusReason:    "awaiting variant diff inputs",
		Priority:        80,
		LeadKey:         "apple-cve-cve-2026-64731-macos-26-6-webkit",
	}}
	for i := range rows {
		rows[i] = appleCVEMissReviewCompleteFixture(rows[i])
	}

	result := AppleCVEResearchIntelFromRows(rows, AppleCVEResearchIntelOptions{})
	if result.RowsSeen != 1 || len(result.NewCues) != 1 || result.Unclassified != 0 {
		t.Fatalf("result=%+v, want one classified cue", result)
	}
	cue := result.NewCues[0]
	if cue.ID != "apple-cve-variant-cve-2026-64731-macos-26-6-webkit" {
		t.Fatalf("cue id=%q", cue.ID)
	}
	if cue.Status != "new" || cue.Component != "WebKit" || cue.BugClass != "memory_corruption/memory safety" {
		t.Fatalf("cue=%+v", cue)
	}
	for _, tag := range []string{"apple-cve", "variant-hunt", "patch-diff", "memory-corruption", "status-needs-diff", "substatus-queued-diff"} {
		if !researchIntelCueHasTagForTest(cue, tag) {
			t.Fatalf("cue tags=%v missing %q", cue.Tags, tag)
		}
	}
	if !strings.Contains(cue.ArtifactRequirement, "CVE-specific changed leaf") || !strings.Contains(cue.ArtifactRequirement, "Gate-0") {
		t.Fatalf("artifact requirement too weak: %q", cue.ArtifactRequirement)
	}
	if len(result.Ledger.Entries) != 1 || !result.Ledger.Entries[0].MachineGenerated {
		t.Fatalf("ledger=%+v, want machine-generated source row", result.Ledger)
	}
}

func TestAppleCVEResearchIntelFeedCarriesPublicPOCRefreshContract(t *testing.T) {
	row := appleCVEMissReviewCompleteFixture(AppleCVEMatrixRow{
		CVEID:           "CVE-2026-84543",
		AdvisoryURL:     "https://support.apple.com/en-us/149035",
		ReleaseName:     "macOS 15.8",
		Product:         "macOS",
		Version:         "15.8",
		Component:       "SMB",
		Category:        "memory_corruption",
		VulnClass:       "memory safety",
		TargetImages:    []string{"com.apple.filesystems.smbfs"},
		Status:          "needs-diff",
		StatusSubstatus: "queued-diff",
		StatusReason:    "awaiting variant diff inputs",
		Priority:        100,
		LeadKey:         "apple-cve-cve-2026-84543-macos-15-8-smb",
		PublicResearch: &AppleCVEPublicResearch{
			CVEID:          "CVE-2026-84543",
			StrongPOCCount: 1,
			POCCount:       1,
			Links: []AppleCVEPublicResearchLink{{
				Kind:   "poc",
				URL:    "https://github.com/petermalone/CVE-2026-84543",
				Strong: true,
			}},
		},
	})

	result := AppleCVEResearchIntelFromRows([]AppleCVEMatrixRow{row}, AppleCVEResearchIntelOptions{})
	if len(result.NewCues) != 1 {
		t.Fatalf("cues=%+v, want one variant cue", result.NewCues)
	}
	cue := result.NewCues[0]
	for _, u := range []string{"https://support.apple.com/en-us/149035", "https://github.com/petermalone/CVE-2026-84543"} {
		if !researchIntelStringSliceContainsForTest(cue.URLs, u) {
			t.Fatalf("cue urls=%v missing %q", cue.URLs, u)
		}
	}
	for _, tag := range []string{"public-poc", "strong-public-poc"} {
		if !researchIntelCueHasTagForTest(cue, tag) {
			t.Fatalf("cue tags=%v missing %q", cue.Tags, tag)
		}
	}
	if !strings.Contains(cue.ArtifactRequirement, "refresh the public PoC against the current target") {
		t.Fatalf("cue artifact requirement missing PoC refresh contract: %q", cue.ArtifactRequirement)
	}
}

func TestAppleCVEResearchIntelFeedConsumesVulnLookupAsTriageSignal(t *testing.T) {
	row := appleCVEMissReviewCompleteFixture(AppleCVEMatrixRow{
		CVEID:           "CVE-2026-70002",
		AdvisoryURL:     "https://support.apple.com/enriched",
		ReleaseName:     "macOS Tahoe 26.6",
		Product:         "macOS",
		Version:         "26.6",
		Component:       "Kernel",
		Category:        "memory_corruption",
		VulnClass:       "kernel memory corruption",
		TargetImages:    []string{"com.apple.kernel"},
		Status:          "needs-diff",
		StatusSubstatus: "queued-diff",
		StatusReason:    "awaiting variant diff inputs",
		Priority:        80,
		LeadKey:         "apple-cve-cve-2026-70002-macos-26-6-kernel",
		VulnLookup: &VulnLookupEnrichment{
			CVEID:             "CVE-2026-70002",
			SourceURL:         "https://vulnerability.circl.lu/api/vulnerability/CVE-2026-70002",
			ExternalCVSSScore: 9.8,
			KEVCount:          1,
			SightingCount:     1,
			EPSSPercentile:    0.96,
		},
	})

	result := AppleCVEResearchIntelFromRows([]AppleCVEMatrixRow{row}, AppleCVEResearchIntelOptions{})
	if len(result.NewCues) != 1 {
		t.Fatalf("cues=%+v, want one variant cue", result.NewCues)
	}
	cue := result.NewCues[0]
	if cue.Priority <= row.Priority {
		t.Fatalf("cue priority %.0f did not consume vulnlookup boost from base %.0f", cue.Priority, row.Priority)
	}
	if !reflect.DeepEqual(cue.URLs, []string{"https://support.apple.com/enriched", "https://vulnerability.circl.lu/api/vulnerability/CVE-2026-70002"}) {
		t.Fatalf("cue urls=%v", cue.URLs)
	}
	if !strings.Contains(cue.ArtifactRequirement, "Gate-0 runtime artifact") {
		t.Fatalf("vulnlookup weakened artifact requirement: %q", cue.ArtifactRequirement)
	}
}

func TestAppleCVEResearchIntelFeedRoutesUnclassifiedToOverseer(t *testing.T) {
	rows := []AppleCVEMatrixRow{{
		CVEID:           "CVE-2026-69999",
		AdvisoryURL:     "https://support.apple.com/en-us/example",
		Product:         "macOS",
		Version:         "26.6",
		Component:       "NewSubsystem",
		Category:        "other",
		VulnClass:       "unknown",
		Status:          "unmapped",
		StatusSubstatus: "unclassified-taxonomy",
		StatusReason:    "LLM taxonomy feed required",
		LeadKey:         "apple-cve-cve-2026-69999-macos-26-6-newsubsystem",
	}}
	for i := range rows {
		rows[i] = appleCVEMissReviewCompleteFixture(rows[i])
	}

	result := AppleCVEResearchIntelFromRows(rows, AppleCVEResearchIntelOptions{})
	if result.Unclassified != 1 || len(result.NewCues) != 1 {
		t.Fatalf("result=%+v, want unclassified repair cue", result)
	}
	cue := result.NewCues[0]
	if cue.ID != "apple-cve-taxonomy-repair-cve-2026-69999-macos-26-6-newsubsystem" {
		t.Fatalf("cue id=%q", cue.ID)
	}
	if cue.Status != "needs-run" || cue.BugClass != "taxonomy repair" || !strings.Contains(cue.Boundary, "taxonomy control plane") {
		t.Fatalf("cue=%+v", cue)
	}
	for _, tag := range []string{"overseer-repair", "unclassified-taxonomy", "structured-taxonomy"} {
		if !researchIntelCueHasTagForTest(cue, tag) {
			t.Fatalf("cue tags=%v missing %q", cue.Tags, tag)
		}
	}
	if !strings.Contains(cue.ArtifactRequirement, "source patch") || !strings.Contains(cue.ArtifactRequirement, "without substring-based queue gates") {
		t.Fatalf("repair artifact requirement=%q", cue.ArtifactRequirement)
	}
}

func TestAppleCVEResearchIntelFeedSkipsBlockedRows(t *testing.T) {
	rows := []AppleCVEMatrixRow{
		{
			CVEID:           "CVE-2026-70001",
			AdvisoryURL:     "https://support.apple.com/en-us/example",
			Product:         "macOS",
			Version:         "26.6",
			Component:       "WebKit",
			Category:        "sandbox_escape",
			VulnClass:       "sandbox escape",
			Status:          "deferred",
			StatusSubstatus: "blocked",
			StatusReason:    "missing exact cache",
			Priority:        100,
			LeadKey:         "apple-cve-cve-2026-70001-macos-26-6-webkit",
		},
		{
			CVEID:           "CVE-2026-70002",
			AdvisoryURL:     "https://support.apple.com/en-us/example",
			Product:         "macOS",
			Version:         "26.6",
			Component:       "Kernel",
			Category:        "privilege_escalation",
			VulnClass:       "kernel",
			Status:          "needs-diff",
			StatusSubstatus: "missing-version-cache",
			StatusReason:    "blocker=missing input/cache",
			Priority:        100,
			LeadKey:         "apple-cve-cve-2026-70002-macos-26-6-kernel",
		},
		{
			CVEID:           "CVE-2026-70003",
			AdvisoryURL:     "https://support.apple.com/en-us/example",
			Product:         "macOS",
			Version:         "26.6",
			Component:       "PackageKit",
			Category:        "privilege_escalation",
			VulnClass:       "auth bypass",
			Status:          "needs-diff",
			StatusSubstatus: "queued-diff",
			StatusReason:    "exact staged variant inputs are cache-ready",
			Priority:        100,
			LeadKey:         "apple-cve-cve-2026-70003-macos-26-6-packagekit",
		},
	}
	for i := range rows {
		rows[i] = appleCVEMissReviewCompleteFixture(rows[i])
	}

	result := AppleCVEResearchIntelFromRows(rows, AppleCVEResearchIntelOptions{})
	if len(result.NewCues) != 1 || result.NewCues[0].ID != "apple-cve-variant-cve-2026-70003-macos-26-6-packagekit" {
		t.Fatalf("cues=%+v, want only cache-ready actionable CVE cue", result.NewCues)
	}
}

func TestAppleCVEResearchIntelFeedRoutesHistoricalVictimBlocker(t *testing.T) {
	rows := []AppleCVEMatrixRow{{
		CVEID:           "CVE-2026-43655",
		AdvisoryURL:     "https://support.apple.com/en-us/127115",
		ReleaseName:     "macOS Tahoe 26.5",
		Product:         "macOS",
		Version:         "26.5",
		Component:       "IOSurfaceAccelerator",
		Category:        "memory_corruption",
		VulnClass:       "memory safety",
		TargetImages:    []string{"com.apple.driver.AppleM2ScalerCSCDriver"},
		Status:          "deferred",
		StatusSubstatus: "historical-victim-required",
		StatusReason:    "exact affected build 25E253 victim lane absent",
		Priority:        110,
		LeadKey:         "apple-cve-cve-2026-43655-macos-26-5-iosurfaceaccelerator",
	}}
	for i := range rows {
		rows[i] = appleCVEMissReviewCompleteFixture(rows[i])
	}

	result := AppleCVEResearchIntelFromRows(rows, AppleCVEResearchIntelOptions{})
	if len(result.NewCues) != 1 {
		t.Fatalf("cues=%+v, want one historical-victim cue", result.NewCues)
	}
	cue := result.NewCues[0]
	if cue.ID != "apple-cve-historical-victim-cve-2026-43655-macos-26-5-iosurfaceaccelerator" {
		t.Fatalf("cue id=%q", cue.ID)
	}
	if cue.Status != "needs-run" || !strings.Contains(cue.HarnessIdea, "AppleM2ScalerCSCDriver") {
		t.Fatalf("cue=%+v", cue)
	}
	for _, tag := range []string{"historical-victim", "runtime-resource", "substatus-historical-victim-required"} {
		if !researchIntelCueHasTagForTest(cue, tag) {
			t.Fatalf("cue tags=%v missing %q", cue.Tags, tag)
		}
	}
	if strings.Contains(cue.ArtifactRequirement, "verification_target") {
		t.Fatalf("historical-victim cue must not ask to re-pin Tart verification_target: %q", cue.ArtifactRequirement)
	}
}

func TestResearchIntelGeneratedSourceUpsertPreservesManualCues(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "apple_research_intel.json")
	manifest := EmptyResearchIntelManifest()
	manifest.Sources = []ResearchIntelSource{{ID: "manual-source", Name: "Manual", URL: "https://example.test/manual", Type: "manual", Trust: "primary"}}
	source := AppleCVEResearchIntelSource(AppleCVEResearchIntelOptions{})
	manifest.Cues = []ResearchIntelCue{{
		ID:                  "manual-cue",
		Title:               "Manual cue",
		Component:           "ManualComponent",
		ArtifactRequirement: "Gate-0 runtime artifact proving the manual cue crosses a boundary",
		SourceIDs:           []string{"manual-source"},
	}, {
		ID:                  "manual-cue-with-cve-provenance",
		Title:               "Manual cue with CVE provenance",
		Component:           "ManualComponent",
		ArtifactRequirement: "Gate-0 runtime artifact proving the manual cue crosses a boundary",
		SourceIDs:           []string{"manual-source", source.ID},
	}}
	first := []ResearchIntelCue{{
		ID:                  "apple-cve-variant-one",
		Title:               "Generated one",
		Component:           "WebKit",
		ArtifactRequirement: "Gate-0 runtime artifact proving the generated cue crosses a boundary",
		SourceIDs:           []string{source.ID},
	}}
	if removed, added, err := manifest.UpsertGeneratedSource(source, first); err != nil || removed != 0 || added != 1 {
		t.Fatalf("first upsert removed=%d added=%d err=%v", removed, added, err)
	}
	second := []ResearchIntelCue{{
		ID:                  "apple-cve-variant-two",
		Title:               "Generated two",
		Component:           "Kernel",
		ArtifactRequirement: "Gate-0 runtime artifact proving the generated cue crosses a boundary",
		SourceIDs:           []string{source.ID},
	}}
	if removed, added, err := manifest.UpsertGeneratedSource(source, second); err != nil || removed != 1 || added != 1 {
		t.Fatalf("second upsert removed=%d added=%d err=%v", removed, added, err)
	}
	if err := SaveResearchIntel(manifestPath, manifest); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadResearchIntel(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Cues) != 3 {
		t.Fatalf("cues=%d want manual + replacement generated", len(loaded.Cues))
	}
	got := map[string]bool{}
	for _, cue := range loaded.Cues {
		got[cue.ID] = true
	}
	for _, want := range []string{"manual-cue", "manual-cue-with-cve-provenance", "apple-cve-variant-two"} {
		if !got[want] {
			t.Fatalf("cues=%+v, missing %q", loaded.Cues, want)
		}
	}
}

func TestResearchIntelMachineGeneratedLedgerAllowsEmptyExtraction(t *testing.T) {
	dir := t.TempDir()
	ledger := EmptyResearchIntelRefreshLedger()
	if err := ledger.UpsertRow(ResearchIntelRefreshRow{
		SourceID:         DefaultAppleCVEResearchSourceID,
		URL:              DefaultAppleCVEResearchSourceURL,
		LastFetched:      "2026-08-02T00:00:00Z",
		Trust:            "primary-structured",
		HumanApproved:    false,
		MachineGenerated: true,
	}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "apple_research_refresh_ledger.json")
	if err := SaveResearchIntelRefreshLedger(path, ledger); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadResearchIntelRefreshLedger(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Entries) != 1 || !loaded.Entries[0].MachineGenerated {
		t.Fatalf("ledger=%+v", loaded)
	}
}

func TestAppleCVEFeedCoversPreviousFiveReleaseShapesThroughSQLite(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	fixtures := []AppleCVEMatrixRow{
		{CVEID: "CVE-2026-64731", AdvisoryURL: "https://support.apple.com/26-6", ReleaseName: "macOS Tahoe 26.6", Product: "macOS", Version: "26.6", Component: "WebKit", Category: "memory_corruption", VulnClass: "memory safety", TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"}, Status: "needs-diff", Priority: 80, LeadKey: "apple-cve-cve-2026-64731-macos-26-6-webkit"},
		{CVEID: "CVE-2026-64001", AdvisoryURL: "https://support.apple.com/26-5-2", ReleaseName: "macOS Tahoe 26.5.2", Product: "macOS", Version: "26.5.2", Component: "Kernel", Category: "information_disclosure", VulnClass: "kernel memory disclosure", TargetImages: []string{"com.apple.kernel"}, Status: "needs-diff", Priority: 110, LeadKey: "apple-cve-cve-2026-64001-macos-26-5-2-kernel"},
		{CVEID: "CVE-2026-63001", AdvisoryURL: "https://support.apple.com/26-5", ReleaseName: "macOS Tahoe 26.5", Product: "macOS", Version: "26.5", Component: "PackageKit", Category: "privilege_escalation", VulnClass: "auth bypass", TargetImages: []string{"/System/Library/PrivateFrameworks/PackageKit.framework/PackageKit"}, Status: "diffed", Priority: 90, LeadKey: "apple-cve-cve-2026-63001-macos-26-5-packagekit"},
		{CVEID: "CVE-2026-62001", AdvisoryURL: "https://support.apple.com/15-7-7", ReleaseName: "macOS Sequoia 15.7.7", Product: "macOS", Version: "15.7.7", Component: "Wi-Fi", Category: "privilege_escalation", VulnClass: "kernel code execution", TargetImages: []string{"com.apple.iokit.IO80211Family"}, Status: "deferred", StatusReason: "blocker=missing input/cache", Priority: 100, LeadKey: "apple-cve-cve-2026-62001-macos-15-7-7-wi-fi"},
		{CVEID: "CVE-2026-61001", AdvisoryURL: "https://support.apple.com/15-7", ReleaseName: "macOS Sequoia 15.7", Product: "macOS", Version: "15.7", Component: "NewSubsystem", Category: "other", VulnClass: "unknown", Status: "unmapped", Priority: 20, LeadKey: "apple-cve-cve-2026-61001-macos-15-7-newsubsystem"},
	}
	for i := range fixtures {
		fixtures[i] = appleCVEMissReviewCompleteFixture(fixtures[i])
	}
	for _, row := range fixtures {
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "all", Limit: 10, NewestFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(fixtures) {
		t.Fatalf("rows=%d want %d", len(rows), len(fixtures))
	}
	for _, row := range rows {
		if strings.TrimSpace(row.Status) == "" || strings.TrimSpace(row.StatusSubstatus) == "" || strings.TrimSpace(row.StatusReason) == "" {
			t.Fatalf("row missing structured status context: %+v", row)
		}
	}
	result := AppleCVEResearchIntelFromRows(rows, AppleCVEResearchIntelOptions{})
	if len(result.NewCues) != len(fixtures)-1 || result.Unclassified != 1 {
		t.Fatalf("feed result cues=%d unclassified=%d want %d/1", len(result.NewCues), result.Unclassified, len(fixtures)-1)
	}
	foundRepair := false
	for _, cue := range result.NewCues {
		if researchIntelCueHasTagForTest(cue, "unclassified-taxonomy") && researchIntelCueHasTagForTest(cue, "overseer-repair") {
			foundRepair = true
		}
	}
	if !foundRepair {
		t.Fatalf("feed did not route unclassified row to overseer repair: %+v", result.NewCues)
	}
}

func TestAppleCVEResearchIntelFeedEmitsMissReviewAlongsideVariant(t *testing.T) {
	row := AppleCVEMatrixRow{
		CVEID:           "CVE-2026-64731",
		AdvisoryURL:     "https://support.apple.com/en-us/128067",
		ReleaseName:     "macOS Tahoe 26.6",
		Product:         "macOS",
		Version:         "26.6",
		Component:       "WebKit",
		Category:        "memory_corruption",
		VulnClass:       "memory safety",
		TargetImages:    []string{"/System/Library/Frameworks/WebKit.framework/WebKit"},
		Status:          "needs-diff",
		StatusSubstatus: "queued-diff",
		StatusReason:    "awaiting variant diff inputs",
		Priority:        80,
		LeadKey:         "apple-cve-cve-2026-64731-macos-26-6-webkit",
	}

	result := AppleCVEResearchIntelFromRows([]AppleCVEMatrixRow{row}, AppleCVEResearchIntelOptions{})
	if len(result.NewCues) != 2 {
		t.Fatalf("cues=%+v, want miss-review plus variant", result.NewCues)
	}
	got := map[string]ResearchIntelCue{}
	for _, cue := range result.NewCues {
		got[cue.ID] = cue
	}
	miss := got["apple-cve-miss-review-cve-2026-64731-macos-26-6-webkit"]
	if miss.ID == "" || !researchIntelCueHasTagForTest(miss, "miss-review") || !strings.Contains(miss.ArtifactRequirement, "typed root-cause") {
		t.Fatalf("miss-review cue=%+v", miss)
	}
	if got["apple-cve-variant-cve-2026-64731-macos-26-6-webkit"].ID == "" {
		t.Fatalf("variant cue missing: %+v", result.NewCues)
	}
}

func TestAppleCVEResearchIntelFeedEmitsMissReviewForTerminalRows(t *testing.T) {
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-64740",
		AdvisoryURL: "https://support.apple.com/en-us/128067",
		ReleaseName: "macOS Tahoe 26.6",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "Kernel",
		Category:    "privilege_escalation",
		VulnClass:   "kernel",
		Status:      "covered",
		Priority:    100,
		LeadKey:     "apple-cve-cve-2026-64740-macos-26-6-kernel",
	}

	result := AppleCVEResearchIntelFromRows([]AppleCVEMatrixRow{row}, AppleCVEResearchIntelOptions{})
	if len(result.NewCues) != 1 || result.NewCues[0].ID != "apple-cve-miss-review-cve-2026-64740-macos-26-6-kernel" {
		t.Fatalf("cues=%+v, want terminal miss-review cue only", result.NewCues)
	}
}

func TestAppleCVEResearchFeedRetiresOnlyExplicitlyClosedReviews(t *testing.T) {
	for _, status := range []string{"", "required", "in-progress", "complete", "not-applicable"} {
		t.Run(status, func(t *testing.T) {
			row := AppleCVEMatrixRow{CVEID: "CVE-2026-90001", Product: "macOS", Version: "26.6", Component: "Kernel", Status: "covered", MissReviewStatus: status}
			result := AppleCVEResearchIntelFromRows([]AppleCVEMatrixRow{row}, AppleCVEResearchIntelOptions{})
			wantRetired := status == "complete" || status == "not-applicable"
			retired := false
			for _, id := range result.RetiredCueIDs {
				if id == appleCVEResearchCueID(row, "miss-review") {
					retired = true
				}
			}
			if retired != wantRetired {
				t.Fatalf("retired=%v, want closed=%t", result.RetiredCueIDs, wantRetired)
			}
		})
	}
}

func appleCVEMissReviewCompleteFixture(row AppleCVEMatrixRow) AppleCVEMatrixRow {
	row.MissReviewStatus = "complete"
	row.MissReviewRootCause = "already-found"
	row.MissReviewAPPLEWORMChange = "no-change-justified"
	row.MissReviewEvidence = "test fixture already reviewed"
	return row
}

func researchIntelCueHasTagForTest(cue ResearchIntelCue, tag string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	for _, got := range cue.Tags {
		if strings.ToLower(strings.TrimSpace(got)) == tag {
			return true
		}
	}
	return false
}

func researchIntelStringSliceContainsForTest(values []string, want string) bool {
	for _, got := range values {
		if got == want {
			return true
		}
	}
	return false
}

func TestExampleAppleResearchFeedsConfigLoads(t *testing.T) {
	// Ensure the committed example feed config stays valid JSON and contains sources.
	// Tests may run from the package directory, so walk up to the repo root.
	path := DefaultAppleResearchFeedsPath
	for i := 0; i < 4 && path != ""; i++ {
		if _, err := os.Stat(path); err == nil {
			break
		}
		path = filepath.Join("..", path)
	}
	cfg, err := LoadResearchIntelFeedConfig(path)
	if err != nil {
		t.Fatalf("load example feeds config: %v", err)
	}
	if len(cfg.Sources) == 0 {
		t.Fatal("example feeds config has no sources")
	}
	for _, s := range cfg.Sources {
		if s.ID == "" || s.URL == "" || s.Type == "" {
			t.Fatalf("invalid source: %+v", s)
		}
	}
}

func feedSourcesToManifestSourcesForTest(sources []ResearchIntelFeedSource) []ResearchIntelSource {
	out := make([]ResearchIntelSource, 0, len(sources))
	for _, s := range sources {
		typ := strings.TrimSpace(s.ManifestType)
		if typ == "" {
			typ = s.Type
		}
		out = append(out, ResearchIntelSource{
			ID:      s.ID,
			Name:    s.Name,
			URL:     s.URL,
			Type:    typ,
			Trust:   s.Trust,
			Refresh: s.Refresh,
			Tags:    s.Tags,
			Notes:   s.Notes,
		})
	}
	return out
}

func TestFeedIngesterSkipsOfficialAdvisoryIndexCue(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>Apple security releases</title><style>.a{color:red}</style></head><body><main><h1>Apple security releases</h1><p>macOS 27.2 security content kernel sandbox escape memory corruption</p></main></body></html>`))
	}))
	defer server.Close()
	run := func(manifest string) *ResearchIntelFeedIngestResult {
		cfg := &ResearchIntelFeedConfig{Sources: []ResearchIntelFeedSource{
			{ID: "idx", Name: "Idx", URL: server.URL, Type: "page", Trust: "high", ManifestType: manifest},
		}}
		res, err := NewResearchIntelFeedIngester().Ingest(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	idx := run("official-advisory-index")
	if len(idx.NewCues) != 0 {
		t.Fatalf("advisory index emitted %d cues", len(idx.NewCues))
	}
	if len(idx.Ledger.Entries) != 1 {
		t.Fatalf("ledger row not kept: %d", len(idx.Ledger.Entries))
	}
	if other := run(""); len(other.Ledger.Entries) != 1 {
		t.Fatalf("non-index source ledger broken")
	}
}

func TestAppleCVEResearchIntelFromRowsDedupsCrossListedCueIDs(t *testing.T) {
	// A CVE cross-listed across two advisories (CVE-2026-114015 shipped in iOS
	// 150281 AND Safari 150293 on 2026-12-21) produces two matrix rows that collapse
	// to the SAME cue ID. The generator used to append both, so the merged manifest
	// held a duplicate cue ID, which Validate() rejects -- aborting `apple-cves sync`
	// with os.Exit(1) and blocking ingest of the whole 27.3.1 wave. The generator
	// must emit each cue ID at most once, and the merge must validate.
	row := appleCVEMissReviewCompleteFixture(AppleCVEMatrixRow{
		CVEID:           "CVE-2026-114015",
		AdvisoryURL:     "https://support.apple.com/en-us/150281",
		Product:         "macOS",
		Version:         "27.3.1",
		Component:       "boringssl",
		Category:        "other",
		VulnClass:       "mitm",
		Status:          "needs-diff",
		StatusSubstatus: "queued-diff",
		StatusReason:    "exact staged variant inputs are cache-ready",
		Priority:        90,
		LeadKey:         "apple-cve-cve-2026-114015-macos-27-3-1-boringssl",
	})
	row2 := row // same lead key, second advisory -> identical cue ID
	row2.AdvisoryURL = "https://support.apple.com/en-us/150293"

	result := AppleCVEResearchIntelFromRows([]AppleCVEMatrixRow{row, row2}, AppleCVEResearchIntelOptions{})

	counts := map[string]int{}
	for _, c := range result.NewCues {
		counts[c.ID]++
	}
	if len(counts) == 0 {
		t.Fatalf("generator emitted no cues for a cache-ready row; fixture/row shape changed")
	}
	for id, n := range counts {
		if n != 1 {
			t.Fatalf("cue ID %q emitted %d times; generator must dedup cross-listed rows", id, n)
		}
	}
	m := EmptyResearchIntelManifest()
	if _, _, _, err := m.MergeGeneratedSourceRetiring(result.Sources[0], result.NewCues, result.RetiredCueIDs); err != nil {
		t.Fatalf("merge/validate of deduped cross-listed cues failed (the sync-abort bug): %v", err)
	}
}
