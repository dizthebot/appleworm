package intelligence

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
)

func TestVulnLookupClientEnrichesPublicCVE(t *testing.T) {
	seenUserAgents := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUserAgents[r.URL.Path] = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/vulnerability/CVE-2026-64705":
			_, _ = w.Write([]byte(`{
				"cveMetadata": {
					"cveId": "CVE-2026-64705",
					"datePublished": "2026-08-25T19:24:53.777Z",
					"dateUpdated": "2026-08-26T00:22:03.076Z"
				},
				"containers": {
					"cna": {
						"title": "Example Apple kernel issue",
						"descriptions": [
							{"lang": "fr", "value": "Description francaise"},
							{"lang": "en", "value": "A buffer overflow was addressed with improved bounds checking."}
						],
						"affected": [
							{"vendor": "Apple", "product": "macOS"},
							{"vendor": "", "product": "Safari"}
						],
						"metrics": [
							{"cvssV3_1": {"baseScore": 8.8, "baseSeverity": "HIGH"}}
						],
						"problemTypes": [
							{"descriptions": [
								{"lang": "en", "cweId": "CWE-120"},
								{"lang": "en", "description": "also maps to CWE-787"}
							]}
						],
						"references": [
							{"url": "https://support.apple.com/en-us/127116"}
						]
					},
					"adp": [{
						"metrics": [{"cvssV4_0": {"baseScore": 9.1}}],
						"references": [{"url": "https://cve.org/CVERecord?id=CVE-2026-64705"}]
					}]
				}
			}`))
		case "/api/kev":
			if r.URL.Query().Get("vuln_id") != "CVE-2026-64705" {
				t.Errorf("kev vuln_id=%q", r.URL.Query().Get("vuln_id"))
			}
			_, _ = w.Write([]byte(`{"metadata":{"count":2,"page":1,"per_page":100},"data":[{},{}]}`))
		case "/api/epss/CVE-2026-64705":
			_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2026-64705","epss":"0.00115","percentile":"0.01716","date":"2026-08-30"}]}`))
		case "/api/sighting/":
			_, _ = w.Write([]byte(`{"metadata":{"count":3},"data":[{}]}`))
		case "/api/comment/":
			_, _ = w.Write([]byte(`{"metadata":{"count":4},"data":[{}]}`))
		case "/api/bundle/":
			_, _ = w.Write([]byte(`{"metadata":{"count":5},"data":[{}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewVulnLookupClient(server.URL + "/")
	client.HTTPClient = server.Client()
	client.UserAgent = "APPLEWORM-Test/1.0 contact=test@example.invalid"

	enrichment, err := client.Enrich(context.Background(), "cve-2026-64705", VulnLookupEnrichOptions{IncludeActivity: true})
	if err != nil {
		t.Fatal(err)
	}
	if enrichment.CVEID != "CVE-2026-64705" {
		t.Fatalf("cve=%q", enrichment.CVEID)
	}
	if enrichment.Description != "A buffer overflow was addressed with improved bounds checking." {
		t.Fatalf("description=%q", enrichment.Description)
	}
	if enrichment.ExternalCVSSScore != 9.1 {
		t.Fatalf("external cvss=%.1f", enrichment.ExternalCVSSScore)
	}
	if !reflect.DeepEqual(enrichment.ExternalCWEs, []string{"CWE-120", "CWE-787"}) {
		t.Fatalf("cwes=%v", enrichment.ExternalCWEs)
	}
	if !reflect.DeepEqual(enrichment.AffectedProducts, []string{"Apple / macOS", "Safari"}) {
		t.Fatalf("affected=%v", enrichment.AffectedProducts)
	}
	if len(enrichment.ExternalRefs) != 2 {
		t.Fatalf("refs=%v", enrichment.ExternalRefs)
	}
	if enrichment.KEVCount != 2 || enrichment.SightingCount != 3 || enrichment.CommentCount != 4 || enrichment.BundleCount != 5 {
		t.Fatalf("activity counts not parsed: %+v", enrichment)
	}
	if enrichment.EPSSScore != 0.00115 || enrichment.EPSSPercentile != 0.01716 || enrichment.EPSSDate != "2026-08-30" {
		t.Fatalf("epss not parsed: %+v", enrichment)
	}
	if len(enrichment.RawSHA256) != 64 {
		t.Fatalf("raw sha256=%q", enrichment.RawSHA256)
	}
	for path, ua := range seenUserAgents {
		if ua != client.UserAgent {
			t.Fatalf("%s user-agent=%q want %q", path, ua, client.UserAgent)
		}
	}
}

func TestAppleCVEStorePersistsVulnLookupEnrichment(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	enrichment := VulnLookupEnrichment{
		CVEID:             "CVE-2026-64705",
		SourceURL:         "https://vulnerability.circl.lu/api/vulnerability/CVE-2026-64705",
		FetchedAt:         "2026-08-31T12:00:00Z",
		RawSHA256:         "abc",
		Title:             "Apple issue",
		Description:       "public advisory text",
		AffectedProducts:  []string{"Apple / macOS"},
		PublishedAt:       "2026-08-25T19:24:53.777Z",
		UpdatedAt:         "2026-08-26T00:22:03.076Z",
		ExternalCVSSScore: 8.8,
		ExternalCWEs:      []string{"CWE-120"},
		ExternalRefs:      []string{"https://support.apple.com/en-us/127116"},
		KEVCount:          1,
		SightingCount:     2,
		CommentCount:      3,
		BundleCount:       4,
		EPSSScore:         0.00115,
		EPSSPercentile:    0.01716,
		EPSSDate:          "2026-08-30",
	}
	if err := store.StoreVulnLookupEnrichment(context.Background(), enrichment); err != nil {
		t.Fatal(err)
	}
	got, err := store.LookupVulnLookupEnrichment(context.Background(), "cve-2026-64705")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("stored enrichment missing")
	}
	if !reflect.DeepEqual(got.AffectedProducts, enrichment.AffectedProducts) ||
		!reflect.DeepEqual(got.ExternalCWEs, enrichment.ExternalCWEs) ||
		!reflect.DeepEqual(got.ExternalRefs, enrichment.ExternalRefs) ||
		got.KEVCount != enrichment.KEVCount ||
		got.EPSSScore != enrichment.EPSSScore {
		t.Fatalf("stored enrichment=%+v want %+v", got, enrichment)
	}

	enrichment.KEVCount = 0
	enrichment.ExternalCWEs = []string{"CWE-787"}
	if err := store.StoreVulnLookupEnrichment(context.Background(), enrichment); err != nil {
		t.Fatal(err)
	}
	got, err = store.LookupVulnLookupEnrichment(context.Background(), enrichment.CVEID)
	if err != nil {
		t.Fatal(err)
	}
	if got.KEVCount != 0 || !reflect.DeepEqual(got.ExternalCWEs, []string{"CWE-787"}) {
		t.Fatalf("upsert did not replace enrichment: %+v", got)
	}
}

func TestAppleCVEMatrixConsumesVulnLookupEnrichmentForRowsAndOrdering(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	plain := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-70001",
		AdvisoryURL: "https://support.apple.com/plain",
		ReleaseName: "macOS Tahoe 26.6",
		ReleaseDate: "25 Aug 2026",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "Plain",
		Category:    "memory_corruption",
		VulnClass:   "memory corruption",
		Status:      "needs-diff",
		Priority:    100,
	}
	enriched := plain
	enriched.CVEID = "CVE-2026-70002"
	enriched.AdvisoryURL = "https://support.apple.com/enriched"
	enriched.Component = "Enriched"
	enriched.Priority = 82
	if err := store.UpsertMatrixRow(context.Background(), plain); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertMatrixRow(context.Background(), enriched); err != nil {
		t.Fatal(err)
	}
	if err := store.StoreVulnLookupEnrichment(context.Background(), VulnLookupEnrichment{
		CVEID:             enriched.CVEID,
		SourceURL:         "https://vulnerability.circl.lu/api/vulnerability/CVE-2026-70002",
		FetchedAt:         "2026-08-31T12:00:00Z",
		RawSHA256:         "sha",
		ExternalCVSSScore: 9.8,
		ExternalCWEs:      []string{"CWE-787"},
		KEVCount:          1,
		SightingCount:     1,
		BundleCount:       1,
		EPSSPercentile:    0.96,
	}); err != nil {
		t.Fatal(err)
	}

	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].CVEID != enriched.CVEID {
		t.Fatalf("vulnlookup enrichment did not affect matrix ordering: %+v", rows)
	}
	if rows[0].VulnLookup == nil || rows[0].VulnLookup.KEVCount != 1 || !reflect.DeepEqual(rows[0].VulnLookup.ExternalCWEs, []string{"CWE-787"}) {
		t.Fatalf("matrix row did not carry vulnlookup enrichment: %+v", rows[0].VulnLookup)
	}
	if rows[0].Status != "needs-diff" {
		t.Fatalf("vulnlookup enrichment changed row status: %q", rows[0].Status)
	}
}

func TestAppleCVEVulnLookupBoostDoesNotDoubleCountExternalCVSS(t *testing.T) {
	row := AppleCVEMatrixRow{
		CVEID:     "CVE-2026-70003",
		Priority:  100,
		CVSSScore: 9.8,
		VulnLookup: &VulnLookupEnrichment{
			CVEID:             "CVE-2026-70003",
			ExternalCVSSScore: 9.8,
		},
	}
	if boost := AppleCVEVulnLookupPriorityBoost(row); boost != 0 {
		t.Fatalf("external CVSS must not boost rows that already have local CVSS: %d", boost)
	}
}
