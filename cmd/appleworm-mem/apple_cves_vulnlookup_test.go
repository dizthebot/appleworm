package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestAppleCVEsEnrichVulnLookupCLIByLeadPersists(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cve.db")
	t.Setenv("APPLEWORM_INTEL_DB", dbPath)

	store, err := intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := intelligence.AppleCVEMatrixRow{
		CVEID:       "CVE-2026-64705",
		AdvisoryURL: "https://support.apple.com/en-us/127116",
		ReleaseName: "macOS Tahoe 26.6",
		ReleaseDate: "25 Aug 2026",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "Kernel",
		Impact:      "An app may be able to write kernel memory",
		Description: "A buffer overflow was addressed with improved bounds checking.",
		Category:    "memory_corruption",
		VulnClass:   "kernel memory corruption",
		Status:      "needs-diff",
		Priority:    100,
		LeadKey:     "apple-cve-cve-2026-64705-macos-26-6-kernel",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/vulnerability/CVE-2026-64705":
			_, _ = w.Write([]byte(`{
				"cveMetadata": {"cveId": "CVE-2026-64705", "datePublished": "2026-08-25T19:24:53.777Z"},
				"containers": {"cna": {
					"descriptions": [{"lang": "en", "value": "A buffer overflow was addressed."}],
					"affected": [{"vendor": "Apple", "product": "macOS"}],
					"problemTypes": [{"descriptions": [{"cweId": "CWE-120"}]}],
					"references": [{"url": "https://support.apple.com/en-us/127116"}]
				}}
			}`))
		case "/api/kev":
			_, _ = w.Write([]byte(`{"metadata":{"count":0},"data":[]}`))
		case "/api/epss/CVE-2026-64705":
			_, _ = w.Write([]byte(`{"data":[{"epss":"0.00115","percentile":"0.01716","date":"2026-08-30"}]}`))
		case "/api/sighting/":
			_, _ = w.Write([]byte(`{"metadata":{"count":1},"data":[{}]}`))
		case "/api/comment/", "/api/bundle/":
			_, _ = w.Write([]byte(`{"metadata":{"count":0},"data":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	out := captureStdout(t, func() {
		cmdAppleCVEs([]string{
			"enrich-vulnlookup",
			"-lead", row.LeadKey,
			"-base-url", server.URL,
			"-activity",
		})
	})
	if !strings.Contains(out, "fetched=1 stored=1") || !strings.Contains(out, "CVE-2026-64705") || !strings.Contains(out, "sightings=1") {
		t.Fatalf("output=%q", out)
	}

	store, err = intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	enrichment, err := store.LookupVulnLookupEnrichment(context.Background(), row.CVEID)
	if err != nil {
		t.Fatal(err)
	}
	if enrichment == nil {
		t.Fatal("vulnlookup enrichment was not persisted")
	}
	if enrichment.ExternalCWEs[0] != "CWE-120" || enrichment.SightingCount != 1 || enrichment.EPSSScore != 0.00115 {
		t.Fatalf("persisted enrichment=%+v", enrichment)
	}
}
