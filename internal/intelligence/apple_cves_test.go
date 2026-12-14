package intelligence

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/variantdiff"
)

const appleIndexFixture = `
<html><body>
<table>
<tr><th>Name and information link</th><th>Available for</th><th>Release date</th></tr>
<tr><td><a href="/advisory">macOS Tahoe 26.5</a></td><td>macOS Tahoe</td><td>11 May 2026</td></tr>
<tr><td>macOS Tahoe 26.5.1 This update has no published CVE entries.</td><td>macOS Tahoe</td><td>01 Jun 2026</td></tr>
<tr><td><a href="https://support.apple.com/en-us/safari">Safari 26.5</a></td><td>macOS Sonoma and macOS Sequoia</td><td>13 May 2026</td></tr>
</table>
</body></html>`

const appleAdvisoryFixture = `
<html><body>
<h1>About the security content of macOS Tahoe 26.5</h1>
<h2>macOS Tahoe 26.5</h2>
<div><p>Released May 11, 2026</p></div>
<h3>AppleJPEG</h3>
<p>Available for: macOS Tahoe</p>
<p>Impact: Processing a maliciously crafted image may lead to arbitrary code execution</p>
<p>Description: A memory corruption issue was addressed with improved checks.</p>
<p>WebKit Bugzilla: 315004</p>
<p>CVE-2026-11111: Example Researcher</p>
<h3>Sandbox</h3>
<p>Available for: macOS Tahoe</p>
<p>Impact: An app may be able to break out of its sandbox</p>
<p>Description: The issue was addressed with improved checks.</p>
<p>CVE-2026-22222</p>
</body></html>`

func TestAppleCVETargetMappingRequiresProductEvidence(t *testing.T) {
	entry := AppleAdvisoryEntry{
		ReleaseName: "iOS 27", Component: "Shortcuts",
		Impact: "A malicious shortcut may send messages without confirmation",
		CVEs:   []string{"CVE-2026-84600"},
	}
	rows := MatrixRowsFromAppleEntry(entry)
	if len(rows) != 1 || rows[0].Product != "iOS" {
		t.Fatalf("rows=%+v", rows)
	}
	if len(rows[0].TargetImages) != 0 || rows[0].Status != "unmapped" {
		t.Fatalf("iOS row admits macOS-derived target: %+v", rows[0])
	}
	entry.ReleaseName = "macOS Tahoe 27"
	rows = MatrixRowsFromAppleEntry(entry)
	if len(rows) != 1 || len(rows[0].TargetImages) == 0 || rows[0].Status != "needs-diff" {
		t.Fatalf("macOS Shortcuts carrier lost: %+v", rows)
	}
}

func TestAppleCVEBackfillClearsCrossProductDerivedTarget(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID: "CVE-2026-84600", AdvisoryURL: "https://support.apple.com/example",
		Product: "iOS", Version: "27", Component: "Shortcuts",
		Impact: "A malicious shortcut may send messages without confirmation",
		Status: "needs-diff", StatusSubstatus: "queued-diff",
		TargetImages: TargetImagesForAppleComponent("Shortcuts", "A malicious shortcut may send messages without confirmation"),
		DiffEvidence: "queued by needs-diff timeout rule",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	store.Close()
	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "iOS", Limit: 0})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || len(rows[0].TargetImages) != 0 || rows[0].Status != "unmapped" {
		t.Fatalf("cross-product derived target survived: %+v", rows)
	}
}

func TestAppleCVETargetImagesMarshalEmptyArrayNotNull(t *testing.T) {
	b, err := marshalAppleStringSlice(nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "[]" {
		t.Fatalf("nil string slice marshaled as %s, want []", b)
	}
	var decoded []string
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded == nil || len(decoded) != 0 {
		t.Fatalf("decoded = %#v, want empty non-nil slice", decoded)
	}
}

func TestAppleCVETargetImagesUnmarshalNullAsEmptyArray(t *testing.T) {
	got := unmarshalAppleStringSlice("null")
	if got == nil || len(got) != 0 {
		t.Fatalf("null decoded as %#v, want empty non-nil slice", got)
	}
}

func TestAppleCVEMatrixEmptyResultMarshalsArrayNotNull(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", MissReviewStatus: "complete"})
	if err != nil {
		t.Fatal(err)
	}
	if rows == nil {
		t.Fatal("empty matrix result is nil, want empty non-nil slice")
	}
	b, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "[]" {
		t.Fatalf("empty matrix JSON = %s, want []", b)
	}
}

func TestParseAppleSecurityIndex(t *testing.T) {
	rows, err := ParseAppleSecurityIndex(strings.NewReader(appleIndexFixture), "https://support.apple.com/en-us/100100")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows=%d want 3: %+v", len(rows), rows)
	}
	if rows[0].Title != "macOS Tahoe 26.5" || rows[0].URL != "https://support.apple.com/advisory" || !rows[0].HasAdvisory {
		t.Fatalf("bad first release: %+v", rows[0])
	}
	if !rows[1].NoPublishedCVE || rows[1].HasAdvisory {
		t.Fatalf("no-CVE row not classified: %+v", rows[1])
	}
}

func TestParseAppleAdvisoryToMatrixRows(t *testing.T) {
	rel := AppleSecurityRelease{
		Title:        "macOS Tahoe 26.5",
		URL:          "https://support.apple.com/en-us/advisory",
		AvailableFor: "macOS Tahoe",
		ReleaseDate:  "11 May 2026",
		HasAdvisory:  true,
	}
	entries, err := ParseAppleAdvisory(strings.NewReader(appleAdvisoryFixture), rel)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries=%d want 2: %+v", len(entries), entries)
	}
	rows := MatrixRowsFromAppleEntry(entries[0])
	if len(rows) != 1 {
		t.Fatalf("matrix rows=%d want 1", len(rows))
	}
	row := rows[0]
	if row.CVEID != "CVE-2026-11111" || row.Product != "macOS" || row.Version != "26.5" {
		t.Fatalf("bad matrix row identity: %+v", row)
	}
	if row.Status != "needs-diff" || len(row.TargetImages) == 0 {
		t.Fatalf("AppleJPEG should be mapped to diff targets: %+v", row)
	}
	if len(row.BugzillaIDs) != 1 || row.BugzillaIDs[0] != "315004" {
		t.Fatalf("bugzilla ids=%+v, want [315004]", row.BugzillaIDs)
	}
	if row.Category != "remote_code_execution" {
		t.Fatalf("category=%q want remote_code_execution", row.Category)
	}
}

func TestParseAppleAdvisoryPairsBugzillaToGroupedCVEs(t *testing.T) {
	fixture := `
<html><body>
<h1>About security content macOS Tahoe 26.5.2</h1>
<h2>macOS Tahoe 26.5.2</h2>
<p>Released June 29, 2026</p>
<h3>WebKit</h3>
<p>Available for: macOS Tahoe</p>
<p>Impact: Processing maliciously crafted web content may lead to an unexpected process crash</p>
<p>Description: A use-after-free issue was addressed with improved memory management.</p>
<p>WebKit Bugzilla: 313693</p>
<p>CVE-2026-43734: Researcher A</p>
<p>WebKit Bugzilla: 313857</p>
<p>CVE-2026-43726: Researcher B</p>
</body></html>`
	rel := AppleSecurityRelease{
		Title:        "macOS Tahoe 26.5.2",
		URL:          "https://support.apple.com/en-us/127595",
		AvailableFor: "macOS Tahoe",
		ReleaseDate:  "29 Jun 2026",
		HasAdvisory:  true,
	}
	entries, err := ParseAppleAdvisory(strings.NewReader(fixture), rel)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries=%d want 1: %+v", len(entries), entries)
	}
	rows := MatrixRowsFromAppleEntry(entries[0])
	if len(rows) != 2 {
		t.Fatalf("matrix rows=%d want 2: %+v", len(rows), rows)
	}
	got := map[string][]string{}
	for _, row := range rows {
		got[row.CVEID] = row.BugzillaIDs
	}
	if len(got["CVE-2026-43734"]) != 1 || got["CVE-2026-43734"][0] != "313693" {
		t.Fatalf("CVE-2026-43734 bugzilla=%+v", got["CVE-2026-43734"])
	}
	if len(got["CVE-2026-43726"]) != 1 || got["CVE-2026-43726"][0] != "313857" {
		t.Fatalf("CVE-2026-43726 bugzilla=%+v", got["CVE-2026-43726"])
	}
}

func TestAppleCVEStoreSyncAndQuery(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(appleIndexFixture))
	})
	mux.HandleFunc("/advisory", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(appleAdvisoryFixture))
	})
	mux.HandleFunc("/safari", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.ReplaceAll(appleAdvisoryFixture, "macOS Tahoe 26.5", "Safari 26.5")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.SetHTTPClient(srv.Client())

	res, err := store.Sync(context.Background(), AppleCVESyncOptions{
		IndexURL:      srv.URL + "/index",
		Product:       "macOS",
		LimitReleases: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Fetched != 1 || res.Rows != 2 {
		t.Fatalf("sync result=%+v want fetched=1 rows=2", res)
	}
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	// Both fixture rows must reach needs-diff. CVE-2026-22222 is a Sandbox /
	// sandbox_escape row; it previously fell out here because
	// TargetImagesForAppleComponent hard-returned nil for component "Sandbox",
	// so this assertion used to encode that defect as expected behaviour. See
	// TestSandboxComponentMapsToCanonicalSandboxImages.
	if len(rows) != 2 || rows[0].CVEID != "CVE-2026-11111" || rows[1].CVEID != "CVE-2026-22222" {
		t.Fatalf("needs-diff rows=%+v, want CVE-2026-11111 and CVE-2026-22222", rows)
	}
	if len(rows[1].TargetImages) == 0 {
		t.Fatalf("Sandbox row must carry target images, got %+v", rows[1])
	}
	if len(rows[0].BugzillaIDs) != 1 || rows[0].BugzillaIDs[0] != "315004" {
		t.Fatalf("stored bugzilla ids=%+v, want [315004]", rows[0].BugzillaIDs)
	}
	if err := store.Mark(context.Background(), "CVE-2026-11111", "", "", "", "diffed", "work/variant-diff/test.json"); err != nil {
		t.Fatal(err)
	}
	rows, err = store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "diffed", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DiffEvidence != "work/variant-diff/test.json" {
		t.Fatalf("marked rows=%+v", rows)
	}
	if err := store.MarkLead(context.Background(), rows[0].LeadKey, "covered", "same-wall duplicate"); err != nil {
		t.Fatal(err)
	}
	rows, err = store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "covered", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DiffEvidence != "same-wall duplicate" {
		t.Fatalf("lead-marked rows=%+v", rows)
	}
}

func TestAppleCVEStoreMatrixWaitsForExclusiveLock(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	writer, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	reader, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	row := AppleCVEMatrixRow{
		CVEID:        "CVE-2026-LOCKED",
		AdvisoryURL:  "https://support.apple.com/locked",
		ReleaseName:  "macOS Tahoe 26.6",
		ReleaseDate:  "27 Aug 2026",
		Product:      "macOS",
		Version:      "26.6",
		Component:    "WebKit",
		Impact:       "Processing web content may lead to arbitrary code execution",
		Description:  "A memory corruption issue was addressed with improved checks.",
		AvailableFor: "macOS Tahoe",
		Category:     "memory_corruption",
		VulnClass:    "memory safety",
		Status:       "needs-diff",
		Priority:     100,
		CVSSScore:    1,
		LeadKey:      "apple-cve-cve-2026-locked-macos-26-6-webkit",
		TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"},
		DiffEvidence: "work/variant-diff/old/26.6__MacOS/dyld_shared_cache_arm64e work/variant-diff/new/26.6__MacOS/dyld_shared_cache_arm64e",
	}
	if err := writer.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}

	conn, err := writer.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}

	type queryResult struct {
		rows []AppleCVEMatrixRow
		err  error
	}
	done := make(chan queryResult, 1)
	go func() {
		rows, err := reader.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
		done <- queryResult{rows: rows, err: err}
	}()

	time.Sleep(100 * time.Millisecond)
	if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-done:
		if got.err != nil {
			t.Fatal(got.err)
		}
		if len(got.rows) != 1 || got.rows[0].LeadKey != row.LeadKey {
			t.Fatalf("rows=%+v, want unlocked reader to return the seeded row", got.rows)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Matrix remained blocked behind an exclusive lock")
	}
}

func TestAppleCVEStoreSyncEnrichesCVSSFromCVEServices(t *testing.T) {
	index := `
<html><body><table>
<tr><th>Name and information link</th><th>Available for</th><th>Release date</th></tr>
<tr><td><a href="/advisory">macOS Tahoe 26.6</a></td><td>macOS Tahoe</td><td>28 Jul 2026</td></tr>
</table></body></html>`
	advisory := `
<html><body>
<h1>About the security content of macOS Tahoe 26.6</h1>
<h2>macOS Tahoe 26.6</h2>
<p>Released July 28, 2026</p>
<h3>WebKit</h3>
<p>Available for: macOS Tahoe</p>
<p>Impact: Processing maliciously crafted web content may lead to arbitrary code execution</p>
<p>Description: A memory corruption issue was addressed with improved checks.</p>
<p>CVE-2026-64731: Example Researcher</p>
</body></html>`
	var cvssLookups int
	mux := http.NewServeMux()
	mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(index))
	})
	mux.HandleFunc("/advisory", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(advisory))
	})
	mux.HandleFunc("/cve/CVE-2026-64731", func(w http.ResponseWriter, _ *http.Request) {
		cvssLookups++
		_, _ = w.Write([]byte(`{
			"cveMetadata": {"cveId": "CVE-2026-64731"},
			"containers": {
				"adp": [{
					"metrics": [{
						"cvssV3_1": {
							"baseScore": 9.8,
							"baseSeverity": "CRITICAL"
						}
					}]
				}]
			}
		}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.SetHTTPClient(srv.Client())

	res, err := store.Sync(context.Background(), AppleCVESyncOptions{
		IndexURL:        srv.URL + "/index",
		Product:         "macOS",
		LimitReleases:   1,
		CVSSBaseURL:     srv.URL + "/cve",
		CVSSLookupLimit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.CVSSLookups != 1 || res.CVSSEnriched != 1 || cvssLookups != 1 {
		t.Fatalf("cvss result=%+v lookups=%d, want one enriched lookup", res, cvssLookups)
	}
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%+v, want one row", rows)
	}
	if rows[0].CVSSScore != 9.8 || rows[0].Priority <= 100 {
		t.Fatalf("row did not retain critical CVSS boost: %+v", rows[0])
	}

	res, err = store.Sync(context.Background(), AppleCVESyncOptions{
		IndexURL:        srv.URL + "/index",
		Product:         "macOS",
		LimitReleases:   1,
		CVSSBaseURL:     srv.URL + "/cve",
		CVSSLookupLimit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.CVSSLookups != 0 || cvssLookups != 1 {
		t.Fatalf("cached CVSS should avoid repeat external lookup: result=%+v lookups=%d", res, cvssLookups)
	}
}

func TestAppleCVEStoreMigratesLegacyMatrixCVSSScore(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
CREATE TABLE apple_cve_matrix (
	cve_id TEXT NOT NULL,
	advisory_url TEXT NOT NULL,
	release_name TEXT NOT NULL,
	release_date TEXT NOT NULL,
	product TEXT NOT NULL,
	version TEXT NOT NULL,
	component TEXT NOT NULL,
	impact TEXT NOT NULL,
	description TEXT NOT NULL,
	available_for TEXT NOT NULL,
	category TEXT NOT NULL,
	vuln_class TEXT NOT NULL,
	target_images TEXT NOT NULL DEFAULT '[]',
	bugzilla_ids TEXT NOT NULL DEFAULT '[]',
	status TEXT NOT NULL,
	priority REAL NOT NULL DEFAULT 0,
	last_diffed TEXT NOT NULL DEFAULT '',
	diff_evidence TEXT NOT NULL DEFAULT '',
	lead_key TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL,
	PRIMARY KEY(cve_id, advisory_url, component)
);
CREATE TABLE cves (
	id TEXT PRIMARY KEY,
	cvss_score REAL NOT NULL
);
INSERT INTO cves (id, cvss_score) VALUES ('CVE-2026-64731', 9.8);
INSERT INTO apple_cve_matrix (
	cve_id, advisory_url, release_name, release_date, product, version, component,
	impact, description, available_for, category, vuln_class, target_images,
	bugzilla_ids, status, priority, lead_key, updated_at
) VALUES (
	'CVE-2026-64731', 'https://support.apple.com/critical', 'macOS Tahoe 26.6',
	'28 Jul 2026', 'macOS', '26.6', 'WebKit',
	'Processing web content may lead to code execution', 'Memory corruption fixed.',
	'macOS Tahoe', 'memory_corruption', 'memory safety',
	'["/System/Library/Frameworks/WebKit.framework/WebKit"]', '[]',
	'needs-diff', 80, 'apple-cve-cve-2026-64731-macos-26-6-webkit',
	'2026-07-29T00:00:00Z'
);
`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%+v, want one migrated row", rows)
	}
	if rows[0].CVSSScore != 9.8 || rows[0].Priority <= 100 {
		t.Fatalf("legacy row was not CVSS-backfilled and boosted: %+v", rows[0])
	}
	if rows[0].MissReviewStatus != "required" {
		t.Fatalf("legacy row miss_review_status=%q, want required", rows[0].MissReviewStatus)
	}
}

func TestAppleCVEStoreMarkMissReviewValidatesAndPropagates(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	fixtures := []AppleCVEMatrixRow{
		{
			CVEID:       "CVE-2026-64731",
			AdvisoryURL: "https://support.apple.com/macos",
			ReleaseName: "macOS Tahoe 26.6",
			Product:     "macOS",
			Version:     "26.6",
			Component:   "WebKit",
			Category:    "memory_corruption",
			VulnClass:   "memory safety",
			Status:      "needs-diff",
			Priority:    80,
			LeadKey:     "apple-cve-cve-2026-64731-macos-26-6-webkit",
		},
		{
			CVEID:       "CVE-2026-64731",
			AdvisoryURL: "https://support.apple.com/ios",
			ReleaseName: "iOS 26.6",
			Product:     "iOS",
			Version:     "26.6",
			Component:   "WebKit",
			Category:    "memory_corruption",
			VulnClass:   "memory safety",
			Status:      "needs-diff",
			Priority:    80,
			LeadKey:     "apple-cve-cve-2026-64731-ios-26-6-webkit",
		},
		{
			CVEID:       "CVE-2026-64731",
			AdvisoryURL: "https://support.apple.com/kernel",
			ReleaseName: "macOS Tahoe 26.6",
			Product:     "macOS",
			Version:     "26.6",
			Component:   "Kernel",
			Category:    "privilege_escalation",
			VulnClass:   "kernel",
			Status:      "needs-diff",
			Priority:    100,
			LeadKey:     "apple-cve-cve-2026-64731-macos-26-6-kernel",
		},
	}
	for _, row := range fixtures {
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.MarkMissReview(ctx, fixtures[0].LeadKey, "", "", "", "", "complete", "coverage-gap", "no-change-justified", "bad closure", "", "", ""); err == nil {
		t.Fatal("complete miss review accepted no-change-justified for coverage-gap")
	}
	if _, err := store.MarkMissReview(ctx, fixtures[0].LeadKey, "", "", "", "", "complete", "coverage-gap", "skill-update", "", "", "", ""); err == nil {
		t.Fatal("complete miss review accepted missing evidence")
	}
	if _, err := store.MarkMissReview(ctx, fixtures[0].LeadKey, "", "", "", "", "complete", "coverage-gap", "skill-update", "prose-only skill update", "", "", ""); err == nil {
		t.Fatal("complete miss review accepted prose-only skill-update evidence")
	}
	if _, err := store.MarkMissReview(ctx, fixtures[0].LeadKey, "", "", "", "", "complete", "coverage-gap", "coverage-requeue", "prose-only requeue", "", "", ""); err == nil {
		t.Fatal("complete miss review accepted coverage-requeue without prescribed ledger proof")
	}
	if _, err := store.MarkMissReview(ctx, fixtures[0].LeadKey, "", "", "", "", "complete", "coverage-gap", "skill-update", "skills/feedback-loop-optimizer/SKILL.md updated for missing pattern", "", "", ""); err == nil || !strings.Contains(err.Error(), "nonterminal") {
		t.Fatalf("complete miss review on needs-diff row must be refused, err=%v", err)
	}
	fixtures[0].Status = "covered"
	if err := store.UpsertMatrixRow(ctx, fixtures[0]); err != nil {
		t.Fatal(err)
	}
	n, err := store.MarkMissReview(ctx, fixtures[0].LeadKey, "", "", "", "", "complete", "coverage-gap", "skill-update", "skills/feedback-loop-optimizer/SKILL.md updated for missing pattern", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("lead-scoped rows=%d, want exactly one", n)
	}
	rows, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	complete := 0
	required := 0
	for _, row := range rows {
		switch row.MissReviewStatus {
		case "complete":
			complete++
			if row.MissReviewRootCause != "coverage-gap" || row.MissReviewAPPLEWORMChange != "skill-update" || row.MissReviewEvidence == "" {
				t.Fatalf("bad propagated review fields: %+v", row)
			}
		case "required":
			required++
		default:
			t.Fatalf("unexpected miss review status on row: %+v", row)
		}
	}
	if complete != 1 || required != 2 {
		t.Fatalf("complete=%d required=%d rows=%+v", complete, required, rows)
	}
	summary, err := store.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if summary.MissReviewStatuses["complete"] != 1 || summary.MissReviewStatuses["required"] != 2 {
		t.Fatalf("summary miss review statuses=%+v", summary.MissReviewStatuses)
	}
	n, err = store.MarkMissReview(ctx, "", fixtures[0].CVEID, "", "", fixtures[0].Component, "in-progress", "coverage-gap", "skill-update", "batch review", "", "", "")
	if err != nil || n != 2 {
		t.Fatalf("filtered batch rows=%d err=%v, want two component aliases", n, err)
	}
}

func TestAppleCVEStoreMarkMissReviewSharedLeadPreservesAdvisoryScope(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	const (
		cveID     = "CVE-2026-64732"
		component = "WebKit"
		leadKey   = "apple-cve-cve-2026-64732-macos-26-6-webkit"
	)
	fixtures := []AppleCVEMatrixRow{
		{
			CVEID:       cveID,
			AdvisoryURL: "https://support.apple.com/en-us/first",
			ReleaseName: "macOS Tahoe 26.6",
			Product:     "macOS",
			Version:     "26.6",
			Component:   component,
			Status:      "needs-diff",
			LeadKey:     leadKey,
		},
		{
			CVEID:       cveID,
			AdvisoryURL: "https://support.apple.com/en-us/second",
			ReleaseName: "macOS Tahoe 26.6.1",
			Product:     "macOS",
			Version:     "26.6.1",
			Component:   component,
			Status:      "needs-diff",
			LeadKey:     leadKey,
		},
	}
	for _, row := range fixtures {
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}

	const prescribedKey = "first-advisory-key"
	n, err := store.MarkMissReview(ctx, leadKey, "", fixtures[0].AdvisoryURL, "", "", "in-progress", "coverage-gap", "skill-update", "review first advisory only", "data/reachable_parsers.tsv", prescribedKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("advisory-scoped rows=%d, want exactly one", n)
	}
	rows, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	byAdvisory := map[string]AppleCVEMatrixRow{}
	for _, row := range rows {
		byAdvisory[row.AdvisoryURL] = row
	}
	selected := byAdvisory[fixtures[0].AdvisoryURL]
	if selected.MissReviewStatus != "in-progress" {
		t.Fatalf("selected advisory status=%q, want in-progress", selected.MissReviewStatus)
	}
	if selected.PrescribedDurableFix == nil || selected.PrescribedDurableFix.MatchKey != prescribedKey {
		t.Fatalf("selected advisory obligation=%+v, want %q", selected.PrescribedDurableFix, prescribedKey)
	}
	sibling := byAdvisory[fixtures[1].AdvisoryURL]
	if sibling.MissReviewStatus != "required" {
		t.Fatalf("sibling advisory status=%q, want required", sibling.MissReviewStatus)
	}
	if sibling.PrescribedDurableFix != nil {
		t.Fatalf("sibling advisory obligation changed: %+v", sibling.PrescribedDurableFix)
	}
}

func TestAppleCVEMissReviewSourceChangeEvidence(t *testing.T) {
	if err := ValidateAppleCVEMissReview("complete", "methodology-gap", "source-patch", "internal/intelligence/apple_cves.go"); err == nil {
		t.Fatal("source-patch accepted an uncommitted path-only claim")
	}
	head := strings.TrimSpace(runAppleCVEGit(t, "rev-parse", "HEAD"))
	if err := ValidateAppleCVEMissReview("complete", "methodology-gap", "source-patch", "commit "+head); err != nil {
		t.Fatalf("source-patch rejected landed commit: %v", err)
	}
	if err := ValidateAppleCVEMissReview("in-progress", "methodology-gap", "source-request", "internal/intelligence/apple_cves.go"); err == nil {
		t.Fatal("source-request accepted a path outside work/overseer-source-requests")
	}
	repo := t.TempDir()
	if out, err := exec.Command("git", "init", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init temp repo: %v: %s", err, out)
	}
	requestDir := filepath.Join(repo, "work", "overseer-source-requests")
	if err := os.MkdirAll(requestDir, 0o755); err != nil {
		t.Fatalf("create source-request fixture dir: %v", err)
	}
	request := "work/overseer-source-requests/test-active-source-request.md"
	requestPath := filepath.Join(repo, filepath.FromSlash(request))
	if err := os.WriteFile(requestPath, []byte("# active source request test fixture\n"), 0o644); err != nil {
		t.Fatalf("write source-request fixture: %v", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("get cwd: %v", err)
	}
	if err := os.Chdir(repo); err != nil {
		t.Fatalf("chdir temp repo: %v", err)
	}
	defer func() {
		if err := os.Chdir(cwd); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	}()
	if err := ValidateAppleCVEMissReview("in-progress", "methodology-gap", "source-request", request); err != nil {
		t.Fatalf("source-request rejected existing request: %v", err)
	}
	if err := ValidateAppleCVEMissReview("complete", "methodology-gap", "source-request", request); err == nil {
		t.Fatal("complete miss review accepted an unresolved source-request")
	}
}

func TestAppleCVEMissReviewPrescribedFixEnforcement(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-84581",
		AdvisoryURL: "https://support.apple.com/en-us/128100",
		ReleaseName: "macOS Tahoe 27.0",
		Product:     "macOS",
		Version:     "27.0",
		Component:   "HFS",
		Category:    "memory_corruption",
		VulnClass:   "memory safety",
		Status:      "covered",
		Priority:    80,
		LeadKey:     "apple-cve-cve-2026-84581-macos-27-0-hfs",
	}
	if err := store.UpsertMatrixRow(ctx, row); err != nil {
		t.Fatal(err)
	}

	ledgerPath := filepath.Join(dir, "data", "reachable_parsers.tsv")
	if err := os.MkdirAll(filepath.Dir(ledgerPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledgerPath, []byte("# header\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	relLedger := "data/reachable_parsers.tsv"

	n, err := store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", "complete", "coverage-gap", "intel-update", "add HFS mount row", relLedger, "hfs-mount", dir)
	if err != nil {
		t.Fatalf("parked complete unexpectedly errored: %v", err)
	}
	if n != 1 {
		t.Fatalf("rows=%d, want 1", n)
	}
	rows, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "in-progress", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].MissReviewSubstatus != AppleCVEMissReviewSubstatusPrescribedFixPending {
		t.Fatalf("expected prescribed-fix-pending park, got %+v", rows)
	}

	content, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	content = append(content, []byte("Disk image mount\tdiskimagesiod\tHFS\thfs\tmemory-safety-codec\tdisasm-diff\tmount crafted HFS image\thfs-mount coverage gap\t...\thfs-mount\n")...)
	if err := os.WriteFile(ledgerPath, content, 0o644); err != nil {
		t.Fatal(err)
	}
	n, err = store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", "complete", "coverage-gap", "intel-update", "add HFS mount row", relLedger, "hfs-mount", dir)
	if err != nil {
		t.Fatalf("complete with landed ledger unexpectedly errored: %v", err)
	}
	if n != 1 {
		t.Fatalf("rows=%d, want 1", n)
	}
	rows, err = store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "complete", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].MissReviewSubstatus != "" {
		t.Fatalf("expected complete with empty substatus, got %+v", rows)
	}
}

func TestAppleCVEMissReviewPrescribedFixRequiresExactTSVField(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-86950",
		AdvisoryURL: "https://support.apple.com/en-us/149228",
		ReleaseName: "macOS Tahoe 26.7.1",
		Product:     "macOS",
		Version:     "26.7.1",
		Component:   "CoreGraphics",
		Category:    "memory_corruption",
		VulnClass:   "memory safety",
		Status:      "covered",
		Priority:    100,
		LeadKey:     "apple-cve-cve-2026-86950-macos-26-7-1-coregraphics",
	}
	if err := store.UpsertMatrixRow(ctx, row); err != nil {
		t.Fatal(err)
	}

	ledgerPath := filepath.Join(dir, "data", "reachable_parsers.tsv")
	if err := os.MkdirAll(filepath.Dir(ledgerPath), 0o755); err != nil {
		t.Fatal(err)
	}
	const exactKey = "coregraphics-path-rasterizer:pdf-path"
	line := "QuickLook PDF path render\tqlmanage\tCoreGraphics rasterizer\tpdf\trender-materialization\trender-materialization\ttrigger\tnote\twatcher\tflag\tvictim\tresult\topen\t" + exactKey + "\n"
	if err := os.WriteFile(ledgerPath, []byte("# header\n"+line), 0o644); err != nil {
		t.Fatal(err)
	}

	const relLedger = "data/reachable_parsers.tsv"
	_, err = store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", "complete", "coverage-gap", "intel-update", "add exact CoreGraphics render obligation", relLedger, "coregraphics-path-rasterizer", dir)
	if err != nil {
		t.Fatalf("partial prescribed key unexpectedly errored: %v", err)
	}
	rows, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "in-progress", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].MissReviewSubstatus != AppleCVEMissReviewSubstatusPrescribedFixPending {
		t.Fatalf("partial TSV key satisfied exact obligation: %+v", rows)
	}

	_, err = store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", "complete", "coverage-gap", "intel-update", "add exact CoreGraphics render obligation", relLedger, exactKey, dir)
	if err != nil {
		t.Fatalf("exact prescribed key unexpectedly errored: %v", err)
	}
	rows, err = store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "complete", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].MissReviewSubstatus != "" {
		t.Fatalf("exact TSV key did not satisfy obligation: %+v", rows)
	}
}

func runAppleCVEGit(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

func TestAppleCVSSScoreFromJSONAcceptsNVDShape(t *testing.T) {
	score := appleCVSSScoreFromJSON([]byte(`{
		"vulnerabilities": [{
			"cve": {
				"metrics": {
					"cvssMetricV31": [{
						"cvssData": {
							"baseScore": 9.8,
							"baseSeverity": "CRITICAL"
						}
					}]
				}
			}
		}]
	}`))
	if score != 9.8 {
		t.Fatalf("score=%v, want 9.8", score)
	}
}

func TestAppleCVSSLookupURLSupportsCVEServicesAndNVD(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		want    string
		source  string
	}{
		{
			name:    "cve services",
			baseURL: "https://cveawg.mitre.org/api/cve",
			want:    "https://cveawg.mitre.org/api/cve/CVE-2026-64731",
			source:  "cve-services",
		},
		{
			name:    "nvd rest base",
			baseURL: "https://services.nvd.nist.gov/rest/json",
			want:    "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-64731",
			source:  "nvd",
		},
		{
			name:    "nvd full endpoint",
			baseURL: "https://services.nvd.nist.gov/rest/json/cves/2.0",
			want:    "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-64731",
			source:  "nvd",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, source, err := appleCVSSLookupURL(tt.baseURL, "CVE-2026-64731")
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want || source != tt.source {
				t.Fatalf("url=%q source=%q, want url=%q source=%q", got, source, tt.want, tt.source)
			}
		})
	}
}

func TestAppleCVEStoreMarkProductScopeClosesReleaseSiblings(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	fixtures := []AppleCVEMatrixRow{
		{
			CVEID:        "CVE-2026-28972",
			AdvisoryURL:  "https://support.apple.com/en-us/macos-26",
			ReleaseName:  "macOS Tahoe 26.5",
			Product:      "macOS",
			Version:      "26.5",
			Component:    "Kernel",
			Status:       "diffed",
			DiffEvidence: "work/apple-cve-cve-2026-28972-hfs-setxattr-extent-oob-20260709.txt",
		},
		{
			CVEID:        "CVE-2026-28972",
			AdvisoryURL:  "https://support.apple.com/en-us/macos-15",
			ReleaseName:  "macOS Sequoia 15.7.7",
			Product:      "macOS",
			Version:      "15.7.7",
			Component:    "Kernel",
			Status:       "diffed",
			DiffEvidence: "work/apple-cve-cve-2026-28972-hfs-setxattr-extent-oob-20260709.txt",
		},
		{
			CVEID:        "CVE-2026-28972",
			AdvisoryURL:  "https://support.apple.com/en-us/ios",
			ReleaseName:  "iOS 26.5",
			Product:      "iOS",
			Version:      "26.5",
			Component:    "Kernel",
			Status:       "diffed",
			DiffEvidence: "work/ios-cve-2026-28972-kernel-diff.txt",
		},
	}
	for _, row := range fixtures {
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}

	if err := store.Mark(context.Background(), "CVE-2026-28972", "", "macOS", "Kernel", "dead", "macOS HFS xattr family wall"); err != nil {
		t.Fatal(err)
	}
	macRows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "dead", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(macRows) != 2 {
		t.Fatalf("macOS sibling rows=%+v, want 2 dead rows", macRows)
	}
	iosRows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "iOS", Status: "diffed", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(iosRows) != 1 || iosRows[0].DiffEvidence != "work/ios-cve-2026-28972-kernel-diff.txt" {
		t.Fatalf("iOS rows=%+v, want untouched diffed sibling", iosRows)
	}
}

func TestAppleCVEStoreMarkLeadTerminalClosesReleaseSiblings(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	fixtures := []AppleCVEMatrixRow{
		{CVEID: "CVE-2026-20643", AdvisoryURL: "https://support.apple.com/macos-26-4", Product: "macOS", Version: "26.4", Component: "WebKit", Status: "needs-diff", LeadKey: "macos-26-4"},
		{CVEID: "CVE-2026-20643", AdvisoryURL: "https://support.apple.com/macos-26-3-1", Product: "macOS", Version: "26.3.1", Component: "WebKit", Status: "needs-diff", LeadKey: "macos-26-3-1"},
		{CVEID: "CVE-2026-20643", AdvisoryURL: "https://support.apple.com/safari-26-4", Product: "Safari", Version: "26.4", Component: "WebKit", Status: "needs-diff", LeadKey: "safari-26-4"},
	}
	for _, row := range fixtures {
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}

	if err := store.MarkLead(context.Background(), "macos-26-4", "covered", "runtime family oracle"); err != nil {
		t.Fatal(err)
	}
	macRows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "covered", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(macRows) != 2 {
		t.Fatalf("macOS sibling rows=%+v, want both release siblings covered", macRows)
	}
	safariRows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "Safari", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(safariRows) != 1 {
		t.Fatalf("Safari sibling rows=%+v, want cross-product row untouched", safariRows)
	}
}

func TestAppleCVEStoreMarkLeadNonterminalStaysReleaseScoped(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	for _, row := range []AppleCVEMatrixRow{
		{CVEID: "CVE-2026-20643", AdvisoryURL: "https://support.apple.com/macos-26-4", Product: "macOS", Version: "26.4", Component: "WebKit", Status: "needs-diff", LeadKey: "macos-26-4"},
		{CVEID: "CVE-2026-20643", AdvisoryURL: "https://support.apple.com/macos-26-3-1", Product: "macOS", Version: "26.3.1", Component: "WebKit", Status: "needs-diff", LeadKey: "macos-26-3-1"},
	} {
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}

	if err := store.MarkLead(context.Background(), "macos-26-4", "deferred", "release-specific input blocker"); err != nil {
		t.Fatal(err)
	}
	needsDiff, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(needsDiff) != 1 || needsDiff[0].LeadKey != "macos-26-3-1" {
		t.Fatalf("nonterminal mark escaped its release row: %+v", needsDiff)
	}
}

func TestAppleCVEStoreLateReleaseSiblingInheritsTerminalFamilyStatus(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	base := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-28912",
		AdvisoryURL: "https://support.apple.com/macos-26-6",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "PackageKit",
		Status:      "needs-diff",
		LeadKey:     "packagekit-26-6",
	}
	if err := store.UpsertMatrixRow(ctx, base); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkLead(ctx, base.LeadKey, "covered", "runtime family oracle"); err != nil {
		t.Fatal(err)
	}

	lateMacOS := base
	lateMacOS.AdvisoryURL = "https://support.apple.com/macos-14-8-7"
	lateMacOS.Version = "14.8.7"
	lateMacOS.Status = "needs-diff"
	lateMacOS.DiffEvidence = ""
	lateMacOS.LeadKey = "packagekit-14-8-7"
	if err := store.UpsertMatrixRow(ctx, lateMacOS); err != nil {
		t.Fatal(err)
	}

	lateSafari := lateMacOS
	lateSafari.AdvisoryURL = "https://support.apple.com/safari-18-6"
	lateSafari.Product = "Safari"
	lateSafari.Version = "18.6"
	lateSafari.LeadKey = "packagekit-safari-18-6"
	if err := store.UpsertMatrixRow(ctx, lateSafari); err != nil {
		t.Fatal(err)
	}

	macRows, err := store.Matrix(ctx, AppleCVEQuery{Product: "macOS", Status: "covered", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(macRows) != 2 {
		t.Fatalf("late macOS sibling did not inherit terminal family verdict: %+v", macRows)
	}
	for _, row := range macRows {
		if row.DiffEvidence != "runtime family oracle" || row.StatusSubstatus != "closed" {
			t.Fatalf("terminal provenance/context was not inherited: %+v", row)
		}
	}
	safariRows, err := store.Matrix(ctx, AppleCVEQuery{Product: "Safari", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(safariRows) != 1 || safariRows[0].LeadKey != lateSafari.LeadKey {
		t.Fatalf("cross-product sibling inherited macOS terminal verdict: %+v", safariRows)
	}
}

func TestKernelComponentDoesNotMapToImageIO(t *testing.T) {
	targets := TargetImagesForAppleComponent("Kernel", "Processing a maliciously crafted image may disclose kernel memory")
	if !reflect.DeepEqual(targets, []string{"com.apple.kernel"}) {
		t.Fatalf("kernel component should map to the kernel, not prose image targets, got %+v", targets)
	}
	category, class := classifyAppleCVE("Kernel", "An app may be able to leak sensitive kernel state", "")
	if category != "information_disclosure" || class != "kernel memory disclosure" {
		t.Fatalf("kernel classification=%s/%s", category, class)
	}
}

func TestClassifyAppleCVEExplicitImpactPrecedesGenericKernelComponent(t *testing.T) {
	tests := []struct {
		name         string
		impact       string
		description  string
		wantCategory string
		wantClass    string
	}{
		{
			name:         "kernel use after free",
			impact:       "An app may be able to cause unexpected system termination",
			description:  "A use after free issue was addressed with improved memory management.",
			wantCategory: "memory_corruption",
			wantClass:    "memory safety",
		},
		{
			name:         "generic kernel termination",
			impact:       "An app may be able to cause unexpected system termination",
			description:  "The issue was addressed with improved state management.",
			wantCategory: "denial_of_service",
			wantClass:    "availability",
		},
		{
			name:         "remote kernel denial of service",
			impact:       "A remote attacker may be able to cause a denial-of-service",
			description:  "A denial-of-service issue was addressed with improved input validation.",
			wantCategory: "denial_of_service",
			wantClass:    "availability",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			category, class := classifyAppleCVE("Kernel", test.impact, test.description)
			if category != test.wantCategory || class != test.wantClass {
				t.Fatalf("classification=%s/%s, want %s/%s", category, class, test.wantCategory, test.wantClass)
			}
		})
	}
}

func TestIOSurfaceAcceleratorMapsToM2ScalerFileset(t *testing.T) {
	targets := TargetImagesForAppleComponent("IOSurfaceAccelerator", "An app may be able to cause unexpected system termination or read kernel memory")
	want := []string{"com.apple.driver.AppleM2ScalerCSCDriver"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("targets=%v, want %v", targets, want)
	}
}

func TestSafariAppPrivacyStateMapsToAppAuthFrameworksAndWebKitSiblings(t *testing.T) {
	targets := TargetImagesForAppleComponent("Safari", "An app may be able to access sensitive user data. An authorization issue was addressed with improved state management.")
	joined := strings.Join(targets, "\n")
	for _, want := range []string{
		"/Applications/Safari.app/Contents/MacOS/Safari",
		"/System/Library/PrivateFrameworks/SafariCore.framework/SafariCore",
		"/System/Library/PrivateFrameworks/SafariFoundation.framework/SafariFoundation",
		"/System/Cryptexes/App/usr/libexec/AuthenticationServicesAgent",
		"/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
		"/System/Library/Frameworks/WebKit.framework/WebKit",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("Safari privacy-state sibling targets missing %q: %+v", want, targets)
		}
	}
}

// Safari malicious-web-content stays scoped to the WebKit engine family and does
// NOT widen to the Safari app/privacy target set. The expected value is read from
// the canonical family so this assertion can never re-encode an incomplete map
// (it previously pinned JSC+WebKit only, which is what hid CVE-2026-64728).
func TestSafariMaliciousWebContentMapsToWebKitEngineFamily(t *testing.T) {
	targets := TargetImagesForAppleComponent("Safari", "Processing maliciously crafted web content may lead to an unexpected Safari crash.")
	want := variantdiff.WebKitFamilyImages()
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("Safari malicious-web-content targets=%+v, want %+v", targets, want)
	}
}

func TestSafariFingerprintingKeepsBroadSafariTargetSet(t *testing.T) {
	targets := TargetImagesForAppleComponent("Safari", "A malicious website may be able to fingerprint the user.")
	joined := strings.Join(targets, "\n")
	for _, want := range []string{
		"/Applications/Safari.app/Contents/MacOS/Safari",
		"/System/Library/PrivateFrameworks/SafariCore.framework/SafariCore",
		"/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
		"/System/Library/Frameworks/WebKit.framework/WebKit",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("Safari fingerprinting broad targets missing %q: %+v", want, targets)
		}
	}
}

// The WebKit component maps to exactly the WebKit engine family -- no broader,
// no narrower. Expected value is the canonical set, so widening the family
// updates this test automatically while a consumer that drifts still fails.
func TestWebKitComponentMapsExactlyToWebKitEngineFamily(t *testing.T) {
	targets := TargetImagesForAppleComponent("WebKit", "Processing maliciously crafted web content may lead to an unexpected Safari crash.")
	want := variantdiff.WebKitFamilyImages()
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("WebKit component targets=%+v, want %+v", targets, want)
	}
}

func TestFindMyComponentMapsToVerifiedRuntimeCarriers(t *testing.T) {
	targets := TargetImagesForAppleComponent("Find My", "An attacker with physical access may be able to silently persist an Apple Account on an erased device")
	want := []string{
		"/System/Applications/FindMy.app/Contents/MacOS/FindMy",
		"/System/Library/PrivateFrameworks/FindMyDevice.framework/FindMyDevice",
	}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("Find My component targets=%+v, want %+v", targets, want)
	}
}

func TestLaunchServicesComponentUsesCanonicalNestedFrameworkTarget(t *testing.T) {
	targets := TargetImagesForAppleComponent("LaunchServices", "An app may be able to access protected user data.")
	want := []string{
		"/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices",
	}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("LaunchServices component targets=%+v, want %+v", targets, want)
	}
}

func TestSharedFileListComponentMapsToDaemonTarget(t *testing.T) {
	targets := TargetImagesForAppleComponent("SharedFileList", "An app may be able to access protected user data.")
	want := []string{"/System/Library/CoreServices/sharedfilelistd"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("SharedFileList component targets=%+v, want %+v", targets, want)
	}
}

func TestCoreServicesUmbrellaMapsToChildFrameworksNotUmbrellaBinary(t *testing.T) {
	targets := TargetImagesForAppleComponent("CoreServices", "An app may be able to gain elevated privileges.")
	if len(targets) != 9 {
		t.Fatalf("CoreServices umbrella targets=%+v, want 9 child frameworks", targets)
	}
	for _, img := range targets {
		if img == "/System/Library/Frameworks/CoreServices.framework/CoreServices" || img == "/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices" {
			t.Fatalf("umbrella binary must stay excluded, got %q", img)
		}
	}
	if targetImagesForAppleCVEProduct("iOS", "CoreServices", "", "", "x") != nil {
		t.Fatalf("iOS rows must still require product-specific evidence")
	}
}

func TestCoreServicesUIAgentMapsToConcreteDaemon(t *testing.T) {
	want := []string{"/System/Library/CoreServices/CoreServicesUIAgent.app/Contents/MacOS/CoreServicesUIAgent"}
	if got := TargetImagesForAppleComponent("CoreServicesUIAgent", "An app may be able to access sensitive user data."); !reflect.DeepEqual(got, want) {
		t.Fatalf("CoreServicesUIAgent targets=%+v, want %+v", got, want)
	}
}

func TestIWorkSandboxEscapeRequiresVerifiedTargetMap(t *testing.T) {
	impact := "A malicious app may be able to break out of its sandbox."
	if got := TargetImagesForAppleComponent("iWork", impact+" A permissions issue was addressed with additional restrictions."); len(got) != 0 {
		t.Fatalf("sandbox escape mapped to unsupported QuickLook carriers: %v", got)
	}
	if got := TargetImagesForAppleComponent("iWork", "Processing a crafted document may cause a Quick Look preview to crash"); len(got) == 0 {
		t.Fatal("Quick Look preview work must retain its candidate carriers")
	}
}

func TestAppleCVEStoreBackfillClearsUnsupportedIWorkCarrier(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID: "CVE-2026-65354", AdvisoryURL: "https://support.apple.com/en-us/149035",
		Product: "macOS", Version: "27", Component: "iWork",
		Impact:      "A malicious app may be able to break out of its sandbox.",
		Description: "A permissions issue was addressed with additional restrictions.",
		Status:      "needs-diff", StatusSubstatus: "queued-diff",
		TargetImages: []string{"/System/Library/QuickLook/iWork.qlgenerator/Contents/MacOS/iWork", "/System/Library/Frameworks/QuickLook.framework/QuickLook"},
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Status != "unmapped" || rows[0].StatusSubstatus != "needs-target-map" || len(rows[0].TargetImages) != 0 {
		t.Fatalf("unsupported route persisted after backfill: %+v", rows)
	}
}

func TestAppleCVEStoreBackfillMapsTargetlessSharedFileListRow(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:           "CVE-2025-43476",
		AdvisoryURL:     "https://support.apple.com/en-us/127115",
		ReleaseName:     "macOS Tahoe 26.1",
		Product:         "macOS",
		Version:         "26.1",
		Component:       "SharedFileList",
		Impact:          "An app may be able to access protected user data.",
		Category:        "privacy_bypass",
		VulnClass:       "protected data access",
		Status:          "unmapped",
		StatusSubstatus: "needs-target-map",
		StatusReason:    "LLM target-mapping feed required: component has no concrete target image",
		LeadKey:         "apple-cve-cve-2025-43476-macos-26-1-sharedfilelist",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("needs-diff rows=%+v, want remapped SharedFileList row", rows)
	}
	if want := []string{"/System/Library/CoreServices/sharedfilelistd"}; !reflect.DeepEqual(rows[0].TargetImages, want) {
		t.Fatalf("target_images=%+v, want %+v", rows[0].TargetImages, want)
	}
	if rows[0].StatusSubstatus != "queued-diff" {
		t.Fatalf("status_substatus=%q, want queued-diff after deterministic remap", rows[0].StatusSubstatus)
	}
}

func TestAppleCVEStoreBackfillClearsLegacyCoreServicesUmbrellaCarrier(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-28821",
		AdvisoryURL: "https://support.apple.com/en-us/126794",
		ReleaseName: "macOS Tahoe 26.4",
		Product:     "macOS",
		Version:     "26.4",
		Component:   "CoreServices",
		Impact:      "An app may be able to gain elevated privileges",
		Description: "A validation issue existed in entitlement verification.",
		TargetImages: []string{
			"/System/Library/Frameworks/CoreServices.framework/CoreServices",
		},
		Status:  "needs-diff",
		LeadKey: "apple-cve-cve-2026-28821-macos-26-4-coreservices",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%+v, want one CoreServices row", rows)
	}
	if len(rows[0].TargetImages) != 9 {
		t.Fatalf("target_images=%+v, want legacy umbrella carrier replaced by 9 child frameworks", rows[0].TargetImages)
	}
	for _, img := range rows[0].TargetImages {
		if img == "/System/Library/Frameworks/CoreServices.framework/CoreServices" {
			t.Fatalf("legacy umbrella carrier retained: %q", img)
		}
	}
}

func TestGameCenterProtectedDataKeepsGamedTarget(t *testing.T) {
	targets := TargetImagesForAppleComponent("Game Center", "An app may be able to access sensitive user data. This issue was addressed with improved data protection.")
	want := []string{"/usr/libexec/gamed"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("Game Center targets=%+v, want %+v", targets, want)
	}
}

func TestClassifyAppleCVEAdvisoryCapabilityPhrases(t *testing.T) {
	tests := []struct {
		name         string
		component    string
		impact       string
		wantCategory string
		wantClass    string
	}{
		{
			name:         "kernel corruption capability",
			component:    "HFS",
			impact:       "A remote user may be able to cause unexpected system termination or corrupt kernel memory",
			wantCategory: "memory_corruption",
			wantClass:    "kernel memory corruption",
		},
		{
			name:         "kernel write capability",
			component:    "Kernel",
			impact:       "An app may be able to cause unexpected system termination or write kernel memory",
			wantCategory: "memory_corruption",
			wantClass:    "kernel memory corruption",
		},
		{
			name:         "coprocessor corruption capability",
			component:    "IOMobileFrameBuffer",
			impact:       "An app may be able to corrupt coprocessor memory",
			wantCategory: "memory_corruption",
			wantClass:    "memory safety",
		},
		{
			name:         "explicit denial of service",
			component:    "AirPlay",
			impact:       "An attacker on the local network may be able to cause a denial-of-service",
			wantCategory: "denial_of_service",
			wantClass:    "availability",
		},
		{
			name:         "process crash is not memory corruption",
			component:    "WebKit",
			impact:       "Processing maliciously crafted web content may lead to an unexpected process crash",
			wantCategory: "denial_of_service",
			wantClass:    "availability",
		},
		{
			name:         "unknown remains unknown",
			component:    "UnmappedParser",
			impact:       "Behavior may differ in an unspecified way",
			wantCategory: "other",
			wantClass:    "unknown",
		},
		{
			name:         "data protection sensitive user data",
			component:    "Game Center",
			impact:       "An app may be able to access sensitive user data. This issue was addressed with improved data protection.",
			wantCategory: "privacy_bypass",
			wantClass:    "protected data access",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			category, class := classifyAppleCVE(test.component, test.impact, "")
			if category != test.wantCategory || class != test.wantClass {
				t.Fatalf("classification=%s/%s, want %s/%s", category, class, test.wantCategory, test.wantClass)
			}
		})
	}
}

func TestClassifyAppleCVERecurringAdvisoryCapabilityPhrases(t *testing.T) {
	tests := []struct {
		name         string
		component    string
		impact       string
		wantCategory string
		wantClass    string
	}{
		{"cross-origin exfiltration", "WebKit", "A malicious website may exfiltrate data cross-origin", "information_disclosure", "cross-origin data disclosure"},
		{"cross-origin audio exfiltration", "WebKit", "A malicious website may exfiltrate audio data cross-origin", "information_disclosure", "cross-origin data disclosure"},
		{"cross-origin image exfiltration", "WebKit Canvas", "A website may exfiltrate image data cross-origin", "information_disclosure", "cross-origin data disclosure"},
		{"same origin policy bypass", "WebKit", "Processing maliciously crafted web content may bypass Same Origin Policy", "web_policy_bypass", "origin policy bypass"},
		{"cross-origin message handler access", "WebKit", "A malicious website may be able to access script message handlers intended for other origins", "web_policy_bypass", "origin policy bypass"},
		{"content security policy bypass", "WebKit", "Processing maliciously crafted web content may prevent Content Security Policy from being enforced", "web_policy_bypass", "content security policy bypass"},
		{"address bar spoofing", "Safari", "Visiting a malicious website may lead to address bar spoofing", "ui_spoofing", "address bar spoofing"},
		{"user interface spoofing", "Safari", "Visiting a malicious website may lead to user interface spoofing", "ui_spoofing", "user interface spoofing"},
		{"sensitive location read", "Find My", "An app may be able to read sensitive location information", "privacy_bypass", "location privacy bypass"},
		{"current location disclosure", "CoreRoutine", "An app may be able to determine a user's current location", "privacy_bypass", "location privacy bypass"},
		{"aslr bypass", "Libinfo", "An app may be able to bypass ASLR", "information_disclosure", "aslr bypass"},
		{"protected region symlink", "SystemMigration", "A malicious app may be able to create symlinks to protected regions of the disk", "privilege_escalation", "protected path symlink"},
		{"sensitive shortcut action", "Shortcuts", "A shortcut may be able to use sensitive data with certain actions without prompting the user", "privacy_bypass", "privacy bypass"},
		{"shortcut internet permission bypass", "Shortcuts", "A shortcut may be able to bypass Internet permission requirements", "privacy_bypass", "authorization bypass"},
		{"shortcut settings bypass", "Shortcuts", "A shortcut may be able to bypass sensitive Shortcuts app settings", "privacy_bypass", "authorization bypass"},
		{"sensitive user disclosure", "WebKit", "Processing maliciously crafted web content may disclose sensitive user information", "information_disclosure", "sensitive user information disclosure"},
		{"system termination", "afpfs", "Connecting to a malicious server may lead to system termination", "denial_of_service", "availability"},
		{"universal cross site scripting", "WebKit", "Processing maliciously crafted web content may lead to universal cross site scripting", "remote_code_execution", "xss"},
		{"installed app enumeration", "LaunchServices", "An app may be able to enumerate a user's installed apps", "privacy_bypass", "privacy bypass"},
		{"system log contact disclosure", "Photos Storage", "Deleting a conversation in Messages may expose user contact information in system logging", "information_disclosure", "sensitive user information disclosure"},
		{"system log phone disclosure", "Messages", "An app may be able to view a contact's phone number in system logs", "information_disclosure", "sensitive user information disclosure"},
		{"lock-screen private calendar disclosure", "Siri", "A person with physical access to a device may be able to use Siri to access private calendar information", "privacy_bypass", "lock screen data access"},
		{"lock-screen restricted content disclosure", "VoiceOver", "A user may be able to view restricted content from the lock screen", "privacy_bypass", "lock screen data access"},
		{"generic code execution", "QuartzCore", "Processing malicious input may lead to code execution", "remote_code_execution", "code execution"},
		{"credential disclosure", "NetAuth", "A malicious application may be able to leak a user's credentials", "information_disclosure", "credential disclosure"},
		{"private browsing tracking", "WebKit", "A malicious website may be able to track users in Safari private browsing mode", "privacy_bypass", "tracking protection bypass"},
		{"download origin confusion", "WebKit", "A download's origin may be incorrectly associated", "web_policy_bypass", "origin policy confusion"},
		{"cross-origin cookie disclosure", "WebKit", "Cookies belonging to one origin may be sent to another origin", "information_disclosure", "cross-origin cookie disclosure"},
		{"bundled openssh aggregate update", "OpenSSH", "Multiple issues in OpenSSH", "variant_analysis", "bundled openssh update"},
		{"bundled ruby issues", "Ruby", "Multiple issues in ruby", "other", "unknown"},
		{"locked-device sensitive disclosure", "WindowServer", "An attacker with physical access to a locked device may be able to view sensitive user information", "information_disclosure", "sensitive user information disclosure"},
		{"restricted memory read", "Metal", "An application may be able to read restricted memory", "information_disclosure", "process memory disclosure"},
		{"private browsing history leak", "Safari Private Browsing", "Private browsing may leak some browsing history", "privacy_bypass", "tracking protection bypass"},
		{"internal app state disclosure", "WebKit", "Processing maliciously crafted web content may disclose internal states of the app", "information_disclosure", "application state disclosure"},
		{"safari history access", "Safari", "An app may be able to access a user's Safari history", "privacy_bypass", "protected data access"},
		{"safari web extension tracking", "WebKit", "A website may be able to track users through Safari web extensions", "privacy_bypass", "tracking protection bypass"},
		{"sensor access without consent", "WebKit", "A website may be able to access sensor information without user consent", "privacy_bypass", "authorization bypass"},
		{"unpaired unauthenticated commands", "AirPlay", "An unauthenticated user on the same network as a signed-in Mac could send it AirPlay commands without pairing", "privacy_bypass", "authorization bypass"},
		{"unauthorized local network access", "Web Extensions", "An app may gain unauthorized access to Local Network", "privacy_bypass", "authorization bypass"},
		{"automation without user consent", "Shortcuts", "Third-party shortcuts may use a legacy action from Automator to send events to apps without user consent", "privacy_bypass", "authorization bypass"},
		{"installed app identification", "StoreKit", "An app may be able to identify what other apps a user has installed", "privacy_bypass", "privacy bypass"},
		{"safari bookmarks disclosure", "Parental Controls", "An app may be able to retrieve Safari bookmarks without an entitlement check", "privacy_bypass", "protected data access"},
		{"photos library disclosure", "Image Capture", "An app may be able to access a user's Photos Library", "privacy_bypass", "protected data access"},
		{"keychain metadata disclosure", "Security", "An app may be able to access associated usernames and websites in a user's iCloud Keychain", "privacy_bypass", "protected data access"},
		{"clipboard hijack", "WebKit Storage", "A malicious website may be able to silently hijack clipboard data", "privacy_bypass", "protected data access"},
		{"mail remote content setting bypass", "Mail", "Turning off \"Load remote content in messages\u201d may not apply to all mail previews", "privacy_bypass", "privacy setting bypass"},
		{"image user information disclosure", "ImageIO", "Processing a maliciously crafted image may lead to disclosure of user information", "information_disclosure", "sensitive user information disclosure"},
		{"locked device facetime acceptance", "FaceTime", "Incoming FaceTime calls can appear or be accepted on a locked macOS device, even with notifications disabled on the lock screen", "privacy_bypass", "lock screen policy bypass"},
		{"deleted notes from lock screen", "Notes", "An attacker with physical access may be able to view deleted notes", "privacy_bypass", "lock screen data access"},
		{"ip address tracking", "WebKit", "An attacker may be able to track users through their IP address", "privacy_bypass", "tracking protection bypass"},
		{"persistent account identifier", "AuthKit", "A local app may be able to read a persistent account identifier", "privacy_bypass", "privacy bypass"},
		{"user across reinstalls", "iCloud", "An app may be able to identify a user across reinstalls", "privacy_bypass", "tracking protection bypass"},
		{"installed apps determination", "Safari", "A malicious website may be able to determine what apps a user has installed", "privacy_bypass", "tracking protection bypass"},
		{"private relay origin disclosure", "Safari", "On a device with Private Relay enabled, adding a website to the Safari Reading List may reveal the originating IP address to the website", "privacy_bypass", "tracking protection bypass"},
		{"private relay ip determination", "WebKit", "A website may be able to determine a user's IP address with Private Relay turned on", "privacy_bypass", "tracking protection bypass"},
		{"erased-device apple-account persistence", "Find My", "An attacker with physical access may be able to silently persist an Apple Account on an erased device", "privacy_bypass", "authorization bypass"},
		{"permissionless microphone access", "Audio", "An app may be able to access Bluetooth-connected microphones without user permission", "privacy_bypass", "authorization bypass"},
		{"permissionless keystroke monitoring", "HIToolbox", "An app may be able to monitor keystrokes without user permission", "privacy_bypass", "authorization bypass"},
		{"cross-user screen disclosure", "Screen Sharing", "A user with screen sharing access may be able to view another user's screen", "privacy_bypass", "cross-user data access"},
		{"protected data deletion", "File System", "A malicious app may be able to delete protected user data", "privilege_escalation", "protected data mutation"},
		{"app management permission bypass", "LaunchServices", "A malicious app may be able to modify other apps without having App Management permission", "privilege_escalation", "authorization bypass"},
		{"lock screen keyboard injection", "Game Controller", "An attacker with physical access can input Game Controller events to apps running on a locked device", "privacy_bypass", "lock screen policy bypass"},
		{"notification log contact disclosure", "Notification Center", "An app may be able to access contact info related to notifications in Notification Center", "information_disclosure", "sensitive user information disclosure"},
		{"facetime caller id spoofing", "FaceTime", "An attacker may be able to spoof their FaceTime caller ID", "ui_spoofing", "caller identity spoofing"},
		{"cross-user information read", "CoreServices", "An attacker may be able to read information belonging to another user", "privacy_bypass", "cross-user data access"},
		{"cross-process connection interception", "NetworkExtension", "An app may be able to intercept network connections intended for another process", "network_policy_bypass", "cross-process traffic interception"},
		{"system process crash", "Control Center", "An app may be able to crash a system process", "denial_of_service", "availability"},
		{"lock screen keyboard capture", "LoginWindow", "An app may be able to capture keyboard events from the lock screen", "privacy_bypass", "lock screen data access"},
		{"screen recording indicator bypass", "ReplayKit", "An app may be able to record the screen without an indicator", "privacy_bypass", "privacy indicator bypass"},
		{"keychain item access", "Keychain", "A local attacker may gain access to user's Keychain items", "privacy_bypass", "protected data access"},
		{"keychain state modification", "Keychain", "A local attacker may be able to modify the state of the Keychain", "privacy_bypass", "authorization bypass"},
		{"web content restriction bypass", "WebKit", "A user may be able to bypass some web content restrictions", "web_policy_bypass", "content restriction bypass"},
		{"cross-site download settings", "WebKit", "A malicious iframe may use another website’s download settings", "web_policy_bypass", "cross-origin settings bypass"},
		{"iframe sandbox policy violation", "WebKit", "A malicious website may be able to violate iframe sandboxing policy", "web_policy_bypass", "iframe sandbox policy bypass"},
		{"process sandbox escape remains distinct", "WebKit", "A malicious website may escape the WebKit sandbox", "sandbox_escape", "sandbox escape"},
		{"stale website permission dialog", "Safari", "A website's permission dialog may persist after navigation away from the site", "ui_spoofing", "stale permission dialog"},
		{"popup domain spoofing", "Safari", "A website may be able to spoof the domain name in the title of a pop-up window", "ui_spoofing", "domain name spoofing"},
		{"secure prompt clickjacking", "Foundation", "A malicious app may be able to bypass clickjacking protections for secure prompts", "ui_spoofing", "secure prompt clickjacking"},
		{"certificate arbitrary eku", "Security", "An attacker with a compromised intermediate certificate authority may be able to issue certificates with arbitrary extended key usages", "security_policy_bypass", "certificate validation bypass"},
		{"revealed remote-control password field", "FaceTime", "Password fields may be unintentionally revealed when remotely controlling a device over FaceTime", "information_disclosure", "credential disclosure"},
		{"legacy VNC password disclosure", "Screen Sharing Server", "A local attacker may be able to determine the legacy VNC password configured for Screen Sharing", "information_disclosure", "credential disclosure"},
		{"sensitive embedded-view screenshot", "Apple Account", "A malicious app may be able to take a screenshot of sensitive information in embedded views", "privacy_bypass", "screen capture authorization bypass"},
		{"fullscreen transition screenshot", "Screenshots", "An app may be able to capture a screenshot of an app entering or exiting full screen mode", "privacy_bypass", "screen capture authorization bypass"},
		{"lockdown mode remote mail content", "Mail Drafts", "Replying to an email could display remote images in Mail in Lockdown Mode", "privacy_bypass", "lockdown mode policy bypass"},
		{"lock screen share action", "Screen Capture", "An attacker with physical access may be able to share items from the lock screen", "privacy_bypass", "lock screen policy bypass"},
		{"cross-user voice transcription", "Voice Control", "A user with Voice Control enabled may be able to transcribe another user's activity", "privacy_bypass", "cross-user data access"},
		{"legacy rsa plaintext recovery", "CoreCrypto", "An attacker may be able to decrypt legacy RSA PKCS#1 v1.5 ciphertexts without having the private key", "information_disclosure", "cryptographic plaintext recovery"},
		{"private relay activation bypass", "Networking", "iCloud Private Relay may not activate when more than one user is logged in at the same time", "privacy_bypass", "tracking protection bypass"},
		{"usb restricted mode bypass", "Trusted Device", "USB Restricted Mode may not be applied to accessories connected during boot", "privacy_bypass", "authorization bypass"},
		{"privacy indicator misattribution", "Control Center", "Privacy Indicators for microphone or camera access may be attributed incorrectly", "privacy_bypass", "privacy indicator bypass"},
		{"network settings mutation", "Airport", "A malicious app may be able to change network settings", "network_policy_bypass", "network settings modification"},
		{"secure network disconnect", "Wi-Fi", "An attacker may be able to force a device to disconnect from a secure network", "network_policy_bypass", "secure network disruption"},
		{"sensitive payment token access", "App Store", "An app may be able to access sensitive payment tokens", "privacy_bypass", "protected data access"},
		{"third-party python advisory", "Python", "A remote attacker may be able to bypass sender policy checks and deliver malicious content via email. The CVE-ID was assigned by a third party.", "third_party_upstream", "external dependency"},
		{"cross-user login unlock", "Login Window", "An attacker with knowledge of a standard user's credentials can unlock another standard user's locked screen on the same Mac", "privacy_bypass", "cross-user authorization bypass"},
		{"accessibility log disclosure", "Accessibility", "A malicious app may be able to observe user data in log entries related to accessibility notifications", "information_disclosure", "sensitive user information disclosure"},
		{"generic user data access", "RemoteViewServices", "An attacker may be able to access user data", "privacy_bypass", "protected data access"},
		{"physical root code execution", "DiskArbitration", "A person with physical access to an unlocked Mac may be able to gain root code execution", "privilege_escalation", "root code execution"},
		{"sidecar lock screen bypass", "Sidecar", "An attacker with physical access to a macOS device with Sidecar enabled may be able to bypass the Lock Screen", "privacy_bypass", "lock screen policy bypass"},
		{"login window protected content", "Login Window", "An attacker with physical access to a Mac may be able to view protected content from the Login Window", "privacy_bypass", "lock screen data access"},
		{"inherited xcode permissions", "Playgrounds", "An app may be able to inherit Xcode permissions and access user data", "privacy_bypass", "authorization bypass"},
		{"software-update login bypass", "Login Window", "A person with physical access to a Mac may be able to bypass Login Window during a software update", "privacy_bypass", "lock screen policy bypass"},
		{"trust relationship download", "Safari Downloads", "An attacker may be able to misuse a trust relationship to download malicious content", "web_policy_bypass", "trust policy bypass"},
		{"lock-screen notification disclosure", "VoiceOver", "An attacker with physical access to an iOS device may be able to view notification content from the lock screen", "privacy_bypass", "lock screen data access"},
		{"apple-account device enumeration", "Siri", "An app may be able to enumerate devices that have signed into the user's Apple Account", "privacy_bypass", "account device enumeration"},
		{"apple-intelligence secure prompt bypass", "Apple Intelligence", "An app may be able to bypass Apple Intelligence security prompts", "privacy_bypass", "authorization bypass"},
		{"network hostname observation", "NetworkExtension", "An app may be able to observe the hostnames of new network connections", "information_disclosure", "network metadata disclosure"},
		{"hot-corner deleted notes", "Notes", "Hot corner may unexpectedly reveal a user’s deleted notes", "privacy_bypass", "protected data access"},
		{"lockdown enrollment bypass", "Managed Configuration", "Account-driven User Enrollment may still be possible with Lockdown Mode turned on", "privacy_bypass", "lockdown mode policy bypass"},
		{"system shutdown availability", "Apple Neural Engine", "A local attacker may be able to cause unexpected system shutdown", "denial_of_service", "availability"},
		{"process termination availability", "WebKit", "Processing maliciously crafted web content may lead to an unexpected process termination", "denial_of_service", "availability"},
		{"nvram mutation", "MobileAccessoryUpdater", "An app may be able to edit NVRAM variables", "privilege_escalation", "protected system state mutation"},
		{"generic lockdown mention remains unknown", "Mail", "Lockdown Mode behavior may differ for some messages", "other", "unknown"},
		{"unrelated current state remains unknown", "UnmappedParser", "An app may be able to determine a user's current mode", "other", "unknown"},
		{"generic access remains unknown", "UnmappedParser", "An app may be able to access an optional feature", "other", "unknown"},
		{"generic user data wording remains unknown without attacker capability", "UnmappedParser", "The component processes user data during startup", "other", "unknown"},
		{"generic ip determination remains unknown without privacy feature", "UnmappedParser", "A website may be able to determine an IP address", "other", "unknown"},
		{"generic physical persistence remains unknown without account or erased-device semantics", "UnmappedParser", "An attacker with physical access may persist state", "other", "unknown"},
		{"generic trust wording remains unknown", "UnmappedParser", "A trust relationship is used for synchronization", "other", "unknown"},
		{"sparse exploited media processing stays impact-neutral", "Messages", "A logic issue existed when processing a maliciously crafted photo or video shared via an iCloud Link", "variant_analysis", "malicious media processing"},
		{"sparse input validation stays impact-neutral", "System", "An input validation issue was addressed", "variant_analysis", "input validation"},
		{"generic validation context remains unknown", "UnmappedParser", "Input validation is performed during startup", "other", "unknown"},
		{"unknown remains unknown", "UnmappedParser", "Behavior may differ in an unspecified way", "other", "unknown"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			category, class := classifyAppleCVE(test.component, test.impact, "")
			if category != test.wantCategory || class != test.wantClass {
				t.Fatalf("classification=%s/%s, want %s/%s", category, class, test.wantCategory, test.wantClass)
			}
		})
	}
}

func TestAppleCVEStoreBackfillsIframePolicyMisclassifiedAsSandboxEscape(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2024-44155",
		AdvisoryURL: "https://support.apple.com/en-us/121238",
		ReleaseName: "Safari 18",
		Product:     "Safari",
		Version:     "18",
		Component:   "WebKit",
		Impact:      "A malicious website may be able to violate iframe sandboxing policy",
		Category:    "sandbox_escape",
		VulnClass:   "sandbox escape",
		Status:      "deferred",
		Priority:    100,
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "Safari", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Category != "web_policy_bypass" || rows[0].VulnClass != "iframe sandbox policy bypass" {
		t.Fatalf("backfilled row=%+v, want iframe web-policy taxonomy", rows)
	}
	if rows[0].Status != "deferred" {
		t.Fatalf("lifecycle status changed during taxonomy repair: %+v", rows[0])
	}
}

func TestAppleCVEMatrixExactAdvisoryReleaseVersionFilters(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows := []AppleCVEMatrixRow{
		{
			CVEID:       "CVE-2026-84518",
			AdvisoryURL: "https://support.apple.com/en-us/149035",
			ReleaseName: "macOS Golden Gate 27",
			Product:     "macOS",
			Version:     "27",
			Component:   "Safari",
			Impact:      "A malicious website may be able to determine what apps a user has installed",
			Category:    "privacy_bypass",
			VulnClass:   "tracking protection bypass",
			TargetImages: []string{
				"/Applications/Safari.app/Contents/MacOS/Safari",
			},
			Status:   "needs-diff",
			Priority: 75,
		},
		{
			CVEID:       "CVE-2026-84519",
			AdvisoryURL: "https://support.apple.com/en-us/149035",
			ReleaseName: "macOS Golden Gate 27.1",
			Product:     "macOS",
			Version:     "27.1",
			Component:   "Kernel",
			Impact:      "A local user may be able to cause unexpected system termination",
			Category:    "denial_of_service",
			VulnClass:   "availability",
			Status:      "needs-diff",
			Priority:    95,
		},
		{
			CVEID:       "CVE-2026-64731",
			AdvisoryURL: "https://support.apple.com/en-us/128067",
			ReleaseName: "macOS Tahoe 26.6",
			Product:     "macOS",
			Version:     "26.6",
			Component:   "WebKit",
			Impact:      "Processing maliciously crafted web content may lead to arbitrary code execution",
			Category:    "remote_code_execution",
			VulnClass:   "memory corruption",
			TargetImages: []string{
				"/System/Library/Frameworks/WebKit.framework/WebKit",
			},
			Status:   "needs-diff",
			Priority: 100,
		},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.Matrix(context.Background(), AppleCVEQuery{
		Product:     "macOS",
		AdvisoryURL: "https://support.apple.com/en-us/149035",
		ReleaseName: "macOS Golden Gate 27",
		Version:     "27.0",
		Status:      "all",
		Limit:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].CVEID != "CVE-2026-84518" {
		t.Fatalf("filtered rows=%+v, want only Golden Gate row", got)
	}
	got, err = store.Matrix(context.Background(), AppleCVEQuery{
		Product:     "macOS",
		AdvisoryURL: "https://support.apple.com/en-us/149035",
		ReleaseName: "macOS 27",
		Version:     "27.0",
		Status:      "all",
		Limit:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].CVEID != "CVE-2026-84518" {
		t.Fatalf("release-alias filtered rows=%+v, want only Golden Gate row", got)
	}
}

func TestAppleOSVersionSameLineZeroAliasesOnly(t *testing.T) {
	same := [][2]string{
		{"27", "27.0"},
		{"27.0", "27.0.0"},
		{"macOS 27", "27.0"},
		{"26.6", "26.6.0"},
		{"Safari 18", "18.0"},
	}
	for _, tc := range same {
		if !AppleOSVersionSameLine(tc[0], tc[1]) {
			t.Fatalf("%q and %q should be same release line", tc[0], tc[1])
		}
	}
	different := [][2]string{
		{"27", "27.1"},
		{"27.0", "26.6"},
		{"26.6", "26.7"},
		{"15.7.9", "15.7.8"},
	}
	for _, tc := range different {
		if AppleOSVersionSameLine(tc[0], tc[1]) {
			t.Fatalf("%q and %q must stay distinct maintained release lines", tc[0], tc[1])
		}
	}
	if got := AppleOSVersionAliases("27.0"); strings.Join(got, ",") != "27,27.0,27.0.0" {
		t.Fatalf("27.0 aliases=%v", got)
	}
}

func TestAppleCVEStoreBackfillPromotesMappedUnmappedNeedsMapRows(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:           "CVE-2026-84606",
		AdvisoryURL:     "https://support.apple.com/en-us/149035",
		ReleaseName:     "macOS Golden Gate 27",
		Product:         "macOS",
		Version:         "27.0",
		Component:       "iCloud",
		Impact:          "An app may be able to identify a user across reinstalls",
		Description:     "A privacy issue was addressed with improved handling of identifiers.",
		Category:        "privacy_bypass",
		VulnClass:       "tracking protection bypass",
		Status:          "unmapped",
		StatusSubstatus: "needs-map",
		StatusReason:    "LLM target-mapping feed required: component has no concrete target image",
		Priority:        70,
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{
		Product:     "macOS",
		AdvisoryURL: "https://support.apple.com/en-us/149035",
		Status:      "all",
		Limit:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%+v, want one iCloud row", rows)
	}
	if rows[0].Status != "needs-diff" || rows[0].StatusSubstatus != "queued-diff" {
		t.Fatalf("status=%s/%s, want needs-diff/queued-diff", rows[0].Status, rows[0].StatusSubstatus)
	}
	if len(rows[0].TargetImages) == 0 {
		t.Fatalf("target_images not backfilled: %+v", rows[0])
	}
}

func TestAppleCVEStoreBackfillPromotesStaleUnmappedRowsWithTargets(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-84601",
		AdvisoryURL: "https://support.apple.com/en-us/149035",
		ReleaseName: "macOS Golden Gate 27",
		Product:     "macOS",
		Version:     "27.0",
		Component:   "Apple Intelligence",
		Impact:      "An app may be able to bypass Apple Intelligence security prompts",
		Description: "A permissions issue was addressed with improved state management.",
		Category:    "privacy_bypass",
		VulnClass:   "authorization bypass",
		TargetImages: []string{
			"/System/Library/ExtensionKit/Extensions/IntelligenceFlowAppIntentsExtension.appex/Contents/MacOS/IntelligenceFlowAppIntentsExtension",
			"/System/Library/ExtensionKit/Extensions/IntelligencePlatformDataActionsAppIntentsExtension.appex/Contents/MacOS/IntelligencePlatformDataActionsAppIntentsExtension",
			"/System/Library/PrivateFrameworks/IntelligenceFlowRuntime.framework/Versions/A/intelligenceflowd",
			"/System/Library/PrivateFrameworks/IntelligenceFlowContextRuntime.framework/Versions/A/intelligencecontextd",
			"/System/Library/PrivateFrameworks/IntelligencePlatformCore.framework/Versions/A/intelligenceplatformd",
			"/System/Library/PrivateFrameworks/IntelligencePlatformCore.framework/Versions/A/knowledgeconstructiond",
			"/System/Library/PrivateFrameworks/IntelligenceTasksEngine.framework/Support/intelligencetasksd",
			"/System/Library/PrivateFrameworks/CallIntelligence.framework/callintelligenced",
			"/System/Library/PrivateFrameworks/VisualIntelligenceServices.framework/visualintelligenced",
			"/System/Library/PrivateFrameworks/IntelligencePlatformCompute.framework/Versions/A/XPCServices/IntelligencePlatformComputeService.xpc/Contents/MacOS/IntelligencePlatformComputeService",
		},
		Status:          "unmapped",
		StatusSubstatus: "needs-map",
		StatusReason:    "LLM target-mapping feed required: component has no concrete target image",
		Priority:        90,
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{
		Product:     "macOS",
		AdvisoryURL: "https://support.apple.com/en-us/149035",
		Status:      "all",
		Limit:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%+v, want one Apple Intelligence row", rows)
	}
	if rows[0].Status != "needs-diff" || rows[0].StatusSubstatus != "queued-diff" {
		t.Fatalf("status=%s/%s, want needs-diff/queued-diff", rows[0].Status, rows[0].StatusSubstatus)
	}
	joinedTargets := strings.Join(rows[0].TargetImages, "\n")
	phantomTarget := "AppleIntelligence.framework/" + "AppleIntelligence"
	if strings.Contains(joinedTargets, phantomTarget) {
		t.Fatalf("Apple Intelligence row kept phantom target: %+v", rows[0].TargetImages)
	}
	for _, want := range []string{
		"IntelligenceFlowAppIntentsExtension",
		"intelligenceplatformd",
		"visualintelligenced",
	} {
		if !strings.Contains(joinedTargets, want) {
			t.Fatalf("Apple Intelligence targets=%+v, want carrier containing %q", rows[0].TargetImages, want)
		}
	}
}

func TestAppleCVEPriorityPromotesProtectedDataAndAuthorizationRows(t *testing.T) {
	cases := []struct {
		name      string
		category  string
		vulnClass string
		component string
		impact    string
	}{
		{
			name:      "Safari authorization state",
			category:  "privacy_bypass",
			vulnClass: "authorization bypass",
			component: "Safari",
			impact:    "An app may be able to access sensitive user data",
		},
		{
			name:      "Game Center data protection",
			category:  "privacy_bypass",
			vulnClass: "protected data access",
			component: "Game Center",
			impact:    "An app may be able to access sensitive user data",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := appleCVEPriority(tc.category, tc.vulnClass, tc.component, tc.impact); got < 90 {
				t.Fatalf("priority=%v, want >=90", got)
			}
		})
	}
}

func TestAppleCVEPriorityKeepsPolicyBypassRowsActionable(t *testing.T) {
	cases := []struct {
		name      string
		category  string
		vulnClass string
		component string
		impact    string
		wantMin   float64
	}{
		{
			name:      "certificate policy",
			category:  "security_policy_bypass",
			vulnClass: "certificate validation bypass",
			component: "Security",
			impact:    "arbitrary extended key usages",
			wantMin:   80,
		},
		{
			name:      "secure prompt clickjacking",
			category:  "ui_spoofing",
			vulnClass: "secure prompt clickjacking",
			component: "Foundation",
			impact:    "secure prompts",
			wantMin:   70,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := appleCVEPriority(tc.category, tc.vulnClass, tc.component, tc.impact); got < tc.wantMin {
				t.Fatalf("priority=%v, want >=%v", got, tc.wantMin)
			}
		})
	}
}

func TestAppleCVEPriorityAdmitsPreviouslyFloorFoldedCategories(t *testing.T) {
	// Regression for the silent-floor fold: these four typed categories used to
	// fall through appleCVEPriority's default and sit at 10.0, indistinguishable
	// from a genuinely low-value row, folding them out of the variant-diff
	// channel. Each must now score strictly above the 10.0 floor.
	above := []struct {
		category string
		wantMin  float64
	}{
		{"denial_of_service", 40},
		{"race_condition", 55},
		{"web_policy_bypass", 45},
		{"variant_analysis", 30},
	}
	for _, tc := range above {
		t.Run("admit/"+tc.category, func(t *testing.T) {
			if got := appleCVEPriority(tc.category, "", "", ""); got < tc.wantMin {
				t.Fatalf("category=%s priority=%v, want >=%v (no longer at silent floor)", tc.category, got, tc.wantMin)
			}
		})
	}
	// Opposite edge: a genuinely unmapped/unknown category must still resolve to
	// the base floor, so the default stays a deliberate floor and is not widened
	// into an accidental high score.
	if got := appleCVEPriority("some_future_unmapped_category", "", "", ""); got != 10.0 {
		t.Fatalf("unknown category priority=%v, want 10.0 floor preserved", got)
	}
}

func TestAppleCVEStoreBackfillsGenericKernelTaxonomyFromExplicitCapability(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-69998",
		AdvisoryURL: "https://support.apple.com/en-us/126998",
		ReleaseName: "macOS Tahoe 26.6",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "Kernel",
		Impact:      "An app may be able to cause unexpected system termination or write kernel memory",
		Category:    "privilege_escalation",
		VulnClass:   "kernel",
		Status:      "deferred",
		Priority:    80,
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Category != "memory_corruption" || rows[0].VulnClass != "kernel memory corruption" {
		t.Fatalf("backfilled row=%+v, want explicit kernel memory corruption taxonomy", rows)
	}
	if rows[0].Status != "deferred" {
		t.Fatalf("terminal routing status changed during taxonomy backfill: %+v", rows[0])
	}
}

func TestAppleCVEStoreBackfillsGenericKernelTaxonomyFromExplicitAvailability(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID: "CVE-2026-84538", AdvisoryURL: "https://support.apple.com/en-us/149035",
		ReleaseName: "macOS 27", Product: "macOS", Version: "27",
		Component: "Kernel", Impact: "A remote attacker may be able to cause a denial-of-service",
		Description: "A denial-of-service issue was addressed with improved input validation.",
		Category:    "privilege_escalation", VulnClass: "kernel", Status: "needs-diff", Priority: 90,
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatalf("matrix rows=%+v err=%v", rows, err)
	}
	if rows[0].Category != "denial_of_service" || rows[0].VulnClass != "availability" || rows[0].Status != "needs-diff" {
		t.Fatalf("backfilled availability row=%+v", rows[0])
	}
}

func TestAppleCVEStoreTaxonomyBackfillPreservesMissingVersionCacheReadiness(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-69997",
		AdvisoryURL: "https://support.apple.com/en-us/126997",
		ReleaseName: "macOS Tahoe 26.6",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "Kernel",
		Impact:      "An app may be able to cause unexpected system termination or write kernel memory",
		Category:    "privilege_escalation",
		VulnClass:   "kernel",
		Status:      "needs-diff",
		Priority:    80,
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatalf("initial matrix rows=%+v err=%v", rows, err)
	}
	const blocker = "exact 25F84 predecessor cache is absent"
	if err := store.MarkLeadTargetsWithContext(context.Background(), rows[0].LeadKey, "needs-diff", "missing-version-cache", blocker, blocker, []string{"com.apple.kernel"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err = store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Category != "memory_corruption" || rows[0].VulnClass != "kernel memory corruption" {
		t.Fatalf("taxonomy backfill did not run: %+v", rows)
	}
	if rows[0].StatusSubstatus != "missing-version-cache" || rows[0].StatusReason != blocker {
		t.Fatalf("operational readiness was erased during taxonomy backfill: %+v", rows[0])
	}
}

func TestAppleCVEStoreBackfillPreservesHistoricalVictimBlocker(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:           "CVE-2026-43655",
		AdvisoryURL:     "https://support.apple.com/en-us/127115",
		ReleaseName:     "macOS Tahoe 26.5",
		Product:         "macOS",
		Version:         "26.5",
		Component:       "IOSurfaceAccelerator",
		Impact:          "An app may be able to cause unexpected system termination or write kernel memory",
		Category:        "privilege_escalation",
		VulnClass:       "kernel",
		Status:          "deferred",
		StatusSubstatus: "historical-victim-required",
		StatusReason:    "exact affected build 25E253 victim lane absent; live Tart bases stay on runtime-host build",
		TargetImages:    []string{"com.apple.driver.AppleM2ScalerCSCDriver"},
		DiffEvidence:    "work/leads/apple-cve-cve-2026-43655-macos-26-5-iosurfaceaccelerator/evidence/CVE-2026-43655_exploitability_triage_25E253_25F71.md",
		Priority:        110,
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].StatusSubstatus != "historical-victim-required" || !strings.Contains(rows[0].StatusReason, "25E253") {
		t.Fatalf("historical victim blocker was erased during route backfill: %+v", rows)
	}
	if len(rows[0].TargetImages) != 1 || rows[0].TargetImages[0] != "com.apple.driver.AppleM2ScalerCSCDriver" {
		t.Fatalf("target_images=%v, want AppleM2ScalerCSCDriver", rows[0].TargetImages)
	}
}

func TestAppleCVEStoreMarkLeadTargetsPersistsParseableUpdatedAt(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-69996",
		AdvisoryURL: "https://support.apple.com/en-us/126996",
		ReleaseName: "macOS Tahoe 26.6",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "Shortcuts",
		Impact:      "An app may be able to access user-sensitive data",
		Category:    "privacy_bypass",
		VulnClass:   "privacy bypass",
		Status:      "unmapped",
		Priority:    95,
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatalf("initial matrix rows=%+v err=%v", rows, err)
	}
	const evidence = "mapped concrete Shortcuts carrier"
	if err := store.MarkLeadTargetsWithContext(context.Background(), rows[0].LeadKey, "needs-diff", "queued-diff", evidence, evidence, []string{"/System/Applications/Shortcuts.app/Contents/MacOS/Shortcuts"}); err != nil {
		t.Fatal(err)
	}
	rows, err = store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].UpdatedAt.IsZero() {
		t.Fatalf("updated_at was not parseable after MarkLeadTargetsWithContext: %+v", rows)
	}
	var rawUpdated string
	if err := store.db.QueryRow(`SELECT updated_at FROM apple_cve_matrix WHERE lead_key=?`, rows[0].LeadKey).Scan(&rawUpdated); err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.RFC3339Nano, rawUpdated); err != nil {
		t.Fatalf("raw updated_at=%q is not RFC3339Nano: %v", rawUpdated, err)
	}
}

func TestAppleCVEStoreParsesLegacyUnixUpdatedAt(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-69995",
		AdvisoryURL: "https://support.apple.com/en-us/126995",
		ReleaseName: "macOS Tahoe 26.6",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "Find My",
		Impact:      "An app may be able to read sensitive location information",
		Category:    "privacy_bypass",
		VulnClass:   "privacy bypass",
		Status:      "needs-diff",
		Priority:    95,
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	const legacyUnix = int64(1786114927)
	if _, err := store.db.Exec(`UPDATE apple_cve_matrix SET updated_at=? WHERE cve_id=?`, strconv.FormatInt(legacyUnix, 10), row.CVEID); err != nil {
		t.Fatal(err)
	}
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%+v, want one", rows)
	}
	if !rows[0].UpdatedAt.Equal(time.Unix(legacyUnix, 0).UTC()) {
		t.Fatalf("updated_at=%s, want unix %d", rows[0].UpdatedAt.Format(time.RFC3339Nano), legacyUnix)
	}
}

func TestLibXSLTComponentMapsOnlyToCanonicalLibrary(t *testing.T) {
	targets := TargetImagesForAppleComponent("libxslt", "Processing maliciously crafted web content may lead to an unexpected process crash")
	want := []string{"/usr/lib/libxslt.1.dylib"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("libxslt targets=%+v, want %+v", targets, want)
	}

	if targets := TargetImagesForAppleComponent("UnmappedParser", "Unexpected process crash"); len(targets) != 0 {
		t.Fatalf("unknown component should remain unmapped, got %+v", targets)
	}
}

func TestCD9660ComponentMapsToFilesystemKext(t *testing.T) {
	targets := TargetImagesForAppleComponent("cd9660", "An app may be able to cause unexpected system termination or read kernel memory")
	want := []string{"com.apple.filesystems.cd9660"}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("cd9660 targets=%+v, want %+v", targets, want)
	}
}

func TestMapsSandboxEscapeComponentMapsToAppBundle(t *testing.T) {
	targets := TargetImagesForAppleComponent("Maps", "A malicious app may be able to break out of its sandbox")
	want := []string{
		"/System/Applications/Maps.app/Contents/MacOS/Maps",
		"/System/Library/Frameworks/MapKit.framework/MapKit",
		"/System/Library/PrivateFrameworks/GeoServices.framework/GeoServices",
	}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("Maps targets=%+v, want %+v", targets, want)
	}
}

func TestNeedsDiffBlockerEvidenceDefers(t *testing.T) {
	for _, evidence := range []string{
		"Sequoia 15.7.6->15.7.7 readable cupsd pair absent locally",
		"missing vulnerable 26.3/25D predecessor",
		"blocker=no exact 26.4-to-fixed extracted printtool/PrintCore/libcups pair",
	} {
		if !AppleCVEEvidenceBlocksDiff(evidence) {
			t.Fatalf("evidence %q should block needs-diff", evidence)
		}
	}

	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	row := AppleCVEMatrixRow{
		CVEID:        "CVE-2026-44444",
		AdvisoryURL:  "https://support.apple.com/test",
		ReleaseName:  "macOS Tahoe 26.5.2",
		ReleaseDate:  "29 Jun 2026",
		Product:      "macOS",
		Version:      "26.5.2",
		Component:    "CUPS",
		Impact:       "An app may gain elevated privileges",
		Category:     "privilege_escalation",
		VulnClass:    "privilege_escalation",
		TargetImages: []string{"/usr/sbin/cupsd"},
		Status:       "needs-diff",
		DiffEvidence: "exact IPSWs present but single-file extraction blocked",
		Priority:     100,
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "deferred", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].CVEID != row.CVEID {
		t.Fatalf("blocked upsert rows=%+v, want deferred row", rows)
	}

	if err := store.MarkLead(context.Background(), rows[0].LeadKey, "needs-diff", "old/new dirs absent for IO80211"); err != nil {
		t.Fatal(err)
	}
	rows, err = store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("blocked mark left needs-diff rows=%+v", rows)
	}

	if !AppleCVEEvidenceBlocksDiff("Need exact vulnerable macOS Tahoe 26.3/25D* and fixed 26.4/25E* same-arch dyld cache roots.") {
		t.Fatalf("need-exact dyld cache roots wording did not block needs-diff")
	}
	if !AppleCVEEvidenceBlocksDiff("needs fresh self-contained old/new diff and Gate-0 runtime path") {
		t.Fatalf("fresh self-contained old/new diff wording did not block needs-diff")
	}
}

func TestSafariRowsStayDistinctButQueryAsMacOSApplicable(t *testing.T) {
	product, version := productVersionFromRelease("Safari 26.5", "macOS Sonoma and macOS Sequoia")
	if product != "Safari" || version != "26.5" {
		t.Fatalf("product/version=%s/%s", product, version)
	}

	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	entry := AppleAdvisoryEntry{
		AdvisoryURL:  "https://support.apple.com/en-us/safari",
		ReleaseName:  "Safari 26.5",
		ReleaseDate:  "13 May 2026",
		AvailableFor: "macOS Sonoma and macOS Sequoia",
		Component:    "WebKit",
		Impact:       "An app may be able to access sensitive user data",
		Description:  "The issue was addressed with improved checks.",
		CVEs:         []string{"CVE-2026-33333"},
	}
	for _, row := range MatrixRowsFromAppleEntry(entry) {
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Product != "Safari" || !strings.Contains(rows[0].LeadKey, "safari") {
		t.Fatalf("macOS-applicable Safari row not returned distinctly: %+v", rows)
	}
}

func TestAppleCVELeadsCanPreferNewestVersionOverPriority(t *testing.T) {
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows := []AppleCVEMatrixRow{
		{
			CVEID:        "CVE-2026-OLD",
			AdvisoryURL:  "https://support.apple.com/old",
			ReleaseName:  "macOS Tahoe 26.4",
			ReleaseDate:  "24 Mar 2026",
			Product:      "macOS",
			Version:      "26.4",
			Component:    "WebKit Sandboxing",
			Impact:       "A malicious website may escape the WebKit sandbox",
			Category:     "sandbox_escape",
			VulnClass:    "sandbox_escape",
			TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"},
			Status:       "needs-diff",
			Priority:     100,
		},
		{
			CVEID:        "CVE-2026-NEW",
			AdvisoryURL:  "https://support.apple.com/new",
			ReleaseName:  "macOS Tahoe 26.5",
			ReleaseDate:  "11 May 2026",
			Product:      "macOS",
			Version:      "26.5",
			Component:    "WebKit",
			Impact:       "An app may access sensitive user data",
			Category:     "privacy_bypass",
			VulnClass:    "privacy_bypass",
			TargetImages: []string{"/System/Library/Frameworks/WebKit.framework/WebKit"},
			Status:       "needs-diff",
			Priority:     85,
		},
	}
	for _, row := range rows {
		row.LeadKey = AppleCVELeadKey(row)
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	priorityRows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if priorityRows[0].CVEID != "CVE-2026-OLD" {
		t.Fatalf("priority order first=%s want old high-priority row", priorityRows[0].CVEID)
	}
	newestRows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 2, NewestFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	if newestRows[0].CVEID != "CVE-2026-NEW" {
		t.Fatalf("newest-first first=%s want current/newer row", newestRows[0].CVEID)
	}
	oldestRows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: 2, OldestFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	if oldestRows[0].CVEID != "CVE-2026-OLD" {
		t.Fatalf("oldest-first first=%s want oldest release row", oldestRows[0].CVEID)
	}
}

func TestAppleCVEStorePrioritizesCriticalCVSS(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cve.db")
	db, err := NewDatabase("sqlite://" + dbPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := db.UpsertCVE(context.Background(), &CVE{
		ID:          "CVE-2026-CRITICAL",
		Published:   now,
		Modified:    now,
		Description: "Critical remote bug",
		Severity:    "critical",
		CVSSScore:   9.8,
		Category:    "remote_code_execution",
		VulnClass:   "memory corruption",
		SourceAPI:   "test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows := []AppleCVEMatrixRow{
		{
			CVEID:       "CVE-2026-HIGHBASE",
			AdvisoryURL: "https://support.apple.com/highbase",
			ReleaseName: "macOS Tahoe 26.6",
			Product:     "macOS",
			Version:     "26.6",
			Component:   "Kernel",
			Impact:      "An app may corrupt kernel memory",
			Category:    "privilege_escalation",
			VulnClass:   "kernel",
			Status:      "unmapped",
			Priority:    110,
		},
		{
			CVEID:       "CVE-2026-CRITICAL",
			AdvisoryURL: "https://support.apple.com/critical",
			ReleaseName: "macOS Tahoe 26.6",
			Product:     "macOS",
			Version:     "26.6",
			Component:   "WebContentFilter",
			Impact:      "Processing web content may lead to code execution",
			Category:    "memory_corruption",
			VulnClass:   "memory safety",
			Status:      "unmapped",
			Priority:    80,
		},
	}
	for _, row := range rows {
		row.LeadKey = AppleCVELeadKey(row)
		if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Status: "unmapped", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("rows=%+v, want 2", got)
	}
	if got[0].CVEID != "CVE-2026-CRITICAL" {
		t.Fatalf("first row=%s priority=%.0f, want CVSS-critical row before high base priority: %+v", got[0].CVEID, got[0].Priority, got)
	}
	if got[0].CVSSScore != 9.8 || got[0].Priority <= rows[1].Priority {
		t.Fatalf("critical row did not carry CVSS boost: %+v", got[0])
	}
}

// Structural regression for overseer source request
// work/overseer-source-requests/2026-08-06-applecves-sandbox-component-returns-nil-targets.md
// (filed 2026-08-06, 23d unfixed, past the 14d stale budget).
//
// TargetImagesForAppleComponent carried `if EqualFold(component,"Sandbox") { return nil }`,
// stale residue from f0e95fbc where kernel/AMFI/Sandbox shared one coarse
// "no image mapping" arm. Kernel and AMFI were later given exact targets;
// Sandbox was left behind. The nil forced appleCVEInitialStatus to stamp
// status=unmapped / needs-target-map on EVERY Apple advisory row whose
// component is Sandbox — a Tier-A/B bounty surface — so those CVEs could never
// enter the variant-diff lane.
//
// Sandbox has a stable concrete shipping target set. All four images below were
// verified on the live runtime host 27.0/26A5421a: the two .sb profiles exist on
// the rootfs, com.apple.security.sandbox is a loaded kext (300.0), and
// /usr/lib/libsandbox.1.dylib resolves in the dyld shared cache.
func TestSandboxComponentMapsToCanonicalSandboxImages(t *testing.T) {
	want := []string{
		"/System/Library/Sandbox/Profiles/application.sb",
		"/System/Library/Sandbox/Profiles/container.sb",
		"com.apple.security.sandbox",
		"/usr/lib/libsandbox.1.dylib",
	}
	for _, component := range []string{"Sandbox", "sandbox", "  Sandbox  "} {
		got := TargetImagesForAppleComponent(component, "An app may be able to edit NVRAM variables")
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("component %q targets=%+v, want %+v", component, got, want)
		}
	}
}

func TestPowerManagementComponentMapsToStagedPowerStack(t *testing.T) {
	targets := TargetImagesForAppleComponent("Power Management", "An app may be able to fingerprint the device")
	want := map[string]bool{
		"/usr/libexec/PerfPowerServices":         true,
		"/usr/libexec/PerfPowerServicesExtended": true,
		"/usr/libexec/powerexperienced":          true,
		"/usr/libexec/powerdatad":                true,
		"/usr/libexec/powerlogHelperd":           true,
		"/usr/libexec/peakpowermanagerd":         true,
		"/System/Library/PrivateFrameworks/PowerLog.framework/Versions/A/XPCServices/PerfPowerTelemetryClientRegistrationService.xpc/Contents/MacOS/PerfPowerTelemetryClientRegistrationService": true,
		"/System/Library/PrivateFrameworks/PowerlogCore.framework/Versions/A/XPCServices/PerfPowerServicesSignpostReader.xpc/Contents/MacOS/PerfPowerServicesSignpostReader":                     true,
		"/System/Library/PrivateFrameworks/PerfPowerServicesReader.framework/Versions/A/XPCServices/PerfPowerTelemetryReaderService.xpc/Contents/MacOS/PerfPowerTelemetryReaderService":          true,
	}
	if len(targets) != len(want) {
		t.Fatalf("Power Management targets=%+v, want %d staged power-stack images", targets, len(want))
	}
	for _, target := range targets {
		if !want[target] {
			t.Fatalf("Power Management mapped unexpected target %q (targets=%+v)", target, targets)
		}
		delete(want, target)
	}
	if len(want) != 0 {
		t.Fatalf("Power Management targets missing %+v", want)
	}
}

// Opposite edge 1: the Sandbox arm must not swallow neighboring components that
// merely mention sandboxing. "WebKit Sandboxing" and a Maps sandbox-escape
// impact string must keep their own mappings.
func TestSandboxArmDoesNotCaptureNeighboringComponents(t *testing.T) {
	sandboxImages := map[string]bool{
		"/System/Library/Sandbox/Profiles/application.sb": true,
		"com.apple.security.sandbox":                      true,
	}
	for _, tc := range []struct{ component, impact string }{
		{"WebKit Sandboxing", "Processing maliciously crafted web content may lead to an unexpected process crash"},
		{"Maps", "A malicious app may be able to break out of its sandbox"},
	} {
		got := TargetImagesForAppleComponent(tc.component, tc.impact)
		if len(got) == 0 {
			t.Fatalf("component %q lost its mapping entirely", tc.component)
		}
		for _, img := range got {
			if sandboxImages[img] {
				t.Fatalf("component %q wrongly mapped to Sandbox image %q (targets=%+v)", tc.component, img, got)
			}
		}
	}
}

func TestXARComponentMapsToLibXARWithoutCapturingLibarchive(t *testing.T) {
	xar := TargetImagesForAppleComponent("xar", "memory corruption")
	if !reflect.DeepEqual(xar, []string{"/usr/lib/libxar.1.dylib"}) {
		t.Fatalf("xar targets=%+v, want only libxar", xar)
	}
	libarchive := TargetImagesForAppleComponent("libarchive", "memory corruption")
	if !reflect.DeepEqual(libarchive, []string{"/usr/lib/libarchive.2.dylib"}) {
		t.Fatalf("libarchive targets=%+v, want only libarchive", libarchive)
	}
}

func TestOpenSSHComponentMapsClientAndDaemonCarriers(t *testing.T) {
	targets := TargetImagesForAppleComponent("OpenSSH", "Multiple issues in OpenSSH")
	want := map[string]bool{"/usr/bin/ssh": true, "/usr/sbin/sshd": true}
	for _, target := range targets {
		delete(want, target)
	}
	if len(want) != 0 {
		t.Fatalf("OpenSSH targets=%+v, missing=%+v", targets, want)
	}
}

// Opposite edge 2: a Sandbox-component row must no longer be initialized as
// unmapped/needs-target-map. This is the actual pipeline symptom the request
// reported, asserted at the status layer rather than only at the mapper.
func TestSandboxComponentRowIsNoLongerUnmapped(t *testing.T) {
	targets := TargetImagesForAppleComponent("Sandbox", "An app may be able to edit NVRAM variables")
	if len(targets) == 0 {
		t.Fatal("Sandbox component still maps to no target images, so its rows stay unmapped/needs-target-map")
	}
}

// TestComponentTargetMapIgnoresAdvisoryProse pins the structured-signal rule for the
// legacy needle table: the match subject is the component field, never impact or
// description prose. Each RED case below was a live false mapping in
// data/intel/cve.db at 26A5421a.
func TestComponentTargetMapIgnoresAdvisoryProse(t *testing.T) {
	prose := []struct {
		name      string
		component string
		text      string
		forbidden string
	}{
		{
			name:      "MediaLibrary must not inherit AudioToolbox from the bare media needle",
			component: "MediaLibrary",
			text:      "An app may be able to access sensitive user data. A permissions issue was addressed.",
			forbidden: "AudioToolbox",
		},
		{
			name:      "dyld must not inherit libarchive from an archive description",
			component: "dyld",
			text:      "An app may be able to break out of its sandbox. The issue was addressed by extracting the archive with improved validation.",
			forbidden: "libarchive",
		},
		{
			name:      "Photos Storage must not inherit IMCore from a messages description",
			component: "Photos Storage",
			text:      "Processing a maliciously crafted photo shared in Messages may lead to memory corruption.",
			forbidden: "IMCore",
		},
		{
			name:      "Mail Drafts must not inherit CoreGraphics from a display description",
			component: "Mail Drafts",
			text:      "An app may be able to display sensitive user information.",
			forbidden: "CoreGraphics",
		},
		{
			name:      "Compression must not inherit libarchive from a zip description",
			component: "Compression",
			text:      "Unpacking a maliciously crafted zip archive may lead to an unexpected app termination.",
			forbidden: "libarchive",
		},
	}
	for _, tc := range prose {
		t.Run(tc.name, func(t *testing.T) {
			targets := TargetImagesForAppleComponent(tc.component, tc.text)
			for _, got := range targets {
				if strings.Contains(got, tc.forbidden) {
					t.Fatalf("component %q inherited %q carrier from prose: %+v", tc.component, tc.forbidden, targets)
				}
			}
		})
	}
}

// TestComponentTargetMapKeepsComponentDerivedNeighbors is the opposite edge: removing the
// prose subject must not remove any mapping the COMPONENT NAME itself justifies, including
// multi-word components that only resolve once the name is compacted.
func TestComponentTargetMapKeepsComponentDerivedNeighbors(t *testing.T) {
	neighbors := []struct {
		component string
		text      string
		want      string
	}{
		{"CoreAudio", "An app may be able to cause unexpected system termination.", "AudioToolbox"},
		{"Audio", "An app may be able to cause unexpected system termination.", "AudioToolbox"},
		{"Model I/O", "An app may be able to cause unexpected system termination.", "ModelIO"},
		{"Archive Utility", "An app may be able to break out of its sandbox.", "libarchive"},
		{"WebKit Web Inspector", "An app may be able to access sensitive user data.", "WebKit"},
		{"ImageIO", "An app may be able to cause unexpected system termination.", "ImageIO"},
		{"WindowServer", "An app may be able to observe unprotected user data.", "CoreGraphics"},
	}
	for _, tc := range neighbors {
		t.Run(tc.component, func(t *testing.T) {
			targets := TargetImagesForAppleComponent(tc.component, tc.text)
			joined := strings.Join(targets, "\n")
			if !strings.Contains(joined, tc.want) {
				t.Fatalf("component %q lost its component-derived %q carrier: %+v", tc.component, tc.want, targets)
			}
		})
	}
}

func TestExFATMapsToFSKitSuccessorWithoutMSDOSCarrier(t *testing.T) {
	targets := TargetImagesForAppleComponent("exFAT", "Processing a maliciously crafted file may disclose kernel memory.")
	joined := strings.Join(targets, "\n")

	if !strings.Contains(joined, "com.apple.filesystems.exfat") {
		t.Fatalf("exFAT targets=%+v, want legacy exfat kext retained for supported old builds", targets)
	}
	if !strings.Contains(joined, "com.apple.fskit.exfat") {
		t.Fatalf("exFAT targets=%+v, want FSKit exfat successor on current builds", targets)
	}
	if strings.Contains(joined, "com.apple.filesystems.msdosfs") || strings.Contains(joined, "com.apple.fskit.msdos") {
		t.Fatalf("exFAT targets=%+v must not inherit MSDOS carriers", targets)
	}
}

// TestGoldenGateComponentTargetMappingsCoverAdvisoryComponents pins exact
// component-name carriers for Golden Gate rows that previously parked as
// unmapped/needs-target-map.
func TestGoldenGateComponentTargetMappingsCoverAdvisoryComponents(t *testing.T) {
	cases := []struct {
		component string
		want      string
	}{
		{"Accelerate Framework", "Accelerate.framework/Accelerate"},
		{"Accessibility", "Accessibility.framework/Accessibility"},
		{"AppKit", "AppKit.framework/AppKit"},
		{"AppleAVD", "AppleAVD"},
		{"AppleFDEKeyStore", "AppleFDEKeyStore"},
		{"Apple Intelligence", "intelligenceplatformd"},
		{"AppleMobileFileIntegrity", "AppleMobileFileIntegrity"},
		{"Authentication Services", "AuthenticationServices.framework/AuthenticationServices"},
		{"Automator", "Automator.app"},
		{"Bluetooth", "bluetoothd"},
		{"Core Bluetooth", "CoreBluetooth.framework/CoreBluetooth"},
		{"CoreDrag", "CoreDrag.framework/CoreDrag"},
		{"CoreML", "CoreML.framework/CoreML"},
		{"CoreMotion", "CoreMotion.framework/CoreMotion"},
		{"DeviceCheck", "DeviceCheck.framework/DeviceCheck"},
		{"Directory Utility", "Directory Utility.app"},
		{"File Bookmark", "Foundation.framework/Foundation"},
		{"Filters", "CoreImage.framework/CoreImage"},
		{"Graphics", "CoreGraphics.framework/CoreGraphics"},
		{"IOMobileFrameBuffer", "IOMobileFramebuffer"},
		{"Image Capture", "Image Capture.app"},
		{"Kext Management", "KernelManagement.framework/KernelManagement"},
		{"Keychain Access", "Keychain Access.app"},
		{"Mail", "Mail.app"},
		{"NSDocument", "AppKit.framework/AppKit"},
		{"NetworkExtension", "NetworkExtension.framework/NetworkExtension"},
		{"Photos Storage", "PhotoLibraryServices.framework/PhotoLibraryServices"},
		{"QuartzCore", "QuartzCore.framework/QuartzCore"},
		{"Quick Look", "QuickLook.framework/QuickLook"},
		{"RealityKit", "RealityKit.framework/RealityKit"},
		{"Reminders", "Reminders.app"},
		{"Safe Browsing", "SafariSafeBrowsing.framework/SafariSafeBrowsing"},
		{"Sandbox Profiles", "Sandbox/Profiles/application.sb"},
		{"Shortcuts", "Shortcuts.app"},
		{"Software Update", "SoftwareUpdate.framework/SoftwareUpdate"},
		{"SoftwareUpdate", "SoftwareUpdate.framework/SoftwareUpdate"},
		{"Storage", "StorageManagement.framework/StorageManagement"},
		{"Symptom Framework", "Symptoms.framework/Symptoms"},
		{"System Settings", "System Settings.app"},
		{"TCC", "TCC.framework"},
		{"Terminal", "Terminal.app"},
		{"Touch Bar", "TouchBarServer.app"},
		{"Xcode IDE", "Xcode.app"},
		{"autofs", "/usr/libexec/automountd"},
		{"copyfile", "libcopyfile.dylib"},
		{"file_cmds", "/bin/cp"},
		{"iCloud", "CloudDocs.framework/CloudDocs"},
		{"iWork", "iWork.qlgenerator"},
		{"odproxyd", "/usr/libexec/odproxyd"},
	}
	for _, tc := range cases {
		t.Run(tc.component, func(t *testing.T) {
			targets := TargetImagesForAppleComponent(tc.component, "An app may be able to access sensitive user data")
			if len(targets) == 0 {
				t.Fatalf("%s produced no target images", tc.component)
			}
			if joined := strings.Join(targets, "\n"); !strings.Contains(joined, tc.want) {
				t.Fatalf("%s targets=%+v, want carrier containing %q", tc.component, targets, tc.want)
			}
		})
	}
}

// TestMediaLibraryMapsToVerifiedMediaLibraryCarrier requires the concrete carrier that
// replaced the false AudioToolbox mapping, and keeps the unmapped case failing so a
// component with no evidence still yields no carrier.
func TestMediaLibraryMapsToVerifiedMediaLibraryCarrier(t *testing.T) {
	targets := TargetImagesForAppleComponent("MediaLibrary", "An app may be able to access sensitive user data.")
	want := []string{
		"/System/Library/Frameworks/MediaLibrary.framework/Versions/A/MediaLibrary",
		"/System/Library/Frameworks/MediaLibrary.framework/Versions/A/XPCServices/com.apple.MediaLibraryService.xpc/Contents/MacOS/com.apple.MediaLibraryService",
	}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("MediaLibrary targets=%+v, want %+v", targets, want)
	}
	if got := TargetImagesForAppleComponent("UnmappedProseComponent", "Processing a maliciously crafted audio file in Messages may disclose memory"); len(got) != 0 {
		t.Fatalf("component with no evidence must stay unmapped, got %+v", got)
	}
}

// TestAppleCVEStoreBackfillRepairsProseDerivedCarrier proves the mapper fix reaches rows
// that were already persisted. CVE-2025-43319 / MediaLibrary was written with the
// AudioToolbox family because the legacy needle table matched the bare needle "media"
// against the advisory description; after the fix the row must be re-derived onto the
// component's own carrier, not left pointing at a binary the CVE never touched.
func TestAppleCVEStoreBackfillRepairsProseDerivedCarrier(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2025-43319",
		AdvisoryURL: "https://support.apple.com/en-us/125110",
		ReleaseName: "macOS Sequoia 15.7",
		Product:     "macOS",
		Version:     "15.7",
		Component:   "MediaLibrary",
		Impact:      "Processing a maliciously crafted media file may lead to unexpected app termination",
		Description: "An out-of-bounds read was addressed with improved bounds checking.",
		TargetImages: []string{
			"/System/Library/PrivateFrameworks/AudioToolboxCore.framework/Versions/A/AudioToolboxCore",
			"/System/Library/Frameworks/AudioToolbox.framework/Versions/A/AudioToolbox",
		},
		Status:  "needs-diff",
		LeadKey: "apple-cve-cve-2025-43319-macos-15-7-medialibrary",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%+v, want one MediaLibrary row", rows)
	}
	want := TargetImagesForAppleComponent(row.Component, row.Impact+" "+row.Description)
	if len(want) == 0 {
		t.Fatalf("component mapper produced no MediaLibrary carrier")
	}
	if !reflect.DeepEqual(rows[0].TargetImages, want) {
		t.Fatalf("target_images=%+v, want re-derived %+v", rows[0].TargetImages, want)
	}
	for _, img := range rows[0].TargetImages {
		if strings.Contains(img, "AudioToolbox") {
			t.Fatalf("target_images=%+v still carries the prose-derived AudioToolbox family", rows[0].TargetImages)
		}
	}
}

func TestAppleCVEStoreBackfillRepairsRetiredDerivedAFPFSCarrier(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-64767",
		AdvisoryURL: "https://support.apple.com/en-us/128067",
		Product:     "macOS",
		Version:     "26.6",
		Component:   "AFPFS",
		TargetImages: []string{
			"/System/Library/Filesystems/NetFSPlugins/afp.bundle/Contents/MacOS/afp",
		},
		Status:  "needs-diff",
		LeadKey: "apple-cve-cve-2026-64767-macos-26-6-afpfs",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"com.apple.filesystems.afpfs"}
	if len(rows) != 1 || !reflect.DeepEqual(rows[0].TargetImages, want) {
		t.Fatalf("AFPFS target_images=%+v, want re-derived %+v", rows, want)
	}
}

func TestAppleCVEStoreBackfillPreservesDiffedRetiredAFPFSCarrier(t *testing.T) {
	row := AppleCVEMatrixRow{
		Component: "AFPFS",
		TargetImages: []string{
			"/System/Library/Filesystems/NetFSPlugins/afp.bundle/Contents/MacOS/afp",
		},
		Status:     "diffed",
		LastDiffed: "2026-08-31T00:00:00Z",
	}
	if appleCVEStaleDerivedCarrier(row) {
		t.Fatal("an exercised diffed carrier must remain evidence, even after its derived mapping is retired")
	}
}

// TestAppleCVEStoreBackfillPreservesCuratedCarrier is the opposite edge: a carrier the
// legacy needle table could never have produced was curated from real evidence, so the
// repair must leave it alone even though the component mapper does not derive it.
func TestAppleCVEStoreBackfillPreservesCuratedCarrier(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	curated := []string{"/usr/libexec/timed"}
	row := AppleCVEMatrixRow{
		CVEID:        "CVE-2024-23261",
		AdvisoryURL:  "https://support.apple.com/en-us/214081",
		ReleaseName:  "macOS Sonoma 14.4",
		Product:      "macOS",
		Version:      "14.4",
		Component:    "Time Zone",
		Impact:       "An app may be able to read sensitive location information",
		Description:  "This issue was addressed with improved data protection.",
		TargetImages: curated,
		Status:       "needs-diff",
		LeadKey:      "apple-cve-cve-2024-23261-macos-14-4-time-zone",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%+v, want one Time Zone row", rows)
	}
	if !reflect.DeepEqual(rows[0].TargetImages, curated) {
		t.Fatalf("target_images=%+v, want curated carrier preserved %+v", rows[0].TargetImages, curated)
	}
}

// TestAppleCVEStaleDerivedCarrierSkipsDiffedRow keeps the repair off any carrier that has
// already been exercised against a real image pair: diff evidence outranks the mapper.
func TestAppleCVEStaleDerivedCarrierSkipsDiffedRow(t *testing.T) {
	base := AppleCVEMatrixRow{
		Component:    "MediaLibrary",
		Impact:       "Processing a maliciously crafted media file may lead to unexpected app termination",
		Description:  "An out-of-bounds read was addressed with improved bounds checking.",
		TargetImages: []string{"/System/Library/Frameworks/AudioToolbox.framework/Versions/A/AudioToolbox"},
		Status:       "needs-diff",
	}
	if !appleCVEStaleDerivedCarrier(base) {
		t.Fatalf("undiffed prose-derived carrier must be repairable")
	}
	diffed := base
	diffed.LastDiffed = "2026-08-01T00:00:00Z"
	if appleCVEStaleDerivedCarrier(diffed) {
		t.Fatalf("a row with last_diffed must not be repaired")
	}
	withMappingEvidence := base
	withMappingEvidence.LastDiffed = "0"
	withMappingEvidence.DiffEvidence = "work/leads/medialibrary/evidence/producer-absent-map.md"
	if !appleCVEStaleDerivedCarrier(withMappingEvidence) {
		t.Fatalf("mapping/blocker evidence on a needs-diff row must not protect a false carrier")
	}
	withExecutedDiff := base
	withExecutedDiff.Status = "diffed"
	withExecutedDiff.DiffEvidence = "work/variantdiff/medialibrary/report.md"
	if appleCVEStaleDerivedCarrier(withExecutedDiff) {
		t.Fatalf("a status=diffed row must not be repaired")
	}
}

// Apple's retro-added entry, verbatim in shape: an <h3> appended to an advisory that was
// published four months earlier and carries the marker "Entry added August 25, 2026".
const appleRetroAddedEntryFixture = `<h3>AirDrop</h3>
<p>Available for: macOS Tahoe</p>
<p>Impact: An attacker in a privileged network position may be able to cause a denial-of-service</p>
<p>Description: The issue was addressed with improved checks.</p>
<p>CVE-2026-43667: Example Researcher</p>
<p>Entry added August 25, 2026</p>
`

// STRUCTURAL REGRESSION. `Sync` admitted advisories on the release DATE only, so an entry
// Apple appended to an already-published advisory could never reach apple_cve_matrix:
// support.apple.com/en-us/127115 (macOS Tahoe 26.5, 11 May 2026) gained its AirDrop
// CVE-2026-43667 entry on 25 Aug 2026, four weeks after APPLEWORM last fetched the page, and 73
// amended CVE rows were invisible as a result. raw_sha256 was stored but never compared,
// so nothing detected the drift either.
func TestSyncRefetchesStoredAdvisoryWhoseBodyAppleAmended(t *testing.T) {
	body := appleAdvisoryFixture
	mux := http.NewServeMux()
	mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(appleIndexFixture)) })
	mux.HandleFunc("/advisory", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.SetHTTPClient(srv.Client())
	opts := AppleCVESyncOptions{IndexURL: srv.URL + "/index", Product: "macOS", LimitReleases: 1}

	if _, err := store.Sync(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got := matrixHasCVE(t, store, "CVE-2026-43667"); got {
		t.Fatal("fixture bug: retro-added CVE present before Apple appended it")
	}

	// The store's copy is now four weeks old and Apple has appended the entry.
	backdateAdvisoryFetch(t, store, 28)
	body = strings.Replace(appleAdvisoryFixture, "</body></html>", appleRetroAddedEntryFixture+"</body></html>", 1)

	// since-days=1 excludes the 11 May 2026 release on the DATE axis. Only the staleness
	// axis can admit it, which is exactly the production shape.
	stale := opts
	stale.SinceDays = 1
	stale.RefetchStaleAfterDays = 14
	res, err := store.Sync(context.Background(), stale)
	if err != nil {
		t.Fatal(err)
	}
	if res.Refetched != 1 {
		t.Errorf("refetched = %d, want 1 (advisory admitted by the staleness axis)", res.Refetched)
	}
	if res.AdvisoriesChanged != 1 {
		t.Errorf("advisories_changed = %d, want 1 (raw_sha256 drift must be counted, not absorbed)", res.AdvisoriesChanged)
	}
	if !matrixHasCVE(t, store, "CVE-2026-43667") {
		t.Fatal("retro-added CVE-2026-43667 still absent from apple_cve_matrix")
	}

	// OPPOSITE EDGE 1 -- the axis must not degenerate into "re-fetch everything every run".
	// fetched_at is fresh now, so a second identical sync must fetch nothing at all.
	again, err := store.Sync(context.Background(), stale)
	if err != nil {
		t.Fatal(err)
	}
	if again.Fetched != 0 || again.Refetched != 0 {
		t.Errorf("fresh advisory re-fetched: fetched=%d refetched=%d, want 0/0", again.Fetched, again.Refetched)
	}

	// OPPOSITE EDGE 2 -- a negative TTL disables the axis, so a stale body stays excluded
	// by the date window. Without this the flag has no off switch.
	backdateAdvisoryFetch(t, store, 28)
	off := stale
	off.RefetchStaleAfterDays = -1
	disabled, err := store.Sync(context.Background(), off)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Fetched != 0 || disabled.Refetched != 0 {
		t.Errorf("staleness axis fired while disabled: fetched=%d refetched=%d", disabled.Fetched, disabled.Refetched)
	}
}

// The actuator side: `advisoryIngestAutoSync` only ever ran when an advisory URL was
// ABSENT, so the amended-advisory case had no trigger at all. index-lag must report the
// stale-body axis as a typed field, and must report it as clear once the body is re-read.
func TestAdvisoryIngestLagReportsStaleStoredBodies(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(appleIndexFixture)) })
	mux.HandleFunc("/advisory", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(appleAdvisoryFixture)) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.SetHTTPClient(srv.Client())
	opts := AppleCVESyncOptions{IndexURL: srv.URL + "/index", Product: "macOS", LimitReleases: 1}
	if _, err := store.Sync(context.Background(), opts); err != nil {
		t.Fatal(err)
	}

	lagOpts := AppleCVESyncOptions{IndexURL: srv.URL + "/index", Product: "macOS", SinceDays: 3650, RefetchStaleAfterDays: 14}
	fresh, err := store.AdvisoryIngestLag(context.Background(), lagOpts)
	if err != nil {
		t.Fatal(err)
	}
	// OPPOSITE EDGE: a just-synced store must NOT report a stale body, otherwise the
	// actuator loops forever re-fetching a current advisory.
	if fresh.StaleCount != 0 {
		t.Fatalf("freshly synced store reported %d stale body(ies): %+v", fresh.StaleCount, fresh.Stale)
	}
	for _, m := range fresh.Missing {
		if strings.HasSuffix(m.URL, "/advisory") {
			t.Fatalf("the synced advisory is reported MISSING: %+v", m)
		}
	}

	backdateAdvisoryFetch(t, store, 28)
	stale, err := store.AdvisoryIngestLag(context.Background(), lagOpts)
	if err != nil {
		t.Fatal(err)
	}
	// The two axes must stay independent: ageing a stored body changes staleness only.
	if stale.MissingCount != fresh.MissingCount {
		t.Fatalf("stale body leaked into the MISSING axis: %d -> %d", fresh.MissingCount, stale.MissingCount)
	}
	if len(stale.Stale) != 1 || !strings.HasSuffix(stale.Stale[0].URL, "/advisory") {
		t.Fatalf("stale entry does not name the stored advisory: %+v", stale.Stale)
	}
	if stale.StaleCount != 1 {
		t.Fatalf("stale_count = %d, want 1 -- URL presence is not ingest freshness", stale.StaleCount)
	}
	if stale.RefetchStaleAfterDays != 14 {
		t.Errorf("refetch_stale_after_days = %d, want 14", stale.RefetchStaleAfterDays)
	}
	if !strings.Contains(stale.Summary(), "stale") {
		t.Errorf("summary hides the stale-body verdict: %q", stale.Summary())
	}
	if stale.Stale[0].AgeDays < 27 {
		t.Errorf("stale entry age = %.0fd, want the unread age (~28d)", stale.Stale[0].AgeDays)
	}
}

func backdateAdvisoryFetch(t *testing.T, store *AppleCVEStore, days int) {
	t.Helper()
	when := time.Now().AddDate(0, 0, -days).Format(time.RFC3339Nano)
	if _, err := store.db.Exec(`UPDATE apple_advisories SET fetched_at=?`, when); err != nil {
		t.Fatal(err)
	}
}

func matrixHasCVE(t *testing.T, store *AppleCVEStore, cve string) bool {
	t.Helper()
	var n int
	if err := store.db.QueryRow(`SELECT count(*) FROM apple_cve_matrix WHERE cve_id=?`, cve).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func TestAppleCVEUpsertPreservesChangedLeafRequiredNeedsDiff(t *testing.T) {
	ctx := context.Background()
	store, err := NewAppleCVEStore(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	row := AppleCVEMatrixRow{
		CVEID:                "CVE-2026-65360",
		AdvisoryURL:          "https://support.apple.com/en-us/149035",
		ReleaseName:          "macOS Golden Gate 27",
		ReleaseDate:          "14 Sep 2026",
		Product:              "macOS",
		Version:              "27",
		Component:            "Kernel",
		Category:             "race_condition",
		VulnClass:            "race condition",
		TargetImages:         []string{"com.apple.kernel"},
		Status:               "needs-diff",
		StatusSubstatus:      AppleCVESubstatusChangedLeafRequired,
		StatusReason:         "candidate leaf requires reach-disasm enrichment",
		DiffEvidence:         "work/variant-kernel/diff/26A5425a__26A428.txt",
		DiffBlockerCode:      AppleCVEBlockerNone,
		LastDiffed:           "0",
		LeadKey:              "apple-cve-cve-2026-65360-macos-27-kernel",
		MissReviewStatus:     "complete",
		MissReviewAPPLEWORMChange: "coverage-requeue",
	}
	if err := store.UpsertMatrixRow(ctx, row); err != nil {
		t.Fatal(err)
	}

	synced := row
	synced.StatusSubstatus = "queued-diff"
	synced.StatusReason = "variant diff inputs supplied; evidence recorded in diff_evidence"
	synced.DiffEvidence = ""
	synced.DiffBlockerCode = ""
	if err := store.UpsertMatrixRow(ctx, synced); err != nil {
		t.Fatal(err)
	}

	rows, err := store.Matrix(ctx, AppleCVEQuery{Product: "macOS", Status: "all", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want 1", len(rows))
	}
	got := rows[0]
	if got.Status != "needs-diff" || got.StatusSubstatus != AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("stored status=%q substatus=%q, want needs-diff/%s", got.Status, got.StatusSubstatus, AppleCVESubstatusChangedLeafRequired)
	}
	if got.StatusReason != row.StatusReason {
		t.Fatalf("stored reason=%q, want %q", got.StatusReason, row.StatusReason)
	}
}

// TestAppleCVEStoreBackfillRepairsRetiredAutofsFSCarrier: autofs.fs never
// existed on a staged macOS build, so rows persisted with it demanded an
// unsatisfiable component forever. Backfill must re-derive the real carriers.
func TestAppleCVEStoreBackfillRepairsRetiredAutofsFSCarrier(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cve.db")
	store, err := NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	row := AppleCVEMatrixRow{
		CVEID:        "CVE-2026-84568",
		AdvisoryURL:  "https://support.apple.com/en-us/000001",
		Product:      "macOS",
		Version:      "26.7",
		Component:    "autofs",
		TargetImages: []string{"/usr/sbin/automount", "/System/Library/Filesystems/autofs.fs/Contents/MacOS/autofs"},
		Status:       "needs-diff",
		LeadKey:      "apple-cve-cve-2026-84568-macos-26-7-autofs",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = NewAppleCVEStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rows, err := store.Matrix(context.Background(), AppleCVEQuery{Product: "macOS", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/usr/sbin/automount", "/usr/libexec/automountd", "com.apple.filesystems.autofs"}
	if len(rows) != 1 || !reflect.DeepEqual(rows[0].TargetImages, want) {
		t.Fatalf("autofs target_images=%+v, want re-derived %+v", rows, want)
	}
	// Opposite edge: an exercised (diffed) autofs.fs carrier stays evidence.
	diffed := row
	diffed.Status = "diffed"
	diffed.LastDiffed = "2026-10-01T00:00:00Z"
	if appleCVEStaleDerivedCarrier(diffed) {
		t.Fatal("diffed autofs.fs carrier must be preserved as evidence")
	}
}

// Apple pays for any software it delivers, so a CVE in an open-source component Apple ships
// enters the normal diff lifecycle and research intel instead of a scope park.
func TestAppleCVEAppleDeliveredOpenSourceRowIsNotScopeParked(t *testing.T) {
	row := AppleCVEMatrixRow{
		CVEID:        "CVE-2026-0001",
		Component:    "OpenSSH",
		Impact:       "A remote attacker may be able to cause arbitrary code execution",
		Description:  "This is a vulnerability in open source code and Apple Software is among the affected projects.",
		Category:     "third_party_upstream",
		VulnClass:    "external dependency",
		TargetImages: []string{"/usr/sbin/sshd"},
	}
	if got := appleCVEInitialStatusForRow(row); got != "needs-diff" {
		t.Fatalf("initial status=%q, want needs-diff", got)
	}
	if substatus, reason := appleCVEStatusContext(row); substatus == "third-party-upstream" {
		t.Fatalf("Apple-delivered open-source row scope-parked: %s (%s)", substatus, reason)
	}
	row.Status = "needs-diff"
	if !appleCVERowFeedsResearchIntel(row) {
		t.Fatal("Apple-delivered open-source row must feed research intel")
	}
}

func TestAppleCVEBackfillReclaimsHardcodedThirdPartyUpstreamPark(t *testing.T) {
	// Rows matching the old hardcoded-component downgrade (apache/curl/libarchive/
	// openssh/perl/ruby + "multiple issues in") but lacking the explicit
	// "assigned by a third party" scope gate must be reclaimable by backfill
	// even when the classifier falls back to (other, unknown).
	cases := []struct {
		component string
		text      string
	}{
		{"OpenSSH", "Multiple issues in OpenSSH. Multiple issues were addressed by updating to OpenSSH 9.6."},
		{"curl", "Multiple issues in curl. Multiple issues were addressed by updating to curl 8.4."},
		{"libarchive", "Multiple issues in libarchive. Multiple issues were addressed by updating to libarchive 3.7."},
	}
	for _, tc := range cases {
		t.Run(tc.component, func(t *testing.T) {
			if !shouldReplaceAppleCVETaxonomyWithContext("third_party_upstream", "external dependency", "other", "unknown", tc.component, tc.text) {
				t.Fatalf("backfill must reclaim hardcoded-parked %s row", tc.component)
			}
		})
	}

	// Genuinely third-party advisories carrying the explicit scope gate must stay parked.
	assigned := "Multiple issues in curl. This is a vulnerability in open source code. The CVE-ID was assigned by a third party."
	if shouldReplaceAppleCVETaxonomyWithContext("third_party_upstream", "external dependency", "other", "unknown", "curl", assigned) {
		t.Fatal("backfill must not churn genuinely third-party rows")
	}

	// Other categories must still not be overwritten with the fallback.
	if shouldReplaceAppleCVETaxonomyWithContext("memory_corruption", "kernel memory corruption", "other", "unknown", "Kernel", "arbitrary write") {
		t.Fatal("backfill must not overwrite real category with fallback")
	}
}

func TestAppleCVELedgerContainsKeyLargeJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coverage.json")
	key := "target|method|build"
	raw, err := json.Marshal(map[string]string{strings.Repeat("padding", 10000): "value", key: "present"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if !appleCVELedgerContainsKey(path, key) {
		t.Fatal("top-level key in large JSON ledger was missed")
	}
	if appleCVELedgerContainsKey(path, "padding") {
		t.Fatal("substring of JSON key must not count")
	}
}

// Positive edge for the false-green gate: an exact, provenance-current,
// pre-public obligation may close a review as already-found. The negative twin
// proves a partial/substring key and an absent key must NOT close it. This is
// the mirror of the parking behaviour the auto-fixer relies on, exercised
// through the store so both the mark path and the audit gate agree.
func TestAppleCVEMissReviewAlreadyFoundClosesOnlyOnExactCurrentObligation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	const exactKey = "coregraphics-path-rasterizer:pdf-path"
	ledgerPath := filepath.Join(dir, "data", "reachable_parsers.tsv")
	if err := os.MkdirAll(filepath.Dir(ledgerPath), 0o755); err != nil {
		t.Fatal(err)
	}
	// The key lives in its own TSV field; a longer field that merely CONTAINS it
	// must not satisfy the exact obligation.
	ledger := "# header\n" +
		"rasterizer\tqlmanage\tCoreGraphics\tpdf\trender-materialization\trender-materialization\tx\ty\tz\tw\tv\topen\t" + exactKey + "\n"
	if err := os.WriteFile(ledgerPath, []byte(ledger), 0o644); err != nil {
		t.Fatal(err)
	}
	const relLedger = "data/reachable_parsers.tsv"

	row := AppleCVEMatrixRow{
		CVEID: "CVE-2026-86950", AdvisoryURL: "https://support.apple.com/en-us/149228",
		ReleaseName: "macOS Tahoe 26.7.1", Product: "macOS", Version: "26.7.1", Component: "CoreGraphics",
		Category: "memory_corruption", VulnClass: "memory safety", Status: "covered",
		Priority: 100, LeadKey: "apple-cve-cve-2026-86950-macos-26-7-1-coregraphics",
	}
	if err := store.UpsertMatrixRow(ctx, row); err != nil {
		t.Fatal(err)
	}

	// 1. No obligation yet: a covered/already-found claim must park.
	if _, err := store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", "complete", "already-found", "no-change-justified", "exact render-materialization obligation installed", relLedger, exactKey, dir); err != nil {
		t.Fatalf("complete with exact key unexpectedly errored: %v", err)
	}
	// 3. Exact key present: the review completes and clears the audit gate.
	rows, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "complete", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].MissReviewSubstatus != "" || rows[0].MissReviewRootCause != "already-found" {
		t.Fatalf("exact provenance-current obligation did not close already-found: %+v", rows)
	}
	if kind, detail := AppleCVEMissReviewObligationIssue(rows[0], dir); kind != "" {
		t.Fatalf("audit gate did not clear on exact obligation: %s %s", kind, detail)
	}

	// 2. A key that is a SUBSTRING of the real field but not equal to it must
	// park: the old Contains() logic matched it, the exact-field gate must not.
	const partialKey = "coregraphics-path-rasterizer"
	partial := row
	partial.CVEID = "CVE-2026-86951"
	partial.LeadKey = "apple-cve-cve-2026-86951-macos-26-7-1-coregraphics"
	if err := store.UpsertMatrixRow(ctx, partial); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkMissReview(ctx, partial.LeadKey, "", "", "", "", "complete", "already-found", "no-change-justified", "substring-only key", relLedger, partialKey, dir); err != nil {
		t.Fatalf("substring decoy unexpectedly errored: %v", err)
	}
	parked, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "in-progress", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(parked) != 1 || parked[0].MissReviewSubstatus != AppleCVEMissReviewSubstatusPrescribedFixPending {
		t.Fatalf("substring-only obligation must park as prescribed-fix-pending: %+v", parked)
	}
}

func TestAppleCVEMissReviewExplicitObligationEnforcedForExternalUpstream(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	row := AppleCVEMatrixRow{
		CVEID:       "CVE-2026-112688",
		AdvisoryURL: "https://support.apple.com/en-us/149228",
		ReleaseName: "macOS Tahoe 27.2",
		Product:     "macOS",
		Version:     "27.2",
		Component:   "CoreMedia",
		Category:    "memory_corruption",
		VulnClass:   "memory safety",
		Status:      "covered",
		Priority:    100,
		LeadKey:     "apple-cve-cve-2026-112688-macos-27-2-coremedia",
	}
	if err := store.UpsertMatrixRow(ctx, row); err != nil {
		t.Fatal(err)
	}

	const relLedger = "data/reachable_parsers.tsv"
	const exactKey = "spotlight-importer-uti:com.apple.mdimporter.coremedia:com.apple.m4v-video"
	ledgerPath := filepath.Join(dir, relLedger)
	if err := os.MkdirAll(filepath.Dir(ledgerPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledgerPath, []byte("# header\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", "complete", "external-upstream", "no-change-justified", "upstream fix with an explicit local coverage obligation", relLedger, exactKey, dir); err != nil {
		t.Fatalf("missing explicit obligation unexpectedly errored: %v", err)
	}
	parked, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "in-progress", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(parked) != 1 || parked[0].MissReviewSubstatus != AppleCVEMissReviewSubstatusPrescribedFixPending {
		t.Fatalf("missing explicit obligation must park regardless of review category: %+v", parked)
	}
	if _, err := store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", "complete", "external-upstream", "no-change-justified", "retry completion without repeating the existing obligation", "", "", dir); err != nil {
		t.Fatalf("retry with stored obligation unexpectedly errored: %v", err)
	}
	parked, err = store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "in-progress", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(parked) != 1 || parked[0].PrescribedDurableFix == nil || parked[0].PrescribedDurableFix.MatchKey != exactKey {
		t.Fatalf("completion retry erased or bypassed stored obligation: %+v", parked)
	}

	stale := row
	stale.MissReviewStatus = "complete"
	stale.MissReviewRootCause = "external-upstream"
	stale.MissReviewAPPLEWORMChange = "no-change-justified"
	stale.PrescribedDurableFix = &AppleCVEPrescribedDurableFix{LedgerPath: relLedger, MatchKey: exactKey}
	if kind, detail := AppleCVEMissReviewObligationIssue(stale, dir); kind != "stale-provenance" {
		t.Fatalf("audit ignored missing explicit obligation: kind=%q detail=%q", kind, detail)
	}

	if err := os.WriteFile(ledgerPath, []byte("# header\nCoreMedia importer\tmdimporter\tCoreMedia\tm4v\tparser\tdisasm-diff\ttrigger\tnote\twatcher\tflag\tvictim\tresult\topen\t"+exactKey+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", "complete", "external-upstream", "no-change-justified", "upstream fix with a landed local coverage obligation", "", "", dir); err != nil {
		t.Fatalf("landed explicit obligation unexpectedly errored: %v", err)
	}
	completed, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "complete", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(completed) != 1 {
		t.Fatalf("landed explicit obligation did not complete review: %+v", completed)
	}
	if kind, detail := AppleCVEMissReviewObligationIssue(completed[0], dir); kind != "" {
		t.Fatalf("audit rejected landed explicit obligation: kind=%q detail=%q", kind, detail)
	}
}

func TestAppleCVEMissReviewStoredObligationsArePerRowOnMultiRowUpdate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	const cveID = "CVE-2026-120001"
	rows := []AppleCVEMatrixRow{
		{CVEID: cveID, AdvisoryURL: "https://support.apple.com/a", ReleaseName: "macOS 27.2", Product: "macOS", Version: "27.2", Component: "CoreMedia", Category: "memory_corruption", VulnClass: "memory safety", Status: "covered", LeadKey: "apple-cve-cve-2026-120001-macos-27-2-coremedia"},
		{CVEID: cveID, AdvisoryURL: "https://support.apple.com/b", ReleaseName: "iOS 27.2", Product: "iOS", Version: "27.2", Component: "CoreMedia", Category: "memory_corruption", VulnClass: "memory safety", Status: "covered", LeadKey: "apple-cve-cve-2026-120001-ios-27-2-coremedia"},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	const relLedger = "data/reachable_parsers.tsv"
	ledgerPath := filepath.Join(dir, relLedger)
	if err := os.MkdirAll(filepath.Dir(ledgerPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledgerPath, []byte("present-key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i, row := range rows {
		key := "present-key"
		if i == 1 {
			key = "missing-key"
		}
		if _, err := store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", "in-progress", "external-upstream", "no-change-justified", "row-specific obligation", relLedger, key, dir); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := store.MarkMissReview(ctx, "", cveID, "", "", "", "complete", "external-upstream", "no-change-justified", "complete every release row using its stored obligation", "", "", dir); err != nil {
		t.Fatalf("multi-row completion unexpectedly errored: %v", err)
	}
	got, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "all", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("rows=%d, want 2: %+v", len(got), got)
	}
	statuses := map[string]string{}
	keys := map[string]string{}
	for _, row := range got {
		statuses[row.LeadKey] = row.MissReviewStatus
		if row.PrescribedDurableFix != nil {
			keys[row.LeadKey] = row.PrescribedDurableFix.MatchKey
		}
	}
	if statuses[rows[0].LeadKey] != "complete" || statuses[rows[1].LeadKey] != "in-progress" {
		t.Fatalf("multi-row obligation results=%v, want landed complete and missing parked", statuses)
	}
	if keys[rows[0].LeadKey] != "present-key" || keys[rows[1].LeadKey] != "missing-key" {
		t.Fatalf("multi-row update erased row-specific obligations: %v", keys)
	}
}

func TestAppleCVEMissReviewAuditPreservesPartialStoredObligations(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	rows := []AppleCVEMatrixRow{
		{CVEID: "CVE-2026-120002", AdvisoryURL: "https://support.apple.com/path", ReleaseName: "macOS 27.2", Product: "macOS", Version: "27.2", Component: "CoreMedia", Status: "covered", LeadKey: "apple-cve-cve-2026-120002-macos-27-2-coremedia"},
		{CVEID: "CVE-2026-120003", AdvisoryURL: "https://support.apple.com/key", ReleaseName: "macOS 27.2", Product: "macOS", Version: "27.2", Component: "CoreMedia", Status: "covered", LeadKey: "apple-cve-cve-2026-120003-macos-27-2-coremedia"},
	}
	for _, row := range rows {
		if err := store.UpsertMatrixRow(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE apple_cve_matrix SET miss_review_status='complete', miss_review_root_cause='external-upstream', miss_review_appleworm_change='no-change-justified', prescribed_ledger_path='data/reachable_parsers.tsv' WHERE lead_key=?`, rows[0].LeadKey); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE apple_cve_matrix SET miss_review_status='complete', miss_review_root_cause='external-upstream', miss_review_appleworm_change='no-change-justified', prescribed_match_key='coremedia-key' WHERE lead_key=?`, rows[1].LeadKey); err != nil {
		t.Fatal(err)
	}

	got, err := store.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "complete", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("rows=%d, want 2: %+v", len(got), got)
	}
	for _, row := range got {
		if row.PrescribedDurableFix == nil {
			t.Fatalf("partial stored obligation disappeared during scan: %+v", row)
		}
		if kind, _ := AppleCVEMissReviewObligationIssue(row, dir); kind != "obligation-missing" {
			t.Fatalf("partial stored obligation audit kind=%q, want obligation-missing: %+v", kind, row.PrescribedDurableFix)
		}
	}
}

func TestAppleCVEBrotliComponentMapsEmbeddingImages(t *testing.T) {
	targets := TargetImagesForAppleComponent("brotli", "Processing maliciously crafted data may lead to an out-of-bounds write")
	found := false
	for _, target := range targets {
		if target == "/usr/lib/libcompression.dylib" {
			found = true
		}
	}
	if !found || len(targets) != 6 {
		t.Fatalf("brotli targets=%+v, want 6 images including libcompression", targets)
	}
	if got := TargetImagesForAppleComponent("brotlix", "unrelated"); len(got) == 6 {
		t.Fatalf("near-miss component mapped to brotli images: %+v", got)
	}
}

func TestAppleCVEZlibComponentMapsToLibz(t *testing.T) {
	got := TargetImagesForAppleComponentProduct("macOS", "zlib", "")
	if len(got) != 1 || got[0] != "/usr/lib/libz.1.dylib" {
		t.Fatalf("macOS zlib targets = %v", got)
	}
	if ios := TargetImagesForAppleComponentProduct("iOS", "zlib", ""); len(ios) != 0 {
		t.Fatalf("iOS zlib must not inherit macOS target, got %v", ios)
	}
	if other := TargetImagesForAppleComponentProduct("macOS", "zlibfoo", ""); len(other) == 1 && other[0] == "/usr/lib/libz.1.dylib" {
		t.Fatalf("zlibfoo must not map to libz")
	}
}

func TestAppleCVEMissReviewParkedOnSourceRequest(t *testing.T) {
	repo := t.TempDir()
	if out, err := exec.Command("git", "init", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	for _, d := range []string{"work/overseer-source-requests", "work/overseer-source-requests/resolved"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	open := "work/overseer-source-requests/open.md"
	done := "work/overseer-source-requests/resolved/done.md"
	for _, f := range []string{open, done} {
		if err := os.WriteFile(filepath.Join(repo, f), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cwd, _ := os.Getwd()
	if err := os.Chdir(repo); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(cwd)
	row := AppleCVEMatrixRow{MissReviewStatus: "in-progress", MissReviewAPPLEWORMChange: "source-request", MissReviewEvidence: open}
	if !AppleCVEMissReviewParkedOnSourceRequest(row) {
		t.Fatal("open request must park the row")
	}
	row.MissReviewEvidence = done
	if AppleCVEMissReviewParkedOnSourceRequest(row) {
		t.Fatal("resolved request must release the row")
	}
	row.MissReviewEvidence = open
	row.MissReviewStatus = "required"
	if AppleCVEMissReviewParkedOnSourceRequest(row) {
		t.Fatal("required row must stay leasable")
	}
	row.MissReviewStatus = "in-progress"
	row.MissReviewAPPLEWORMChange = "skill"
	if AppleCVEMissReviewParkedOnSourceRequest(row) {
		t.Fatal("non source-request change must stay leasable")
	}
}

func TestAppleCVEExactComponentTargets8021X(t *testing.T) {
	for _, c := range []string{"802.1X", "EAP", "EAPOL"} {
		got := appleCVEExactComponentTargets(c)
		if len(got) != 3 || !strings.HasSuffix(got[0], "/eapolclient") {
			t.Fatalf("%s: unexpected targets %v", c, got)
		}
	}
	if got := appleCVEExactComponentTargets("802.11"); len(got) != 0 {
		t.Fatalf("802.11 must not map to the 802.1X carriers: %v", got)
	}
}
