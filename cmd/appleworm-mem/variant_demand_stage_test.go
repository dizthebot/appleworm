package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const variantDemandStageTestURLA = "https://updates.cdn-apple.com/2026SummerSeed/aaaa/UniversalMac_27.4_99A1111a_Restore.ipsw"
const variantDemandStageTestURLB = "https://updates.cdn-apple.com/2026SummerSeed/bbbb/UniversalMac_27.5_99B2222b_Restore.ipsw"
const variantDemandStageTestURLC = "https://updates.cdn-apple.com/2026SummerSeed/cccc/UniversalMac_27.6_99C3333c_Restore.ipsw"
const variantDemandStageTestIPadOSURL = "https://updates.cdn-apple.com/2026FallSeed/dddd/iPad_Pro_13-in_18.7.9_22H355_Restore.ipsw"

func TestVariantDemandStageAdmitsAppleDBBuildInGo(t *testing.T) {
	dir, opts := variantDemandStageTestFixture(t, appleCVEVariantDemandReport{
		MissingBuilds: []appleCVEVariantDemandBuild{{
			Version: "27.4", Build: "99A1111a", Platform: "macos", Rows: 2, MaxPriority: 110, LeadKeys: []string{"apple-cve-x"},
		}},
	}, variantDemandStageTestAppleDBJSON(), "")
	var out bytes.Buffer
	summary, err := runVariantDemandStage(context.Background(), opts, &out)
	if err != nil {
		t.Fatalf("runVariantDemandStage: %v\n%s", err, out.String())
	}
	if summary.Admitted != 1 || summary.Unresolved != 0 {
		t.Fatalf("summary=%+v output=%s", summary, out.String())
	}
	row := variantDemandStageTestManifestRow(t, filepath.Join(dir, "manifest.json"), "99A1111a")
	if got := row["ipsw_url"]; got != variantDemandStageTestURLA {
		t.Fatalf("ipsw_url=%v", got)
	}
	if got := row["source_type"]; got != "ipsw" {
		t.Fatalf("source_type=%v", got)
	}
	if !strings.Contains(out.String(), "ADMIT: 27.4 (99A1111a)") {
		t.Fatalf("missing ADMIT log: %s", out.String())
	}
}

func TestVariantDemandStageCachesUnresolvedSources(t *testing.T) {
	dir, opts := variantDemandStageTestFixture(t, appleCVEVariantDemandReport{
		MissingBuilds: []appleCVEVariantDemandBuild{{
			Version: "27.9", Build: "99Z9999z", Platform: "macos", Rows: 1, MaxPriority: 90, LeadKeys: []string{"apple-cve-y"},
		}},
	}, variantDemandStageTestAppleDBJSON(), "")
	var out bytes.Buffer
	summary, err := runVariantDemandStage(context.Background(), opts, &out)
	if err != nil {
		t.Fatalf("first run: %v\n%s", err, out.String())
	}
	if summary.Unresolved != 1 {
		t.Fatalf("first summary=%+v output=%s", summary, out.String())
	}
	if _, ok := loadVariantDemandStageNegativeCache(opts.NegativeCache).Records["macos|27.9|99Z9999z"]; !ok {
		t.Fatalf("negative cache not written")
	}
	out.Reset()
	summary, err = runVariantDemandStage(context.Background(), opts, &out)
	if err != nil {
		t.Fatalf("second run: %v\n%s", err, out.String())
	}
	if summary.CachedUnresolved != 1 || summary.Unresolved != 0 {
		t.Fatalf("second summary=%+v output=%s", summary, out.String())
	}
	if !strings.Contains(out.String(), "NEGATIVE_CACHE_HIT: 27.9 (99Z9999z)") {
		t.Fatalf("missing cache hit log: %s", out.String())
	}
	if variantDemandStageTestManifestHas(t, filepath.Join(dir, "manifest.json"), "99Z9999z") {
		t.Fatalf("unresolved build was written to manifest")
	}
}

func TestVariantDemandStageCatalogServedFullInstaller(t *testing.T) {
	dir, opts := variantDemandStageTestFixture(t, appleCVEVariantDemandReport{
		MissingBuilds: []appleCVEVariantDemandBuild{{
			Version: "26.7", Build: "25G229", Platform: "macos", Rows: 4, MaxPriority: 118, LeadKeys: []string{"apple-cve-2026-28968"},
		}},
	}, `[]`, "Finding available software\n* Title: macOS 26.7, Version: 26.7, Size: 123, Build: 25G229\n")
	var out bytes.Buffer
	summary, err := runVariantDemandStage(context.Background(), opts, &out)
	if err != nil {
		t.Fatalf("runVariantDemandStage: %v\n%s", err, out.String())
	}
	if summary.CatalogServed != 1 || summary.Unresolved != 0 {
		t.Fatalf("summary=%+v output=%s", summary, out.String())
	}
	row := variantDemandStageTestManifestRow(t, filepath.Join(dir, "manifest.json"), "25G229")
	if got := row["source_type"]; got != "full-installer" {
		t.Fatalf("source_type=%v", got)
	}
	if got := row["installassistant_version"]; got != "26.7" {
		t.Fatalf("installassistant_version=%v", got)
	}
	if got := row["ipsw_url"]; got != "" {
		t.Fatalf("ipsw_url=%v", got)
	}
}

func TestVariantDemandStagePriorityBeatsRowCountUnderCap(t *testing.T) {
	dir, opts := variantDemandStageTestFixture(t, appleCVEVariantDemandReport{
		MissingBuilds: []appleCVEVariantDemandBuild{
			{Version: "27.5", Build: "99B2222b", Platform: "macos", Rows: 50, MaxPriority: 70, LeadKeys: []string{"broad-low-value"}},
			{Version: "27.4", Build: "99A1111a", Platform: "macos", Rows: 1, MaxPriority: 120, LeadKeys: []string{"narrow-high-value"}},
		},
	}, variantDemandStageTestAppleDBJSON(), "")
	opts.Limit = 1
	var out bytes.Buffer
	summary, err := runVariantDemandStage(context.Background(), opts, &out)
	if err != nil {
		t.Fatalf("runVariantDemandStage: %v\n%s", err, out.String())
	}
	if summary.Admitted != 1 {
		t.Fatalf("summary=%+v output=%s", summary, out.String())
	}
	manifest := filepath.Join(dir, "manifest.json")
	if !variantDemandStageTestManifestHas(t, manifest, "99A1111a") {
		t.Fatalf("high-priority build was not admitted")
	}
	if variantDemandStageTestManifestHas(t, manifest, "99B2222b") {
		t.Fatalf("low-priority broad backlog consumed capped slot")
	}
}

func TestVariantDemandStageSkipsNonMacOSDemand(t *testing.T) {
	dir, opts := variantDemandStageTestFixture(t, appleCVEVariantDemandReport{
		MissingBuilds: []appleCVEVariantDemandBuild{{
			Version: "26.6", Build: "23G71", Platform: "ios", Rows: 24, MaxPriority: 120, LeadKeys: []string{"apple-cve-ios-webkit"},
		}},
	}, variantDemandStageTestAppleDBJSON(), "")
	var out bytes.Buffer
	summary, err := runVariantDemandStage(context.Background(), opts, &out)
	if err != nil {
		t.Fatalf("runVariantDemandStage: %v\n%s", err, out.String())
	}
	if summary.SkippedPlatform != 1 || summary.Admitted != 0 {
		t.Fatalf("summary=%+v output=%s", summary, out.String())
	}
	if variantDemandStageTestManifestHas(t, filepath.Join(dir, "manifest.json"), "23G71") {
		t.Fatalf("iOS build was written to macOS manifest")
	}
}

func TestVariantDemandStageAdmitsIPadOSAppleDBBuild(t *testing.T) {
	dir, opts := variantDemandStageTestFixture(t, appleCVEVariantDemandReport{
		MissingBuilds: []appleCVEVariantDemandBuild{{
			Version: "18.7.9", Build: "22H355", Platform: "ipados", Rows: 1, MaxPriority: 60, LeadKeys: []string{"apple-cve-ipados-zlib"},
		}},
	}, `[
		{
			"hashes": {"sha2-256": "beadfeed"},
			"links": [
				{"url": "`+variantDemandStageTestIPadOSURL+`", "active": true}
			]
		}
	]`, "")
	opts.Platform = "ipados"
	var out bytes.Buffer
	summary, err := runVariantDemandStage(context.Background(), opts, &out)
	if err != nil {
		t.Fatalf("runVariantDemandStage: %v\n%s", err, out.String())
	}
	if summary.Admitted != 1 || summary.SkippedPlatform != 0 {
		t.Fatalf("summary=%+v output=%s", summary, out.String())
	}
	row := variantDemandStageTestManifestRow(t, filepath.Join(dir, "manifest.json"), "22H355")
	if got := row["ipsw_url"]; got != variantDemandStageTestIPadOSURL {
		t.Fatalf("ipsw_url=%v", got)
	}
	if got := row["title"]; got != "iPadOS 18.7.9 22H355" {
		t.Fatalf("title=%v", got)
	}
	if !strings.Contains(row["source"].(string), "--os iPadOS") {
		t.Fatalf("source=%v", row["source"])
	}
}

func TestVariantDemandAppBundlesFromReportUsesTypedRequiredImages(t *testing.T) {
	report := appleCVEVariantDemandReport{MissingBuilds: []appleCVEVariantDemandBuild{
		{
			Version:  "27.0",
			Build:    "26A434",
			Platform: "macos",
			RequiredImages: []string{
				"/System/Applications/Siri.app/Contents/MacOS/Siri",
				"/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
				"/System/Applications/Siri.app/Contents/MacOS/Siri",
				"/System/Applications/Siri.app/Contents/Resources/AppIcon.icns",
				"/usr/sbin/cupsd",
			},
		},
		{
			Version:        "26.6",
			Build:          "23G71",
			Platform:       "ios",
			RequiredImages: []string{"/System/Applications/MobileSafari.app/Contents/MacOS/MobileSafari"},
		},
	}}
	got := strings.Join(variantDemandAppBundlesFromReport(report, "macos"), "\n")
	want := strings.Join([]string{
		"/System/Applications/Siri.app",
		"/System/Library/CoreServices/Finder.app",
	}, "\n")
	if got != want {
		t.Fatalf("bundle roots:\nwant:\n%s\ngot:\n%s", want, got)
	}
}

func variantDemandStageTestFixture(t *testing.T, report appleCVEVariantDemandReport, appledb, installers string) (string, variantDemandStageOptions) {
	t.Helper()
	dir := t.TempDir()
	manifest := filepath.Join(dir, "manifest.json")
	demand := filepath.Join(dir, "demand.json")
	appledbPath := filepath.Join(dir, "appledb.json")
	installersPath := filepath.Join(dir, "installers.txt")
	variantDemandStageWriteJSON(t, manifest, []map[string]any{{
		"title":    "floor",
		"version":  "26.6",
		"build":    "25G72",
		"source":   "curated",
		"ipsw_url": "https://example.invalid/UniversalMac_26.6_25G72_Restore.ipsw",
	}})
	variantDemandStageWriteJSON(t, demand, report)
	if err := os.WriteFile(appledbPath, []byte(appledb), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installersPath, []byte(installers), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, variantDemandStageOptions{
		Platform:              "macos",
		Manifest:              manifest,
		DemandJSON:            demand,
		AppleDBJSON:           appledbPath,
		FullInstallerListPath: installersPath,
		NegativeCache:         filepath.Join(dir, "negative.json"),
		Limit:                 4,
		ResolveTimeout:        time.Second,
		NegativeTTL:           24 * time.Hour,
		Now:                   time.Date(2026, 10, 8, 9, 45, 0, 0, time.UTC),
	}
}

func variantDemandStageTestAppleDBJSON() string {
	return `[
  {
    "hashes": {"sha2-256": "deadbeef"},
    "links": [
      {"url": "` + variantDemandStageTestURLA + `", "active": true},
      {"url": "` + variantDemandStageTestURLB + `", "active": true},
      {"url": "` + variantDemandStageTestURLC + `", "active": true}
    ]
  }
]`
}

func variantDemandStageWriteJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func variantDemandStageTestManifestHas(t *testing.T, path, build string) bool {
	t.Helper()
	rows := variantDemandStageTestManifestRows(t, path)
	for _, row := range rows {
		if row["build"] == build {
			return true
		}
	}
	return false
}

func variantDemandStageTestManifestRow(t *testing.T, path, build string) map[string]any {
	t.Helper()
	rows := variantDemandStageTestManifestRows(t, path)
	for _, row := range rows {
		if row["build"] == build {
			return row
		}
	}
	t.Fatalf("manifest has no build %s: %+v", build, rows)
	return nil
}

func variantDemandStageTestManifestRows(t *testing.T, path string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestVariantDemandStageEmptyAppleDBWritesNoNegativeRecord(t *testing.T) {
	// An AppleDB answer that parses to zero releases is a failed lookup, not proof the build is absent:
	// in 2026-12 ipsw's stderr progress line made every live lookup parse to nothing, and caching that as
	// not-in-appledb parked real demand for a day per pass and marked its CVE rows as catalog misses.
	_, opts := variantDemandStageTestFixture(t, appleCVEVariantDemandReport{
		MissingBuilds: []appleCVEVariantDemandBuild{{
			Version: "27.9", Build: "99Z9999z", Platform: "macos", Rows: 1, MaxPriority: 90, LeadKeys: []string{"apple-cve-y"},
		}},
	}, `[]`, "")
	var out bytes.Buffer
	summary, err := runVariantDemandStage(context.Background(), opts, &out)
	if err != nil {
		t.Fatalf("run: %v\n%s", err, out.String())
	}
	if summary.Unresolved != 1 {
		t.Fatalf("summary=%+v output=%s", summary, out.String())
	}
	if _, ok := loadVariantDemandStageNegativeCache(opts.NegativeCache).Records["macos|27.9|99Z9999z"]; ok {
		t.Fatalf("negative cache row written from an empty AppleDB answer:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "appledb-unavailable") {
		t.Fatalf("unresolved line must name the unavailable AppleDB source: %s", out.String())
	}
}

func TestVariantDemandStageIgnoresNegativeRecordWithoutAppleDBEvidence(t *testing.T) {
	// A record that does not show AppleDB answered with real releases cannot prove AppleDB lacked the build
	// (every record written before this field existed came from the zero-release parse), so it must not
	// suppress the lookup.
	dir, opts := variantDemandStageTestFixture(t, appleCVEVariantDemandReport{
		MissingBuilds: []appleCVEVariantDemandBuild{{
			Version: "27.4", Build: "99A1111a", Platform: "macos", Rows: 1, MaxPriority: 90, LeadKeys: []string{"apple-cve-x"},
		}},
	}, variantDemandStageTestAppleDBJSON(), "")
	variantDemandStageWriteJSON(t, opts.NegativeCache, variantDemandStageNegativeCache{Records: map[string]variantDemandStageNegativeRecord{
		"macos|27.4|99A1111a": {Platform: "macos", Version: "27.4", Build: "99A1111a", Reason: "not-in-appledb-or-full-installer", Rows: 1, ObservedAt: opts.Now.Add(-time.Hour).Format(time.RFC3339)},
	}})
	var out bytes.Buffer
	if _, err := runVariantDemandStage(context.Background(), opts, &out); err != nil {
		t.Fatalf("run: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "NEGATIVE_CACHE_HIT") {
		t.Fatalf("legacy negative record without AppleDB evidence suppressed the lookup: %s", out.String())
	}
	if !variantDemandStageTestManifestHas(t, filepath.Join(dir, "manifest.json"), "99A1111a") {
		t.Fatalf("build AppleDB serves was not admitted: %s", out.String())
	}
}
