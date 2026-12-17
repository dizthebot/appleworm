package main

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
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestRefreshDueResearchIntelSourcesUpdatesOnlySuccessfulDueHTTPRows(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			http.Error(w, "no", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("current advisory index"))
	}))
	defer server.Close()

	now := time.Date(2026, 8, 24, 8, 0, 0, 0, time.UTC)
	manifest := &intelligence.ResearchIntelManifest{Sources: []intelligence.ResearchIntelSource{
		{ID: "due-ok", URL: server.URL + "/ok", Type: "official", Refresh: "weekly", Trust: "primary"},
		{ID: "due-fail", URL: server.URL + "/fail", Type: "official", Refresh: "weekly", Trust: "primary"},
		{ID: "fresh", URL: server.URL + "/fresh", Type: "official", Refresh: "weekly", Trust: "primary"},
		{ID: "local", URL: "data/intel/local.json", Type: "local-history", Refresh: "weekly", Trust: "internal"},
	}}
	ledger := &intelligence.ResearchIntelRefreshLedger{Version: "1", Entries: []intelligence.ResearchIntelRefreshRow{
		{SourceID: "due-ok", URL: server.URL + "/ok", LastFetched: now.Add(-9 * 24 * time.Hour).Format(time.RFC3339), Trust: "primary", HumanApproved: true, ExtractedCues: []string{"keep-ok"}},
		{SourceID: "due-fail", URL: server.URL + "/fail", LastFetched: now.Add(-9 * 24 * time.Hour).Format(time.RFC3339), Trust: "primary", HumanApproved: true, ExtractedCues: []string{"keep-fail"}},
		{SourceID: "fresh", URL: server.URL + "/fresh", LastFetched: now.Add(-2 * 24 * time.Hour).Format(time.RFC3339), Trust: "primary", HumanApproved: true, ExtractedCues: []string{"keep-fresh"}},
	}}

	result := refreshDueResearchIntelSources(context.Background(), manifest, ledger, now, server.Client())
	if result.Attempted != 2 || result.Refreshed != 1 || len(result.Errors) != 1 {
		t.Fatalf("result=%+v", result)
	}
	rows := map[string]intelligence.ResearchIntelRefreshRow{}
	for _, row := range ledger.Entries {
		rows[row.SourceID] = row
	}
	if rows["due-ok"].LastFetched != now.Format(time.RFC3339) || !strings.Contains(rows["due-ok"].Notes, "page_sha256=") {
		t.Fatalf("successful due row not refreshed with hash: %+v", rows["due-ok"])
	}
	if !reflect.DeepEqual(rows["due-ok"].ExtractedCues, []string{"keep-ok"}) {
		t.Fatalf("successful refresh lost cue provenance: %+v", rows["due-ok"])
	}
	if rows["due-fail"].LastFetched == now.Format(time.RFC3339) {
		t.Fatalf("failed fetch incorrectly marked fresh: %+v", rows["due-fail"])
	}
	if rows["fresh"].LastFetched != now.Add(-2*24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("fresh row was needlessly rewritten: %+v", rows["fresh"])
	}
}

func TestResearchIntelEscalationClassAliases(t *testing.T) {
	cases := map[string]string{
		"pac-bypass":                   "pac",
		"pac-dataonly":                 "pac",
		"heap-grooming":                "heap-grooming",
		"kernel-groom-matrix":          "heap-grooming",
		"primitive-conversion":         "primitive-conversion",
		"xpc-lifetime":                 "xpc",
		"task-port":                    "task-port",
		"mach-ports":                   "task-port",
		"crash-oracle":                 "crash-oracle",
		"crash-primitive":              "crash-oracle",
		"blastpass":                    "one-shot",
		"logic-bug":                    "logic-bug",
		"submission-history":           "submission-history",
		"caller-defense":               "caller-trace",
		"denied-baseline":              "sideeffect",
		"sideeffect-to-impact-upgrade": "sideeffect",
		"vtdecoder":                    "thumbnail",
		"softwareupdate":               "softwareupdate",
		"credential-leak":              "credentials",
		"reverse-engineering":          "reverse-engineering",
		"mach-o":                       "reverse-engineering",
		"lldb":                         "reverse-engineering",
		"runtime-proof":                "reverse-engineering",
		"kernel-rce":                   "kernel",
		"sandbox-chain":                "sandbox",
		"tcc-db":                       "target-flag",
		"privesc-chain":                "privilege-escalation",
		"wireless-proximity":           "wireless",
		"browser-sandbox":              "browser",
		"pcc":                          "pcc",
		"apple-intelligence":           "pcc",
		"siri":                         "siri",
		"differential-privacy":         "differential-privacy",
		"commcenter":                   "baseband",
		"find-my":                      "findmy",
		"endpoint-security":            "endpoint-security",
		"keychain":                     "credentials",
		"screensharing":                "screensharing",
		"metal":                        "gpu",
		"lockdown-mode":                "lockdown-mode",
		"beta-regression":              "beta",
	}

	for class, want := range cases {
		if got := researchIntelTagForClass(class); got != want {
			t.Fatalf("researchIntelTagForClass(%q) = %q, want %q", class, got, want)
		}
	}
}

func TestResearchIntelTierAliases(t *testing.T) {
	cases := map[string]string{
		"s-tier":        "S",
		"a-tier":        "A",
		"b-tier":        "B",
		"zero-click":    "S",
		"baseband":      "S",
		"kernel-rce":    "S",
		"sandbox-chain": "A",
		"tcc-db":        "B",
	}

	for class, want := range cases {
		if got := researchIntelTierForClass(class); got != want {
			t.Fatalf("researchIntelTierForClass(%q) = %q, want %q", class, got, want)
		}
	}
}

func TestResearchIntelBountyYieldAndFiltering(t *testing.T) {
	rows := []intelligence.ResearchIntelCue{
		{
			ID:        "sideeffect",
			BugClass:  "sideeffect",
			Primitive: "Historical path metadata",
			Tags:      []string{"sideeffect"},
			Priority:  100,
		},
		{
			ID:        "tccdb",
			BugClass:  "tcc-bypass",
			Primitive: "TCC.db mutation",
			Tags:      []string{"tcc", "target-flag"},
			Priority:  70,
		},
		{
			ID:        "kernel",
			BugClass:  "kernel-primitive-conversion",
			Primitive: "Target Flag task-port upgrade",
			Tags:      []string{"kernel", "target-flag"},
			Priority:  50,
		},
	}

	if got := researchIntelBountyYield(rows[0]).Tier; got != "C" {
		t.Fatalf("sideeffect tier = %q, want C", got)
	}
	if got := researchIntelBountyYield(rows[1]).Tier; got != "B" {
		t.Fatalf("tcc tier = %q, want B", got)
	}
	if got := researchIntelBountyYield(rows[2]).Tier; got != "S" {
		t.Fatalf("kernel tier = %q, want S", got)
	}

	highValue := filterResearchIntelByYield(rows, "", true)
	if len(highValue) != 2 {
		t.Fatalf("highValue rows=%d, want 2", len(highValue))
	}
	sortResearchIntelByYield(rows)
	if rows[0].ID != "kernel" {
		t.Fatalf("yield sort first=%q, want kernel", rows[0].ID)
	}
	sTier := filterResearchIntelByYield(rows, "S", false)
	if len(sTier) != 1 || sTier[0].ID != "kernel" {
		t.Fatalf("sTier=%+v, want kernel only", sTier)
	}
}

func TestFilterResearchIntelCanonicalOpenSkipsClosedAndKeepsOpenOrUnmaterialized(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	closedInfo, err := learning.LeadWorkspaceForKey("research-intel-closed-cue")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(closedInfo.ManifestPath), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(learning.LeadWorkspaceManifest{
		Version: 1, LeadKey: closedInfo.LeadKey, Status: "closed", CloseReason: "hard_wall:test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(closedInfo.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	openInfo, err := learning.LeadWorkspaceForKey("research-intel-open-cue")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(openInfo.ManifestPath), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(learning.LeadWorkspaceManifest{
		Version: 1, LeadKey: openInfo.LeadKey, Status: "open",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(openInfo.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	rows := filterResearchIntelCanonicalOpen([]intelligence.ResearchIntelCue{
		{ID: "closed-cue"},
		{ID: "open-cue"},
		{ID: "unmaterialized-cue"},
	})
	if len(rows) != 2 || rows[0].ID != "open-cue" || rows[1].ID != "unmaterialized-cue" {
		t.Fatalf("rows=%+v, want open-cue and unmaterialized-cue", rows)
	}
}

func TestResearchIntelLeadsIncludeClosedForMaintenanceChecks(t *testing.T) {
	dir := t.TempDir()
	learning.SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	manifestPath := filepath.Join(dir, "apple_research_intel.json")
	statePath := filepath.Join(dir, "apple_research_state.json")
	t.Setenv("APPLEWORM_RESEARCH_INTEL", manifestPath)
	t.Setenv("APPLEWORM_RESEARCH_INTEL_STATE", statePath)
	t.Setenv("APPLEWORM_RESEARCH_INTEL_REFRESH_LEDGER", filepath.Join(dir, "apple_research_refresh_ledger.json"))

	manifest := &intelligence.ResearchIntelManifest{
		Version:   "1",
		UpdatedAt: "2026-08-15T00:00:00Z",
		Sources: []intelligence.ResearchIntelSource{
			{ID: "source", URL: "https://example.test/research"},
		},
		Cues: []intelligence.ResearchIntelCue{
			{
				ID:                  "closed-needs-diff",
				Title:               "Closed stale needs-diff",
				Component:           "Kernel",
				Status:              "needs-diff",
				Priority:            100,
				SourceIDs:           []string{"source"},
				Tags:                []string{"memory-corruption"},
				BugClass:            "kernel-memory-corruption",
				ArtifactRequirement: "Distinct Apple victim IPS plus runtime trace proving attacker input reaches the parser.",
			},
			{
				ID:                  "open-needs-diff",
				Title:               "Open needs-diff",
				Component:           "ImageIO",
				Status:              "needs-diff",
				Priority:            90,
				SourceIDs:           []string{"source"},
				Tags:                []string{"memory-corruption"},
				BugClass:            "memory-corruption",
				ArtifactRequirement: "Distinct Apple victim IPS plus runtime trace proving attacker input reaches the parser.",
			},
		},
	}
	if err := intelligence.SaveResearchIntel(manifestPath, manifest); err != nil {
		t.Fatal(err)
	}
	if err := intelligence.SaveResearchIntelState(statePath, &intelligence.ResearchIntelState{Cues: map[string]intelligence.ResearchIntelCueMark{}}); err != nil {
		t.Fatal(err)
	}

	closedInfo, err := learning.LeadWorkspaceForKey("research-intel-closed-needs-diff")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(closedInfo.ManifestPath), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(learning.LeadWorkspaceManifest{
		Version: 1, LeadKey: closedInfo.LeadKey, Status: "closed", CloseReason: "hard_wall:test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(closedInfo.ManifestPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	visibleOut := captureStdout(t, func() {
		cmdResearchIntel([]string{"leads", "-status", "needs-diff", "-json", "-n", "10"})
	})
	var visible []intelligence.ResearchIntelCue
	if err := json.Unmarshal([]byte(visibleOut), &visible); err != nil {
		t.Fatal(err)
	}
	if len(visible) != 1 || visible[0].ID != "open-needs-diff" {
		t.Fatalf("visible rows=%+v, want only open needs-diff cue", visible)
	}

	maintenanceOut := captureStdout(t, func() {
		cmdResearchIntel([]string{"leads", "-status", "needs-diff", "-json", "-include-closed", "-n", "10"})
	})
	var maintenance []intelligence.ResearchIntelCue
	if err := json.Unmarshal([]byte(maintenanceOut), &maintenance); err != nil {
		t.Fatal(err)
	}
	if len(maintenance) != 2 || maintenance[0].ID != "closed-needs-diff" || maintenance[1].ID != "open-needs-diff" {
		t.Fatalf("maintenance rows=%+v, want closed and open needs-diff cues", maintenance)
	}
}

func TestResearchIntelEscalationMethods(t *testing.T) {
	cases := []struct {
		name string
		cue  intelligence.ResearchIntelCue
		want string
	}{
		{
			name: "primitive conversion",
			cue: intelligence.ResearchIntelCue{
				BugClass: "kernel-primitive-conversion",
				Tags:     []string{"kernel", "target-flag"},
			},
			want: "exploit-escalation",
		},
		{
			name: "agx saved state starts with current build diff",
			cue: intelligence.ResearchIntelCue{
				BugClass:  "kernel-primitive-conversion",
				Primitive: "Mutable hibernation resume context controls TTBR1_EL1 and saved-state SP",
				Tags:      []string{"kernel", "agx", "rtkit", "hibernation", "target-flag"},
			},
			want: "disasm-diff",
		},
		{
			name: "submission history",
			cue: intelligence.ResearchIntelCue{
				BugClass:  "submission-quality-control",
				Primitive: "Prevent already-ticketed surfaces from being repackaged unless impact tier changes",
				Tags:      []string{"submission-history", "dedupe"},
			},
			want: "history-dedupe",
		},
		{
			name: "side effect",
			cue: intelligence.ResearchIntelCue{
				BugClass: "sideeffect-proof-template",
				Tags:     []string{"tcc", "denied-baseline", "submission-history"},
			},
			want: "runtime-trace",
		},
		{
			name: "reverse engineering proof",
			cue: intelligence.ResearchIntelCue{
				BugClass: "reverse-engineering-proof-workflow",
				Tags:     []string{"mach-o", "lldb", "runtime-proof", "crash-triage"},
			},
			want: "runtime-trace",
		},
		{
			name: "generic parser cues route through dynamic LLM triage",
			cue: intelligence.ResearchIntelCue{
				BugClass:  "parser-memory-safety",
				Primitive: "LLM-discovered grammar handoff names a new decoder family",
				Tags:      []string{"parser", "new-format", "llm-discovered"},
			},
			want: learning.DynamicParserTriageMethod,
		},
		{
			name: "caller trace beats submission history",
			cue: intelligence.ResearchIntelCue{
				BugClass: "caller-defense-audit",
				Tags:     []string{"caller-trace", "submission-history"},
			},
			want: "caller-trace",
		},
	}

	for _, tc := range cases {
		if got := researchIntelMethod(tc.cue); got != tc.want {
			t.Fatalf("%s: researchIntelMethod = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The guard that would have caught the 2026-10-27 silent loss: an absent-file rebuild left a
// manifest holding ONLY generator cues from a single source, which Validate() accepts.
func TestResearchIntelVerifyFlagsGeneratorOnlyManifest(t *testing.T) {
	curated := func(id string, sources ...string) intelligence.ResearchIntelCue {
		return intelligence.ResearchIntelCue{
			ID:                  id,
			Title:               id,
			Component:           "Kernel",
			ArtifactRequirement: "runtime artifact",
			SourceIDs:           sources,
		}
	}
	generatorOnly := &intelligence.ResearchIntelManifest{
		Version: "1",
		Sources: []intelligence.ResearchIntelSource{{ID: intelligence.DefaultAppleCVEResearchSourceID, URL: "https://support.apple.com/en-us/100100"}},
		Cues: []intelligence.ResearchIntelCue{
			curated("apple-cve-variant-cve-2026-1-kernel", intelligence.DefaultAppleCVEResearchSourceID),
			curated("apple-cve-variant-cve-2026-2-kernel", intelligence.DefaultAppleCVEResearchSourceID),
		},
	}
	if err := generatorOnly.Validate(); err != nil {
		t.Fatalf("the damaged shape must still Validate (that is why the loss was silent): %v", err)
	}
	issues := researchIntelVerifyCuratedSetIssues(generatorOnly)
	if len(issues) != 1 {
		t.Fatalf("generator-only manifest must be flagged, got %+v", issues)
	}
	if !strings.Contains(issues[0], "curated set is EMPTY") || !strings.Contains(issues[0], "union -ref") {
		t.Errorf("issue must name the fingerprint and the repair: %q", issues[0])
	}
	// It must come through the top-level list too, ahead of the weaker per-cue complaints,
	// because it is the shape-level verdict rather than a row nit.
	all := researchIntelVerifyIssues(generatorOnly)
	if len(all) == 0 || !strings.Contains(all[0], "curated set is EMPTY") {
		t.Errorf("verify must surface the collapse as its first issue, got %+v", all)
	}

	// One curated cue is enough to clear it (the real corpus always had >=96).
	restored := &intelligence.ResearchIntelManifest{
		Version: "1",
		Sources: []intelligence.ResearchIntelSource{
			{ID: intelligence.DefaultAppleCVEResearchSourceID, URL: "https://support.apple.com/en-us/100100"},
			{ID: "curated-source", URL: "https://example.test/research"},
		},
		Cues: []intelligence.ResearchIntelCue{
			curated("apple-cve-variant-cve-2026-1-kernel", intelligence.DefaultAppleCVEResearchSourceID),
			curated("heap-grooming-mach-iosurface-ool-escalation", "curated-source"),
		},
	}
	if issues := researchIntelVerifyCuratedSetIssues(restored); len(issues) != 0 {
		t.Errorf("a manifest with any non-generator cue must pass, got %+v", issues)
	}

	// A cue that MIXES the generator with a curated source counts as curated.
	mixed := &intelligence.ResearchIntelManifest{
		Version: "1",
		Sources: []intelligence.ResearchIntelSource{{ID: intelligence.DefaultAppleCVEResearchSourceID, URL: "https://support.apple.com/en-us/100100"}},
		Cues:    []intelligence.ResearchIntelCue{curated("mixed", intelligence.DefaultAppleCVEResearchSourceID, "curated-source")},
	}
	if issues := researchIntelVerifyCuratedSetIssues(mixed); len(issues) != 0 {
		t.Errorf("a generator+curated cue must count as curated, got %+v", issues)
	}

	// Guards must not fire on the shapes that legitimately have no generator source.
	if issues := researchIntelVerifyCuratedSetIssues(nil); len(issues) != 0 {
		t.Errorf("nil manifest: %+v", issues)
	}
	if issues := researchIntelVerifyCuratedSetIssues(&intelligence.ResearchIntelManifest{}); len(issues) != 0 {
		t.Errorf("empty manifest (nothing was ever generated): %+v", issues)
	}
	noGenerator := &intelligence.ResearchIntelManifest{
		Version: "1",
		Sources: []intelligence.ResearchIntelSource{{ID: "s1", URL: "https://example.test/x"}},
		Cues:    []intelligence.ResearchIntelCue{curated("c1", "s1")},
	}
	if issues := researchIntelVerifyCuratedSetIssues(noGenerator); len(issues) != 0 {
		t.Errorf("manifest with no generator source was never a generator echo: %+v", issues)
	}
}

func TestResearchIntelVerifyIssues(t *testing.T) {
	manifest := &intelligence.ResearchIntelManifest{
		Sources: []intelligence.ResearchIntelSource{
			{ID: "s1", URL: "https://example.test/research"},
		},
		Cues: []intelligence.ResearchIntelCue{
			{
				ID:                  "good",
				Title:               "Good cue",
				Component:           "QuickLook",
				ArtifactRequirement: "Distinct Apple victim IPS plus runtime trace proving attacker-controlled field reaches the parser.",
				SourceIDs:           []string{"s1"},
				Tags:                []string{"runtime-proof"},
				BugClass:            "reverse-engineering-proof-workflow",
			},
		},
	}
	if issues := researchIntelVerifyIssues(manifest); len(issues) != 0 {
		t.Fatalf("unexpected issues: %+v", issues)
	}

	missingLocal := filepath.Join(t.TempDir(), "missing-local-note.md")
	manifest.Sources = append(manifest.Sources, intelligence.ResearchIntelSource{
		ID:   "local-missing",
		URL:  "file:" + missingLocal,
		Type: "local-history",
	})
	issues := researchIntelVerifyIssues(manifest)
	if len(issues) != 1 || !strings.Contains(issues[0], `source "local-missing"`) || !strings.Contains(issues[0], "missing file source") {
		t.Fatalf("issues=%+v, want missing file source", issues)
	}
	manifest.Sources = manifest.Sources[:1]

	manifest.Cues = append(manifest.Cues, intelligence.ResearchIntelCue{
		ID:                  "bad",
		Title:               "Bad cue",
		Component:           "Static parser",
		ArtifactRequirement: "log",
		SourceIDs:           []string{"missing-source"},
		Tags:                []string{"gate0"},
		BugClass:            "static-only",
	})
	issues = researchIntelVerifyIssues(manifest)
	if len(issues) < 2 {
		t.Fatalf("issues=%+v, want missing source and weak artifact", issues)
	}
}

func TestResearchIntelProofCue(t *testing.T) {
	cues := []intelligence.ResearchIntelCue{
		{ID: "low", Priority: 10, Tags: []string{"reverse-engineering"}},
		{ID: "high", Priority: 20, Tags: []string{"reverse-engineering"}},
	}
	cue, ok := researchIntelProofCue(cues, "", "reverse-engineering")
	if !ok || cue.ID != "high" {
		t.Fatalf("cue=%+v ok=%v", cue, ok)
	}
	cue, ok = researchIntelProofCue(cues, "low", "")
	if !ok || cue.ID != "low" {
		t.Fatalf("cue=%+v ok=%v", cue, ok)
	}
	// Canonical lead-key form (item.LeadKey = "research-intel-" + cue.ID, what the
	// high-reward-recovery next_command passes) must resolve to the same cue.
	cue, ok = researchIntelProofCue(cues, "research-intel-low", "")
	if !ok || cue.ID != "low" {
		t.Fatalf("lead-key form cue=%+v ok=%v, want low", cue, ok)
	}
	if _, ok := researchIntelProofCue(cues, "research-intel-unknown-cue", ""); ok {
		t.Fatal("unknown cue id with lead-key prefix must still fail")
	}
	if _, ok := researchIntelProofCue(cues, "unknown-cue", ""); ok {
		t.Fatal("unknown bare cue id must still fail")
	}
}

func TestResearchIntelVerifyLedgerIssues(t *testing.T) {
	manifest := &intelligence.ResearchIntelManifest{
		Sources: []intelligence.ResearchIntelSource{
			{ID: "s1", URL: "https://example.test/source", Type: "public-research"},
		},
		Cues: []intelligence.ResearchIntelCue{
			{ID: "cue-1"},
		},
	}
	ledger := &intelligence.ResearchIntelRefreshLedger{
		Entries: []intelligence.ResearchIntelRefreshRow{
			{SourceID: "s1", URL: "https://example.test/source", ExtractedCues: []string{"cue-1"}},
		},
	}
	if issues := researchIntelVerifyLedgerIssues(manifest, ledger); len(issues) != 0 {
		t.Fatalf("unexpected issues: %+v", issues)
	}
	ledger.Entries[0].URL = "https://example.test/other"
	ledger.Entries[0].ExtractedCues = []string{"missing-cue"}
	issues := researchIntelVerifyLedgerIssues(manifest, ledger)
	if len(issues) != 2 {
		t.Fatalf("issues=%+v, want url and cue failures", issues)
	}
	ledger.Entries = nil
	issues = researchIntelVerifyLedgerCoverageIssues(manifest, ledger)
	if len(issues) != 1 {
		t.Fatalf("coverage issues=%+v, want missing public source", issues)
	}
}

func TestResearchIntelVerifyJSONEmitsEmptyArray(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "apple_research_intel.json")
	ledgerPath := filepath.Join(dir, "apple_research_refresh_ledger.json")
	t.Setenv("APPLEWORM_RESEARCH_INTEL", manifestPath)
	t.Setenv("APPLEWORM_RESEARCH_INTEL_STATE", filepath.Join(dir, "apple_research_state.json"))
	t.Setenv("APPLEWORM_RESEARCH_INTEL_REFRESH_LEDGER", ledgerPath)
	manifest := &intelligence.ResearchIntelManifest{
		Sources: []intelligence.ResearchIntelSource{
			{ID: "s1", URL: "https://example.test/source", Type: "public-research"},
		},
		Cues: []intelligence.ResearchIntelCue{
			{
				ID:                  "cue-1",
				Title:               "Runtime cue",
				Component:           "QuickLook",
				ArtifactRequirement: "Distinct Apple victim IPS plus runtime trace proving attacker-controlled field reaches the parser.",
				SourceIDs:           []string{"s1"},
				Tags:                []string{"runtime-proof"},
				BugClass:            "reverse-engineering-proof-workflow",
			},
		},
	}
	if err := intelligence.SaveResearchIntel(manifestPath, manifest); err != nil {
		t.Fatal(err)
	}
	ledger := &intelligence.ResearchIntelRefreshLedger{
		Entries: []intelligence.ResearchIntelRefreshRow{
			{
				SourceID:      "s1",
				URL:           "https://example.test/source",
				LastFetched:   "2026-08-11T18:00:00Z",
				Trust:         "primary-research",
				ExtractedCues: []string{"cue-1"},
				HumanApproved: true,
			},
		},
	}
	if err := intelligence.SaveResearchIntelRefreshLedger(ledgerPath, ledger); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() { cmdResearchIntel([]string{"verify", "-json"}) })

	if strings.TrimSpace(out) != "[]" {
		t.Fatalf("verify -json output=%q, want []", out)
	}
}

func TestResearchIntelVerifyRecentLedgerCoverageIssues(t *testing.T) {
	manifest := &intelligence.ResearchIntelManifest{
		UpdatedAt: "2026-07-01",
		Sources: []intelligence.ResearchIntelSource{
			{ID: "legacy", URL: "https://example.test/legacy", Type: "public-research"},
			{ID: "fresh", URL: "https://example.test/fresh", Type: "public-research", LastSeen: "2026-07-01"},
			{ID: "local-only", URL: "file:data/local-notes.md", Type: "local-history", LastSeen: "2026-07-01"},
		},
		Cues: []intelligence.ResearchIntelCue{
			{ID: "legacy-cue", UpdatedAt: "2026-06-30", SourceIDs: []string{"legacy"}},
			{ID: "fresh-cue", UpdatedAt: "2026-07-01", SourceIDs: []string{"fresh"}},
			{ID: "local-cue", UpdatedAt: "2026-07-01", SourceIDs: []string{"local-only"}},
		},
	}
	ledger := &intelligence.ResearchIntelRefreshLedger{}
	issues := researchIntelVerifyRecentLedgerCoverageIssues(manifest, ledger, manifest.UpdatedAt)
	if len(issues) != 2 {
		t.Fatalf("issues=%+v, want recent source plus recent cue extraction failures", issues)
	}

	ledger.Entries = []intelligence.ResearchIntelRefreshRow{
		{SourceID: "fresh", URL: "https://example.test/fresh", ExtractedCues: []string{"fresh-cue"}},
	}
	if issues := researchIntelVerifyRecentLedgerCoverageIssues(manifest, ledger, manifest.UpdatedAt); len(issues) != 0 {
		t.Fatalf("unexpected issues after recent coverage: %+v", issues)
	}
}

func TestResearchIntelVerifyFreshnessIssuesFlagsOverdueHighCadenceSources(t *testing.T) {
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	manifest := &intelligence.ResearchIntelManifest{
		Sources: []intelligence.ResearchIntelSource{
			{ID: "weekly-stale", URL: "https://example.test/security", Type: "public-research", Refresh: "weekly"},
			{ID: "weekly-fresh", URL: "https://example.test/fresh", Type: "public-research", Refresh: "weekly"},
			{ID: "local-daily", URL: "file:data/submitted_surfaces.json", Type: "local-history", Refresh: "daily"},
		},
	}
	ledger := &intelligence.ResearchIntelRefreshLedger{
		Entries: []intelligence.ResearchIntelRefreshRow{
			{SourceID: "weekly-stale", URL: "https://example.test/security", LastFetched: "2026-07-01T00:00:00Z"},
			{SourceID: "weekly-fresh", URL: "https://example.test/fresh", LastFetched: "2026-08-10T12:00:00Z"},
		},
	}

	issues := researchIntelVerifyFreshnessIssues(manifest, ledger, now)
	if len(issues) != 1 || !strings.Contains(issues[0], `source "weekly-stale"`) || !strings.Contains(issues[0], "weekly") {
		t.Fatalf("issues=%+v, want only stale weekly source", issues)
	}
}

func TestResearchIntelPreconditionArtifactReady(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	lead := "research-intel-modelio"
	artifactPath := filepath.Join(t.TempDir(), "poc.txt")
	writeTestFile(t, artifactPath, "poc")
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		Kind:        "action",
		Lead:        lead,
		ActionType:  "verify",
		Target:      "modelio corpus",
		Input:       "prior artifact",
		CheapFilter: "artifact exists",
		Oracle:      "feedback artifact matches",
		StopRule:    "fixture action is closed by runnable artifact observation",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		Kind:         "observation",
		Lead:         lead,
		Outcome:      "runnable",
		OracleResult: "corpus artifact present",
		Artifact:     artifactPath,
		FailureClass: "none",
		NextAction:   "extend",
		MemoryWrite:  "promoted artifact",
	}); err != nil {
		t.Fatal(err)
	}

	row := bountyRankRow{LeadKey: lead, MaxRewardUSD: 1000000, Component: "ModelIO"}
	cue := intelligence.ResearchIntelCue{ID: "modelio", Component: "ModelIO"}
	ready, reason := researchIntelPreconditionReady(row, cue, yieldNextOptions{})
	if !ready || reason != "promoted artifact in feedback corpus" {
		t.Fatalf("expected artifact precondition ready, got ready=%v reason=%q", ready, reason)
	}
}

func TestResearchIntelPreconditionArtifactUsesProvidedFeedbackWithoutReload(t *testing.T) {
	origFeedback := feedbackRecordsForYieldNext
	loads := 0
	feedbackRecordsForYieldNext = func(limit int) []learning.FeedbackRecord {
		loads++
		return nil
	}
	t.Cleanup(func() { feedbackRecordsForYieldNext = origFeedback })

	lead := "research-intel-modelio"
	row := bountyRankRow{LeadKey: lead, MaxRewardUSD: 1000000, Component: "ModelIO"}
	cue := intelligence.ResearchIntelCue{ID: "modelio", Component: "ModelIO"}
	ready, reason := researchIntelPreconditionReady(row, cue, yieldNextOptions{
		feedback: []learning.FeedbackRecord{
			{Kind: "observation", Lead: "other", Outcome: "runnable", FailureClass: "none", Artifact: "other.txt"},
		},
		bountyFeedback: []learning.FeedbackRecord{
			{Kind: "observation", Lead: lead, Outcome: "runnable", FailureClass: "none", Artifact: "artifact.txt"},
		},
	})
	if !ready || reason != "promoted artifact in feedback corpus" {
		t.Fatalf("expected provided feedback to satisfy precondition, got ready=%v reason=%q", ready, reason)
	}
	if loads != 0 {
		t.Fatalf("precondition reloaded feedback %d time(s) despite provided yield options", loads)
	}
}

func TestResearchIntelPreconditionGatesMillionDollarRows(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	row := bountyRankRow{LeadKey: "research-intel-awdl", MaxRewardUSD: 1000000, Component: "Wi-Fi / AWDL"}
	cue := intelligence.ResearchIntelCue{ID: "awdl", Component: "Wi-Fi / AWDL"}
	ready, reason := researchIntelPreconditionReady(row, cue, yieldNextOptions{})
	if ready {
		t.Fatalf("expected gated, got ready with reason=%q", reason)
	}
}

func TestResearchIntelPreconditionAppleCVEReady(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPLEWORM_INTEL_DB", filepath.Join(dir, "cve.db"))
	t.Setenv("APPLEWORM_DIFF_WORKDIR", filepath.Join(dir, "variant-diff"))

	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	leadsDir := filepath.Join(dir, "variant-diff", "leads")
	writeTestFile(t, filepath.Join(leadsDir, "cache.json"), `{"version":"14.5","component":"ModelIO"}`)
	row := intelligence.AppleCVEMatrixRow{
		CVEID:        "CVE-2026-TEST",
		AdvisoryURL:  "https://support.apple.com/kb/HT1234",
		ReleaseName:  "macOS Sonoma 14.5",
		Product:      "macOS",
		Version:      "14.5",
		Component:    "ModelIO",
		Impact:       "arbitrary code execution",
		Description:  "out-of-bounds read",
		Category:     "memory-corruption",
		VulnClass:    "out-of-bounds",
		Status:       "needs-diff",
		Priority:     90,
		DiffEvidence: "",
		LeadKey:      "apple-cve-cve-2026-test",
	}
	if err := store.UpsertMatrixRow(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	store.Close()

	brow := bountyRankRow{LeadKey: "research-intel-modelio", MaxRewardUSD: 1000000, Component: "ModelIO"}
	cue := intelligence.ResearchIntelCue{ID: "modelio", Component: "ModelIO"}
	ready, reason := researchIntelPreconditionReady(brow, cue, yieldNextOptions{})
	if !ready || reason != "Apple CVE diff cache or triage ready" {
		t.Fatalf("expected CVE precondition ready, got ready=%v reason=%q", ready, reason)
	}
}

func TestResearchIntelPreconditionBuildDiffReady(t *testing.T) {
	leadKey := "research-intel-thumbnail-zero-click-victim-artifact-template"

	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "variant-diff",
			body: `[{"id":"heif-stereo-001","source":"variant-diff","lead_type":"changed-function","target_binary":"/System/Library/Frameworks/ImageIO.framework/ImageIO","target_function":"HEIFStereoAggressor::readFromStream","old_version":"macOS 26.5.1 (25F80)","new_version":"macOS 26.5.2 (25F84)","hypothesis":"function grew and added guards","evidence":"size 100B -> 504B, new bounds checks","confidence":0.8595,"rank":0.8595}]`,
		},
		{
			name: "ipsw-cross-version-diff",
			body: `[{"id":"ipswxd-9be668eef5041a14","source":"ipsw-cross-version-diff","lead_type":"patched_function","target_binary":"/System/Library/Frameworks/ImageIO.framework/ImageIO","target_function":"__ZN19HEIFStereoAggressor14readFromStreamEP14__CFReadStream","changed_function":"__ZN19HEIFStereoAggressor14readFromStreamEP14__CFReadStream","old_version":"26.4 (25F80)","new_version":"26.5.2 (25F84)","hypothesis":"Apple changed __ZN19HEIFStereoAggressor14readFromStreamEP14__CFReadStream in /System/Library/Frameworks/ImageIO.framework/ImageIO between macOS 26.4 (25F80) and 26.5.2 (25F84); inspect the N-1 body for the fixed root cause.","evidence":"ipsw dyld macho symbol diff","confidence":0.8595,"rank":0.8595}]`,
		},
	} {
		for _, prefix := range []string{"", "yield_"} {
			t.Run(tc.name+"_"+prefix, func(t *testing.T) {
				dir := t.TempDir()
				t.Chdir(dir)
				evidencePath := filepath.Join("work", "leads", prefix+leadKey, "evidence", "component-diff-25F80-25F84.json")
				writeTestFile(t, evidencePath, tc.body)

				row := bountyRankRow{LeadKey: leadKey, MaxRewardUSD: 1000000, Component: "QuickLook / ThumbnailsAgent 'preview'"}
				cue := intelligence.ResearchIntelCue{ID: "thumbnail", Component: "QuickLook / ThumbnailsAgent 'preview'"}
				ready, reason := researchIntelPreconditionReady(row, cue, yieldNextOptions{})
				if !ready || reason != "component build-diff artifact in lead workspace" {
					t.Fatalf("expected build-diff precondition ready, got ready=%v reason=%q", ready, reason)
				}
			})
		}
	}
}

func TestResearchIntelPreconditionVariantDiffCacheReady(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("APPLEWORM_DIFF_WORKDIR", filepath.Join(dir, "variant-diff"))

	leadsDir := filepath.Join(dir, "variant-diff", "leads")
	writeTestFile(t, filepath.Join(leadsDir, "25F80__25F84__arm64e__e3b0c442.json"), `[{"id":"ipswxd-webkit-ipc-001","source":"ipsw-cross-version-diff","lead_type":"patched_function","target_binary":"/System/Library/Frameworks/WebKit.framework/WebKit","target_function":"__ZN3IPC10Connection15dispatchMessageEN3WTF9UniqueRefINS_7DecoderEEE","changed_function":"__ZN3IPC10Connection15dispatchMessageEN3WTF9UniqueRefINS_7DecoderEEE","old_version":"26.4 (25F80)","new_version":"26.5.2 (25F84)","hypothesis":"Apple changed dispatchMessage in WebKit between macOS 26.4 and 26.5.2; inspect the N-1 body for the fixed root cause.","evidence":"ipsw dyld macho symbol diff","confidence":0.92,"rank":0.9,"tags":["ipsw","cross-version","webkit","ipc"]}]`)

	row := bountyRankRow{LeadKey: "research-intel-webkit-gpu-process-ipc-sandbox-hop", MaxRewardUSD: 1000000, Component: "WebKit"}
	cue := intelligence.ResearchIntelCue{ID: "webkit-gpu-process-ipc-sandbox-hop", Component: "WebKit"}
	ready, reason := researchIntelPreconditionReady(row, cue, yieldNextOptions{})
	if !ready || reason != "component build-diff artifact in lead workspace" {
		t.Fatalf("expected variant-diff cache to satisfy research-intel precondition, got ready=%v reason=%q", ready, reason)
	}
}

func TestResearchIntelPreconditionBuildDiffRejectsIncompleteEvidence(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			name: "incomplete record",
			body: `[{"id":"imageio-001","source":"variant-diff","target_binary":"/System/Library/Frameworks/ImageIO.framework/ImageIO"}]`,
		},
		{name: "empty records", body: `[]`},
		{name: "malformed json", body: `[{`},
	}

	for _, prefix := range []string{"", "yield_"} {
		for _, tc := range tests {
			t.Run(prefix+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				t.Chdir(dir)
				leadKey := "research-intel-thumbnail-zero-click-victim-artifact-template"
				evidencePath := filepath.Join("work", "leads", prefix+leadKey, "evidence", "component-diff-25F80-25F84.json")
				writeTestFile(t, evidencePath, tc.body)

				row := bountyRankRow{LeadKey: leadKey, MaxRewardUSD: 1000000, Component: "ImageIO"}
				cue := intelligence.ResearchIntelCue{ID: "thumbnail", Component: "ImageIO"}
				if ready, reason := researchIntelPreconditionReady(row, cue, yieldNextOptions{}); ready {
					t.Fatalf("expected evidence to remain gated, got reason=%q", reason)
				}
			})
		}
	}
}

func TestResearchIntelVerifyAllIssuesIncludesRecentLedgerCoverage(t *testing.T) {
	lp := filepath.Join(t.TempDir(), "ledger.json")
	if err := os.WriteFile(lp, []byte(`{"entries":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_RESEARCH_INTEL_REFRESH_LEDGER", lp)
	manifest := &intelligence.ResearchIntelManifest{
		UpdatedAt: "2026-07-01",
		Sources:   []intelligence.ResearchIntelSource{{ID: "fresh", URL: "https://example.test/fresh", Type: "public-research", LastSeen: "2026-07-01"}},
	}
	issues, ledger := researchIntelVerifyAllIssues(manifest, time.Date(2026, 7, 2, 0, 0, 0, 0, time.UTC))
	if ledger == nil {
		t.Fatal("ledger should load")
	}
	found := false
	for _, i := range issues {
		if strings.Contains(i, "fresh") {
			found = true
		}
	}
	if !found {
		t.Fatalf("shared issue set must surface the recent-source ledger gap, got %+v", issues)
	}
	// opposite edge: unreadable ledger yields an issue and nil ledger
	t.Setenv("APPLEWORM_RESEARCH_INTEL_REFRESH_LEDGER", filepath.Join(t.TempDir(), "bad.json"))
	os.WriteFile(os.Getenv("APPLEWORM_RESEARCH_INTEL_REFRESH_LEDGER"), []byte("{not json"), 0o644)
	if is, l := researchIntelVerifyAllIssues(manifest, time.Now().UTC()); l != nil || len(is) == 0 {
		t.Fatalf("bad ledger: issues=%v ledger=%v", is, l)
	}
}
