package intelligence

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResearchIntelQueryAppliesStateAndSorts(t *testing.T) {
	manifest := &ResearchIntelManifest{
		UpdatedAt: "2026-06-30",
		Sources: []ResearchIntelSource{
			{ID: "s1", Name: "Source", URL: "https://example.test/research"},
		},
		Cues: []ResearchIntelCue{
			{
				ID:                  "low",
				Title:               "Lower priority",
				Priority:            40,
				Component:           "TCC",
				BugClass:            "tcc-bypass",
				ArtifactRequirement: "runtime side effect",
				SourceIDs:           []string{"s1"},
				Tags:                []string{"tcc"},
			},
			{
				ID:                  "high",
				Title:               "Higher priority",
				Priority:            90,
				Component:           "Spotlight",
				BugClass:            "tcc-bypass",
				ArtifactRequirement: "protected bytes",
				SourceIDs:           []string{"s1"},
				Tags:                []string{"tcc", "spotlight"},
			},
			{
				ID:                  "dead",
				Title:               "Dead row",
				Priority:            100,
				Component:           "WebKit",
				BugClass:            "memory-corruption",
				ArtifactRequirement: "victim crash",
				SourceIDs:           []string{"s1"},
				Tags:                []string{"webkit"},
			},
		},
	}
	if err := manifest.Validate(); err != nil {
		t.Fatal(err)
	}
	state := &ResearchIntelState{Cues: map[string]ResearchIntelCueMark{
		"dead": {Status: "dead", Evidence: "covered elsewhere"},
	}}
	rows := manifest.Query(ResearchIntelQuery{Status: "open", Tag: "tcc", Limit: 10}, state)
	if len(rows) != 2 {
		t.Fatalf("rows=%d want 2: %+v", len(rows), rows)
	}
	if rows[0].ID != "high" || rows[1].ID != "low" {
		t.Fatalf("priority sort failed: %+v", rows)
	}
}

func TestResearchIntelQueryFiltersBySource(t *testing.T) {
	manifest := &ResearchIntelManifest{
		Sources: []ResearchIntelSource{
			{ID: "s1", Name: "Source 1", URL: "https://example.test/1"},
			{ID: "s2", Name: "Source 2", URL: "https://example.test/2"},
		},
		Cues: []ResearchIntelCue{
			{
				ID:                  "one",
				Title:               "Cue one",
				Priority:            10,
				Component:           "TCC",
				ArtifactRequirement: "bytes",
				SourceIDs:           []string{"s1"},
			},
			{
				ID:                  "two",
				Title:               "Cue two",
				Priority:            20,
				Component:           "Kernel",
				ArtifactRequirement: "panic",
				SourceIDs:           []string{"s2"},
			},
		},
	}
	if err := manifest.Validate(); err != nil {
		t.Fatal(err)
	}
	rows := manifest.Query(ResearchIntelQuery{Status: "all", SourceID: "s2"}, nil)
	if len(rows) != 1 || rows[0].ID != "two" {
		t.Fatalf("rows=%+v", rows)
	}
}

func TestResearchIntelOpenQueryExcludesDeferred(t *testing.T) {
	manifest := &ResearchIntelManifest{
		Sources: []ResearchIntelSource{{ID: "s1", Name: "Source", URL: "https://example.test/1"}},
		Cues: []ResearchIntelCue{
			{ID: "new-cue", Status: "new", Title: "New", Component: "WebKit", ArtifactRequirement: "Gate-0", SourceIDs: []string{"s1"}},
			{ID: "deferred-cue", Status: "deferred", Title: "Deferred", Component: "WebKit", ArtifactRequirement: "Gate-0", SourceIDs: []string{"s1"}},
		},
	}
	if err := manifest.Validate(); err != nil {
		t.Fatal(err)
	}
	rows := manifest.Query(ResearchIntelQuery{Status: "open"}, nil)
	if len(rows) != 1 || rows[0].ID != "new-cue" {
		t.Fatalf("rows=%+v, want only new-cue", rows)
	}
}

func TestResearchIntelStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state, err := LoadResearchIntelState(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Mark("cue-1", "needs_runtime", "blocked on M2 run"); err != nil {
		t.Fatal(err)
	}
	if err := SaveResearchIntelState(path, state); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadResearchIntelState(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Cues["cue-1"].Status != "needs-run" {
		t.Fatalf("status=%q", loaded.Cues["cue-1"].Status)
	}
	if loaded.Cues["cue-1"].Evidence != "blocked on M2 run" {
		t.Fatalf("evidence=%q", loaded.Cues["cue-1"].Evidence)
	}
}

func TestResearchIntelMarkRejectsMissingPathEvidenceForTerminalStatus(t *testing.T) {
	state := &ResearchIntelState{}
	missing := filepath.Join("work", "does", "not", "exist.md")

	err := state.Mark("cue-1", "covered", missing)

	if err == nil {
		t.Fatal("terminal mark accepted missing path evidence")
	}
	if !strings.Contains(err.Error(), missing) {
		t.Fatalf("error %q does not name missing evidence path %q", err, missing)
	}
	if _, ok := state.Cues["cue-1"]; ok {
		t.Fatalf("failed mark mutated cue state: %+v", state.Cues["cue-1"])
	}
}

func TestResearchIntelMarkAllowsMissingPathEvidenceForNonTerminalStatus(t *testing.T) {
	state := &ResearchIntelState{}
	missing := filepath.Join("work", "does", "not", "exist.md")

	if err := state.Mark("cue-1", "needs-run", missing); err != nil {
		t.Fatalf("non-terminal mark rejected missing path evidence: %v", err)
	}

	mark := state.Cues["cue-1"]
	if mark.Status != "needs-run" || mark.Evidence != missing || mark.EvidenceSHA256 != "" {
		t.Fatalf("mark=%+v, want needs-run with evidence and no hash", mark)
	}
}

func TestResearchIntelMarkStoresEvidenceSHA256ForExistingPathToken(t *testing.T) {
	dir := t.TempDir()
	evidencePath := filepath.Join(dir, "triage.txt")
	body := []byte("operator-readable triage artifact\n")
	if err := os.WriteFile(evidencePath, body, 0o644); err != nil {
		t.Fatal(err)
	}
	state := &ResearchIntelState{}

	if err := state.Mark("cue-1", "dead", evidencePath+": parser leaf has no live caller"); err != nil {
		t.Fatalf("mark rejected existing evidence path: %v", err)
	}

	sum := sha256.Sum256(body)
	mark := state.Cues["cue-1"]
	if mark.EvidenceSHA256 != fmt.Sprintf("%x", sum) {
		t.Fatalf("evidence_sha256=%q, want %x", mark.EvidenceSHA256, sum)
	}
}

func TestResearchIntelMarkAllowsTerminalProseWithEmbeddedPath(t *testing.T) {
	state := &ResearchIntelState{}
	evidence := "Portal upload reported by operator; package submissions/1786000001-screensharingd-rsa-plain-auth-oob-read; Apple ticket ID not provided."

	if err := state.Mark("cue-1", "submitted", evidence); err != nil {
		t.Fatalf("terminal prose evidence with embedded path was treated as a path token: %v", err)
	}
	if mark := state.Cues["cue-1"]; mark.Evidence != evidence || mark.EvidenceSHA256 != "" {
		t.Fatalf("mark=%+v, want prose evidence preserved without hash", mark)
	}
}

func TestResearchIntelRefreshLedgerValidate(t *testing.T) {
	ledger := &ResearchIntelRefreshLedger{
		Entries: []ResearchIntelRefreshRow{
			{
				SourceID:      "macsec",
				URL:           "https://example.test/course",
				LastFetched:   "2026-06-30",
				Trust:         "methodology",
				ExtractedCues: []string{"cue-1"},
				HumanApproved: true,
			},
		},
	}
	if err := ledger.Validate(); err != nil {
		t.Fatal(err)
	}
	ledger.Entries[0].HumanApproved = false
	if err := ledger.Validate(); err == nil {
		t.Fatal("expected unapproved ledger row to fail")
	}
}

func TestResearchIntelRejectsUnknownSource(t *testing.T) {
	manifest := &ResearchIntelManifest{
		Sources: []ResearchIntelSource{{ID: "known", Name: "Known", URL: "https://example.test"}},
		Cues: []ResearchIntelCue{{
			ID:                  "cue",
			Title:               "Cue",
			Component:           "Kernel",
			ArtifactRequirement: "panic",
			SourceIDs:           []string{"missing"},
		}},
	}
	if err := manifest.Validate(); err == nil {
		t.Fatal("expected validation error")
	}
}

// A cue with no source is unprovenanced. `research-intel verify` always
// reported it, but the write path did not, so a producer could mint a row that
// made doctor and strict self-audit fail forever with no deterministic repair
// (udf-sparingtable-rtl-oob-write-macos-27, 2026-09-17). The producer must
// reject it.
func TestValidateRejectsCueWithoutSourceIDs(t *testing.T) {
	m := &ResearchIntelManifest{
		Version: "1",
		Sources: []ResearchIntelSource{{ID: "s1", URL: "https://example.invalid/advisory"}},
		Cues: []ResearchIntelCue{{
			ID: "unprovenanced", Title: "T", Component: "C", ArtifactRequirement: "Gate-0 victim artifact",
		}},
	}
	err := m.Validate()
	if err == nil {
		t.Fatal("a cue with no source_ids must be rejected at the producer")
	}
	if !strings.Contains(err.Error(), "missing source_ids") {
		t.Fatalf("error must name the missing field, got %v", err)
	}

	// Opposite edge: the same cue with a real source stays valid, so the guard
	// does not reject legitimate rows.
	m.Cues[0].SourceIDs = []string{"s1"}
	if err := m.Validate(); err != nil {
		t.Fatalf("a sourced cue must remain valid: %v", err)
	}

	// Must-still-fail: an unknown source is still rejected, unchanged.
	m.Cues[0].SourceIDs = []string{"nope"}
	if err := m.Validate(); err == nil {
		t.Fatal("unknown source must still be rejected")
	}
}
