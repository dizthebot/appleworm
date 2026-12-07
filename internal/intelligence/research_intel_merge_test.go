package intelligence

import "testing"

func TestMergeGeneratedSourceExplicitRetirement(t *testing.T) {
	for _, scenario := range []struct {
		name    string
		status  string
		shared  bool
		emitted bool
		keep    bool
	}{
		{name: "default", status: "needs-run"},
		{name: "normalized-default", status: " NEEDS-RUN "},
		{name: "active", status: "researching", keep: true},
		{name: "deferred", status: "deferred", keep: true},
		{name: "covered", status: "covered", keep: true},
		{name: "dead", status: "dead", keep: true},
		{name: "submitted", status: "submitted", keep: true},
		{name: "shared-source", status: "needs-run", shared: true, keep: true},
		{name: "reemitted", status: "needs-run", emitted: true, keep: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			source := ResearchIntelSource{ID: "generated", URL: "internal://appleworm/generated"}
			other := ResearchIntelSource{ID: "operator", URL: "internal://appleworm/operator"}
			cue := ResearchIntelCue{ID: "review", Title: "review", Component: "control-plane", ArtifactRequirement: "verified repair", Status: scenario.status, SourceIDs: []string{source.ID}}
			if scenario.shared {
				cue.SourceIDs = append(cue.SourceIDs, other.ID)
			}
			manifest := &ResearchIntelManifest{Sources: []ResearchIntelSource{source, other}, Cues: []ResearchIntelCue{cue}}
			var emitted []ResearchIntelCue
			if scenario.emitted {
				emitted = []ResearchIntelCue{cue}
			}
			if _, _, _, err := manifest.MergeGeneratedSourceRetiring(source, emitted, []string{cue.ID}); err != nil {
				t.Fatal(err)
			}
			if kept := len(manifest.Cues) == 1; kept != scenario.keep {
				t.Fatalf("kept=%t, want %t; cues=%+v", kept, scenario.keep, manifest.Cues)
			}
		})
	}
}

// A windowed regeneration must not delete cues derived from rows outside the window.
//
// Real incident, 2026-09-04: `apple-cves sync -since-days 180` ran against a local CVE
// store that had been empty, so the feed regenerated its cues from 180 days of advisories
// and UpsertGeneratedSource's full replace dropped 2,737 historical
// apple-cve-miss-review cues. Those were still-valid work items -- an advisory never
// becomes un-published -- and nothing reported the loss.
func TestMergeGeneratedSourceKeepsCuesOutsideTheWindow(t *testing.T) {
	source := ResearchIntelSource{ID: "apple-cve-matrix", URL: "https://support.apple.com/en-us/100100"}
	// A cue "not owned by the generator" is owned by a DIFFERENT source, not by
	// none: Validate rejects an unprovenanced cue at the producer.
	other := ResearchIntelSource{ID: "operator-hand-written", URL: "internal://appleworm/operator"}
	m := &ResearchIntelManifest{
		Version: "1",
		Sources: []ResearchIntelSource{source, other},
		Cues: []ResearchIntelCue{
			{ID: "old-cve-outside-window", Title: "historical miss review", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 120, SourceIDs: []string{source.ID}},
			{ID: "shared-cve", Title: "stale title", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 50, SourceIDs: []string{source.ID}},
			{ID: "hand-written-cue", Title: "not owned by the generator", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 90, SourceIDs: []string{other.ID}},
		},
	}
	fresh := []ResearchIntelCue{
		{ID: "shared-cve", Title: "refreshed title", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 100, SourceIDs: []string{source.ID}},
		{ID: "new-cve-in-window", Title: "CVE-2026-65346 ImageIO", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 100, SourceIDs: []string{source.ID}},
	}

	updated, added, err := m.MergeGeneratedSource(source, fresh)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if updated != 1 || added != 1 {
		t.Errorf("updated=%d added=%d, want 1/1", updated, added)
	}

	byID := make(map[string]ResearchIntelCue, len(m.Cues))
	for _, c := range m.Cues {
		byID[c.ID] = c
	}
	if _, ok := byID["old-cve-outside-window"]; !ok {
		t.Error("a cue outside the generator's window was deleted by a refresh")
	}
	if _, ok := byID["hand-written-cue"]; !ok {
		t.Error("a cue the generator does not own was deleted")
	}
	if got := byID["shared-cve"].Title; got != "refreshed title" {
		t.Errorf("shared cue title = %q, want the freshly generated one", got)
	}
	if _, ok := byID["new-cve-in-window"]; !ok {
		t.Error("newly generated cue missing")
	}
	if len(m.Cues) != 4 {
		t.Errorf("cues = %d, want 4 (3 pre-existing + 1 new)", len(m.Cues))
	}
}

// A generator that reprojects a whole corpus on a SCHEDULE must not rewrite the whole
// manifest when nothing it derives changed. Until this, every pass re-stamped UpdatedAt on
// all ~8.4k owned cues, so (a) a tracked generated file churned ~33k diff lines per pass,
// (b) UpdatedAt fed a recency sort and a `-since` filter, which a blanket re-stamp makes
// meaningless, and (c) the `updated` counter could not distinguish "rewrote 8,410 cues" from
// "nothing changed" -- the exact no-change signal a scheduled lane has to observe.
func TestMergeGeneratedSourcePreservesUnchangedCueTimestamps(t *testing.T) {
	source := ResearchIntelSource{ID: "gen", URL: "https://example.invalid/feed"}
	cue := ResearchIntelCue{ID: "stable", Title: "unchanged", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 40, SourceIDs: []string{source.ID}, UpdatedAt: "2026-01-01T00:00:00Z"}
	m := &ResearchIntelManifest{Version: "1", Sources: []ResearchIntelSource{source}, Cues: []ResearchIntelCue{cue}}

	again := cue
	again.UpdatedAt = "2026-06-06T00:00:00Z" // generator re-stamps on emit
	updated, added, err := m.MergeGeneratedSource(source, []ResearchIntelCue{again})
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if updated != 0 || added != 0 {
		t.Errorf("updated=%d added=%d, want 0/0: an identical re-emit is not a change", updated, added)
	}
	if got := m.Cues[0].UpdatedAt; got != "2026-01-01T00:00:00Z" {
		t.Errorf("updated_at=%q, want the original stamp preserved (no blanket re-stamp)", got)
	}

	// A real content change must still be applied AND counted.
	changed := cue
	changed.Title = "renamed"
	changed.UpdatedAt = "2026-07-07T00:00:00Z"
	updated, added, err = m.MergeGeneratedSource(source, []ResearchIntelCue{changed})
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if updated != 1 || added != 0 {
		t.Errorf("updated=%d added=%d, want 1/0 for a changed cue", updated, added)
	}
	if m.Cues[0].Title != "renamed" {
		t.Errorf("title=%q, want the changed field applied", m.Cues[0].Title)
	}
}

// The destructive semantic must remain available and unchanged for generators whose
// input really is complete -- the fix is choosing the right one, not weakening both.
func TestUpsertGeneratedSourceStillReplacesOwnedCues(t *testing.T) {
	source := ResearchIntelSource{ID: "gen", URL: "https://example.invalid/feed"}
	other := ResearchIntelSource{ID: "operator-hand-written", URL: "internal://appleworm/operator"}
	m := &ResearchIntelManifest{
		Version: "1",
		Sources: []ResearchIntelSource{source, other},
		Cues: []ResearchIntelCue{
			{ID: "gone", Title: "dropped by the generator", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 10, SourceIDs: []string{source.ID}},
			{ID: "kept", Title: "not owned", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 10, SourceIDs: []string{other.ID}},
		},
	}
	if _, _, err := m.UpsertGeneratedSource(source, []ResearchIntelCue{{ID: "fresh", Title: "fresh", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 20}}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	for _, c := range m.Cues {
		if c.ID == "gone" {
			t.Fatal("UpsertGeneratedSource must still drop owned cues the generator did not emit")
		}
	}
}

// A cue whose backing row was examined and closed must leave the manifest, but only
// while untouched; absence from a windowed sync alone must still never drop a cue.
// Source request 2026-10-15T06-42-26-000Z: closed apple-cve miss-review cues were
// carried forward as status=needs-run forever.
func TestMergeGeneratedSourceRetiringDropsOnlyExaminedUntouchedCues(t *testing.T) {
	source := ResearchIntelSource{ID: "apple-cve-matrix", URL: "https://support.apple.com/en-us/100100"}
	other := ResearchIntelSource{ID: "operator-hand-written", URL: "internal://appleworm/operator"}
	cue := func(id, status, src string) ResearchIntelCue {
		return ResearchIntelCue{ID: id, Title: id, Status: status, Component: "File System", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 120, SourceIDs: []string{src}}
	}
	m := &ResearchIntelManifest{
		Version: "1",
		Sources: []ResearchIntelSource{source, other},
		Cues: []ResearchIntelCue{
			cue("closed-untouched", "needs-run", source.ID),
			cue("closed-progressed", "researching", source.ID),
			cue("outside-window", "needs-run", source.ID),
			cue("retired-id-other-source", "needs-run", other.ID),
		},
	}
	retired := []string{"closed-untouched", "closed-progressed", "retired-id-other-source"}
	_, _, n, err := m.MergeGeneratedSourceRetiring(source, nil, retired)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	byID := map[string]bool{}
	for _, c := range m.Cues {
		byID[c.ID] = true
	}
	if byID["closed-untouched"] {
		t.Error("examined+closed untouched cue was carried forward")
	}
	if !byID["closed-progressed"] {
		t.Error("a cue a human/actuator advanced was dropped")
	}
	if !byID["outside-window"] {
		t.Error("a cue not examined this pass was dropped (windowed-sync data loss)")
	}
	if !byID["retired-id-other-source"] {
		t.Error("a cue owned by another source was dropped")
	}
	if n != 1 {
		t.Errorf("retired=%d, want 1", n)
	}
}

func TestAppleCVEResearchIntelFromRowsRetiresClosedMissReview(t *testing.T) {
	open := AppleCVEMatrixRow{CVEID: "CVE-2026-0001", Product: "macOS", Version: "26.4", Component: "File System", Status: "covered", MissReviewStatus: "required"}
	closed := AppleCVEMatrixRow{CVEID: "CVE-2026-28832", Product: "macOS", Version: "14.8.5", Component: "File System", Status: "covered", MissReviewStatus: "complete"}
	res := AppleCVEResearchIntelFromRows([]AppleCVEMatrixRow{open, closed}, AppleCVEResearchIntelOptions{})
	retired := map[string]bool{}
	for _, id := range res.RetiredCueIDs {
		retired[id] = true
	}
	for _, c := range res.NewCues {
		if retired[c.ID] {
			t.Errorf("emitted cue %s also listed as retired", c.ID)
		}
	}
	closedID := appleCVEResearchCueID(closed, "miss-review")
	if !retired[closedID] {
		t.Errorf("closed miss-review cue %s not retired; retired=%v", closedID, res.RetiredCueIDs)
	}
	if retired[appleCVEResearchCueID(open, "miss-review")] {
		t.Error("open miss-review cue was retired")
	}
}

// An operator-seeded manual lead lives under its own source, so a feed regeneration
// (MergeGeneratedSourceRetiring over the apple-cve-matrix source) must never drop it, and the
// provenance helper must recognize it. This is what lets confirmed-live memory leads persist in
// the hunt queue across the overseer's periodic research-intel refresh.
func TestOperatorSeededLeadSurvivesFeedRegenAndIsRecognized(t *testing.T) {
	feed := ResearchIntelSource{ID: "apple-cve-matrix", URL: "https://support.apple.com/en-us/100100"}
	operator := ResearchIntelSource{ID: OperatorManualLeadSourceID, URL: "internal://appleworm/operator", Type: "operator-seed"}
	seeded := ResearchIntelCue{ID: "srvsvc-uid501-root", Title: "srvsvc uid501->root", Component: "rpcsvchost", ArtifactRequirement: "root crash IPS", Priority: 150, SourceIDs: []string{OperatorManualLeadSourceID}}
	feedCue := ResearchIntelCue{ID: "cve-x", Title: "feed cue", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 100, SourceIDs: []string{feed.ID}}
	m := &ResearchIntelManifest{Version: "1", Sources: []ResearchIntelSource{feed, operator}, Cues: []ResearchIntelCue{seeded, feedCue}}

	if !ResearchIntelCueOperatorSeeded(seeded) {
		t.Fatal("seeded cue not recognized as operator-seeded")
	}
	if ResearchIntelCueOperatorSeeded(feedCue) {
		t.Fatal("feed cue wrongly recognized as operator-seeded")
	}

	// A full feed regeneration that re-emits the CVE and even retires everything it examined.
	fresh := []ResearchIntelCue{{ID: "cve-x", Title: "refreshed feed cue", Component: "ImageIO", ArtifactRequirement: "runtime artifact in a distinct victim", Priority: 100, SourceIDs: []string{feed.ID}}}
	if _, _, _, err := m.MergeGeneratedSourceRetiring(feed, fresh, []string{"srvsvc-uid501-root", "cve-x"}); err != nil {
		t.Fatalf("merge: %v", err)
	}
	var found bool
	for _, c := range m.Cues {
		if c.ID == "srvsvc-uid501-root" {
			found = true
			if !ResearchIntelCueOperatorSeeded(c) {
				t.Error("operator cue lost its provenance through the merge")
			}
		}
	}
	if !found {
		t.Fatalf("operator-seeded lead was dropped by a feed regeneration: %+v", m.Cues)
	}
}

// A whole-corpus reload must be able to restore rows a prune dropped, without rewriting
// anything the runtime has since advanced.
//
// Real incident, 2026-10-27: the M2 deploy index-prune stripped the index entries of
// data/intel/apple_research_intel.json and its refresh ledger while the deploy tarball
// deliberately excludes those paths, so they were deleted from disk and never re-materialized.
// The next feed cycle loaded os.ErrNotExist, started empty, and wrote a manifest holding only the
// apple-cve-matrix generator output: 260 curated cues, 170 sources and 156 ledger rows gone.
// Validate() still passed, because a curated-free manifest is a perfectly valid manifest.
func TestUnionResearchIntelRestoresPrunedRowsWithoutRewritingLiveOnes(t *testing.T) {
	// The pre-loss corpus: curated leads plus their sources.
	reference := &ResearchIntelManifest{
		Version: "1",
		Sources: []ResearchIntelSource{
			{ID: "apple-cve-matrix", URL: "https://support.apple.com/en-us/100100"},
			{ID: "curated-source", URL: "https://example.test/research"},
		},
		Cues: []ResearchIntelCue{
			{ID: "apple-cve-variant-cve-2026-1-kernel", Title: "variant", Component: "Kernel", ArtifactRequirement: "runtime artifact", SourceIDs: []string{"apple-cve-matrix"}, Status: "new"},
			{ID: "heap-grooming-mach-iosurface-ool-escalation", Title: "grooming", Component: "XNU", ArtifactRequirement: "runtime artifact", SourceIDs: []string{"curated-source"}, Status: "new", Priority: 90},
		},
	}
	// The pruned relic: only the generator survived, and it has since advanced.
	live := &ResearchIntelManifest{
		Version: "1",
		Sources: []ResearchIntelSource{{ID: "apple-cve-matrix", URL: "https://support.apple.com/en-us/100100"}},
		Cues: []ResearchIntelCue{
			{ID: "apple-cve-variant-cve-2026-1-kernel", Title: "variant", Component: "Kernel", ArtifactRequirement: "runtime artifact", SourceIDs: []string{"apple-cve-matrix"}, Status: "researching", Priority: 122},
		},
	}

	sourcesAdded, cuesAdded, err := live.UnionResearchIntel(reference)
	if err != nil {
		t.Fatalf("union: %v", err)
	}
	if sourcesAdded != 1 || cuesAdded != 1 {
		t.Fatalf("added sources=%d cues=%d, want 1/1", sourcesAdded, cuesAdded)
	}
	if len(live.Cues) != 2 || len(live.Sources) != 2 {
		t.Fatalf("union shape cues=%d sources=%d, want 2/2", len(live.Cues), len(live.Sources))
	}

	// The curated lead is back with its provenance intact.
	var restored bool
	for _, c := range live.Cues {
		if c.ID != "heap-grooming-mach-iosurface-ool-escalation" {
			continue
		}
		restored = true
		if len(c.SourceIDs) != 1 || c.SourceIDs[0] != "curated-source" {
			t.Errorf("restored cue lost provenance: %+v", c.SourceIDs)
		}
	}
	if !restored {
		t.Fatal("curated cue was not restored")
	}
	// The row both sides hold keeps the LIVE copy -- additive-only, so a restore can never
	// roll back lifecycle progress the runtime made after the prune.
	for _, c := range live.Cues {
		if c.ID == "apple-cve-variant-cve-2026-1-kernel" && (c.Status != "researching" || c.Priority != 122) {
			t.Errorf("live cue was rewritten by the restore: status=%q priority=%v", c.Status, c.Priority)
		}
	}
	if err := live.Validate(); err != nil {
		t.Fatalf("union produced an invalid manifest: %v", err)
	}

	// Idempotent: a second pass adds nothing.
	if s, c, err := live.UnionResearchIntel(reference); err != nil || s != 0 || c != 0 {
		t.Fatalf("second union not idempotent: sources=%d cues=%d err=%v", s, c, err)
	}

	ledger := &ResearchIntelRefreshLedger{Version: "1", Entries: []ResearchIntelRefreshRow{{SourceID: "apple-cve-matrix", URL: "https://support.apple.com/en-us/100100"}}}
	referenceLedger := &ResearchIntelRefreshLedger{Version: "1", Entries: []ResearchIntelRefreshRow{
		{SourceID: "apple-cve-matrix", URL: "https://support.apple.com/en-us/100100"},
		{SourceID: "curated-source", URL: "https://example.test/research"},
	}}
	if added, err := ledger.UnionResearchIntelLedger(referenceLedger); err != nil || added != 1 {
		t.Fatalf("ledger union added=%d err=%v, want 1/nil", added, err)
	}
	if len(ledger.Entries) != 2 {
		t.Fatalf("ledger rows=%d, want 2", len(ledger.Entries))
	}
}

// The specific shape that hid the 2026-10-27 loss: a manifest can lose its ENTIRE curated set and
// still Validate(), because Validate only checks ids/dups/urls/source_refs.
func TestValidateAcceptsCuratedFreeManifestSoALossNeedsAnExternalComparand(t *testing.T) {
	only := &ResearchIntelManifest{
		Version: "1",
		Sources: []ResearchIntelSource{{ID: "apple-cve-matrix", URL: "https://support.apple.com/en-us/100100"}},
		Cues:    []ResearchIntelCue{{ID: "apple-cve-x", Title: "x", Component: "Kernel", ArtifactRequirement: "runtime artifact", SourceIDs: []string{"apple-cve-matrix"}}},
	}
	if err := only.Validate(); err != nil {
		t.Fatalf("curated-free manifest must validate (this is why the loss was silent): %v", err)
	}
}
