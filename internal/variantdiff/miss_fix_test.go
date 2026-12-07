package variantdiff

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func setupMissFixTestRoot(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	learningRoot := filepath.Join(root, "data", "learning")
	leadRoot := filepath.Join(root, "work", "leads")
	t.Setenv("APPLEWORM_ROOT", root)
	t.Setenv("APPLEWORM_LEAD_WORK_ROOT", leadRoot)
	learning.SetDataRoot(learningRoot)
	learning.SetLeadWorkRoot(leadRoot)
	t.Cleanup(func() {
		learning.SetDataRoot("data/learning")
		learning.SetLeadWorkRoot("work/leads")
	})
	return root
}

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		s, glob string
		want    bool
	}{
		{"hello", "*", true},
		{"hello", "h?llo", true},
		{"hello", "h*o", true},
		{"hello", "world", false},
		{"bounds-branch:cmp w8,#4:b.hs", "bounds-branch:*", true},
		{"bounds-branch:cmp w8,#4:b.hs", "*b.hs", true},
		{"", "", true},
		{"", "*", false},
	}
	for _, c := range cases {
		if got := globMatch(c.s, c.glob); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", c.s, c.glob, got, c.want)
		}
	}
}

func TestApplyMissRetrospectiveFix_MissingSurface(t *testing.T) {
	setupMissFixTestRoot(t)

	lead := LeadRef{ID: "test-lead-surface", TargetBinary: "/System/Library/Frameworks/Foo.framework/Foo"}
	cmd, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    lead,
		Class:   MissClassMissingSurface,
		Details: "Foo framework was not in default target images",
		AddedBy: "test",
	})
	if err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix: %v", err)
	}
	if !strings.Contains(cmd, "variant-miss-fix") {
		t.Errorf("memory-write command missing variant-miss-fix: %s", cmd)
	}

	wl, err := loadSurfaceWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadSurfaceWatchlist: %v", err)
	}
	if !hasMissFixValue(wl.Images, lead.TargetBinary) {
		t.Errorf("missing-surface did not add image %q", lead.TargetBinary)
	}
	if !hasMissFixValue(wl.Keywords, "foo") {
		t.Errorf("missing-surface did not add keyword 'foo'")
	}
}

func TestApplyMissRetrospectiveFix_MissingSymbol(t *testing.T) {
	setupMissFixTestRoot(t)

	lead := LeadRef{ID: "test-lead-symbol", TargetBinary: "/usr/lib/libfoo.dylib", TargetFunction: "__foo_parse"}
	_, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    lead,
		Class:   MissClassMissingSymbol,
		Details: "__foo_parse was never audited",
		AddedBy: "test",
	})
	if err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix: %v", err)
	}

	wl, err := loadSurfaceWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadSurfaceWatchlist: %v", err)
	}
	if !hasMissFixValue(wl.Symbols, "__foo_parse") {
		t.Errorf("missing-symbol did not add symbol %q", "__foo_parse")
	}
}

func TestApplyMissRetrospectiveFix_MissingGuardPattern(t *testing.T) {
	setupMissFixTestRoot(t)

	lead := LeadRef{ID: "test-lead-guard", TargetBinary: "/usr/lib/libfoo.dylib", TargetFunction: "__foo_decode"}
	_, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    lead,
		Class:   MissClassMissingGuardPattern,
		Details: "did not detect signed-length check",
		Pattern: "bounds-branch:cmp w8,#*:b.lt",
		AddedBy: "test",
	})
	if err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix: %v", err)
	}

	wl, err := loadGuardPatternWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadGuardPatternWatchlist: %v", err)
	}
	if len(wl.Patterns) != 1 {
		t.Fatalf("expected 1 guard pattern, got %d", len(wl.Patterns))
	}
	if wl.Patterns[0].Pattern != "bounds-branch:cmp w8,#*:b.lt" {
		t.Errorf("unexpected pattern %q", wl.Patterns[0].Pattern)
	}
}

func TestApplyMissRetrospectiveFix_BenignCodegenFalseNegative(t *testing.T) {
	setupMissFixTestRoot(t)

	lead := LeadRef{ID: "test-lead-bcfn", TargetBinary: "/usr/lib/libfoo.dylib", TargetFunction: "__foo_dispatch"}
	_, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    lead,
		Class:   MissClassBenignCodegenFalseNegative,
		Details: "jump-table range check was actually a real guard",
		Pattern: "cmp w8, #3; b.hi",
		AddedBy: "test",
	})
	if err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix: %v", err)
	}

	wl, err := loadClassifierCorrectionWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadClassifierCorrectionWatchlist: %v", err)
	}
	if len(wl.Corrections) != 1 {
		t.Fatalf("expected 1 correction, got %d", len(wl.Corrections))
	}
	if wl.Corrections[0].Symbol != "__foo_dispatch" {
		t.Errorf("unexpected correction symbol %q", wl.Corrections[0].Symbol)
	}
}

func TestApplyMissRetrospectiveFix_BenignCodegenFalseNegativeIsIdempotent(t *testing.T) {
	setupMissFixTestRoot(t)

	lead := LeadRef{ID: "test-lead-bcfn-repeat", TargetFunction: "__foo_dispatch"}
	for _, tc := range []struct{ details, pattern string }{
		{"first audit", "size-exact"},
		{"fresh audit with revised prose", "size-exact"},
		{"same corrected symbol with hint drift", "bounds-branch"},
	} {
		_, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
			Lead: lead, Class: MissClassBenignCodegenFalseNegative,
			Details: tc.details, Pattern: tc.pattern, AddedBy: "test",
		})
		if err != nil {
			t.Fatalf("ApplyMissRetrospectiveFix: %v", err)
		}
	}

	wl, err := loadClassifierCorrectionWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadClassifierCorrectionWatchlist: %v", err)
	}
	if len(wl.Corrections) != 1 {
		t.Fatalf("expected corrected symbol to remain one correction despite prose/hint drift, got %d", len(wl.Corrections))
	}

	_, err = ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:  LeadRef{ID: "test-lead-bcfn-neighbor", TargetFunction: "__bar_dispatch"},
		Class: MissClassBenignCodegenFalseNegative, Details: "independent neighboring symbol",
		Pattern: "size-exact", AddedBy: "test",
	})
	if err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix neighboring symbol: %v", err)
	}
	wl, err = loadClassifierCorrectionWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadClassifierCorrectionWatchlist after neighboring symbol: %v", err)
	}
	if len(wl.Corrections) != 2 {
		t.Fatalf("expected independent neighboring symbol to remain actionable, got %d corrections", len(wl.Corrections))
	}
}

func TestApplyMissRetrospectiveFix_SemanticFalsePositiveIsExactAndIdempotent(t *testing.T) {
	setupMissFixTestRoot(t)

	lead := LeadRef{ID: "ipswxd-semantic-fp", TargetFunction: "__foo_setProperty"}
	for _, details := range []string{
		"exact disassembly proves the apparent size check is a constant property width",
		"fresh caller audit confirms no attacker-controlled length relation",
	} {
		_, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
			Lead: lead, Class: MissClassSemanticFalsePositive,
			Details: details, Pattern: "constant-width-type-lifetime", AddedBy: "test",
		})
		if err != nil {
			t.Fatalf("ApplyMissRetrospectiveFix: %v", err)
		}
	}

	wl, err := loadSemanticFalsePositiveWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadSemanticFalsePositiveWatchlist: %v", err)
	}
	if len(wl.Patterns) != 1 {
		t.Fatalf("expected repeated exact lead to remain one semantic correction, got %d", len(wl.Patterns))
	}
	if wl.Patterns[0].LeadID != lead.ID || wl.Patterns[0].Symbol != lead.TargetFunction {
		t.Fatalf("semantic correction lost exact identity: %+v", wl.Patterns[0])
	}

	_, err = ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:  LeadRef{ID: "ipswxd-semantic-neighbor", TargetFunction: "__foo_setPropertySibling"},
		Class: MissClassSemanticFalsePositive, Details: "independent exact hypothesis",
		Pattern: "constant-width-type-lifetime", AddedBy: "test",
	})
	if err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix neighboring lead: %v", err)
	}
	wl, err = loadSemanticFalsePositiveWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadSemanticFalsePositiveWatchlist after neighbor: %v", err)
	}
	if len(wl.Patterns) != 2 {
		t.Fatalf("neighboring exact lead must remain independent, got %d entries", len(wl.Patterns))
	}
}

func TestApplyMissRetrospectiveFix_NewAttackClassRecordsFeedback(t *testing.T) {
	setupMissFixTestRoot(t)

	lead := LeadRef{ID: "test-lead-attack", TargetBinary: "/usr/lib/libfoo.dylib", TargetFunction: "__foo_newclass"}
	_, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    lead,
		Class:   MissClassNewAttackClass,
		Details: "new IOGPU command-buffer race class",
		AddedBy: "test",
	})
	if err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix: %v", err)
	}

	wl, err := loadCapabilityGapWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadCapabilityGapWatchlist: %v", err)
	}
	if len(wl.Gaps) != 1 {
		t.Fatalf("expected 1 gap, got %d", len(wl.Gaps))
	}
	if wl.Gaps[0].Class != string(MissClassNewAttackClass) {
		t.Errorf("unexpected gap class %q", wl.Gaps[0].Class)
	}

	records := learning.FeedbackRecords(0)
	if len(records) != 2 {
		t.Fatalf("expected 2 feedback records (action+observation), got %d", len(records))
	}
	if records[0].Kind != "action" {
		t.Errorf("first feedback record kind = %q, want action", records[0].Kind)
	}
	if records[1].Kind != "observation" {
		t.Errorf("second feedback record kind = %q, want observation", records[1].Kind)
	}
}

func TestMergeSurfaceWatchlistIntoInput(t *testing.T) {
	setupMissFixTestRoot(t)

	_, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    LeadRef{ID: "merge-test", TargetBinary: "/System/Library/PrivateFrameworks/Missed.framework/Missed"},
		Class:   MissClassMissingSurface,
		Details: "add missed framework",
		AddedBy: "test",
	})
	if err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix: %v", err)
	}

	input := Input{MaxLeads: 10}
	input = applyIPSWLeadDefaults(input)
	found := false
	for _, img := range input.TargetImages {
		if strings.EqualFold(img, "/System/Library/PrivateFrameworks/Missed.framework/Missed") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("MergeSurfaceWatchlistIntoInput did not add watched image")
	}
	if !hasStringCI(input.SecurityKeywords, "missed") {
		t.Errorf("MergeSurfaceWatchlistIntoInput did not add keyword 'missed'")
	}
}

func TestMergeSurfaceWatchlistReadsSourceIntelNewBinaries(t *testing.T) {
	root := setupMissFixTestRoot(t)
	intelDir := filepath.Join(root, "data", "intel")
	if err := os.MkdirAll(intelDir, 0o750); err != nil {
		t.Fatal(err)
	}
	watchlist := `{
  "new_binaries": [
    {
      "value": "/usr/local/bin/container-apiserver",
      "surface": "apple-container",
      "why": "unit test surface",
      "frameworks": ["Virtualization.framework", "vmnet.framework"],
      "boundaries": ["xpc", "launchd", "vmnet"],
      "launchd_labels": ["container-apiserver"],
      "unified_log_subsystems": ["com.apple.container"],
      "tags": ["containerization"],
      "added_by": "test",
      "added_unix": 1786647600
    }
  ],
  "keywords": [
    {"value": "containerization", "why": "unit", "added_by": "test", "added_unix": 1786647600}
  ]
}`
	if err := os.WriteFile(filepath.Join(intelDir, "variantdiff_surface_watchlist.json"), []byte(watchlist), 0o644); err != nil {
		t.Fatal(err)
	}

	input := Input{MaxLeads: 10}
	input = applyIPSWLeadDefaults(input)
	if !hasStringCI(input.TargetImages, "/usr/local/bin/container-apiserver") {
		t.Fatalf("source-intel new_binaries entry was not merged into target images: %#v", input.TargetImages)
	}
	if !hasStringCI(input.SecurityKeywords, "containerization") {
		t.Fatalf("source-intel keyword was not merged: %#v", input.SecurityKeywords)
	}
	entry, ok := SurfaceBinaryWatchlistMatch("/usr/local/bin/container-apiserver")
	if !ok {
		t.Fatal("expected exact surface-binary watchlist match")
	}
	if entry.Surface != "apple-container" || strings.Join(entry.Frameworks, ",") != "Virtualization.framework,vmnet.framework" {
		t.Fatalf("watchlist metadata not parsed: %+v", entry)
	}
	if _, ok := SurfaceBinaryWatchlistMatch("/usr/local/bin/container-apiserver-helper"); ok {
		t.Fatal("surface binary matching must be exact, not substring based")
	}
}

func TestMergeSurfaceWatchlistRespectsExplicitImageScope(t *testing.T) {
	setupMissFixTestRoot(t)

	_, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    LeadRef{ID: "scope-test", TargetBinary: "/System/Library/PrivateFrameworks/Missed.framework/Missed"},
		Class:   MissClassMissingSurface,
		Details: "add missed framework",
		AddedBy: "test",
	})
	if err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix: %v", err)
	}

	// Operator scoped the diff to a single image. The watchlist must NOT add
	// other surfaces, but keywords are still global and may merge.
	input := Input{MaxLeads: 10, TargetImages: []string{"/usr/libexec/gamed"}}
	input = applyIPSWLeadDefaults(input)
	for _, img := range input.TargetImages {
		if strings.EqualFold(img, "/System/Library/PrivateFrameworks/Missed.framework/Missed") {
			t.Errorf("watchlist image %q appended to an explicit -images scope", img)
		}
	}
	if len(input.TargetImages) != 1 {
		t.Errorf("expected exactly 1 target image, got %d: %v", len(input.TargetImages), input.TargetImages)
	}
}

func TestBenignCodegenWatchlistMatch(t *testing.T) {
	setupMissFixTestRoot(t)

	wl, _ := loadBenignCodegenWatchlist(missFixDataRoot())
	wl.Patterns = append(wl.Patterns, BenignCodegenEntry{
		Name:       "test-pattern",
		SymbolGlob: "*foo_dispatch*",
		DisasmGlob: "*cmp w8, #3*b.hi*",
		Why:        "test",
		AddedBy:    "test",
	})
	if err := saveBenignCodegenWatchlist(missFixDataRoot(), wl); err != nil {
		t.Fatalf("saveBenignCodegenWatchlist: %v", err)
	}

	if !BenignCodegenWatchlistMatch("__foo_dispatch", "cmp w8, #3 ; b.hi exit") {
		t.Errorf("BenignCodegenWatchlistMatch should match symbol+disasm")
	}
	if BenignCodegenWatchlistMatch("__bar", "cmp w8, #3 ; b.hi exit") {
		t.Errorf("BenignCodegenWatchlistMatch should not match wrong symbol")
	}
}

func TestLoadJSONMissingFileIsEmpty(t *testing.T) {
	setupMissFixTestRoot(t)

	wl, err := loadSurfaceWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadSurfaceWatchlist on missing file: %v", err)
	}
	if wl == nil {
		t.Fatal("loadSurfaceWatchlist returned nil")
	}
	if len(wl.Images) != 0 || len(wl.Symbols) != 0 || len(wl.Keywords) != 0 {
		t.Errorf("expected empty watchlist, got %+v", wl)
	}
}

func TestGuardPatternWatchlistMatch(t *testing.T) {
	setupMissFixTestRoot(t)

	wl, _ := loadGuardPatternWatchlist(missFixDataRoot())
	wl.Patterns = append(wl.Patterns, GuardPatternEntry{
		Pattern:       "signed-bounds",
		SignatureGlob: "bounds-branch:*:b.lt",
		Why:           "test",
		AddedBy:       "test",
	})
	if err := saveGuardPatternWatchlist(missFixDataRoot(), wl); err != nil {
		t.Fatalf("saveGuardPatternWatchlist: %v", err)
	}

	entry, ok := GuardPatternWatchlistMatch("bounds-branch:cmp w8,#4:b.lt")
	if !ok {
		t.Errorf("GuardPatternWatchlistMatch should match")
	}
	if entry.Pattern != "signed-bounds" {
		t.Errorf("unexpected pattern %q", entry.Pattern)
	}
}

func hasStringCI(haystack []string, needle string) bool {
	for _, s := range haystack {
		if strings.EqualFold(s, needle) {
			return true
		}
	}
	return false
}

// The semantic-false-positive ledger was write-only for its whole life: every
// disproof was persisted and no diff path read it back, so a killed leaf
// re-entered the queue at full rank under a fresh lead id. These cases pin both
// directions: the exact disproved symbol matches even under a different lead
// key, and a neighbouring symbol on the same image never does.
func TestSemanticFalsePositiveWatchlistMatch(t *testing.T) {
	setupMissFixTestRoot(t)

	wl, _ := loadSemanticFalsePositiveWatchlist(missFixDataRoot())
	wl.Patterns = append(wl.Patterns, SemanticFalsePositiveEntry{
		LeadID:   "ipswxd-27de86554c3c0089",
		Symbol:   "__ZN3IPC10Connection21processIncomingMessageEOSt10unique_ptrINS_7DecoderESt14default_deleteIS2_EE",
		Pattern:  "message-id-renumber",
		WhyWrong: "clamp pre-exists in N-1",
		AddedBy:  "test",
	})
	if err := saveSemanticFalsePositiveWatchlist(missFixDataRoot(), wl); err != nil {
		t.Fatalf("saveSemanticFalsePositiveWatchlist: %v", err)
	}

	if _, ok := SemanticFalsePositiveWatchlistMatch("ipswxd-27de86554c3c0089", ""); !ok {
		t.Errorf("exact lead id must match the recorded disproof")
	}
	// The re-fire case: a different lead-key namespace (apple-cve-*) for the same leaf.
	entry, ok := SemanticFalsePositiveWatchlistMatch("apple-cve-cve-2026-64757-safari-26-6-webkit",
		"__ZN3IPC10Connection21processIncomingMessageEOSt10unique_ptrINS_7DecoderESt14default_deleteIS2_EE")
	if !ok {
		t.Fatalf("exact disproved symbol must match under a fresh lead key")
	}
	if entry.WhyWrong != "clamp pre-exists in N-1" {
		t.Errorf("match must carry the prior disproof, got %q", entry.WhyWrong)
	}
	// Opposite edge: neighbouring symbol, and an unrelated lead, stay live.
	if _, ok := SemanticFalsePositiveWatchlistMatch("apple-cve-other", "__ZN3IPC10Connection15sendOutgoingMessageEv"); ok {
		t.Errorf("a neighbouring symbol must not inherit the disproof")
	}
	if _, ok := SemanticFalsePositiveWatchlistMatch("", ""); ok {
		t.Errorf("an empty query must not match")
	}
}

// TestApplyMissRetrospectiveFix_StampsCanonicalLeadRow is the regression for the
// memory-source-fix proposal / capability-opportunity
// memory-source-implementation:internal/variantdiff/miss_fix.go: the fix must
// update the REAL lead's dossier row, not only the watchlist + synthetic feedback
// lead. The readback oracle asserts the typed fact via structured fields.
func TestApplyMissRetrospectiveFix_StampsCanonicalLeadRow(t *testing.T) {
	setupMissFixTestRoot(t)

	lead := LeadRef{ID: "apple-cve-test-canonical-row", TargetBinary: "/usr/lib/libfoo.dylib", TargetFunction: "__foo_parse"}
	if _, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    lead,
		Class:   MissClassMissingSymbol,
		Details: "symbol never made the static-audit list",
		Symbol:  "__foo_parse",
		AddedBy: "test",
	}); err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix: %v", err)
	}

	info, err := learning.LeadWorkspaceForKey(lead.ID)
	if err != nil {
		t.Fatalf("LeadWorkspaceForKey: %v", err)
	}
	m, ok := learning.LeadDossierFor(info)
	if !ok {
		t.Fatalf("canonical lead row %q was not stamped (dossier absent)", lead.ID)
	}
	found := false
	for _, f := range m.Facts {
		if strings.Contains(f.Text, "variant-miss-retrospective class=missing-symbol") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("canonical lead row missing typed variant-miss-retrospective fact; facts=%+v", m.Facts)
	}
}

// TestApplyMissRetrospectiveFix_EmptyLeadDoesNotStamp is the opposite-edge test:
// an empty lead id must not fabricate a workspace, yet the watchlist fix must
// still succeed (the stamp is additive, never a new failure mode).
func TestApplyMissRetrospectiveFix_EmptyLeadDoesNotStamp(t *testing.T) {
	setupMissFixTestRoot(t)

	cmd, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    LeadRef{ID: ""},
		Class:   MissClassMissingSymbol,
		Details: "no lead key",
		Symbol:  "__bar_parse",
		AddedBy: "test",
	})
	if err != nil {
		t.Fatalf("ApplyMissRetrospectiveFix with empty lead: %v", err)
	}
	if !strings.Contains(cmd, "variant-miss-fix") {
		t.Errorf("watchlist fix still expected for empty lead, got %q", cmd)
	}
}

// TestApplyMissRetrospectiveFix_SupersedesPriorCapabilityGap pins the rule that a
// lead has exactly one authoritative class: filing semantic-false-positive must
// retract a prior coverage-gap/new-attack-class entry for the same lead, and
// re-classifying within the gap family must replace rather than duplicate.
func TestApplyMissRetrospectiveFix_SupersedesPriorCapabilityGap(t *testing.T) {
	setupMissFixTestRoot(t)

	lead := LeadRef{ID: "test-lead-supersede", TargetBinary: "/usr/lib/libfoo.dylib", TargetFunction: "__foo_parse"}

	if _, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    lead,
		Class:   MissClassCoverageGap,
		Details: "initially thought fuzz coverage missed this",
		AddedBy: "test",
	}); err != nil {
		t.Fatalf("coverage-gap: %v", err)
	}

	if _, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    lead,
		Class:   MissClassNewAttackClass,
		Details: "on second look this is a new attack class",
		AddedBy: "test",
	}); err != nil {
		t.Fatalf("new-attack-class re-classification: %v", err)
	}

	wl, err := loadCapabilityGapWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadCapabilityGapWatchlist: %v", err)
	}
	if len(wl.Gaps) != 1 {
		t.Fatalf("expected exactly one gap entry after re-classification, got %d", len(wl.Gaps))
	}
	if wl.Gaps[0].Class != string(MissClassNewAttackClass) {
		t.Errorf("expected surviving class new-attack-class, got %q", wl.Gaps[0].Class)
	}

	if _, err := ApplyMissRetrospectiveFix(MissRetrospectiveFixInput{
		Lead:    lead,
		Class:   MissClassSemanticFalsePositive,
		Details: "exact disassembly disproved the hypothesis",
		AddedBy: "test",
	}); err != nil {
		t.Fatalf("semantic-false-positive: %v", err)
	}

	wl, err = loadCapabilityGapWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadCapabilityGapWatchlist after SFP: %v", err)
	}
	if len(wl.Gaps) != 0 {
		t.Fatalf("capability-gap entry must be retracted when lead is filed as semantic-false-positive, got %d", len(wl.Gaps))
	}

	sfp, err := loadSemanticFalsePositiveWatchlist(missFixDataRoot())
	if err != nil {
		t.Fatalf("loadSemanticFalsePositiveWatchlist: %v", err)
	}
	if len(sfp.Patterns) != 1 || sfp.Patterns[0].LeadID != "test-lead-supersede" {
		t.Fatalf("expected one SFP entry for the lead, got %+v", sfp.Patterns)
	}
}
