package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The defect: RecordCoverageScoped returned a bare false for an out-of-enum class and every caller
// discarded it, so `observe` printed a reward, exited 0, and wrote no cell. These tests pin the
// TYPED refusal so the drop can never go silent again.

func TestRecordCoverageScopedReasonNamesTheRejection(t *testing.T) {
	withTempDataRoot(t)
	cases := []struct {
		name   string
		class  string
		method string
		loc    string
		build  string
		want   CoverageReject
	}{
		{"out-of-enum class", "not-a-real-class", "static-audit", "com.apple.filesystems.nfs:_nfs_nget", "26A5416b", CoverageRejectInvalidClass},
		{"out-of-enum method", "kernel-memory-corruption", "vibes-audit", "com.apple.filesystems.nfs:_nfs_nget", "26A5416b", CoverageRejectInvalidMethod},
		{"missing build", "kernel-memory-corruption", "static-audit", "com.apple.filesystems.nfs:_nfs_nget", "", CoverageRejectIncompleteKey},
		{"missing location", "kernel-memory-corruption", "static-audit", "", "26A5416b", CoverageRejectIncompleteKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrote, reject := RecordCoverageScopedReason(tc.class, tc.method, tc.loc, tc.build, "", "parsed", false, "", "", 100)
			if wrote {
				t.Fatalf("%s: expected no write", tc.name)
			}
			if reject != tc.want {
				t.Fatalf("%s: reject=%q want %q", tc.name, reject, tc.want)
			}
		})
	}
}

// Opposite edge: a VALID triple must still write and must report CoverageRejectNone. A refusal enum
// that fires on good input would wedge every healthy observe call behind exit 3.
func TestRecordCoverageScopedReasonAcceptsValidTriple(t *testing.T) {
	withTempDataRoot(t)
	wrote, reject := RecordCoverageScopedReason("kernel-memory-corruption", "static-audit", "com.apple.filesystems.nfs:_nfs_nget", "26A5416b", "", "parsed", false, "", "", 100)
	if !wrote || reject != CoverageRejectNone {
		t.Fatalf("valid triple: wrote=%v reject=%q want true/none", wrote, reject)
	}
	if got := len(loadCoverage()); got != 1 {
		t.Fatalf("valid triple wrote %d cells, want 1", got)
	}
}

// The measured instance: `-class lifetime-uaf` produced an outcome row and zero cells. Observe must
// now hand the refusal back through ObserveWithDiagnostics AND, with the class family present, the
// cell must actually land.
func TestRecordCoverageScopedReasonAcceptsDynamicParserTriple(t *testing.T) {
	withTempDataRoot(t)
	wrote, reject := RecordCoverageScopedReason(GenericParserCoverageClass, DynamicParserTriageMethod, "NovelConsumer:ArbitraryNewParser", "26A5416b", "reality-handoff:arbitrary-new-parser:foo3d", "parsed", false, "", "", 100)
	if !wrote || reject != CoverageRejectNone {
		t.Fatalf("dynamic parser triple: wrote=%v reject=%q want true/none", wrote, reject)
	}
	cells := loadCoverage()
	if got := len(cells); got != 1 {
		t.Fatalf("dynamic parser triple wrote %d cells, want 1", got)
	}
	for _, c := range cells {
		if c.Class != GenericParserCoverageClass || c.Method != DynamicParserTriageMethod {
			t.Fatalf("dynamic parser cell = class %q method %q", c.Class, c.Method)
		}
	}
}

func TestRecordCoverageScopedReasonAcceptsRenderMaterializationTriple(t *testing.T) {
	withTempDataRoot(t)
	wrote, reject := RecordCoverageScopedReason(RenderMaterializationCoverageClass, RenderMaterializationMethod, "CoreGraphics:aa_render", "26A5416b", "coregraphics-path-rasterizer:pdf", "parsed", false, "", "", 100)
	if !wrote || reject != CoverageRejectNone {
		t.Fatalf("render materialization triple: wrote=%v reject=%q want true/none", wrote, reject)
	}
	cells := loadCoverage()
	if got := len(cells); got != 1 {
		t.Fatalf("render materialization triple wrote %d cells, want 1", got)
	}
	for _, c := range cells {
		if c.Class != RenderMaterializationCoverageClass || c.Method != RenderMaterializationMethod {
			t.Fatalf("render materialization cell = class %q method %q", c.Class, c.Method)
		}
	}
}

func TestObserveWithDiagnosticsSurfacesCoverageRejection(t *testing.T) {
	withTempDataRoot(t)
	_, diag := ObserveWithDiagnostics(AttemptResult{
		Lead: "enum-drop-red", Surface: "filesystem-kext", Strategy: "apple-cve-variant", Outcome: "parsed",
		Class: "definitely-not-a-class", Method: "static-audit",
		Location: "com.apple.filesystems.nfs:_nfs_lookitup", Build: "26A5416b",
	})
	if !diag.CoverageAttempted {
		t.Fatal("coverage write was never attempted; the diagnostic cannot report a drop")
	}
	if diag.CoverageReject != CoverageRejectInvalidClass {
		t.Fatalf("reject=%q want %q", diag.CoverageReject, CoverageRejectInvalidClass)
	}
}

func TestObserveWithDiagnosticsAcceptsLifetimeUAFClass(t *testing.T) {
	withTempDataRoot(t)
	_, diag := ObserveWithDiagnostics(AttemptResult{
		Lead: "enum-drop-green", Surface: "filesystem-kext", Strategy: "apple-cve-variant", Outcome: "parsed",
		Class: "lifetime-uaf", Method: "static-audit",
		Location: "com.apple.filesystems.nfs:_nfs_vnop_reclaim", Build: "26A5416b",
	})
	if diag.CoverageReject != CoverageRejectNone {
		t.Fatalf("lifetime-uaf rejected: %q", diag.CoverageReject)
	}
	found := false
	for _, c := range loadCoverage() {
		if c.Class == "lifetime-uaf" {
			found = true
		}
	}
	if !found {
		t.Fatal("no lifetime-uaf cell in the coverage matrix")
	}
}

func TestObserveWithDiagnosticsAcceptsAuthAndMIEBypassClasses(t *testing.T) {
	cases := []struct {
		name     string
		result   AttemptResult
		wantCell string
	}{
		{
			name: "auth-bypass",
			result: AttemptResult{
				Lead: "auth-bypass-green", Surface: "screensharingd", Strategy: "focus-rotation", Outcome: "parsed",
				Class: "auth-bypass", Method: "auth-state-machine",
				Location: "screensharingd:RFB", Build: "26A434",
			},
			wantCell: "auth-bypass",
		},
		{
			name: "mie-bypass",
			result: AttemptResult{
				Lead: "mie-bypass-green", Surface: "kernel-mitigation", Strategy: "focus-rotation", Outcome: "parsed",
				Class: "mie-bypass", Method: "exploit-escalation",
				Location: "xnu:MIE", Build: "26A434",
			},
			wantCell: "mie-bypass",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withTempDataRoot(t)
			_, diag := ObserveWithDiagnostics(tc.result)
			if diag.CoverageReject != CoverageRejectNone {
				t.Fatalf("%s rejected: %q", tc.name, diag.CoverageReject)
			}
			found := false
			for _, c := range loadCoverage() {
				if c.Class == tc.wantCell {
					found = true
				}
			}
			if !found {
				t.Fatalf("no %s cell in the coverage matrix", tc.wantCell)
			}
		})
	}
}

// Additivity proof: appending lifetime-uaf must not steal a single input an earlier matcher already
// owned. Every existing class name still classifies to itself, and the two overlap cases named in
// the source request keep their prior answers.
func TestLifetimeUAFClassIsAdditive(t *testing.T) {
	for _, name := range CoverageClassNames() {
		if got := classify(name); got != name {
			t.Errorf("classify(%q)=%q — appending lifetime-uaf reclassified an existing class", name, got)
		}
	}
	stable := map[string]string{
		"xnu uaf kernel":             "kernel-memory-corruption",
		"sandbox escape after free":  "sandbox-escape",
		"image codec use-after-free": "memory-safety-codec",
		"tcc uaf":                    "tcc/sandbox-data",
	}
	for in, want := range stable {
		if got := classify(in); got != want {
			t.Errorf("classify(%q)=%q want %q — additivity violated", in, got, want)
		}
	}
	// And the previously homeless inputs now have a class instead of "other".
	for _, in := range []string{"lifetime-uaf filesystem-kext apple-cve-variant", "use-after-free", "cross-thread-nonatomic-refcount", "_nfs_vnop_reclaim"} {
		if got := classify(in); got != "lifetime-uaf" {
			t.Errorf("classify(%q)=%q want lifetime-uaf", in, got)
		}
	}
}

func TestRenderMaterializationClassIsAdditive(t *testing.T) {
	for _, name := range CoverageClassNames() {
		if got := classify(name); got != name {
			t.Errorf("classify(%q)=%q — adding render-materialization reclassified an existing class", name, got)
		}
	}
	stable := map[string]string{
		"image codec use-after-free":  "memory-safety-codec",
		"pdf parser integer-overflow": "integer-overflow",
		"quicklook sandbox tcc":       "tcc/sandbox-data",
	}
	for in, want := range stable {
		if got := classify(in); got != want {
			t.Errorf("classify(%q)=%q want %q — additivity violated", in, got, want)
		}
	}
	for _, in := range []string{
		"CoreGraphics path raster materialization aa_render",
		"CGContextDrawPDFPage destination geometry",
		"font glyph render materialization",
		"QuickLook thumbnail renderer materialization",
	} {
		if got := classify(in); got != RenderMaterializationCoverageClass {
			t.Errorf("classify(%q)=%q want %s", in, got, RenderMaterializationCoverageClass)
		}
	}
}

func TestCoverageClassNamesMatchesWinClasses(t *testing.T) {
	names := CoverageClassNames()
	if len(names) != len(winClasses) {
		t.Fatalf("CoverageClassNames=%d winClasses=%d — vocabulary view drifted", len(names), len(winClasses))
	}
	for i, n := range names {
		if n != winClasses[i].name {
			t.Fatalf("index %d: %q vs %q", i, n, winClasses[i].name)
		}
		if !validCoverageClass(n) {
			t.Fatalf("%q is advertised but rejected by validCoverageClass", n)
		}
	}
}

// Guard the whole class of defect, not the one symptom: no caller of the coverage writer inside the
// learning package may discard the refusal again.
func TestNoLearningCallerDiscardsCoverageRefusal(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(".", "learning.go"))
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(b), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "RecordCoverageScoped(") || strings.HasPrefix(trimmed, "RecordCoverage(") {
			t.Errorf("learning.go:%d discards the coverage write result: %s", i+1, trimmed)
		}
	}
}

func withTempDataRoot(t *testing.T) {
	t.Helper()
	SetDataRoot(t.TempDir())
}

func writeSubmittedSurfacesForTest(t *testing.T, dir string, entries ...StandingProtectionEntry) {
	t.Helper()
	ledger := StandingProtectionLedger{Version: 1, Kind: "submitted-surfaces", Entries: entries}
	raw, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "submitted_surfaces.json"), append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestSubmittedTicketComponentWallRequiresOwnImageCoverage pins the structural
// coverage gate for change 2 of the NetworkExtension source request: a component
// with a submitted Apple ticket may not be marked walled/dead/covered from a
// sibling daemon image alone; it needs (i) >=1 coverage cell on the CVE-advisory's
// own target image and (ii) a complete wall record (b)/(d).
func TestSubmittedTicketComponentWallRequiresOwnImageCoverage(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSubmittedSurfacesForTest(t, dir, StandingProtectionEntry{
		Token:         "nehelper-cachemanager-cmd1",
		Component:     "nehelper",
		AdvisoryImage: "NetworkExtension.framework",
		Ticket:        "OE-TEST-84585",
	})
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	wallNote := "hard_wall:primitive=setPermissionsIfNecessary; flag=local-network-consent; failed=conversion-to-controlled-write; alternate=race-permission-state; root_cause=mutable cross-principal permission state under manager lock"
	completeWallNote := wallNote + "; bug classes NOT attempted: command-buffer lifecycle, state-machine confusion, info-leak oracle; why no other class can live here: the manager lock serializes all mutators and the only attacker-controlled primitive is the permission-state race"

	// 0 cells on the advisory image -> wall on the sibling daemon must be rejected.
	wrote, reject := RecordCoverageScopedReason("tcc/sandbox-data", "runtime-trace", "nehelper:CacheManager", "26A5425a", "", "parsed", true, "", wallNote, 100)
	if wrote || reject != CoverageRejectSubmittedTicketOwnImage {
		t.Fatalf("own-image missing: wrote=%v reject=%q, want false/%q", wrote, reject, CoverageRejectSubmittedTicketOwnImage)
	}

	// Seed one coverage cell on the advisory's OWN target image (non-walled exploration).
	wrote, reject = RecordCoverageScopedReason("tcc/sandbox-data", "static-audit", "NetworkExtension.framework:showLocalNetworkAlert", "26A5425a", "", "parsed", false, "", "", 100)
	if !wrote || reject != CoverageRejectNone {
		t.Fatalf("seed own-image cell: wrote=%v reject=%q, want true/none", wrote, reject)
	}

	// Missing wall-record (b) classes-not-attempted.
	wrote, reject = RecordCoverageScopedReason("tcc/sandbox-data", "runtime-trace", "nehelper:CacheManager", "26A5425a", "", "parsed", true, "", wallNote, 101)
	if wrote || reject != CoverageRejectSubmittedTicketWallRecordB {
		t.Fatalf("wall-record (b) missing: wrote=%v reject=%q, want false/%q", wrote, reject, CoverageRejectSubmittedTicketWallRecordB)
	}

	// Partial (b) only.
	noteBOnly := wallNote + "; bug classes NOT attempted: command-buffer lifecycle"
	wrote, reject = RecordCoverageScopedReason("tcc/sandbox-data", "runtime-trace", "nehelper:CacheManager", "26A5425a", "", "parsed", true, "", noteBOnly, 102)
	if wrote || reject != CoverageRejectSubmittedTicketWallRecordD {
		t.Fatalf("wall-record (d) missing: wrote=%v reject=%q, want false/%q", wrote, reject, CoverageRejectSubmittedTicketWallRecordD)
	}

	// Both conditions satisfied -> wall accepted.
	wrote, reject = RecordCoverageScopedReason("tcc/sandbox-data", "runtime-trace", "nehelper:CacheManager", "26A5425a", "", "parsed", true, "", completeWallNote, 103)
	if !wrote || reject != CoverageRejectNone {
		t.Fatalf("complete wall record: wrote=%v reject=%q, want true/none", wrote, reject)
	}

	cells := CoverageCells("", "", "nehelper:CacheManager", "")
	if len(cells) != 1 || !cells[0].Walled {
		t.Fatalf("expected one walled nehelper cell, got %+v", cells)
	}
}

// TestSubmittedTicketWallGateIgnoredOnAdvisoryImageItself proves the gate does
// not block a wall recorded directly on the CVE-advisory's own target image.
func TestSubmittedTicketWallGateIgnoredOnAdvisoryImageItself(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSubmittedSurfacesForTest(t, dir, StandingProtectionEntry{
		Token:         "networkextension-local-network",
		Component:     "NetworkExtension.framework",
		AdvisoryImage: "NetworkExtension.framework",
		Ticket:        "OE-TEST-84585",
	})
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	wrote, reject := RecordCoverageScopedReason("tcc/sandbox-data", "static-audit", "NetworkExtension.framework:showLocalNetworkAlert", "26A5425a", "", "parsed", true, "", "no wall record needed on own image", 100)
	if !wrote || reject != CoverageRejectNone {
		t.Fatalf("wall on advisory image itself should not be gated: wrote=%v reject=%q", wrote, reject)
	}
}

// TestSubmittedTicketWallGateIgnoredWithoutAdvisoryImage proves the gate is
// inert when the submitted-surface entry does not name an advisory_image, so
// legacy entries without the new field keep their old behavior.
func TestSubmittedTicketWallGateIgnoredWithoutAdvisoryImage(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSubmittedSurfacesForTest(t, dir, StandingProtectionEntry{
		Token:     "legacy-nehelper-entry",
		Component: "nehelper",
	})
	SetDataRoot(learnDir)
	defer SetDataRoot("data/learning")

	wrote, reject := RecordCoverageScopedReason("tcc/sandbox-data", "runtime-trace", "nehelper:CacheManager", "26A5425a", "", "parsed", true, "", "no wall record", 100)
	if !wrote || reject != CoverageRejectNone {
		t.Fatalf("legacy entry without advisory_image should not trigger gate: wrote=%v reject=%q", wrote, reject)
	}
}
