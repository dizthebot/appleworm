package learning

import "testing"

func TestObserveAutoRecordsCoverage(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{Surface: "fuzz:jp2", Strategy: "dimprod", Outcome: "rejected"})

	cells := CoverageCells("", "", "", "")
	if len(cells) != 1 {
		t.Fatalf("observe should auto-record one coverage cell, got %d", len(cells))
	}
	c := cells[0]
	if c.Class != "integer-overflow" {
		t.Fatalf("class=%q want integer-overflow", c.Class)
	}
	if c.Method != "structure-preserving-fuzz" {
		t.Fatalf("method=%q want structure-preserving-fuzz", c.Method)
	}
	if c.Location == "" {
		t.Fatalf("location should be derived")
	}
}

func TestObserveInheritsExistingLeadMethodBeforeCoverageInference(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "static-audit-method-provenance"
	Observe(AttemptResult{
		Lead: lead, Surface: "AudioToolboxCore", Strategy: "variant-diff", Outcome: "hold",
		Class: "memory-safety-codec", Method: "static-audit", Location: "EVSRFDecodeData",
	})
	Observe(AttemptResult{
		Lead: lead, Surface: "AudioToolboxCore", Strategy: "changed-leaf-attribution", Outcome: "hold",
		Class: "memory-safety-codec", Location: "EVSRFDecodeData",
		Note: "parser dead-code gate remains uncleared",
	})

	for _, cell := range CoverageCells("", "", "", "") {
		if cell.Method == "structure-preserving-fuzz" {
			t.Fatalf("method-omitted observation fabricated fuzz coverage: %+v", cell)
		}
	}
	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatal(err)
	}
	dossier, ok := LeadDossierFor(info)
	if !ok {
		t.Fatal("lead dossier missing")
	}
	if dossier.Method != "static-audit" {
		t.Fatalf("dossier method=%q want inherited static-audit", dossier.Method)
	}
	for _, shaping := range dossier.ShapingTried {
		if shaping == "changed-leaf-attribution/structure-preserving-fuzz -> hold" {
			t.Fatalf("method-omitted observation fabricated fuzz shaping: %q", shaping)
		}
	}
}

func TestObserveExplicitMethodOverridesExistingLeadMethod(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "explicit-method-override"
	Observe(AttemptResult{
		Lead: lead, Surface: "ImageIO", Strategy: "static-audit", Outcome: "hold",
		Class: "memory-safety-codec", Method: "static-audit", Location: "Decoder::parse",
	})
	Observe(AttemptResult{
		Lead: lead, Surface: "ImageIO", Strategy: "bounded-field-mutation", Outcome: "parsed",
		Class: "memory-safety-codec", Method: "structure-preserving-fuzz", Location: "Decoder::parse",
	})

	info, err := LeadWorkspaceForKey(lead)
	if err != nil {
		t.Fatal(err)
	}
	dossier, ok := LeadDossierFor(info)
	if !ok {
		t.Fatal("lead dossier missing")
	}
	if dossier.Method != "structure-preserving-fuzz" {
		t.Fatalf("explicit method=%q want structure-preserving-fuzz", dossier.Method)
	}
	seen := false
	for _, cell := range CoverageCells("", "", "", "") {
		if cell.Method == "structure-preserving-fuzz" {
			seen = true
		}
	}
	if !seen {
		t.Fatal("explicit structure-preserving-fuzz coverage missing")
	}
}

func TestObserveNormalizesAppleCVECoverageClass(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{
		Lead:     "apple-cve-cve-2026-20694-macos-26-3-migrationkit",
		Surface:  "MigrationKit",
		Strategy: "apple-cve-variant",
		Outcome:  "parsed",
		Class:    "privacy_bypass",
		Method:   "static-audit",
		Location: "/System/Library/PrivateFrameworks/MigrationKit.framework/Versions/A/MigrationKit",
		Build:    "26A5388g",
	})

	cells := CoverageCells("", "", "", "")
	if len(cells) != 1 {
		t.Fatalf("raw Apple CVE class should still record one coverage cell, got %d", len(cells))
	}
	c := cells[0]
	if c.Class != "tcc/sandbox-data" {
		t.Fatalf("coverage class=%q want tcc/sandbox-data", c.Class)
	}
	if c.Method != "static-audit" || c.Location == "" || c.Build != "26A5388g" {
		t.Fatalf("coverage cell lost explicit dimensions: %+v", c)
	}
}

func TestObserveRecordsExplicitTargetBuildInsteadOfHostBuild(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPLEWORM_DATA_DIR", dir)

	Observe(AttemptResult{
		Surface:  "browser:WebContent",
		Strategy: "historical-victim-runtime",
		Outcome:  "parsed",
		Class:    "browser-sandbox-escape",
		Method:   "runtime-trace",
		Location: "JavaScriptCore:YarrGenerator::backtrack",
		Build:    "25F71",
	})

	cells := loadCoverage()
	cell, ok := cells[CoverageKey(
		"browser-sandbox-escape",
		"runtime-trace",
		"JavaScriptCore:YarrGenerator::backtrack",
		"25F71",
	)]
	if !ok {
		t.Fatalf("explicit target-build coverage cell missing: %+v", cells)
	}
	if cell.Build != "25F71" {
		t.Fatalf("coverage build=%q, want explicit target build 25F71", cell.Build)
	}
	for _, candidate := range cells {
		if candidate.Location == "JavaScriptCore:YarrGenerator::backtrack" && candidate.Build == CurrentBuild() && CurrentBuild() != "25F71" {
			t.Fatalf("historical target coverage was mislabeled as host build: %+v", candidate)
		}
	}
}

func TestCoverageClassInferenceIgnoresFreeformNote(t *testing.T) {
	r := ApplyCoverageDefaults(AttemptResult{
		Surface:  "known-wall",
		Strategy: "prerequisite-delta:25F84-sipon-base",
		Outcome:  "parsed",
		Note:     "HydraRenderingService alternate USD arcs remain duplicate; next direction is memory-safety-codec only",
		Method:   "runtime-trace",
		Location: "QuickLook/HydraRenderingService",
	})
	if r.Class != "" {
		t.Fatalf("class inferred from note=%q, want empty", r.Class)
	}

	r = ApplyCoverageDefaults(AttemptResult{
		Surface:  "QuickLook / HydraRenderingService FDA file read",
		Strategy: "privileged-consumer-conversion-lane",
		Outcome:  "parsed",
		Note:     "alternate USD memory-safety-codec work remains a separate future direction",
		Method:   "runtime-trace",
		Location: "QuickLook/HydraRenderingService",
	})
	if r.Class != "file-read/traversal" {
		t.Fatalf("class=%q want file-read/traversal", r.Class)
	}
}

func TestObservePreservesHighPayoutClassAndMethod(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{
		Surface:  "Safari / WebKit / JavaScriptCore / WebContent / GPU and broker services",
		Strategy: "bounty-ranked",
		Outcome:  "parsed",
		Class:    "browser-sandbox-escape",
		Method:   "exploit-escalation",
		Location: "Safari/WebContent/GPUProcess",
	})

	cells := CoverageCells("", "", "", "")
	if len(cells) != 1 {
		t.Fatalf("observe should record one high-payout coverage cell, got %d", len(cells))
	}
	c := cells[0]
	if c.Class != "browser-sandbox-escape" || c.Method != "exploit-escalation" {
		t.Fatalf("coverage cell = class %q method %q, want browser-sandbox-escape/exploit-escalation", c.Class, c.Method)
	}
	if c.Class == "tcc/sandbox-data" {
		t.Fatal("browser sandbox escape must not collapse into tcc/sandbox-data")
	}
}

func TestBlindFuzzDoesNotRecordCoverage(t *testing.T) {
	SetDataRoot(t.TempDir())
	Observe(AttemptResult{
		Surface:  "fuzz:jp2",
		Strategy: "blind-random-mutator",
		Outcome:  "rejected",
		Class:    "memory-safety-codec",
		Method:   "blind-fuzz",
		Location: "ImageIO:JP2",
	})
	if got := CoverageCellCount(); got != 0 {
		t.Fatalf("blind fuzz must not record coverage, got %d cells", got)
	}
}

func TestRebuildCoverageFromOutcomes(t *testing.T) {
	SetDataRoot(t.TempDir())
	RecordOutcome(AttemptResult{Surface: "sideeffect:tcc", Strategy: "contacts-probe", Outcome: "rejected"})
	RecordOutcome(AttemptResult{
		Surface:             "Siri / Spotlight lockstate observer",
		Strategy:            "observer-contract-repair",
		Outcome:             "hold",
		Class:               "tcc/sandbox-data",
		Method:              "runtime-trace",
		Location:            "Siri / Spotlight lockstate observer:observer-contract-repair",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	})
	RecordOutcome(AttemptResult{
		Surface:  "WebKit",
		Strategy: "variant-diff",
		Outcome:  "hold",
		Class:    "memory-safety-codec",
		Method:   "disasm-diff",
		Location: "WebKit:variant-diff",
		Note:     "failure_class=transient-infra failure_subtype=tart-vm TARGET_TRIGGER_SENT=0 PAYLOAD_SENT=0 GATE0_ARTIFACT=NONE",
	})
	if CoverageCellCount() != 0 {
		t.Fatalf("coverage should start empty when only raw outcomes exist")
	}

	if n := RebuildCoverageFromOutcomes(); n != 1 {
		t.Fatalf("rebuilt cells=%d want 1", n)
	}
	cells := CoverageCells("", "", "", "")
	if len(cells) != 1 || cells[0].Class != "tcc/sandbox-data" {
		t.Fatalf("bad rebuilt coverage: %+v", cells)
	}
}

// preTargetStatic is the exact shape the coverage-flat queue row asks a cycle to produce: an
// evidence-backed current-build static experiment that, by construction, never drives the Apple
// target. Everything except the method is held identical across the cases below so the ONLY
// variable under test is the typed CoverageMethodSpecs.RequiresTargetTrigger field.
func preTargetStatic(t *testing.T, method, evidence string) AttemptResult {
	t.Helper()
	return AttemptResult{
		Lead:                "coverage-recovery-disasm-diff-pretarget",
		Surface:             "variant-map:lifecycle-race",
		Strategy:            "variant-diff",
		Outcome:             "parsed",
		Class:               "race-toctou",
		Method:              method,
		Location:            "variant-map:lifecycle-race",
		Build:               "26A5421a",
		Evidence:            evidence,
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	}
}

func coverageCellFor(t *testing.T, method string) (CoverageCell, bool) {
	t.Helper()
	for _, c := range CoverageCells("race-toctou", method, "", "26A5421a") {
		if c.Method == method {
			return c, true
		}
	}
	return CoverageCell{}, false
}

// GREEN half: a non-runtime method that stopped pre-target STILL covered its cell, because it
// never had a target to trigger. Before this the outcome row was written and the cell was dropped,
// so `coverage -gaps` kept asking for an artifact the loop had already produced.
func TestPreTargetStaticMethodStillRecordsCoverage(t *testing.T) {
	SetDataRoot(t.TempDir())
	ev := evidenceFile(t, "cycle-22-26A5416b-to-26A5421a-disasm-diff.txt")

	Observe(preTargetStatic(t, "disasm-diff", ev))

	c, ok := coverageCellFor(t, "disasm-diff")
	if !ok {
		t.Fatalf("evidence-backed pre-target disasm-diff recorded no coverage cell; cells=%+v", CoverageCells("", "", "", ""))
	}
	if c.Attempts != 1 || c.LastUnix == 0 {
		t.Fatalf("coverage cell did not advance: attempts=%d last_unix=%d", c.Attempts, c.LastUnix)
	}

	// A pre-target attempt is still worth nothing: coverage is an exploration signal, not reward.
	if rw := Reward(preTargetStatic(t, "disasm-diff", ev)); rw != 0 {
		t.Fatalf("pre-target reward=%v want 0 — coverage admission must not leak into scoring", rw)
	}
}

// RED / opposite-edge half: an otherwise IDENTICAL attempt whose method requires a target trigger
// covered nothing, and must not stamp a cell. This is the property the pre-target early return
// existed to protect; the fix must keep it.
func TestPreTargetRuntimeMethodStillRecordsNoCoverage(t *testing.T) {
	SetDataRoot(t.TempDir())
	ev := evidenceFile(t, "cycle-22-runtime-trace.txt")

	Observe(preTargetStatic(t, "runtime-trace", ev))

	if c, ok := coverageCellFor(t, "runtime-trace"); ok {
		t.Fatalf("pre-target runtime-trace stamped a coverage cell it never reached: %+v", c)
	}
}

// Missing-artifact half: the static admission is gated on a persisted evidence FILE. Prose alone,
// or a path that does not exist, is a self-authored claim and must not stamp a cell.
func TestPreTargetStaticMethodWithoutEvidenceFileRecordsNoCoverage(t *testing.T) {
	SetDataRoot(t.TempDir())

	Observe(preTargetStatic(t, "disasm-diff", "read the diff and it looked changed"))
	if c, ok := coverageCellFor(t, "disasm-diff"); ok {
		t.Fatalf("prose evidence stamped a coverage cell: %+v", c)
	}

	Observe(preTargetStatic(t, "disasm-diff", "work/leads/absent/evidence/never-written.txt"))
	if c, ok := coverageCellFor(t, "disasm-diff"); ok {
		t.Fatalf("absent evidence path stamped a coverage cell: %+v", c)
	}
}

// The membership view must stay derived from the spec table, and an unknown method must fail
// CLOSED so a new vocabulary entry can never silently claim trigger-free coverage.
func TestApplyCoverageDefaultsInfersRenderMaterialization(t *testing.T) {
	r := ApplyCoverageDefaults(AttemptResult{
		Surface:  "CoreGraphics CGPath anti-aliased rasterizer",
		Strategy: "materialization-harness",
		Outcome:  "parsed",
	})
	if r.Class != RenderMaterializationCoverageClass || r.Method != RenderMaterializationMethod {
		t.Fatalf("render materialization defaults = class %q method %q", r.Class, r.Method)
	}
	if r.Location == "" {
		t.Fatal("render materialization default did not derive a location")
	}
}

func TestApplyCoverageDefaultsInfersCallerParameterGeometry(t *testing.T) {
	r := ApplyCoverageDefaults(AttemptResult{
		Surface:  "CoreGraphics destination geometry",
		Strategy: "dstWidth rowBytes maxPixelSize sweep",
		Outcome:  "parsed",
	})
	if r.Class != RenderMaterializationCoverageClass || r.Method != "caller-parameter-geometry" {
		t.Fatalf("caller geometry defaults = class %q method %q", r.Class, r.Method)
	}
}

func TestCoverageMethodSpecsDeriveMembershipAndFailClosed(t *testing.T) {
	if len(CoverageMethods) != len(CoverageMethodSpecs) {
		t.Fatalf("CoverageMethods=%d CoverageMethodSpecs=%d — membership view drifted", len(CoverageMethods), len(CoverageMethodSpecs))
	}
	for name := range CoverageMethodSpecs {
		if !CoverageMethods[name] {
			t.Fatalf("method %q missing from derived membership view", name)
		}
	}
	if !coverageMethodRequiresTargetTrigger("method-invented-next-quarter") {
		t.Fatal("unknown coverage method must require a target trigger (fail closed)")
	}
	if coverageMethodRequiresTargetTrigger("disasm-diff") {
		t.Fatal("disasm-diff never drives the Apple target and must not require a trigger")
	}
	if !coverageMethodRequiresTargetTrigger("structure-preserving-fuzz") {
		t.Fatal("structure-preserving-fuzz drives the target and must require a trigger")
	}
}
