package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func TestScanWebKitSanitizerLeadsRecordsASanWebContentUAFAnchors(t *testing.T) {
	tmp := t.TempDir()
	learning.SetDataRoot(filepath.Join(tmp, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	artifact := filepath.Join(tmp, "webkit-asan.log")
	writeTestFile(t, artifact, `Process: com.apple.WebKit.WebContent
==123==ERROR: AddressSanitizer: heap-use-after-free on address 0x12345678
READ of size 8 at 0x12345678 thread T4
    #0 0x101010 in WebCore::RenderSVGPath::strokeContains(WebCore::FloatPoint const&) Source/WebCore/rendering/svg/RenderSVGPath.cpp:481
    #1 0x202020 in WebCore::SVGGeometryElement::isPointInStroke(WebCore::FloatPoint const&)
`)

	result, err := scanWebKitSanitizerLeads(webKitSanitizerScanOptions{
		Artifacts: []string{artifact},
		Now:       time.Unix(1785362000, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 1 || result.Candidates != 1 {
		t.Fatalf("scan result=%+v, want one written candidate", result)
	}
	rows := readWebKitSanitizerLeads()
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want 1", len(rows))
	}
	got := rows[0]
	if got.Source != "asan" || got.SignalClass != "uaf" || got.VictimClass != "webcontent" {
		t.Fatalf("unexpected typed classification: %+v", got)
	}
	if got.StockVictim {
		t.Fatalf("ASan lead must not be stock-victim proof: %+v", got)
	}
	if got.Status != "stock-repro-needed" || got.Stage != "stock-repro" {
		t.Fatalf("status/stage=%s/%s, want stock-repro-needed/stock-repro", got.Status, got.Stage)
	}
	if got.ArtifactSHA256 == "" || got.Provenance == "" {
		t.Fatalf("missing artifact provenance: %+v", got)
	}
	if len(got.DisasmAnchors) == 0 || got.DisasmAnchors[0].Kind != "refcount-lifetime-window" {
		t.Fatalf("missing UAF disasm anchor: %+v", got.DisasmAnchors)
	}
	if len(got.DisasmAnchors[0].DisasmSignatures) == 0 || !strings.Contains(got.DisasmAnchors[0].DisasmSignatures[0], "ldr/blr/objc_msgSend") {
		t.Fatalf("UAF anchor must carry concrete disasm signatures: %+v", got.DisasmAnchors[0])
	}
	if len(got.DisasmAnchors[0].VariantAxes) == 0 || !strings.Contains(strings.Join(got.DisasmAnchors[0].VariantAxes, ","), "owner class") {
		t.Fatalf("UAF anchor must carry variant axes: %+v", got.DisasmAnchors[0])
	}
	if len(got.VariantHints) < 2 {
		t.Fatalf("missing variant hints: %+v", got.VariantHints)
	}
}

func TestScanWebKitSanitizerLeadsParsesCompactIPSJSONTopFrame(t *testing.T) {
	tmp := t.TempDir()
	learning.SetDataRoot(filepath.Join(tmp, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	artifact := filepath.Join(tmp, "com.apple.WebKit.WebContent-compact.ips")
	writeTestFile(t, artifact, `{"procName":"com.apple.WebKit.WebContent","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV"},"faultingThread":1,"threads":[{"frames":[{"symbol":"start"}]},{"triggered":true,"frames":[{"symbol":"objc_msgSend","symbolLocation":16},{"symbol":"WebCore::Document::updateLayout() const + 88","image":"WebCore","symbolLocation":88},{"symbol":"WebKit::WebPage::layoutIfNeeded()","symbolLocation":12}]}]}`)

	result, err := scanWebKitSanitizerLeads(webKitSanitizerScanOptions{
		Artifacts: []string{artifact},
		Now:       time.Unix(1785362100, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 1 || result.Candidates != 1 {
		t.Fatalf("scan result=%+v, want one compact IPS candidate", result)
	}
	rows := readWebKitSanitizerLeads()
	if len(rows) != 1 {
		t.Fatalf("rows=%d, want 1", len(rows))
	}
	got := rows[0]
	if got.Source != "ips" || got.SignalClass != "crash" || got.VictimClass != "webcontent" || !got.StockVictim {
		t.Fatalf("unexpected compact IPS classification: %+v", got)
	}
	if !strings.HasPrefix(got.TopFrame, "WebCore::Document::updateLayout") {
		t.Fatalf("top frame=%q, want clean WebCore frame", got.TopFrame)
	}
	if strings.Contains(got.TopFrame, "symbolLocation") || strings.Contains(got.TopFrame, "threads") {
		t.Fatalf("top frame leaked compact JSON context: %q", got.TopFrame)
	}
	if got.LeadKey == "" || !strings.Contains(got.LeadKey, "documentupdatelayout") {
		t.Fatalf("lead key did not inherit clean frame: %s", got.LeadKey)
	}
	if got.DisasmAnchors[0].Function != got.TopFrame {
		t.Fatalf("disasm anchor not tied to parsed top frame: %+v", got.DisasmAnchors[0])
	}
}

func TestWebKitSanitizerTwoDocumentIPSUsesFaultingBodyFrame(t *testing.T) {
	text := `{"app_name":"jsc","timestamp":"2026-10-18"}
{"procName":"jsc","exception":{"type":"EXC_BAD_ACCESS"},"faultingThread":0,"threads":[{"triggered":true,"frames":[{"symbol":"JSC::DFG::SpeculativeJIT::compile()","image":"JavaScriptCore"}]}]}`
	if got := extractWebKitTopFrame(text); got != "JSC::DFG::SpeculativeJIT::compile()" {
		t.Fatalf("top frame=%q, want faulting body frame", got)
	}
}

func TestWebKitSanitizerSkipsFuzzilliStartupSelfTestButKeepsEngineCrash(t *testing.T) {
	selfTest := `{"app_name":"jsc"}
{"procName":"jsc","exception":{"type":"EXC_BAD_ACCESS"},"faultingThread":0,"threads":[{"triggered":true,"frames":[{"symbol":"functionFuzzilli(.cold.1)","image":"jsc"}]}]}`
	if lead, ok := classifyWebKitSanitizerArtifact("jsc-selftest.ips", []byte(selfTest), "abc", time.Now()); ok {
		t.Fatalf("self-test produced lead: %+v", lead)
	}
	engineCrash := `{"app_name":"jsc"}
{"procName":"jsc","exception":{"type":"EXC_BAD_ACCESS"},"faultingThread":0,"threads":[{"triggered":true,"frames":[{"symbol":"JSC::DFG::SpeculativeJIT::compile()","image":"JavaScriptCore"}]}]}`
	if lead, ok := classifyWebKitSanitizerArtifact("jsc-engine.ips", []byte(engineCrash), "def", time.Now()); !ok || lead.TopFrame != "JSC::DFG::SpeculativeJIT::compile()" {
		t.Fatalf("engine crash lost: ok=%v lead=%+v", ok, lead)
	}
}

func TestYieldNextFromWebKitSanitizerLeadsRequiresStockProofAndVariantAudit(t *testing.T) {
	tmp := t.TempDir()
	learning.SetDataRoot(filepath.Join(tmp, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	artifact := filepath.Join(tmp, "asan.log")
	writeTestFile(t, artifact, "asan trace")
	writeWebKitSanitizerRows(t, webKitSanitizerLead{
		Unix:           time.Now().Unix(),
		LeadKey:        "webkit-sanitizer:asan:webcontent:uaf:abc123",
		Artifact:       artifact,
		ArtifactSHA256: strings.Repeat("a", 64),
		Source:         "asan",
		SignalClass:    "uaf",
		VictimClass:    "webcontent",
		TopFrame:       "WebCore::RenderSVGPath::strokeContains",
		Status:         "stock-repro-needed",
		Stage:          "stock-repro",
		Provenance:     "source_rev=abc;target_build=25G72;artifact_sha256=" + strings.Repeat("a", 64),
	})

	items := yieldNextFromWebKitSanitizerLeads(yieldNextOptions{MinReward: 100000, ledgersLoaded: true})
	if len(items) != 1 {
		t.Fatalf("items=%d, want 1: %+v", len(items), items)
	}
	got := items[0]
	if got.Kind != "webkit-sanitizer-lead" || got.Skill != "webkit-source-hunt" {
		t.Fatalf("unexpected queue row: %+v", got)
	}
	for _, want := range []string{"stock Safari/WebContent/GPU", "source/disasm", "sibling variant"} {
		if !strings.Contains(got.RequiredArtifact, want) {
			t.Fatalf("required artifact missing %q: %s", want, got.RequiredArtifact)
		}
	}
	for _, reject := range []string{"ASan-only", "JSC shell-only", "same-process", "no sibling variant audit"} {
		if !strings.Contains(got.RejectIf, reject) {
			t.Fatalf("reject_if missing %q: %s", reject, got.RejectIf)
		}
	}
	if got.ConversionContract == nil || !strings.Contains(strings.ToLower(got.ConversionContract.TrustedField), "lifetime") {
		t.Fatalf("missing disasm-backed conversion contract: %+v", got.ConversionContract)
	}
	if got.ConversionContract.PatternKind != "refcount-lifetime-window" || !strings.Contains(got.ConversionContract.VariantScope, "source-history") {
		t.Fatalf("conversion contract did not preserve pattern/scope: %+v", got.ConversionContract)
	}
	if !strings.Contains(strings.Join(got.DisasmSignatures, " "), "objc_msgSend") {
		t.Fatalf("queue row must expose typed disasm signatures, got %+v", got.DisasmSignatures)
	}
	if !strings.Contains(strings.Join(got.VariantAxes, " "), "owner class") {
		t.Fatalf("queue row must expose variant axes, got %+v", got.VariantAxes)
	}
	if got.OracleContract == nil || got.OracleContract.Kind != "webkit-sanitizer-candidate" {
		t.Fatalf("missing sanitizer oracle contract: %+v", got.OracleContract)
	}
	if !strings.Contains(got.NextCommand, "webkit-leads list") || !strings.Contains(got.NextCommand, artifact) {
		t.Fatalf("next command should expose ledger and artifact: %s", got.NextCommand)
	}
}

func TestYieldNextFromWebKitPatternSeedsEmitsDisasmAnchoredRowsWhenSanitizerEmpty(t *testing.T) {
	tmp := t.TempDir()
	learning.SetDataRoot(filepath.Join(tmp, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	items := yieldNextFromWebKitPatternSeeds(yieldNextOptions{MinReward: 100000, ledgersLoaded: true})
	if len(items) < 3 {
		t.Fatalf("items=%d, want bounded WebKit pattern seeds: %+v", len(items), items)
	}
	var uaf yieldNextItem
	for _, item := range items {
		if item.LeadKey == "webkit-pattern:uaf:ipc-gc-lifetime-window" {
			uaf = item
			break
		}
	}
	if uaf.LeadKey == "" {
		t.Fatalf("missing UAF pattern seed: %+v", items)
	}
	if uaf.Kind != "webkit-pattern-seed" || uaf.Skill != "webkit-source-hunt" || uaf.Stage != "source-disasm-anchor" {
		t.Fatalf("unexpected WebKit pattern seed row: %+v", uaf)
	}
	if uaf.ConversionContract == nil || uaf.ConversionContract.PatternKind != "refcount-lifetime-window" {
		t.Fatalf("missing typed conversion contract: %+v", uaf.ConversionContract)
	}
	for _, want := range []string{"WEBKIT_SOURCE_DISASM_ANCHOR", "trusted_field", "variant_scope", "stock Safari/WebContent/GPU"} {
		if !strings.Contains(uaf.RequiredArtifact, want) {
			t.Fatalf("required artifact missing %q: %s", want, uaf.RequiredArtifact)
		}
	}
	for _, want := range []string{"disasm_signatures", "variant_axes", "indirect-call sink"} {
		if !strings.Contains(uaf.RequiredArtifact+" "+uaf.Why, want) {
			t.Fatalf("WebKit pattern seed missing %q in artifact/why: %+v", want, uaf)
		}
	}
	if !strings.Contains(strings.Join(uaf.DisasmSignatures, " "), "indirect-call sink") {
		t.Fatalf("pattern seed must expose disasm signatures as JSON fields, got %+v", uaf.DisasmSignatures)
	}
	if !strings.Contains(strings.Join(uaf.VariantAxes, " "), "IPC message family") {
		t.Fatalf("pattern seed must expose variant axes as JSON fields, got %+v", uaf.VariantAxes)
	}
	for _, reject := range []string{"blind/random fuzzing", "mutation before source/disasm trusted field", "no sibling variant audit"} {
		if !strings.Contains(uaf.RejectIf, reject) {
			t.Fatalf("reject_if missing %q: %s", reject, uaf.RejectIf)
		}
	}
	if !strings.Contains(uaf.NextCommand, "skills/webkit-source-hunt/SKILL.md") || !strings.Contains(uaf.NextCommand, "rg -n") {
		t.Fatalf("next command must load the WebKit skill and run bounded source search: %s", uaf.NextCommand)
	}
	if strings.Contains(uaf.NextCommand, `test -d "$WEBKIT_SRC/Source" && rg`) {
		t.Fatalf("next command must not fail the lease when WebKit source is absent: %s", uaf.NextCommand)
	}
	for _, want := range []string{"WEBKIT_SOURCE_ABSENT", "dyld_shared_cache_arm64e", "work/variant-diff/extract"} {
		if !strings.Contains(uaf.NextCommand, want) {
			t.Fatalf("next command missing source-absent fallback %q: %s", want, uaf.NextCommand)
		}
	}
	if uaf.OracleContract == nil || uaf.OracleContract.Kind != "webkit-pattern-seed" {
		t.Fatalf("missing WebKit pattern oracle contract: %+v", uaf.OracleContract)
	}
}

func TestYieldNextWebKitPatternSeedsAreAutonomousOnly(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-30","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{"version":1,"nodes":[]}`)
	writeTestFile(t, filepath.Join(dir, "intel.json"), researchIntelFixture(""))
	writeTestFile(t, filepath.Join(dir, "rewards.json"), bountyRewardsFixture(""))

	manual := yieldNextItems(yieldNextOptions{Limit: 5, MinReward: 100000, StaleDays: 3})
	if yieldNextHasLead(manual, "webkit-pattern-seed", "webkit-pattern:uaf:ipc-gc-lifetime-window") {
		t.Fatalf("manual queue should not include WebKit pattern seeds: %+v", manual)
	}

	autonomous := yieldNextItems(yieldNextOptions{Limit: 5, MinReward: 100000, StaleDays: 3, Autonomous: true})
	if !yieldNextHasLead(autonomous, "webkit-pattern-seed", "webkit-pattern:uaf:ipc-gc-lifetime-window") {
		t.Fatalf("autonomous queue should include bounded WebKit pattern seeds: %+v", autonomous)
	}
}

func TestYieldNextFromWebKitSanitizerLeadsKeepsFuzzilliShellAsBrowserReproOnly(t *testing.T) {
	tmp := t.TempDir()
	learning.SetDataRoot(filepath.Join(tmp, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	shellArtifact := filepath.Join(tmp, "fuzzilli-jsc-crash.log")
	webContentArtifact := filepath.Join(tmp, "webcontent.ips")
	writeTestFile(t, shellArtifact, "Fuzzilli crash in jsc\nSIGSEGV\n#0 JSC::DFG::SpeculativeJIT::compile()\n")
	writeTestFile(t, webContentArtifact, "stock webcontent crash")
	writeWebKitSanitizerRows(t,
		webKitSanitizerLead{
			Unix:           time.Now().Add(-time.Minute).Unix(),
			LeadKey:        "webkit-sanitizer:fuzzilli:jsc-shell:crash:abc123",
			Artifact:       shellArtifact,
			ArtifactSHA256: strings.Repeat("b", 64),
			Source:         "fuzzilli",
			SignalClass:    "crash",
			VictimClass:    "jsc-shell",
			TopFrame:       "JSC::DFG::SpeculativeJIT::compile",
			Status:         "browser-repro-needed",
			Stage:          "browser-repro",
			Provenance:     "source_rev=abc;target_build=25G72;artifact_sha256=" + strings.Repeat("b", 64),
		},
		webKitSanitizerLead{
			Unix:           time.Now().Unix(),
			LeadKey:        "webkit-sanitizer:ips:webcontent:uaf:def456",
			Artifact:       webContentArtifact,
			ArtifactSHA256: strings.Repeat("c", 64),
			Source:         "ips",
			SignalClass:    "uaf",
			VictimClass:    "webcontent",
			StockVictim:    true,
			TopFrame:       "WebCore::Document::updateLayout",
			Status:         "stock-victim-crash",
			Stage:          "primitive-conversion",
			Provenance:     "source_rev=abc;target_build=25G72;artifact_sha256=" + strings.Repeat("c", 64),
		})

	items := yieldNextFromWebKitSanitizerLeads(yieldNextOptions{MinReward: 100000, ledgersLoaded: true})
	if len(items) != 2 {
		t.Fatalf("items=%d, want 2: %+v", len(items), items)
	}
	var shell, stock yieldNextItem
	for _, item := range items {
		if strings.Contains(item.LeadKey, "fuzzilli") {
			shell = item
		} else {
			stock = item
		}
	}
	if shell.Status != "browser-repro-needed" || shell.Stage != "browser-repro" {
		t.Fatalf("shell lead status/stage not browser repro only: %+v", shell)
	}
	if shell.Priority >= stock.Priority {
		t.Fatalf("shell seed should rank below stock WebContent crash: shell=%d stock=%d", shell.Priority, stock.Priority)
	}
	if !strings.Contains(shell.StatusNote, "shell crash") || !strings.Contains(shell.RejectIf, "Fuzzilli-only") {
		t.Fatalf("shell lead missing conservative gate: %+v", shell)
	}
}

func TestYieldNextFromWebKitSanitizerLeadsSkipsMissingArtifact(t *testing.T) {
	tmp := t.TempDir()
	learning.SetDataRoot(filepath.Join(tmp, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	writeWebKitSanitizerRows(t, webKitSanitizerLead{
		Unix:           time.Now().Unix(),
		LeadKey:        "webkit-sanitizer:asan:webcontent:uaf:missing",
		Artifact:       filepath.Join(tmp, "missing.log"),
		ArtifactSHA256: strings.Repeat("d", 64),
		Source:         "asan",
		SignalClass:    "uaf",
		VictimClass:    "webcontent",
		Status:         "stock-repro-needed",
		Stage:          "stock-repro",
	})
	if items := yieldNextFromWebKitSanitizerLeads(yieldNextOptions{MinReward: 100000, ledgersLoaded: true}); len(items) != 0 {
		t.Fatalf("missing artifact lead should be skipped: %+v", items)
	}
}

func writeWebKitSanitizerRows(t *testing.T, rows ...webKitSanitizerLead) {
	t.Helper()
	path := webKitSanitizerLeadsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, row := range rows {
		if err := enc.Encode(row); err != nil {
			t.Fatal(err)
		}
	}
}
