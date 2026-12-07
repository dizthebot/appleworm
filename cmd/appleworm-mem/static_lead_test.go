package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/types"
)

func TestREEmitStaticLeadAndPromoteJSON(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	out := captureStdout(t, func() {
		cmdRE([]string{
			"emit-static-lead",
			"-image", "/usr/lib/libExample.dylib",
			"-function", "example_decode",
			"-pattern-kind", "trusted-length-index",
			"-trusted-field", "length",
			"-trusted-field-offset", "0x20",
			"-missing-check", "length not checked against allocation",
			"-sink", "memcpy",
			"-boundary", "QuickLookThumbnailsAgent consuming attacker-supplied document",
			"-required-runtime-artifact", "distinct Apple victim crash/log/readback",
			"-disasm-artifact", "work/disasm/example.txt",
			"-json",
		})
	})
	var lead learning.StaticLead
	if err := json.Unmarshal([]byte(out), &lead); err != nil {
		t.Fatalf("decode emitted lead: %v\n%s", err, out)
	}
	if lead.ID == "" || lead.PatternKind != "trusted-length-index" || lead.TrustedFieldOffset != "0x20" {
		t.Fatalf("bad emitted static lead: %+v", lead)
	}

	promoteOut := captureStdout(t, func() {
		cmdStaticLead([]string{"promote", "-id", lead.ID, "-json"})
	})
	var promotion staticLeadPromotion
	if err := json.Unmarshal([]byte(promoteOut), &promotion); err != nil {
		t.Fatalf("decode promotion: %v\n%s", err, promoteOut)
	}
	if promotion.Hypothesis.Mode != types.ModeKnownLead || promotion.LeadRef.Known == nil {
		t.Fatalf("promotion did not carry known exploit-loop hypothesis: %+v", promotion)
	}
	if !strings.Contains(promotion.NextCommand, "feedback action") || !strings.Contains(promotion.NextCommand, "-action-type static-audit") {
		t.Fatalf("promotion feedback command missing static-audit action: %s", promotion.NextCommand)
	}
	assertFeedbackActionCommandHasLoopBounds(t, promotion.NextCommand)
	if !strings.Contains(promotion.WitnessCommandTemplate, "appleworm-fuzz") ||
		!strings.Contains(promotion.WitnessCommandTemplate, "0x20") ||
		!strings.Contains(promotion.WitnessCommandTemplate, "-coverage-target") ||
		!strings.Contains(promotion.WitnessCommandTemplate, "-replay-oracle") ||
		!strings.Contains(promotion.WitnessCommandTemplate, "-seed-sha256") {
		t.Fatalf("promotion missing witness bridge: %+v", promotion)
	}
	if !strings.Contains(promotion.RejectIf, "static lead treated as proof") {
		t.Fatalf("promotion missing static-proof rejection guard: %s", promotion.RejectIf)
	}
}

func TestStaticLeadPromoteRoutesXPCServiceBeforeKernelWording(t *testing.T) {
	lead := learning.StaticLead{
		ID:                      "static-lead:memunsafe-radar-com-apple-audio-sandboxhelper-dd5c0fbc2d17",
		Source:                  "memunsafe-radar",
		TargetBuild:             "26A434",
		ImagePath:               "/System/Library/Frameworks/AudioToolbox.framework/XPCServices/com.apple.audio.SandboxHelper.xpc/Contents/MacOS/com.apple.audio.SandboxHelper",
		PatternKind:             "authorization-state-confusion",
		TrustedField:            "attacker-controlled length/size field",
		Sink:                    "bounded copy/read sink",
		BoundaryHypothesis:      "stock SIP-on kernel/IOKit userclient or device-served parser",
		RequiredRuntimeArtifact: "Gate-0 proof after RE anchoring for stock SIP-on kernel/IOKit userclient or device-served parser",
		Notes:                   "xpc=path:.xpc,path:xpcservices,string:xpc_connection; media-file=path:audiotoolbox",
		RewardCeilingUSD:        500000,
	}
	promotion := staticLeadPromotionFor(lead)
	for label, text := range map[string]string{
		"trigger_surface":        promotion.Hypothesis.TriggerSurface,
		"runtime_proof_required": promotion.RuntimeProofRequired,
		"next_command":           promotion.NextCommand,
	} {
		if !strings.Contains(text, "XPC/Mach service") {
			t.Fatalf("%s missing XPC/Mach service contract: %q", label, text)
		}
		if strings.Contains(text, "kernel/IOKit") || strings.Contains(text, "device-served") {
			t.Fatalf("%s kept stale kernel/device wording: %q", label, text)
		}
	}
}

func TestStaticLeadRuleImportRequiresBacktestID(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	lead := learning.StaticLead{
		ID:                      "static-lead:test-rule-backtest",
		Function:                "parse_record",
		RuleID:                  "semgrep.unchecked-memcpy",
		RuleVersion:             "v1",
		PatternKind:             "trusted-length-index",
		RequiredRuntimeArtifact: "distinct Apple victim crash/log/readback",
	}
	if _, err := learning.ImportStaticLead(lead); err == nil || !strings.Contains(err.Error(), "backtest_id") {
		t.Fatalf("rule-driven static lead without backtest_id must be rejected, got %v", err)
	}
	lead.BacktestID = "known-finding:unchecked-memcpy:v1"
	if _, err := learning.ImportStaticLead(lead); err != nil {
		t.Fatalf("rule-driven static lead with backtest_id should import: %v", err)
	}
}

func TestStaticLeadImportWsolverPreservesWitnessAndSkipsBounded(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	dir := t.TempDir()
	report := filepath.Join(dir, "wsolver_report.json")
	pre := filepath.Join(dir, "ghidra_pre.json")
	llm := filepath.Join(dir, "llm_triage.json")
	witness := filepath.Join(dir, "witness.json")

	mustWriteFile(t, report, `{
	  "binary": "/System/Library/Frameworks/ImageIO.framework/ImageIO",
	  "verdict": "UNKNOWN",
	  "confidence": "LOW",
	  "jobs": [{
	    "solver": "klee",
	    "ir": "ImageIO_retdec.ll",
	    "status": "UNSAFE",
	    "violations": 2,
	    "hits": [
	      {"func":"function_16f4e","sink":"memcpy","violations":1,"evidence":"/results/klee-out-42"},
	      {"func":"function_dead","sink":"memcpy","violations":1,"evidence":"/results/klee-out-43","ghidra_taint":"BOUNDED"}
	    ]
	  }]
	}`)
	mustWriteFile(t, pre, `{
	  "binary": "ImageIO_retdec.ll",
	  "functions": {
	    "function_16f4e": {"name":"function_16f4e","sink":"memcpy","arg_index":2,"taint":"UNKNOWN","arg_expr":"trunc:%10","taint_sources":[]},
	    "function_dead": {"name":"function_dead","sink":"memcpy","arg_index":2,"taint":"BOUNDED","arg_expr":"128","taint_sources":[]}
	  }
	}`)
	mustWriteFile(t, llm, `{
	  "binary": "/System/Library/Frameworks/ImageIO.framework/ImageIO",
	  "model": "test",
	  "hits": {
	    "function_16f4e": {"verdict":"REAL","confidence":"MEDIUM","reasoning":"size reaches memcpy"}
	  }
	}`)
	mustWriteFile(t, witness, `{
	  "function_16f4e": {
	    "format": "exr",
	    "path": "samples/witness.exr",
	    "preserve_lead": 8,
	    "fields": [{"offset":32,"length":4,"endian":"le","hint":"count"}]
	  }
	}`)

	out := captureStdout(t, func() {
		cmdStaticLead([]string{
			"import-wsolver",
			"-report", report,
			"-pre", pre,
			"-llm", llm,
			"-witness-map", witness,
			"-target-build", "25G72",
			"-boundary", "QuickLookThumbnailsAgent consuming attacker-supplied image",
			"-required-runtime-artifact", "distinct Apple victim crash/log/readback",
			"-json",
		})
	})
	var summary wsolverImportSummary
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("decode import summary: %v\n%s", err, out)
	}
	if len(summary.Imported) != 1 {
		t.Fatalf("imported=%d want 1: %+v", len(summary.Imported), summary.Imported)
	}
	lead := summary.Imported[0]
	if lead.TrustedFieldOffset != "0x20" || lead.WitnessFieldLength != 4 || lead.WitnessFormat != "exr" {
		t.Fatalf("witness metadata not preserved: %+v", lead)
	}
	if lead.ProvenanceSHA256 == "" || !strings.Contains(lead.Notes, "gate0=HOLD") {
		t.Fatalf("provenance/gate note missing: %+v", lead)
	}
	if len(summary.Skipped) != 1 || !strings.Contains(summary.Skipped[0].Reason, "bounded") {
		t.Fatalf("bounded hit not skipped: %+v", summary.Skipped)
	}
	if len(summary.WitnessCommands) != 1 || !strings.Contains(summary.WitnessCommands[0], "-witness-fields 0x20") || !strings.Contains(summary.WitnessCommands[0], "-format exr") {
		t.Fatalf("witness command not emitted: %+v", summary.WitnessCommands)
	}
}

func TestStaticLeadIngestDirImportsManifestBackedBundlesAndDedupes(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	root := t.TempDir()
	bundle := filepath.Join(root, "imageio-exr")
	if err := os.MkdirAll(filepath.Join(bundle, "samples"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(bundle, "static_lead_manifest.json"), `{
	  "kind": "wsolver",
	  "source": "wsolver",
	  "target_build": "25G72",
	  "boundary": "QuickLookThumbnailsAgent consuming attacker-supplied image",
	  "required_runtime_artifact": "distinct Apple victim crash/log/readback",
	  "format": "exr",
	  "reward_ceiling_usd": 100000
	}`)
	mustWriteFile(t, filepath.Join(bundle, "wsolver_report.json"), `{
	  "binary": "/System/Library/Frameworks/ImageIO.framework/ImageIO",
	  "verdict": "UNKNOWN",
	  "confidence": "LOW",
	  "jobs": [{
	    "solver": "klee",
	    "ir": "ImageIO_retdec.ll",
	    "status": "UNSAFE",
	    "violations": 1,
	    "hits": [{"func":"function_16f4e","sink":"memcpy","violations":1}]
	  }]
	}`)
	mustWriteFile(t, filepath.Join(bundle, "ghidra_pre.json"), `{
	  "functions": {
	    "function_16f4e": {"name":"function_16f4e","sink":"memcpy","arg_index":2,"taint":"UNKNOWN","arg_expr":"trunc:%10"}
	  }
	}`)
	mustWriteFile(t, filepath.Join(bundle, "witness.json"), `{
	  "function_16f4e": {
	    "path": "samples/witness.exr",
	    "fields": [{"offset":32,"length":4,"endian":"le","hint":"count"}]
	  }
	}`)

	out := captureStdout(t, func() {
		cmdStaticLead([]string{"ingest-dir", "-root", root, "-json"})
	})
	var summary staticLeadIngestDirSummary
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("decode ingest summary: %v\n%s", err, out)
	}
	if summary.ImportedCount != 1 || summary.Processed != 1 || len(summary.Bundles) != 1 {
		t.Fatalf("bad ingest summary: %+v", summary)
	}
	lead := summary.Bundles[0].Imported[0]
	if lead.WitnessPath != filepath.Join(bundle, "samples/witness.exr") {
		t.Fatalf("witness path not bundle-normalized: %+v", lead)
	}
	if got := len(learning.StaticLeads()); got != 1 {
		t.Fatalf("static leads after first ingest=%d want 1", got)
	}

	out = captureStdout(t, func() {
		cmdStaticLead([]string{"ingest-dir", "-root", root, "-json"})
	})
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("decode second ingest summary: %v\n%s", err, out)
	}
	if summary.ImportedCount != 0 || len(summary.Bundles) != 1 || summary.Bundles[0].Reason != "already ingested" {
		t.Fatalf("second ingest should dedupe: %+v", summary)
	}
	if got := len(learning.StaticLeads()); got != 1 {
		t.Fatalf("static leads after second ingest=%d want 1", got)
	}
}

func TestStaticLeadIngestDirRequiresStructuredManifestForOldLLMNotes(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	root := t.TempDir()
	loose := filepath.Join(root, "old-llm-only")
	if err := os.MkdirAll(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(loose, "llm_triage.json"), `{"hits":{"function_1":{"verdict":"REAL"}}}`)

	out := captureStdout(t, func() {
		cmdStaticLead([]string{"ingest-dir", "-root", root, "-json"})
	})
	var summary staticLeadIngestDirSummary
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("decode loose summary: %v\n%s", err, out)
	}
	if summary.NoopReason != "no manifest-backed static analyzer bundles" || len(learning.StaticLeads()) != 0 {
		t.Fatalf("loose LLM notes should not import: %+v leads=%+v", summary, learning.StaticLeads())
	}

	mustWriteFile(t, filepath.Join(loose, "static_lead_manifest.json"), `{
	  "kind": "wsolver",
	  "target_build": "25G72",
	  "boundary": "QuickLookThumbnailsAgent consuming attacker-supplied image",
	  "required_runtime_artifact": "distinct Apple victim crash/log/readback",
	  "llm": "llm_triage.json"
	}`)
	out = captureStdout(t, func() {
		cmdStaticLead([]string{"ingest-dir", "-root", root, "-json"})
	})
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("decode manifest-only summary: %v\n%s", err, out)
	}
	if summary.ImportedCount != 0 || len(summary.Bundles) != 1 || summary.Bundles[0].Reason != "missing wsolver_report.json" {
		t.Fatalf("manifest without analyzer report should skip: %+v", summary)
	}
	if len(learning.StaticLeads()) != 0 {
		t.Fatalf("manifest-only LLM note imported unexpectedly: %+v", learning.StaticLeads())
	}
}

func TestStaticLeadARVOCalibratePreservesPatchAndReportShape(t *testing.T) {
	dir := t.TempDir()
	meta := filepath.Join(dir, "25402.json")
	patchDir := filepath.Join(dir, "patches")
	if err := os.MkdirAll(patchDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "arvo_calibration.jsonl")
	mustWriteFile(t, meta, `{
	  "fix": "https://github.com/example/project/commit/abc123",
	  "verify": "0",
	  "localId": 25402,
	  "project": "example-project",
	  "fuzzer": "libfuzzer",
	  "sanitizer": "asan",
	  "crash_type": "Heap-buffer-overflow READ 8",
	  "severity": "Medium",
	  "repo_addr": "https://github.com/example/project.git",
	  "fix_commit": "abc123",
	  "report": {"comments": [{"content": "Project: example-project\nFuzzing Engine: libFuzzer\nFuzz Target: parser_fuzzer\n\nCrash Type: Heap-buffer-overflow READ 8\nCrash State:\n  ParseCount\n  DecodeFile\n  parser_fuzzer.cc\n  \nReproducer Testcase: https://oss-fuzz.com/download?testcase_id=1\n"}]}
	}`)
	mustWriteFile(t, filepath.Join(patchDir, "25402.diff"), "diff --git a/parser.cc b/parser.cc\n+if (len > size) return false;\n+return true;\n")

	out := captureStdout(t, func() {
		cmdStaticLead([]string{
			"arvo-calibrate",
			"-meta", meta,
			"-patch-dir", patchDir,
			"-out", outPath,
			"-source-rev", "arvo-meta-test-rev",
			"-json",
		})
	})
	var records []arvoCalibrationRecord
	if err := json.Unmarshal([]byte(out), &records); err != nil {
		t.Fatalf("decode arvo records: %v\n%s", err, out)
	}
	if len(records) != 1 {
		t.Fatalf("records=%d want 1", len(records))
	}
	rec := records[0]
	if rec.PrimitiveClass != "oob-read" || rec.PatchShape != "length-or-size-guard-added" {
		t.Fatalf("bad primitive/patch shape: %+v", rec)
	}
	if rec.FuzzTarget != "parser_fuzzer" || len(rec.CrashState) != 3 || rec.MetaSHA256 == "" || rec.PatchSHA256 == "" {
		t.Fatalf("report/provenance fields missing: %+v", rec)
	}
	body, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"local_id":25402`) || !strings.Contains(string(body), "calibration-only") {
		t.Fatalf("jsonl output missing expected record: %s", body)
	}
}

func mustWriteFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
