package learning

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditCrashCorpusSurfacesAppleWriteCandidatesAndGroups(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	root := filepath.Join(dir, "crashes")
	writeTestCrash(t, filepath.Join(root, "hydra-a.ips"), `"procName":"HydraRenderingService" "procPath":"\/System\/Library\/PrivateFrameworks\/Hydra.framework\/XPCServices\/HydraRenderingService.xpc\/Contents\/MacOS\/HydraRenderingService" "signal":"SIGSEGV" "type":"EXC_BAD_ACCESS" "symbol":"Hydra::DecodeTile" KERN_INVALID_ADDRESS at 0x000000012a4c0000 vmRegionInfo: MALLOC_LARGE 0x000000012a400000-0x000000012a500000`)
	writeTestCrash(t, filepath.Join(root, "hydra-b.ips"), `"procName":"HydraRenderingService" "procPath":"\/System\/Library\/PrivateFrameworks\/Hydra.framework\/XPCServices\/HydraRenderingService.xpc\/Contents\/MacOS\/HydraRenderingService" "signal":"SIGSEGV" "type":"EXC_BAD_ACCESS" "symbol":"Hydra::DecodeTile" KERN_INVALID_ADDRESS at 0x000000012a4d0000 vmRegionInfo: MALLOC_LARGE 0x000000012a400000-0x000000012a500000`)
	writeTestCrash(t, filepath.Join(root, "null.ips"), `"procName":"HydraRenderingService" "procPath":"\/System\/Library\/PrivateFrameworks\/Hydra.framework\/XPCServices\/HydraRenderingService.xpc\/Contents\/MacOS\/HydraRenderingService" "signal":"SIGSEGV" KERN_INVALID_ADDRESS at 0x8`)
	writeTestCrash(t, filepath.Join(root, "self.ips"), `"procName":"poc" "procPath":"\/private\/tmp\/poc" "signal":"SIGSEGV" "symbol":"Hydra::DecodeTile" KERN_INVALID_ADDRESS at 0x000000012a4c0000 vmRegionInfo: MALLOC_LARGE`)
	writeTestCrash(t, filepath.Join(root, "third-party.ips"), `"procName":"Firefox" "procPath":"\/Applications\/Firefox.app\/Contents\/MacOS\/firefox" "signal":"SIGSEGV" "symbol":"Hydra::DecodeTile" KERN_INVALID_ADDRESS at 0x000000012a4c0000 vmRegionInfo: MALLOC_LARGE`)

	audit := AuditCrashCorpus(CrashCorpusAuditOptions{Roots: []string{root}})
	if audit.Suspicious != 1 {
		t.Fatalf("Suspicious=%d rows=%+v", audit.Suspicious, audit.Rows)
	}
	row := audit.Rows[0]
	if row.Count != 2 {
		t.Fatalf("Count=%d want grouped duplicate count 2", row.Count)
	}
	if row.Verdict != "controlled-write-candidate" {
		t.Fatalf("Verdict=%q", row.Verdict)
	}
	if !containsString(row.Signals, "write-candidate") {
		t.Fatalf("signals=%v want write-candidate", row.Signals)
	}
	if len(row.EvidencePaths) != 2 {
		t.Fatalf("EvidencePaths=%v want two grouped crash paths", row.EvidencePaths)
	}

	if err := RecordCrashCorpusAuditResolution(CrashCorpusAuditResolution{
		RowKey:      row.RowKey,
		Proc:        row.Proc,
		FaultingFn:  row.FaultingFn,
		Verdict:     row.Verdict,
		Disposition: "reopened-escalation",
		Note:        "deterministic IPS says Apple victim controlled-write candidate; reopened escalation for boundary conversion",
	}); err != nil {
		t.Fatal(err)
	}
	after := AuditCrashCorpus(CrashCorpusAuditOptions{Roots: []string{root}})
	if after.Suspicious != 0 || after.Resolved != 1 {
		t.Fatalf("after Suspicious=%d Resolved=%d rows=%+v", after.Suspicious, after.Resolved, after.Rows)
	}
}

func TestAuditCrashCorpusKeepsPACCrashesAsHoldMaterial(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	root := filepath.Join(dir, "crashes")
	writeTestCrash(t, filepath.Join(root, "usdcat.ips"), `{"bug_type":"309","procName":"usdcat"}
{"procName":"usdcat","procPath":"\/usr\/bin\/usdcat","exception":{"type":"EXC_BAD_ACCESS","signal":"SIGKILL","subtype":"KERN_INVALID_ADDRESS at 0x14188002859838d4 -> 0x00000002859838d4 (possible pointer authentication failure)"},"termination":{"namespace":"PAC_EXCEPTION"},"faultingThread":0,"threads":[{"threadState":{"far":{"value":1448048028519250132},"esr":{"value":2181038084,"description":"(Instruction Abort) Translation fault"}},"frames":[{"symbol":"pxrInternal__aapl__pxrReserved__::Tf_DiagnosticHelper::IssueWarning(char const*, ...) const"}]}],"usedImages":[{"name":"libusd_ms"}],"osVersion":{"train":"macOS 26.5.2","build":"25F84"},"vmRegionInfo":"MALLOC __DATA"}`)

	audit := AuditCrashCorpus(CrashCorpusAuditOptions{Roots: []string{root}})
	if audit.Suspicious != 1 {
		t.Fatalf("Suspicious=%d rows=%+v", audit.Suspicious, audit.Rows)
	}
	row := audit.Rows[0]
	if row.Verdict != "pac-control-flow-crash" {
		t.Fatalf("Verdict=%q", row.Verdict)
	}
	if !containsString(row.Signals, "pac-hold") {
		t.Fatalf("signals=%v want pac-hold", row.Signals)
	}
	if containsString(row.Signals, "write-candidate") {
		t.Fatalf("signals=%v must not treat PAC as write candidate", row.Signals)
	}
	if !strings.Contains(row.Reason, "not evidence") {
		t.Fatalf("reason=%q must preserve non-write classification", row.Reason)
	}
}

func writeTestCrash(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAuditCrashCorpusSurfacesResolutionsWithMissingEvidence(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	present := filepath.Join(dir, "present.ips")
	if err := os.WriteFile(present, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for key, path := range map[string]string{"crash:gone": filepath.Join(dir, "gone.ips"), "crash:here": present, "crash:nopath": ""} {
		if err := RecordCrashCorpusAuditResolution(CrashCorpusAuditResolution{RowKey: key, Path: path, Disposition: "invalid-gate0", Note: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	audit := AuditCrashCorpus(CrashCorpusAuditOptions{Roots: []string{filepath.Join(dir, "none")}})
	if len(audit.EvidenceMissing) != 1 || audit.EvidenceMissing[0].RowKey != "crash:gone" {
		t.Fatalf("EvidenceMissing=%+v want only crash:gone", audit.EvidenceMissing)
	}
	if !strings.Contains(audit.Detail(5), "1 evidence-missing") {
		t.Fatalf("detail=%q", audit.Detail(5))
	}
}
