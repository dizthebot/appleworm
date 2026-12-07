package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackageQuarantineRepairRecordsAttemptsAndTerminalHolds(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "submissions", "quarantine", "1784000001-content-blocker")
	if err := os.MkdirAll(filepath.Join(pkg, packageApplePayloadDir), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(pkg, "QUARANTINE_REASON.txt"), "package-lint blocker: edit placeholder\n")
	writeTestFile(t, filepath.Join(pkg, "QUARANTINE_META.json"), `{"cause":"package-lint-blocker","trigger_rule":"edit placeholder","package":"submissions/quarantine/1784000001-content-blocker","evidence":["submissions/quarantine/1784000001-content-blocker/QUARANTINE_REASON.txt"]}`+"\n")
	// REPORT.md contains only placeholder text, no runtime artifact, so it is a
	// content-only blocker that repair cannot generate mechanically.
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "REPORT.md"), "One-line max impact: EDIT\n\nWorst-case impact\nWidget overflow reaches distinct victim process.")

	for i := 1; i <= maxQuarantineRepairAttempts; i++ {
		promoted, issues, err := runPackageQuarantineRepair(pkg, false)
		if err != nil {
			t.Fatalf("attempt %d: unexpected error: %v", i, err)
		}
		if promoted {
			t.Fatalf("attempt %d: promoted=%v with issues %v", i, promoted, issues)
		}
		meta := readMeta(t, filepath.Join(pkg, packageQuarantineMetaFilename))
		if meta.RepairAttempts != i {
			t.Fatalf("attempt %d: repair_attempts=%d, want %d", i, meta.RepairAttempts, i)
		}
		if i < maxQuarantineRepairAttempts {
			if meta.Terminal {
				t.Fatalf("attempt %d: terminal=%v, want false", i, meta.Terminal)
			}
			status := readPackageStatusFile(pkg)
			if strings.ToLower(strings.TrimSpace(status.Status)) == "hold" {
				t.Fatalf("attempt %d: status=%q, want non-hold", i, status.Status)
			}
		}
	}

	meta := readMeta(t, filepath.Join(pkg, packageQuarantineMetaFilename))
	if !meta.Terminal {
		t.Fatalf("after %d attempts: terminal=%v, want true", maxQuarantineRepairAttempts, meta.Terminal)
	}
	if meta.Cause != "package-lint-blocker" {
		t.Fatalf("terminal cause=%q, want package-lint-blocker", meta.Cause)
	}
	if leadManifestTerminalHardWallFailureClasses[meta.Cause] {
		t.Fatalf("exhausted packaging repair recorded lead-terminal cause %q; packaging debt must never settle the lead", meta.Cause)
	}
	if !strings.Contains(meta.TerminalReason, "content placeholders") {
		t.Fatalf("terminal_reason=%q, should mention content placeholders", meta.TerminalReason)
	}
	status := readPackageStatusFile(pkg)
	if strings.ToLower(strings.TrimSpace(status.Status)) != "hold" {
		t.Fatalf("terminal status=%q, want hold", status.Status)
	}
}

func TestPackageQuarantineRepairTreatsMissingPoCSourceAsTerminalContentBlocker(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "submissions", "quarantine", "1784000005-missing-poc-source")
	if err := os.MkdirAll(filepath.Join(pkg, packageApplePayloadDir, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(pkg, "QUARANTINE_REASON.txt"), "package-lint blocker: missing packaged PoC source\n")
	writeTestFile(t, filepath.Join(pkg, "QUARANTINE_META.json"), `{"cause":"bijective-evidence-mapping","trigger_rule":"missing-poc-source","package":"submissions/quarantine/1784000005-missing-poc-source","evidence":["submissions/quarantine/1784000005-missing-poc-source/QUARANTINE_REASON.txt"]}`+"\n")
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "REPORT.md"), strings.Join([]string{
		"## Worst-Case Impact",
		"Sandbox escape through a distinct Apple service.",
		"## Background",
		"ImageIOXPCService receives attacker-authored image bytes.",
		"## Root Cause",
		"Trusted parsed state reaches the target leaf.",
		"## Reproduction",
		"Run the packaged PoC source.",
		"## Evidence Map",
		"- evidence/runtime.txt: Gate-0 runtime artifact",
		"## Remediation",
		"Validate the target state before use.",
		"Platform: macOS",
		"Component: ImageIOXPCService",
		"Tested: 26A5425a",
	}, "\n"))
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "evidence", "runtime.txt"), "distinct victim runtime artifact\n")

	for i := 1; i <= maxQuarantineRepairAttempts; i++ {
		promoted, issues, err := runPackageQuarantineRepair(pkg, false)
		if err != nil {
			t.Fatalf("attempt %d: unexpected error: %v", i, err)
		}
		if promoted {
			t.Fatalf("attempt %d: promoted=%v with issues %v", i, promoted, issues)
		}
	}

	meta := readMeta(t, filepath.Join(pkg, packageQuarantineMetaFilename))
	if !meta.Terminal {
		t.Fatalf("missing PoC source blocker should terminal after %d attempts, meta=%+v", maxQuarantineRepairAttempts, meta)
	}
	if meta.Cause != "package-lint-blocker" {
		t.Fatalf("terminal cause=%q, want package-lint-blocker", meta.Cause)
	}
	if leadManifestTerminalHardWallFailureClasses[meta.Cause] {
		t.Fatalf("exhausted packaging repair recorded lead-terminal cause %q; packaging debt must never settle the lead", meta.Cause)
	}
	status := readPackageStatusFile(pkg)
	if strings.ToLower(strings.TrimSpace(status.Status)) != "hold" {
		t.Fatalf("terminal status=%q, want hold", status.Status)
	}
}

func TestPackageQuarantineRepairPromotesWhenLintClean(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "submissions", "quarantine", "1784000002-clean")
	if err := os.MkdirAll(filepath.Join(pkg, packageApplePayloadDir, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(pkg, "QUARANTINE_REASON.txt"), "legacy root report\n")
	writeTestFile(t, filepath.Join(pkg, "QUARANTINE_META.json"), `{"cause":"package-lint-blocker","trigger_rule":"legacy root report","package":"submissions/quarantine/1784000002-clean","evidence":["submissions/quarantine/1784000002-clean/QUARANTINE_REASON.txt"]}`+"\n")
	// A clean report plus a named runtime artifact lets package-lint pass.
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "REPORT.md"), strings.Join([]string{
		"## Worst-Case Impact",
		"Local privilege escalation via confused deputy.",
		"## Background",
		"XPC service accepts attacker-influenced path.",
		"## Root Cause",
		"Missing entitlement check.",
		"## Reproduction",
		"Run the attached PoC.",
		"## Evidence Map",
		"- evidence/sandboxed_crash.ips: Gate-0 runtime artifact",
		"## Remediation",
		"Validate caller entitlement.",
		"Platform: macOS",
		"Component: XPC",
		"Tested: 26.5.2",
	}, "\n"))
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "evidence", "sandboxed_crash.ips"), `{"procName":"victimd","exception":{"type":"EXC_BAD_ACCESS"}}`+"\n")

	promoted, issues, err := runPackageQuarantineRepair(pkg, false)
	if err != nil {
		t.Fatalf("repair clean package: %v", err)
	}
	if !promoted {
		t.Fatalf("expected promotion, got issues %v", issues)
	}

	dst := filepath.Join(dir, "submissions", "1784000002-clean")
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("expected package promoted to %s: %v", dst, err)
	}
	if _, err := os.Stat(pkg); !os.IsNotExist(err) {
		t.Fatalf("expected quarantine dir %s to be moved away", pkg)
	}
}

func TestPackageQuarantineRepairPreservesExistingStatusOnPromotion(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "submissions", "quarantine", "1784000006-held-clean")
	if err := os.MkdirAll(filepath.Join(pkg, packageApplePayloadDir, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(pkg, "QUARANTINE_REASON.txt"), "report text repaired while package still needs producer materialization\n")
	writeTestFile(t, filepath.Join(pkg, "QUARANTINE_META.json"), `{"cause":"bijective-evidence-mapping","trigger_rule":"report text","package":"submissions/quarantine/1784000006-held-clean","evidence":["submissions/quarantine/1784000006-held-clean/QUARANTINE_REASON.txt"]}`+"\n")
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "REPORT.md"), strings.Join([]string{
		"## Worst-Case Impact",
		"Local privilege escalation via confused deputy.",
		"## Background",
		"XPC service accepts attacker-influenced path.",
		"## Root Cause",
		"Missing entitlement check.",
		"## Reproduction",
		"The current package status tracks producer materialization before submission.",
		"## Evidence Map",
		"- evidence/runtime.txt: Gate-0 runtime artifact",
		"## Remediation",
		"Validate caller entitlement.",
		"Platform: macOS",
		"Component: XPC",
		"Tested: 26.5.2",
	}, "\n"))
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "evidence", "runtime.txt"), "distinct victim runtime artifact\n")
	writePackageStatusRecord(pkg, packageStatusRecord{
		Status:       "hold",
		Reason:       "missing-artifact",
		BlockerClass: "producer-materialization",
		Owner:        "autonomous",
		NextAction:   "materialize the missing producer before package upgrade",
		Note:         "preserve this typed hold",
		Lead:         "stable-lead-key",
	})

	promoted, issues, err := runPackageQuarantineRepair(pkg, false)
	if err != nil {
		t.Fatalf("repair held clean package: %v", err)
	}
	if !promoted {
		t.Fatalf("expected promotion, got issues %v", issues)
	}

	dst := filepath.Join(dir, "submissions", "1784000006-held-clean")
	status := readPackageStatusFile(dst)
	if status.Status != "hold" {
		t.Fatalf("promoted status=%q, want hold", status.Status)
	}
	if status.Reason != "missing-artifact" || status.BlockerClass != "producer-materialization" || status.Owner != "autonomous" {
		t.Fatalf("promoted status lost typed blockers: %+v", status)
	}
	if status.NextAction != "materialize the missing producer before package upgrade" || status.Note != "preserve this typed hold" || status.Lead != "stable-lead-key" {
		t.Fatalf("promoted status lost lifecycle fields: %+v", status)
	}
	if filepath.Dir(status.JSONPath) != dst {
		t.Fatalf("promoted json_path=%q, want under %s", status.JSONPath, dst)
	}
	raw, err := os.ReadFile(filepath.Join(dst, packageStatusJSONFilename))
	if err != nil {
		t.Fatalf("read promoted raw status: %v", err)
	}
	var rawStatus packageStatusRecord
	if err := json.Unmarshal(raw, &rawStatus); err != nil {
		t.Fatalf("unmarshal promoted raw status: %v", err)
	}
	if filepath.Dir(rawStatus.JSONPath) != dst || strings.Contains(rawStatus.JSONPath, string(filepath.Separator)+"quarantine"+string(filepath.Separator)) {
		t.Fatalf("raw promoted json_path=%q, want active package path under %s", rawStatus.JSONPath, dst)
	}
}

func TestPackageQuarantineRepairCreatesValidMetaWhenMissing(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "submissions", "quarantine", "1784000004-missing-meta")
	if err := os.MkdirAll(filepath.Join(pkg, packageApplePayloadDir), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(pkg, "QUARANTINE_REASON.txt"), "package-lint blocker: edit placeholder\n")
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "REPORT.md"), "One-line max impact: EDIT\n")

	_, issues, err := runPackageQuarantineRepair(pkg, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(issues) == 0 {
		t.Fatal("expected remaining issues")
	}
	meta := readMeta(t, filepath.Join(pkg, packageQuarantineMetaFilename))
	if meta.Cause != "package-lint-blocker" {
		t.Fatalf("missing meta should be initialized with cause package-lint-blocker, got %q", meta.Cause)
	}
	if meta.TriggerRule != "repair-attempt" {
		t.Fatalf("expected trigger_rule repair-attempt, got %q", meta.TriggerRule)
	}
	if meta.Package == "" || len(meta.Evidence) == 0 {
		t.Fatalf("package and evidence must be populated, got %+v", meta)
	}
	if meta.RepairAttempts != 1 {
		t.Fatalf("expected repair_attempts=1, got %d", meta.RepairAttempts)
	}
}

func TestPackageQuarantineRepairMigratesLegacyPayload(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "submissions", "quarantine", "1784000003-legacy")
	if err := os.MkdirAll(filepath.Join(pkg, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(pkg, "report.txt"), strings.Join([]string{
		"## Worst-Case Impact",
		"Local privilege escalation via confused deputy.",
		"## Background",
		"XPC service accepts attacker-influenced path.",
		"## Root Cause",
		"Missing entitlement check.",
		"## Reproduction",
		"Run the attached PoC.",
		"## Evidence Map",
		"- evidence/leak.ips: Gate-0 runtime artifact",
		"## Remediation",
		"Validate caller entitlement.",
		"Platform: macOS",
		"Component: XPC",
		"Tested: 26.5.2",
	}, "\n"))
	writeTestFile(t, filepath.Join(pkg, "README.txt"), "README for legacy package\n")
	writeTestFile(t, filepath.Join(pkg, "EVIDENCE_MANIFEST.txt"), "- evidence/leak.ips\n")
	writeTestFile(t, filepath.Join(pkg, "evidence", "leak.ips"), `{"procName":"victimd","exception":{"type":"EXC_BAD_ACCESS"}}`+"\n")

	promoted, issues, err := runPackageQuarantineRepair(pkg, false)
	if err != nil {
		t.Fatalf("repair legacy package: %v", err)
	}
	if !promoted {
		t.Fatalf("expected promotion after legacy migration, got issues %v", issues)
	}

	dst := filepath.Join(dir, "submissions", "1784000003-legacy")
	if _, err := os.Stat(dst); err != nil {
		t.Fatalf("expected package promoted to %s: %v", dst, err)
	}
	if _, err := os.Stat(filepath.Join(dst, packageApplePayloadDir, "REPORT.md")); err != nil {
		t.Fatalf("expected migrated apple/REPORT.md: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, packageApplePayloadDir, "README.txt")); err != nil {
		t.Fatalf("expected migrated apple/README.txt: %v", err)
	}
}

func readMeta(t *testing.T, path string) packageQuarantineMeta {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read meta: %v", err)
	}
	var meta packageQuarantineMeta
	if err := json.Unmarshal(body, &meta); err != nil {
		t.Fatalf("unmarshal meta: %v", err)
	}
	return meta
}
