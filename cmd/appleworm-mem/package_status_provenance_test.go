package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// 2026-11-05: hunter cycles 72/73 suppressed three duplicate KTX packages with
// `package-status -status suppressed` and no -reason. The CLI default (operator-set) and
// inferPackageStatusOwner(operator-set)=operator recorded every one of them as an operator
// decision, indistinguishable from a human verdict, and immune to lint auto-downgrade.

func TestPackageStatusCLIActorProvenanceHunterDefaultIsAutonomous(t *testing.T) {
	got, err := packageStatusCLIActorProvenance("cycle-72-1793868785703", packageStatusReasonOperatorSet, false, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Reason != packageStatusReasonAutonomousSet {
		t.Fatalf("hunter-cycle default reason = %q, want %q", got.Reason, packageStatusReasonAutonomousSet)
	}
	if len(got.Warnings) != 0 {
		t.Fatalf("an implicit default must not warn: %v", got.Warnings)
	}
}

func TestPackageStatusCLIActorProvenanceHunterExplicitOperatorSetIsRewritten(t *testing.T) {
	got, err := packageStatusCLIActorProvenance("cycle-73-1793868800000", packageStatusReasonOperatorSet, true, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Reason != packageStatusReasonAutonomousSet || len(got.Warnings) == 0 {
		t.Fatalf("explicit operator-set from a hunter cycle must be recorded as %s with a warning: %+v", packageStatusReasonAutonomousSet, got)
	}
}

func TestPackageStatusCLIActorProvenanceInteractiveDefaultUnchanged(t *testing.T) {
	got, err := packageStatusCLIActorProvenance("", packageStatusReasonOperatorSet, false, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Reason != packageStatusReasonOperatorSet || len(got.Warnings) != 0 {
		t.Fatalf("outside a hunter cycle the operator-set default must be preserved: %+v", got)
	}
}

func TestPackageStatusCLIActorProvenanceHunterTypedReasonKept(t *testing.T) {
	got, err := packageStatusCLIActorProvenance("cycle-72-1", "chain-upgrade-artifact-captured", true, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Reason != "chain-upgrade-artifact-captured" {
		t.Fatalf("a typed non-operator reason must pass through unchanged, got %q", got.Reason)
	}
}

func TestPackageStatusCLIActorProvenanceHunterCannotRecordOperatorClaim(t *testing.T) {
	if _, err := packageStatusCLIActorProvenance("cycle-72-1", "", false, "operator", "operator-claimed", "user"); err == nil {
		t.Fatal("a hunter cycle must not be able to record owner_reason=operator-claimed")
	}
}

func TestPackageStatusCLIActorProvenanceHunterEscalationNamesTheCycle(t *testing.T) {
	got, err := packageStatusCLIActorProvenance("cycle-9-1793860000000", "", false, "operator", "hardware", "user")
	if err != nil {
		t.Fatal(err)
	}
	if got.OwnerSetBy != "hunter:cycle-9-1793860000000" {
		t.Fatalf("operator-ownership escalation from a hunter cycle must be attributed to the cycle, got %q", got.OwnerSetBy)
	}
	if len(got.Warnings) == 0 {
		t.Fatal("overriding an explicit owner-set-by must warn")
	}
}

func TestPackageStatusAutonomousSetReasonPersistsAutonomousOwner(t *testing.T) {
	dir := t.TempDir()
	rec := writePackageStatusRecord(dir, packageStatusRecord{Status: "suppressed", Reason: packageStatusReasonAutonomousSet, Note: "duplicate of canonical package"})
	if rec.Owner != "autonomous" {
		t.Fatalf("a hunter-written suppression must persist owner=autonomous, got %q", rec.Owner)
	}
}

func TestPackageAutoResolveDowngradesAutonomousSetReadyPackage(t *testing.T) {
	dir := t.TempDir()
	writePackageStatusRecord(dir, packageStatusRecord{Status: "triage-ready", Reason: packageStatusReasonAutonomousSet, Note: "hunter promotion"})
	if auto := packageAutoResolveProblematicStatus(dir, []string{"package zip: missing root submission ZIP"}); auto == "" {
		t.Fatal("a hunter-set ready status must stay subject to lint auto-downgrade")
	}
	if got := readPackageStatusFile(dir); got.Status == "triage-ready" {
		t.Fatalf("status not downgraded: %+v", got)
	}
}

func TestCmdPackageStatusInHunterCycleRecordsAutonomousSuppression(t *testing.T) {
	t.Setenv("APPLEWORM_WORKER", "cycle-73-1793868969000")
	dir := t.TempDir()
	cmdPackageStatus([]string{"-dir", dir, "-status", "suppressed", "-note", "duplicate of canonical package"})
	raw, err := os.ReadFile(filepath.Join(dir, packageStatusJSONFilename))
	if err != nil {
		t.Fatal(err)
	}
	var rec packageStatusRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Reason != packageStatusReasonAutonomousSet || rec.Owner != "autonomous" {
		t.Fatalf("hunter-cycle CLI suppression recorded reason=%q owner=%q, want %s/autonomous", rec.Reason, rec.Owner, packageStatusReasonAutonomousSet)
	}
}
