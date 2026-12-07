package learning

import (
	"testing"
)

func withPatchSufficiencyTempRoot(t *testing.T) {
	t.Helper()
	SetDataRoot(t.TempDir())
}

func TestRecordPatchSufficiencyRequiresBuild(t *testing.T) {
	withPatchSufficiencyTempRoot(t)
	_, err := RecordPatchSufficiency(PatchSufficiencyRecord{Lead: "l", Verdict: "sufficient", PatchPresent: true, IncompleteFixSwept: true})
	if err == nil {
		t.Fatal("a patch-sufficiency row with no build must be rejected (prior-build check != current target)")
	}
}

func TestSufficientVerdictRequiresBothChecks(t *testing.T) {
	withPatchSufficiencyTempRoot(t)
	// patch-present only, no incomplete-fix sweep -> cannot be sufficient
	if _, err := RecordPatchSufficiency(PatchSufficiencyRecord{Lead: "l", TargetBuild: "26A434", Verdict: "sufficient", PatchPresent: true}); err == nil {
		t.Fatal("verdict=sufficient without incomplete-fix-swept must be rejected")
	}
	if _, err := RecordPatchSufficiency(PatchSufficiencyRecord{Lead: "l", TargetBuild: "26A434", Verdict: "sufficient", IncompleteFixSwept: true}); err == nil {
		t.Fatal("verdict=sufficient without patch-present must be rejected")
	}
}

func TestPatchSufficiencyVerifiedIsBuildExact(t *testing.T) {
	withPatchSufficiencyTempRoot(t)
	if _, err := RecordPatchSufficiency(PatchSufficiencyRecord{Lead: "browser-webcontent", TargetBuild: "26A428", Verdict: "sufficient", PatchPresent: true, IncompleteFixSwept: true}); err != nil {
		t.Fatalf("record: %v", err)
	}
	if ok, _ := PatchSufficiencyVerified("browser-webcontent", "26A434"); ok {
		t.Fatal("a sufficient row on 26A428 must NOT clear the gate on 26A434 (appleworm-pass-provenance)")
	}
	if ok, _ := PatchSufficiencyVerified("browser-webcontent", "26A428"); !ok {
		t.Fatal("the sufficient row must clear the gate on its own build")
	}
}

func TestGateAppliesToCVEKeyOrDisposition(t *testing.T) {
	if !PatchSufficiencyGateApplies("apple-cve-cve-2026-64698-macos-26-6-cd9660", false) {
		t.Fatal("a CVE-id lead key must be auto-gated")
	}
	if !PatchSufficiencyGateApplies("browser-webcontent", true) {
		t.Fatal("a declared patched-dup disposition must be gated")
	}
	if PatchSufficiencyGateApplies("browser-webcontent", false) {
		t.Fatal("a non-CVE key with no disposition is handled by the reconciler, not this predicate")
	}
}

func TestSubmitEscalationGatedRefusesUnverifiedCVELead(t *testing.T) {
	withPatchSufficiencyTempRoot(t)
	OpenEscalation("apple-cve-cve-2026-64698-macos-26-6-cd9660", "cd9660", "", "")
	ok, reason := SubmitEscalationGated("apple-cve-cve-2026-64698-macos-26-6-cd9660", "OE123", "patched", "26A434", false)
	if ok {
		t.Fatal("a CVE-key lead must not retire without a sufficient current-build patch-sufficiency row")
	}
	if reason == "" || reason[:len("patch-sufficiency")] != "patch-sufficiency" {
		t.Fatalf("refusal must be the typed patch-sufficiency reason, got %q", reason)
	}
	// record the check, then the gate opens
	if _, err := RecordPatchSufficiency(PatchSufficiencyRecord{Lead: "apple-cve-cve-2026-64698-macos-26-6-cd9660", TargetBuild: "26A434", Verdict: "sufficient", PatchPresent: true, IncompleteFixSwept: true}); err != nil {
		t.Fatalf("record: %v", err)
	}
	if ok, _ := SubmitEscalationGated("apple-cve-cve-2026-64698-macos-26-6-cd9660", "OE123", "patched", "26A434", false); !ok {
		t.Fatal("with a sufficient current-build row the lead must retire")
	}
}
