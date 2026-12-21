package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/labresources"
)

const sweepHostBuild = "26C5056a"
const sweepHostBase = "macos-27.3-26c5056a-sipon"

// sweepEnv pins the host build, a lab inventory (one registered historical base) and an
// empty seed state, and points the learning ledgers at a temp dir.
func sweepEnv(t *testing.T) (learningDir string) {
	t.Helper()
	tmp := t.TempDir()
	cfg := `
version: 1
tart:
  clone_prefix: appleworm-vm
  sip_off_base: macos-27.2-26b118-sipoff
  sip_on_base: macos-27.2-26b118-sipon
  protected_bases: [macos-27.2-26b118-sipoff, macos-27.2-26b118-sipon]
  bases:
    - {name: macos-27.2-26b118-sipon, macos_version: "27.2", build: 26B118, sip: "on"}
`
	cfgPath := filepath.Join(tmp, "lab-resources.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(labresources.EnvConfigPath, cfgPath)
	t.Setenv(labresources.EnvHostVersion, "27.3")
	t.Setenv(labresources.EnvHostBuild, sweepHostBuild)
	t.Setenv(labresources.EnvSelfAuditState, filepath.Join(tmp, "no-state.json"))
	learningDir = filepath.Join(tmp, "learning")
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	return learningDir
}

func sweepPackage(t *testing.T, root, name string, rec packageStatusRecord) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// owner=external is explicit: the hunter-written strand.
	writePackageStatusRecord(dir, rec)
	return dir
}

func strandedRecord() packageStatusRecord {
	return packageStatusRecord{
		Status: "hold", BlockerClass: "lab-base-absent", Owner: "external",
		NextAction:    "produce base",
		RequiredBuild: "26C62", RequiredBase: "macos-27.3-26c62-sipon", RequiredSIP: "on",
	}
}

func readSweepEvents(t *testing.T, learningDir string) []map[string]any {
	t.Helper()
	f, err := os.Open(filepath.Join(learningDir, "package_readiness_events.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) == nil && m["event"] == packageReadinessEventUnstageableDowngrade {
			out = append(out, m)
		}
	}
	return out
}

func TestSweepUnstageableDowngradesStrandedPackage(t *testing.T) {
	learningDir := sweepEnv(t)
	root := t.TempDir()
	stranded := sweepPackage(t, root, "1-stranded", strandedRecord())
	registered := sweepPackage(t, root, "2-registered", packageStatusRecord{
		Status: "hold", BlockerClass: "lab-base-absent", Owner: "external", NextAction: "x",
		RequiredBuild: "26B118", RequiredBase: "macos-27.2-26b118-sipon", RequiredSIP: "on"})
	hostExact := sweepPackage(t, root, "3-hostbuild", packageStatusRecord{
		Status: "hold", BlockerClass: "lab-base-absent", Owner: "external", NextAction: "x",
		RequiredBuild: sweepHostBuild, RequiredBase: sweepHostBase, RequiredSIP: "on"})
	beforeRegistered, beforeHost := readPackageStatusFile(registered), readPackageStatusFile(hostExact)

	// Report-only: nothing mutates.
	res := sweepUnstageablePackages(root, false)
	if len(res.Stranded) != 1 || res.Stranded[0].Dir != stranded {
		t.Fatalf("report-only: want exactly the stranded package flagged, got %+v", res.Stranded)
	}
	if got := readPackageStatusFile(stranded); got.RequiredBuild != "26C62" || got.Owner != "external" {
		t.Fatalf("report-only mutated the package: %+v", got)
	}

	res = sweepUnstageablePackages(root, true)
	if len(res.Downgraded) != 1 || len(res.Errors) != 0 {
		t.Fatalf("apply: downgraded=%v errors=%v", res.Downgraded, res.Errors)
	}
	got := readPackageStatusFile(stranded)
	if got.RequiredBuild != sweepHostBuild || got.RequiredBase != sweepHostBase || got.RequiredSIP != "on" {
		t.Errorf("required_* not retargeted to host SIP-on base: %+v", got)
	}
	if got.Owner != "autonomous" {
		t.Errorf("owner=%q want autonomous", got.Owner)
	}
	if got.Status != "hold" {
		t.Errorf("status=%q want hold", got.Status)
	}
	if packageBlockerClassCategories[got.BlockerClass] != "vm-actionable" {
		t.Errorf("blocker_class=%q is not vm-actionable", got.BlockerClass)
	}
	if got.Reason != packageStatusReasonRequiredBaseUnstageable {
		t.Errorf("reason=%q want %q", got.Reason, packageStatusReasonRequiredBaseUnstageable)
	}
	if n := len(readSweepEvents(t, learningDir)); n != 1 {
		t.Fatalf("want exactly one typed event, got %d", n)
	}

	// Idempotent: second run is a no-op (no re-flag, no new event, no rewrite).
	res = sweepUnstageablePackages(root, true)
	if len(res.Stranded) != 0 || len(res.Downgraded) != 0 {
		t.Errorf("second run not a no-op: %+v", res)
	}
	if n := len(readSweepEvents(t, learningDir)); n != 1 {
		t.Errorf("second run appended events: %d", n)
	}
	if after := readPackageStatusFile(registered); after != beforeRegistered {
		t.Errorf("registered-base package was touched")
	}
	if after := readPackageStatusFile(hostExact); after != beforeHost {
		t.Errorf("host-build package was touched")
	}
}

func TestSweepLeavesJustifiedRequiredBuildHeld(t *testing.T) {
	learningDir := sweepEnv(t)
	root := t.TempDir()
	rec := strandedRecord()
	rec.Lead = "cve-2026-99999-example-lead"
	dir := sweepPackage(t, root, "1-justified", rec)
	if _, err := learning.RecordPatchSufficiency(learning.PatchSufficiencyRecord{
		Lead: rec.Lead, CVE: "CVE-2026-99999", TargetBuild: "26C62",
		PatchPresent: true, IncompleteFixSwept: true, Verdict: "sufficient",
	}); err != nil {
		t.Fatal(err)
	}

	res := sweepUnstageablePackages(root, true)
	if len(res.Downgraded) != 0 {
		t.Fatalf("justified package must not be downgraded: %+v", res.Downgraded)
	}
	if len(res.Justified) != 1 || res.Justified[0].Dir != dir {
		t.Fatalf("justified package must be surfaced: %+v", res)
	}
	got := readPackageStatusFile(dir)
	if got.RequiredBuild != "26C62" || got.RequiredBase != "macos-27.3-26c62-sipon" || got.Status != "hold" {
		t.Errorf("justified requirement was altered: %+v", got)
	}
	if got.Owner == "autonomous" {
		t.Errorf("justified hold must stay operator-gated, owner=%q", got.Owner)
	}
	if got.Reason != packageStatusReasonNeedsSeedFinalTransition {
		t.Errorf("reason=%q want %q", got.Reason, packageStatusReasonNeedsSeedFinalTransition)
	}
	if n := len(readSweepEvents(t, learningDir)); n != 0 {
		t.Errorf("justified hold must not emit a downgrade event, got %d", n)
	}
	// Idempotent surfacing.
	before := readPackageStatusFile(dir)
	sweepUnstageablePackages(root, true)
	if after := readPackageStatusFile(dir); after != before {
		t.Errorf("second apply rewrote the justified package")
	}
}

func TestSweepLeavesOperatorSetRequirementHeld(t *testing.T) {
	sweepEnv(t)
	root := t.TempDir()
	rec := strandedRecord()
	rec.Reason = packageStatusReasonOperatorSet
	dir := sweepPackage(t, root, "1-operator", rec)

	res := sweepUnstageablePackages(root, true)
	if len(res.Downgraded) != 0 || len(res.Stranded) != 0 {
		t.Fatalf("operator-set requirement must never be retargeted: %+v", res)
	}
	if len(res.Justified) != 1 || res.Justified[0].Dir != dir {
		t.Fatalf("operator-set requirement must be surfaced as justified: %+v", res)
	}
	if got := readPackageStatusFile(dir); got.RequiredBuild != "26C62" || got.RequiredBase != "macos-27.3-26c62-sipon" {
		t.Errorf("operator-set requirement altered: %+v", got)
	}
}
