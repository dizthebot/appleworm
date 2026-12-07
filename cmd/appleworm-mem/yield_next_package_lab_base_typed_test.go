package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// A package hold that names the exact Tart base it needs (required_base / required_build) is waiting on a lab
// resource whatever its blocker_class says. The resolver used to admit only blocker_class=lab-base-absent, so a
// SIP-on proof hold (blocker_class=sip-on-proof, reason=lab-resource-hardwall, required_base=<sipon base>) fell
// through to the hold suppressor and never re-entered the queue once the base was materialized. Measured on the
// runtime host 2026-10-30: macos-27.2-26b118-sipon present, yet the ImageIO ETC heap-OOB-write package and the
// DocRev volfs package (both typed that way) were absent from all 200 served rows.
func labBaseTypedFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeYieldNextLabResources(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-14","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{"version":1,"nodes":[]}`)
	writeTestFile(t, filepath.Join(dir, "intel.json"), researchIntelFixture(""))
	writeTestFile(t, filepath.Join(dir, "rewards.json"), bountyRewardsFixture(""))
	return dir
}

func sipOnProofHold(base, build string) packageStatusRecord {
	return packageStatusRecord{
		Status:        "hold",
		Reason:        "lab-resource-hardwall",
		BlockerClass:  "sip-on-proof",
		Owner:         "autonomous",
		NextAction:    "run scripts/tart-base-refresh.sh (overseer-owned) to materialize " + base + ", then re-run the capture on that base",
		RequiredBase:  base,
		RequiredBuild: build,
		RequiredSIP:   "on",
	}
}

func packageItemFor(items []yieldNextItem, pkg string) (yieldNextItem, bool) {
	for _, item := range items {
		if item.PackageDir == pkg {
			return item, true
		}
	}
	return yieldNextItem{}, false
}

func TestYieldNextReopensSipOnProofHoldWhenTypedBaseRegistered(t *testing.T) {
	dir := labBaseTypedFixture(t)
	pkg := filepath.Join(dir, "submissions", "imageio-etc-sip-on-proof")
	writeCleanPackageFixture(t, pkg)
	// No tier keyword, so packageRewardCeiling prices it at 25000, under the default 100000 MinReward: the live
	// ImageIO package's ceiling, which the hold-package min-reward gate dropped even though one VM capture ships it.
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "REPORT.md"), "# Finding\n\nHeap out-of-bounds write in a system XPC service texture decoder.\n")
	if got := packageRewardCeiling(readPackageText(pkg)); got >= 100000 {
		t.Fatalf("fixture must sit under the default MinReward, ceiling=%d", got)
	}
	writePackageStatusRecord(pkg, sipOnProofHold("macos-27.0.1-26a434-sipon", "26A434"))

	for _, autonomous := range []bool{false, true} {
		items := yieldNextItems(yieldNextOptions{Limit: 8, MinReward: 100000, StaleDays: 3, PackageRoot: filepath.Join(dir, "submissions"), Autonomous: autonomous})
		got, ok := packageItemFor(items, pkg)
		if !ok {
			t.Fatalf("autonomous=%v: a sip-on-proof hold whose typed base is registered must re-enter the queue, got %+v", autonomous, items)
		}
		if got.Kind != "package-upgrade" || got.BlockerReason != "lab-base-resolved" {
			t.Fatalf("autonomous=%v: registered required_base must resolve the hold to verification work, got %+v", autonomous, got)
		}
		if !strings.Contains(got.NextCommand, "verify-vm -base macos-27.0.1-26a434-sipon") {
			t.Fatalf("autonomous=%v: next command must drive the exact registered base, got %q", autonomous, got.NextCommand)
		}
	}
}

func TestYieldNextKeepsSipOnProofHoldVisibleWhenTypedBaseMissing(t *testing.T) {
	dir := labBaseTypedFixture(t)
	pkg := filepath.Join(dir, "submissions", "docrev-sip-on-proof")
	writeCleanPackageFixture(t, pkg)
	writePackageStatusRecord(pkg, sipOnProofHold("macos-27.9-26z999-sipon", "26Z999"))

	items := yieldNextItems(yieldNextOptions{Limit: 8, MinReward: 100000, StaleDays: 3, PackageRoot: filepath.Join(dir, "submissions")})
	got, ok := packageItemFor(items, pkg)
	if !ok {
		t.Fatalf("a sip-on-proof hold on an unregistered base must stay visible, parked on resource production, got %+v", items)
	}
	if got.BlockerReason != "lab-base-absent" || got.FailureSubtype != "lab-base-absent" {
		t.Fatalf("an unregistered required_base must park as typed lab-base-absent, got %+v", got)
	}
}

func TestYieldNextLeavesUntypedSipOnProofHoldToTheHoldLane(t *testing.T) {
	dir := labBaseTypedFixture(t)
	pkg := filepath.Join(dir, "submissions", "untyped-sip-on-proof")
	writeCleanPackageFixture(t, pkg)
	rec := sipOnProofHold("", "")
	writePackageStatusRecord(pkg, rec)

	items := yieldNextItems(yieldNextOptions{Limit: 8, MinReward: 100000, StaleDays: 3, PackageRoot: filepath.Join(dir, "submissions")})
	if got, ok := packageItemFor(items, pkg); ok && strings.HasPrefix(got.BlockerReason, "lab-base") {
		t.Fatalf("a hold with no typed lab-base requirement is not a lab-base hold, got %+v", got)
	}
}
