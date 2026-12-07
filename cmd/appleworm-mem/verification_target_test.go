package main

import (
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/labresources"
)

func pinnedLabResources(version, build string) labresources.Resources {
	res := labresources.Resources{}
	res.Tart.SIPOnBase = "macos-26.6-25g72-sipon"
	res.Tart.SIPOffBase = "macos-26.6-25g72-sipoff"
	res.Tart.ProtectedBases = []string{"macos-26.6-25g72-sipon", "macos-26.6-25g72-sipoff"}
	res.Tart.Bases = []labresources.Base{
		{Name: "macos-26.6-25g72-sipon", MacOSVersion: "26.6", Build: "25G72", SIP: "on", Role: "cve-victim", Status: "protected"},
		{Name: "macos-26.6-25g72-sipoff", MacOSVersion: "26.6", Build: "25G72", SIP: "off", Role: "verify-sipoff", Status: "protected"},
	}
	if version != "" || build != "" {
		res.Tart.VerificationTarget = labresources.VerificationTarget{
			MacOSVersion: version,
			Build:        build,
			Reason:       "host staged on a beta for variant diffing",
		}
	}
	return res
}

// The host upgrade to a developer beta must not invalidate the shipping-release SIP
// bases: with the pin set, verify-vm still admits them.
func TestVerifyVMVerificationTargetPinWinsOverBetaHost(t *testing.T) {
	lab := pinnedLabResources("26.6", "25G72")
	host := doctorHostOS{Version: "27.0", Build: "26A5388g"}

	target := verifyVMVerificationTarget(lab, host)
	if target.Version != "26.6" || target.Build != "25G72" {
		t.Fatalf("pinned target = %s/%s, want 26.6/25G72", target.Version, target.Build)
	}

	meta, ok := tartBaseMetadata(lab, "macos-26.6-25g72-sipon")
	if !ok {
		t.Fatal("expected tart.bases metadata for the SIP-on base")
	}
	if err := verifyVMBaseMetadataHostExact("macos-26.6-25g72-sipon", meta, target); err != nil {
		t.Fatalf("pinned shipping base must stay admissible: %v", err)
	}
}

// With no pin the original host-exact behaviour is preserved exactly.
func TestVerifyVMVerificationTargetFallsBackToHost(t *testing.T) {
	lab := pinnedLabResources("", "")
	host := doctorHostOS{Version: "27.0", Build: "26A5388g"}

	target := verifyVMVerificationTarget(lab, host)
	if target != host {
		t.Fatalf("unpinned target = %+v, want the live host %+v", target, host)
	}

	meta, ok := tartBaseMetadata(lab, "macos-26.6-25g72-sipon")
	if !ok {
		t.Fatal("expected tart.bases metadata for the SIP-on base")
	}
	if err := verifyVMBaseMetadataHostExact("macos-26.6-25g72-sipon", meta, target); err == nil {
		t.Fatal("without a pin a 26.6 base must not be admissible on a 27.0 host")
	}
}

// A half-filled pin must not widen what counts as target-exact.
func TestVerifyVMVerificationTargetIgnoresPartialPin(t *testing.T) {
	lab := pinnedLabResources("26.6", "")
	host := doctorHostOS{Version: "27.0", Build: "26A5388g"}

	if target := verifyVMVerificationTarget(lab, host); target != host {
		t.Fatalf("partial pin must fall back to the host, got %+v", target)
	}
}

func TestTartVMHealthReportsPinAndAdmitsPinnedBases(t *testing.T) {
	lab := pinnedLabResources("26.6", "25G72")
	inv := tartVMInventory{Names: map[string]bool{
		"macos-26.6-25g72-sipon":  true,
		"macos-26.6-25g72-sipoff": true,
	}}
	host := doctorHostOS{Version: "27.0", Build: "26A5388g"}

	_, _, detail := tartVMHealthFromInventory(lab, inv, host)

	if !strings.Contains(detail, "verification-target=26.6/25G72 (pinned)") {
		t.Fatalf("doctor must surface the pin, got %q", detail)
	}
	if strings.Contains(detail, "!= target") {
		t.Fatalf("pinned bases must not be reported as target mismatches, got %q", detail)
	}
	if strings.Contains(detail, "unselected/stale") {
		t.Fatalf("pinned bases must not be reported as stale, got %q", detail)
	}
}
