package main

import (
	"bytes"
	"strings"
	"testing"
)

const swiftcVersionDrifted = `swift-driver version: 1.148.6 Apple Swift version 6.3.3 (swiftlang-6.3.3.1.3 clang-2100.1.1.101)
Target: arm64-apple-macosx28.0
`

const swiftcVersionAligned = `swift-driver version: 1.148.6 Apple Swift version 6.3.3 (swiftlang-6.3.3.1.3 clang-2100.1.1.101)
Target: arm64-apple-macosx26.0
`

func probeFromSwiftcVersion(tool, out string) pocToolchainProbe {
	row := pocToolchainProbe{Tool: tool, Triple: parsePoCToolchainTriple(out)}
	row.Arch, row.Deployment = splitPoCTargetTriple(row.Triple)
	return row
}

// RED: the exact 2026-08-23 runtime-host.example shape. Host macOS 27.0, SDK 26.5, swiftc defaulting to
// macosx28.0. Every signed .app built this way is refused by LaunchServices with -10825 before
// launch, which the loop banked four times as failure_class=invalid-command.
func TestPoCDeploymentTargetFlagsToolchainNewerThanHost(t *testing.T) {
	report := evaluatePoCDeploymentTarget("27.0", "26.5", []pocToolchainProbe{
		probeFromSwiftcVersion("swiftc", swiftcVersionDrifted),
	})
	if report.OK {
		t.Fatalf("expected drift to be reported, got OK with detail %q", report.Detail)
	}
	if len(report.Offenders) != 1 || report.Offenders[0].Tool != "swiftc" {
		t.Fatalf("expected swiftc offender, got %+v", report.Offenders)
	}
	// Remedy must be runnable on the host AND buildable against the installed SDK: min(27.0, 26.5).
	if report.Remedy != "-target arm64-apple-macos26.5" {
		t.Fatalf("expected SDK-capped remedy, got %q", report.Remedy)
	}
	if !strings.Contains(report.Detail, "-10825") {
		t.Fatalf("detail must name the LaunchServices error operators will actually see: %q", report.Detail)
	}
}

// Opposite edge: a toolchain at or below the host ceiling must NOT raise a false blocker, or the
// guard becomes noise on every healthy host and gets ignored.
func TestPoCDeploymentTargetAcceptsToolchainWithinHostCeiling(t *testing.T) {
	for _, deployment := range []string{swiftcVersionAligned, "Target: arm64-apple-macosx27.0\n"} {
		report := evaluatePoCDeploymentTarget("27.0", "26.5", []pocToolchainProbe{
			probeFromSwiftcVersion("swiftc", deployment),
		})
		if !report.OK {
			t.Fatalf("expected %q to pass, got %q", strings.TrimSpace(deployment), report.Detail)
		}
		if report.Remedy != "" {
			t.Fatalf("passing host must not emit a remedy, got %q", report.Remedy)
		}
		if len(report.Offenders) != 0 {
			t.Fatalf("passing host must not list offenders, got %+v", report.Offenders)
		}
	}
}

// A host running NEWER than the toolchain SDK is normal after an OS bump; the ceiling then comes
// from the SDK and the guard must still pass rather than demand an impossible target.
func TestPoCDeploymentTargetCeilingPrefersLowerOfHostAndSDK(t *testing.T) {
	report := evaluatePoCDeploymentTarget("28.0", "26.5", []pocToolchainProbe{
		probeFromSwiftcVersion("swiftc", "Target: arm64-apple-macosx26.5\n"),
	})
	if !report.OK {
		t.Fatalf("expected pass, got %q", report.Detail)
	}
	if report.Ceiling != "26.5" {
		t.Fatalf("expected ceiling 26.5, got %q", report.Ceiling)
	}
}

// Must-still-fail guard: an unprobeable host version may not be silently reported as healthy
// drift-free, and may not fabricate a remedy out of nothing.
func TestPoCDeploymentTargetSkipsWithoutHostVersion(t *testing.T) {
	report := evaluatePoCDeploymentTarget("", "26.5", []pocToolchainProbe{
		probeFromSwiftcVersion("swiftc", swiftcVersionDrifted),
	})
	if report.Remedy != "" {
		t.Fatalf("must not fabricate a remedy without a host version, got %q", report.Remedy)
	}
	if !strings.Contains(report.Detail, "skipped") {
		t.Fatalf("expected an explicit skip detail, got %q", report.Detail)
	}
}

func TestSplitPoCTargetTripleRejectsNonProductVersions(t *testing.T) {
	cases := map[string]string{
		"arm64-apple-macosx28.0":   "28.0",
		"arm64-apple-macos26.5":    "26.5",
		"arm64-apple-darwin25.4.0": "",
		"arm64-apple-ios18.0":      "",
		"":                         "",
		"garbage":                  "",
	}
	for triple, want := range cases {
		_, got := splitPoCTargetTriple(triple)
		if got != want {
			t.Fatalf("triple %q: want version %q, got %q", triple, want, got)
		}
	}
}

func TestCompareDottedVersionsTreatsMissingComponentsAsZero(t *testing.T) {
	if compareDottedVersions("27", "27.0") != 0 {
		t.Fatal("27 must equal 27.0")
	}
	if compareDottedVersions("26.5", "26.10") >= 0 {
		t.Fatal("26.5 must sort below 26.10 numerically, not lexically")
	}
	if compareDottedVersions("28.0", "27.9") <= 0 {
		t.Fatal("28.0 must sort above 27.9")
	}
}

// admission-scan is the recipe surface a blocked lead is routed to, so the typed fields must be
// present there, not only in doctor.
func TestAdmissionScanEmitsDeploymentTargetFieldsWhenHostInventorySkipped(t *testing.T) {
	var buf bytes.Buffer
	admissionPrintPoCDeploymentTarget(&buf, false)
	if !strings.Contains(buf.String(), "poc_deployment_target_probe=skipped") {
		t.Fatalf("expected explicit skip marker, got %q", buf.String())
	}
}

// Doctor severity must distinguish a standing beta-toolchain hazard (remedy already published;
// warning forever would make every self-audit cycle red for something the loop cannot change)
// from an unprobeable host, where no ceiling and no remedy can be derived at all.
func TestPoCDeploymentTargetProbedSeparatesHazardFromBlindHost(t *testing.T) {
	hazard := evaluatePoCDeploymentTarget("27.0", "26.5", []pocToolchainProbe{
		probeFromSwiftcVersion("swiftc", swiftcVersionDrifted),
	})
	if hazard.OK {
		t.Fatal("drift must still be reported as not-OK so admission-scan emits poc_deployment_target_ok=0")
	}
	if !hazard.Probed {
		t.Fatal("a measured host must count as probed")
	}

	blind := evaluatePoCDeploymentTarget("", "26.5", []pocToolchainProbe{
		probeFromSwiftcVersion("swiftc", swiftcVersionDrifted),
	})
	if blind.Probed {
		t.Fatal("an unmeasurable host must not count as probed")
	}
}
