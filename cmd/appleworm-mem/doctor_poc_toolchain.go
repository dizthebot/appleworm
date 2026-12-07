package main

import (
	"strconv"
	"strings"
	"time"
)

// PoC deployment-target admission guard.
//
// A signed App-Sandbox `.app` whose Mach-O LC_BUILD_VERSION `minos` is NEWER than the running
// OS is refused by LaunchServices with kLSIncompatibleSystemVersionErr (-10825) *before the
// process ever starts*. The victim never launches, no container HOME is created, no marker file
// is written, and the cycle banks failure_class=invalid-command with TARGET_TRIGGER_SENT=0 —
// while signing, entitlements and Info.plist all validate, so every diagnostic points away from
// the real cause.
//
// Observed 2026-08-23 on runtime-host.example (macOS 27.0 / 26A5416b): the installed Swift toolchain
// reports `Target: arm64-apple-macosx28.0`, so a default `swiftc` invocation stamps minos 28.0
// onto every PoC while the host runs 27.0. Four consecutive invalid-command observations on
// apple-cve-cve-2025-24116-macos-14-7-3-launchservices were this and nothing else. `clang`
// defaults to the SDK version (26.5) and is unaffected, and MACOSX_DEPLOYMENT_TARGET does NOT
// override swiftc — only an explicit `-target <arch>-apple-macos<version>` does.
//
// This is a whole-class blocker for App-Sandbox admission, which is the standard Gate-0 proof
// path for the sandbox-escape / TCC / privacy tiers. Both consumers below key off the same pure
// comparator so the drift is caught the next time either the host OS or Xcode moves:
//   - `appleworm-mem doctor` warns with the exact remedy flag,
//   - `appleworm-mem admission-scan -kind signing-profile` emits it as typed fields, because that is
//     the "measured-good executable recipe" a blocked lead is routed to.
//
// Nothing is hardcoded: the host version, the SDK version and each toolchain's default target
// are all probed at runtime, and the remedy version is derived as min(host, sdk).

type pocToolchainProbe struct {
	Tool       string
	Triple     string
	Arch       string
	Deployment string
	Err        string
}

type pocDeploymentTargetReport struct {
	HostVersion string
	SDKVersion  string
	Ceiling     string
	OK          bool
	// Probed is false when the host macOS version could not be measured, in which case no ceiling
	// and no remedy can be derived and the guard has nothing to publish.
	Probed    bool
	Rows      []pocToolchainProbe
	Offenders []pocToolchainProbe
	Remedy    string
	Detail    string
}

// parsePoCToolchainTriple extracts the `Target: <triple>` line emitted by `swiftc -version`.
func parsePoCToolchainTriple(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Target:") {
			continue
		}
		return strings.TrimSpace(strings.TrimPrefix(line, "Target:"))
	}
	return ""
}

// splitPoCTargetTriple returns the arch and the macOS deployment version encoded in a triple such
// as `arm64-apple-macosx28.0`. A non-macOS or unversioned triple yields an empty version.
func splitPoCTargetTriple(triple string) (string, string) {
	triple = strings.TrimSpace(triple)
	if triple == "" {
		return "", ""
	}
	parts := strings.Split(triple, "-")
	if len(parts) < 3 {
		return "", ""
	}
	arch := parts[0]
	osPart := parts[2]
	for _, prefix := range []string{"macosx", "macos", "darwin"} {
		if !strings.HasPrefix(osPart, prefix) {
			continue
		}
		version := strings.TrimPrefix(osPart, prefix)
		if prefix == "darwin" {
			// darwin kernel versions are not macOS product versions; refuse to guess.
			return arch, ""
		}
		if version == "" {
			return arch, ""
		}
		return arch, version
	}
	return arch, ""
}

// compareDottedVersions returns -1, 0 or 1 comparing two dotted numeric version strings.
// Missing components compare as zero, so "27" == "27.0".
func compareDottedVersions(a, b string) int {
	aParts := strings.Split(strings.TrimSpace(a), ".")
	bParts := strings.Split(strings.TrimSpace(b), ".")
	n := len(aParts)
	if len(bParts) > n {
		n = len(bParts)
	}
	for i := 0; i < n; i++ {
		av, bv := 0, 0
		if i < len(aParts) {
			av, _ = strconv.Atoi(strings.TrimSpace(aParts[i]))
		}
		if i < len(bParts) {
			bv, _ = strconv.Atoi(strings.TrimSpace(bParts[i]))
		}
		if av != bv {
			if av < bv {
				return -1
			}
			return 1
		}
	}
	return 0
}

func validDottedVersion(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	for _, part := range strings.Split(v, ".") {
		if part == "" {
			return false
		}
		if _, err := strconv.Atoi(part); err != nil {
			return false
		}
	}
	return true
}

// evaluatePoCDeploymentTarget is the pure core shared by doctor and admission-scan.
func evaluatePoCDeploymentTarget(hostVersion, sdkVersion string, rows []pocToolchainProbe) pocDeploymentTargetReport {
	report := pocDeploymentTargetReport{
		HostVersion: strings.TrimSpace(hostVersion),
		SDKVersion:  strings.TrimSpace(sdkVersion),
		Rows:        rows,
		OK:          true,
	}
	// The remedy version must be runnable on the host AND buildable against the installed SDK.
	ceiling := ""
	switch {
	case validDottedVersion(report.HostVersion) && validDottedVersion(report.SDKVersion):
		ceiling = report.HostVersion
		if compareDottedVersions(report.SDKVersion, ceiling) < 0 {
			ceiling = report.SDKVersion
		}
	case validDottedVersion(report.HostVersion):
		ceiling = report.HostVersion
	case validDottedVersion(report.SDKVersion):
		ceiling = report.SDKVersion
	}
	report.Ceiling = ceiling
	report.Probed = validDottedVersion(report.HostVersion)
	if !report.Probed {
		report.Detail = "host macOS version unavailable; PoC deployment-target guard skipped"
		return report
	}
	arch := ""
	for _, row := range rows {
		if row.Deployment == "" || !validDottedVersion(row.Deployment) {
			continue
		}
		if compareDottedVersions(row.Deployment, report.HostVersion) > 0 {
			report.OK = false
			report.Offenders = append(report.Offenders, row)
			if arch == "" {
				arch = row.Arch
			}
		}
	}
	var parts []string
	for _, row := range rows {
		switch {
		case row.Err != "":
			parts = append(parts, row.Tool+"=probe-error("+strings.ReplaceAll(row.Err, "\n", " ")+")")
		case row.Deployment == "":
			parts = append(parts, row.Tool+"=unknown")
		default:
			parts = append(parts, row.Tool+"="+row.Deployment)
		}
	}
	summary := "host=" + report.HostVersion
	if report.SDKVersion != "" {
		summary += " sdk=" + report.SDKVersion
	}
	if len(parts) > 0 {
		summary += " | " + strings.Join(parts, " ")
	}
	if report.OK {
		report.Detail = summary + "; all PoC toolchain defaults are within the host ceiling"
		return report
	}
	if arch == "" {
		arch = "arm64"
	}
	if ceiling != "" {
		report.Remedy = "-target " + arch + "-apple-macos" + ceiling
	}
	var names []string
	for _, row := range report.Offenders {
		names = append(names, row.Tool+" default "+row.Triple)
	}
	report.Detail = summary + "; " + strings.Join(names, ", ") +
		" exceeds the running OS, so LaunchServices refuses every signed .app with kLSIncompatibleSystemVersionErr (-10825) before launch"
	if report.Remedy != "" {
		report.Detail += "; build PoC bundles with '" + report.Remedy + "' (MACOSX_DEPLOYMENT_TARGET does not override swiftc)"
	}
	return report
}

// probePoCToolchains measures each PoC compiler's DEFAULT deployment target on this host.
func probePoCToolchains() []pocToolchainProbe {
	rows := []pocToolchainProbe{}
	out, err := runDoctorCommand(20*time.Second, "xcrun", "swiftc", "-version")
	row := pocToolchainProbe{Tool: "swiftc"}
	if err != nil {
		row.Err = err.Error()
	}
	row.Triple = parsePoCToolchainTriple(out)
	row.Arch, row.Deployment = splitPoCTargetTriple(row.Triple)
	rows = append(rows, row)
	return rows
}

func readPoCSDKVersion() string {
	out, err := runDoctorCommand(20*time.Second, "xcrun", "--sdk", "macosx", "--show-sdk-version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// doctorPoCDeploymentTarget publishes the standing admission ceiling.
//
// Toolchain drift itself is NOT a doctor failure: the installed Xcode's default target is not
// something the loop can change, and warning on it every cycle would make self-audit permanently
// red for a condition whose fix is already published in the detail, in admission-scan, and in the
// harness-build compile contract. Enforcement belongs at build time, not in a health alarm.
//
// The guard fails only when the host macOS version cannot be measured, because then no ceiling
// and no remedy can be derived and every consumer is flying blind — a real condition on this host,
// where bounded probes have timed out under load before.
func doctorPoCDeploymentTarget() (bool, string) {
	host := readDoctorHostOS()
	report := evaluatePoCDeploymentTarget(host.Version, readPoCSDKVersion(), probePoCToolchains())
	if !report.Probed {
		return false, report.Detail
	}
	if report.OK {
		return true, report.Detail
	}
	return true, report.Detail + " [standing host property; enforcement lives in admission-scan -kind signing-profile and the harness-build compile contract]"
}
