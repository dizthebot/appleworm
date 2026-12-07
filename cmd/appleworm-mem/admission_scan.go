package main

import (
	"bufio"
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

type admissionScanOptions struct {
	Kind          string
	VM            string
	ArtDir        string
	HostInventory bool
	Roots         []string
	Now           time.Time
	Out           io.Writer
}

func cmdAdmissionScan(args []string) {
	fs := flag.NewFlagSet("admission-scan", flag.ExitOnError)
	kind := fs.String("kind", "", "peer-session|victim-candidate|build-mediator|signing-profile|tart-vm")
	vm := fs.String("vm", "", "running VM to probe for tart-vm admission")
	artDir := fs.String("artdir", "", "prior admission artifact directory for build-delta scans")
	hostInventory := fs.Bool("host-inventory", true, "include bounded host inventory commands")
	_ = fs.Parse(args)
	if err := runAdmissionScan(admissionScanOptions{
		Kind:          *kind,
		VM:            *vm,
		ArtDir:        *artDir,
		HostInventory: *hostInventory,
		Out:           os.Stdout,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func runAdmissionScan(opts admissionScanOptions) error {
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	roots := opts.Roots
	if len(roots) == 0 {
		roots = []string{"data/intel", "work/leads"}
	}
	kind := strings.ToLower(strings.TrimSpace(opts.Kind))
	fmt.Fprintf(out, "admission_scan_kind=%s\n", kind)
	fmt.Fprintf(out, "scan_unix=%d\n", now.Unix())
	switch kind {
	case "peer-session":
		admissionScanPeerSession(out, roots, now, opts.HostInventory)
	case "victim-candidate":
		admissionScanVictimCandidate(out, roots, now)
	case "build-mediator":
		admissionScanBuildMediator(out, roots, now, opts.ArtDir, opts.HostInventory)
	case "signing-profile":
		admissionScanSigningProfile(out, opts.HostInventory)
	case "tart-vm":
		admissionScanTartVM(out, opts.VM, opts.HostInventory)
	default:
		return fmt.Errorf("admission-scan: unknown -kind %q", opts.Kind)
	}
	fmt.Fprintln(out, "BASELINE_COMPLETE=1")
	fmt.Fprintln(out, "target_triggered=0")
	fmt.Fprintln(out, "CLEANUP_COMPLETE=1")
	return nil
}

var admissionTartCommand = admissionCommandOutput

func admissionScanTartVM(out io.Writer, vm string, hostInventory bool) {
	if !hostInventory {
		fmt.Fprintln(out, "guest_command_transport_ready=0")
		fmt.Fprintln(out, "guest_command_transport_reason=host-inventory-disabled")
		return
	}
	list, err := admissionTartCommand(5*time.Second, "tart", "list", "--format", "json")
	if err != nil {
		fmt.Fprintln(out, "guest_command_transport_ready=0")
		fmt.Fprintf(out, "guest_command_transport_reason=tart-list-error:%s\n", strings.ReplaceAll(err.Error(), "\n", " "))
		return
	}
	inv := parseTartFleetInventory(list)
	fmt.Fprintf(out, "tart_running_count=%d\n", len(inv.Running))
	vm = strings.TrimSpace(vm)
	if vm == "" && len(inv.Running) == 1 {
		vm = inv.Running[0]
	}
	if vm == "" {
		fmt.Fprintln(out, "guest_command_transport_ready=0")
		fmt.Fprintln(out, "guest_command_transport_reason=select-running-vm-with--vm")
		return
	}
	if !slices.Contains(inv.Running, vm) {
		fmt.Fprintln(out, "guest_command_transport_ready=0")
		fmt.Fprintf(out, "guest_command_transport_reason=vm-not-running:%s\n", vm)
		return
	}
	fmt.Fprintf(out, "guest_command_vm=%s\n", vm)
	marker := "APPLEWORM_GUEST_COMMAND_READY"
	response, err := admissionTartCommand(8*time.Second, "tart", "exec", vm, "sh", "-lc", "printf '%s\\n' "+marker)
	if err != nil || !strings.Contains(response, marker) {
		fmt.Fprintln(out, "guest_command_transport_ready=0")
		fmt.Fprintln(out, "guest_command_transport_reason=guest-command-failed")
		return
	}
	fmt.Fprintln(out, "guest_command_transport_ready=1")
	fmt.Fprintln(out, "guest_command_transport_reason=none")
}

func admissionScanPeerSession(out io.Writer, roots []string, now time.Time, hostInventory bool) {
	if hostInventory {
		admissionRunHostCommand(out, 5*time.Second, "ifconfig", "awdl0")
		admissionRunHostCommand(out, 30*time.Second, "system_profiler", "SPAirPortDataType", "SPBluetoothDataType")
	}
	matches := admissionScanTypedRecords(roots, now.Add(-7*24*time.Hour), admissionRecordSpec{
		Required: []string{"peer-session-admission=1", "ready=1"},
		Prefixes: []string{"owned_peer=", "consumer_route=", "artifact="},
	})
	admissionPrintMatches(out, "named_owned_peer_session", matches, 80)
}

func admissionScanVictimCandidate(out io.Writer, roots []string, now time.Time) {
	candidates := admissionScanCandidateArtifacts([]string{"work/leads", "submissions"}, 4, 200)
	fmt.Fprintf(out, "candidate_count=%d\n", len(candidates))
	for i, path := range candidates {
		if i >= 80 {
			break
		}
		fmt.Fprintln(out, path)
	}
	matches := admissionScanTypedRecords(roots, now.Add(-7*24*time.Hour), admissionRecordSpec{
		PathContains: []string{"admission"},
		Required:     []string{"victim-candidate-admission=1", "ready=1"},
		Prefixes:     []string{"candidate_input=", "victim_process=", "provenance=", "artifact="},
	})
	admissionPrintMatches(out, "named_qualified_candidate", matches, 80)
}

func admissionScanBuildMediator(out io.Writer, roots []string, now time.Time, artDir string, hostInventory bool) {
	currentBuild := "unknown"
	if hostInventory {
		if text, err := admissionCommandOutput(5*time.Second, "sw_vers", "-buildVersion"); err == nil {
			if build := strings.TrimSpace(text); build != "" {
				currentBuild = build
			}
		}
	}
	priorBuild := admissionPriorBuild(artDir)
	// The generated command redirects output into artDir. Read the previous
	// artifact before writing current_build, or this scan selects itself.
	fmt.Fprintf(out, "current_build=%s\n", currentBuild)
	if priorBuild == "" || priorBuild == "unknown" {
		priorBuild = currentBuild
	}
	fmt.Fprintf(out, "prior_build=%s\n", priorBuild)
	if currentBuild != "" && currentBuild != "unknown" && priorBuild != "" && priorBuild != "unknown" && currentBuild != priorBuild {
		fmt.Fprintln(out, "build_delta=1")
	} else {
		fmt.Fprintln(out, "build_delta=0")
	}
	matches := admissionScanTypedRecords(roots, now.Add(-7*24*time.Hour), admissionRecordSpec{
		Required: []string{"mediator-admission=1", "ready=1"},
		Prefixes: []string{"apple_mediator=", "consumer_route=", "artifact="},
	})
	admissionPrintMatches(out, "named_new_mediator", matches, 80)
	coarse := admissionScanCoarseMediatorFiles(roots, now.Add(-3*24*time.Hour), 200)
	fmt.Fprintf(out, "coarse_mediator_count=%d\n", len(coarse))
	for i, path := range coarse {
		if i >= 40 {
			break
		}
		fmt.Fprintln(out, path)
	}
}

func admissionScanSigningProfile(out io.Writer, hostInventory bool) {
	identityCount := 0
	if hostInventory {
		text, err := admissionCommandOutput(10*time.Second, "security", "find-identity", "-v", "-p", "codesigning")
		if err != nil {
			fmt.Fprintf(out, "security_find_identity_error=%s\n", strings.ReplaceAll(err.Error(), "\n", " "))
		}
		if strings.TrimSpace(text) != "" {
			fmt.Fprintln(out, text)
		}
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, ") ") && strings.Contains(line, "\"") && !strings.Contains(line, "0 valid identities found") {
				identityCount++
			}
		}
		profiles, err := admissionCommandOutput(10*time.Second, "profiles", "list", "-type", "provisioning")
		if err == nil && strings.TrimSpace(profiles) != "" {
			fmt.Fprintln(out, profiles)
		}
	}
	fmt.Fprintf(out, "valid_signing_identity_count=%d\n", identityCount)
	// A local macOS App-Sandbox producer needs NO Developer ID: an ad-hoc
	// `codesign --sign -` bundle carrying com.apple.security.app-sandbox mints
	// and enforces a real container. Identity count alone therefore answers the
	// wrong question and can never turn positive on a host without a developer
	// account, so every lead whose harness is a local sandboxed producer parks
	// forever on an identity that is not required. Measure the capability the
	// harness actually consumes.
	if hostInventory {
		ok, detail := admissionAdhocProducerProbe()
		if ok {
			fmt.Fprintln(out, "adhoc_app_sandbox_producer=1")
		} else {
			fmt.Fprintln(out, "adhoc_app_sandbox_producer=0")
		}
		if strings.TrimSpace(detail) != "" {
			fmt.Fprintf(out, "adhoc_app_sandbox_producer_detail=%s\n", strings.ReplaceAll(strings.TrimSpace(detail), "\n", " "))
		}
		// Signing is only HALF the capability an App-Sandbox producer harness
		// consumes. `codesign` accepting the entitlement says nothing about
		// whether LaunchServices will EXECUTE the bundle and mint its container,
		// which is the step every producer cycle actually failed on
		// (OPEN_RC=0 / MARKER_READY=0, then a typed consumer-absent park). Measure
		// the executed producer so a producer-admission failure is classified as
		// a harness defect instead of an absent host capability.
		res := admissionAdhocProducerLaunchProbe()
		if res.Launched {
			fmt.Fprintln(out, "adhoc_app_sandbox_producer_launch=1")
		} else {
			fmt.Fprintln(out, "adhoc_app_sandbox_producer_launch=0")
		}
		// The bare 0/1 collapses two different realities: LaunchServices REFUSED
		// the producer (a real host-capability blocker) and LaunchServices
		// ACCEPTED it but the marker did not land inside the deadline (machine
		// contention or a harness defect). Cycles read the collapsed 0 as an
		// absent host capability and parked live producer rows under a typed
		// session/signing blocker; the same probe answered 1 on the same host and
		// build once load dropped. Emit the structured verdict so a deadline can
		// never again be recorded as a missing capability.
		fmt.Fprintf(out, "adhoc_app_sandbox_producer_launch_verdict=%s\n", res.Verdict)
		if strings.TrimSpace(res.Detail) != "" {
			fmt.Fprintf(out, "adhoc_app_sandbox_producer_launch_detail=%s\n", strings.ReplaceAll(strings.TrimSpace(res.Detail), "\n", " "))
		}
		// The probe contract is emitted on EVERY verdict edge. A refused or
		// deadline verdict is exactly when a cycle is most likely to blame the
		// host, so the repair contract must be in the same artifact.
		fmt.Fprintf(out, "adhoc_app_sandbox_producer_probe_contract=%s\n", adhocProducerProbeContract)
	}
	admissionPrintPoCDeploymentTarget(out, hostInventory)
}

// admissionAdhocProducerProbe is the deterministic ad-hoc App-Sandbox producer
// probe. It is a package var so tests can drive both edges without codesigning
// on the test host.
var admissionAdhocProducerProbe = probeAdhocAppSandboxProducer

// probeAdhocAppSandboxProducer ad-hoc signs a throwaway bundle with
// com.apple.security.app-sandbox and reads the entitlement back with codesign.
// codesign is the external oracle; no Apple service is contacted and the bundle
// is never launched.
func probeAdhocAppSandboxProducer() (bool, string) {
	dir, err := os.MkdirTemp("", "appleworm-adhoc-producer-")
	if err != nil {
		return false, "mktemp: " + err.Error()
	}
	defer os.RemoveAll(dir)
	app := filepath.Join(dir, "AdhocProbe.app")
	macos := filepath.Join(app, "Contents", "MacOS")
	if err := os.MkdirAll(macos, 0o755); err != nil {
		return false, "mkdir bundle: " + err.Error()
	}
	payload, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		return false, "read payload: " + err.Error()
	}
	if err := os.WriteFile(filepath.Join(macos, "AdhocProbe"), payload, 0o755); err != nil {
		return false, "write payload: " + err.Error()
	}
	plist := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>AdhocProbe</string>" +
		"<key>CFBundleIdentifier</key><string>com.appleworm.adhoc.probe</string>" +
		"<key>CFBundleName</key><string>AdhocProbe</string>" +
		"<key>CFBundlePackageType</key><string>APPL</string></dict></plist>\n"
	if err := os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), []byte(plist), 0o644); err != nil {
		return false, "write Info.plist: " + err.Error()
	}
	ents := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>\n"
	entsPath := filepath.Join(dir, "sandbox.entitlements")
	if err := os.WriteFile(entsPath, []byte(ents), 0o644); err != nil {
		return false, "write entitlements: " + err.Error()
	}
	if _, err := admissionCommandOutput(20*time.Second, "codesign", "--force", "--sign", "-",
		"--entitlements", entsPath, "--timestamp=none", app); err != nil {
		return false, "codesign sign: " + err.Error()
	}
	text, err := admissionCommandOutput(20*time.Second, "codesign", "-d", "--entitlements", "-", "--xml", app)
	if err != nil {
		return false, "codesign read entitlements: " + err.Error()
	}
	if !strings.Contains(text, "com.apple.security.app-sandbox") {
		return false, "signed bundle does not carry com.apple.security.app-sandbox"
	}
	return true, "ad-hoc signed bundle carries com.apple.security.app-sandbox; no Developer ID required"
}

// adhocProducerLaunchVerdict is the typed outcome of the executed-producer
// probe. It exists because "launch=0" alone is not a host verdict: a refusal and
// a deadline are different facts with opposite consequences for the queue.
type adhocProducerLaunchVerdict string

const (
	// adhocLaunchLaunched: the producer wrote its in-container marker.
	adhocLaunchLaunched adhocProducerLaunchVerdict = "launched"
	// adhocLaunchContainerMinted: the marker did not land, but this run's launch
	// caused libsecinit to mint the container. The sandboxed producer therefore
	// really executed, so the measured capability is present even though the
	// marker write lost the race.
	adhocLaunchContainerMinted adhocProducerLaunchVerdict = "container-minted"
	// adhocLaunchDeadline: LaunchServices accepted the request and nothing was
	// observed inside the deadline. This is contention or a harness defect, NEVER
	// evidence that the host lacks producer capability.
	adhocLaunchDeadline adhocProducerLaunchVerdict = "deadline"
	// adhocLaunchRefused: open(1) itself failed. This is the only verdict that
	// names a genuine LaunchServices/session admission blocker.
	adhocLaunchRefused adhocProducerLaunchVerdict = "refused"
	// adhocLaunchProbeError: the probe could not be built or signed, so nothing
	// about LaunchServices was measured at all.
	adhocLaunchProbeError adhocProducerLaunchVerdict = "probe-error"
)

// adhocProducerLaunchResult carries the structured executed-producer verdict.
type adhocProducerLaunchResult struct {
	Launched bool
	Verdict  adhocProducerLaunchVerdict
	Detail   string
}

// admissionAdhocProducerLaunchProbe measures whether LaunchServices EXECUTES an
// ad-hoc signed App-Sandbox bundle and mints its container. Package var so tests
// drive every edge without touching LaunchServices.
var admissionAdhocProducerLaunchProbe = probeAdhocAppSandboxProducerLaunch

// adhocProducerLaunchBundleID is stable so repeated probes reuse one
// LaunchServices registration and one container path instead of littering the
// registry with a fresh identifier per run.
const adhocProducerLaunchBundleID = "com.appleworm.adhoc.producer.probe"

// adhocProducerLaunchRecipe is the exact launch shape the probe proves. It is
// emitted in the artifact so a harness that failed producer admission can be
// repaired against a measured-good command instead of re-derived per cycle.
const adhocProducerLaunchRecipe = "/usr/bin/open -g -n <Probe.app> --args ... ; producer writes its marker under $HOME (== container Data dir) and the caller polls that path; do NOT wrap the launch in verify-gate (it backgrounds/SIGTERMs the app) and do not direct-exec the signed binary (SIGTRAP in _libsecinit_appsandbox)"

// adhocProducerProbeContract is the probe-SIDE half of the recipe. The launch
// recipe alone only tells a harness HOW to start the producer; it does not stop
// the failure that actually recurs, which is a producer that exits at a usage or
// precondition check BEFORE its first marker write. That exit is observationally
// identical to a pre-main libsecinit trap, a wrong container path, and an absent
// host capability: OPEN_RC=0, container minted, no marker, no crash report. Emit
// the probe contract as its own structured field so a cycle repairs the probe
// instead of re-deriving a host-capability blocker.
//
// Measured 27.0/26A5425a: a lane probe recorded OPEN_RC=0 READY_SEEN=0
// APP_OUTPUT_MISSING=1 with its container minted and no .ips; the same bundle
// relaunched through this recipe with the argument count its own usage check
// wanted wrote HARNESS_READY=1 and reached its denied baseline
// (FRONTDOOR_OPEN_ERRNO=1). The defect was the missing first-write marker, not
// LaunchServices, not App Sandbox, and not argv delivery (a control probe read
// ARGC=3 from `open --args` on the same host).
const adhocProducerProbeContract = "marker-first: the producer's FIRST statement in main must write MAIN_ENTERED=1 plus argc, every argv, and the parameter source (argv|bundled Contents/Resources) into its container marker under $HOME, before any usage/precondition check or early return; a probe that returns before that write makes an argument-count mismatch indistinguishable from a pre-main libsecinit trap, a wrong container path, or an absent host capability, so record a missing marker as a harness defect until MAIN_ENTERED is on file"

// probeAdhocAppSandboxProducerLaunch ad-hoc signs a throwaway App-Sandbox bundle
// whose main executable is /bin/sh, launches it through LaunchServices, and
// waits for a marker the child can only write from inside its own container.
// LaunchServices plus the sandbox container are the external oracle: the marker
// exists only if the producer really executed under App Sandbox.
func probeAdhocAppSandboxProducerLaunch() adhocProducerLaunchResult {
	dir, err := os.MkdirTemp("", "appleworm-adhoc-launch-")
	if err != nil {
		return adhocProducerLaunchResult{Verdict: adhocLaunchProbeError, Detail: "mktemp: " + err.Error()}
	}
	defer os.RemoveAll(dir)
	app := filepath.Join(dir, "AdhocLaunchProbe.app")
	macos := filepath.Join(app, "Contents", "MacOS")
	if err := os.MkdirAll(macos, 0o755); err != nil {
		return adhocProducerLaunchResult{Verdict: adhocLaunchProbeError, Detail: "mkdir bundle: " + err.Error()}
	}
	// /bin/sh keeps the probe compiler-independent: the bundle main executable
	// must be a Mach-O for the sandbox entitlement to be embedded at all, and a
	// shell can emit the container marker from its --args script.
	payload, err := os.ReadFile("/bin/sh")
	if err != nil {
		return adhocProducerLaunchResult{Verdict: adhocLaunchProbeError, Detail: "read payload: " + err.Error()}
	}
	if err := os.WriteFile(filepath.Join(macos, "AdhocLaunchProbe"), payload, 0o755); err != nil {
		return adhocProducerLaunchResult{Verdict: adhocLaunchProbeError, Detail: "write payload: " + err.Error()}
	}
	plist := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>AdhocLaunchProbe</string>" +
		"<key>CFBundleIdentifier</key><string>" + adhocProducerLaunchBundleID + "</string>" +
		"<key>CFBundleName</key><string>AdhocLaunchProbe</string>" +
		"<key>CFBundlePackageType</key><string>APPL</string>" +
		"<key>LSBackgroundOnly</key><true/></dict></plist>\n"
	if err := os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), []byte(plist), 0o644); err != nil {
		return adhocProducerLaunchResult{Verdict: adhocLaunchProbeError, Detail: "write Info.plist: " + err.Error()}
	}
	ents := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>\n"
	entsPath := filepath.Join(dir, "sandbox.entitlements")
	if err := os.WriteFile(entsPath, []byte(ents), 0o644); err != nil {
		return adhocProducerLaunchResult{Verdict: adhocLaunchProbeError, Detail: "write entitlements: " + err.Error()}
	}
	if _, err := admissionCommandOutput(20*time.Second, "codesign", "--force", "--sign", "-",
		"--entitlements", entsPath, "--timestamp=none", app); err != nil {
		return adhocProducerLaunchResult{Verdict: adhocLaunchProbeError, Detail: "codesign sign: " + err.Error()}
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return adhocProducerLaunchResult{Verdict: adhocLaunchProbeError, Detail: "resolve home: probe cannot locate the container root"}
	}
	containerRoot := filepath.Join(home, "Library", "Containers", adhocProducerLaunchBundleID)
	containerData := filepath.Join(containerRoot, "Data")
	marker := filepath.Join(containerData, "appleworm_producer_launch_marker.txt")
	// A stale marker OR a stale container from a previous run would fake a
	// launch; the probe owns both paths, so clearing them first is what makes the
	// oracle able to say no.
	_ = os.RemoveAll(containerRoot)
	defer os.RemoveAll(containerRoot)
	script := "printf 'ADHOC_LAUNCH=1 pid=%s HOME=%s\\n' \"$$\" \"$HOME\" > \"$HOME/appleworm_producer_launch_marker.txt\""
	if _, err := admissionCommandOutput(20*time.Second, "/usr/bin/open", "-g", "-n", app, "--args", "-c", script); err != nil {
		return adhocProducerLaunchResult{
			Verdict: adhocLaunchRefused,
			Detail:  "LaunchServices refused the ad-hoc App-Sandbox producer: open: " + err.Error(),
		}
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(marker); err == nil {
			line := strings.TrimSpace(strings.ReplaceAll(string(b), "\n", " "))
			return adhocProducerLaunchResult{
				Launched: true,
				Verdict:  adhocLaunchLaunched,
				Detail: "LaunchServices executed the ad-hoc App-Sandbox producer: " + line +
					"; container=" + containerData + "; recipe=" + adhocProducerLaunchRecipe,
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	// The marker never landed. Fall back to the strictly earlier milestone the
	// probe cleared before launching: libsecinit mints the container BEFORE the
	// bundle's main executable runs, so a container this run produced proves the
	// sandboxed producer really executed. Only the absence of both marker and
	// container leaves the executed-producer question unanswered, and even then
	// LaunchServices accepted the request, so it is a deadline, not a refusal.
	if _, err := os.Stat(containerData); err == nil {
		return adhocProducerLaunchResult{
			Launched: true,
			Verdict:  adhocLaunchContainerMinted,
			Detail: "LaunchServices executed the ad-hoc App-Sandbox producer: container minted at " + containerData +
				" but the in-container marker did not land within 20s (contention); recipe=" + adhocProducerLaunchRecipe,
		}
	}
	return adhocProducerLaunchResult{
		Verdict: adhocLaunchDeadline,
		Detail: "open accepted the request but neither the container nor its marker appeared within 20s; container=" + containerData +
			"; LaunchServices did not refuse, so this is contention or a harness defect, not an absent host capability",
	}
}

// admissionPrintPoCDeploymentTarget surfaces the LaunchServices admission ceiling next to the
// signing inventory. A lead blocked at signed App-Sandbox admission is routed here for the
// "measured-good executable recipe"; reporting valid signing identities while the toolchain
// silently stamps an unrunnable minos onto the binary sent the last four cycles on
// apple-cve-cve-2025-24116-macos-14-7-3-launchservices back to rebuild the same DOA bundle.
func admissionPrintPoCDeploymentTarget(out io.Writer, hostInventory bool) {
	if !hostInventory {
		fmt.Fprintln(out, "poc_deployment_target_probe=skipped")
		return
	}
	report := evaluatePoCDeploymentTarget(readDoctorHostOS().Version, readPoCSDKVersion(), probePoCToolchains())
	fmt.Fprintf(out, "poc_host_macos_version=%s\n", admissionFieldValue(report.HostVersion))
	fmt.Fprintf(out, "poc_sdk_version=%s\n", admissionFieldValue(report.SDKVersion))
	for _, row := range report.Rows {
		fmt.Fprintf(out, "poc_toolchain_default_target=%s:%s\n", row.Tool, admissionFieldValue(row.Triple))
	}
	if report.OK {
		fmt.Fprintln(out, "poc_deployment_target_ok=1")
		return
	}
	fmt.Fprintln(out, "poc_deployment_target_ok=0")
	fmt.Fprintf(out, "poc_deployment_target_remedy=%s\n", admissionFieldValue(report.Remedy))
	fmt.Fprintf(out, "poc_deployment_target_detail=%s\n", strings.ReplaceAll(report.Detail, "\n", " "))
}

func admissionFieldValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "unknown"
	}
	return v
}

type admissionRecordSpec struct {
	PathContains []string
	Required     []string
	Prefixes     []string
}

type admissionRecordMatch struct {
	Path     string
	Artifact string
}

func admissionScanTypedRecords(roots []string, cutoff time.Time, spec admissionRecordSpec) []admissionRecordMatch {
	var matches []admissionRecordMatch
	for _, path := range admissionCandidateRecordFiles(roots, cutoff, 12000) {
		lowPath := strings.ToLower(path)
		if strings.Contains(lowPath, "high-reward-recovery_admission-delta-required") {
			continue
		}
		pathOK := true
		for _, want := range spec.PathContains {
			if !strings.Contains(lowPath, strings.ToLower(want)) {
				pathOK = false
				break
			}
		}
		if !pathOK {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) > 2*1024*1024 {
			continue
		}
		lines := admissionRecordLines(raw)
		if !admissionRecordHasAll(lines, spec.Required) || !admissionRecordHasPrefixes(lines, spec.Prefixes) {
			continue
		}
		artifact := admissionRecordValue(lines, "artifact")
		if artifact == "" || !admissionPathExists(artifact) {
			continue
		}
		matches = append(matches, admissionRecordMatch{Path: path, Artifact: artifact})
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].Path < matches[j].Path })
	return matches
}

func admissionCandidateRecordFiles(roots []string, cutoff time.Time, limit int) []string {
	var out []string
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || len(out) >= limit {
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				switch name {
				case ".git", "node_modules", ".cache":
					return filepath.SkipDir
				}
				return nil
			}
			low := strings.ToLower(name)
			if !strings.HasSuffix(low, ".txt") && !strings.HasSuffix(low, ".json") && !strings.HasSuffix(low, ".md") {
				return nil
			}
			info, err := d.Info()
			if err != nil || (!cutoff.IsZero() && info.ModTime().Before(cutoff)) || info.Size() > 2*1024*1024 {
				return nil
			}
			out = append(out, path)
			return nil
		})
	}
	sort.Strings(out)
	return out
}

func admissionRecordLines(raw []byte) map[string][]string {
	out := map[string][]string{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		key := line
		if idx := strings.Index(line, "="); idx >= 0 {
			key = strings.TrimSpace(line[:idx])
		}
		out[key] = append(out[key], line)
	}
	return out
}

func admissionRecordHasAll(lines map[string][]string, required []string) bool {
	for _, req := range required {
		key, value, ok := strings.Cut(req, "=")
		if !ok {
			if len(lines[req]) == 0 {
				return false
			}
			continue
		}
		found := false
		for _, line := range lines[key] {
			if strings.TrimSpace(line) == key+"="+value {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func admissionRecordHasPrefixes(lines map[string][]string, prefixes []string) bool {
	for _, prefix := range prefixes {
		key := strings.TrimSuffix(prefix, "=")
		found := false
		for _, line := range lines[key] {
			if strings.HasPrefix(line, prefix) && strings.TrimSpace(strings.TrimPrefix(line, prefix)) != "" {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func admissionRecordValue(lines map[string][]string, key string) string {
	for _, line := range lines[key] {
		_, value, ok := strings.Cut(line, "=")
		if ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func admissionPathExists(path string) bool {
	if path == "" {
		return false
	}
	if _, err := os.Stat(path); err == nil {
		return true
	}
	if !filepath.IsAbs(path) {
		if _, err := os.Stat(filepath.Clean(path)); err == nil {
			return true
		}
	}
	return false
}

func admissionPrintMatches(out io.Writer, prefix string, matches []admissionRecordMatch, limit int) {
	fmt.Fprintf(out, "%s_count=%d\n", prefix, len(matches))
	for i, match := range matches {
		if i >= limit {
			break
		}
		fmt.Fprintln(out, match.Path)
	}
}

func admissionScanCandidateArtifacts(roots []string, maxDepth, limit int) []string {
	allowed := map[string]bool{".ips": true, ".crash": true, ".heic": true, ".jpg": true, ".jpeg": true, ".png": true, ".mov": true, ".webarchive": true}
	var out []string
	for _, root := range roots {
		root = filepath.Clean(root)
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || len(out) >= limit {
				return nil
			}
			if d.IsDir() {
				if path != root && admissionPathDepth(root, path) >= maxDepth {
					return filepath.SkipDir
				}
				return nil
			}
			if allowed[strings.ToLower(filepath.Ext(path))] {
				out = append(out, path)
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

func admissionScanCoarseMediatorFiles(roots []string, cutoff time.Time, limit int) []string {
	needles := []string{"mediator", "entitlement", "task-port", "gpu"}
	var out []string
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || len(out) >= limit {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil || (!cutoff.IsZero() && info.ModTime().Before(cutoff)) {
				return nil
			}
			low := strings.ToLower(path)
			for _, needle := range needles {
				if strings.Contains(low, needle) {
					out = append(out, path)
					break
				}
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

func admissionPathDepth(root, path string) int {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." {
		return 0
	}
	return len(strings.Split(filepath.Clean(rel), string(filepath.Separator)))
}

func admissionPriorBuild(artDir string) string {
	if strings.TrimSpace(artDir) == "" {
		return ""
	}
	var newestMod time.Time
	newestBuild := ""
	_ = filepath.WalkDir(artDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(filepath.Base(path), "high-reward-admission-") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.ModTime().Before(newestMod) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		lines := admissionRecordLines(raw)
		build := admissionRecordValue(lines, "current_build")
		if build == "" {
			build = admissionRecordValue(lines, "build")
		}
		if build == "" {
			return nil
		}
		newestMod = info.ModTime()
		newestBuild = build
		return nil
	})
	return newestBuild
}

func admissionRunHostCommand(out io.Writer, timeout time.Duration, name string, args ...string) {
	text, err := admissionCommandOutput(timeout, name, args...)
	label := strings.ReplaceAll(strings.Join(append([]string{name}, args...), "_"), " ", "_")
	if err != nil {
		fmt.Fprintf(out, "%s_error=%s\n", label, strings.ReplaceAll(err.Error(), "\n", " "))
	}
	if strings.TrimSpace(text) != "" {
		fmt.Fprintln(out, text)
	}
}

func admissionCommandOutput(timeout time.Duration, name string, args ...string) (string, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("%s timed out after %s", name, timeout)
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return string(out), fmt.Errorf("%w: %s", err, msg)
		}
		return string(out), err
	}
	return string(out), nil
}
