package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdmissionScanPeerSessionFindsTypedReadyRecord(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "peer-evidence.txt")
	writeTestFile(t, artifact, "peer proof\n")
	record := filepath.Join(dir, "data", "intel", "peer-admission.txt")
	writeTestFile(t, record, strings.Join([]string{
		"peer-session-admission=1",
		"owned_peer=MagicKeyboard",
		"consumer_route=bluetoothd",
		"artifact=" + artifact,
		"ready=1",
		"",
	}, "\n"))
	var buf strings.Builder
	if err := runAdmissionScan(admissionScanOptions{
		Kind:          "peer-session",
		HostInventory: false,
		Roots:         []string{filepath.Join(dir, "data", "intel")},
		Now:           time.Now(),
		Out:           &buf,
	}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "named_owned_peer_session_count=1") || !strings.Contains(out, record) {
		t.Fatalf("peer-session scanner missed typed ready record:\n%s", out)
	}
	if !strings.Contains(out, "target_triggered=0") || !strings.Contains(out, "CLEANUP_COMPLETE=1") {
		t.Fatalf("scanner output missing no-trigger cleanup markers:\n%s", out)
	}
}

func TestAdmissionScanTartVMTransport(t *testing.T) {
	previous := admissionTartCommand
	defer func() { admissionTartCommand = previous }()
	admissionTartCommand = func(_ time.Duration, name string, args ...string) (string, error) {
		if name != "tart" {
			t.Fatalf("unexpected command %s", name)
		}
		if args[0] == "list" {
			return `[{"Name":"test-vm","State":"running"}]`, nil
		}
		if args[0] == "exec" {
			return "APPLEWORM_GUEST_COMMAND_READY\n", nil
		}
		t.Fatalf("unexpected arguments %v", args)
		return "", nil
	}
	var ready strings.Builder
	if err := runAdmissionScan(admissionScanOptions{Kind: "tart-vm", VM: "test-vm", HostInventory: true, Out: &ready}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ready.String(), "guest_command_transport_ready=1") || strings.Contains(ready.String(), "guest_command_transport_ready=0") {
		t.Fatal(ready.String())
	}
	var stopped strings.Builder
	if err := runAdmissionScan(admissionScanOptions{Kind: "tart-vm", VM: "other-vm", HostInventory: true, Out: &stopped}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stopped.String(), "guest_command_transport_ready=0") || !strings.Contains(stopped.String(), "vm-not-running") {
		t.Fatal(stopped.String())
	}
}

func TestAdmissionScanBuildMediatorFindsTypedRecordAndPriorBuild(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "mediator-evidence.txt")
	writeTestFile(t, artifact, "mediator proof\n")
	record := filepath.Join(dir, "work", "leads", "mediator-admission.txt")
	writeTestFile(t, record, strings.Join([]string{
		"mediator-admission=1",
		"apple_mediator=taskgated",
		"consumer_route=task_for_pid",
		"artifact=" + artifact,
		"ready=1",
		"",
	}, "\n"))
	artDir := filepath.Join(dir, "artifacts")
	writeTestFile(t, filepath.Join(artDir, "high-reward-admission-old.txt"), "current_build=25F70\n")
	var buf strings.Builder
	if err := runAdmissionScan(admissionScanOptions{
		Kind:          "build-mediator",
		ArtDir:        artDir,
		HostInventory: false,
		Roots:         []string{filepath.Join(dir, "work", "leads")},
		Now:           time.Now(),
		Out:           &buf,
	}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "prior_build=25F70") || !strings.Contains(out, "named_new_mediator_count=1") || !strings.Contains(out, record) {
		t.Fatalf("build-mediator scanner missed prior build or mediator record:\n%s", out)
	}
	if !strings.Contains(out, "coarse_mediator_count=") {
		t.Fatalf("build-mediator scanner missing diagnostic coarse count:\n%s", out)
	}
}

// TestAdmissionScanSigningProfileMeasuresAdhocProducerCapability pins the fix
// for the recurring false `signing-profile` blocker: a local App-Sandbox
// producer needs no Developer ID, so identity count alone must not be the whole
// signing-profile oracle. Both edges are asserted — a capable host reports the
// capability, an incapable host reports its absence with a reason.
func TestAdmissionScanSigningProfileMeasuresAdhocProducerCapability(t *testing.T) {
	prev := admissionAdhocProducerProbe
	t.Cleanup(func() { admissionAdhocProducerProbe = prev })
	prevLaunch := admissionAdhocProducerLaunchProbe
	t.Cleanup(func() { admissionAdhocProducerLaunchProbe = prevLaunch })
	admissionAdhocProducerLaunchProbe = func() adhocProducerLaunchResult {
		return adhocProducerLaunchResult{Launched: true, Verdict: adhocLaunchLaunched, Detail: "stub launch"}
	}

	admissionAdhocProducerProbe = func() (bool, string) {
		return true, "ad-hoc signed bundle carries com.apple.security.app-sandbox"
	}
	var capable strings.Builder
	if err := runAdmissionScan(admissionScanOptions{Kind: "signing-profile", HostInventory: true, Out: &capable}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(capable.String(), "\nadhoc_app_sandbox_producer=1\n") {
		t.Fatalf("capable host missing adhoc_app_sandbox_producer=1:\n%s", capable.String())
	}

	admissionAdhocProducerProbe = func() (bool, string) {
		return false, "codesign sign: exit status 1"
	}
	var incapable strings.Builder
	if err := runAdmissionScan(admissionScanOptions{Kind: "signing-profile", HostInventory: true, Out: &incapable}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(incapable.String(), "\nadhoc_app_sandbox_producer=0\n") {
		t.Fatalf("incapable host must report adhoc_app_sandbox_producer=0:\n%s", incapable.String())
	}
	if strings.Contains(incapable.String(), "adhoc_app_sandbox_producer=1") {
		t.Fatalf("incapable host must never report capability:\n%s", incapable.String())
	}
	if !strings.Contains(incapable.String(), "adhoc_app_sandbox_producer_detail=codesign sign: exit status 1") {
		t.Fatalf("incapable host must record the probe failure reason:\n%s", incapable.String())
	}

	// Opposite edge: a scan that explicitly disables host inventory stays a pure
	// record scan and must not shell out to codesign.
	admissionAdhocProducerProbe = func() (bool, string) {
		t.Fatal("ad-hoc probe must not run when host inventory is disabled")
		return false, ""
	}
	admissionAdhocProducerLaunchProbe = func() adhocProducerLaunchResult {
		t.Fatal("ad-hoc launch probe must not run when host inventory is disabled")
		return adhocProducerLaunchResult{}
	}
	var offline strings.Builder
	if err := runAdmissionScan(admissionScanOptions{Kind: "signing-profile", HostInventory: false, Out: &offline}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(offline.String(), "adhoc_app_sandbox_producer=") {
		t.Fatalf("offline scan must not emit a capability verdict:\n%s", offline.String())
	}
}

// TestAdmissionScanSigningProfileMeasuresExecutedProducer pins the second half of
// the App-Sandbox producer capability. Signing is not the capability a producer
// harness consumes: every failed producer cycle on this lead reached OPEN_RC=0 /
// MARKER_READY=0 and then parked as transient-infra, because nothing measured
// whether LaunchServices actually EXECUTES an ad-hoc sandboxed bundle. Both
// edges are asserted, plus the offline edge that must not touch LaunchServices.
func TestAdmissionScanSigningProfileMeasuresExecutedProducer(t *testing.T) {
	prev := admissionAdhocProducerProbe
	t.Cleanup(func() { admissionAdhocProducerProbe = prev })
	prevLaunch := admissionAdhocProducerLaunchProbe
	t.Cleanup(func() { admissionAdhocProducerLaunchProbe = prevLaunch })
	admissionAdhocProducerProbe = func() (bool, string) { return true, "signable" }

	admissionAdhocProducerLaunchProbe = func() adhocProducerLaunchResult {
		return adhocProducerLaunchResult{
			Launched: true,
			Verdict:  adhocLaunchLaunched,
			Detail:   "LaunchServices executed the ad-hoc App-Sandbox producer: ADHOC_LAUNCH=1",
		}
	}
	var launched strings.Builder
	if err := runAdmissionScan(admissionScanOptions{Kind: "signing-profile", HostInventory: true, Out: &launched}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(launched.String(), "\nadhoc_app_sandbox_producer_launch=1\n") {
		t.Fatalf("executed producer must be measured:\n%s", launched.String())
	}
	if !strings.Contains(launched.String(), "adhoc_app_sandbox_producer_launch_detail=LaunchServices executed") {
		t.Fatalf("launch verdict must carry its reason:\n%s", launched.String())
	}

	// Must-still-fail edge: a host where the producer signs but never runs has to
	// report the absence, otherwise the gate would rubber-stamp a real blocker.
	admissionAdhocProducerLaunchProbe = func() adhocProducerLaunchResult {
		return adhocProducerLaunchResult{
			Verdict: adhocLaunchRefused,
			Detail:  "open accepted the request but no container marker appeared within 20s",
		}
	}
	var notLaunched strings.Builder
	if err := runAdmissionScan(admissionScanOptions{Kind: "signing-profile", HostInventory: true, Out: &notLaunched}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(notLaunched.String(), "\nadhoc_app_sandbox_producer_launch=0\n") {
		t.Fatalf("non-executing host must report launch absence:\n%s", notLaunched.String())
	}
	if strings.Contains(notLaunched.String(), "adhoc_app_sandbox_producer_launch=1") {
		t.Fatalf("non-executing host must never claim an executed producer:\n%s", notLaunched.String())
	}
	if !strings.Contains(notLaunched.String(), "adhoc_app_sandbox_producer_launch_detail=open accepted the request") {
		t.Fatalf("launch failure must record the failed step:\n%s", notLaunched.String())
	}
	// Signing capability must remain independently reported, so a host that can
	// sign but not launch is not mistaken for a host that cannot sign.
	if !strings.Contains(notLaunched.String(), "\nadhoc_app_sandbox_producer=1\n") {
		t.Fatalf("signing capability must stay separately measured:\n%s", notLaunched.String())
	}

	admissionAdhocProducerLaunchProbe = func() adhocProducerLaunchResult {
		t.Fatal("launch probe must not run when host inventory is disabled")
		return adhocProducerLaunchResult{}
	}
	var offline strings.Builder
	if err := runAdmissionScan(admissionScanOptions{Kind: "signing-profile", HostInventory: false, Out: &offline}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(offline.String(), "adhoc_app_sandbox_producer_launch=") {
		t.Fatalf("offline scan must not emit a launch verdict:\n%s", offline.String())
	}
}

// TestAdmissionScanSigningProfileTypesLaunchVerdict pins the structural fix for
// the recurring signing-profile false blocker. A bare
// adhoc_app_sandbox_producer_launch=0 collapsed two opposite facts: LaunchServices
// REFUSING the producer (a real absent host capability) and LaunchServices
// ACCEPTING it while the marker missed a fixed deadline under machine contention.
// Cycles read the collapsed 0 as an absent capability and parked live producer
// rows as transient-infra/session-absent; the identical probe answered 1 on the
// same host and build once load dropped. Every edge must now carry a typed
// verdict so a deadline can never be recorded as a missing capability again.
func TestAdmissionScanSigningProfileTypesLaunchVerdict(t *testing.T) {
	prev := admissionAdhocProducerProbe
	t.Cleanup(func() { admissionAdhocProducerProbe = prev })
	prevLaunch := admissionAdhocProducerLaunchProbe
	t.Cleanup(func() { admissionAdhocProducerLaunchProbe = prevLaunch })
	admissionAdhocProducerProbe = func() (bool, string) { return true, "signable" }

	scan := func(res adhocProducerLaunchResult) string {
		admissionAdhocProducerLaunchProbe = func() adhocProducerLaunchResult { return res }
		var buf strings.Builder
		if err := runAdmissionScan(admissionScanOptions{Kind: "signing-profile", HostInventory: true, Out: &buf}); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	for _, tc := range []struct {
		name       string
		res        adhocProducerLaunchResult
		wantLaunch string
	}{
		{"launched", adhocProducerLaunchResult{Launched: true, Verdict: adhocLaunchLaunched, Detail: "marker read"}, "1"},
		{"container-minted", adhocProducerLaunchResult{Launched: true, Verdict: adhocLaunchContainerMinted, Detail: "container minted"}, "1"},
		{"deadline", adhocProducerLaunchResult{Verdict: adhocLaunchDeadline, Detail: "open accepted, nothing observed"}, "0"},
		{"refused", adhocProducerLaunchResult{Verdict: adhocLaunchRefused, Detail: "open: exit status 1"}, "0"},
		{"probe-error", adhocProducerLaunchResult{Verdict: adhocLaunchProbeError, Detail: "codesign sign: exit status 1"}, "0"},
	} {
		out := scan(tc.res)
		if !strings.Contains(out, "\nadhoc_app_sandbox_producer_launch="+tc.wantLaunch+"\n") {
			t.Fatalf("%s: want launch=%s:\n%s", tc.name, tc.wantLaunch, out)
		}
		if !strings.Contains(out, "\nadhoc_app_sandbox_producer_launch_verdict="+tc.name+"\n") {
			t.Fatalf("%s: verdict line missing:\n%s", tc.name, out)
		}
	}

	// RED / must-still-fail: a refusal is the ONLY negative verdict that names an
	// absent host capability, so it must stay distinguishable from a deadline.
	// If these two ever emit the same structured field the false blocker returns.
	deadline := scan(adhocProducerLaunchResult{Verdict: adhocLaunchDeadline, Detail: "d"})
	refused := scan(adhocProducerLaunchResult{Verdict: adhocLaunchRefused, Detail: "r"})
	if strings.Contains(deadline, "adhoc_app_sandbox_producer_launch_verdict=refused") {
		t.Fatalf("a deadline must never be reported as a refusal:\n%s", deadline)
	}
	if strings.Contains(refused, "adhoc_app_sandbox_producer_launch_verdict=deadline") {
		t.Fatalf("a refusal must never be reported as a deadline:\n%s", refused)
	}

	// Opposite edge: the offline record scan still must not emit any verdict.
	admissionAdhocProducerLaunchProbe = func() adhocProducerLaunchResult {
		t.Fatal("launch probe must not run when host inventory is disabled")
		return adhocProducerLaunchResult{}
	}
	var offline strings.Builder
	if err := runAdmissionScan(admissionScanOptions{Kind: "signing-profile", HostInventory: false, Out: &offline}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(offline.String(), "adhoc_app_sandbox_producer_launch_verdict=") {
		t.Fatalf("offline scan must not emit a launch verdict:\n%s", offline.String())
	}
}

// TestAdhocProducerLaunchProbeUsesContainerAsSecondOracle pins the evidence
// ladder inside the real probe: the container that libsecinit mints BEFORE the
// bundle's main executable runs is a strictly earlier milestone than the marker.
// The probe clears the container up front, so a container observed afterwards was
// produced by this run and proves the sandboxed producer executed even when the
// marker write lost the race. Without this, contention alone reads as an absent
// host capability.
func TestAdhocProducerLaunchProbeUsesContainerAsSecondOracle(t *testing.T) {
	src, err := os.ReadFile("admission_scan.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	start := strings.Index(body, "func probeAdhocAppSandboxProducerLaunch()")
	if start < 0 {
		t.Fatal("probe not found")
	}
	end := strings.Index(body[start:], "\ntype ")
	if end < 0 {
		t.Fatal("probe end not found")
	}
	probe := body[start : start+end]

	// The probe must clear the container BEFORE launching, otherwise a stale
	// container from a prior run would fake the second oracle.
	launchIdx := strings.Index(probe, "\"/usr/bin/open\"")
	clearIdx := strings.Index(probe, "_ = os.RemoveAll(containerRoot)")
	if clearIdx < 0 || launchIdx < 0 || clearIdx > launchIdx {
		t.Fatalf("probe must clear the container before launching so the oracle can say no:\n%s", probe)
	}
	// Only open(1) failing may yield refused; the post-deadline path may not,
	// because LaunchServices already accepted the request by then.
	refusedIdx := strings.Index(probe, "adhocLaunchRefused")
	deadlineLoopIdx := strings.Index(probe, "deadline := time.Now()")
	if refusedIdx < 0 || deadlineLoopIdx < 0 || refusedIdx > deadlineLoopIdx {
		t.Fatalf("refused must be reachable only from the open(1) failure, not the deadline path:\n%s", probe)
	}
	for _, want := range []string{
		"os.Stat(containerData)",
		"adhocLaunchContainerMinted",
		"adhocLaunchDeadline",
	} {
		if !strings.Contains(probe, want) {
			t.Fatalf("probe missing %q:\n%s", want, probe)
		}
	}
}

// The recurring App-Sandbox producer failure is not "LaunchServices refused" but
// "the probe exited before its first marker write", which looks identical to an
// absent host capability. The probe contract must therefore be emitted on every
// verdict edge, including the edges where a cycle is most tempted to file a host
// blocker, and must never be emitted when no launch probe ran at all.
func TestAdmissionScanSigningProfileEmitsProbeContractOnEveryVerdict(t *testing.T) {
	origProducer := admissionAdhocProducerProbe
	origLaunch := admissionAdhocProducerLaunchProbe
	t.Cleanup(func() {
		admissionAdhocProducerProbe = origProducer
		admissionAdhocProducerLaunchProbe = origLaunch
	})
	admissionAdhocProducerProbe = func() (bool, string) { return true, "adhoc ok" }

	for _, tc := range []struct {
		name string
		res  adhocProducerLaunchResult
	}{
		{"launched", adhocProducerLaunchResult{Launched: true, Verdict: adhocLaunchLaunched, Detail: "marker read"}},
		{"container-minted", adhocProducerLaunchResult{Launched: true, Verdict: adhocLaunchContainerMinted, Detail: "container minted"}},
		{"deadline", adhocProducerLaunchResult{Verdict: adhocLaunchDeadline, Detail: "open accepted, nothing observed"}},
		{"refused", adhocProducerLaunchResult{Verdict: adhocLaunchRefused, Detail: "open: exit status 1"}},
		{"probe-error", adhocProducerLaunchResult{Verdict: adhocLaunchProbeError, Detail: "codesign sign: exit status 1"}},
	} {
		admissionAdhocProducerLaunchProbe = func() adhocProducerLaunchResult { return tc.res }
		var buf bytes.Buffer
		admissionScanSigningProfile(&buf, true)
		got := buf.String()
		if !strings.Contains(got, "\nadhoc_app_sandbox_producer_probe_contract=") {
			t.Fatalf("%s: missing structured probe contract field:\n%s", tc.name, got)
		}
		if !strings.Contains(got, "MAIN_ENTERED=1") {
			t.Fatalf("%s: probe contract must name the first-write marker MAIN_ENTERED=1:\n%s", tc.name, got)
		}
		if !strings.Contains(got, "before any usage/precondition check or early return") {
			t.Fatalf("%s: probe contract must forbid an early return before the marker write:\n%s", tc.name, got)
		}
	}

	// Opposite edge: with no host inventory no launch probe runs, so the contract
	// must not be printed as if a producer had been measured.
	admissionAdhocProducerLaunchProbe = func() adhocProducerLaunchResult {
		t.Fatalf("launch probe must not run without host inventory")
		return adhocProducerLaunchResult{}
	}
	var offline bytes.Buffer
	admissionScanSigningProfile(&offline, false)
	if strings.Contains(offline.String(), "adhoc_app_sandbox_producer_probe_contract=") {
		t.Fatalf("probe contract emitted without a launch probe:\n%s", offline.String())
	}
}
