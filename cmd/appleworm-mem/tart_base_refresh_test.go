package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTartBaseRefreshPlanMissingIPSWUsesDynamicNonIPSWRungs(t *testing.T) {
	dir := t.TempDir()
	config := writeTartRefreshTestConfig(t, dir)
	plan, err := buildTartBaseRefreshPlan(tartBaseRefreshOptions{
		Root:        dir,
		ConfigPath:  config,
		Home:        filepath.Join(dir, "home"),
		DestRoot:    filepath.Join(dir, "ipsw-macos"),
		HostVersion: "27.0.1",
		HostBuild:   "26A434",
		Force:       true,
		TartGet: func(name string) bool {
			return name == "macos-27.0-26a428-sipon"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan.TargetSIPOnBase != "macos-27.0.1-26a434-sipon" {
		t.Fatalf("TargetSIPOnBase = %q", plan.TargetSIPOnBase)
	}
	if plan.TargetSIPOffBase != "macos-27.0.1-26a434-sipoff" {
		t.Fatalf("TargetSIPOffBase = %q", plan.TargetSIPOffBase)
	}
	if plan.ExactIPSWPresent {
		t.Fatalf("ExactIPSWPresent = true, want false")
	}
	if !plan.IPSWOptional {
		t.Fatalf("missing IPSW must set IPSWOptional so registry/softwareupdate rungs can run")
	}
	if got := plan.ExecutorEnv["APPLEWORM_TART_BASE_REFRESH_IPSW_OPTIONAL"]; got != "1" {
		t.Fatalf("APPLEWORM_TART_BASE_REFRESH_IPSW_OPTIONAL = %q", got)
	}
	if plan.SoftwareUpdateFallbackAvailable {
		t.Fatalf("managed stale SIP-on base must not be advertised as softwareupdate fallback")
	}
	if len(plan.ExecutorArgs) != 1 || plan.ExecutorArgs[0] != "--force" {
		t.Fatalf("ExecutorArgs = %#v", plan.ExecutorArgs)
	}
}

func TestTartBaseRefreshManagedSoftwareUpdateFallbackGate(t *testing.T) {
	target := "macos-27.0.1-26a434-sipon"
	if !staleManagedSoftwareUpdateFallback("macos-27.0-26a428-sipon", target) {
		t.Fatalf("older APPLEWORM-managed macOS base must be stale for softwareupdate fallback")
	}
	if staleManagedSoftwareUpdateFallback("external-guest-agent-base", target) {
		t.Fatalf("external guest-agent fallback should remain eligible for softwareupdate")
	}
	if staleManagedSoftwareUpdateFallback(target, target) {
		t.Fatalf("target-exact managed base should not be stale")
	}
}

func TestTartBaseRefreshClearsOnlyMatchingRestoreIPSWMissingBlocker(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(work, "tart-base-refresh.blocker.json")
	restoreMissing := []byte(`{"class":"host-exact-restore-ipsw-missing","host_version":"27.0.1","host_build":"26A434"}`)
	if err := os.WriteFile(blocker, restoreMissing, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := clearRestoreIPSWMissingBlocker(dir, "27.0.1", "26A434"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(blocker); !os.IsNotExist(err) {
		t.Fatalf("matching restore-IPSW blocker still exists or unexpected stat err: %v", err)
	}

	registryFailed := []byte(`{"class":"host-exact-guest-agent-source-verify-failed","host_version":"27.0.1","host_build":"26A434","registry_source":"ghcr.io/cirruslabs/macos-tahoe-base:latest"}`)
	if err := os.WriteFile(blocker, registryFailed, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := clearRestoreIPSWMissingBlocker(dir, "27.0.1", "26A434"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(blocker)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(registryFailed) {
		t.Fatalf("non-IPSW blocker was changed: %s", got)
	}

	if err := os.WriteFile(blocker, restoreMissing, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := clearRestoreIPSWMissingBlocker(dir, "27.0.2", "26A999"); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(blocker)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(restoreMissing) {
		t.Fatalf("wrong-build restore-IPSW blocker was changed: %s", got)
	}
}

func TestTartBaseRefreshPlanKeepsStrictIPSWModeExplicit(t *testing.T) {
	dir := t.TempDir()
	config := writeTartRefreshTestConfig(t, dir)
	plan, err := buildTartBaseRefreshPlan(tartBaseRefreshOptions{
		Root:        dir,
		ConfigPath:  config,
		Home:        filepath.Join(dir, "home"),
		DestRoot:    filepath.Join(dir, "ipsw-macos"),
		HostVersion: "27.0.1",
		HostBuild:   "26A434",
		StrictIPSW:  true,
		TartGet:     func(string) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan.IPSWOptional {
		t.Fatalf("StrictIPSW should not enable optional IPSW mode")
	}
	if _, ok := plan.ExecutorEnv["APPLEWORM_TART_BASE_REFRESH_IPSW_OPTIONAL"]; ok {
		t.Fatalf("strict plan unexpectedly set optional env: %#v", plan.ExecutorEnv)
	}
}

func TestTartBaseRefreshPlanFindsExactIPSWDynamically(t *testing.T) {
	dir := t.TempDir()
	config := writeTartRefreshTestConfig(t, dir)
	dest := filepath.Join(dir, "ipsw-macos")
	ipswDir := filepath.Join(dest, "27.0.1")
	if err := os.MkdirAll(ipswDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ipsw := filepath.Join(ipswDir, "UniversalMac_27.0.1_26A434_Restore.ipsw")
	if err := os.WriteFile(ipsw, []byte("fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
	plan, err := buildTartBaseRefreshPlan(tartBaseRefreshOptions{
		Root:        dir,
		ConfigPath:  config,
		Home:        filepath.Join(dir, "home"),
		DestRoot:    dest,
		HostVersion: "27.0.1",
		HostBuild:   "26A434",
		TartGet:     func(string) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !plan.ExactIPSWPresent || plan.ExactIPSWPath != ipsw {
		t.Fatalf("exact IPSW not found dynamically: present=%v path=%q", plan.ExactIPSWPresent, plan.ExactIPSWPath)
	}
	if plan.IPSWOptional {
		t.Fatalf("staged exact IPSW should not force optional mode")
	}
}

func writeTartRefreshTestConfig(t *testing.T, dir string) string {
	t.Helper()
	config := filepath.Join(dir, "lab-resources.yaml")
	if err := os.WriteFile(config, []byte(`version: 1
runtime_host: m2
hosts:
  - id: m2
    name: test
    address: 127.0.0.1
    role: appleworm-runtime
    status: active
    expected_sip: off
    notes: test
    capabilities: [tart]
tart:
  clone_prefix: appleworm-vm
  sip_off_base: macos-27.0-26a428-sipoff
  sip_on_base: macos-27.0-26a428-sipon
  protected_bases:
    - macos-27.0-26a428-sipoff
    - macos-27.0-26a428-sipon
  bases:
    - name: macos-27.0-26a428-sipoff
      old_names: []
      macos_version: "27.0"
      build: 26A428
      sip: off
      role: verify-sipoff
      status: protected
      aqua_verified: false
      notes: test
    - name: macos-27.0-26a428-sipon
      old_names: []
      macos_version: "27.0"
      build: 26A428
      sip: on
      role: sip-dependent-verify
      status: protected
      aqua_verified: true
      notes: test
  profiles:
    - id: headless-min
      default: true
      graphics: false
      network: guest-agent-only
      allowed_for: [cpu-parser, kernel-panic, iokit]
    - id: gui-victim
      graphics: true
      network: guest-agent-only
      allowed_for: [quicklook-preview, launchservices-gui]
    - id: network-victim
      graphics: false
      network: target-required
      allowed_for: [network-daemon, hostile-server-reply]
    - id: hardware-victim
      graphics: false
      network: hardware-required
      allowed_for: [usb]
hardware: []
`), 0o644); err != nil {
		t.Fatal(err)
	}
	return config
}

func TestTartBaseRefreshGUIPreflight(t *testing.T) {
	err := tartBaseRefreshGUIPreflight(func() (string, bool) { return "console owner root", true })
	if err == nil || !strings.Contains(err.Error(), "failure_subtype=gui-session") {
		t.Fatalf("absent session must yield typed gui-session error, got %v", err)
	}
	if err := tartBaseRefreshGUIPreflight(func() (string, bool) { return "", false }); err != nil {
		t.Fatalf("present/unknown session must not block, got %v", err)
	}
}
