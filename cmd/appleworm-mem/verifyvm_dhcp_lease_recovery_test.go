package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// leaseFixture writes a vmnet-shaped /24 lease file holding n ip_address= rows.
func leaseFixture(t *testing.T, dir string, n int) string {
	t.Helper()
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString("{\n\tname=Guest\n\tip_address=192.168.64.")
		b.WriteString(itoaTest(i + 2))
		b.WriteString("\n}\n")
	}
	path := filepath.Join(dir, "dhcpd_leases")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatalf("write lease fixture: %v", err)
	}
	return path
}

func itoaTest(v int) string {
	if v == 0 {
		return "0"
	}
	digits := ""
	for v > 0 {
		digits = string(rune('0'+v%10)) + digits
		v /= 10
	}
	return digits
}

func runPreflightShell(t *testing.T, script string, env []string) string {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("preflight shell failed: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func preflightTestEnv(leasePath string, extra ...string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"APPLEWORM_TART_NETWORK_PREFLIGHT_LAUNCHCTL=/usr/bin/false",
		"APPLEWORM_TART_NETWORK_PREFLIGHT_PGREP=/usr/bin/false",
		"APPLEWORM_TART_NETWORK_PREFLIGHT_PKILL=/usr/bin/true",
		"APPLEWORM_TART_NETWORK_PREFLIGHT_SUDO=",
		"APPLEWORM_TART_DHCP_LEASE_FILE=" + leasePath,
	}
	return append(env, extra...)
}

// The static 240-lease threshold declared the pool healthy at 212 accumulated
// leases while every guest failed with "no IP address found" (runtime-host.example,
// 27.0/26A5425a, 2026-09-03). The threshold must be DERIVED from the observed
// vmnet pool so this exact occupancy resets.
func TestTartNetworkPreflightDerivesThresholdFromObservedPool(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("preflight shell is Darwin-only")
	}
	dir := t.TempDir()
	lease := leaseFixture(t, dir, 212)
	got := runPreflightShell(t, tartNetworkPreflightShell(), preflightTestEnv(lease))
	if !strings.Contains(got, "reset saturated DHCP leases count=212 threshold=202 pool=192.168.64.0/24 usable=253") {
		t.Fatalf("derived threshold did not reset the reported failing occupancy: %q", got)
	}
	if _, err := os.Stat(lease); !os.IsNotExist(err) {
		t.Fatalf("saturated lease file was not reset: err=%v", err)
	}
}

// Opposite edge: wiping leases is destructive to every running guest, so a
// genuinely healthy pool must never be reset, and the note must still carry the
// derived pool provenance so the threshold stays auditable.
func TestTartNetworkPreflightLeavesHealthyPoolIntact(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("preflight shell is Darwin-only")
	}
	dir := t.TempDir()
	lease := leaseFixture(t, dir, 12)
	got := runPreflightShell(t, tartNetworkPreflightShell(), preflightTestEnv(lease))
	// Structured token, not the bare word "reset": the healthy line now reports
	// reset=none, and matching the substring would false-fire on it.
	if tartLeaseResetApplied(got) || !strings.Contains(got, "reset=none") {
		t.Fatalf("healthy 12-lease pool was reset: %q", got)
	}
	if !strings.Contains(got, "DHCP leases count=12 threshold=202 pool=192.168.64.0/24 usable=253") {
		t.Fatalf("healthy note missing derived pool provenance: %q", got)
	}
	if _, err := os.Stat(lease); err != nil {
		t.Fatalf("healthy lease file was destroyed: %v", err)
	}
}

// verify-vm's one-shot boot recovery drives the reset through this env, so the
// forced path must fire below the threshold AND name itself "forced" so the
// reason survives into the run record instead of reading as saturation.
func TestTartNetworkPreflightForcedResetIgnoresThreshold(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("preflight shell is Darwin-only")
	}
	dir := t.TempDir()
	lease := leaseFixture(t, dir, 3)
	got := runPreflightShell(t, tartNetworkPreflightShell(),
		preflightTestEnv(lease, "APPLEWORM_TART_DHCP_LEASE_FORCE_RESET=1"))
	if !strings.Contains(got, "reset forced DHCP leases count=3") {
		t.Fatalf("forced reset did not fire or did not name its reason: %q", got)
	}

	lease = leaseFixture(t, dir, 3)
	got = runPreflightShell(t, tartNetworkPreflightShell(),
		preflightTestEnv(lease, "APPLEWORM_TART_DHCP_LEASE_FORCE_RESET=0"))
	if tartLeaseResetApplied(got) || !strings.Contains(got, "reset=none") {
		t.Fatalf("FORCE_RESET=0 still reset a healthy pool: %q", got)
	}
	if _, err := os.Stat(lease); err != nil {
		t.Fatalf("FORCE_RESET=0 destroyed the lease file: %v", err)
	}
}

// The preflight body is duplicated between the Go binary and the standalone
// script (tart-base-refresh.sh and tart-vm-health-watchdog.sh call the script
// directly). Silent drift between the two is the defect class this guards.
func TestTartNetworkPreflightShellMatchesRepoScript(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("preflight shell is Darwin-only")
	}
	scriptPath := filepath.Join("..", "..", "scripts", "tart-network-preflight.sh")
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}
	for _, n := range []int{3, 212} {
		dir := t.TempDir()
		embeddedLease := leaseFixture(t, dir, n)
		embedded := runPreflightShell(t, tartNetworkPreflightShell(), preflightTestEnv(embeddedLease))

		dir2 := t.TempDir()
		scriptLease := leaseFixture(t, dir2, n)
		script := runPreflightShell(t, string(raw), preflightTestEnv(scriptLease))

		norm := func(s, leasePath string) string {
			out := []string{}
			for _, line := range strings.Split(s, "\n") {
				if i := strings.Index(line, " backup="); i >= 0 {
					line = line[:i]
				}
				out = append(out, strings.ReplaceAll(line, leasePath, "<lease>"))
			}
			return strings.Join(out, "\n")
		}
		if got, want := norm(embedded, embeddedLease), norm(script, scriptLease); got != want {
			t.Fatalf("embedded preflight drifted from scripts/tart-network-preflight.sh at %d leases:\nembedded=%q\nscript  =%q", n, got, want)
		}
	}
}

// Only the deterministic "the guest never got a DHCP lease" evidence may trigger
// the destructive one-shot lease-pool reset. A slow boot or any other tart error
// must NOT wipe the host's leases.
func TestTartBootFailedForMissingLeaseOnlyMatchesNoIP(t *testing.T) {
	for _, want := range []string{
		"no IP address found",
		"no IP address found, is your VM running?",
		"Error: no ip address found",
	} {
		if !tartBootFailedForMissingLease(want) {
			t.Fatalf("missing-lease evidence not recognised: %q", want)
		}
	}
	for _, reject := range []string{
		"",
		"signal: killed",
		"context deadline exceeded",
		"the VM is still booting",
		"utimes(2) Operation not permitted",
		"Error: vm \"appleworm-vm-1\" does not exist",
	} {
		if tartBootFailedForMissingLease(reject) {
			t.Fatalf("non-lease boot failure would trigger a destructive lease reset: %q", reject)
		}
	}
}

// The recovery must be one-shot and gated on the missing-lease class: an
// unconditional or looping retry would double every real boot_timeout and could
// wipe host leases on unrelated failures.
func TestVerifyVMLeaseRecoveryIsOneShotAndClassGated(t *testing.T) {
	src, err := os.ReadFile("verifyvm.go")
	if err != nil {
		t.Fatalf("read verifyvm.go: %v", err)
	}
	text := string(src)
	if strings.Count(text, "bootProbe.ObservedNoLease") != 1 {
		t.Fatalf("boot lease recovery must be gated exactly once on the typed missing-lease field")
	}
	if strings.Contains(text, "tartBootFailedForMissingLease(bootEvidence)") {
		t.Fatal("recovery gate must not re-derive the class by substring-matching rendered evidence")
	}
	if strings.Count(text, `APPLEWORM_TART_DHCP_LEASE_FORCE_RESET=1`) != 1 {
		t.Fatalf("forced lease reset must have exactly one call site")
	}
	start := strings.Index(text, `if !booted && bootProbe.ObservedNoLease {`)
	if start < 0 {
		t.Fatal("boot lease recovery block not found")
	}
	end := strings.Index(text[start:], "\n\tif !booted {")
	if end < 0 {
		t.Fatal("boot lease recovery must fall through to the boot_timeout terminal")
	}
	block := text[start : start+end]
	for _, banned := range []string{"for {", "for !booted", "goto "} {
		if strings.Contains(block, banned) {
			t.Fatalf("boot lease recovery must not loop (found %q):\n%s", banned, block)
		}
	}
	if !strings.Contains(block, `res["tart_dhcp_recovery"]`) {
		t.Fatalf("lease recovery must record its own structured evidence field:\n%s", block)
	}
	if !strings.Contains(block, "after dhcp lease-pool reset: ") {
		t.Fatalf("post-recovery boot_timeout evidence must say the reset was already tried:\n%s", block)
	}
}

// REGRESSION (2026-09-03): `tart ip` is polled with a short per-call timeout, so
// on a loaded host the probe process is killed before it answers and returns
// empty output plus `signal: killed`. That inconclusive TRANSPORT failure used
// to overwrite tart's conclusive "no IP address found" answer in the single
// evidence string, and the lease-pool self-heal is gated on that class -- so the
// self-heal was suppressed on 68 of 106 recorded boot_timeout rows, including
// verify-vm_macos-27_0-26a5425a-sipoff runs at 03:49 and 04:07 on runtime-host.example
// 27.0/26A5425a that met every precondition. The class must survive a killed
// tail probe.
func TestWaitTartIPKilledProbeDoesNotEraseNoLeaseClass(t *testing.T) {
	start := time.Unix(1000, 0)
	current := start
	call := 0
	fakeTart := func(secs int, args ...string) (string, error) {
		call++
		current = current.Add(time.Duration(secs) * time.Second)
		if call == 1 {
			// tart answered: conclusive, and the self-healable class.
			return "no IP address found, is your VM running?", fmt.Errorf("exit status 1")
		}
		// probe killed by its own context timeout: no output at all.
		return "", fmt.Errorf("signal: killed")
	}
	sleep := func(d time.Duration) { current = current.Add(d) }

	probe := waitTartIP("vm", 30*time.Second, fakeTart, sleep, func() time.Time { return current }, nil)
	if probe.Booted {
		t.Fatal("unexpected boot success")
	}
	if !probe.ObservedNoLease {
		t.Fatalf("killed tail probe erased the missing-lease class: %+v", probe)
	}
	if probe.Inconclusive == 0 || probe.Inconclusive >= probe.Probes {
		t.Fatalf("probe accounting wrong: %+v", probe)
	}
	if !strings.Contains(probe.Evidence, "no IP address found") {
		t.Fatalf("evidence lost tart's conclusive answer: %q", probe.Evidence)
	}
	if !strings.Contains(probe.Evidence, "inconclusive") || !strings.Contains(probe.Evidence, "signal: killed") {
		t.Fatalf("evidence hid host contention instead of annotating it: %q", probe.Evidence)
	}
}

// MUST-STILL-FAIL twin: when NO probe ever answered we have zero observations of
// the guest. ObservedNoLease must stay false and the evidence must NOT contain
// the phrase that authorises wiping the host's DHCP lease pool.
func TestWaitTartIPAllProbesKilledNeverClaimsMissingLease(t *testing.T) {
	current := time.Unix(1000, 0)
	fakeTart := func(secs int, args ...string) (string, error) {
		current = current.Add(time.Duration(secs) * time.Second)
		return "", fmt.Errorf("signal: killed")
	}
	sleep := func(d time.Duration) { current = current.Add(d) }

	probe := waitTartIP("vm", 30*time.Second, fakeTart, sleep, func() time.Time { return current }, nil)
	if probe.Booted {
		t.Fatal("unexpected boot success")
	}
	if probe.ObservedNoLease {
		t.Fatalf("a lease-pool wipe would be authorised from zero observations: %+v", probe)
	}
	if tartBootFailedForMissingLease(probe.Evidence) {
		t.Fatalf("rendered evidence synthesised the missing-lease phrase: %q", probe.Evidence)
	}
	if probe.Inconclusive != probe.Probes || probe.Probes == 0 {
		t.Fatalf("probe accounting wrong: %+v", probe)
	}
	if !strings.Contains(probe.Evidence, "never answered") {
		t.Fatalf("evidence must name the inconclusive poll: %q", probe.Evidence)
	}
}

// Opposite edge: a healthy boot still returns the IP verbatim as evidence and
// claims no failure class.
func TestWaitTartIPSuccessKeepsIPEvidence(t *testing.T) {
	current := time.Unix(1000, 0)
	fakeTart := func(secs int, args ...string) (string, error) {
		current = current.Add(time.Duration(secs) * time.Second)
		return "192.168.64.7\n", nil
	}
	probe := waitTartIP("vm", 30*time.Second, fakeTart, func(d time.Duration) { current = current.Add(d) }, func() time.Time { return current }, nil)
	if !probe.Booted || probe.Evidence != "192.168.64.7" {
		t.Fatalf("healthy boot regressed: %+v", probe)
	}
	if probe.ObservedNoLease || probe.Inconclusive != 0 {
		t.Fatalf("healthy boot reported a failure class: %+v", probe)
	}
}

// A reset RELEASES held leases; with zero leases held there is nothing to
// release. Observed on runtime-host.example 2026-09-03: /var/db/dhcpd_leases did not
// exist after 02:40, so every later forced reset wrote an empty backup, killed
// bootpd, and still bought verify-vm a second full clone+boot deadline.
func TestTartNetworkPreflightSkipsForcedResetOnEmptyPool(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("preflight shell is Darwin-only")
	}
	dir := t.TempDir()
	missing := filepath.Join(dir, "dhcpd_leases")
	got := runPreflightShell(t, tartNetworkPreflightShell(),
		preflightTestEnv(missing, "APPLEWORM_TART_DHCP_LEASE_FORCE_RESET=1"))
	if !strings.Contains(got, "reset=skipped-empty-pool") {
		t.Fatalf("forced reset on an empty pool was not skipped: %q", got)
	}
	if tartLeaseResetApplied(got) {
		t.Fatalf("skipped reset reported as applied: %q", got)
	}
	if strings.Contains(got, "backup=") {
		t.Fatalf("skipped reset still wrote a backup: %q", got)
	}

	// Opposite edge (must still fire): a non-empty pool under FORCE_RESET is
	// still reset, and reports reset=applied so verify-vm pays the retry.
	lease := leaseFixture(t, dir, 3)
	got = runPreflightShell(t, tartNetworkPreflightShell(),
		preflightTestEnv(lease, "APPLEWORM_TART_DHCP_LEASE_FORCE_RESET=1"))
	if !strings.Contains(got, "reset forced DHCP leases count=3") || !tartLeaseResetApplied(got) {
		t.Fatalf("forced reset on a populated pool regressed: %q", got)
	}
	if _, err := os.Stat(lease); err == nil {
		t.Fatalf("populated pool was not actually reset: %q", got)
	}

	// And a healthy below-threshold pool still reports no reset at all.
	lease = leaseFixture(t, dir, 3)
	got = runPreflightShell(t, tartNetworkPreflightShell(), preflightTestEnv(lease))
	if !strings.Contains(got, "reset=none") || tartLeaseResetApplied(got) {
		t.Fatalf("healthy pool did not report reset=none: %q", got)
	}
	if _, err := os.Stat(lease); err != nil {
		t.Fatalf("healthy pool lease file was destroyed: %v", err)
	}
}

// The second clone+boot must be gated on the reset having been APPLIED, so an
// unhelpable host condition parks the lead once instead of twice.
func TestVerifyVMSkipsRetryWhenLeaseResetNotApplied(t *testing.T) {
	src, err := os.ReadFile("verifyvm.go")
	if err != nil {
		t.Fatalf("read verifyvm.go: %v", err)
	}
	text := string(src)
	if strings.Count(text, "tartLeaseResetApplied(recovery)") != 1 {
		t.Fatal("the boot retry must be gated exactly once on an applied lease reset")
	}
	gate := strings.Index(text, "if !tartLeaseResetApplied(recovery) {")
	retry := strings.Index(text, "retryGuest, retryErr := startTartGuest(name, ")
	if gate < 0 || retry < 0 || gate > retry {
		t.Fatal("the applied-reset gate must precede the second clone+boot")
	}
	// The lease ladder presupposes a guest that ACTUALLY RAN. A guest process
	// that already exited can never acquire a lease, so the guest-exit abort
	// must precede the ObservedNoLease branch or the recovery fires on a false
	// premise and writes "lease-pool saturation ruled out" about a guest that
	// never started.
	exitAbort := strings.Index(text, "if !booted && bootProbe.GuestExited {")
	leaseBranch := strings.Index(text, "if !booted && bootProbe.ObservedNoLease {")
	if exitAbort < 0 || leaseBranch < 0 || exitAbort > leaseBranch {
		t.Fatal("the guest-exit abort must precede the lease-pool recovery branch")
	}
	if !strings.Contains(text, "lease-pool saturation ruled out as the cause") {
		t.Fatal("the skipped-retry evidence must record what was ruled out")
	}
	if !tartLeaseResetApplied("tart-network-preflight: reset forced DHCP leases count=3 reset=applied backup=/x") {
		t.Fatal("applied reset not recognised")
	}
	for _, reject := range []string{
		"",
		"tart-network-preflight: DHCP lease reset skipped, pool already empty count=0 reset=skipped-empty-pool",
		"tart-network-preflight: DHCP leases count=3 threshold=202 reset=none",
	} {
		if tartLeaseResetApplied(reject) {
			t.Fatalf("a retry would be paid for a reset that released nothing: %q", reject)
		}
	}
}
