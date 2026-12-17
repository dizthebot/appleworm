package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestHunterCommandMatchesCanonicalAndCompatibilityEntrypoints(t *testing.T) {
	for _, argv := range [][]string{
		{"node", "runner/hunt-orchestrator.mjs"},
		{"/opt/homebrew/bin/node", "/Users/example/appleworm/runner/hunt-claude.mjs"},
	} {
		if !hunterCommandMatches(argv) {
			t.Fatalf("hunterCommandMatches(%q)=false", argv)
		}
	}
	if hunterCommandMatches([]string{"node", "runner/hunt-codex.mjs"}) {
		t.Fatal("hunt-codex must not match the persistent hunter entrypoint")
	}
}

func TestCmdLeaseBlocksSameWallLead(t *testing.T) {
	withLeaseBudgetFixture(t)

	out := captureStdout(t, func() {
		cmdLease([]string{
			"-key", "quicklook_web_archive-webkit_webarchive-webarchive",
			"-worker", "test-worker",
		})
	})
	if !strings.HasPrefix(out, "blocked:") {
		t.Fatalf("lease output = %q, want blocked", out)
	}
	if !learning.LeaseLead("quicklook_web_archive-webkit_webarchive-webarchive", "other-worker", 60) {
		t.Fatal("blocked lease should not claim the key")
	}
}

func TestFeedbackIssueLivePipelineTimeoutCoversSlowCurrentMetrics(t *testing.T) {
	t.Setenv(feedbackIssueLivePipelineTimeoutEnv, "")
	if got := feedbackIssueLivePipelineTimeout(); got < 2*time.Minute {
		t.Fatalf("live pipeline fallback timeout = %s, want at least 2m for current metrics", got)
	}

	t.Setenv(feedbackIssueLivePipelineTimeoutEnv, "90000")
	if got := feedbackIssueLivePipelineTimeout(); got != 90*time.Second {
		t.Fatalf("env timeout = %s, want 90s", got)
	}

	t.Setenv(feedbackIssueLivePipelineTimeoutEnv, "0")
	if got := feedbackIssueLivePipelineTimeout(); got < 2*time.Minute {
		t.Fatalf("invalid env timeout = %s, want default at least 2m", got)
	}
}

func TestCmdEscalateReconcileHelpDoesNotMutate(t *testing.T) {
	learnDir := t.TempDir()
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	learning.OpenPrimitiveEscalation("orphan-lead", "orphan surface", "artifact.txt", "no active finding")

	for _, helpArg := range []string{"--help", "-help"} {
		out := captureStdout(t, func() {
			cmdEscalateReconcile([]string{helpArg})
		})
		if !strings.Contains(out, "usage: appleworm-mem escalate-reconcile") {
			t.Fatalf("%s output missing usage: %q", helpArg, out)
		}
		if open := learning.ListEscalations("open"); len(open) != 1 || open[0].LeadKey != "orphan-lead" {
			t.Fatalf("%s mutated open escalations: %+v", helpArg, open)
		}
	}
}

func TestCmdEscalateReconcileNoArgStillWallsOrphanRow(t *testing.T) {
	learnDir := t.TempDir()
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	learning.OpenPrimitiveEscalation("orphan-lead", "orphan surface", "artifact.txt", "no active finding")

	out := captureStdout(t, func() {
		cmdEscalateReconcile(nil)
	})
	if !strings.Contains(out, "reconciled escalations:") {
		t.Fatalf("no-arg reconcile did not run: %q", out)
	}
	if strings.Contains(out, "usage: appleworm-mem escalate-reconcile") {
		t.Fatalf("no-arg reconcile printed usage instead of reconciling: %q", out)
	}
	// Fail-safe: with no active-findings index the reconciler must wall nothing
	// rather than mass-quarantine the queue.
	if open := learning.ListEscalations("open"); len(open) != 1 || open[0].LeadKey != "orphan-lead" {
		t.Fatalf("empty-active fail-safe lost; open rows: %+v", open)
	}
}

func TestEscalateReconcileHelpArgOnlyMatchesHelpTokens(t *testing.T) {
	for _, arg := range []string{"-h", "-help", "--help", "help", " help "} {
		if !escalateReconcileHelpArg(arg) {
			t.Fatalf("help token %q not recognized", arg)
		}
	}
	for _, arg := range []string{"backlog", "aliases", "", "helpful"} {
		if escalateReconcileHelpArg(arg) {
			t.Fatalf("non-help arg %q swallowed as help", arg)
		}
	}
}

func TestEscalationIsOverseerOwnedFromTypedResearchIntelTags(t *testing.T) {
	manifest := &intelligence.ResearchIntelManifest{Cues: []intelligence.ResearchIntelCue{
		{ID: "apple-cve-miss-review-cve-2024-40788-macos-12-7-6-kernel", Tags: []string{"apple-cve", "overseer-repair", "self-improvement"}},
		{ID: "apple-cve-target-map-cve-2026-99999-macos-kernel", Tags: []string{"apple-cve", "target-map"}},
	}}
	if !escalationIsOverseerOwned(learning.Escalation{LeadKey: "apple-cve-cve-2024-40788-macos-12-7-6-kernel"}, manifest) {
		t.Fatal("typed overseer-repair/self-improvement cue must be excluded from hunter escalation")
	}
	if escalationIsOverseerOwned(learning.Escalation{LeadKey: "apple-cve-cve-2026-99999-macos-kernel"}, manifest) {
		t.Fatal("neighboring target-map CVE cue must remain hunter-owned")
	}
}

func TestCmdLeaseOverrideNewMethodClaimsLead(t *testing.T) {
	withLeaseBudgetFixture(t)

	out := captureStdout(t, func() {
		cmdLease([]string{
			"-key", "ql-webarchive-new-method",
			"-worker", "test-worker",
			"-surface", "WebArchive",
			"-strategy", "classswap",
			"-class", "type-confusion",
			"-method", "structure-preserving-fuzz",
			"-location", "WebKit WebArchive decode",
			"-override-new-method",
		})
	})
	if strings.TrimSpace(out) != "ok" {
		t.Fatalf("lease output = %q, want ok", out)
	}
}

func TestCmdLeaseAcceptsGeneratedNoteMetadata(t *testing.T) {
	learnDir := t.TempDir()
	cmd := exec.Command("go", "run", ".", "lease",
		"-key", "generated-note-compat",
		"-worker", "test-worker",
		"-note", "cost_est=medium reward=Tier-B/C",
	)
	cmd.Env = append(os.Environ(), "APPLEWORM_LEARNING_DIR="+learnDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("lease with generated -note metadata failed: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("lease output = %q, want ok", out)
	}
}

func TestCmdLeaseOverrideNewMethodDoesNotBypassClosedCurrentBuildDossier(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	key := "quicklook_web_archive-webkit_webarchive-webarchive"
	reachable := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook web archive\tqlmanage\tWebKit WebArchive\twebarchive\ttype-confusion\tstructure-preserving-fuzz\tqlmanage -t sample.webarchive\tclosed exact decoder\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(reachable), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := learning.LeadWorkspaceForKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(info.EvidenceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	build := learning.CurrentBuild()
	evidence := filepath.Join(info.EvidenceDir, "current_build_"+build+"_decode_gate.txt")
	if err := os.WriteFile(evidence, []byte("single decodeObjectOfClass gate on "+build+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	learning.Observe(learning.AttemptResult{
		Lead:     key,
		Surface:  "QuickLook web archive",
		Strategy: "build-regression-admission",
		Outcome:  "rejected",
		Class:    "type-confusion",
		Method:   "static-audit",
		Location: "WebCore:LegacyWebArchive::createResourceResponseFromMacArchivedData",
		Evidence: evidence,
		WallLead: true,
		Note:     "hard_wall:primitive=LegacyWebArchive decode gate;flag=not_applicable;failed=singular decodeObjectOfClass gate on " + build + ";alternate=QuickLook and WKWebView consumers;root_cause=no untyped decode path on current build",
	})

	out := captureStdout(t, func() {
		cmdLease([]string{
			"-key", key,
			"-worker", "test-worker",
			"-method", "runtime-trace",
			"-override-new-method",
		})
	})
	if !strings.HasPrefix(out, "blocked:") {
		t.Fatalf("lease output = %q, want closed-dossier blocked", out)
	}
	if !learning.LeaseLead(key, "other-worker", 60) {
		t.Fatal("blocked lease should not claim the key")
	}
}

func TestCmdEscalateListDecoratesHardwareGatedRows(t *testing.T) {
	learnDir := t.TempDir()
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	learning.OpenPrimitiveEscalation(
		"yield:SCSITaskUserClient:iokit-externalmethod-doublefetch",
		"SCSITaskUserClient provider topology",
		"",
		"hardware-gated retry restored after synthesis audit: keep parked for Cynthion/FaceDancer class08_06_50 provider state; do not treat missing USB provider as permanent wall",
	)

	out := captureStdout(t, func() {
		cmdEscalateList([]string{"-status", "open"})
	})
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("escalate-list JSON parse failed: %v\n%s", err, out)
	}
	if len(rows) != 1 {
		t.Fatalf("escalate-list rows=%d, want 1: %s", len(rows), out)
	}
	if got, _ := rows[0]["hardware_gated"].(bool); !got {
		t.Fatalf("hardware_gated missing/false in row: %#v", rows[0])
	}
	if got, _ := rows[0]["hardware_label"].(string); !strings.Contains(got, "USB") {
		t.Fatalf("hardware_label=%q, want USB blocker", got)
	}
	if got, _ := rows[0]["hardware_synthesis"].(string); !strings.Contains(got, "USB synthesis audit") {
		t.Fatalf("hardware_synthesis=%q, want USB synthesis audit", got)
	}
}

func TestCmdEscalateImpactChangeSetsTypedOverride(t *testing.T) {
	learnDir := t.TempDir()
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	learning.OpenPrimitiveEscalation("sent-lead", "service", "", "upgrade")

	out := captureStdout(t, func() {
		cmdEscalateImpactChange([]string{"-lead", "sent-lead", "-enabled=true"})
	})
	if strings.TrimSpace(out) != "updated" {
		t.Fatalf("output=%q want updated", out)
	}
	rows := learning.ListEscalations("open")
	if len(rows) != 1 || !rows[0].ImpactTierChange {
		t.Fatalf("typed impact-tier override not persisted: %+v", rows)
	}
}

func TestCmdEscalateListEmitsTypedHardwareSynthesisResolution(t *testing.T) {
	learnDir := t.TempDir()
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	learning.OpenPrimitiveEscalation(
		"yield:hardware-synthesis:specific",
		"hardware-synthesis",
		"",
		"Required artifact satisfied: software replay attempted and exact physical-only reason recorded.",
	)

	out := captureStdout(t, func() {
		cmdEscalateList([]string{"-status", "open"})
	})
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("escalate-list JSON parse failed: %v\n%s", err, out)
	}
	if len(rows) != 1 {
		t.Fatalf("escalate-list rows=%d, want 1: %s", len(rows), out)
	}
	if got, _ := rows[0]["hardware_synthesis_resolved"].(bool); !got {
		t.Fatalf("hardware_synthesis_resolved missing/false in row: %#v", rows[0])
	}
}

func TestCmdHotTargetsFiltersClassBeforeLimit(t *testing.T) {
	dir := t.TempDir()
	learnDir := filepath.Join(dir, "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	reachable := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickTime thumbnails\tqlmanage\tVideoToolbox H264\tmov/mp4/h264\tmemory-safety-codec\tstructure-preserving-fuzz\ttimeout 120 qlmanage -t <sample.mov>\thigher global score\n" +
		"XPC privileged sink\tKeyboardServices\tKeyboardServices TextReplacement\txpc/spoof\tspoofed-injection\truntime-trace\tsandboxed app NSXPC connection\tfocus class target\n"
	if err := os.WriteFile(filepath.Join(dir, "reachable_parsers.tsv"), []byte(reachable), 0o644); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	out := captureStdout(t, func() {
		cmdHotTargets([]string{"-n", "1", "-class", "spoofed-injection"})
	})
	if !strings.Contains(out, "class=spoofed-injection") {
		t.Fatalf("hot-target output = %q, want focus class row", out)
	}
	if strings.Contains(out, "class=memory-safety-codec") {
		t.Fatalf("hot-target output = %q, should not include higher-scored non-focus row", out)
	}
}

func TestCmdCoverageGapsFiltersClassBeforeLimit(t *testing.T) {
	learnDir := t.TempDir()
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	learning.RecordCoverage("memory-safety-codec", "structure-preserving-fuzz", "VideoToolbox:H264", "old-build-a", "parsed", false, "", "", 100)
	learning.RecordCoverage("spoofed-injection", "runtime-trace", "KeyboardServices:TextReplacement", "old-build-b", "parsed", false, "", "", 200)

	out := captureStdout(t, func() {
		cmdCoverage([]string{"-gaps", "-n", "1", "-class", "spoofed-injection"})
	})
	if !strings.Contains(out, "spoofed-injection") {
		t.Fatalf("coverage output = %q, want focus class row", out)
	}
	if strings.Contains(out, "memory-safety-codec") {
		t.Fatalf("coverage output = %q, should not include higher-sorted non-focus row", out)
	}
}

func TestLiveSingletonFallsBackToLaunchdPIDWhenProcessProbeUnavailable(t *testing.T) {
	ok, detail := liveSingletonOK(procScanResult{unavailable: true, detail: "pgrep: Cannot get process list"}, []launchdProcStatus{
		{label: "system/com.appleworm.hunt", running: false, state: "state = spawn scheduled"},
		{label: "gui/501/com.appleworm.hunt", running: true, state: "state = running", pid: "40333"},
	})
	if !ok {
		t.Fatalf("liveSingletonOK returned false, detail=%q", detail)
	}
	if !strings.Contains(detail, "process probe unavailable") || !strings.Contains(detail, "40333") {
		t.Fatalf("detail = %q, want process-probe fallback with launchd pid", detail)
	}
}

func TestHunterWorkerHealthAllowsDisabledPSWhenHunterSingletonIsHealthy(t *testing.T) {
	ok, detail := hunterWorkerHealth(procScanResult{
		unavailable: true,
		detail:      "ps probe disabled; set APPLEWORM_DOCTOR_PS_PROBES=1 for backend worker enumeration",
	}, true)
	if !ok {
		t.Fatalf("hunterWorkerHealth returned false, detail=%q", detail)
	}
	if !strings.Contains(detail, "hunter singleton authoritative") {
		t.Fatalf("detail = %q, want singleton-authoritative skip", detail)
	}
}

func TestHunterWorkerHealthAllowsUnavailableProbeWhenHunterSingletonIsHealthy(t *testing.T) {
	ok, detail := hunterWorkerHealth(procScanResult{
		unavailable: true,
		detail:      "pgrep: Cannot get process list",
	}, true)
	if !ok {
		t.Fatalf("hunterWorkerHealth returned false, detail=%q", detail)
	}
	if !strings.Contains(detail, "backend worker enumeration unavailable") || !strings.Contains(detail, "hunter singleton authoritative") {
		t.Fatalf("detail = %q, want unavailable-probe fallback with singleton authority", detail)
	}
}

func TestHunterWorkerHealthStillWarnsOnUnexpectedProbeFailure(t *testing.T) {
	ok, detail := hunterWorkerHealth(procScanResult{
		unavailable: true,
		detail:      "pgrep failed",
	}, true)
	if !ok {
		t.Fatalf("hunterWorkerHealth returned false, detail=%q", detail)
	}
	if !strings.Contains(detail, "backend worker enumeration unavailable") || !strings.Contains(detail, "hunter singleton authoritative") {
		t.Fatalf("detail = %q, want unavailable-probe fallback with singleton authority", detail)
	}
}

func TestLiveSingletonDoesNotMaskVisibleDuplicatePids(t *testing.T) {
	ok, detail := liveSingletonOK(procScanResult{pids: []string{"101", "202"}}, []launchdProcStatus{
		{label: "system/com.appleworm.overseer", running: true, state: "state = running", pid: "101"},
	})
	if ok {
		t.Fatalf("liveSingletonOK returned true for duplicate visible pids, detail=%q", detail)
	}
	if !strings.Contains(detail, "2 pid(s): 101,202") {
		t.Fatalf("detail = %q, want visible duplicate pid failure", detail)
	}
}

func TestLiveSingletonAllowsOverseerLaunchdWrapperBetweenNodePasses(t *testing.T) {
	ok, detail := liveSingletonOK(procScanResult{pids: nil}, []launchdProcStatus{
		{label: "system/com.appleworm.overseer", running: true, state: "state = running", pid: "61375"},
	}, true)
	if !ok {
		t.Fatalf("liveSingletonOK returned false for launchd wrapper, detail=%q", detail)
	}
	if !strings.Contains(detail, "0 runner pid(s)") || !strings.Contains(detail, "61375") {
		t.Fatalf("detail = %q, want launchd wrapper pid detail", detail)
	}
}

func TestLiveSingletonDoesNotAllowLaunchdWrapperByDefault(t *testing.T) {
	ok, detail := liveSingletonOK(procScanResult{pids: nil}, []launchdProcStatus{
		{label: "system/com.appleworm.hunt", running: true, state: "state = running", pid: "62190"},
	})
	if ok {
		t.Fatalf("liveSingletonOK returned true for default launchd wrapper fallback, detail=%q", detail)
	}
	if !strings.Contains(detail, "0 pid(s)") {
		t.Fatalf("detail = %q, want zero visible pid failure", detail)
	}
}

func TestPidsFromPSIgnoresCommandsThatOnlyMentionRunnerPath(t *testing.T) {
	out := `
101 /opt/homebrew/bin/node runner/overseer.mjs
202 /bin/zsh -lc pgrep -fl 'runner/overseer.mjs'
303 codex exec inspect runner/overseer.mjs health
`
	got := pidsFromPS(out, "runner/overseer.mjs")
	if diff := strings.Join(got, ","); diff != "101" {
		t.Fatalf("pidsFromPS = %q, want only the real runner pid 101", diff)
	}
}

func TestOverseerPidsFromPSPrefersNodeRunnerAndFallsBackToWrapper(t *testing.T) {
	out := `
101 /opt/homebrew/bin/node runner/overseer.mjs
202 /bin/zsh -l /Users/example/appleworm/scripts/run-overseer.sh
303 /usr/bin/lockf -s -k -t 0 /tmp/overseer.lock /bin/zsh -l /Users/example/appleworm/scripts/run-overseer.sh
404 codex exec inspect runner/overseer.mjs scripts/run-overseer.sh
405 /opt/homebrew/bin/node runner/unrelated.mjs
`
	got := overseerPidsFromPS(out)
	if diff := strings.Join(got, ","); diff != "101" {
		t.Fatalf("overseerPidsFromPS = %q, want only the Node runner pid 101", diff)
	}

	// When the Node runner is not present, fall back to the wrapper shell.
	out = `
202 /bin/zsh -l /Users/example/appleworm/scripts/run-overseer.sh
303 /usr/bin/lockf -s -k -t 0 /tmp/overseer.lock /bin/zsh -l /Users/example/appleworm/scripts/run-overseer.sh
`
	got = overseerPidsFromPS(out)
	if diff := strings.Join(got, ","); diff != "202" {
		t.Fatalf("overseerPidsFromPS fallback = %q, want wrapper pid 202", diff)
	}
}

func TestPidsFromPSKeepsTwoRealRunnerProcessesVisible(t *testing.T) {
	out := `
101 /opt/homebrew/bin/node runner/overseer.mjs
202 /usr/local/bin/node /Users/example/appleworm/runner/overseer.mjs
`
	got := pidsFromPS(out, "runner/overseer.mjs")
	if diff := strings.Join(got, ","); diff != "101,202" {
		t.Fatalf("pidsFromPS = %q, want both real runner pids", diff)
	}
}

func TestDeployMaintenanceRestartActiveHonorsStrictAndAge(t *testing.T) {
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })
	if err := os.MkdirAll("data", 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join("data", "APPLEWORM_MAINTENANCE_RESTART")
	if err := os.WriteFile(marker, []byte("deploy-m2 runtime restart test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_DOCTOR_DEPLOY_STRICT", "")
	ok, detail := deployMaintenanceRestartActive(time.Hour)
	if !ok || !strings.Contains(detail, "deploy-m2 runtime restart test") {
		t.Fatalf("maintenance active = %v detail=%q, want fresh marker active", ok, detail)
	}
	t.Setenv("APPLEWORM_DOCTOR_DEPLOY_STRICT", "1")
	ok, _ = deployMaintenanceRestartActive(time.Hour)
	if ok {
		t.Fatal("strict deploy doctor must ignore maintenance marker")
	}
	t.Setenv("APPLEWORM_DOCTOR_DEPLOY_STRICT", "")
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(marker, old, old); err != nil {
		t.Fatal(err)
	}
	ok, _ = deployMaintenanceRestartActive(time.Minute)
	if ok {
		t.Fatal("stale maintenance marker should not soften doctor")
	}
}

func TestLocalCheckoutDisabledMarker(t *testing.T) {
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })
	if localCheckoutDisabled() {
		t.Fatal("local checkout should not be disabled without marker")
	}
	if err := os.MkdirAll("data", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("data", "APPLEWORM_LOCAL_DISABLED"), []byte("disabled\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !localCheckoutDisabled() {
		t.Fatal("local checkout disabled marker should be detected")
	}
}

func TestCmdDoctorLockHeldExitsNonzero(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(root, "work", ".doctor-lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	if _, err := lockFile.WriteString(strconv.Itoa(os.Getpid()) + "\n"); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestCmdDoctorLockHeldHelper")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "APPLEWORM_TEST_DOCTOR_LOCK_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("locked doctor exited success; output:\n%s", out)
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("locked doctor error = %T %v; output:\n%s", err, err, out)
	}
	if code := exitErr.ExitCode(); code != doctorLockHeldExitCode {
		t.Fatalf("locked doctor exit code = %d, want %d; output:\n%s", code, doctorLockHeldExitCode, out)
	}
	if !strings.Contains(string(out), "[SKIP] doctor lock held") {
		t.Fatalf("locked doctor output missing skip marker:\n%s", out)
	}
}

func TestAcquireDoctorLockWithWaitClaimsReleasedLock(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	lockPath := filepath.Join(root, "work", ".doctor-lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if _, err := lockFile.WriteString(strconv.Itoa(os.Getpid()) + "\n"); err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	go func() {
		defer close(released)
		time.Sleep(50 * time.Millisecond)
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}()

	gotFile, _, locked := acquireDoctorLockWithWait(2*time.Second, 10*time.Millisecond)
	if !locked {
		t.Fatal("acquireDoctorLockWithWait did not wait for the held lock to release")
	}
	if gotFile != nil {
		defer gotFile.Close()
		defer syscall.Flock(int(gotFile.Fd()), syscall.LOCK_UN)
	}
	<-released
}

func TestDoctorLockHeartbeatRefreshesMtime(t *testing.T) {
	root := t.TempDir()
	lockPath := filepath.Join(root, "work", ".doctor-lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		t.Fatal(err)
	}
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()

	old := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(lockPath, old, old); err != nil {
		t.Fatal(err)
	}
	stop := startDoctorLockHeartbeat(lockFile, 10*time.Millisecond)
	defer stop()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		st, err := os.Stat(lockPath)
		if err != nil {
			t.Fatal(err)
		}
		if st.ModTime().After(old.Add(time.Minute)) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	st, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Fatalf("doctor lock heartbeat did not refresh mtime: old=%s got=%s", old, st.ModTime())
}

func TestCmdDoctorLockHeldHelper(t *testing.T) {
	if os.Getenv("APPLEWORM_TEST_DOCTOR_LOCK_HELPER") != "1" {
		t.Skip("helper process only")
	}
	cmdDoctor(nil)
	t.Fatal("cmdDoctor returned; want os.Exit")
}

func TestDoctorRecallContentUsesBoundedOutcomeProbeBeforeFullSummary(t *testing.T) {
	fullSummaryCalls := 0
	ok, detail := doctorRecallHasContent(
		func(limit int) []learning.OutcomeEvent {
			if limit != 1 {
				t.Fatalf("bounded recall probe limit=%d, want 1", limit)
			}
			return []learning.OutcomeEvent{{Outcome: "parsed"}}
		},
		func(int) string {
			fullSummaryCalls++
			return "expensive full prompt"
		},
	)
	if !ok || detail != "recent outcome ledger" {
		t.Fatalf("bounded outcome should prove recall content, got ok=%v detail=%q", ok, detail)
	}
	if fullSummaryCalls != 0 {
		t.Fatalf("full Summary must not run when the bounded outcome probe succeeds; calls=%d", fullSummaryCalls)
	}
}

func TestDoctorRecallContentFallsBackForKnowledgeOnlyMemory(t *testing.T) {
	fullSummaryCalls := 0
	ok, detail := doctorRecallHasContent(
		func(int) []learning.OutcomeEvent { return nil },
		func(window int) string {
			fullSummaryCalls++
			if window != 1 {
				t.Fatalf("fallback summary window=%d, want 1", window)
			}
			return "knowledge-only memory"
		},
	)
	if !ok || detail != "fallback summary" {
		t.Fatalf("knowledge-only fallback should remain valid, got ok=%v detail=%q", ok, detail)
	}
	if fullSummaryCalls != 1 {
		t.Fatalf("fallback Summary calls=%d, want 1", fullSummaryCalls)
	}
}

func TestProcessProbeUnavailableTreatsTimeoutAsSoft(t *testing.T) {
	if !processProbeUnavailable(context.DeadlineExceeded, "") {
		t.Fatal("doctor ps timeout must be treated as probe-unavailable so launchd fallback can prove liveness")
	}
}

func TestDoctorLaunchdProbesAreOptIn(t *testing.T) {
	t.Setenv("APPLEWORM_DOCTOR_LAUNCHD_PROBES", "")
	if doctorLaunchdProbesEnabled() {
		t.Fatal("launchd probes must be opt-in so doctor cannot hang on launchctl by default")
	}
	t.Setenv("APPLEWORM_DOCTOR_LAUNCHD_PROBES", "1")
	if !doctorLaunchdProbesEnabled() {
		t.Fatal("APPLEWORM_DOCTOR_LAUNCHD_PROBES=1 should enable launchd probes")
	}
}

func TestDoctorPSProbesAreOptIn(t *testing.T) {
	t.Setenv("APPLEWORM_DOCTOR_PS_PROBES", "")
	if doctorPSProbesEnabled() {
		t.Fatal("ps probes must be opt-in so doctor cannot hang on ps by default")
	}
	t.Setenv("APPLEWORM_DOCTOR_PS_PROBES", "1")
	if !doctorPSProbesEnabled() {
		t.Fatal("APPLEWORM_DOCTOR_PS_PROBES=1 should enable ps probes")
	}
}

func TestParseLaunchdProcKeepsTopLevelRunningState(t *testing.T) {
	st := parseLaunchdProc("gui/501/com.appleworm.hunt", `gui/501/com.appleworm.hunt = {
	active count = 1
	state = running
	pid = 40333
	resource coalition = {
		state = active
		active count = 1
	}
}`)
	if !st.running || st.state != "state = running" || st.pid != "40333" {
		t.Fatalf("parseLaunchdProc = %+v, want top-level running state and pid", st)
	}
}

func TestLaunchdStatusLoadedAcceptsOneShotNotRunning(t *testing.T) {
	ok, detail := launchdStatusLoaded(launchdProcStatus{
		label: "gui/501/com.appleworm.selfaudit",
		state: "state = not running",
	})
	if !ok {
		t.Fatalf("launchdStatusLoaded returned false for loaded one-shot agent: %q", detail)
	}
}

func TestLaunchdStatusLoadedRejectsMissingSelfAudit(t *testing.T) {
	ok, detail := launchdStatusLoaded(launchdProcStatus{
		label: "gui/501/com.appleworm.selfaudit",
		state: "gui/501/com.appleworm.selfaudit not loaded",
	})
	if ok || !strings.Contains(detail, "not loaded") {
		t.Fatalf("launchdStatusLoaded = %v, %q; want not-loaded failure", ok, detail)
	}
}

func TestNormalizeVerifyGateCommandPortableTimeout(t *testing.T) {
	cmd, timeout, normalized := normalizeVerifyGateCommand([]string{"/usr/bin/timeout", "20", "/usr/bin/open", "-W", "Probe.app"})
	if !normalized {
		t.Fatal("expected /usr/bin/timeout wrapper to normalize")
	}
	if timeout != 20*time.Second {
		t.Fatalf("timeout = %s, want 20s", timeout)
	}
	want := []string{"/usr/bin/open", "-W", "Probe.app"}
	if strings.Join(cmd, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("cmd = %#v, want %#v", cmd, want)
	}

	cmd, timeout, normalized = normalizeVerifyGateCommand([]string{"gtimeout", "-k", "5s", "2m", "sh", "-lc", "echo ok"})
	if !normalized || timeout != 2*time.Minute {
		t.Fatalf("gtimeout normalized=%v timeout=%s cmd=%#v, want 2m", normalized, timeout, cmd)
	}
	want = []string{"sh", "-lc", "echo ok"}
	if strings.Join(cmd, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("gtimeout cmd = %#v, want %#v", cmd, want)
	}

	cmd, timeout, normalized = normalizeVerifyGateCommand([]string{"/bin/echo", "timeout", "20"})
	if normalized || timeout != 0 || strings.Join(cmd, "\x00") != strings.Join([]string{"/bin/echo", "timeout", "20"}, "\x00") {
		t.Fatalf("normal command should pass through, normalized=%v timeout=%s cmd=%#v", normalized, timeout, cmd)
	}
}

func TestVerifyGateLockPathHonorsEnv(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "verify.lock")
	t.Setenv("APPLEWORM_VERIFY_GATE_LOCK", custom)
	if got := verifyGateLockPath(); got != custom {
		t.Fatalf("verifyGateLockPath() = %q, want env override %q", got, custom)
	}
}

func TestVerifyGateReapsBackgroundChildrenAfterWrappedCommandExits(t *testing.T) {
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh not available")
	}
	tmp := t.TempDir()
	t.Setenv("APPLEWORM_VERIFY_GATE_LOCK", filepath.Join(tmp, "verify.lock"))
	pidPath := filepath.Join(tmp, "child.pid")
	script := filepath.Join(tmp, "spawn-child.zsh")
	writeTestFile(t, script, "#!/bin/zsh\nset -eu\n/bin/sleep 120 >/dev/null 2>&1 &\nprint $! > "+shellQuote(pidPath)+"\n")
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("go", "run", ".", "verify-gate", "--", zsh, script)
	cmd.Dir = "."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("verify-gate command failed: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatalf("child pid was not recorded: %v\n%s", err, out)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("bad child pid %q: %v", raw, err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	})
	if processAlive(pid) {
		t.Fatalf("verify-gate left background child pid %d alive", pid)
	}
}

func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

func TestVerifyGateManagedQuickLookBlocker(t *testing.T) {
	cmd, _, _ := normalizeVerifyGateCommand([]string{"/opt/homebrew/bin/timeout", "120", "/usr/bin/qlmanage", "-t", "-s", "256", "-o", "/tmp/out", "/tmp/input.icns"})
	msg, blocked := verifyGateManagedQuickLookBlocker(cmd)
	if !blocked {
		t.Fatalf("qlmanage thumbnail victim launch was not blocked: %#v", cmd)
	}
	if !strings.Contains(msg, "APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED") {
		t.Fatalf("block message=%q, want structured marker", msg)
	}

	msg, blocked = verifyGateManagedQuickLookBlocker([]string{"/bin/zsh", "-c", "/opt/homebrew/bin/timeout 120 /usr/bin/qlmanage -t -s 256 -o /tmp/out /tmp/input.icns"})
	if !blocked || !strings.Contains(msg, "APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED") {
		t.Fatalf("shell-wrapped qlmanage blocked=%v msg=%q", blocked, msg)
	}

	msg, blocked = verifyGateManagedQuickLookBlocker([]string{"scripts/bounded-command.sh", "--deadline", "120", "--", "/usr/bin/qlmanage", "-t", "-s", "256", "-o", "/tmp/out", "/tmp/input.icns"})
	if !blocked || !strings.Contains(msg, "APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED") {
		t.Fatalf("bounded-command-wrapped qlmanage blocked=%v msg=%q", blocked, msg)
	}

	for _, args := range [][]string{
		{"/usr/bin/qlmanage", "-h"},
		{"/usr/bin/qlmanage", "-m"},
		{"/usr/bin/qlmanage", "-t", "-s", "256", "-o", "/tmp/out"},
		{"/usr/bin/true"},
		{"/bin/zsh", "-c", "echo qlmanage -t /tmp/input.icns"},
	} {
		if msg, blocked := verifyGateManagedQuickLookBlocker(args); blocked {
			t.Fatalf("args %#v unexpectedly blocked with %q", args, msg)
		}
	}
}

func TestAllowManagedHostQuickLookRequiresNonAutonomousSession(t *testing.T) {
	if allowManagedHostQuickLook("1", "1") {
		t.Fatal("autonomous hunter must not bypass the managed-host QuickLook guard")
	}
	if !allowManagedHostQuickLook("1", "") {
		t.Fatal("explicit operator override should remain available outside autonomous sessions")
	}
	if allowManagedHostQuickLook("", "") {
		t.Fatal("managed-host QuickLook must remain blocked without an explicit override")
	}
}

func TestSelfAuditAnyLoadedAcceptsSystemDaemon(t *testing.T) {
	// self-audit moved to the system LaunchDaemon; gui/<uid> absent is expected, not a failure.
	ok, detail := selfAuditAnyLoaded(true, "state = not running", false, "gui/501/com.appleworm.selfaudit not loaded")
	if !ok {
		t.Fatalf("selfAuditAnyLoaded system-loaded = false: %q", detail)
	}
}

func TestSelfAuditAnyLoadedAcceptsLegacyGUI(t *testing.T) {
	ok, detail := selfAuditAnyLoaded(false, "system/com.appleworm.selfaudit not loaded", true, "state = running")
	if !ok {
		t.Fatalf("selfAuditAnyLoaded gui-loaded = false: %q", detail)
	}
}

func TestSelfAuditAnyLoadedRejectsBothMissing(t *testing.T) {
	ok, detail := selfAuditAnyLoaded(false, "system/com.appleworm.selfaudit not loaded", false, "gui/501/com.appleworm.selfaudit not loaded")
	if ok || !strings.Contains(detail, "not loaded") {
		t.Fatalf("selfAuditAnyLoaded both-missing = %v, %q; want not-loaded failure", ok, detail)
	}
}

func TestSelfAuditSummaryFreshRejectsStaleSummary(t *testing.T) {
	summary := filepath.Join(t.TempDir(), "self_audit_summary.json")
	writeSelfAuditSummaryForTest(t, summary, "HEALTH OK\n")
	stale := time.Now().Add(-45 * time.Minute)
	if err := os.Chtimes(summary, stale, stale); err != nil {
		t.Fatal(err)
	}
	ok, detail := selfAuditSummaryFresh(summary, 30*time.Minute)
	if ok || !strings.Contains(detail, "max=30m0s") {
		t.Fatalf("selfAuditSummaryFresh stale = %v, %q; want max-age failure", ok, detail)
	}
}

func TestOperationalPlaintextControlFilesDetectsLegacyState(t *testing.T) {
	dir := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	writeTestFile(t, filepath.Join("data", "submitted_surfaces.txt"), "legacy\n")
	writeTestFile(t, filepath.Join("data", "learning", "suppress.txt"), "legacy\n")
	writeTestFile(t, filepath.Join("submissions", "pkg", "PACKAGE_STATUS.txt"), "Status: hold\n")
	writeTestFile(t, filepath.Join("submissions", "pkg", "apple", "EVIDENCE.txt"), "allowed evidence\n")

	got := strings.Join(operationalPlaintextControlFiles(), "\n")
	for _, want := range []string{"data/submitted_surfaces.txt", "data/learning/suppress.txt", "submissions/pkg/PACKAGE_STATUS.txt"} {
		if !strings.Contains(got, want) {
			t.Fatalf("legacy control file %q missing from guard list: %s", want, got)
		}
	}
	if strings.Contains(got, "EVIDENCE.txt") {
		t.Fatalf("evidence text must not be blocked by control-state guard: %s", got)
	}
}

func TestRulebookSubmittedSurfacePortalLedgerPreflightMatchesJSONLedger(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "CLAUDE.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "data/submitted_surfaces_portal_*.txt") {
		t.Fatal("CLAUDE.md deploy preflight still points at nonexistent submitted_surfaces_portal_*.txt")
	}
	if !strings.Contains(text, "data/submitted_surfaces_portal_*.json") {
		t.Fatal("CLAUDE.md deploy preflight must inspect submitted_surfaces_portal_*.json")
	}
}

func TestRepairOperationalPlaintextControlFilesMigratesBackedState(t *testing.T) {
	dir := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })

	writeTestFile(t, filepath.Join("data", "focus"), "tcc/sandbox-data,privileged-sink\n")
	writeTestFile(t, filepath.Join("data", "self_audit_summary.txt"), "HEALTH OK\n")
	writeTestFile(t, filepath.Join("data", "self_audit_summary.json"), `{"health":"ok"}`+"\n")
	writeTestFile(t, filepath.Join("data", "learning", "seen-crashes.txt"), "legacy crash\n")
	writeTestFile(t, filepath.Join("data", "learning", "seen-crashes.json"), `{"version":1}`+"\n")
	writeTestFile(t, filepath.Join("submissions", "pkg", "PACKAGE_STATUS.txt"), "Status: hold\n")
	writeTestFile(t, filepath.Join("submissions", "pkg", "PACKAGE_STATUS.json"), `{"status":"hold"}`+"\n")

	migrated, err := repairOperationalPlaintextControlFiles(filepath.Join("work", "control-state-quarantine"))
	if err != nil {
		t.Fatal(err)
	}
	if len(migrated) != 4 {
		t.Fatalf("migrated=%v; want four legacy controls", migrated)
	}
	if got := operationalPlaintextControlFiles(); len(got) != 0 {
		t.Fatalf("legacy controls remain after repair: %v", got)
	}
	raw, err := os.ReadFile(filepath.Join("data", "focus.json"))
	if err != nil {
		t.Fatal(err)
	}
	var focus struct {
		Focus string `json:"focus"`
	}
	if err := json.Unmarshal(raw, &focus); err != nil {
		t.Fatal(err)
	}
	if focus.Focus != "tcc/sandbox-data,privileged-sink" {
		t.Fatalf("focus=%q; want lossless trimmed legacy value", focus.Focus)
	}
	for _, path := range migrated {
		if _, err := os.Stat(filepath.Join("work", "control-state-quarantine", path)); err != nil {
			t.Fatalf("quarantined %s: %v", path, err)
		}
	}
}

func TestRepairOperationalPlaintextControlFilesKeepsUnbackedStateVisible(t *testing.T) {
	dir := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	legacy := filepath.Join("data", "learning", "seen-crashes.txt")
	writeTestFile(t, legacy, "only copy\n")

	migrated, err := repairOperationalPlaintextControlFiles(filepath.Join("work", "control-state-quarantine"))
	if err != nil {
		t.Fatal(err)
	}
	if len(migrated) != 0 {
		t.Fatalf("migrated unbacked control state: %v", migrated)
	}
	if got := operationalPlaintextControlFiles(); len(got) != 1 || got[0] != filepath.ToSlash(legacy) {
		t.Fatalf("legacy controls=%v; want unbacked state to remain a doctor failure", got)
	}
}

func TestAutonomousCLIFlagSmoke(t *testing.T) {
	dir := t.TempDir()
	learningRoot := filepath.Join(dir, "learning")
	learning.SetDataRoot(learningRoot)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	t.Setenv("APPLEWORM_LEARNING_DIR", learningRoot)
	t.Setenv("APPLEWORM_INTEL_DB", filepath.Join(dir, "cve.db"))
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_RESEARCH_INTEL", filepath.Join(repoRoot, "data", "intel", "apple_research_intel.json"))
	t.Setenv("APPLEWORM_RESEARCH_INTEL_STATE", filepath.Join(repoRoot, "data", "intel", "apple_research_state.json"))
	t.Setenv("APPLEWORM_BOUNTY_REWARDS", filepath.Join(repoRoot, "data", "intel", "apple_bounty_rewards.json"))
	t.Setenv("APPLEWORM_YIELD_LANES", filepath.Join(repoRoot, "data", "intel", "apple_yield_lanes.json"))
	t.Setenv("APPLEWORM_TOKENS_STORE", filepath.Join(dir, "tokens", "usage.json"))

	logPath := filepath.Join(dir, "hunt.log")
	if err := os.WriteFile(logPath, []byte("local diff failed because dyld_shared_cache_arm64e.01 is absent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	crasherPath := filepath.Join(dir, "crasher.bin")
	if err := os.WriteFile(crasherPath, []byte("crash-input"), 0o644); err != nil {
		t.Fatal(err)
	}
	seedsOut := filepath.Join(dir, "seeds")
	pkgDir := filepath.Join(dir, "pkg")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	report := `# Finding
Worst-case impact: proven sandboxed App Sandbox caller receives protected bytes.
Reproduction:
1. Build poc.m.
2. Run and inspect evidence_sandboxed.log.
Attached: poc.m, evidence_sandboxed.log
`
	if err := os.MkdirAll(filepath.Join(pkgDir, packageApplePayloadDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, packageApplePayloadDir, "REPORT.md"), []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, packageApplePayloadDir, "poc.m"), []byte("int main(void){return 0;}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, packageApplePayloadDir, "evidence_sandboxed.log"), []byte("Gate-0 runtime artifact: protected side effect"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, packageApplePayloadDir, "EVIDENCE_MANIFEST.txt"), []byte("protected-byte claim -> evidence_sandboxed.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := packageRefreshZip(pkgDir, filepath.Join(pkgDir, "submission.zip")); err != nil {
		t.Fatal(err)
	}

	smokes := []struct {
		name string
		run  func()
		want string
	}{
		{
			name: "feedback summary",
			run:  func() { cmdFeedback([]string{"summary", "-n", "5"}) },
			want: "FEEDBACK LOOP LEDGER",
		},
		{
			name: "feedback summary bounded health probe",
			run:  func() { cmdFeedback([]string{"summary", "-n", "5", "-health-probe"}) },
			want: "feedback summary health probe: n=5",
		},
		{
			name: "feedback ingest logs dry run",
			run:  func() { cmdFeedback([]string{"ingest-logs", "-logs", logPath, "-n", "20", "-dry-run"}) },
			want: "dry-run log feedback",
		},
		{
			name: "feedback ingest logs bounded health probe",
			run: func() {
				cmdFeedback([]string{"ingest-logs", "-logs", logPath, "-n", "20", "-dry-run", "-health-probe"})
			},
			want: "feedback ingest-logs health probe: paths=1 n=20 dry_run=true",
		},
		{
			name: "feedback action",
			run: func() {
				cmdFeedback([]string{
					"action", "-id", "smoke-action", "-lead", "smoke", "-action-type", "cli-smoke",
					"-boundary", "APPLEWORM CLI", "-target", "feedback", "-input", "fixture",
					"-cheap-filter", "unit", "-oracle", "stdout", "-expected-artifact", "recorded",
					"-stop-rule", "zero exit", "-loop-kind", "turn", "-loop-trigger", "user-prompt",
				})
			},
			want: "recorded feedback action",
		},
		{
			name: "feedback observation",
			run: func() {
				cmdFeedback([]string{
					"observation", "-id", "smoke-action", "-lead", "smoke", "-outcome", "hold",
					"-oracle-result", "ok", "-artifact", "stdout", "-failure-class", "transient-infra",
					"-failure-subtype", "tart-vm", "-next-action", "retry-later", "-memory-write", "appleworm-mem intervene -tier loop -change smoke",
					"-pre-target-blocked", "true",
					"-resource-delta",
				})
			},
			want: "recorded feedback observation",
		},
		{
			name: "observe converted leak",
			run: func() {
				cmdObserve([]string{"-surface", "cli-smoke", "-strategy", "unit", "-outcome", "leaked", "-converted", "-evidence", "fixture.log", "-lead", "cli-smoke", "-class", "tcc-bypass", "-method", "runtime", "-location", "unit", "-failure-subtype", "consumer-absent"})
			},
			want: "reward=",
		},
		{
			name: "workspace",
			run:  func() { cmdWorkspace([]string{"-lead", "cli-smoke", "-surface", "cli-smoke"}) },
			want: "run_tmp=",
		},
		{
			name: "workspace fact",
			run: func() {
				cmdWorkspace([]string{"-lead", "cli-smoke", "-fact", "CLI smoke reusable sibling fact", "-related", "cli-sibling"})
			},
			want: "fact-recorded",
		},
		{
			name: "workspace search",
			run:  func() { cmdWorkspace([]string{"-search", "reusable sibling"}) },
			want: "cli-smoke",
		},
		{
			name: "pick",
			run:  func() { cmdPick([]string{"-surface", "cli-smoke", "-candidates", "one,two", "-epsilon", "0"}) },
			want: "one",
		},
		{
			name: "promote",
			run:  func() { cmdPromote([]string{"-format", "smoke", "-file", crasherPath, "-note", "unit"}) },
			want: "added",
		},
		{
			name: "seeds",
			run:  func() { cmdSeeds([]string{"-format", "smoke", "-out", seedsOut}) },
			want: "seeds ->",
		},
		{
			name: "learn",
			run: func() {
				cmdLearn([]string{"-surface", "cli-smoke", "-claim", "unit heuristic", "-validated", "-reward", "1"})
			},
			want: "recorded",
		},
		{
			name: "suggest",
			run:  func() { cmdSuggest([]string{"-n", "3"}) },
			want: "REPEAT",
		},
		{
			name: "hot targets",
			run:  func() { cmdHotTargets([]string{"-json", "-n", "3"}) },
			want: "null",
		},
		{
			name: "lead budget",
			run:  func() { cmdLeadBudget([]string{"-json", "-n", "3"}) },
			want: "null",
		},
		{
			name: "yield next",
			run:  func() { cmdYieldNext([]string{"-json", "-n", "3", "-package-root", ""}) },
			want: "kind",
		},
		{
			name: "yield lanes",
			run:  func() { cmdYieldPlan([]string{"lanes", "-json", "-n", "3"}) },
			want: "lane_id",
		},
		{
			name: "yield matrix",
			run:  func() { cmdYieldPlan([]string{"matrix", "-json", "-text", "kernel primitive target flag"}) },
			want: "surface",
		},
		{
			name: "yield score",
			run:  func() { cmdYieldPlan([]string{"score", "-json", "-text", "zero click distinct victim"}) },
			want: "score",
		},
		{
			name: "yield stage",
			run:  func() { cmdYieldPlan([]string{"stage", "-json", "-text", "kernel primitive target flag"}) },
			want: "next_stage",
		},
		{
			name: "yield analyst",
			run:  func() { cmdYieldPlan([]string{"analyst", "-json", "-text", "App Sandbox to TCC protected bytes"}) },
			want: "risk_score",
		},
		{
			name: "yield xcode",
			run:  func() { cmdYieldPlan([]string{"xcode", "-json", "-text", "App Sandbox to TCC protected bytes"}) },
			want: "xcode-poc",
		},
		{
			name: "chain list",
			run:  func() { cmdChain([]string{"list", "-json", "-n", "3", "-status", "all"}) },
			want: "[",
		},
		{
			name: "chain compose",
			run:  func() { cmdChain([]string{"compose", "-json", "-n", "3", "-status", "all"}) },
			want: "[",
		},
		{
			name: "bounty leads",
			run:  func() { cmdBountyRank([]string{"leads", "-json", "-n", "3", "-min-reward", "100000"}) },
			want: "cue_id",
		},
		{
			name: "bounty rewards",
			run:  func() { cmdBountyRank([]string{"rewards", "-json"}) },
			want: "rewards",
		},
		{
			name: "research summary",
			run:  func() { cmdResearchIntel([]string{"summary", "-json"}) },
			want: "cues",
		},
		{
			name: "research sources",
			run:  func() { cmdResearchIntel([]string{"sources", "-json", "-tag", "apple"}) },
			want: "[",
		},
		{
			name: "research high value leads",
			run:  func() { cmdResearchIntel([]string{"leads", "-high-value", "-n", "3"}) },
			want: "research-intel-",
		},
		{
			// -id is resolved from the manifest the smoke points APPLEWORM_RESEARCH_INTEL at,
			// not a hard-coded cue: the 2026-10-27 data relay pruned the curated cue set
			// (270->96 curated cues) and the stale id os.Exit(2)'d the whole smoke binary
			// mid-table. The class form is covered separately below.
			name: "research proof note",
			run:  func() { cmdResearchIntel([]string{"proof-note", "-id", firstResearchIntelCueID(t)}) },
			want: "proof_note",
		},
		{
			name: "research proof note class fallback",
			run:  func() { cmdResearchIntel([]string{"proof-note", "-class", "memory-corruption"}) },
			want: "proof_note",
		},
		{
			name: "apple cve summary",
			run:  func() { cmdAppleCVEs([]string{"summary", "-json"}) },
			want: "rows",
		},
		{
			name: "apple cve matrix",
			run:  func() { cmdAppleCVEs([]string{"matrix", "-json", "-n", "2"}) },
			want: "[]",
		},
		{
			name: "apple cve leads",
			run:  func() { cmdAppleCVEs([]string{"leads", "-json", "-n", "2"}) },
			want: "[",
		},
		{
			name: "intel stats",
			run:  func() { cmdIntel([]string{"stats"}) },
			want: "total_cves",
		},
		{
			name: "intel search",
			run:  func() { cmdIntel([]string{"search", "-category", "apple", "-limit", "2"}) },
			want: "null",
		},
		{
			name: "tokens track",
			run: func() {
				cmdTokens([]string{"track", "-tokens", "123", "-rtk", "-rtk-savings", "45", "-workflow", "smoke"})
			},
			want: "tracked 123",
		},
		{
			name: "tokens report",
			run:  func() { cmdTokens([]string{"report"}) },
			want: "generated_at",
		},
		{
			name: "tokens total",
			run:  func() { cmdTokens([]string{"total"}) },
			want: "total_tokens",
		},
		{
			name: "tokens daily",
			run:  func() { cmdTokens([]string{"daily", "-date", "2026-06-30"}) },
			want: "date",
		},
		{
			name: "intervene",
			run:  func() { cmdIntervene([]string{"-tier", "soft", "-change", "unit smoke"}) },
			want: "recorded",
		},
		{
			name: "effect",
			run:  func() { cmdEffect(nil) },
			want: "INTERVENTION",
		},
		{
			name: "disk report",
			run:  func() { cmdDisk([]string{"report", "-json", "-root", dir}) },
			want: "free_bytes",
		},
		{
			name: "package lint",
			run:  func() { cmdPackageLint([]string{"-dir", pkgDir, "-json"}) },
			want: "null",
		},
		{
			name: "yield flags",
			run:  func() { cmdYieldPlan([]string{"flags", "-text", "kernel arbitrary write target flag"}) },
			want: "Target Flag",
		},
	}

	for _, smoke := range smokes {
		t.Run(smoke.name, func(t *testing.T) {
			out := captureStdout(t, smoke.run)
			if !strings.Contains(out, smoke.want) {
				t.Fatalf("output %q does not contain %q", out, smoke.want)
			}
		})
	}
	feedback := learning.FeedbackRecords(0)
	if len(feedback) < 2 || feedback[0].LoopKind != "turn" || feedback[0].LoopTrigger != "user-prompt" ||
		feedback[1].LoopKind != "turn" || feedback[1].LoopTrigger != "user-prompt" {
		t.Fatalf("feedback loop shape not persisted/inherited: %+v", feedback)
	}
}

// firstResearchIntelCueID resolves a cue id that is present in the manifest the
// smoke points APPLEWORM_RESEARCH_INTEL at, so the `proof-note -id` smoke does not
// depend on a hand-curated cue surviving a data relay. A relay commit on
// 2026-10-27 pruned the curated set (270->96), the hard-coded id vanished, the
// CLI did os.Exit(2) on "cue not found", and the abort killed the whole smoke
// binary (only 767 of 2312 subtests ran, no --- FAIL line).
func firstResearchIntelCueID(t *testing.T) string {
	t.Helper()
	manifest, err := intelligence.LoadResearchIntel(researchIntelManifestPath())
	if err != nil {
		t.Fatalf("load research intel %s: %v", researchIntelManifestPath(), err)
	}
	if len(manifest.Cues) == 0 {
		t.Fatalf("research intel manifest %s has no cues", researchIntelManifestPath())
	}
	return manifest.Cues[0].ID
}

// TestAutonomousCLIFlagSmokeProofNoteIDResolves locks the invariant the smoke
// table depends on: both the resolved -id and the -class fallback the table uses
// must actually resolve against the manifest, or the smoke aborts the binary.
func TestAutonomousCLIFlagSmokeProofNoteIDResolves(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("APPLEWORM_RESEARCH_INTEL", filepath.Join(repoRoot, "data", "intel", "apple_research_intel.json"))
	manifest, err := intelligence.LoadResearchIntel(researchIntelManifestPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := researchIntelProofCue(manifest.Cues, firstResearchIntelCueID(t), ""); !ok {
		t.Fatalf("smoke proof-note -id does not resolve against %s", researchIntelManifestPath())
	}
	if _, ok := researchIntelProofCue(manifest.Cues, "", researchIntelTagForClass("memory-corruption")); !ok {
		t.Fatalf("smoke proof-note -class memory-corruption does not resolve against %s", researchIntelManifestPath())
	}
}

func TestHandoffCursorHealth(t *testing.T) {
	dir := t.TempDir()
	ledger := filepath.Join(dir, "findings.jsonl")
	cursor := ledger + ".slack_cursor"
	if err := os.WriteFile(ledger, []byte("{\"id\":1}\n\n{\"id\":2}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cursor, []byte("2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, hard, detail := handoffCursorHealth(ledger, cursor)
	if !ok || hard || !strings.Contains(detail, "cursor=2 rows=2") {
		t.Fatalf("valid cursor health ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if lag := handoffCursorLag(ledger, cursor); lag != 0 {
		t.Fatalf("valid cursor lag=%d, want 0", lag)
	}

	if err := os.WriteFile(cursor, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if lag := handoffCursorLag(ledger, cursor); lag != 1 {
		t.Fatalf("pending cursor lag=%d, want 1", lag)
	}

	if err := os.Remove(cursor); err != nil {
		t.Fatal(err)
	}
	ok, hard, detail = handoffCursorHealth(ledger, cursor)
	if ok || hard || !strings.Contains(detail, "missing cursor") {
		t.Fatalf("missing cursor health ok=%v hard=%v detail=%q", ok, hard, detail)
	}
	if lag := handoffCursorLag(ledger, cursor); lag != 2 {
		t.Fatalf("missing cursor lag=%d, want all rows", lag)
	}

	if err := os.WriteFile(cursor, []byte("not-int\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, hard, detail = handoffCursorHealth(ledger, cursor)
	if ok || !hard || !strings.Contains(detail, "invalid cursor") {
		t.Fatalf("invalid cursor health ok=%v hard=%v detail=%q", ok, hard, detail)
	}

	if err := os.WriteFile(cursor, []byte("3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, hard, detail = handoffCursorHealth(ledger, cursor)
	if ok || !hard || !strings.Contains(detail, "outside") {
		t.Fatalf("out-of-range cursor health ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

func TestFindingsSlackHandoffChecksSkipsLocalDisabled(t *testing.T) {
	dir := t.TempDir()
	ledger := filepath.Join(dir, "findings.jsonl")
	cursor := ledger + ".slack_cursor"
	if err := os.WriteFile(ledger, []byte("{\"id\":1}\n{\"id\":2}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := findingsSlackHandoffChecks(ledger, cursor, true)
	if !got.CursorOK || got.CursorHard || !got.BacklogOK || got.BacklogHard {
		t.Fatalf("local-disabled findings handoff should be skipped cleanly: %+v", got)
	}
	if !strings.Contains(got.CursorDetail, "M2 runtime owns") || !strings.Contains(got.BacklogDetail, "M2 runtime owns") {
		t.Fatalf("local-disabled detail should name M2 ownership: %+v", got)
	}

	active := findingsSlackHandoffChecks(ledger, cursor, false)
	if active.CursorOK || active.BacklogOK || !strings.Contains(active.CursorDetail, "missing cursor") || !strings.Contains(active.BacklogDetail, "2 pending row(s)") {
		t.Fatalf("runtime-host findings handoff must still report missing cursor/backlog: %+v", active)
	}
}

func TestIgnoredSubmissionCounterChecksSkipsLocalDisabled(t *testing.T) {
	dir := t.TempDir()
	ledger := filepath.Join(dir, "ignored_submissions.jsonl")
	cursor := ledger + ".slack_cursor"
	if err := os.WriteFile(ledger, []byte("{\"id\":1}\n{\"id\":2}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := ignoredSubmissionCounterChecks(ledger, cursor, true)
	if !got.CursorOK || got.CursorHard || !got.BacklogOK || got.BacklogHard {
		t.Fatalf("local-disabled ignored-submission counter should be skipped cleanly: %+v", got)
	}
	if !strings.Contains(got.CursorDetail, "M2 runtime owns") || !strings.Contains(got.BacklogDetail, "M2 runtime owns") {
		t.Fatalf("local-disabled detail should name M2 ownership: %+v", got)
	}

	active := ignoredSubmissionCounterChecks(ledger, cursor, false)
	if active.CursorOK || active.CursorHard || !active.BacklogOK || active.BacklogHard ||
		!strings.Contains(active.CursorDetail, "missing cursor") ||
		!strings.Contains(active.BacklogDetail, "2 pending counter row(s)") {
		t.Fatalf("runtime-host ignored-submission counter must still report missing cursor but informational backlog: %+v", active)
	}
}

func TestIgnoredSubmissionCounterLagIsInformational(t *testing.T) {
	ok, hard, detail := ignoredSubmissionCounterLagHealth(2)
	if !ok || hard || !strings.Contains(detail, "2 pending counter row(s)") {
		t.Fatalf("counter lag health ok=%v hard=%v detail=%q", ok, hard, detail)
	}

	ok, hard, detail = ignoredSubmissionCounterLagHealth(0)
	if !ok || hard || !strings.Contains(detail, "0 pending counter row(s)") {
		t.Fatalf("zero counter lag health ok=%v hard=%v detail=%q", ok, hard, detail)
	}
}

func TestExploitStageBacklogHealthPassesWhenYieldQueueCarriesWork(t *testing.T) {
	ok, detail := exploitStageBacklogHealth(39, 78)
	if !ok || !strings.Contains(detail, "surfaced in yield-plan") {
		t.Fatalf("stage backlog health ok=%v detail=%q", ok, detail)
	}
	ok, detail = exploitStageBacklogHealth(39, 0)
	if ok || !strings.Contains(detail, "none are surfaced") {
		t.Fatalf("orphaned stage backlog ok=%v detail=%q", ok, detail)
	}
}

func TestRetackleQueueHealthTreatsYieldRoutingAsHealthy(t *testing.T) {
	ok, detail := retackleQueueHealth(0, 78)
	if !ok || !strings.Contains(detail, "intentionally routed through yield-plan") {
		t.Fatalf("retackle queue health ok=%v detail=%q", ok, detail)
	}
}

func TestDoctorYieldQueueUsesAutonomousTargetFlagGate(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-16","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{"version":1,"nodes":[]}`)
	writeTestFile(t, filepath.Join(dir, "intel.json"), researchIntelFixture(""))
	writeTestFile(t, filepath.Join(dir, "rewards.json"), bountyRewardsFixture(""))

	pkg := filepath.Join(dir, "submissions", "1783718139-PackageKit-installd-PKCoreShove-com-apple-installd")
	writeCleanPackageFixture(t, pkg)
	writeTestFile(t, filepath.Join(pkg, packageApplePayloadDir, "REPORT.md"), `# Finding

Worst-case impact: Local privilege escalation to root code execution. An unprivileged user plants an ancestor symlink, a stock PackageKit install reaches com.apple.installd / PKCoreShove, and root writes attacker-authored LaunchDaemon content that runs uid=0.

Runtime artifact: evidence_sandboxed.log shows SIP-on root execution through the distinct root victim.

target_flag: not_applicable
`)
	if err := packageRefreshZip(pkg, filepath.Join(pkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(pkg, "submit-ready", "incorrectly marked ready before Commpage Target Flag conversion")

	rows := doctorYieldNextRowsWithPackageRoot(filepath.Join(dir, "submissions"))
	if len(rows) == 0 {
		t.Fatal("expected doctor queue rows")
	}
	if rows[0].Kind != "target-flag-upgrade" {
		t.Fatalf("doctor first kind=%q, want target-flag-upgrade; rows=%+v", rows[0].Kind, rows)
	}
	if yieldNextHasPackage(rows, "package-ready", pkg) {
		t.Fatalf("doctor queue must not surface package-ready while Target Flag gate is active: %+v", rows)
	}
}

func TestDoctorYieldQueueFrontHealthCatchesBlockedFront(t *testing.T) {
	rows := []yieldNextItem{
		{Kind: "chain-bridge", Priority: 144, LeadKey: "bridge-blocked", Status: "routed-no-progress"},
		{Kind: "high-reward-recovery", Priority: 80, LeadKey: "recovery", Status: "cooldown"},
		{Kind: "chain-upgrade", Priority: 105, LeadKey: "wireless-proximity-chain:privileged-consumer-conversion-lane", RewardCeilingUSD: 1000000, NextCommand: "./bin/appleworm-mem yield-plan harness -target wireless-proximity-chain"},
	}
	ok, detail := doctorYieldQueueFrontHealth(rows)
	if ok || !strings.Contains(detail, "hides runnable rank=3") {
		t.Fatalf("blocked front not detected ok=%v detail=%q", ok, detail)
	}

	rows[0] = yieldNextItem{Kind: "chain-upgrade", Priority: 105, LeadKey: "active", RewardCeilingUSD: 1000000, NextCommand: "./bin/appleworm-mem yield-plan harness -target active"}
	ok, detail = doctorYieldQueueFrontHealth(rows)
	if !ok || !strings.Contains(detail, "first=chain-upgrade") {
		t.Fatalf("active front flagged ok=%v detail=%q", ok, detail)
	}

	rows = []yieldNextItem{{Kind: "chain-bridge", Status: "routed-no-progress", LeadKey: "blocked"}}
	ok, detail = doctorYieldQueueFrontHealth(rows)
	if ok || !strings.Contains(detail, "fallback missing") {
		t.Fatalf("no-progress-only queue without recovery should fail ok=%v detail=%q", ok, detail)
	}

	rows = prependYieldNextAllBlockedQueueRecovery(rows)
	ok, detail = doctorYieldQueueFrontHealth(rows)
	if !ok || !strings.Contains(detail, "first=queue-recovery") {
		t.Fatalf("queue-recovery fallback should clear no-progress front ok=%v detail=%q", ok, detail)
	}
}

func TestDoctorYieldQueueFrontHealthCatchesCommandlessDisplayFront(t *testing.T) {
	rows := []yieldNextItem{
		{Kind: yieldQueueKindVariantDiff, Priority: 202, LeadKey: "apple-cve-cve-2026-28959-ios-26-5-apfs", Stage: "leaf-attribution", Status: intelligence.AppleCVESubstatusChangedLeafRequired, RewardCeilingUSD: 100000},
		{Kind: yieldQueueKindHighRewardLead, Priority: 180, LeadKey: "reachable-parser:quicklook-applejpeg", RewardCeilingUSD: 500000, NextCommand: "./bin/appleworm-mem workspace -lead reachable-parser:quicklook-applejpeg"},
	}
	ok, detail := doctorYieldQueueFrontHealth(rows)
	if ok || !strings.Contains(detail, "hides runnable rank=2") || !strings.Contains(detail, "variant-diff") {
		t.Fatalf("commandless display front not detected ok=%v detail=%q", ok, detail)
	}
}

func TestDoctorYieldQueueFrontHealthReportsConcreteFrontBehindContextualScout(t *testing.T) {
	rows := []yieldNextItem{
		{
			Kind:             "zero-click-scout",
			Priority:         250,
			LeadKey:          "zero-click-scout:researchintelwebkitgpuprocessipcsandboxhop",
			RewardCeilingUSD: 1000000,
			NextCommand:      "yield-plan scout -target webkit-gpuprocess",
			Status:           "contextual-scout",
		},
		{
			Kind:             "high-reward-lead",
			Priority:         180,
			LeadKey:          "reachable-parser:quicklook-applejpeg",
			RewardCeilingUSD: 500000,
			NextCommand:      "./bin/appleworm-mem workspace -lead reachable-parser:quicklook-applejpeg",
		},
	}

	ok, detail := doctorYieldQueueFrontHealth(rows)
	for _, want := range []string{
		"first=zero-click-scout",
		"status=contextual-scout",
		"front_actionable_rank=2",
		"kind=high-reward-lead",
		"lead=reachable-parser:quicklook-applejpeg",
	} {
		if !ok || !strings.Contains(detail, want) {
			t.Fatalf("contextual scout detail ok=%v detail=%q, want %q", ok, detail, want)
		}
	}

	queueOK, queueDetail, frontOK, frontDetail, _, _ := doctorBountyYieldHealth(false, func() []yieldNextItem {
		return rows
	})
	if !queueOK || !frontOK {
		t.Fatalf("bounty-yield health should pass queueOK=%v frontOK=%v details=%q/%q", queueOK, frontOK, queueDetail, frontDetail)
	}
	if !strings.Contains(queueDetail, "front_actionable_rank=2") || !strings.Contains(frontDetail, "front_actionable_rank=2") {
		t.Fatalf("bounty-yield details must expose concrete actionable front: %q / %q", queueDetail, frontDetail)
	}
}

func TestDoctorBountyYieldHealthSkipsLiveQueueWhenLocalDisabled(t *testing.T) {
	calls := 0
	queueOK, queueDetail, frontOK, frontDetail, _, _ := doctorBountyYieldHealth(true, func() []yieldNextItem {
		calls++
		return []yieldNextItem{{Kind: "high-reward-lead", LeadKey: "should-not-run"}}
	})
	if calls != 0 {
		t.Fatalf("local-disabled bounty-yield health called live queue producer %d time(s), want 0", calls)
	}
	if !queueOK || !frontOK {
		t.Fatalf("local-disabled bounty-yield health should pass queueOK=%v frontOK=%v details=%q/%q", queueOK, frontOK, queueDetail, frontDetail)
	}
	if !strings.Contains(queueDetail, "M2 runtime owns bounty-yield queue health") || !strings.Contains(frontDetail, "M2 runtime owns bounty-yield queue health") {
		t.Fatalf("local-disabled details = %q / %q, want M2-authoritative detail", queueDetail, frontDetail)
	}
}

func TestDoctorBountyYieldHealthUsesLiveQueueWhenRuntimeEnabled(t *testing.T) {
	calls := 0
	queueOK, queueDetail, frontOK, frontDetail, _, _ := doctorBountyYieldHealth(false, func() []yieldNextItem {
		calls++
		return []yieldNextItem{{Kind: "chain-upgrade", LeadKey: "live-row", RewardCeilingUSD: 1000000, NextCommand: "./bin/appleworm-mem yield-plan harness -target live-row"}}
	})
	if calls != 1 {
		t.Fatalf("runtime-enabled bounty-yield health called live queue producer %d time(s), want 1", calls)
	}
	if !queueOK || !frontOK || !strings.Contains(queueDetail, "first=chain-upgrade") || !strings.Contains(frontDetail, "first=chain-upgrade") {
		t.Fatalf("runtime-enabled details queueOK=%v frontOK=%v %q / %q", queueOK, frontOK, queueDetail, frontDetail)
	}
}

func TestDoctorExecutableYieldRowsExcludeAdministrationAndKeepRunnableWork(t *testing.T) {
	rows := []yieldNextItem{
		{Kind: "blocker-unlock", Priority: 267, LeadKey: "blocker-unlock:method-rotation", Status: "unlock-task"},
		{Kind: "capability-opportunity", Priority: 230, LeadKey: "capability-opportunity:queue-repair"},
		{Kind: "package-blocker", Priority: 220, LeadKey: "package-blocker:manual"},
		{Kind: "chain-upgrade", Priority: 210, LeadKey: "chain-upgrade:sent-package", Status: "sent"},
		{Kind: "chain-lane-cluster", Priority: 205, LeadKey: "chain-lane-cluster:duplicate-package", Status: "duplicate-submitted"},
		{Kind: "high-reward-lead", Priority: 203, LeadKey: "high-reward:follow-up-package", Status: "follow-up-evidence"},
		{Kind: "chain-upgrade", Priority: 202, LeadKey: "chain-upgrade:addendum-package", Status: "addendum-ready"},
		{Kind: "high-reward-lead", Priority: 200, LeadKey: "high-reward:submit-ready-package", Status: "submit-ready"},
		{Kind: "high-reward-lead", Priority: 199, LeadKey: "high-reward:submit-ready-substatus-package", Status: "open", StatusSubstatus: "submit-ready"},
		{Kind: "high-reward-lead", Priority: 198, LeadKey: "high-reward:gated-review-substatus-package", Status: "open", StatusSubstatus: "gated-review", Owner: "external"},
		{Kind: "variant-needs-diff", Priority: 180, LeadKey: "apple-cve:missing", Status: "missing-version-cache"},
		{Kind: "variant-needs-diff", Priority: 170, LeadKey: "apple-cve:substatus-missing", Status: "needs-diff", StatusSubstatus: "missing-version-cache"},
		{Kind: "variant-map", Priority: 159, LeadKey: "apple-cve:runnable", NextCommand: "./bin/appleworm-mem yield-plan matrix"},
	}

	got := doctorExecutableYieldRows(rows)
	if len(got) != 1 || got[0].LeadKey != "apple-cve:runnable" {
		t.Fatalf("doctor executable rows=%+v, want only runnable neighboring hunt row", got)
	}
	if len(rows) != 13 || rows[0].Kind != "blocker-unlock" {
		t.Fatalf("doctor projection mutated raw administrative queue: %+v", rows)
	}

	ok, detail := doctorYieldQueueFrontHealth(got)
	if !ok || !strings.Contains(detail, "first=variant-map") {
		t.Fatalf("doctor executable front should start at runnable row after terminal aliases ok=%v detail=%q rows=%+v", ok, detail, got)
	}
}

func TestDoctorExecutableYieldRowsKeepSubmitReadyRepairWork(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind string
	}{
		{name: "target flag", kind: "target-flag-upgrade"},
		{name: "impact", kind: "impact-upgrade"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := []yieldNextItem{{
				Kind:             tc.kind,
				LeadKey:          "submissions/submit-ready-repair",
				Status:           "open",
				StatusSubstatus:  "submit-ready",
				RequiredArtifact: "complete remaining repair artifact",
				NextCommand:      "./bin/appleworm-mem package-lint -dir submissions/submit-ready-repair",
			}}
			got := doctorExecutableYieldRows(rows)
			if len(got) != 1 || got[0].Kind != tc.kind {
				t.Fatalf("doctor executable rows=%+v, want submit-ready %s repair row kept", got, tc.kind)
			}
			ok, detail := doctorYieldQueueFrontHealth(got)
			if !ok || !strings.Contains(detail, "first="+tc.kind) {
				t.Fatalf("doctor front health ok=%v detail=%q, want submit-ready %s repair row actionable", ok, detail, tc.kind)
			}
		})
	}
}

func TestDoctorYieldQueueReadsFreshPipelineSnapshot(t *testing.T) {
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "pipeline_latest.json")
	writeTestFile(t, snapshot, `{
  "generated_at": "`+time.Now().UTC().Format(time.RFC3339Nano)+`",
  "metrics": {
    "yield_queue": [
      {"kind":"high-reward-lead","priority":82,"lead_key":"row-a"},
      {"kind":"known-wall","priority":65,"lead_key":"row-b"}
    ]
  }
}`)
	rows, ok := doctorYieldNextRowsFromPipelineSnapshot(snapshot, time.Hour, 1, "")
	if !ok || len(rows) != 1 || rows[0].LeadKey != "row-a" {
		t.Fatalf("snapshot rows ok=%v rows=%+v", ok, rows)
	}

	writeTestFile(t, snapshot, `{"head":"old-head","generated_at":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","metrics":{"yield_queue":[{"kind":"chain-bridge","lead_key":"head-drift"}]}}`)
	if rows, ok := doctorYieldNextRowsFromPipelineSnapshot(snapshot, time.Hour, 80, "current-head"); !ok || len(rows) != 1 || rows[0].LeadKey != "head-drift" {
		t.Fatalf("fresh snapshot with harmless HEAD drift rejected ok=%v rows=%+v", ok, rows)
	}
	if rows, ok := doctorYieldNextRowsFromPipelineSnapshot(snapshot, time.Hour, 80, "old-head"); !ok || len(rows) != 1 || rows[0].LeadKey != "head-drift" {
		t.Fatalf("matching-head snapshot rejected ok=%v rows=%+v", ok, rows)
	}

	writeTestFile(t, snapshot, `{"generated_at":"2000-01-01T00:00:00Z","metrics":{"yield_queue":[{"kind":"high-reward-lead","lead_key":"stale"}]}}`)
	if rows, ok := doctorYieldNextRowsFromPipelineSnapshot(snapshot, time.Hour, 80, ""); ok || len(rows) != 0 {
		t.Fatalf("stale snapshot accepted ok=%v rows=%+v", ok, rows)
	}

	writeTestFile(t, snapshot, `{"generated_at":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","metrics":{"yield_queue":[]}}`)
	if rows, ok := doctorYieldNextRowsFromPipelineSnapshot(snapshot, time.Hour, 80, ""); ok || len(rows) != 0 {
		t.Fatalf("empty snapshot accepted ok=%v rows=%+v", ok, rows)
	}
}

func TestDoctorYieldQueueSnapshotPreservesPipelineNextCommand(t *testing.T) {
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "pipeline_latest.json")
	writeTestFile(t, snapshot, `{
  "head": "current-head",
  "generated_at": "`+time.Now().UTC().Format(time.RFC3339Nano)+`",
  "metrics": {
    "yield_queue": [
      {"kind":"hardware-synthesis","priority":100,"lead_key":"hardware-synthesis:companion"},
      {
        "kind":"variant-diff",
        "priority":103,
        "lead_key":"ipsw-cross-version-diff:macos:test",
        "reward_ceiling_usd":100000,
        "status":"open",
        "next":"./bin/appleworm-mem workspace -lead ipsw-cross-version-diff:macos:test"
      }
    ]
  }
}`)

	rows, ok := doctorYieldNextRowsFromPipelineSnapshot(snapshot, time.Hour, 80, "current-head")
	if !ok || len(rows) != 2 {
		t.Fatalf("snapshot rows ok=%v rows=%+v", ok, rows)
	}
	if rows[1].NextCommand == "" {
		t.Fatalf("pipeline snapshot next command was discarded: %+v", rows[1])
	}
	healthy, detail := doctorYieldQueueFrontHealth(rows)
	if healthy || !strings.Contains(detail, "hides runnable rank=2") {
		t.Fatalf("snapshot runnable row not recognized healthy=%v detail=%q rows=%+v", healthy, detail, rows)
	}
}

func TestDoctorYieldSnapshotMatchesLiveHead(t *testing.T) {
	snapshot := []yieldNextItem{{Kind: "chain-bridge", LeadKey: "bridge-stale"}}
	live := []yieldNextItem{{Kind: "high-reward-lead", LeadKey: "research-intel-browser-webcontent-sandbox-escape-reward-lane"}}
	if doctorYieldSnapshotMatchesLiveHead(snapshot, live) {
		t.Fatalf("snapshot with stale chain-bridge head must not match live high-reward head")
	}
	if !doctorYieldSnapshotMatchesLiveHead(live, live) {
		t.Fatalf("matching live snapshot head must be accepted")
	}
	if !doctorYieldSnapshotMatchesLiveHead(snapshot, nil) {
		t.Fatalf("snapshot should remain usable when live one-row probe is unavailable")
	}
}

func TestDoctorYieldNextRowsUsesFreshMatchingSnapshotWithoutLiveRebuild(t *testing.T) {
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "pipeline_latest.json")
	writeTestFile(t, snapshot, `{
  "head": "current-head",
  "generated_at": "`+time.Now().UTC().Format(time.RFC3339Nano)+`",
  "metrics": {
    "yield_queue": [
      {"kind":"high-reward-lead","lead_key":"cached-row","reward_ceiling_usd":1000000,"next":"./bin/appleworm-mem workspace -lead cached-row"}
    ]
  }
}`)
	liveCalls := 0
	rows := doctorYieldNextRowsFrom(snapshot, "current-head", func(limit int) []yieldNextItem {
		liveCalls++
		return []yieldNextItem{{Kind: "variant-diff", LeadKey: "live-row"}}
	})
	if liveCalls != 0 {
		t.Fatalf("fresh matching snapshot triggered %d live queue rebuild(s), want 0", liveCalls)
	}
	if len(rows) != 1 || rows[0].LeadKey != "cached-row" {
		t.Fatalf("doctor rows=%+v, want cached-row", rows)
	}

	writeTestFile(t, snapshot, `{
  "head": "old-head",
  "generated_at": "`+time.Now().UTC().Format(time.RFC3339Nano)+`",
  "metrics": {
    "yield_queue": [
      {"kind":"high-reward-lead","lead_key":"head-drift-row","reward_ceiling_usd":1000000,"next":"./bin/appleworm-mem workspace -lead head-drift-row"}
    ]
  }
}`)
	rows = doctorYieldNextRowsFrom(snapshot, "current-head", func(limit int) []yieldNextItem {
		liveCalls++
		return []yieldNextItem{{Kind: "variant-diff", LeadKey: "live-row"}}
	})
	if liveCalls != 0 {
		t.Fatalf("fresh HEAD-drift snapshot triggered %d live queue rebuild(s), want 0", liveCalls)
	}
	if len(rows) != 1 || rows[0].LeadKey != "head-drift-row" {
		t.Fatalf("doctor rows=%+v, want head-drift-row", rows)
	}

	writeTestFile(t, snapshot, `{
  "head": "old-head",
  "generated_at": "2000-01-01T00:00:00Z",
  "metrics": {
    "yield_queue": [
      {"kind":"capability-opportunity","lead_key":"old-timestamp-row"}
    ]
  }
}`)
	rows = doctorYieldNextRowsFrom(snapshot, "current-head", func(limit int) []yieldNextItem {
		liveCalls++
		return []yieldNextItem{{Kind: "variant-diff", LeadKey: "live-row"}}
	})
	if liveCalls != 1 {
		t.Fatalf("stale timestamp snapshot triggered %d total live queue rebuild(s), want 1", liveCalls)
	}
	if len(rows) != 1 || rows[0].LeadKey != "live-row" {
		t.Fatalf("doctor rows=%+v, want live-row fallback", rows)
	}
}

func TestDoctorYieldNextRowsUsesPipelineDisplaySnapshotWithoutLiveRebuild(t *testing.T) {
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "pipeline_latest.json")
	writeTestFile(t, snapshot, `{
  "head": "current-head",
  "generated_at": "`+time.Now().UTC().Format(time.RFC3339Nano)+`",
  "metrics": {
    "yield_queue_display": [
      {"kind":"high-reward-lead","lead_key":"display-cached-row","reward_ceiling_usd":1000000,"next":"./bin/appleworm-mem workspace -lead display-cached-row"}
    ]
  }
}`)
	liveCalls := 0
	rows := doctorYieldNextRowsFrom(snapshot, "current-head", func(limit int) []yieldNextItem {
		liveCalls++
		return []yieldNextItem{{Kind: "variant-diff", LeadKey: "live-row"}}
	})
	if liveCalls != 0 {
		t.Fatalf("fresh yield_queue_display snapshot triggered %d live queue rebuild(s), want 0", liveCalls)
	}
	if len(rows) != 1 || rows[0].LeadKey != "display-cached-row" {
		t.Fatalf("doctor rows=%+v, want display-cached-row", rows)
	}
	if rows[0].NextCommand == "" {
		t.Fatalf("pipeline display snapshot next command was discarded: %+v", rows[0])
	}
}

func TestDoctorYieldNextRowsUsesTopHuntSnapshotWithoutLiveRebuild(t *testing.T) {
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "pipeline_latest.json")
	writeTestFile(t, snapshot, `{
  "head": "current-head",
  "generated_at": "`+time.Now().UTC().Format(time.RFC3339Nano)+`",
  "metrics": {
    "yield_queue": [
      {"kind":"variant-triage","lead_key":"stale-front","status":"routed-no-progress"},
      {"kind":"high-reward-lead","lead_key":"raw-actionable","reward_ceiling_usd":500000,"next":"./bin/appleworm-mem workspace -lead raw-actionable"}
    ],
    "top_hunt_queue": [
      {"kind":"high-reward-lead","lead_key":"ranked-actionable","reward_ceiling_usd":500000,"next":"./bin/appleworm-mem workspace -lead ranked-actionable","raw_queue_rank":2}
    ]
  }
}`)
	liveCalls := 0
	rows := doctorYieldNextRowsFrom(snapshot, "current-head", func(limit int) []yieldNextItem {
		liveCalls++
		return []yieldNextItem{{Kind: "variant-diff", LeadKey: "live-row"}}
	})
	if liveCalls != 0 {
		t.Fatalf("fresh top_hunt_queue snapshot triggered %d live queue rebuild(s), want 0", liveCalls)
	}
	if len(rows) < 2 || rows[0].LeadKey != "ranked-actionable" {
		t.Fatalf("doctor rows=%+v, want top_hunt_queue row first with raw context appended", rows)
	}
	if rows[0].NextCommand == "" {
		t.Fatalf("top_hunt_queue next command was discarded: %+v", rows[0])
	}
}

func TestDoctorYieldNextRowsRehydratesTopHuntSnapshotCommandFromRawQueue(t *testing.T) {
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "pipeline_latest.json")
	clippedCommand := validGeneratedFeedbackAction[:strings.Index(validGeneratedFeedbackAction, "-cheap-filter")] + "-c..."
	writeTestFile(t, snapshot, `{
  "head": "old-head",
  "generated_at": "`+time.Now().UTC().Format(time.RFC3339Nano)+`",
  "metrics": {
    "yield_queue": [
      {"kind":"finding-audit","lead_key":"finding-audit:needs-audit-backlog","priority":100,"next_command":`+strconv.Quote(validGeneratedFeedbackAction)+`}
    ],
    "top_hunt_queue": [
      {"kind":"finding-audit","lead_key":"finding-audit:needs-audit-backlog","priority":100,"status":"needs-audit-backlog","next":`+strconv.Quote(clippedCommand)+`}
    ]
  }
}`)
	liveCalls := 0
	rows := doctorYieldNextRowsFrom(snapshot, "current-head", func(limit int) []yieldNextItem {
		liveCalls++
		return []yieldNextItem{{
			Kind:        "finding-audit",
			LeadKey:     "finding-audit:needs-audit-backlog",
			Priority:    100,
			NextCommand: validGeneratedFeedbackAction,
		}}
	})
	if liveCalls != 0 {
		t.Fatalf("snapshot with raw full command triggered %d live rebuild(s), want 0", liveCalls)
	}
	if issues := yieldQueueFeedbackCommandIssues(rows); len(issues) != 0 {
		t.Fatalf("rehydrated snapshot rows must satisfy generated command contract, got %v", issues)
	}
}

func TestDoctorYieldNextRowsLiveConfirmsUnhealthySnapshot(t *testing.T) {
	dir := t.TempDir()
	snapshot := filepath.Join(dir, "pipeline_latest.json")
	writeTestFile(t, snapshot, `{
  "generated_at": "`+time.Now().UTC().Format(time.RFC3339Nano)+`",
  "metrics": {
    "yield_queue": [
      {"kind":"hardware-synthesis","lead_key":"hardware-synthesis:stale-device"}
    ]
  }
}`)
	liveCalls := 0
	rows := doctorYieldNextRowsFrom(snapshot, "current-head", func(limit int) []yieldNextItem {
		liveCalls++
		return []yieldNextItem{{
			Kind:             "variant-diff",
			LeadKey:          "ipsw-cross-version-diff:macos:live",
			RewardCeilingUSD: 100000,
			NextCommand:      "./bin/appleworm-mem workspace -lead ipsw-cross-version-diff:macos:live",
		}}
	})
	if liveCalls != 1 {
		t.Fatalf("unhealthy cached queue triggered %d live confirmation(s), want 1", liveCalls)
	}
	if len(rows) != 1 || rows[0].LeadKey != "ipsw-cross-version-diff:macos:live" {
		t.Fatalf("doctor rows=%+v, want live-confirmed runnable row", rows)
	}
}

func TestRuntimeGitStatusFiltersGeneratedCaches(t *testing.T) {
	lines := filteredRuntimeGitStatusLines("?? .gocache/\n?? .gocache-overseer/ab/cdef-d\n?? .cache/tool/foo\n?? UniversalMac_26.4.1_25E253_Restore.ipsw.download\n?? __handlers__/SDAirDropClient/URLSession_dataTask_didReceiveData_.js\n M desktop-archive/apple-security-research/build/build/top.json\n?? desktop-archive/apple-security-research/__pycache__/seed_corpus.cpython-314.pyc\n")
	if len(lines) != 0 {
		t.Fatalf("generated cache-only status should be clean, got %#v", lines)
	}

	lines = filteredRuntimeGitStatusLines("?? .gocache/\n?? .gocache-overseer/\n M runner/overseer.mjs\n?? .cache/tool/foo\n?? __handlers__/OS_dispatch_queue/init.js\n M desktop-archive/ftdi_oob_leak_todo/README.md\n?? UniversalMac_26.4.1_25E253_Restore.ipsw.download\n")
	if len(lines) != 2 || lines[0] != "M runner/overseer.mjs" || lines[1] != "M desktop-archive/ftdi_oob_leak_todo/README.md" {
		t.Fatalf("source drift should remain after generated-cache filtering, got %#v", lines)
	}

	// Runtime-mutated intelligence watchlists must not be treated as dirty source.
	// The overseer appends to these every cycle; failing strict on them creates a
	// self-healing rollback loop.
	lines = filteredRuntimeGitStatusLines(" M data/intel/variantdiff_classifier_corrections.json\n M data/intel/variantdiff_guard_patterns.json\n M data/intel/variantdiff_capability_gaps.json\n M data/learning/variantdiff/variantdiff_surface_watchlist.json\n M data/intel/apple_research_intel.json\n M data/intel/apple_research_refresh_ledger.json\n")
	if len(lines) != 0 {
		t.Fatalf("runtime intelligence watchlists should be ignored, got %#v", lines)
	}

	lines = filteredRuntimeGitStatusLines(" M data/learning/variantdiff/not-a-watchlist.json\n")
	if len(lines) != 1 {
		t.Fatalf("unrecognized learning state must remain visible, got %#v", lines)
	}
}

func TestGitignoreCoversRuntimeGeneratedRootCaches(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".gitignore"))
	if err != nil {
		t.Skipf(".gitignore not readable: %v", err)
	}
	lines := map[string]bool{}
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines[line] = true
	}
	for _, dir := range []string{".cache", ".gocache", ".gocache-overseer", "__handlers__"} {
		if !runtimeGeneratedStatusPath(dir + "/sample") {
			t.Fatalf("fixture %s must be classified as generated runtime state", dir)
		}
		if !lines["/"+dir+"/"] {
			t.Fatalf(".gitignore must ignore generated runtime cache /%s/ so plain git status stays quiet", dir)
		}
	}
	for _, path := range []string{
		"data/intel/apple_research_intel.json",
		"data/intel/apple_research_refresh_ledger.json",
	} {
		if !lines["!/"+path] {
			t.Fatalf(".gitignore must re-include tracked research-intel runtime path /%s for ignore-aware discovery", path)
		}
	}
}

// The hunter rewrites its bandit projections every cycle. Treating them as dirty
// source pinned a permanent doctor WARN (which burns the prompt's single alert
// slot and masks genuine dirt) and produced recurring "persist learning ledger"
// band-aid commits.
func TestRuntimeGitStatusFiltersHunterLearningProjections(t *testing.T) {
	lines := filteredRuntimeGitStatusLines(" M data/learning/coverage.json\n M data/learning/strategy.json\n M data/learning/knowledge.json\n M data/learning/findings.jsonl\n")
	if len(lines) != 0 {
		t.Fatalf("hunter learning projections should be runtime state, got %#v", lines)
	}
}

// Opposite edge: the curated ledgers CLAUDE.md requires to be committed and clean
// before any deploy must stay gated even though they live beside runtime state.
// scripts/deploy-m2.sh previously excluded all of data/learning/, which silently
// dropped the ledger-hygiene gate on suppress.json.
func TestRuntimeGitStatusKeepsCuratedGateLedgersVisible(t *testing.T) {
	cases := []string{
		" M data/learning/suppress.json",
		" M data/submitted_surfaces.json",
		" M data/submitted_surfaces_portal_2026_07_10.json",
		" M data/skill_index.json",
		" M data/learning/external-talks/objective-for-the-we-v4.0/APPLEWORM_AUGMENTATION_DIGEST.md",
		" M scripts/self_audit.py",
		" M cmd/appleworm-mem/main.go",
		"?? runner/new-loop.mjs",
	}
	for _, line := range cases {
		got := filteredRuntimeGitStatusLines(line + "\n")
		if len(got) != 1 {
			t.Fatalf("%q must remain a gated source row, got %#v", line, got)
		}
	}
}

// The deploy gate and the doctor gate must classify identically: they are the two
// authorities that diverged. deploy-m2.sh pipes git status through
// `appleworm-mem runtime-dirty-filter`, which shares this contract, so assert the
// filter's behaviour matches the doctor filter row for row.
func TestRuntimeDirtyFilterMatchesDoctorClassification(t *testing.T) {
	status := " M data/learning/coverage.json\n M data/learning/strategy.json\n M data/learning/suppress.json\n M data/submitted_surfaces.json\n?? .gocache/x\n M runner/overseer.mjs\n"
	want := filteredRuntimeGitStatusLines(status)
	if len(want) != 3 {
		t.Fatalf("fixture should leave 3 source rows, got %#v", want)
	}
	var got []string
	for _, raw := range strings.Split(strings.TrimSpace(status), "\n") {
		if runtimeGeneratedStatusPath(runtimeGitStatusPath(raw)) {
			continue
		}
		got = append(got, strings.TrimSpace(raw))
	}
	if len(got) != len(want) {
		t.Fatalf("deploy-side classification %#v != doctor-side %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("row %d: deploy %q != doctor %q", i, got[i], want[i])
		}
	}
}

// deploy-m2.sh must not carry its own copy of the path contract. A private regex
// there is exactly how the two gates diverged the first time.
func TestDeployScriptUsesSharedRuntimeDirtyFilter(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "deploy-m2.sh"))
	if err != nil {
		t.Skipf("deploy-m2.sh not readable: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, "runtime-dirty-filter") {
		t.Fatalf("deploy-m2.sh must pipe its dirty check through appleworm-mem runtime-dirty-filter")
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "git status --porcelain") && strings.Contains(line, "data/learning/") {
			t.Fatalf("deploy-m2.sh re-added a private dirty-path regex: %q", line)
		}
		if strings.Contains(line, "grep -Ev") && strings.Contains(line, "data/learning/variantdiff/") {
			t.Fatalf("deploy-m2.sh re-added a private dirty-path regex: %q", line)
		}
	}
}

func TestRuntimeGitCleanIgnoresRacyIndexButCatchesRealChange(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	src := filepath.Join(repo, "self_audit.py")
	if err := os.WriteFile(src, []byte("print('x')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "self_audit.py")
	run("commit", "-q", "-m", "init")

	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repo); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })

	// Racy-git edge: rewrite identical bytes and bump mtime. `git status`
	// alone would report this as modified; runtimeGitClean must refresh the
	// index and report clean.
	if err := os.WriteFile(src, []byte("print('x')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(src, future, future); err != nil {
		t.Fatal(err)
	}
	if clean, detail := runtimeGitClean(); !clean {
		t.Fatalf("racy identical-content file must report clean, got dirty: %s", detail)
	}

	// Opposite edge: a real content change must still be reported dirty so a
	// genuine uncommitted runtime edit is never silently hidden.
	if err := os.WriteFile(src, []byte("print('CHANGED')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if clean, detail := runtimeGitClean(); clean {
		t.Fatalf("real content change must report dirty, got clean: %s", detail)
	}
}

func TestTrackedPathCaseCollisionHealthDetectsMacOSCheckoutLoss(t *testing.T) {
	clean, detail := trackedPathCaseCollisionHealthFromList([]string{
		"AGENTS.md",
		"docs/Architecture.md",
		"docs/architecture.md",
		"skills/Foo/SKILL.md",
		"skills/foo/skill.md",
	})
	if clean {
		t.Fatalf("case-colliding tracked paths must not report clean: %s", detail)
	}
	for _, want := range []string{"2 case-colliding", "docs/Architecture.md | docs/architecture.md", "skills/Foo/SKILL.md | skills/foo/skill.md"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("collision detail missing %q: %s", want, detail)
		}
	}

	clean, detail = trackedPathCaseCollisionHealthFromList([]string{
		"AGENTS.md",
		"docs/architecture.md",
		"skills/foo/SKILL.md",
	})
	if !clean {
		t.Fatalf("unique tracked paths should report clean: %s", detail)
	}
}

func TestFeedbackIssueResolverSuppressesResolvedCurrentSignals(t *testing.T) {
	resolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		doctorOK:     true,
		doctorLabels: map[string]bool{"payout loop open": true, "tart vm health": true, "crash corpus suspicious signatures": true},
		doctorDeploySafeLabels: map[string]bool{
			"tart vm health": true,
		},
		pipelineOK: true,
		pipelineAlertFingerprints: map[string]bool{
			feedbackIssuePipelineAlertFingerprint("queue starvation: high-reward-lead available"): true,
		},
		selfAuditOK:   true,
		selfAuditKeys: map[string]bool{"appleworm-mem": true, "exploration": true},
		selfAuditDetails: map[string]map[string]bool{
			"appleworm-mem": {
				normalizedFeedbackIssueText("doctor WARN: [WARN] crash corpus suspicious signatures — 3 suspicious crash signature(s)"): true,
			},
		},
		selfAuditRoutedKeys: map[string]bool{
			"exploration": true,
		},
		capabilityOK: true,
		healthyCapabilityKeys: map[string]bool{
			"verify-vm":                            true,
			feedbackIssueAllCapabilitiesHealthyKey: true,
		},
		cliOK: true,
		healthyCLIProbeKeys: map[string]bool{
			feedbackIssueAllCLIProbesHealthyKey: true,
		},
	})

	cases := []struct {
		name     string
		record   learning.FeedbackRecord
		resolved bool
	}{
		{
			name:     "stale doctor issue",
			record:   learning.FeedbackRecord{Oracle: "doctor", Target: "launchd hunt job running"},
			resolved: true,
		},
		{
			name:     "current doctor issue",
			record:   learning.FeedbackRecord{Oracle: "doctor", Target: "payout loop open"},
			resolved: false,
		},
		{
			name:     "deploy-safe tart doctor issue",
			record:   learning.FeedbackRecord{Oracle: "doctor", Target: "Tart VM health"},
			resolved: true,
		},
		{
			name:     "deploy-safe verify-vm tart issue",
			record:   learning.FeedbackRecord{Lead: "appleworm-issue:verify-vm-run-slot-contention", FailureSubtype: "tart-vm"},
			resolved: true,
		},
		{
			name:     "non-tart verify-vm issue",
			record:   learning.FeedbackRecord{Lead: "appleworm-issue:verify-vm-run-slot-contention", FailureSubtype: "guest-agent"},
			resolved: false,
		},
		{
			name:     "stale pipeline issue",
			record:   learning.FeedbackRecord{Oracle: "pipeline", Input: "fingerprint=hardware-gated escalations N; synthesis queued N covering N/N"},
			resolved: true,
		},
		{
			name: "stale fingerprinted queue-starvation issue while unrelated pipeline alert remains",
			record: learning.FeedbackRecord{
				Oracle: "pipeline",
				Input:  "fingerprint=queue-starvation:high-reward-lead:target:old-lane",
			},
			resolved: true,
		},
		{
			name:     "current pipeline issue",
			record:   learning.FeedbackRecord{Oracle: "pipeline", Input: "fingerprint=queue-starvation:high-reward-lead"},
			resolved: false,
		},
		{
			name: "stale target-scoped queue-starvation issue while legacy kind alert remains",
			record: learning.FeedbackRecord{
				Oracle: "pipeline",
				Input:  "fingerprint=queue-starvation:high-reward-lead:target:apple-cve-cve-2026-64731-macos-26-6-printing",
			},
			resolved: true,
		},
		{
			name:     "stale self-audit issue",
			record:   learning.FeedbackRecord{Oracle: "self-audit", Target: "self-audit focus", Input: "fingerprint=self-audit:focus"},
			resolved: true,
		},
		{
			name:     "routed self-audit exploration issue",
			record:   learning.FeedbackRecord{Oracle: "self-audit", Target: "self-audit exploration", Input: "fingerprint=self-audit:exploration"},
			resolved: true,
		},
		{
			name:     "current self-audit issue",
			record:   learning.FeedbackRecord{Oracle: "self-audit", Target: "self-audit appleworm-mem", Input: "fingerprint=self-audit:appleworm-mem"},
			resolved: false,
		},
		{
			name: "stale same-key self-audit detail",
			record: learning.FeedbackRecord{
				Oracle: "self-audit",
				Target: "self-audit appleworm-mem",
				Input:  "detail=appleworm-mem: doctor probe did not complete within 120s (transient-infra); no failed check observed, so this is not doctor FAIL\nfingerprint=self-audit:appleworm-mem",
			},
			resolved: true,
		},
		{
			name: "current same-key self-audit detail",
			record: learning.FeedbackRecord{
				Oracle: "self-audit",
				Target: "self-audit appleworm-mem",
				Input:  "detail=appleworm-mem: doctor WARN: [WARN] crash corpus suspicious signatures — 3 suspicious crash signature(s)\nfingerprint=self-audit:appleworm-mem",
			},
			resolved: false,
		},
		{
			name: "stale mirrored doctor self-audit issue",
			record: learning.FeedbackRecord{
				Oracle: "self-audit",
				Target: "self-audit appleworm-mem",
				Input:  "detail=appleworm-mem: doctor WARN: [WARN] runtime source dirty — 2 dirty files\nfingerprint=self-audit:appleworm-mem",
			},
			resolved: true,
		},
		{
			name: "current mirrored doctor self-audit issue",
			record: learning.FeedbackRecord{
				Oracle: "self-audit",
				Target: "self-audit appleworm-mem",
				Input:  "detail=appleworm-mem: doctor WARN: [WARN] payout loop open — 67 confirmed findings await outcome feedback\nfingerprint=self-audit:appleworm-mem",
			},
			resolved: false,
		},
		{
			name: "deploy-safe mirrored Tart self-audit issue",
			record: learning.FeedbackRecord{
				Oracle: "self-audit",
				Target: "self-audit appleworm-mem",
				Input:  "detail=appleworm-mem: doctor WARN: [WARN] Tart VM health — host=27.0/26A5388g | routed blocker=host-exact-guest-agent-source-verify-failed: candidate cloned from configured Tart source did not verify; next=do not retry this source for 27.0/26A5388g; implement first-boot IPSW guest-agent provisioning\nfingerprint=self-audit:appleworm-mem",
			},
			resolved: true,
		},
		{
			name:     "healthy capability issue",
			record:   learning.FeedbackRecord{Oracle: "capability", Target: "capability verify-vm"},
			resolved: true,
		},
		{
			name:     "generic recovered capability issue",
			record:   learning.FeedbackRecord{Oracle: "capability", Target: "capability If this section contains HEALTH WARN/CRIT", FailureClass: "loop-health"},
			resolved: true,
		},
		{
			name:     "unmapped non-health capability issue",
			record:   learning.FeedbackRecord{Oracle: "capability", Target: "capability custom lane", FailureClass: "method-blocker"},
			resolved: false,
		},
		{
			name:     "unprobed package issue",
			record:   learning.FeedbackRecord{Oracle: "package-lint", Target: "submission package lint"},
			resolved: false,
		},
		{
			name:     "stale cli issue after current all-pass probe",
			record:   learning.FeedbackRecord{Oracle: "cli", Target: "cli probe yield-next-json", Input: "fingerprint=yield-next-json"},
			resolved: true,
		},
	}
	for _, tc := range cases {
		if got := resolver(tc.record); got != tc.resolved {
			t.Fatalf("%s resolved=%v want %v", tc.name, got, tc.resolved)
		}
	}
}

func TestFeedbackIssueResolverMapsOverseerStaleSelfAuditRows(t *testing.T) {
	record := learning.FeedbackRecord{
		Oracle: "overseer",
		Lead:   "appleworm-issue:overseer-stale_self-audit_appleworm-mem",
		Target: "stale self-audit appleworm-mem",
		Input:  "detail=WARN appleworm-mem has remained active: doctor WARN: [WARN] runtime source dirty\nfingerprint=self-audit-stale:appleworm-mem\nresolution_key=overseer:self-audit-stale:appleworm-mem",
	}
	if got := feedbackIssueRecordSource(record); got != "self-audit" {
		t.Fatalf("source=%q want self-audit", got)
	}
	if got := feedbackIssueSelfAuditKey(record); got != "appleworm-mem" {
		t.Fatalf("self-audit key=%q want appleworm-mem", got)
	}
	resolved := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		selfAuditOK:      true,
		selfAuditKeys:    map[string]bool{},
		selfAuditDetails: map[string]map[string]bool{},
	})(record)
	if !resolved {
		t.Fatal("stale overseer self-audit row should resolve when current self-audit has no WARN/FAIL/CRIT key")
	}
	stillActive := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		selfAuditOK:   true,
		selfAuditKeys: map[string]bool{"appleworm-mem": true},
		selfAuditDetails: map[string]map[string]bool{
			"appleworm-mem": {
				feedbackIssueSelfAuditDetail(record): true,
			},
		},
	})(record)
	if stillActive {
		t.Fatal("current matching stale-self-audit row must remain active")
	}
}

func TestFeedbackIssueResolverClearsCoverageClassMissingWhenClassExists(t *testing.T) {
	resolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{})
	resolved := learning.FeedbackRecord{
		Oracle:       "cli",
		Lead:         "appleworm-issue:cli-auth-bypass-coverage-class-missing:coverage",
		Target:       "auth-bypass-coverage-class-missing",
		OracleResult: "WARN: -class auth-bypass invalid-class",
		Input:        "reproduce=appleworm-mem observe -class auth-bypass; verify=appleworm-mem coverage -class auth-bypass -n 1",
	}
	if !resolver(resolved) {
		t.Fatal("coverage-class-missing row for an admitted class should resolve without waiting for a fresh CLI probe")
	}
	current := learning.FeedbackRecord{
		Oracle:       "cli",
		Lead:         "appleworm-issue:cli-new-class-coverage-class-missing:coverage",
		Target:       "new-class-coverage-class-missing",
		OracleResult: "WARN: -class not-a-real-class invalid-class",
		Input:        "reproduce=appleworm-mem observe -class not-a-real-class",
	}
	if resolver(current) {
		t.Fatal("coverage-class-missing row for a still-invalid class must remain active")
	}
}

func TestFeedbackIssueResolverResolvesFalsePositiveTaxonomyFromCurrentSource(t *testing.T) {
	resolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{})

	if !resolver(learning.FeedbackRecord{
		Oracle:        "cli",
		Lead:          "appleworm-issue:cli-killed-fp-disproof-class-missing-input-validated",
		Target:        "killed-fp-disproof-class-missing-input-validated",
		ResolutionKey: "fp-taxonomy:input-validated-before-use",
	}) {
		t.Fatal("accepted false-positive taxonomy class must resolve stale CLI issue without waiting for next overseer probe")
	}
	if !resolver(learning.FeedbackRecord{
		Oracle:        "cli",
		Lead:          "appleworm-issue:cli-killed-fp-disproof-class-missing-misidentified-data-as-code",
		Target:        "killed-fp-disproof-class-missing-misidentified-data-as-code",
		ResolutionKey: "fp-taxonomy:misidentified-data-as-code",
	}) {
		t.Fatal("accepted data-as-code false-positive taxonomy class must resolve stale CLI issue without waiting for next overseer probe")
	}
	if resolver(learning.FeedbackRecord{
		Oracle:        "cli",
		Lead:          "appleworm-issue:cli-killed-fp-disproof-class-missing-made-up",
		Target:        "killed-fp-disproof-class-missing-made-up",
		ResolutionKey: "fp-taxonomy:made-up-class",
	}) {
		t.Fatal("unknown false-positive taxonomy class must stay active")
	}
}

func TestFeedbackIssueResolverResolvesHunterPreTargetRepeatWhenEscalationParked(t *testing.T) {
	learning.SetDataRoot(t.TempDir())
	lead := "yield:reachable-parser:blastdoor__imessage_0-click_-nskeyedunarchiver_object_graph-plist_archive"
	learning.OpenPrimitiveEscalation(lead, "BlastDoor", "", "primitive ready")

	resolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{})
	record := learning.FeedbackRecord{
		Oracle:        "hunter",
		Lead:          "appleworm-issue:hunter-escalation-selector-pretarget-repeat",
		Target:        "escalation-selector-pretarget-repeat",
		ResolutionKey: "hunter:escalate-next re-selected " + lead + " although pre_target_blocked_set=true and next_mutation permits retry only on source/build or new inbound anchor. No hunter source edit made.",
		Input:         "detail=escalate-next re-selected " + lead + " although pre_target_blocked_set=true and next_mutation permits retry only on source/build or new inbound anchor. No hunter source edit made.",
	}
	if resolver(record) {
		t.Fatal("unparked escalation must keep hunter pre-target repeat issue active")
	}

	learning.ApplyFeedbackEscalationResourceState(learning.FeedbackRecord{
		Kind:                "observation",
		Lead:                lead,
		FailureClass:        "transient-infra",
		FailureSubtype:      "prerequisite-missing",
		NextAction:          "retry-later",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	})
	if !resolver(record) {
		t.Fatal("typed parked escalation must resolve stale hunter pre-target repeat issue")
	}
}

func TestFeedbackIssueResolverResolvesHunterStaleEscalationMetadata(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	lead := "apple-cve-cve-2026-39868-macos-14-8-8-kernel"
	evidence := filepath.Join(root, "work", "leads", lead, "evidence", "current-runtime.txt")
	if err := os.MkdirAll(filepath.Dir(evidence), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evidence, []byte("TARGET_TRIGGER_SENT=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	learning.OpenPrimitiveEscalation(lead, "Kernel", evidence, "PRE_TARGET invalid-command: SIP-on task-port handoff rejected")

	resolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{})
	record := learning.FeedbackRecord{
		Oracle: "hunter",
		Target: "stale-escalation-metadata",
		Lead:   "appleworm-issue:hunter-stale-escalation-metadata:" + lead,
		Input: strings.Join([]string{
			"scope=" + lead,
			"detail=escalate-next cites missing CVE-2026-39868-sonoma-14.8.8-variant-map.md and obsolete producer-absent next_mutation, while manifest fact/evidence resolved leaf and latest runtime blocker is SIP-on destination task-port admission",
		}, "\n"),
	}
	if !resolver(record) {
		t.Fatal("existing current escalation evidence and non-obsolete blocker should resolve stale metadata issue")
	}
}

func TestFeedbackIssueResolverKeepsHunterStaleEscalationMetadataOpenWithoutRepair(t *testing.T) {
	root := t.TempDir()
	learning.SetDataRoot(filepath.Join(root, "data", "learning"))
	t.Chdir(root)

	lead := "apple-cve-cve-2026-39868-macos-14-8-8-kernel"
	evidence := filepath.Join(root, "work", "leads", lead, "evidence", "current-runtime.txt")
	if err := os.MkdirAll(filepath.Dir(evidence), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evidence, []byte("TARGET_TRIGGER_SENT=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	learning.OpenPrimitiveEscalation(lead, "Kernel", evidence, "PRE_TARGET producer-absent: exact Sonoma pair not staged")

	resolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{})
	base := learning.FeedbackRecord{
		Oracle: "hunter",
		Target: "stale-escalation-metadata",
		Lead:   "appleworm-issue:hunter-stale-escalation-metadata:" + lead,
		Input: strings.Join([]string{
			"scope=" + lead,
			"detail=escalate-next still cites obsolete producer-absent next_mutation",
		}, "\n"),
	}
	if resolver(base) {
		t.Fatal("unrepaired obsolete producer-absent blocker must keep the issue open")
	}

	missing := base
	missing.Input = strings.Join([]string{
		"scope=" + lead + "-no-such-row",
		"detail=escalate-next cites missing evidence",
	}, "\n")
	if resolver(missing) {
		t.Fatal("issue for a lead with no escalation row must stay open")
	}
}

func TestFeedbackIssueOverseerPriorSourceImplementationResolved(t *testing.T) {
	record := learning.FeedbackRecord{
		Oracle:        "overseer",
		Target:        "overseer source fix recorded without source commit",
		ResolutionKey: "overseer:overseer:memory-only-source-fix",
		OracleResult: strings.Join([]string{
			"FAIL: LOOP change + intervene recorded: finalized structural native-CVE auto-mapping at commit `ee3ccf42`.",
			"Verified focused native-fileset tests, opposite-edge rejection/dry-run tests, full Go tests, Node regression, and build.",
			"Evidence: [deployment parity audit](/Users/example/appleworm/work/overseer_deployment_parity_2026-07-29.md).",
		}, "\n"),
	}
	lookup := func(sha string) []string {
		if sha == "ee3ccf42" {
			return []string{"cmd/appleworm-mem/apple_cves.go", "runner/overseer.mjs"}
		}
		return nil
	}
	if !feedbackIssueOverseerPriorSourceImplementationResolvedWithLookup(record, lookup) {
		t.Fatalf("prior committed source implementation should resolve stale overseer memory-only row")
	}
	record.OracleResult = strings.ReplaceAll(record.OracleResult, "ee3ccf42", "deadbeef")
	if feedbackIssueOverseerPriorSourceImplementationResolvedWithLookup(record, lookup) {
		t.Fatalf("unverifiable commit reference must remain active")
	}
	record.OracleResult = strings.ReplaceAll(record.OracleResult, "deadbeef", "ee3ccf42")
	record.OracleResult = strings.ReplaceAll(record.OracleResult, "/work/overseer_deployment_parity_2026-07-29.md", "/tmp/overseer_deployment_parity_2026-07-29.md")
	if feedbackIssueOverseerPriorSourceImplementationResolvedWithLookup(record, lookup) {
		t.Fatalf("commit reference without durable work evidence must remain active")
	}

	root := t.TempDir()
	t.Chdir(root)
	receiptDir := filepath.Join(root, "work", "overseer-source-requests", "resolved")
	if err := os.MkdirAll(receiptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	receipt := `{"file":"20260814-dyld-image-ambiguous-name-contract.md","applied":true,"declared_closure_commits":["1790603564 e8f6ee8dac79 overseer: declare verified source-request closure"],"fixing_commits":["1790594174 294f17a7b58cd2fcc99fc3e738b803babb75a5f4 appleworm: reject ambiguous dyld image names before launch"]}` + "\n"
	if err := os.WriteFile(filepath.Join(receiptDir, "RETIREMENT_RECEIPTS.jsonl"), []byte(receipt), 0o644); err != nil {
		t.Fatal(err)
	}
	record.OracleResult = strings.Join([]string{
		"FAIL: LOOP change + intervene recorded: Retired the verified dyld image source request under declaration commit `e8f6ee8`.",
		"A bare `WebKit` image name exits immediately with code 64; exact WebCore install names enumerate correctly.",
		"The focused regression and appleworm-mem doctor pass.",
	}, "\n")
	receiptLookup := func(sha string) []string {
		if strings.HasPrefix(sha, "294f17a7") {
			return []string{"scripts/bounded-command.sh", "scripts/test-bounded-command.sh"}
		}
		return nil
	}
	if !feedbackIssueOverseerPriorSourceImplementationResolvedWithLookup(record, receiptLookup) {
		t.Fatalf("receipt-backed source request closure should resolve stale overseer memory-only row")
	}
}

func TestFeedbackIssueGitCommitPathsSkipsShowForNonCommitArtifactID(t *testing.T) {
	var calls [][]string
	paths := feedbackIssueGitCommitPathsWithRunner("1783717421", func(args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		if len(args) > 0 && args[0] == "show" {
			t.Fatalf("package timestamp must not reach git show: %v", args)
		}
		return nil, os.ErrNotExist
	})
	if len(paths) != 0 {
		t.Fatalf("paths=%v, want none for non-commit artifact id", paths)
	}
	if len(calls) != 1 || len(calls[0]) < 3 || calls[0][0] != "cat-file" || calls[0][1] != "-e" || calls[0][2] != "1783717421^{commit}" {
		t.Fatalf("calls=%v, want one cat-file commit validation call", calls)
	}
}

func TestFeedbackIssueGitCommitPathsShowsOnlyValidatedCommits(t *testing.T) {
	var calls [][]string
	paths := feedbackIssueGitCommitPathsWithRunner("ee3ccf42", func(args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		switch args[0] {
		case "cat-file":
			return nil, nil
		case "show":
			return []byte("cmd/appleworm-mem/apple_cves.go\nrunner/overseer.mjs\n"), nil
		default:
			t.Fatalf("unexpected git command: %v", args)
			return nil, os.ErrInvalid
		}
	})
	if strings.Join(paths, ",") != "cmd/appleworm-mem/apple_cves.go,runner/overseer.mjs" {
		t.Fatalf("paths=%v, want validated commit paths", paths)
	}
	if len(calls) != 2 || calls[0][0] != "cat-file" || calls[1][0] != "show" {
		t.Fatalf("calls=%v, want cat-file before show", calls)
	}
}

func TestFeedbackIssueResolverKeepsHardTartHealthActive(t *testing.T) {
	resolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		doctorOK:     true,
		doctorLabels: map[string]bool{"tart vm health": true},
	})
	cases := []learning.FeedbackRecord{
		{Oracle: "doctor", Target: "Tart VM health"},
		{Lead: "appleworm-issue:verify-vm-run-slot-contention", FailureSubtype: "tart-vm"},
	}
	for _, record := range cases {
		if resolver(record) {
			t.Fatalf("hard current Tart issue must remain active: %+v", record)
		}
	}
}

func TestFeedbackIssueDoctorDeploySafeLabelsFromOutput(t *testing.T) {
	text := `
WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | warnings=macos-26.5.2-25f84-sipoff latest verify-vm smoke resource contention failure_subtype=tart-vm outcome=error id=verify-vm evidence=verify-vm run-slot contention: tart fleet full: running_vms=2 cap=2
WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | warnings=macos-26.5.2-25f84-sipoff latest verify-vm smoke guest-readiness transient outcome=error id=verify-vm evidence=verify-vm status=error vm=appleworm-vm evidence=guest environment proof incomplete after 3m0s
WARN:appleworm-mem doctor WARN: [WARN] Tart VM health — host=26.5.2/25F84 | configured=macos-26.5-25f71-sipon present sip=on macOS=26.5 build=25F71 | routed blocker=host-exact-guest-agent-source-verify-failed: candidate cloned from configured Tart source did not verify as 26.5.2/25F84 with SIP on; source=ghcr.io/cirruslabs/macos-tahoe-base:latest; next=do not retry this source for 26.5.2/25F84; publish or configure a source that verifies sw_vers build 25F84 and Tart Guest Agent, or implement first-boot IPSW guest-agent provisioning
WARN:appleworm-mem doctor WARN: [WARN] runtime source dirty — 1 dirty file
`
	labels := feedbackIssueDoctorDeploySafeLabelsFromOutput(text)
	if !labels["tart vm health"] {
		t.Fatalf("deploy-safe Tart label missing: %+v", labels)
	}
	if labels["runtime source dirty"] {
		t.Fatalf("unrelated WARN must not be deploy-safe: %+v", labels)
	}
}

func TestCmdFeedbackIssuesJSONEmitsResolvedDoctorRows(t *testing.T) {
	learnDir := t.TempDir()
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	wrote, err := learning.RecordFeedbackIssue(learning.FeedbackIssue{
		Source:      "doctor",
		Severity:    "WARN",
		Label:       "runtime source dirty",
		Detail:      "1 dirty file",
		Fingerprint: "runtime source dirty",
		Context:     "doctor warning should steer a concrete repair only while it still reproduces",
		Reproduce:   "appleworm-mem doctor",
		Resolver:    "repair the named doctor warning",
		Verify:      "appleworm-mem doctor no longer emits the warning",
		Evidence:    "appleworm-mem doctor",
	})
	if err != nil || !wrote {
		t.Fatalf("RecordFeedbackIssue = %v, %v", wrote, err)
	}
	issueRows := learning.FeedbackRecords(0)
	if len(issueRows) == 0 || issueRows[0].ID == "" || issueRows[0].Lead == "" {
		t.Fatalf("issue rows missing action identity: %+v", issueRows)
	}
	if _, err := recordLearningFeedbackForTest(t, learning.FeedbackRecord{
		Kind:          "observation",
		ID:            issueRows[0].ID,
		Lead:          issueRows[0].Lead,
		Oracle:        "doctor",
		Outcome:       "parsed",
		OracleResult:  "doctor check passed",
		FailureClass:  "none",
		NextAction:    "suppress",
		MemoryWrite:   "doctor issue resolved by typed resolution fixture",
		ResolvedBy:    "cmdFeedback JSON test",
		ResolutionKey: "doctor:runtime source dirty",
	}); err != nil {
		t.Fatalf("RecordFeedback resolution: %v", err)
	}

	out := captureStdout(t, func() {
		cmdFeedback([]string{"issues", "-json", "-n", "10"})
	})
	var got struct {
		Active   []map[string]any `json:"active"`
		Resolved []map[string]any `json:"resolved"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("feedback issues JSON parse failed: %v\n%s", err, out)
	}
	if len(got.Active) != 0 || len(got.Resolved) != 1 {
		t.Fatalf("unexpected issue split: active=%d resolved=%d json=%s", len(got.Active), len(got.Resolved), out)
	}
	if got.Resolved[0]["source"] != "doctor" || got.Resolved[0]["target"] != "runtime source dirty" || got.Resolved[0]["resolved"] != true {
		t.Fatalf("resolved doctor row missing structured fields: %#v", got.Resolved[0])
	}
	if got.Resolved[0]["active_key"] == "" || got.Resolved[0]["resolution_key"] == "" {
		t.Fatalf("resolved doctor row missing stable keys: %#v", got.Resolved[0])
	}
}

func TestFeedbackReconciledActionDoctorHealthRequiresFreshRegression(t *testing.T) {
	historicalBad := learning.FeedbackStats{
		Actions:               124,
		ReconciledActions:     16,
		ReconciledActionRate:  16.0 / 124.0,
		ReconciledActionLeads: []string{"old-abandoned-lead"},
	}
	freshHealthy := learning.FeedbackStats{
		Actions:              40,
		ReconciledActions:    1,
		ReconciledActionRate: 1.0 / 40.0,
	}
	ok, detail := feedbackReconciledActionDoctorHealth(historicalBad, freshHealthy)
	if !ok {
		t.Fatalf("stale long-window abandoned-cycle spike should not warn when fresh window recovered: %s", detail)
	}
	if !strings.Contains(detail, "historical 16/124") || !strings.Contains(detail, "fresh 1/40") {
		t.Fatalf("detail should preserve both windows: %s", detail)
	}

	freshBad := learning.FeedbackStats{
		Actions:              40,
		ReconciledActions:    5,
		ReconciledActionRate: 5.0 / 40.0,
	}
	ok, detail = feedbackReconciledActionDoctorHealth(historicalBad, freshBad)
	if ok {
		t.Fatalf("sustained abandoned-cycle regression should warn: %s", detail)
	}
	if !strings.Contains(detail, "old-abandoned-lead") {
		t.Fatalf("active warning should name example leads: %s", detail)
	}

	historicalHealthy := learning.FeedbackStats{
		Actions:              124,
		ReconciledActions:    6,
		ReconciledActionRate: 6.0 / 124.0,
	}
	ok, detail = feedbackReconciledActionDoctorHealth(historicalHealthy, freshBad)
	if !ok {
		t.Fatalf("fresh spike alone should not warn when long-window rate is still below threshold: %s", detail)
	}
}

func TestFeedbackIssueResolverClassifiesStructuredIssueLead(t *testing.T) {
	resolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		pipelineOK:                true,
		pipelineAlertFingerprints: map[string]bool{},
	})

	cases := []learning.FeedbackRecord{
		{
			Oracle: "paired pipeline-metrics regression plus live pipeline snapshot",
			Lead:   "appleworm-issue:pipeline-hardware-synthesis-coverage",
			Target: "runner/pipeline-metrics.mjs:resolvedHardwareSynthesisGate",
		},
		{
			Oracle: "feedback stale-action reconciler",
			Lead:   "appleworm-issue:pipeline-hardware-synthesis-coverage",
			Target: "runner/pipeline-metrics.mjs:hardware-gate-alert",
			Input:  "fingerprint=hardware-gated escalations N; synthesis queued N covering N/N",
		},
	}
	for _, record := range cases {
		if !resolver(record) {
			t.Fatalf("structured pipeline issue lead should resolve despite non-literal oracle: %+v", record)
		}
	}

	alerting := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		pipelineOK: true,
		pipelineAlertFingerprints: map[string]bool{
			feedbackIssuePipelineAlertFingerprint("hardware-gated escalations 1; no synthesis queue coverage"): true,
		},
	})
	if alerting(learning.FeedbackRecord{
		Oracle: "feedback stale-action reconciler",
		Lead:   "appleworm-issue:pipeline-hardware-synthesis-coverage",
		Target: "runner/pipeline-metrics.mjs:hardware-gate-alert",
	}) {
		t.Fatal("structured pipeline issue lead must remain active while current pipeline alerts exist")
	}

	coverageAlerting := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		pipelineOK: true,
		pipelineAlertFingerprints: map[string]bool{
			"exploration:coverage-flat": true,
		},
	})
	coverageCases := []struct {
		name     string
		record   learning.FeedbackRecord
		resolved bool
	}{
		{
			name:     "stale package blocker alert text",
			record:   learning.FeedbackRecord{Oracle: "pipeline", OracleResult: "WARN: submission package blockers 4"},
			resolved: true,
		},
		{
			name:     "stale kernelcache ready alert text",
			record:   learning.FeedbackRecord{Oracle: "pipeline", OracleResult: "WARN: macOS kernelcache ready pairs 0/4"},
			resolved: true,
		},
		{
			name:     "current coverage flat alert text",
			record:   learning.FeedbackRecord{Oracle: "pipeline", OracleResult: "WARN: exploration coverage-flat: self-audit recovery queued priority=78; coverage cells flat 4662 6 ticks"},
			resolved: false,
		},
		{
			name: "current coverage flat resolution key",
			record: learning.FeedbackRecord{
				Oracle:        "pipeline",
				ResolutionKey: "pipeline:exploration:coverage-flat",
			},
			resolved: false,
		},
		{
			name: "current coverage flat embedded stale-action key",
			record: learning.FeedbackRecord{
				Oracle:           "feedback stale-action reconciler",
				Lead:             "appleworm-issue:pipeline-pipeline_alert",
				Target:           "runner/pipeline-metrics.mjs and coverage recovery producer",
				Input:            "reproduce pipeline:exploration:coverage-flat and trace flat-tick/evidence admission against current coverage ledger",
				ExpectedArtifact: "coverage-flat alert removed by structural source fix or exact typed external blocker evidence",
			},
			resolved: false,
		},
		{
			name: "stale explicit hardware fingerprint",
			record: learning.FeedbackRecord{
				Oracle: "pipeline",
				Input:  "fingerprint=hardware-gated escalations N; synthesis queued N covering N/N",
			},
			resolved: true,
		},
		{
			name: "stale structured hardware synthesis lead",
			record: learning.FeedbackRecord{
				Oracle: "feedback stale-action reconciler",
				Lead:   "appleworm-issue:pipeline-hardware-synthesis-coverage",
				Target: "runner/pipeline-metrics.mjs:hardware-gate-alert",
			},
			resolved: true,
		},
	}
	for _, tc := range coverageCases {
		if got := coverageAlerting(tc.record); got != tc.resolved {
			t.Fatalf("%s resolved=%v want %v", tc.name, got, tc.resolved)
		}
	}
	coverageClean := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		pipelineOK:                true,
		pipelineAlertFingerprints: map[string]bool{},
	})
	if !coverageClean(learning.FeedbackRecord{Oracle: "pipeline", ResolutionKey: "pipeline:exploration:coverage-flat"}) {
		t.Fatal("stale coverage-flat resolution_key did not resolve when current pipeline alerts are clean")
	}
	variantOnlyAlerting := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		pipelineOK: true,
		pipelineAlertFingerprints: map[string]bool{
			feedbackIssuePipelineAlertFingerprint("variant unmapped backlog 475"): true,
		},
	})
	if !variantOnlyAlerting(learning.FeedbackRecord{
		Oracle:           "feedback stale-action reconciler",
		Lead:             "appleworm-issue:pipeline-pipeline_alert",
		Target:           "runner/pipeline-metrics.mjs and coverage recovery producer",
		Input:            "reproduce pipeline:exploration:coverage-flat and trace flat-tick/evidence admission against current coverage ledger",
		ExpectedArtifact: "coverage-flat alert removed by structural source fix or exact typed external blocker evidence",
	}) {
		t.Fatal("stale embedded coverage-flat issue should resolve while only unrelated variant alerts are active")
	}

	targetQueueAlerting := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		pipelineOK: true,
		pipelineAlertFingerprints: map[string]bool{
			feedbackIssuePipelineAlertFingerprint("queue starvation: variant-diff target=\"apple-cve-cve-2026-64731-macos-26-6-printing\" at top of yield queue; no service in 8 observed cycles"): true,
		},
	})
	if targetQueueAlerting(learning.FeedbackRecord{
		Oracle:        "pipeline",
		ResolutionKey: "pipeline:queue-starvation:variant-diff:target:apple-cve-cve-2026-64731-macos-26-6-printing",
	}) {
		t.Fatal("current target-scoped queue-starvation issue must remain active")
	}
	if !targetQueueAlerting(learning.FeedbackRecord{
		Oracle:        "pipeline",
		ResolutionKey: "pipeline:queue-starvation:variant-diff:target:old-printing-row",
	}) {
		t.Fatal("stale target-scoped queue-starvation issue should resolve when only another target is active")
	}
}

func TestFeedbackIssueResolverSuppressesResolvedPackageLintCurrentState(t *testing.T) {
	root := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	learningDir := filepath.Join(root, "data", "learning")
	if err := os.MkdirAll(learningDir, 0o755); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learningDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	writeStandingProtectionLedgerForTest(t, filepath.Join(root, "data", "submitted_surfaces.json"), "submitted-surfaces", "knownsubmittedtoken")

	cleanPkg := filepath.Join("submissions", "1784000001-clean-package")
	writeCleanPackageFixture(t, cleanPkg)
	if issues := packageLintIssues(cleanPkg); len(issues) != 0 {
		t.Fatalf("clean package fixture has lint issues: %+v", issues)
	}

	suppressedPkg := filepath.Join("submissions", "1784000002-suppressed-package")
	if err := os.MkdirAll(suppressedPkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(suppressedPkg, "suppressed", "duplicate submitted ticket")

	sentPkg := filepath.Join("submissions", "1784000007-sent-package")
	if err := os.MkdirAll(sentPkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writePackageStatusFile(sentPkg, "sent", "OE submitted")

	evidenceIntegrityHoldPkg := filepath.Join("submissions", "1784000011-evidence-integrity-hold")
	writeTestFile(t, filepath.Join(evidenceIntegrityHoldPkg, packageApplePayloadDir, "REPORT.md"), `# Finding
Worst-case impact: kernel OOB read candidate lacks distinct-victim leaked bytes.
Current evidence: loopback selector result is not a Gate-0 artifact.
`)
	writePackageStatusFileWithReason(evidenceIntegrityHoldPkg, "hold", "Current evidence is loopback, not a Gate-0 artifact.", packageStatusReasonEvidenceIntegrityHold)

	movedPkg := filepath.Join("submissions", "1784000003-moved-package")
	quarantinePkg := filepath.Join("submissions", "quarantine", filepath.Base(movedPkg))
	writeTestFile(t, filepath.Join(quarantinePkg, "QUARANTINE_REASON.txt"), "package-lint blocker: missing apple upload payload\n")
	writeTestFile(t, filepath.Join(quarantinePkg, packageQuarantineMetaFilename), `{"cause":"package-lint-blocker","trigger_rule":"missing apple payload","package":"submissions/1784000003-moved-package","evidence":["submissions/quarantine/1784000003-moved-package/QUARANTINE_REASON.txt"]}`+"\n")
	if err := os.MkdirAll("submissions", 0o755); err != nil {
		t.Fatal(err)
	}

	draftScaffoldPkg := filepath.Join("submissions", "1784000008-draft-scaffold-package")
	writeCleanPackageFixture(t, draftScaffoldPkg)
	writePackageStatusFile(draftScaffoldPkg, "draft", "Gate-4 scaffold; analyst rejected before triage")
	writeTestFile(t, filepath.Join(draftScaffoldPkg, packageApplePayloadDir, "REPORT.md"), `# EDIT
Worst-case impact: protected user document bytes visible across App Sandbox boundary.
Target Flag: not applicable
Runtime artifact: evidence_sandboxed.log shows no submittable boundary yet.
Attached: poc.m, evidence_sandboxed.log
`)
	if err := os.Remove(filepath.Join(draftScaffoldPkg, "submission.zip")); err != nil {
		t.Fatal(err)
	}
	if issues := packageLintIssues(draftScaffoldPkg); !packageLintIssuesAreNonActionableFeedback("draft", issues) {
		t.Fatalf("draft scaffold fixture did not classify as non-actionable: %+v", issues)
	}

	// Terminal known-surface resolution keys off TYPED package identity (dir base name +
	// EVIDENCE_MANIFEST surface/strategy), never report prose (71e0a553).
	legacySubmittedPkg := filepath.Join("submissions", "1784000009-knownsubmittedtoken-legacy-package")
	if err := os.MkdirAll(legacySubmittedPkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(legacySubmittedPkg, "report.txt"), "legacy package report\n")
	if issues := packageLintIssues(legacySubmittedPkg); len(issues) == 0 {
		t.Fatal("legacy submitted fixture must still have direct package-lint diagnostics")
	}
	// Opposite edge: a distinct package whose prose merely CITES the submitted token must
	// stay actionable, not be terminally suppressed as a known surface.
	proseCitesSubmittedPkg := filepath.Join("submissions", "1784000010-distinct-sibling-package")
	if err := os.MkdirAll(proseCitesSubmittedPkg, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(proseCitesSubmittedPkg, "report.txt"), "distinct from knownsubmittedtoken ticket; new primitive\n")

	brokenPkg := filepath.Join("submissions", "1784000006-broken-package")
	if err := os.MkdirAll(brokenPkg, 0o755); err != nil {
		t.Fatal(err)
	}

	missingPkg := filepath.Join("submissions", "1784000004-missing-package")
	missingNestedPkgPath := filepath.Join("submissions", "1784000005-missing-package", "apple")
	missingOutsideSubmissions := filepath.Join("work", "missing-package")
	quarantineDebrisPkg := filepath.Join("submissions", "quarantine", "data-learning-store-artifact-20260703")
	if err := os.MkdirAll(filepath.Join(quarantineDebrisPkg, "learning"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(quarantineDebrisPkg, "QUARANTINE_REASON.txt"), "scanner-visible data/learning state files; not a package\n")
	writeTestFile(t, filepath.Join(quarantineDebrisPkg, "learning", "leases.lock"), "lock\n")

	quarantineReasonOnlyRealPkg := filepath.Join("submissions", "quarantine", "1784000010-real-package")
	if err := os.MkdirAll(filepath.Join(quarantineReasonOnlyRealPkg, "apple"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(quarantineReasonOnlyRealPkg, "QUARANTINE_REASON.txt"), "package-lint blocker without structured metadata\n")

	resolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{})
	cases := []struct {
		name     string
		record   learning.FeedbackRecord
		resolved bool
	}{
		{
			name:     "clean package",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + cleanPkg},
			resolved: true,
		},
		{
			name:     "clean package legacy per-rule key",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + cleanPkg + ": package zip: missing root submission ZIP"},
			resolved: true,
		},
		{
			name:     "suppressed package",
			record:   learning.FeedbackRecord{Oracle: "package-lint", Input: "scope=" + suppressedPkg + "\nfingerprint=package:" + suppressedPkg},
			resolved: true,
		},
		{
			name:     "sent package",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + sentPkg},
			resolved: true,
		},
		{
			name:     "typed evidence-integrity hold package",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + evidenceIntegrityHoldPkg},
			resolved: true,
		},
		{
			name:     "draft scaffold package",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + draftScaffoldPkg},
			resolved: true,
		},
		{
			name:     "legacy submitted surface package",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + legacySubmittedPkg},
			resolved: true,
		},
		{
			name:     "prose-only citation of submitted surface stays actionable",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + proseCitesSubmittedPkg},
			resolved: false,
		},
		{
			name:     "moved quarantine",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + movedPkg},
			resolved: true,
		},
		{
			name:     "reason-only non-package quarantine debris",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + quarantineDebrisPkg},
			resolved: true,
		},
		{
			name:     "reason-only package-shaped quarantine",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + quarantineReasonOnlyRealPkg},
			resolved: false,
		},
		{
			name:     "moved quarantine legacy per-rule key",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + movedPkg + ": apple/REPORT.md: contains EDIT placeholder"},
			resolved: true,
		},
		{
			name:     "absolute moved quarantine",
			record:   learning.FeedbackRecord{Oracle: "package-lint", Input: "scope=" + filepath.Join(root, movedPkg)},
			resolved: true,
		},
		{
			name:     "aggregate submissions root",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:submissions"},
			resolved: true,
		},
		{
			name:     "aggregate quarantine legacy per-rule key",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:submissions/quarantine: REPORT.md/report.txt: no such file"},
			resolved: true,
		},
		{
			name:     "runtime submissions data legacy per-rule key",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:submissions/data: package zip: missing root submission ZIP"},
			resolved: true,
		},
		{
			name:     "runtime submissions data legacy bare fingerprint",
			record:   learning.FeedbackRecord{Oracle: "package-lint", Input: "fingerprint=submissions/data: package zip: missing root submission ZIP"},
			resolved: true,
		},
		{
			name:     "repo root scratch lint",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:.: apple/REPORT.md missing"},
			resolved: true,
		},
		{
			name:     "broken package root key",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + brokenPkg},
			resolved: false,
		},
		{
			name:     "broken package legacy per-rule key",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + brokenPkg + ": package payload: missing apple/ upload directory"},
			resolved: false,
		},
		{
			name:     "broken package legacy bare fingerprint",
			record:   learning.FeedbackRecord{Oracle: "package-lint", Input: "fingerprint=" + brokenPkg + ": package payload: missing apple/ upload directory"},
			resolved: false,
		},
		{
			name:     "missing stale submissions package",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + missingPkg},
			resolved: true,
		},
		{
			name:     "missing stale submissions package legacy per-rule key",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + missingPkg + ": package zip: missing root submission ZIP"},
			resolved: true,
		},
		{
			name:     "missing nested submissions path",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + missingNestedPkgPath},
			resolved: true,
		},
		{
			name:     "missing outside submissions",
			record:   learning.FeedbackRecord{Oracle: "package-lint", ResolutionKey: "package-lint:" + missingOutsideSubmissions},
			resolved: true,
		},
	}
	for _, tc := range cases {
		if got := resolver(tc.record); got != tc.resolved {
			t.Fatalf("%s resolved=%v want %v", tc.name, got, tc.resolved)
		}
	}
}

func TestFeedbackIssueCurrentCLIProbeStateUsesCurrentHeadAllPass(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overseer.out")
	writeTestFile(t, path, `
[overseer] session-start unix=1 iso=2026-07-18T13:00:00Z pid=111 head=old-head
[overseer] cli flag probes: 31/32 PASS
[overseer] session-start unix=2 iso=2026-07-18T14:00:00Z pid=222 head=current-head
[overseer] cli flag probes: 32/32 PASS
`)
	keys, ok := feedbackIssueCurrentCLIProbeState(path, time.Hour, "current-head")
	if !ok {
		t.Fatal("current-head all-pass CLI probe state rejected")
	}
	if !keys[feedbackIssueAllCLIProbesHealthyKey] {
		t.Fatalf("all-pass CLI probe key missing: %+v", keys)
	}
	if _, ok := feedbackIssueCurrentCLIProbeState(path, time.Hour, "other-head"); ok {
		t.Fatal("CLI probe state for different head should not suppress issues")
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if _, ok := feedbackIssueCurrentCLIProbeState(path, time.Hour, "current-head"); ok {
		t.Fatal("stale CLI probe log should not suppress issues")
	}
}

func TestFeedbackIssueCurrentCLIProbeStateKeepsLastCurrentHeadPassDuringNewSessionStartup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overseer.out")
	writeTestFile(t, path, `
[overseer] session-start unix=1 iso=2026-07-29T22:02:57Z pid=46119 head=current-head
[overseer] cli flag probes: 32/32 PASS
PASS yield-next-json: [
[overseer] session-start unix=2 iso=2026-07-29T22:05:11Z pid=49459 head=current-head
[overseer] ===== pass 1 =====
[overseer] log feedback: ingested log feedback: 0 signature(s)
`)
	keys, ok := feedbackIssueCurrentCLIProbeState(path, time.Hour, "current-head")
	if !ok || !keys[feedbackIssueAllCLIProbesHealthyKey] || !keys["yield-next-json"] {
		t.Fatalf("new session without probe output must keep last current-head pass: ok=%v keys=%+v", ok, keys)
	}
}

func TestFeedbackIssueCurrentCLIProbeStatePrefersCompactStateFile(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "cli_probe_latest.json")
	logPath := filepath.Join(dir, "overseer.out")
	writeTestFile(t, statePath, `{
  "generated_at": "`+time.Now().UTC().Format(time.RFC3339Nano)+`",
  "head": "current-head",
  "probes": [
    {"name": "yield-next-json", "ok": true},
    {"name": "coverage-json", "ok": true}
  ]
}`)
	writeTestFile(t, logPath, `
[overseer] session-start unix=1 iso=2026-07-29T22:05:11Z pid=49459 head=current-head
[overseer] cli flag probes: 31/32 PASS
FAIL yield-next-json: status=error
`)
	keys, ok := feedbackIssueCurrentCLIProbeStateWithFallback(statePath, logPath, time.Hour, "current-head")
	if !ok || !keys[feedbackIssueAllCLIProbesHealthyKey] || !keys["yield-next-json"] {
		t.Fatalf("compact CLI probe state should resolve stale log-tail failures: ok=%v keys=%+v", ok, keys)
	}
}

func TestFeedbackIssueCurrentCLIProbeStateFallsBackWhenCompactStateStale(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "cli_probe_latest.json")
	logPath := filepath.Join(dir, "overseer.out")
	writeTestFile(t, statePath, `{
  "generated_at": "`+time.Now().Add(-2*time.Hour).UTC().Format(time.RFC3339Nano)+`",
  "head": "current-head",
  "probes": [
    {"name": "yield-next-json", "ok": false}
  ]
}`)
	writeTestFile(t, logPath, `
[overseer] session-start unix=1 iso=2026-07-29T22:05:11Z pid=49459 head=current-head
[overseer] cli flag probes: 32/32 PASS
PASS yield-next-json: [
`)
	keys, ok := feedbackIssueCurrentCLIProbeStateWithFallback(statePath, logPath, time.Hour, "current-head")
	if !ok || !keys[feedbackIssueAllCLIProbesHealthyKey] || !keys["yield-next-json"] {
		t.Fatalf("stale compact CLI probe state should fall back to fresh log state: ok=%v keys=%+v", ok, keys)
	}
}

func TestFeedbackIssueCurrentCLIProbeStateKeepsPartialFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "overseer.out")
	writeTestFile(t, path, `
[overseer] session-start unix=1 iso=2026-07-18T14:00:00Z pid=222 head=current-head
[overseer] cli flag probes: 31/32 PASS
`)
	keys, ok := feedbackIssueCurrentCLIProbeState(path, time.Hour, "current-head")
	if ok || keys[feedbackIssueAllCLIProbesHealthyKey] {
		t.Fatalf("partial CLI probe pass should stay active: ok=%v keys=%+v", ok, keys)
	}
}

func TestFeedbackIssueResolverSuppressesGenericCapabilityCritOnlyWhenGatesHealthy(t *testing.T) {
	healthy := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		capabilityOK: true,
		healthyCapabilityKeys: map[string]bool{
			feedbackIssueAllCapabilitiesHealthyKey: true,
		},
	})
	unhealthy := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		capabilityOK: true,
		healthyCapabilityKeys: map[string]bool{
			"verify-vm": true,
		},
	})
	cases := []learning.FeedbackRecord{
		{Oracle: "capability", Target: "capability CRIT", OracleResult: "FAIL: CRIT:runner hunt-orchestrator.mjs DEAD"},
		{Oracle: "capability", Target: "capability HEALTH CRIT | cyc 1 | cov 5213 | focus target-flag-conversion,type-confusion"},
		{Oracle: "capability", Target: "capability If this section contains HEALTH WARN/CRIT, repair the structural cause or route it into a concrete yield/feedback queue"},
		{Oracle: "capability", Target: "capability", OracleResult: "FAIL: HEALTH CRIT | cyc 1 | cov 5213"},
	}
	for _, record := range cases {
		if !healthy(record) {
			t.Fatalf("healthy current gates should suppress stale generic capability issue: %+v", record)
		}
		if unhealthy(record) {
			t.Fatalf("unhealthy current gates must keep generic capability issue active: %+v", record)
		}
	}
	if healthy(learning.FeedbackRecord{Oracle: "capability", Target: "capability custom lane", FailureClass: "method-blocker"}) {
		t.Fatal("unmapped method-blocker capability issue must not be suppressed by generic loop-health resolver")
	}
}

func TestFeedbackIssueResolverSuppressesGenericCapabilityCritWhenSelfAuditHealthy(t *testing.T) {
	resolved := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		doctorOK:      true,
		doctorLabels:  map[string]bool{},
		selfAuditOK:   true,
		selfAuditKeys: map[string]bool{},
	})
	record := learning.FeedbackRecord{
		Oracle:       "capability",
		Lead:         "appleworm-issue:capability-capability_crit",
		Target:       "capability CRIT",
		OracleResult: "FAIL: CRIT:overseer overseer DEAD",
		FailureClass: "loop-health",
	}
	if !resolved(record) {
		t.Fatalf("clean cached doctor/self-audit state should suppress stale generic capability CRIT: %+v", record)
	}

	stillActive := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		doctorOK: true,
		doctorLabels: map[string]bool{
			normalizedFeedbackIssueText("live overseer singleton"): true,
		},
		selfAuditOK:   true,
		selfAuditKeys: map[string]bool{},
	})
	if stillActive(record) {
		t.Fatal("doctor cache with active labels must not suppress generic capability CRIT")
	}
}

func TestFeedbackIssueResolverSuppressesRepairedObsoleteSkillCommandOnly(t *testing.T) {
	clean := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		selfAuditOK:   true,
		selfAuditKeys: map[string]bool{},
	})
	obsolete := learning.FeedbackRecord{
		Oracle: "skills/privileged-sink-gap/SKILL.md",
		Target: "obsolete-command",
		Lead:   "appleworm-issue:skills_privileged-sink-gap_skill_md-obsolete-command",
	}
	if !clean(obsolete) {
		t.Fatal("clean skill-command self-audit must suppress the repaired obsolete-command issue")
	}

	broken := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		selfAuditOK: true,
		selfAuditKeys: map[string]bool{
			normalizedFeedbackIssueText("skill-command-contract"): true,
		},
	})
	if broken(obsolete) {
		t.Fatal("active skill-command-contract failure must keep obsolete-command issue visible")
	}

	unrelated := learning.FeedbackRecord{
		Oracle: "skills/privileged-sink-gap/SKILL.md",
		Target: "missing-evidence-anchor",
	}
	if clean(unrelated) {
		t.Fatal("clean command contract must not suppress unrelated skill issues")
	}
}

func TestFeedbackIssueCurrentPipelineStateUsesFreshSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pipeline_latest.json")
	now := time.Now().UTC().Format(time.RFC3339Nano)
	writeTestFile(t, path, `{
  "generated_at": "`+now+`",
  "head": "head-a",
  "metrics": {
    "alerts": ["recent moved-item review invalid-command-repair-needed: lead-a failed before target"],
    "capability_gates": {
      "rows": [
        {"key":"verify-vm-tart","label":"verify-vm","configured":"macos-sipon","present":true,"latest_state":"healthy"},
        {"key":"ipsw-cache","label":"ipsw","configured":"cache","present":true,"latest_state":"stalled"}
      ]
    }
  }
}`)
	alerts, caps, ok := feedbackIssueCurrentPipelineState(path, time.Hour, "head-a")
	if !ok {
		t.Fatal("fresh matching snapshot rejected")
	}
	fp := feedbackIssuePipelineAlertFingerprint("recent moved-item review invalid-command-repair-needed: lead-a failed before target")
	if !alerts[fp] {
		t.Fatalf("alert fingerprint missing: %+v fp=%q", alerts, fp)
	}
	other := feedbackIssuePipelineAlertFingerprint("recent moved-item review invalid-command-repair-needed: lead-b failed before target")
	if alerts[other] {
		t.Fatalf("recent moved-item fingerprint should stay scoped to affected lead: %+v fp=%q", alerts, other)
	}
	if !caps["verify-vm"] {
		t.Fatalf("healthy verify-vm capability not detected: %+v", caps)
	}
	if caps["variant-diff"] {
		t.Fatalf("stalled capability reported healthy: %+v", caps)
	}
	if caps[feedbackIssueAllCapabilitiesHealthyKey] {
		t.Fatalf("mixed healthy/stalled gates reported all healthy: %+v", caps)
	}

	if _, _, ok := feedbackIssueCurrentPipelineState(path, time.Hour, "other-head"); ok {
		t.Fatal("snapshot with stale head accepted")
	}
}

func TestFeedbackIssueRecentMovedFingerprintIncludesLead(t *testing.T) {
	first := feedbackIssuePipelineAlertFingerprint("recent moved-item review terminal-move-without-artifact: research-intel-webkit-gpu-process-ipc-sandbox-hop lead-outcome outcome=wall lacks durable artifact")
	second := feedbackIssuePipelineAlertFingerprint("recent moved-item review terminal-move-without-artifact: research-intel-task-port-entitlement-overgrant-process-memory lead-outcome outcome=wall lacks durable artifact")
	if first == second {
		t.Fatalf("recent moved-item fingerprints should include affected lead: %q", first)
	}
	if !strings.Contains(first, "terminal-move-without-artifact") || !strings.Contains(first, "research-intel-webkit-gpu-process-ipc-sandbox-hop") {
		t.Fatalf("fingerprint lost symptom or lead: %q", first)
	}
}

func TestFeedbackIssueCoverageFlatFingerprintMatchesPipelineJS(t *testing.T) {
	got := feedbackIssuePipelineAlertFingerprint("exploration coverage-flat: self-audit recovery queued priority=78; coverage cells flat 4662 6 ticks")
	if got != "exploration:coverage-flat" {
		t.Fatalf("coverage-flat fingerprint=%q", got)
	}
}

func TestFeedbackIssueSelfAuditPipelineFingerprintResolvesWhenGone(t *testing.T) {
	fp := feedbackIssuePipelineAlertFingerprint("self-audit WARN [appleworm-mem]: doctor WARN: [WARN] runtime source dirty - 2 dirty/untracked row(s)")
	if fp != "self-audit:appleworm-mem" {
		t.Fatalf("self-audit pipeline fingerprint=%q", fp)
	}
	record := learning.FeedbackRecord{
		Oracle:        "pipeline",
		ResolutionKey: "pipeline:self-audit:appleworm-mem",
		Input:         "fingerprint=self-audit:appleworm-mem",
	}
	inactive := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		pipelineOK:                false,
		pipelineAlertFingerprints: map[string]bool{},
		selfAuditOK:               true,
		selfAuditKeys:             map[string]bool{},
	})
	if !inactive(record) {
		t.Fatal("old self-audit pipeline row should resolve from current self-audit state even when the pipeline snapshot is stale")
	}
	active := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		pipelineOK: false,
		pipelineAlertFingerprints: map[string]bool{
			fp: true,
		},
		selfAuditOK:   true,
		selfAuditKeys: map[string]bool{"appleworm-mem": true},
	})
	if active(record) {
		t.Fatal("current self-audit pipeline row must remain active while current self-audit still has that key")
	}
}

func TestFeedbackIssueNumericPipelineFingerprintKeepsActiveIssue(t *testing.T) {
	actionableAlert := feedbackIssuePipelineAlertFingerprint("variant actionable unmapped not queued 522")
	if actionableAlert != "variant:actionable-unmapped-not-queued" {
		t.Fatalf("actionable unmapped alert fingerprint=%q", actionableAlert)
	}
	variantAlert := feedbackIssuePipelineAlertFingerprint("variant unmapped backlog 522")
	if variantAlert != "variant unmapped backlog n" {
		t.Fatalf("variant alert fingerprint=%q", variantAlert)
	}
	resolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		pipelineOK: true,
		pipelineAlertFingerprints: map[string]bool{
			variantAlert: true,
			// Legacy snapshots and records may still carry uppercase placeholders.
			"hardware-gated escalations N; synthesis queued N covering N/N": true,
		},
	})
	cases := []learning.FeedbackRecord{
		{
			Oracle:        "pipeline",
			ResolutionKey: "pipeline:variant unmapped backlog N",
		},
		{
			Oracle:        "pipeline",
			ResolutionKey: "pipeline:variant unmapped backlog 522",
		},
		{
			Oracle: "pipeline",
			Input:  "fingerprint=variant unmapped backlog 522",
		},
		{
			Oracle: "pipeline",
			Input:  "fingerprint=hardware-gated escalations n; synthesis queued n covering n/n",
		},
	}
	for _, record := range cases {
		if resolver(record) {
			t.Fatalf("current numeric pipeline issue must remain active: %+v", record)
		}
	}

	targetA := `queue starvation: variant-diff target="apple-cve-cve-2026-64723-macos-26-6-kernel" at top of yield queue; no service in 8 observed cycles`
	targetResolver := feedbackIssueResolverFromState(feedbackIssueCurrentState{
		pipelineOK: true,
		pipelineAlertFingerprints: map[string]bool{
			feedbackIssuePipelineAlertFingerprint(targetA): true,
		},
	})
	if targetResolver(learning.FeedbackRecord{
		Oracle:        "pipeline",
		ResolutionKey: "pipeline:queue-starvation:variant-diff:target:apple-cve-cve-2026-64723-macos-26-6-kernel",
	}) {
		t.Fatal("current CVE target-scoped queue-starvation issue must remain active")
	}
	if !targetResolver(learning.FeedbackRecord{
		Oracle:        "pipeline",
		ResolutionKey: "pipeline:queue-starvation:variant-diff:target:apple-cve-cve-2026-64700-macos-26-6-kernel",
	}) {
		t.Fatal("different CVE target-scoped queue-starvation issue should resolve")
	}
}

func TestFeedbackIssueQueueStarvationFingerprintMatchesPipelineJS(t *testing.T) {
	cases := map[string]string{
		`queue starvation: capability-opportunity target="capability-opportunity:artifact-to-impact-upgrade" queued #2 behind combined-vicinity; no service in 8 observed cycles`: "queue-starvation:capability-opportunity:target:capability-opportunity:artifact-to-impact-upgrade",
		`queue starvation: variant-diff target="apple-cve-cve-2026-64731-macos-26-6-printing" at top of yield queue; no service in 8 observed cycles`:                             "queue-starvation:variant-diff:target:apple-cve-cve-2026-64731-macos-26-6-printing",
		`queue starvation: combined-vicinity available 4 across 20 related leads; no service in 16 observed cycles`:                                                               "queue-starvation:combined-vicinity:available",
		`queue starvation: hardware-synthesis queued #7 behind combined-vicinity/high-reward-lead/chain-upgrade; last service 7 cycles ago`:                                       "queue-starvation:hardware-synthesis:behind:combined-vicinity/high-reward-lead/chain-upgrade",
		`queue starvation: package-blocker at top of yield queue; no service in 7 observed cycles`:                                                                                "queue-starvation:package-blocker:top",
	}
	for alert, want := range cases {
		if got := feedbackIssuePipelineAlertFingerprint(alert); got != want {
			t.Fatalf("fingerprint(%q)=%q want %q", alert, got, want)
		}
	}
}

func TestFeedbackIssueCurrentDoctorLabelsUseSelfAuditSummary(t *testing.T) {
	dir := t.TempDir()
	writeSelfAuditSummaryForTest(t, filepath.Join(dir, "data", "self_audit_summary.json"), "HEALTH OK | cyc 15 | cov 5339 | focus prefer-memory\n")
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })

	labels, ok := feedbackIssueCurrentDoctorLabels()
	if !ok {
		t.Fatal("fresh HEALTH OK self-audit summary rejected")
	}
	if len(labels) != 0 {
		t.Fatalf("healthy self-audit summary produced doctor labels: %+v", labels)
	}
}

func TestFeedbackIssueCurrentDoctorLabelsFallbackToLiveDoctor(t *testing.T) {
	dir := t.TempDir()
	summary := filepath.Join(dir, "data", "self_audit_summary.json")
	writeSelfAuditSummaryForTest(t, summary, "CRIT:appleworm-mem doctor FAIL: [FAIL] skill metadata — missing frontmatter\n")
	stale := time.Now().Add(-45 * time.Minute)
	if err := os.Chtimes(summary, stale, stale); err != nil {
		t.Fatal(err)
	}
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })
	origRunLiveDoctor := feedbackIssueRunLiveDoctor
	feedbackIssueRunLiveDoctor = func(time.Duration) ([]byte, error) {
		return []byte("[WARN] crash corpus suspicious signatures — 3 suspicious crash signature(s)\n[PASS] skill metadata — 0 issue(s)\n"), nil
	}
	t.Cleanup(func() { feedbackIssueRunLiveDoctor = origRunLiveDoctor })

	labels, ok := feedbackIssueCurrentDoctorLabels()
	if !ok {
		t.Fatal("live doctor fallback rejected")
	}
	if labels[normalizedFeedbackIssueText("skill metadata")] {
		t.Fatalf("stale self-audit doctor label survived live fallback: %+v", labels)
	}
	if !labels[normalizedFeedbackIssueText("crash corpus suspicious signatures")] {
		t.Fatalf("current live doctor WARN missing from fallback labels: %+v", labels)
	}
}

func TestFeedbackIssueCurrentDoctorLabelsBoundsLiveDoctorProbe(t *testing.T) {
	dir := t.TempDir()
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	origRunLiveDoctor := feedbackIssueRunLiveDoctor
	var gotTimeout time.Duration
	feedbackIssueRunLiveDoctor = func(timeout time.Duration) ([]byte, error) {
		gotTimeout = timeout
		return nil, context.DeadlineExceeded
	}
	t.Cleanup(func() { feedbackIssueRunLiveDoctor = origRunLiveDoctor })

	if _, ok := feedbackIssueCurrentDoctorLabels(); ok {
		t.Fatal("timed-out live doctor probe must not claim current state")
	}
	if gotTimeout > 10*time.Second {
		t.Fatalf("live doctor timeout = %s, want <= 10s independent of snapshot freshness", gotTimeout)
	}
}

func TestFeedbackIssueCurrentDoctorLabelsLiveChecksMirroredRuntimeSourceDirty(t *testing.T) {
	dir := t.TempDir()
	writeSelfAuditSummaryForTest(t, filepath.Join(dir, "data", "self_audit_summary.json"), "WARN:appleworm-mem doctor WARN: [WARN] runtime source dirty — 1 dirty file\n")
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })
	origRunLiveDoctor := feedbackIssueRunLiveDoctor
	called := false
	feedbackIssueRunLiveDoctor = func(time.Duration) ([]byte, error) {
		called = true
		return []byte("[PASS] runtime source dirty — clean\ndoctor: healthy\n"), nil
	}
	t.Cleanup(func() { feedbackIssueRunLiveDoctor = origRunLiveDoctor })

	labels, ok := feedbackIssueCurrentDoctorLabels()
	if !ok {
		t.Fatal("live doctor refresh rejected")
	}
	if !called {
		t.Fatal("runtime source dirty mirror did not force live doctor refresh")
	}
	if labels[normalizedFeedbackIssueText("runtime source dirty")] {
		t.Fatalf("stale runtime source dirty label survived clean live doctor: %+v", labels)
	}
}

func TestFeedbackIssueCurrentDoctorLabelsLiveChecksMirroredStaleEscalation(t *testing.T) {
	dir := t.TempDir()
	writeSelfAuditSummaryForTest(t, filepath.Join(dir, "data", "self_audit_summary.json"), "WARN:appleworm-mem doctor WARN: [WARN] stale escalation quarantine — 20 open row(s) lack active finding\n")
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })
	origRunLiveDoctor := feedbackIssueRunLiveDoctor
	called := false
	feedbackIssueRunLiveDoctor = func(time.Duration) ([]byte, error) {
		called = true
		return []byte("[PASS] stale escalation quarantine — 0 open row(s) lack active finding\ndoctor: healthy\n"), nil
	}
	t.Cleanup(func() { feedbackIssueRunLiveDoctor = origRunLiveDoctor })

	labels, ok := feedbackIssueCurrentDoctorLabels()
	if !ok {
		t.Fatal("live doctor refresh rejected")
	}
	if !called {
		t.Fatal("stale escalation quarantine mirror did not force live doctor refresh")
	}
	if labels[normalizedFeedbackIssueText("stale escalation quarantine")] {
		t.Fatalf("stale escalation quarantine label survived clean live doctor: %+v", labels)
	}
}

func TestFeedbackIssueCurrentDoctorLabelsHealthyMirrorSkipsLiveDoctor(t *testing.T) {
	dir := t.TempDir()
	writeSelfAuditSummaryForTest(t, filepath.Join(dir, "data", "self_audit_summary.json"), "HEALTH OK | cyc 15 | cov 5339 | focus prefer-memory\n")
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })
	origRunLiveDoctor := feedbackIssueRunLiveDoctor
	called := false
	feedbackIssueRunLiveDoctor = func(time.Duration) ([]byte, error) {
		called = true
		return []byte("[WARN] crash corpus suspicious signatures — 3 suspicious crash signature(s)\n"), nil
	}
	t.Cleanup(func() { feedbackIssueRunLiveDoctor = origRunLiveDoctor })

	labels, ok := feedbackIssueCurrentDoctorLabels()
	if !ok {
		t.Fatal("fresh healthy self-audit summary rejected")
	}
	if called {
		t.Fatal("healthy mirror spawned a live doctor subprocess; mirror fast path lost")
	}
	if len(labels) != 0 {
		t.Fatalf("healthy mirror produced doctor labels: %+v", labels)
	}
}

func TestFeedbackIssueDoctorLabelsParseSelfAuditDoctorMirror(t *testing.T) {
	labels, ok := feedbackIssueDoctorLabelsFromSelfAuditSummary("WARN:appleworm-mem doctor WARN: [WARN] runtime source dirty — 1 dirty/untracked row(s): M runner/overseer.mjs\n")
	if !ok {
		t.Fatal("self-audit doctor mirror rejected")
	}
	label := normalizedFeedbackIssueText("runtime source dirty")
	if !labels[label] {
		t.Fatalf("doctor mirror label missing: %+v want %q", labels, label)
	}
}

func TestFeedbackIssueDoctorLabelsTreatNonDoctorWarnAsDoctorClean(t *testing.T) {
	labels, ok := feedbackIssueDoctorLabelsFromSelfAuditSummary(
		"HEALTH WARN | cyc 4 | cov 1152\n" +
			"WARN:exploration coverage cells flat at 1152 for 6 ticks\n")
	if !ok {
		t.Fatal("fresh non-doctor HEALTH WARN should still prove doctor labels are known")
	}
	if len(labels) != 0 {
		t.Fatalf("non-doctor self-audit WARN produced doctor labels: %+v", labels)
	}
}

func TestFeedbackIssueCurrentPipelineStateFallbackDefaultUsesCachedSnapshot(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	writeTestFile(t, filepath.Join(root, "runner", "pipeline-metrics.mjs"), "// fake collector present\n")
	path := filepath.Join(root, "data", "learning", "pipeline_latest.json")
	writeTestFile(t, path, `{"generated_at":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","head":"current-head","metrics":{"alerts":["queue starvation: high-reward-lead available"],"capability_gates":{"rows":[]}}}`)

	binDir := filepath.Join(dir, "bin")
	node := filepath.Join(binDir, "node")
	marker := filepath.Join(dir, "node-called")
	liveGenerated := time.Now().UTC().Format(time.RFC3339Nano)
	writeTestFile(t, node, `#!/bin/sh
: > `+marker+`
cat <<'JSON'
{"generated_at":"`+liveGenerated+`","head":"current-head","metrics":{"alerts":[],"capability_gates":{"rows":[]}}}
JSON
`)
	if err := os.Chmod(node, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(feedbackIssueLivePipelineEnv, "")

	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })

	alerts, _, ok := feedbackIssueCurrentPipelineStateWithFallback(path, time.Hour, "current-head")
	if !ok {
		t.Fatal("fresh cached pipeline state rejected")
	}
	fp := feedbackIssuePipelineAlertFingerprint("queue starvation: high-reward-lead available")
	if !alerts[fp] {
		t.Fatalf("default feedback issue resolver should use cached alert without live refresh: %+v fp=%q", alerts, fp)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("default feedback issue resolver spawned live pipeline refresh; stat err=%v", err)
	}
}

func TestFeedbackIssueCurrentPipelineStateFallbackDefaultSkipsLiveMetricsWhenCacheUnavailable(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	writeTestFile(t, filepath.Join(root, "runner", "pipeline-metrics.mjs"), "// fake collector present\n")
	path := filepath.Join(root, "data", "learning", "pipeline_latest.json")
	writeTestFile(t, path, `{"generated_at":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","head":"old-head","metrics":{"alerts":["queue starvation: high-reward-lead available"],"capability_gates":{"rows":[]}}}`)

	binDir := filepath.Join(dir, "bin")
	node := filepath.Join(binDir, "node")
	writeTestFile(t, node, `#!/bin/sh
cat <<'JSON'
{"generated_at":"2026-07-18T11:30:00Z","head":"current-head","metrics":{"alerts":["exploration coverage-flat: self-audit recovery queued priority=78; coverage cells flat 4662 7 ticks"],"capability_gates":{"rows":[{"key":"verify-vm-tart","label":"verify-vm","configured":"macos-sipon","present":true,"latest_state":"healthy"}]}}}
JSON
`)
	if err := os.Chmod(node, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(feedbackIssueLivePipelineEnv, "")

	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })

	alerts, caps, ok := feedbackIssueCurrentPipelineStateWithFallback(path, 0, "current-head")
	if ok {
		t.Fatalf("default fallback should not run live pipeline metrics for stale cache: alerts=%+v caps=%+v", alerts, caps)
	}
}

func TestFeedbackIssueCurrentPipelineStateFallbackUsesLiveMetrics(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	writeTestFile(t, filepath.Join(root, "runner", "pipeline-metrics.mjs"), "// fake collector present\n")
	path := filepath.Join(root, "data", "learning", "pipeline_latest.json")
	writeTestFile(t, path, `{"generated_at":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","head":"old-head","metrics":{"alerts":["queue starvation: high-reward-lead available"],"capability_gates":{"rows":[]}}}`)

	binDir := filepath.Join(dir, "bin")
	node := filepath.Join(binDir, "node")
	writeTestFile(t, node, `#!/bin/sh
cat <<'JSON'
{"generated_at":"2026-07-18T11:30:00Z","head":"current-head","metrics":{"alerts":[],"capability_gates":{"rows":[{"key":"verify-vm-tart","label":"verify-vm","configured":"macos-sipon","present":true,"latest_state":"healthy"}]}}}
JSON
`)
	if err := os.Chmod(node, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	t.Setenv(feedbackIssueLivePipelineEnv, "1")

	alerts, caps, ok := feedbackIssueCurrentPipelineStateWithFallback(path, 0, "current-head")
	if !ok {
		t.Fatal("live fallback did not provide pipeline state")
	}
	if len(alerts) != 0 {
		t.Fatalf("fallback kept stale snapshot alerts: %+v", alerts)
	}
	if !caps["verify-vm"] {
		t.Fatalf("fallback did not mark live healthy verify-vm capability: %+v", caps)
	}
	if !caps[feedbackIssueAllCapabilitiesHealthyKey] {
		t.Fatalf("fallback did not mark all capability gates healthy: %+v", caps)
	}
}

func TestFeedbackIssueCurrentPipelineStateRefreshesAlertingSnapshot(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	writeTestFile(t, filepath.Join(root, "runner", "pipeline-metrics.mjs"), "// fake collector present\n")
	path := filepath.Join(root, "data", "learning", "pipeline_latest.json")
	writeTestFile(t, path, `{"generated_at":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","head":"current-head","metrics":{"alerts":["exploration coverage-flat: self-audit recovery queued priority=78; coverage cells flat 5246 7 ticks"],"capability_gates":{"rows":[{"key":"verify-vm-tart","label":"verify-vm","configured":"macos-sipon","present":true,"latest_state":"stalled"}]}}}`)

	binDir := filepath.Join(dir, "bin")
	node := filepath.Join(binDir, "node")
	liveGenerated := time.Now().UTC().Format(time.RFC3339Nano)
	writeTestFile(t, node, `#!/bin/sh
cat <<'JSON'
{"generated_at":"`+liveGenerated+`","head":"current-head","metrics":{"alerts":["recent moved-item review terminal-move-without-artifact: lead-a outcome-ledger lead-a outcome=hold lacks durable artifact"],"capability_gates":{"rows":[{"key":"verify-vm-tart","label":"verify-vm","configured":"macos-sipon","present":true,"latest_state":"healthy"}]}}}
JSON
`)
	if err := os.Chmod(node, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	t.Setenv(feedbackIssueLivePipelineEnv, "1")

	alerts, caps, ok := feedbackIssueCurrentPipelineStateWithFallback(path, time.Hour, "current-head")
	if !ok {
		t.Fatal("live refresh did not provide pipeline state")
	}
	if alerts["exploration:coverage-flat"] {
		t.Fatalf("alerting snapshot cache kept stale coverage-flat fingerprint: %+v", alerts)
	}
	moved := feedbackIssuePipelineAlertFingerprint("recent moved-item review terminal-move-without-artifact: lead-a outcome-ledger lead-a outcome=hold lacks durable artifact")
	if !alerts[moved] {
		t.Fatalf("live moved-item alert missing after refresh: %+v fp=%q", alerts, moved)
	}
	if !caps["verify-vm"] || !caps[feedbackIssueAllCapabilitiesHealthyKey] {
		t.Fatalf("live capability gates not used after refresh: %+v", caps)
	}
}

func withLeaseBudgetFixture(t *testing.T) {
	t.Helper()
	learnDir := filepath.Join(t.TempDir(), "learning")
	if err := os.MkdirAll(learnDir, 0o755); err != nil {
		t.Fatal(err)
	}
	reachable := "boundary\tprocess\tparser\tformat\tclass\tmethod\ttrigger\tnote\n" +
		"QuickLook web archive\tqlmanage\tWebKit WebArchive\twebarchive\ttype-confusion\tstructure-preserving-fuzz\ttimeout 120 qlmanage -t <sample.webarchive>\tsame-wall inference test\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(learnDir), "reachable_parsers.tsv"), []byte(reachable), 0o644); err != nil {
		t.Fatal(err)
	}
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	for i := 0; i < 2; i++ {
		learning.RecordOutcome(learning.AttemptResult{
			Surface:  "WebKit WebArchive",
			Strategy: "classswap",
			Outcome:  "rejected",
			Note:     "FAR=0x10 NULL-near read, same parser wall",
			Class:    "type-confusion",
			Method:   "structure-preserving-fuzz",
			Location: "WebKit WebArchive",
		})
	}
}

func TestCmdIgnoredAuditRecordResolvesSuspiciousRow(t *testing.T) {
	learnDir := t.TempDir()
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	evidence := filepath.Join(learnDir, "evidence", "leak.log")
	if err := os.MkdirAll(filepath.Dir(evidence), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evidence, []byte("distinct victim side-effect\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	row, err := json.Marshal(learning.IgnoredSubmission{
		Unix:     1784450000,
		Surface:  "real-leak",
		Strategy: "runtime-proof",
		Outcome:  "leaked",
		Reason:   "no runtime artifact: leak side-effect evidence missing, empty, or path-like evidence file unreadable",
		Evidence: evidence,
		Lead:     "ignored-real-leak",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(learning.IgnoredSubmissionsFile(), append(row, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	beforeOut := captureStdout(t, func() { cmdIgnoredAudit([]string{"-json"}) })
	var before learning.IgnoredSubmissionAuditSummary
	if err := json.Unmarshal([]byte(beforeOut), &before); err != nil {
		t.Fatal(err)
	}
	if before.Suspicious != 1 || len(before.Rows) != 1 {
		t.Fatalf("before record suspicious=%d rows=%d", before.Suspicious, len(before.Rows))
	}

	recordOut := captureStdout(t, func() {
		cmdIgnoredAudit([]string{
			"record",
			"-unix", "1784450000",
			"-lead", "ignored-real-leak",
			"-disposition", "duplicate-sent",
			"-note", "canonical package already sent; evidence preserved in sent bundle",
		})
	})
	if strings.TrimSpace(recordOut) != "recorded" {
		t.Fatalf("record output = %q, want recorded", recordOut)
	}

	afterOut := captureStdout(t, func() { cmdIgnoredAudit([]string{"-json"}) })
	var after learning.IgnoredSubmissionAuditSummary
	if err := json.Unmarshal([]byte(afterOut), &after); err != nil {
		t.Fatal(err)
	}
	if after.Suspicious != 0 || after.Resolved != 1 {
		t.Fatalf("after record suspicious/resolved=%d/%d rows=%+v", after.Suspicious, after.Resolved, after.Rows)
	}
}

func TestCmdIgnoredAuditReconcileDryRunMatchesSubmittedPackageID(t *testing.T) {
	learnDir := t.TempDir()
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })

	ledger := learning.StandingProtectionLedger{
		Version: 1,
		Kind:    "submitted-surfaces",
		Entries: []learning.StandingProtectionEntry{{
			Token:     "appleraid lvg volume array sipon uid501",
			PackageID: "1788888087-AppleRAID-lvg-volume-array-sipon-uid501",
			Reason:    "auto-recorded PACKAGE_STATUS.status=sent for exact package identity",
		}},
	}
	raw, err := json.Marshal(ledger)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(learnDir), "submitted_surfaces.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	evidence := filepath.Join(learnDir, "evidence", "appleraid.panic")
	if err := os.MkdirAll(filepath.Dir(evidence), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evidence, []byte("panic in com.apple.driver.AppleRAID\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	row, err := json.Marshal(learning.IgnoredSubmission{
		Unix:     1788897962,
		Surface:  "AppleRAID",
		Outcome:  "crashed",
		Reason:   "no runtime artifact: crash lacks persisted distinct-victim crash artifact",
		Evidence: evidence,
		Lead:     "1788888087-appleraid-lvg-volume-array-sipon-uid501",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(learning.IgnoredSubmissionsFile(), append(row, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		cmdIgnoredAudit([]string{"reconcile", "-n", "20", "-dry-run"})
	})
	if !strings.Contains(out, `would resolve 1788897962 "1788888087-appleraid-lvg-volume-array-sipon-uid501"`) ||
		!strings.Contains(out, "submitted_surface match") {
		t.Fatalf("dry-run did not report package-id submitted-surface resolution: %q", out)
	}
}

func TestCmdIgnoredAuditSteerIncludesResolvedRows(t *testing.T) {
	learnDir := t.TempDir()
	learning.SetDataRoot(learnDir)
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	evidence := filepath.Join(learnDir, "evidence", "candidate.log")
	if err := os.MkdirAll(filepath.Dir(evidence), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evidence, []byte("package sidecar\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	row, err := json.Marshal(learning.IgnoredSubmission{
		Unix:     1784450000,
		Surface:  "crashwatch:usdcat",
		Strategy: "out-of-process",
		Outcome:  "crashed",
		Reason:   "no runtime artifact: crash lacks a persisted distinct-victim .ips",
		Evidence: evidence,
		Lead:     "crashwatch-usdcat",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(learning.IgnoredSubmissionsFile(), append(row, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := learning.RecordIgnoredSubmissionAuditResolution(learning.IgnoredSubmissionAuditResolution{
		Unix:        1784450000,
		Lead:        "crashwatch-usdcat",
		Surface:     "crashwatch:usdcat",
		Strategy:    "out-of-process",
		Evidence:    evidence,
		Disposition: "invalid-gate0",
		Note:        "deterministic IPS/package replay found no distinct victim boundary",
	}); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() { cmdIgnoredAudit([]string{"-n", "20", "-steer"}) })
	var packet auditSteerPacket
	if err := json.Unmarshal([]byte(out), &packet); err != nil {
		t.Fatal(err)
	}
	if packet.Kind != "llm-steered-deterministic-ignored-audit" || len(packet.Rows) != 1 {
		t.Fatalf("packet=%+v, want one ignored steering row", packet)
	}
	got := packet.Rows[0]
	if got.Lead != "crashwatch-usdcat" || got.Disposition != "invalid-gate0" || got.Priority < 80 {
		t.Fatalf("steer row=%+v, want high-priority resolved invalid-Gate0 row", got)
	}
	if !strings.Contains(strings.Join(packet.RequiredChecks, "\n"), "Gate-0") || !strings.Contains(packet.Trust, "advisory-only") {
		t.Fatalf("packet missing deterministic advisory contract: %+v", packet)
	}
}

func TestCmdCrashAuditSteerIncludesResolvedPACRows(t *testing.T) {
	dir := t.TempDir()
	learning.SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { learning.SetDataRoot("data/learning") })
	root := filepath.Join(dir, "crashes")
	crashPath := filepath.Join(root, "usdcat.ips")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crashPath, []byte(`"procName":"usdcat" "procPath":"\/usr\/bin\/usdcat" "signal":"SIGKILL" "type":"EXC_BAD_ACCESS" "symbol":"pxrInternal__aapl__pxrReserved__::Tf_DiagnosticHelper::IssueWarning(char const*, ...) const" "faultingThread":0 "vmRegionInfo":"__TEXT"`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := learning.RecordCrashCorpusAuditResolution(learning.CrashCorpusAuditResolution{
		Path:        crashPath,
		Proc:        "usdcat",
		FaultingFn:  "Tf_DiagnosticHelper::IssueWarning",
		Verdict:     "pac-control-flow-crash",
		Disposition: "duplicate-suppressed",
		Note:        "fixed stripped PAC target; no controlled write",
	}); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() { cmdCrashAudit([]string{"-roots", root, "-n", "20", "-steer"}) })
	var packet auditSteerPacket
	if err := json.Unmarshal([]byte(out), &packet); err != nil {
		t.Fatal(err)
	}
	if packet.Kind != "llm-steered-deterministic-crash-audit" || len(packet.Rows) != 1 {
		t.Fatalf("packet=%+v, want one crash steering row", packet)
	}
	got := packet.Rows[0]
	if got.Path != crashPath || got.Verdict != "pac-control-flow-crash" || got.Priority < 90 {
		t.Fatalf("steer row=%+v, want high-priority PAC row", got)
	}
	joined := strings.Join(append(packet.RequiredChecks, packet.RejectIf...), "\n")
	if !strings.Contains(joined, "triage -ips") || !strings.Contains(joined, "PAC promoted") {
		t.Fatalf("packet missing deterministic PAC checks: %+v", packet)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func captureStdoutStderr(t *testing.T, fn func()) (string, string) {
	t.Helper()
	oldStdout := os.Stdout
	oldStderr := os.Stderr
	dir := t.TempDir()
	stdoutFile, err := os.Create(filepath.Join(dir, "stdout.txt"))
	if err != nil {
		t.Fatal(err)
	}
	stderrFile, err := os.Create(filepath.Join(dir, "stderr.txt"))
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = stdoutFile
	os.Stderr = stderrFile
	defer func() {
		os.Stdout = oldStdout
		os.Stderr = oldStderr
	}()
	fn()
	if err := stdoutFile.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stderrFile.Close(); err != nil {
		t.Fatal(err)
	}
	stdout, err := os.ReadFile(stdoutFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := os.ReadFile(stderrFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(stdout), string(stderr)
}

func TestVerifyGateManagedQuickLookBlockerEmitsDerivedRedirect(t *testing.T) {
	// RED case: the recurring pre-target blocker (3 leads in one window) refused the
	// victim launch without handing back an executable lane, so each hunter re-derived
	// the recovery and typed the identical deterministic refusal differently.
	cmd, _, _ := normalizeVerifyGateCommand([]string{"/opt/homebrew/bin/timeout", "120", "/usr/bin/qlmanage", "-t", "-s", "256", "-o", "/tmp/out", "/tmp/input.icns"})
	msg, blocked := verifyGateManagedQuickLookBlocker(cmd)
	if !blocked {
		t.Fatalf("qlmanage thumbnail victim launch was not blocked: %#v", cmd)
	}
	for _, want := range []string{
		"APPLEWORM_QUICKLOOK_MANAGED_HOST_BLOCKED",
		"APPLEWORM_QUICKLOOK_MANAGED_HOST_CLASSIFICATION: record this as failure_class=invalid-command next_action=modify",
		`APPLEWORM_QUICKLOOK_MANAGED_HOST_REPLACEMENT: appleworm-mem verify-vm -sip-on -poc /tmp/input.icns -run "qlmanage -t -s 256 -o /tmp/out {{POC}}"`,
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("block message missing %q:\n%s", want, msg)
		}
	}

	// Same redirect must survive the bounded-command and shell wrappers hunters use.
	msg, blocked = verifyGateManagedQuickLookBlocker([]string{"scripts/bounded-command.sh", "--deadline", "120", "--", "/usr/bin/qlmanage", "-p", "/tmp/input.gltf"})
	if !blocked || !strings.Contains(msg, `APPLEWORM_QUICKLOOK_MANAGED_HOST_REPLACEMENT: appleworm-mem verify-vm -sip-on -poc /tmp/input.gltf -run "qlmanage -p {{POC}}"`) {
		t.Fatalf("bounded-command redirect blocked=%v msg=%q", blocked, msg)
	}
	msg, blocked = verifyGateManagedQuickLookBlocker([]string{"/bin/zsh", "-c", "/opt/homebrew/bin/timeout 120 /usr/bin/qlmanage -t -o /tmp/out /tmp/input.ics"})
	if !blocked || !strings.Contains(msg, `APPLEWORM_QUICKLOOK_MANAGED_HOST_REPLACEMENT: appleworm-mem verify-vm -sip-on -poc /tmp/input.ics -run "qlmanage -t -o /tmp/out {{POC}}"`) {
		t.Fatalf("shell-wrapped redirect blocked=%v msg=%q", blocked, msg)
	}

	// Opposite edge: non-victim and non-QuickLook commands must stay unblocked, so no
	// redirect or classification line is emitted for a command verify-gate should run.
	for _, args := range [][]string{
		{"/usr/bin/qlmanage", "-m"},
		{"/usr/bin/qlmanage", "-t", "-s", "256", "-o", "/tmp/out"},
		{"/usr/bin/true"},
		{"/bin/zsh", "-c", "echo qlmanage -t /tmp/input.icns"},
	} {
		if msg, blocked := verifyGateManagedQuickLookBlocker(args); blocked || msg != "" {
			t.Fatalf("args %#v unexpectedly blocked with %q", args, msg)
		}
		if repl, ok := verifyGateManagedQuickLookReplacement(args); ok {
			t.Fatalf("args %#v produced a redirect %q for a command that is not a blocked victim launch", args, repl)
		}
	}

	// Must-still-fail edge: a blocked launch with no derivable payload keeps the block and
	// the canonical classification but must not fabricate a -poc path.
	msg, ok := verifyGateManagedQuickLookReplacement([]string{"/bin/zsh", "-c", "qlmanage -t"})
	if ok {
		t.Fatalf("payload-less qlmanage produced redirect %q", msg)
	}
}

// The coverage-flat exploration-recovery lane is a deliberate short preempt: the ranker
// front-locks it (yieldNextFrontLocked) and refuses to defer it
// (yieldNextDeferrableFrontWork), and its next command / required artifact are derived
// from a real coverage cell. Doctor's front-health check must therefore accept it as a
// runnable front instead of reporting a permanent "no-progress front" WARN that no
// hunter action can clear. Fixture fields are taken verbatim from the live
// data/learning/pipeline_latest.json rank-1 row on 2026-08-25.
func TestDoctorYieldQueueFrontHealthAdmitsActionableCoverageRecoveryInterrupt(t *testing.T) {
	runnableBehind := yieldNextItem{
		Kind:             "high-reward-lead",
		Priority:         117,
		LeadKey:          "research-intel-apple-cve-miss-review-cve-2024-54564-macos-14-6-airdrop",
		RewardCeilingUSD: 1000000,
		NextCommand:      "./bin/appleworm-mem workspace -lead research-intel-apple-cve-miss-review-cve-2024-54564-macos-14-6-airdrop -surface AirDrop",
	}
	recovery := yieldNextItem{
		Kind:             "exploration-recovery",
		Priority:         205,
		LeadKey:          "self-audit:coverage-flat",
		Stage:            "coverage-flat",
		Skill:            "attack-surface-map",
		Status:           "interrupt",
		StatusNote:       "coverage cells flat 9 ticks at 375 cells; recovery can preempt high-payout retries until one fresh coverage/progress cell lands",
		NextCommand:      "./bin/appleworm-mem coverage -gaps -json -class memory-safety-codec -method runtime-trace -location 'Security.qlgenerator:CreatePreviewFromPKCS12File@0x389c'",
		RequiredArtifact: "one fresh current-build experiment for reopened high-payout coverage cell class=memory-safety-codec method=runtime-trace",
	}

	ok, detail := doctorYieldQueueFrontHealth([]yieldNextItem{recovery, runnableBehind})
	if !ok || !strings.Contains(detail, "first=exploration-recovery") {
		t.Fatalf("actionable coverage-recovery interrupt front flagged as no-progress ok=%v detail=%q", ok, detail)
	}
	if !yieldNextRunnableFrontCandidate(recovery) {
		t.Fatalf("actionable coverage-recovery interrupt must be a runnable front candidate: %+v", recovery)
	}

	// Opposite edge 1: a non-interrupt exploration-recovery row is still a resource gate
	// and must still be reported when it hides runnable work.
	stale := recovery
	stale.Status = ""
	stale.StatusNote = ""
	ok, detail = doctorYieldQueueFrontHealth([]yieldNextItem{stale, runnableBehind})
	if ok || !strings.Contains(detail, "hides runnable rank=2") {
		t.Fatalf("non-interrupt exploration-recovery front must stay gated ok=%v detail=%q", ok, detail)
	}

	// Opposite edge 2: an interrupt row with no derived experiment command has nothing to
	// run, so it must stay gated rather than silently clearing the check.
	empty := recovery
	empty.NextCommand = ""
	ok, detail = doctorYieldQueueFrontHealth([]yieldNextItem{empty, runnableBehind})
	if ok || !strings.Contains(detail, "hides runnable rank=2") {
		t.Fatalf("commandless coverage-recovery interrupt must stay gated ok=%v detail=%q", ok, detail)
	}
	emptyArtifact := recovery
	emptyArtifact.RequiredArtifact = ""
	ok, detail = doctorYieldQueueFrontHealth([]yieldNextItem{emptyArtifact, runnableBehind})
	if ok || !strings.Contains(detail, "hides runnable rank=2") {
		t.Fatalf("artifactless coverage-recovery interrupt must stay gated ok=%v detail=%q", ok, detail)
	}

	// Opposite edge 3: hardware-synthesis is a genuine resource gate and keeps its
	// classification regardless of an interrupt status.
	hardware := recovery
	hardware.Kind = "hardware-synthesis"
	ok, detail = doctorYieldQueueFrontHealth([]yieldNextItem{hardware, runnableBehind})
	if ok || !strings.Contains(detail, "hides runnable rank=2") {
		t.Fatalf("hardware-synthesis front must stay a resource gate ok=%v detail=%q", ok, detail)
	}

	// Opposite edge 4: an all-blocked queue whose only exploration-recovery row is a stale
	// resource gate still needs the queue-recovery fallback injected.
	blocked := []yieldNextItem{stale, {Kind: "chain-bridge", LeadKey: "bridge-blocked", Status: "routed-no-progress"}}
	if !yieldNextAllBlockedQueue(blocked) {
		t.Fatalf("stale exploration-recovery must not count as runnable work: %+v", blocked)
	}
	if yieldNextAllBlockedQueue([]yieldNextItem{recovery, {Kind: "chain-bridge", LeadKey: "bridge-blocked", Status: "routed-no-progress"}}) {
		t.Fatalf("actionable coverage-recovery interrupt must stop the all-blocked queue-recovery injection")
	}
}

// --- doctor hunter respawn-window severity -------------------------------------------------
//
// Paired with TestLiveSingletonDoesNotAllowLaunchdWrapperByDefault: the singleton check must
// STILL report not-OK for a zero-pid hunter. These tests only pin the HARD/soft severity split
// so a 30s launchd ThrottleInterval gap stops publishing `CRIT [runner]: hunt-orchestrator.mjs DEAD`
// while a genuinely dead hunter still hard-fails.

func TestHunterSelfHealingRespawnGracesLaunchdThrottleGap(t *testing.T) {
	selfHealing, detail := hunterSelfHealingRespawn(
		procScanResult{pids: nil},
		[]launchdProcStatus{{label: "system/com.appleworm.hunt", running: false, state: "state = waiting"}},
		20*time.Second, true, hunterRespawnGrace,
	)
	if !selfHealing {
		t.Fatalf("hunterSelfHealingRespawn = false for a loaded job with a fresh log, detail=%q", detail)
	}
	if !strings.Contains(detail, "bounded launchd respawn window") || !strings.Contains(detail, "com.appleworm.hunt") {
		t.Fatalf("detail = %q, want a bounded respawn window naming the launchd job", detail)
	}
}

func TestHunterSelfHealingRespawnStaysHardWhenNoLaunchdJobIsLoaded(t *testing.T) {
	selfHealing, detail := hunterSelfHealingRespawn(
		procScanResult{pids: nil},
		[]launchdProcStatus{{label: "system/com.appleworm.hunt", running: false, state: "could not find service; not loaded"}},
		1*time.Second, true, hunterRespawnGrace,
	)
	if selfHealing {
		t.Fatalf("hunterSelfHealingRespawn = true with no loaded job, detail=%q", detail)
	}
	if !strings.Contains(detail, "nothing will respawn the hunter") {
		t.Fatalf("detail = %q, want the unloaded-job reason", detail)
	}
}

func TestHunterSelfHealingRespawnStaysHardWhenHuntLogIsFrozenPastGrace(t *testing.T) {
	selfHealing, detail := hunterSelfHealingRespawn(
		procScanResult{pids: nil},
		[]launchdProcStatus{{label: "system/com.appleworm.hunt", running: true, state: "state = running", pid: "62190"}},
		42*time.Minute, true, hunterRespawnGrace,
	)
	if selfHealing {
		t.Fatalf("hunterSelfHealingRespawn = true for a frozen hunt.log, detail=%q", detail)
	}
	if !strings.Contains(detail, "frozen") {
		t.Fatalf("detail = %q, want the frozen-log reason", detail)
	}
}

func TestHunterSelfHealingRespawnStaysHardWhenLogAgeIsUnknown(t *testing.T) {
	selfHealing, detail := hunterSelfHealingRespawn(
		procScanResult{pids: nil},
		[]launchdProcStatus{{label: "system/com.appleworm.hunt", running: true, state: "state = running", pid: "62190"}},
		0, false, hunterRespawnGrace,
	)
	if selfHealing {
		t.Fatalf("hunterSelfHealingRespawn = true with an unknown log age; absence of evidence must not buy grace, detail=%q", detail)
	}
	if !strings.Contains(detail, "unknown") {
		t.Fatalf("detail = %q, want the unknown-log-age reason", detail)
	}
}

func TestHunterSelfHealingRespawnIgnoresHealthyAndUnavailableScans(t *testing.T) {
	loaded := []launchdProcStatus{{label: "system/com.appleworm.hunt", running: true, state: "state = running", pid: "62190"}}
	if selfHealing, detail := hunterSelfHealingRespawn(procScanResult{pids: []string{"2906"}}, loaded, time.Second, true, hunterRespawnGrace); selfHealing || detail != "" {
		t.Fatalf("healthy scan produced respawn grace (%v, %q); the grace must only apply to a definite zero-pid observation", selfHealing, detail)
	}
	if selfHealing, detail := hunterSelfHealingRespawn(procScanResult{unavailable: true, detail: "pgrep: Cannot get process list"}, loaded, time.Second, true, hunterRespawnGrace); selfHealing || detail != "" {
		t.Fatalf("unavailable scan produced respawn grace (%v, %q); liveSingletonOK already owns that path", selfHealing, detail)
	}
}

func TestOverseerSelfHealingRespawnGracesSpawnScheduledWithFreshLog(t *testing.T) {
	selfHealing, detail := overseerSelfHealingRespawn(
		procScanResult{pids: nil},
		[]launchdProcStatus{{label: "system/com.appleworm.overseer", running: false, state: "state = spawn scheduled"}},
		45*time.Second, true, overseerRespawnGrace,
	)
	if !selfHealing {
		t.Fatalf("overseerSelfHealingRespawn = false for a loaded overseer job with a fresh log, detail=%q", detail)
	}
	if !strings.Contains(detail, "bounded launchd respawn window") || !strings.Contains(detail, "com.appleworm.overseer") || !strings.Contains(detail, "overseer log") {
		t.Fatalf("detail = %q, want bounded overseer respawn detail", detail)
	}
}

func TestOverseerSelfHealingRespawnStaysHardWhenLogIsFrozen(t *testing.T) {
	selfHealing, detail := overseerSelfHealingRespawn(
		procScanResult{pids: nil},
		[]launchdProcStatus{{label: "system/com.appleworm.overseer", running: false, state: "state = spawn scheduled"}},
		17*time.Minute, true, overseerRespawnGrace,
	)
	if selfHealing {
		t.Fatalf("overseerSelfHealingRespawn = true for a frozen overseer log, detail=%q", detail)
	}
	if !strings.Contains(detail, "frozen") || !strings.Contains(detail, "overseer") {
		t.Fatalf("detail = %q, want frozen overseer-log reason", detail)
	}
}

func TestHunterLogAgeReportsUnknownForMissingSinksAndNewestOtherwise(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "hunt.log")
	if _, known := hunterLogAge(missing); known {
		t.Fatalf("hunterLogAge reported a known age for a missing sink")
	}
	if err := os.WriteFile(missing, []byte("cycle\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	age, known := hunterLogAge(filepath.Join(dir, "absent.log"), missing)
	if !known {
		t.Fatalf("hunterLogAge reported unknown with one present sink")
	}
	if age > time.Minute {
		t.Fatalf("hunterLogAge = %s for a just-written sink, want a fresh age", age)
	}
}

// A pid that is not a number is not a pid. `ps -axo pid=,command=` breaks argv that contains an
// embedded newline across several output lines, and doctor once turned those continuation tokens
// into a hard `live hunter singleton FAIL: 24 pid(s): 91177,NR,pid,parent[pid],...`.
func TestPidsFromPSRejectsNonNumericContinuationTokens(t *testing.T) {
	out := `
91177 /opt/homebrew/bin/node runner/hunt-orchestrator.mjs
NR /opt/homebrew/bin/node runner/hunt-orchestrator.mjs
parent[pid] /opt/homebrew/bin/node runner/hunt-orchestrator.mjs
sub(/^[[:space:]]*/ /opt/homebrew/bin/node runner/hunt-orchestrator.mjs
`
	got := pidsFromPS(out, "runner/hunt-orchestrator.mjs")
	if diff := strings.Join(got, ","); diff != "91177" {
		t.Fatalf("pidsFromPS = %q, want only the numeric pid 91177", diff)
	}
}

// TestVerifyGateLaunchServicesAppLaunchBlocker covers the SIGTERM-the-GUI-app trap:
// verify-gate reaps its process group and kills an `open`-launched App-Sandbox .app
// before it writes its marker, so the gate must fail closed with the measured-good
// recipe instead of letting the hunter re-burn a run into a silent invalid-command.
func TestVerifyGateLaunchServicesAppLaunchBlocker(t *testing.T) {
	// MUST FIRE: the exact wasted shape from imageio-etc-xpc-leak-26a428-replay.
	fire := [][]string{
		{"/usr/bin/open", "-n", "-W", "ETCProbe.app", "--args", "small.ktx", "256", "64"},
		{"open", "-g", "-n", "Probe.app"},
		{"open", "-a", "Preview", "x.ktx"},
		{"open", "-b", "com.appleworm.adhoc.producer.probe"},
		{"bounded-command.sh", "--", "/usr/bin/open", "-n", "ETCProbe.app"},
		{"sh", "-c", "/usr/bin/open -g -n Probe.app --args foo"},
	}
	for _, a := range fire {
		reason, ok := verifyGateLaunchServicesAppLaunchBlocker(a)
		if !ok {
			t.Fatalf("expected app-launch refusal for %v", a)
		}
		if !strings.Contains(reason, "APPLEWORM_VERIFY_GATE_LAUNCHSERVICES_APP_BLOCKED") ||
			!strings.Contains(reason, "do NOT wrap the launch in verify-gate") ||
			!strings.Contains(reason, "failure_class=invalid-command") {
			t.Fatalf("refusal missing blocker/recipe/classification for %v: %s", a, reason)
		}
	}
	// MUST NOT FIRE: neighboring valid launches that verify-gate legitimately runs.
	quiet := [][]string{
		{"open", "small.ktx"},                 // plain document open, no GUI .app, no -a/-b
		{"qlmanage", "-t", "x.ktx"},           // QuickLook victim -- handled by its own blocker
		{"/usr/bin/afinfo", "x.caf"},          // ordinary CLI target
		{"mdimport", "-t", "-o", "/dev/null"}, // ordinary CLI target
		{"sh", "-c", "echo open the gate"},    // mentions 'open' as a word, not the tool
	}
	for _, a := range quiet {
		if _, ok := verifyGateLaunchServicesAppLaunchBlocker(a); ok {
			t.Fatalf("app-launch blocker must not trip on %v", a)
		}
	}
}

func TestPgrepProcessIDsUsesAncestorFlagForRunnerPatterns(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := "#!/bin/sh\necho \"$@\" > " + argsFile + "\nif [ \"$1\" = \"-afl\" ]; then echo '1560 node runner/hunt-orchestrator.mjs'; echo '1561 /bin/zsh -c pgrep runner/hunt-orchestrator.mjs'; exit 0; fi\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "pgrep"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	scan := pgrepProcessIDs("runner/hunt-orchestrator.mjs")
	if len(scan.pids) != 1 || scan.pids[0] != "1560" {
		t.Fatalf("want only the node orchestrator pid 1560 (ancestor shell rejected), got %+v", scan)
	}
	if b, _ := os.ReadFile(argsFile); !strings.HasPrefix(string(b), "-afl ") {
		t.Fatalf("runner/ pattern must use -afl, got %q", b)
	}
	// opposite edge: non-runner patterns keep -fl
	pgrepProcessIDs("some-daemon")
	if b, _ := os.ReadFile(argsFile); !strings.HasPrefix(string(b), "-fl ") {
		t.Fatalf("non-runner pattern must keep -fl, got %q", b)
	}
}

func TestLaunchdSelfHealingRespawnProbeDisabledIsNotNoJob(t *testing.T) {
	t.Setenv("APPLEWORM_DOCTOR_LAUNCHD_PROBES", "0")
	if doctorLaunchdProbesEnabled() {
		t.Skip("probes enabled in this env")
	}
	ok, detail := launchdSelfHealingRespawn(procScanResult{}, nil, "hunt", "hunt.log", 0, true, time.Minute)
	if ok || !strings.Contains(detail, "probe disabled") || strings.Contains(detail, "no launchd") {
		t.Fatalf("got ok=%v detail=%q", ok, detail)
	}
}
