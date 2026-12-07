package pocrunner

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/hazcod/appleworm/internal/runners/huntlog"
	"github.com/hazcod/appleworm/internal/runners/shared"
	"github.com/hazcod/appleworm/internal/tuning"
	"github.com/hazcod/appleworm/internal/types"
)

// localRunner executes PoCs against a configured target host.
type localRunner struct {
	cfg        config.VerificationConfig
	dispatcher *Dispatcher
	huntLog    huntlog.Log
}

// NewLocalRunner returns a Runner backed by local/SSH execution against the
// configured target. It registers the default policy listeners (banned surface,
// SIP, victim proc gate) so callers get identical behavior through the CLI or
// runner seams.
func NewLocalRunner(cfg config.VerificationConfig) Runner {
	d := NewDispatcher()
	d.On(EventPreExecute, BannedSurfaceGate)
	d.On(EventPreExecute, SIPGate)
	d.On(EventPostExecute, VictimProcGate)

	logPath := cfg.HuntLogPath
	if logPath == "" {
		logPath = "data/hunt_events.jsonl"
	}
	hl, err := huntlog.Open(logPath)
	if err != nil {
		// Logging must not break verification. A nil huntLog is safe because
		// append helpers below check for nil.
		log.Printf("pocrunner: hunt log open failed (%s): %v", logPath, err)
	}
	return &localRunner{cfg: cfg, dispatcher: d, huntLog: hl}
}

// Execute runs the PoC on the target and returns a fully populated PocResult.
func (r *localRunner) Execute(ctx context.Context, run PocRun) (PocResult, error) {
	// Default result we will mutate and return.
	res := PocResult{NewReports: []string{}}

	cfg := r.cfg
	if !cfg.Enabled || strings.TrimSpace(cfg.TargetHost) == "" {
		res.Detail = "verification disabled or no target_host configured"
		return res, nil
	}
	if run.Trigger == "" {
		res.Detail = "no trigger command supplied"
		return res, nil
	}
	// Normalize run fields from config so listeners see a complete target.
	if strings.TrimSpace(run.TargetHost) == "" {
		run.TargetHost = cfg.TargetHost
	}
	if strings.TrimSpace(run.TargetUser) == "" {
		run.TargetUser = cfg.TargetUser
	}
	if run.SSHKeyPath == "" {
		run.SSHKeyPath = cfg.SSHKeyPath
	}
	if run.ConnectSec <= 0 {
		run.ConnectSec = cfg.ConnectSec
	}
	if run.SIPCheckOverride == nil {
		run.SIPCheckOverride = cfg.SIPCheckOverride
	}
	if run.LoadCeilingOverride == nil {
		run.LoadCeilingOverride = cfg.LoadCeilingOverride
	}

	// Pre-execute listeners can abort the run (e.g. SIP off, banned surface).
	if err := r.dispatcher.Dispatch(PreExecuteEvent{Event{Type: EventPreExecute, Run: run}}); err != nil {
		res.Gate0Status = gateStatusFromError(err)
		res.Detail = err.Error()
		if res.Gate0Status == "HOLD_BANNED_SURFACE" {
			res.Observation = &types.Observation{
				Outcome:       types.OutcomeInfraErr,
				TriggerStdout: "BANNED trigger surface on a headless verify target (it wedges WindowServer and never reaches the parser). Rewrite the trigger as a CPU-only harness driving the REAL full decode/import: ImageIO CGImageSourceCreateImageAtIndex + CGDataProviderCopyData, or ModelIO MDLAsset mesh/tessellation access. Do NOT use qlmanage/QuickLook/SceneKit/usdrecord/Preview/open.",
			}
		}
		return res, nil
	}

	r.appendPocEvent(ctx, run, huntlog.PocStarted, &res)

	// Bounded concurrency (verify_concurrency slots) instead of strict serialization.
	release := acquireVerifySlot()
	defer release()

	// Load-guard: do NOT pile verify load onto an already-struggling target.
	probe, perr := r.sshRun(ctx, cfg, "uptime")
	if perr != nil {
		res.Detail = "target unreachable / cannot exec (shell may be wedged); deferring verify to protect the host: " + perr.Error()
		res.Observation = &types.Observation{Outcome: types.OutcomeInfraErr, TriggerStdout: "target unreachable; verify deferred"}
		return res, nil
	}
	ceiling := tuning.Threshold("verify_load_ceiling", 16)
	if run.LoadCeilingOverride != nil {
		ceiling = *run.LoadCeilingOverride
	}
	if ld := parseOneMinLoad(probe); ld > ceiling {
		res.Detail = fmt.Sprintf("target 1-min load %.1f > ceiling %.0f; deferring verify to protect the host", ld, ceiling)
		res.Observation = &types.Observation{Outcome: types.OutcomeInfraErr, TriggerStdout: fmt.Sprintf("target overloaded (load %.1f); verify deferred", ld)}
		return res, nil
	}

	scratch := cfg.ScratchDir
	if scratch == "" {
		scratch = "/tmp/appleworm-verify"
	}
	// Per-lead scratch isolation so concurrent leads don't clobber each other.
	if sub := run.ScratchSubdir; sub != "" && !strings.Contains(sub, "..") && !strings.HasPrefix(sub, "/") {
		scratch = scratch + "/" + sub
	}
	crashDir := cfg.CrashDir
	if crashDir == "" {
		crashDir = "~/Library/Logs/DiagnosticReports"
	}
	wait := run.WaitSeconds
	if wait <= 0 {
		wait = 20
	}
	triggerCap := run.TriggerCapSeconds
	if triggerCap <= 0 {
		triggerCap = triggerCapSeconds
	}

	// 1. fresh scratch dir + write PoC files
	runFunc := func(remote string) (string, error) { return r.sshRun(ctx, cfg, remote) }
	if isLocalTarget(cfg.TargetHost) {
		// Local target: use symlink-aware removal and create the scratch dir.
		if err := shared.SecureRemove(scratch); err != nil {
			return res, fmt.Errorf("prepare scratch: %w", err)
		}
		if err := os.MkdirAll(scratch, 0o700); err != nil {
			return res, fmt.Errorf("prepare scratch: %w", err)
		}
	} else {
		if _, err := runFunc(fmt.Sprintf("rm -rf %s && mkdir -p %s", ShellQuote(scratch), ShellQuote(scratch))); err != nil {
			return res, fmt.Errorf("prepare scratch: %w", err)
		}
	}
	for name, content := range run.PocFiles {
		if strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
			continue // confine writes to the scratch dir
		}
		if err := r.sshWriteFile(ctx, cfg, scratch+"/"+name, content); err != nil {
			return res, fmt.Errorf("write poc file %s: %w", name, err)
		}
	}

	// 1b. auto-compile any harness source so a valid .m/.c always yields a runnable
	// binary even if the agent's setup omitted or botched the clang line.
	for name := range run.PocFiles {
		ext := ""
		if dot := strings.LastIndex(name, "."); dot >= 0 {
			ext = name[dot:]
		}
		if ext != ".m" && ext != ".c" {
			continue
		}
		if strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
			continue
		}
		base := strings.TrimSuffix(name, ext)
		cc := fmt.Sprintf("cd %s && clang -O2 -fobjc-arc %s -o %s "+
			"-framework Foundation -framework CoreFoundation -framework ImageIO "+
			"-framework CoreGraphics -framework ModelIO -framework SceneKit "+
			"-framework AudioToolbox -framework IOKit -framework Security "+
			"-framework SystemConfiguration -framework CoreLocation "+
			"-framework Contacts -framework CoreServices 2>&1",
			ShellQuote(scratch), ShellQuote(name), ShellQuote(base))
		if out, err := runFunc(cc); err != nil {
			detail := fmt.Sprintf("harness compile failed (%s): %s", name, strings.TrimSpace(out))
			res.Detail = detail
			res.RawLog = out
			res.Observation = &types.Observation{Outcome: types.OutcomeInfraErr, TriggerStdout: detail}
			return res, nil
		}
	}

	// 2. snapshot crash reports before
	beforeOut, _ := runFunc(fmt.Sprintf("ls -1 %s 2>/dev/null", crashDir))
	before := splitLines(beforeOut)

	// 3. setup (build) + trigger
	var setupLog strings.Builder
	for _, cmd := range run.Setup {
		out, err := runFunc(fmt.Sprintf("cd %s && %s", ShellQuote(scratch), cmd))
		setupLog.WriteString(out)
		if err != nil {
			res.Detail = fmt.Sprintf("setup failed: %s: %v", cmd, err)
			res.RawLog = setupLog.String()
			return res, nil
		}
	}

	triggerScript := "cd " + ShellQuote(scratch) + "\n" + run.Trigger + "\n"
	_ = r.sshWriteFile(ctx, cfg, scratch+"/__trigger.sh", triggerScript)

	r.dispatcher.Dispatch(ExecuteEvent{Event: Event{Type: EventExecute, Run: run}, TriggerScript: triggerScript})

	capWrap := fmt.Sprintf(
		"pkill -9 qlmanage 2>/dev/null; pkill -9 QuickLookSatellite 2>/dev/null; "+
			"cd %s && ( ulimit -t 200 2>/dev/null; ulimit -v 8388608 2>/dev/null; sh __trigger.sh ) >__trig.out 2>&1 & TPID=$!; "+
			"( sleep %d; kill -9 $TPID 2>/dev/null; pkill -9 -P $TPID 2>/dev/null ) >/dev/null 2>&1 & WPID=$!; "+
			"wait $TPID; TRC=$?; kill -9 $WPID 2>/dev/null; "+
			"pkill -9 -P $TPID 2>/dev/null; pkill -9 qlmanage 2>/dev/null; pkill -9 QuickLookSatellite 2>/dev/null; "+
			"echo \"__APPLEWORM_TRIG_EXIT=$TRC\"; cat %s/__trig.out 2>/dev/null",
		ShellQuote(scratch), triggerCap, ShellQuote(scratch))
	trigOut, _ := runFunc(capWrap)

	// Extract exit state before stripping the sentinel.
	if code, ok := extractTrigExit(trigOut); ok {
		res.ExitCode = &code
		if code == 137 {
			res.TimedOut = true
		}
	}
	signalCrash, crashSig := triggerDiedBySignal(trigOut)
	if signalCrash {
		res.Crashed = true
		res.Signal = &crashSig
	}

	trigOut = stripTrigExit(trigOut)
	res.RawLog = trigOut

	// 4. Wait for a crash to land, then diff — ONLY when a crash is EXPECTED.
	var newReports []string
	if strings.TrimSpace(run.ExpectedCrashSubstr) != "" {
		r.sleep(ctx, time.Duration(wait)*time.Second)
		afterOut, _ := runFunc(fmt.Sprintf("ls -1 %s 2>/dev/null", crashDir))
		newReports = diffReports(before, splitLines(afterOut))
		if signalCrash && len(newReports) == 0 {
			r.sleep(ctx, 5*time.Second)
			afterOut, _ = runFunc(fmt.Sprintf("ls -1 %s 2>/dev/null", crashDir))
			newReports = diffReports(before, splitLines(afterOut))
		}
	}
	res.NewReports = newReports

	var crashText string
	if len(newReports) > 0 {
		crashText, _ = runFunc(fmt.Sprintf("cat %s/%s 2>/dev/null | head -c 20000", crashDir, ShellQuote(newReports[0])))
		res.CrashReportPath = crashDir + "/" + newReports[0]
	} else if signalCrash {
		crashText = fmt.Sprintf("child terminated by %s (exit 128+sig); no .ips captured in the scan window — re-run to collect the crash report artifact.", crashSig)
	}

	crashedDecision := signalCrash
	if verifySemN <= 1 {
		crashedDecision = crashedDecision || len(newReports) > 0
	}
	res.Crashed = crashedDecision

	res.Observation = &types.Observation{
		Outcome:       classifyOutcome(crashedDecision, trigOut, ""),
		FaultingFn:    parseFaultingFunction(crashText),
		FAR:           parseFAR(crashText),
		IPSText:       crashText,
		TriggerStdout: trigOut,
		NewReports:    newReports,
	}

	for _, rep := range newReports {
		text, _ := runFunc(fmt.Sprintf("cat %s/%s 2>/dev/null | head -c 20000", crashDir, ShellQuote(rep)))
		if reportMatches(text, run.ExpectedCrashSubstr) {
			res.Verified = true
			res.MatchedReport = rep
			res.ArtifactText = text
			res.Detail = "new crash report matches expected crashing function"
			break
		}
	}
	if !res.Verified {
		if len(newReports) == 0 {
			res.Detail = "no new crash report appeared after trigger"
		} else {
			res.Detail = "new crash report(s) appeared but none matched the expected function"
		}
	}

	// Post-execute listeners can inspect/modify the result (victim proc gate).
	r.dispatcher.Dispatch(PostExecuteEvent{Event: Event{Type: EventPostExecute, Run: run}, Result: &res})

	r.appendPocEvent(ctx, run, huntlog.PocCompleted, &res)
	if res.CrashReportPath != "" {
		r.appendArtifactEvent(ctx, run, res.CrashReportPath)
	}

	r.dispatcher.Dispatch(ResultEvent{Event: Event{Type: EventResult, Run: run}, Result: res})

	return res, nil
}

// gateStatusFromError extracts a HOLD_ status string from a policy error.
func gateStatusFromError(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "sip") && strings.Contains(s, "off"):
		return "HOLD_SIP_OFF"
	case strings.Contains(s, "self-inflicted") || strings.Contains(s, "self inflicted"):
		return "HOLD_SELF_INFLECTED"
	case strings.Contains(s, "banned") || strings.Contains(s, "headless"):
		return "HOLD_BANNED_SURFACE"
	}
	return "HOLD"
}

// extractTrigExit returns the numeric exit code embedded in the wrapper output,
// if present. It is separate from triggerDiedBySignal so we can report the raw
// exit code independently of crash classification.
func extractTrigExit(trigOut string) (int, bool) {
	const marker = "__APPLEWORM_TRIG_EXIT="
	idx := strings.Index(trigOut, marker)
	if idx < 0 {
		return 0, false
	}
	rest := trigOut[idx+len(marker):]
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	code, err := strconv.Atoi(strings.TrimSpace(rest))
	if err != nil {
		return 0, false
	}
	return code, true
}

// isLocalTarget reports whether the verify target is this same host.
func isLocalTarget(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// parseOneMinLoad extracts the 1-minute load average from `uptime` output.
func parseOneMinLoad(uptimeOut string) float64 {
	i := strings.Index(strings.ToLower(uptimeOut), "load average")
	if i < 0 {
		return 0
	}
	s := uptimeOut[i:]
	if c := strings.IndexByte(s, ':'); c >= 0 {
		s = s[c+1:]
	}
	s = strings.TrimSpace(strings.ReplaceAll(s, ",", " "))
	var first string
	for _, f := range strings.Fields(s) {
		first = f
		break
	}
	var v float64
	if _, err := fmt.Sscanf(first, "%f", &v); err != nil {
		return 0
	}
	return v
}

// diffReports returns reports present in after but not before.
func diffReports(before, after []string) []string {
	seen := make(map[string]bool, len(before))
	for _, b := range before {
		seen[b] = true
	}
	var out []string
	for _, a := range after {
		if !seen[a] {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return out
}

// reportMatches reports whether a crash report's text names the expected
// crashing function/string.
func reportMatches(text, expect string) bool {
	expect = strings.TrimSpace(expect)
	if expect == "" {
		return strings.TrimSpace(text) != ""
	}
	return strings.Contains(strings.ToLower(text), strings.ToLower(expect))
}

// splitLines splits and trims non-empty lines.
func splitLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// ShellQuote returns a single-quoted shell string that safely contains s.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

// bannedHeadlessSurface returns a non-empty token if the trigger/setup would
// drive a GPU / WindowServer / QuickLook render on a headless target.
func bannedHeadlessSurface(trigger string, setup []string) string {
	hay := strings.ToLower(trigger + " " + strings.Join(setup, " "))
	for _, tok := range []string{"qlmanage", "quicklook", "scenekit", "scnview", "usdrecord", "realitykit"} {
		if strings.Contains(hay, tok) {
			return tok
		}
	}
	if strings.Contains(hay, "open ") {
		for _, ext := range []string{".usd", ".usdz", ".usda", ".usdc", ".exr", ".png", ".tif", ".tiff", ".gif", ".jpg", ".jpeg", ".heic", ".heif", ".bmp", ".webp", ".pdf"} {
			if strings.Contains(hay, ext) {
				return "open-render"
			}
		}
	}
	return ""
}

// sshArgs builds common ssh options for the configured target.
func (r *localRunner) sshArgs(cfg config.VerificationConfig) []string {
	ct := cfg.ConnectSec
	if ct <= 0 {
		ct = 10
	}
	args := []string{
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", fmt.Sprintf("ConnectTimeout=%d", ct),
	}
	if cfg.SSHKeyPath != "" {
		args = append(args, "-i", cfg.SSHKeyPath,
			"-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes")
	}
	return args
}

func (r *localRunner) sshTarget(cfg config.VerificationConfig) string {
	return cfg.TargetUser + "@" + cfg.TargetHost
}

// sshRun executes a command on the target. When the target is local it runs
// via /bin/sh with NO ssh and a scrubbed environment.
func (r *localRunner) sshRun(ctx context.Context, cfg config.VerificationConfig, remote string) (string, error) {
	if isLocalTarget(cfg.TargetHost) {
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", remote)
		cmd.Env = shared.ScrubEnv(os.Environ())
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	base := append(r.sshArgs(cfg), r.sshTarget(cfg), remote)
	var cmd *exec.Cmd
	if cfg.SSHKeyPath == "" && os.Getenv("SSHPASS") != "" {
		cmd = exec.CommandContext(ctx, "sshpass", append([]string{"-e", "ssh"}, base...)...)
	} else {
		cmd = exec.CommandContext(ctx, "ssh", base...)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// sshWriteFile writes content to a path on the target (local write when the
// target is this host; via ssh stdin otherwise).
func (r *localRunner) sshWriteFile(ctx context.Context, cfg config.VerificationConfig, remotePath, content string) error {
	if isLocalTarget(cfg.TargetHost) {
		return shared.SecureWriteFile(remotePath, []byte(content))
	}
	remote := fmt.Sprintf("cat > %s", ShellQuote(remotePath))
	base := append(r.sshArgs(cfg), r.sshTarget(cfg), remote)
	var cmd *exec.Cmd
	if cfg.SSHKeyPath == "" && os.Getenv("SSHPASS") != "" {
		cmd = exec.CommandContext(ctx, "sshpass", append([]string{"-e", "ssh"}, base...)...)
	} else {
		cmd = exec.CommandContext(ctx, "ssh", base...)
	}
	cmd.Stdin = strings.NewReader(content)
	return cmd.Run()
}

// sleep is interruptible by ctx.
func (r *localRunner) sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

var (
	verifySemOnce sync.Once
	verifySem     chan struct{}
	verifySemN    int
)

// appendPocEvent writes a poc/started or poc/completed event. Errors are logged
// but never abort the run, because the log is observational.
func (r *localRunner) appendPocEvent(ctx context.Context, run PocRun, et huntlog.EventType, res *PocResult) {
	if r.huntLog == nil {
		return
	}
	payload := huntlog.PocPayload{
		RunID:           run.RunID,
		TargetBuild:     run.TargetBuild,
		TargetHost:      run.TargetHost,
		SemanticOracle:  run.SemanticOracle,
		ReadbackOracle:  run.ReadbackOracle,
		Verified:        res.Verified,
		Crashed:         res.Crashed,
		TimedOut:        res.TimedOut,
		CrashReportPath: res.CrashReportPath,
		Detail:          res.Detail,
	}
	if res.ExitCode != nil {
		payload.ExitCode = res.ExitCode
	}
	b, err := json.Marshal(payload)
	if err != nil {
		log.Printf("pocrunner: marshal poc event: %v", err)
		return
	}
	if err := r.huntLog.Append(ctx, huntlog.HuntEvent{Type: string(et), Payload: b}); err != nil {
		log.Printf("pocrunner: append %s event: %v", et, err)
	}
}

// appendArtifactEvent writes an artifact/recorded event for a captured crash report.
func (r *localRunner) appendArtifactEvent(ctx context.Context, run PocRun, path string) {
	if r.huntLog == nil {
		return
	}
	artifactID := run.RunID + ":" + filepath.Base(path)
	if artifactID == ":" {
		artifactID = filepath.Base(path)
	}
	payload, _ := json.Marshal(huntlog.ArtifactPayload{
		ArtifactID: artifactID,
		RunID:      run.RunID,
		Type:       "crash_report",
		Path:       path,
	})
	if err := r.huntLog.Append(ctx, huntlog.HuntEvent{Type: string(huntlog.ArtifactRecorded), Payload: payload}); err != nil {
		log.Printf("pocrunner: append artifact event: %v", err)
	}
}

// acquireVerifySlot bounds concurrent PoC runs against the target.
func acquireVerifySlot() func() {
	verifySemOnce.Do(func() {
		verifySemN = int(tuning.Threshold("verify_concurrency", 4))
		if verifySemN < 1 {
			verifySemN = 1
		}
		if verifySemN > 12 {
			verifySemN = 12
		}
		verifySem = make(chan struct{}, verifySemN)
	})
	verifySem <- struct{}{}
	return func() { <-verifySem }
}
