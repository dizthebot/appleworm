package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/runners/pocrunner"
)

// cmdRegressionRun re-runs stored PoCs against a specific Apple build to verify
// whether a patch is sufficient. It records patch-sufficiency rows and a
// regression-run ledger.
func cmdRegressionRun(args []string) {
	fs := flag.NewFlagSet("regression-run", flag.ExitOnError)
	sub := fs.String("sub", "", "enumerate|run")
	build := fs.String("build", "", "target build (defaults to current host build)")
	lead := fs.String("lead", "", "stable lead key (required for run)")
	poc := fs.String("poc", "", "path to PoC source/directory (required for run)")
	trigger := fs.String("trigger", "", "path to trigger script (required for run)")
	provider := fs.String("provider", "", "poc runner provider: local|ssh|tart (defaults to env/empty)")
	ticket := fs.String("ticket", "", "Apple ticket for patch-sufficiency record")
	cve := fs.String("cve", "", "CVE id for patch-sufficiency record")
	location := fs.String("location", "", "patched location for patch-sufficiency record")
	dryRun := fs.Bool("dry-run", false, "list candidates without running")
	_ = fs.Parse(args)

	b := strings.TrimSpace(*build)
	if b == "" {
		b = learning.CurrentHostBuild()
	}

	switch strings.TrimSpace(*sub) {
	case "enumerate":
		candidates := learning.RegressionCandidates(b)
		if *dryRun {
			fmt.Printf("candidates=%d build=%s\n", len(candidates), b)
		}
		for _, c := range candidates {
			out, _ := json.Marshal(c)
			fmt.Println(string(out))
		}
	case "run":
		if strings.TrimSpace(*lead) == "" {
			fmt.Fprintln(os.Stderr, "regression-run run: -lead required")
			os.Exit(2)
		}
		if strings.TrimSpace(*poc) == "" || strings.TrimSpace(*trigger) == "" {
			fmt.Fprintln(os.Stderr, "regression-run run: -poc and -trigger required")
			os.Exit(2)
		}
		pocAbs, err := filepath.Abs(*poc)
		if err != nil {
			fmt.Fprintln(os.Stderr, "regression-run run:", err)
			os.Exit(2)
		}
		triggerAbs, err := filepath.Abs(*trigger)
		if err != nil {
			fmt.Fprintln(os.Stderr, "regression-run run:", err)
			os.Exit(2)
		}
		if *dryRun {
			fmt.Printf("dry-run: would run lead=%s build=%s poc=%s trigger=%s\n", *lead, b, pocAbs, triggerAbs)
			return
		}
		res := runRegressionPoC(*lead, b, pocAbs, triggerAbs, *provider)
		recordRegressionResult(*lead, b, *provider, *ticket, *cve, *location, res)
	default:
		fmt.Fprintln(os.Stderr, "regression-run: -sub required (enumerate|run)")
		os.Exit(2)
	}
}

func runRegressionPoC(lead, build, pocPath, triggerPath, provider string) pocrunner.PocResult {
	cfg := config.VerificationConfig{
		Enabled:    true,
		Provider:   provider,
		TargetHost: envString("APPLEWORM_TARGET_HOST", "127.0.0.1"),
		TargetUser: envString("APPLEWORM_TARGET_USER", os.Getenv("USER")),
		ScratchDir: envString("APPLEWORM_SCRATCH", "/tmp/appleworm-verify"),
		CrashDir:   os.Getenv("APPLEWORM_CRASHDIR"),
		SSHKeyPath: os.Getenv("APPLEWORM_SSH_KEY"),
		ConnectSec: envIntDefault("APPLEWORM_CONNECT_TIMEOUT", 10),
		TartSIP:    envString("APPLEWORM_TART_SIP", "on"),
		TartBase:   os.Getenv("APPLEWORM_TART_BASE"),
		TartMemBin: os.Getenv("APPLEWORM_MEM_BIN"),
	}

	pocFiles := map[string]string{}
	info, err := os.Stat(pocPath)
	if err != nil {
		return pocrunner.PocResult{Verified: false, Detail: fmt.Sprintf("poc stat: %v", err)}
	}
	if info.IsDir() {
		entries, err := os.ReadDir(pocPath)
		if err != nil {
			return pocrunner.PocResult{Verified: false, Detail: fmt.Sprintf("poc readdir: %v", err)}
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			// PocFiles is name->CONTENT (internal/types hunting.go), so read the
			// file bytes here; storing the path shipped the path string as the
			// scratch file's content and the PoC failed to execute.
			c, rerr := os.ReadFile(filepath.Join(pocPath, e.Name()))
			if rerr != nil {
				return pocrunner.PocResult{Verified: false, Detail: fmt.Sprintf("poc read %s: %v", e.Name(), rerr)}
			}
			pocFiles[e.Name()] = string(c)
		}
	} else {
		c, rerr := os.ReadFile(pocPath)
		if rerr != nil {
			return pocrunner.PocResult{Verified: false, Detail: fmt.Sprintf("poc read: %v", rerr)}
		}
		pocFiles[info.Name()] = string(c)
	}

	triggerBytes, err := os.ReadFile(triggerPath)
	if err != nil {
		return pocrunner.PocResult{Verified: false, Detail: fmt.Sprintf("trigger read: %v", err)}
	}

	run := pocrunner.PocRun{
		RunID:       fmt.Sprintf("regression-%s-%s", lead, build),
		TargetBuild: build,
		TargetHost:  cfg.TargetHost,
		TargetUser:  cfg.TargetUser,
		ScratchDir:  cfg.ScratchDir,
		CrashDir:    cfg.CrashDir,
		PocFiles:    pocFiles,
		Trigger:     string(triggerBytes),
		ConnectSec:  cfg.ConnectSec,
	}

	runner := pocrunner.NewRunner(cfg)
	res, err := runner.Execute(context.Background(), run)
	if err != nil {
		return pocrunner.PocResult{Verified: false, Detail: fmt.Sprintf("execute: %v", err)}
	}
	return res
}

// persistRegressionStdout saves the PoC/trigger stdout (the observable side-effect evidence for
// logic/boundary findings, which the crash-only verdict cannot see) to a readable artifact under work/.
// Returns the path, or "" when there is nothing to persist or the write fails. Purely additive: it never
// affects the verdict.
func persistRegressionStdout(lead, build, rawLog string) string {
	if strings.TrimSpace(rawLog) == "" {
		return ""
	}
	safeLead := strings.NewReplacer("/", "_", " ", "_", ":", "_").Replace(lead)
	if len(safeLead) > 60 {
		safeLead = safeLead[:60]
	}
	if err := os.MkdirAll("work", 0o755); err != nil {
		return ""
	}
	path := filepath.Join("work", fmt.Sprintf("regression-stdout-%s-%s-%d.log", safeLead, build, time.Now().Unix()))
	if err := os.WriteFile(path, []byte(rawLog), 0o644); err != nil {
		return ""
	}
	return path
}

func recordRegressionResult(lead, build, provider, ticket, cve, location string, res pocrunner.PocResult) {
	status := "infra-failure"
	patchPresent := false
	incompleteFixSwept := false
	verdict := "unchecked"

	switch {
	case res.TimedOut:
		status = "infra-failure"
	case res.Crashed:
		status = "fired"
		verdict = "incomplete"
	case res.Verified:
		status = "no-fire"
		patchPresent = true
		incompleteFixSwept = true
		verdict = "sufficient"
	default:
		// No crash but also not explicitly verified: treat as unchecked so a human
		// reviews before retiring the lead.
		status = "no-fire"
	}

	stdoutPath := persistRegressionStdout(lead, build, res.RawLog)
	evidence := res.CrashReportPath
	if evidence == "" {
		evidence = stdoutPath
	}

	if _, err := learning.RecordRegressionRun(learning.RegressionRun{
		Lead:     lead,
		Build:    build,
		Provider: provider,
		Status:   status,
		Evidence: evidence,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "regression-run: failed to record regression run: %v\n", err)
	}

	if verdict != "unchecked" {
		if _, err := learning.RecordPatchSufficiency(learning.PatchSufficiencyRecord{
			Lead:               lead,
			CVE:                cve,
			Ticket:             ticket,
			TargetBuild:        build,
			Location:           location,
			PatchPresent:       patchPresent,
			IncompleteFixSwept: incompleteFixSwept,
			Verdict:            verdict,
			Evidence:           res.CrashReportPath,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "regression-run: failed to record patch-sufficiency: %v\n", err)
		}
	}

	fmt.Printf("regression-run lead=%s build=%s status=%s verdict=%s detail=%s stdout=%s\n", lead, build, status, verdict, res.Detail, stdoutPath)
}

func envString(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
