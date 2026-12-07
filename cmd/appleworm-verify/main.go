// Command appleworm-verify runs a VerifySpec on the target with signal-truth crash detection
// using the pocrunner seam directly. Reads a VerifySpec JSON (-spec FILE, or stdin),
// prints a PocResult JSON. Verified=true is a Gate-0 runtime artifact.
//
// Build: go build -o bin/appleworm-verify ./cmd/appleworm-verify
// Target config via env: APPLEWORM_TARGET_HOST (default 127.0.0.1 = local-exec), APPLEWORM_TARGET_USER,
// APPLEWORM_SSH_KEY, APPLEWORM_SCRATCH, APPLEWORM_CRASHDIR.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/hazcod/appleworm/internal/runners/pocrunner"
	"github.com/hazcod/appleworm/internal/types"
)

func env(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return d
}

func envBool(k string, d bool) bool {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return d
}

func main() {
	specPath := flag.String("spec", "", "VerifySpec JSON file (default: read stdin)")
	flag.Parse()

	var raw []byte
	var err error
	if *specPath != "" {
		raw, err = os.ReadFile(*specPath)
	} else {
		raw, err = io.ReadAll(os.Stdin)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "appleworm-verify: read spec:", err)
		os.Exit(2)
	}
	var spec types.VerifySpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		fmt.Fprintln(os.Stderr, "appleworm-verify: parse spec:", err)
		os.Exit(2)
	}

	cfg := config.VerificationConfig{
		Enabled:        true,
		Provider:       env("APPLEWORM_POC_RUNNER_PROVIDER", env("APPLEWORM_VERIFY_PROVIDER", "")),
		TargetHost:     env("APPLEWORM_TARGET_HOST", "127.0.0.1"),
		TargetUser:     env("APPLEWORM_TARGET_USER", os.Getenv("USER")),
		ScratchDir:     env("APPLEWORM_SCRATCH", "/tmp/appleworm-verify"),
		CrashDir:       env("APPLEWORM_CRASHDIR", ""),
		SSHKeyPath:     env("APPLEWORM_SSH_KEY", ""),
		ConnectSec:     envInt("APPLEWORM_CONNECT_TIMEOUT", 10),
		TartSIP:        env("APPLEWORM_TART_SIP", "on"),
		TartBase:       env("APPLEWORM_TART_BASE", ""),
		TartProfile:    env("APPLEWORM_TART_PROFILE", ""),
		TartMemBin:     env("APPLEWORM_MEM_BIN", ""),
		TartBootSec:    envInt("APPLEWORM_TART_BOOT_SECONDS", 0),
		TartTimeoutSec: envInt("APPLEWORM_TART_TIMEOUT_SECONDS", 0),
		TartKeep:       envBool("APPLEWORM_TART_KEEP", false),
	}
	runner := pocrunner.NewRunner(cfg)
	run := pocrunner.PocRunFromVerifySpec(spec, cfg)
	res, err := runner.Execute(context.Background(), run)
	if err != nil {
		fmt.Fprintln(os.Stderr, "appleworm-verify:", err)
		os.Exit(1)
	}
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
}
