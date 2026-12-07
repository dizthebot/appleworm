package pocrunner

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/hazcod/appleworm/internal/runners/shared"
	"github.com/hazcod/appleworm/internal/types"
)

type tartCommandRunner func(context.Context, string, []string, []string) ([]byte, error)

type tartRunner struct {
	cfg config.VerificationConfig
	run tartCommandRunner
}

// TartRunner is an exported alias for tests and diagnostics that need to verify
// provider selection without exposing additional methods.
type TartRunner = tartRunner

// TartOption configures the Tart-backed PoC runner.
type TartOption func(*tartRunner)

// WithTartCommandRunner injects the command runner. Tests use this to avoid
// launching Tart while still checking the exact verify-vm invocation.
func WithTartCommandRunner(run tartCommandRunner) TartOption {
	return func(r *tartRunner) {
		if run != nil {
			r.run = run
		}
	}
}

// NewRunner selects the configured PoC execution provider. Empty provider
// preserves the historical local/SSH behavior.
func NewRunner(cfg config.VerificationConfig) Runner {
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	switch provider {
	case "", "local", "ssh":
		return NewLocalRunner(cfg)
	case "tart":
		return NewTartRunner(cfg)
	default:
		return unsupportedProviderRunner{provider: provider}
	}
}

type unsupportedProviderRunner struct {
	provider string
}

func (r unsupportedProviderRunner) Execute(context.Context, PocRun) (PocResult, error) {
	detail := fmt.Sprintf("unsupported verification provider %q", r.provider)
	return PocResult{
		Gate0Status: "HOLD_CONFIG",
		Detail:      detail,
		Observation: &types.Observation{Outcome: types.OutcomeInfraErr, TriggerStdout: detail},
	}, nil
}

// NewTartRunner returns a Runner that delegates Tart lifecycle to appleworm-mem
// verify-vm. It does not invoke raw tart commands itself.
func NewTartRunner(cfg config.VerificationConfig, opts ...TartOption) Runner {
	r := &tartRunner{cfg: cfg, run: execTartCommand}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

func execTartCommand(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	return cmd.CombinedOutput()
}

func (r *tartRunner) Execute(ctx context.Context, run PocRun) (PocResult, error) {
	res := PocResult{NewReports: []string{}}
	cfg := r.cfg
	if !cfg.Enabled {
		res.Detail = "verification disabled"
		return res, nil
	}
	if strings.TrimSpace(run.Trigger) == "" {
		res.Detail = "no trigger command supplied"
		return res, nil
	}
	if tool := guestDeveloperToolInPocRun(run); tool != "" {
		res.Gate0Status = "HOLD_GUEST_TOOL"
		res.Detail = fmt.Sprintf("guest developer tool %q is not allowed in Tart runtime bases; compile on the host and upload the runnable artifact", tool)
		res.Observation = &types.Observation{Outcome: types.OutcomeInfraErr, TriggerStdout: res.Detail}
		return res, nil
	}

	files, err := tartPayloadFiles(run)
	if err != nil {
		return res, err
	}
	script, err := buildTartPayloadScript(run, files, nil)
	if err != nil {
		return res, err
	}
	tmp, err := os.CreateTemp("", "appleworm-tart-poc-*.zsh")
	if err != nil {
		return res, fmt.Errorf("create tart payload: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(script); err != nil {
		_ = tmp.Close()
		return res, fmt.Errorf("write tart payload: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return res, fmt.Errorf("close tart payload: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o700); err != nil {
		return res, fmt.Errorf("chmod tart payload: %w", err)
	}

	args, err := tartVerifyVMArgs(cfg, run, tmpPath)
	if err != nil {
		res.Detail = err.Error()
		res.Observation = &types.Observation{Outcome: types.OutcomeInfraErr, TriggerStdout: res.Detail}
		return res, nil
	}
	out, cmdErr := r.run(ctx, tartMemBin(cfg), args, shared.ScrubEnv(os.Environ()))
	res.RawLog = string(out)
	parsed, parseErr := parseVerifyVMJSONResult(out)
	if parseErr != nil {
		if cmdErr != nil {
			return res, fmt.Errorf("verify-vm failed before JSON result: %w; output=%s", cmdErr, strings.TrimSpace(string(out)))
		}
		return res, parseErr
	}
	tartApplyVerifyVMResult(&res, parsed)
	if cmdErr != nil && res.Observation == nil {
		res.Detail = "verify-vm failed: " + cmdErr.Error()
		res.Observation = &types.Observation{Outcome: types.OutcomeInfraErr, TriggerStdout: res.RawLog}
	}
	return res, nil
}

func tartVerifyVMArgs(cfg config.VerificationConfig, run PocRun, pocPath string) ([]string, error) {
	args := []string{"verify-vm"}
	switch strings.ToLower(strings.TrimSpace(cfg.TartSIP)) {
	case "", "on", "sip-on":
		if strings.TrimSpace(cfg.TartBase) != "" {
			args = append(args, "-base", strings.TrimSpace(cfg.TartBase))
		} else {
			args = append(args, "-sip-on")
		}
	case "off", "sip-off":
		if strings.TrimSpace(cfg.TartBase) != "" {
			args = append(args, "-base", strings.TrimSpace(cfg.TartBase))
		} else {
			args = append(args, "-sip-off")
		}
	default:
		return nil, fmt.Errorf("unsupported tart_sip %q (want on or off)", cfg.TartSIP)
	}
	args = append(args,
		"-poc", pocPath,
		"-build", "chmod +x {{POC}}",
		"-run", "/bin/zsh {{POC}}",
	)
	if run.ExpectedCrashSubstr != "" {
		args = append(args, "-expect-fn", run.ExpectedCrashSubstr)
	}
	if cfg.TartBootSec > 0 {
		args = append(args, "-boot", strconv.Itoa(cfg.TartBootSec))
	}
	timeout := cfg.TartTimeoutSec
	if timeout <= 0 && run.TriggerCapSeconds > 0 {
		timeout = run.TriggerCapSeconds
	}
	if timeout > 0 {
		args = append(args, "-timeout", strconv.Itoa(timeout))
	}
	if cfg.TartKeep {
		args = append(args, "-keep")
	}
	return args, nil
}

func tartPayloadFiles(run PocRun) (map[string][]byte, error) {
	files := make(map[string][]byte, len(run.PocFiles))
	for name, content := range run.PocFiles {
		name = filepath.Clean(strings.TrimSpace(name))
		if !validRelativeTartPath(name) {
			return nil, fmt.Errorf("invalid PoC file path %q", name)
		}
		files[name] = []byte(content)
	}
	return files, nil
}

func buildTartPayloadScript(run PocRun, files map[string][]byte, extra map[string]string) (string, error) {
	if strings.TrimSpace(run.Trigger) == "" {
		return "", errors.New("trigger command required")
	}
	scratchName := strings.TrimSpace(run.ScratchSubdir)
	if scratchName == "" {
		scratchName = "run"
	}
	scratchName = sanitizeTartScratchName(scratchName)
	if scratchName == "" {
		scratchName = "run"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "#!/bin/zsh\nset -euo pipefail\nscratch=%s\n/bin/rm -rf \"$scratch\"\n/bin/mkdir -p \"$scratch\"\ncd \"$scratch\"\n", ShellQuote("/tmp/appleworm-pocrunner-"+scratchName))

	names := make([]string, 0, len(files))
	for name := range files {
		name = filepath.Clean(strings.TrimSpace(name))
		if !validRelativeTartPath(name) {
			return "", fmt.Errorf("invalid PoC file path %q", name)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		dir := filepath.Dir(name)
		if dir != "." {
			fmt.Fprintf(&b, "/bin/mkdir -p %s\n", ShellQuote(dir))
		}
		fmt.Fprintf(&b, "/usr/bin/base64 -D > %s <<'APPLEWORM_B64_%s'\n%s\nAPPLEWORM_B64_%s\n",
			ShellQuote(name), heredocLabel(name), base64.StdEncoding.EncodeToString(files[name]), heredocLabel(name))
	}
	extraKeys := make([]string, 0, len(extra))
	for key := range extra {
		extraKeys = append(extraKeys, key)
	}
	sort.Strings(extraKeys)
	for _, key := range extraKeys {
		fmt.Fprintf(&b, "%s=%s\n", key, ShellQuote(extra[key]))
	}
	for _, cmd := range run.Setup {
		if strings.TrimSpace(cmd) != "" {
			b.WriteString(cmd)
			b.WriteByte('\n')
		}
	}
	b.WriteString(run.Trigger)
	b.WriteByte('\n')
	return b.String(), nil
}

func validRelativeTartPath(name string) bool {
	if name == "" || name == "." || strings.HasPrefix(name, "/") {
		return false
	}
	for _, part := range strings.Split(name, string(filepath.Separator)) {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func sanitizeTartScratchName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-_")
}

func heredocLabel(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "DATA"
	}
	return out
}

func parseVerifyVMJSONResult(out []byte) (map[string]any, error) {
	lines := bytes.Split(out, []byte{'\n'})
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var got map[string]any
		if err := json.Unmarshal(line, &got); err == nil {
			return got, nil
		}
	}
	return nil, errors.New("verify-vm did not emit a JSON result")
}

func tartApplyVerifyVMResult(res *PocResult, got map[string]any) {
	status := stringFromJSON(got, "status")
	runOutput := stringFromJSON(got, "run_output")
	evidence := stringFromJSON(got, "evidence")
	if runOutput == "" {
		runOutput = evidence
	}
	res.RawLog = runOutput
	res.Detail = strings.TrimSpace(strings.Join(nonEmptyStrings(status, evidence), ": "))
	res.CrashReportPath = stringFromJSON(got, "ips")
	res.ArtifactText = evidence
	res.NewReports = nil
	if res.CrashReportPath != "" {
		res.NewReports = []string{res.CrashReportPath}
	}
	res.MatchedReport = res.CrashReportPath
	res.Verified = status == "crashed"
	res.Crashed = status == "crashed" || status == "crashed_unverified"
	if sig := stringFromJSON(got, "crash_signal"); sig != "" {
		res.Signal = &sig
	}
	outcome := types.OutcomeInfraErr
	switch status {
	case "completed_no_crash":
		outcome = types.OutcomeParsed
	case "crashed":
		outcome = types.OutcomeCrashed
	case "crashed_unverified":
		outcome = types.OutcomeRejected
	case "build_failed", "boot_timeout", "run_error", "error":
		outcome = types.OutcomeInfraErr
	}
	res.Observation = &types.Observation{
		Outcome:       outcome,
		FaultingFn:    stringFromJSON(got, "faulting_fn"),
		FAR:           stringFromJSON(got, "far"),
		IPSText:       evidence,
		TriggerStdout: runOutput,
		NewReports:    res.NewReports,
	}
	if status == "boot_timeout" {
		res.TimedOut = true
	}
	if status == "crashed_unverified" {
		res.Gate0Status = "HOLD_CRASH_UNVERIFIED"
	}
}

func stringFromJSON(got map[string]any, key string) string {
	v, ok := got[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case fmt.Stringer:
		return strings.TrimSpace(x.String())
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func nonEmptyStrings(values ...string) []string {
	var out []string
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			out = append(out, strings.TrimSpace(value))
		}
	}
	return out
}

func guestDeveloperToolInPocRun(run PocRun) string {
	return firstGuestDeveloperTool(strings.Join(append(append([]string{}, run.Setup...), run.Trigger), "\n"))
}

func firstGuestDeveloperTool(command string) string {
	fields := strings.FieldsFunc(command, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', ';', '&', '|', '(', ')', '<', '>', '"', '\'', '`':
			return true
		default:
			return false
		}
	})
	for _, field := range fields {
		base := filepath.Base(strings.TrimSpace(field))
		switch base {
		case "clang", "clang++", "cc", "gcc", "g++", "swift", "swiftc", "xcrun", "xcodebuild", "make", "cmake", "ninja", "python", "python3", "pip", "pip3":
			return base
		}
	}
	return ""
}

func tartMemBin(cfg config.VerificationConfig) string {
	if strings.TrimSpace(cfg.TartMemBin) != "" {
		return strings.TrimSpace(cfg.TartMemBin)
	}
	if strings.TrimSpace(os.Getenv("APPLEWORM_MEM_BIN")) != "" {
		return strings.TrimSpace(os.Getenv("APPLEWORM_MEM_BIN"))
	}
	if info, err := os.Stat("./bin/appleworm-mem"); err == nil && info.Mode().IsRegular() {
		return "./bin/appleworm-mem"
	}
	return "appleworm-mem"
}
