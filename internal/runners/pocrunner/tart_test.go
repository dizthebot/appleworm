package pocrunner

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/hazcod/appleworm/internal/types"
)

func TestNewRunnerSelectsTartProvider(t *testing.T) {
	runner := NewRunner(config.VerificationConfig{Enabled: true, Provider: "tart"})
	if _, ok := runner.(*tartRunner); !ok {
		t.Fatalf("NewRunner(provider=tart) returned %T, want *tartRunner", runner)
	}
}

func TestNewRunnerRejectsUnknownProviderWithoutFallingBackToLocal(t *testing.T) {
	runner := NewRunner(config.VerificationConfig{Enabled: true, Provider: "tartt", TargetHost: "127.0.0.1"})
	res, err := runner.Execute(context.Background(), PocRun{Trigger: "echo should-not-run"})
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if res.Gate0Status != "HOLD_CONFIG" || !strings.Contains(res.Detail, "unsupported verification provider") {
		t.Fatalf("unknown provider result gate=%q detail=%q", res.Gate0Status, res.Detail)
	}
}

func TestTartRunnerDelegatesToVerifyVMAndScrubsSecrets(t *testing.T) {
	var commandName string
	var commandArgs []string
	var commandEnv []string
	fake := func(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
		commandName = name
		commandArgs = append([]string{}, args...)
		commandEnv = append([]string{}, env...)
		return []byte(`{"status":"completed_no_crash","vm":"appleworm-vm-1","run_output":"FZ c00000.png\nDONE\n","cleanup_complete":true}`), nil
	}
	cfg := config.VerificationConfig{
		Enabled:        true,
		Provider:       "tart",
		TartSIP:        "on",
		TartMemBin:     "/tmp/appleworm-mem",
		TartProfile:    "headless-min",
		TartBootSec:    90,
		TartTimeoutSec: 12,
	}
	runner := NewTartRunner(cfg, WithTartCommandRunner(fake))

	res, err := runner.Execute(context.Background(), PocRun{
		Trigger:       "printf 'FZ c00000.png\\nDONE\\n'",
		ScratchSubdir: "parser-one",
	})
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if commandName != "/tmp/appleworm-mem" {
		t.Fatalf("command name=%q, want configured appleworm-mem", commandName)
	}
	if strings.Join(commandArgs, " ") == "" || commandArgs[0] != "verify-vm" {
		t.Fatalf("Tart provider must delegate to appleworm-mem verify-vm, args=%v", commandArgs)
	}
	for _, want := range []string{"-sip-on", "-poc", "-build", "chmod +x {{POC}}", "-run", "/bin/zsh {{POC}}", "-boot", "90", "-timeout", "12"} {
		if !containsString(commandArgs, want) {
			t.Fatalf("verify-vm args missing %q: %v", want, commandArgs)
		}
	}
	if res.Observation == nil || res.Observation.Outcome != types.OutcomeParsed {
		t.Fatalf("result observation=%+v, want parsed", res.Observation)
	}
	for _, entry := range commandEnv {
		if strings.Contains(entry, "API_KEY=secret") || strings.Contains(entry, "TOKEN=secret") {
			t.Fatalf("secret-bearing environment variable leaked to verify-vm command: %s", entry)
		}
	}
}

func TestTartRunnerRejectsGuestDeveloperToolHiddenInUploadedScript(t *testing.T) {
	called := false
	fake := func(context.Context, string, []string, []string) ([]byte, error) {
		called = true
		return nil, nil
	}
	runner := NewTartRunner(config.VerificationConfig{Enabled: true, Provider: "tart"}, WithTartCommandRunner(fake))

	res, err := runner.Execute(context.Background(), PocRun{
		PocFiles: map[string]string{"probe.c": "int main(void){return 0;}"},
		Setup:    []string{"clang probe.c -o probe"},
		Trigger:  "./probe",
	})
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if called {
		t.Fatal("verify-vm command was called after guest developer-tool preflight should have rejected")
	}
	if res.Gate0Status != "HOLD_GUEST_TOOL" || !strings.Contains(res.Detail, "guest developer tool") {
		t.Fatalf("unexpected rejection: gate=%q detail=%q", res.Gate0Status, res.Detail)
	}
}

func TestBuildTartPayloadScriptEmbedsMultipleFilesAndTrigger(t *testing.T) {
	script, err := buildTartPayloadScript(PocRun{
		ScratchSubdir: "multi-file",
		PocFiles: map[string]string{
			"input.bin":    "ABC",
			"dir/note.txt": "hello",
		},
		Setup:   []string{"printf '%s\\n' SETUP_OK"},
		Trigger: "printf '%s\\n' TRIGGER_OK",
	}, map[string][]byte{
		"input.bin":    []byte("ABC"),
		"dir/note.txt": []byte("hello"),
	}, nil)
	if err != nil {
		t.Fatalf("buildTartPayloadScript: %v", err)
	}
	for _, want := range []string{
		"scratch='/tmp/appleworm-pocrunner-multi-file'",
		"/usr/bin/base64 -D > 'input.bin'",
		"/bin/mkdir -p 'dir'",
		"/usr/bin/base64 -D > 'dir/note.txt'",
		"SETUP_OK",
		"TRIGGER_OK",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
}

func TestParseVerifyVMJSONResultUsesLastJSONObject(t *testing.T) {
	got, err := parseVerifyVMJSONResult([]byte("phase\n{\"status\":\"error\"}\n{\"status\":\"crashed\",\"ips\":\"work/report.ips\",\"faulting_fn\":\"AppleFoo\"}\n"))
	if err != nil {
		t.Fatalf("parseVerifyVMJSONResult: %v", err)
	}
	if got["status"] != "crashed" || got["ips"] != "work/report.ips" {
		t.Fatalf("parsed result=%v", got)
	}
}

func TestTartMemBinDefaultPrefersRepoBinary(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir+"/bin", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/bin/appleworm-mem", []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldwd) })
	t.Setenv("APPLEWORM_MEM_BIN", "")
	if got := tartMemBin(config.VerificationConfig{}); got != "./bin/appleworm-mem" {
		t.Fatalf("tartMemBin=%q, want repo-local ./bin/appleworm-mem", got)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
