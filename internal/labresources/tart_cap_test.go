package labresources

import (
	"os"
	"path/filepath"
	"testing"
)

func writeCapConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lab-resources.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEffectiveTartMaxConcurrentPrecedence(t *testing.T) {
	cfg := writeCapConfig(t, "tart:\n  clone_prefix: x\n  max_concurrent: 3\n")
	missing := filepath.Join(t.TempDir(), "absent.yaml")
	noCap := writeCapConfig(t, "tart:\n  clone_prefix: x\n")
	t.Setenv(EnvTartMaxRunning, "")
	t.Setenv(EnvVerifyVMMaxConcurrent, "")

	if got := EffectiveTartMaxConcurrent(missing); got != DefaultTartMaxConcurrent {
		t.Fatalf("missing config: want default 1, got %d", got)
	}
	if got := EffectiveTartMaxConcurrent(noCap); got != 1 {
		t.Fatalf("config without cap: want default 1, got %d", got)
	}
	if got := EffectiveTartMaxConcurrent(cfg); got != 3 {
		t.Fatalf("config cap: want 3, got %d", got)
	}
	t.Setenv(EnvVerifyVMMaxConcurrent, "2")
	if got := EffectiveTartMaxConcurrent(cfg); got != 2 {
		t.Fatalf("env beats config: want 2, got %d", got)
	}
	t.Setenv(EnvTartMaxRunning, "4")
	if got := EffectiveTartMaxConcurrent(cfg); got != 4 {
		t.Fatalf("APPLEWORM_TART_MAX_RUNNING beats VERIFY_VM var: want 4, got %d", got)
	}
	t.Setenv(EnvTartMaxRunning, "bogus")
	if got := EffectiveTartMaxConcurrent(cfg); got != 2 {
		t.Fatalf("invalid env falls through to next source: want 2, got %d", got)
	}
	t.Setenv(EnvVerifyVMMaxConcurrent, "0")
	if got := EffectiveTartMaxConcurrent(cfg); got != 3 {
		t.Fatalf("all env invalid falls to config: want 3, got %d", got)
	}
	bad := writeCapConfig(t, "tart:\n  max_concurrent: -2\n")
	t.Setenv(EnvVerifyVMMaxConcurrent, "")
	t.Setenv(EnvTartMaxRunning, "")
	if got := EffectiveTartMaxConcurrent(bad); got != 1 {
		t.Fatalf("invalid config cap: want default 1, got %d", got)
	}
}
