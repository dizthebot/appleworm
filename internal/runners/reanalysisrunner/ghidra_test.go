package reanalysisrunner

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/stretchr/testify/require"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find repo root")
		}
		dir = parent
	}
}

// fakeGhidraRunner captures the headless invocation and writes a canned JSON
// result to the output path Ghidra expects.
type fakeGhidraRunner struct {
	resultJSON string
}

func (f *fakeGhidraRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	return f.run(name, args)
}

func (f *fakeGhidraRunner) RunWithEnv(ctx context.Context, name string, env []string, args ...string) (string, error) {
	return f.run(name, args)
}

func (f *fakeGhidraRunner) run(name string, args []string) (string, error) {
	// java -version preflight.
	if strings.HasSuffix(name, "java") && len(args) == 1 && args[0] == "-version" {
		return "openjdk version 21.0.12", nil
	}
	// PyGhidra discovery check must not succeed in unit tests.
	if len(args) == 2 && args[0] == "-c" && args[1] == "import pyghidra" {
		return "", errors.New("pyghidra not installed")
	}
	if len(args) < 11 {
		return "", nil
	}
	if f.resultJSON == "" {
		return "", nil
	}
	// args layout: projectDir, projectName, -import, binary, -scriptPath, scriptDir,
	// -postScript, ExportFunction.py, binary, target, outPath, -deleteProject
	outPath := args[10]
	_ = os.MkdirAll(filepath.Dir(outPath), 0o700)
	return "", os.WriteFile(outPath, []byte(f.resultJSON), 0o600)
}

func TestGhidraMissingHeadless(t *testing.T) {
	cfg := config.ReAnalysisConfig{
		GhidraHeadlessBin: "/definitely/not/analyzeHeadless",
		GhidraTimeoutSec:  5,
	}
	r := NewGhidraRunner(cfg).(*ghidraRunner)

	_, err := r.Analyze(context.Background(), AnalysisRequest{
		BinaryPath:     "/bin/ls",
		FunctionSymbol: "main",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "GhidraHeadlessBin not found")
}

func TestGhidraSuccessAndCache(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "testbin")
	require.NoError(t, os.WriteFile(binPath, []byte("test binary content"), 0o644))
	cacheDir := filepath.Join(dir, "cache")

	result := AnalysisResult{
		Binary:     binPath,
		Function:   "main",
		Address:    "0x1000",
		Provider:   "ghidra",
		Pseudocode: "int main() { return 0; }",
		Callers:    []string{"_start"},
		Callees:    []string{"printf"},
		Strings:    []string{"hello"},
		Assembly:   []string{"0x1000\tmov x0, #0"},
		TrustedFieldCandidates: []TrustedFieldCandidate{
			{Name: "offset_0x8", Offset: "0x8", Width: 4, Feeds: "load"},
		},
		Limitations: []string{},
	}
	data, err := json.Marshal(result)
	require.NoError(t, err)

	headless := filepath.Join(dir, "fake_headless")
	require.NoError(t, os.WriteFile(headless, []byte("#!/bin/sh\nexit 0\n"), 0o700))

	cfg := config.ReAnalysisConfig{
		GhidraHeadlessBin: headless,
		GhidraScriptPath:  filepath.Join(repoRoot(t), "scripts", "ghidra"),
		GhidraTimeoutSec:  5,
		CacheDir:          cacheDir,
	}
	r := NewGhidraRunner(cfg).(*ghidraRunner)
	r.run = &fakeGhidraRunner{resultJSON: string(data)}

	req := AnalysisRequest{
		BinaryPath:     binPath,
		FunctionSymbol: "main",
		Build:          "testbuild",
	}

	res, err := r.Analyze(context.Background(), req)
	require.NoError(t, err)
	require.False(t, res.Cached)
	require.Equal(t, "ghidra", res.Provider)
	require.Equal(t, "main", res.Function)
	require.Equal(t, "0x1000", res.Address)
	require.NotEmpty(t, res.Pseudocode)
	require.NotEmpty(t, res.Callers)
	require.NotEmpty(t, res.Callees)
	require.NotEmpty(t, res.Strings)

	// Second call should hit cache.
	res2, err := r.Analyze(context.Background(), req)
	require.NoError(t, err)
	require.True(t, res2.Cached)
	require.Equal(t, res.Pseudocode, res2.Pseudocode)
}

func TestGhidraOutputMissing(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "testbin")
	require.NoError(t, os.WriteFile(binPath, []byte("test"), 0o644))

	headless := filepath.Join(dir, "fake_headless")
	require.NoError(t, os.WriteFile(headless, []byte("#!/bin/sh\nexit 0\n"), 0o700))

	cfg := config.ReAnalysisConfig{
		GhidraHeadlessBin: headless,
		GhidraScriptPath:  filepath.Join(repoRoot(t), "scripts", "ghidra"),
		GhidraTimeoutSec:  5,
	}
	r := NewGhidraRunner(cfg).(*ghidraRunner)
	// No-op runner leaves the output file absent.
	r.run = &fakeGhidraRunner{resultJSON: ""}

	_, err := r.Analyze(context.Background(), AnalysisRequest{
		BinaryPath:     binPath,
		FunctionSymbol: "main",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "read ghidra output")
}
