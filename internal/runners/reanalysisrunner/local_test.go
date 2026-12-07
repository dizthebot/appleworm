package reanalysisrunner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/stretchr/testify/require"
)

// fakeRunner returns canned output for recognized commands.
type fakeRunner struct {
	calls     []string
	responses map[string]string
	errors    map[string]error
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	return f.run(name, args)
}

func (f *fakeRunner) RunWithEnv(ctx context.Context, name string, env []string, args ...string) (string, error) {
	return f.run(name, args)
}

func (f *fakeRunner) run(name string, args []string) (string, error) {
	key := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, key)
	if err, ok := f.errors[key]; ok {
		return "", err
	}
	if out, ok := f.responses[key]; ok {
		return out, nil
	}
	// Fall back to command-name matching for shell pipelines.
	if out, ok := f.responses[name]; ok {
		return out, nil
	}
	return "", fmt.Errorf("unexpected command: %s", key)
}

func newLocalRunnerWithFake(t *testing.T, cfg config.ReAnalysisConfig, fr *fakeRunner) *localRunner {
	t.Helper()
	r := NewLocalRunner(cfg).(*localRunner)
	r.run = fr
	return r
}

func TestAnalyzeMissingBinary(t *testing.T) {
	r := NewLocalRunner(config.ReAnalysisConfig{}).(*localRunner)
	_, err := r.Analyze(context.Background(), AnalysisRequest{
		BinaryPath:     "/does/not/exist",
		FunctionSymbol: "foo",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "binary not accessible")
}

func TestAnalyzeMissingSymbolAndAddress(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "testbin")
	require.NoError(t, os.WriteFile(binPath, []byte("test"), 0o644))

	r := NewLocalRunner(config.ReAnalysisConfig{}).(*localRunner)
	_, err := r.Analyze(context.Background(), AnalysisRequest{
		BinaryPath: binPath,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "function_symbol or function_address")
}

func TestAnalyzeMachOAndCache(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "testbin")
	require.NoError(t, os.WriteFile(binPath, []byte("test binary content"), 0o644))
	cacheDir := filepath.Join(dir, "cache")

	fr := &fakeRunner{
		responses: map[string]string{
			"nm -n " + binPath: "0000000000012345 t _foo\n0000000000012360 t _bar\n",
			"/bin/sh": `0000000000012345 <_foo>:
    12345:	stp	x29, x30, [sp, #-0x10]!
    12349:	ldrh	w0, [x1, #0x12]
    1234d:	ret
`,
			"strings -a " + binPath: "magic\nwidth\nheight\n",
		},
	}

	cfg := config.ReAnalysisConfig{CacheDir: cacheDir, TimeoutSec: 5}
	r := newLocalRunnerWithFake(t, cfg, fr)

	req := AnalysisRequest{
		BinaryPath:     binPath,
		FunctionSymbol: "foo",
		Build:          "testbuild",
	}

	// First analysis populates the cache.
	res, err := r.Analyze(context.Background(), req)
	require.NoError(t, err)
	require.False(t, res.Cached)
	require.Equal(t, "local", res.Provider)
	require.Equal(t, "0x0000000000012345", res.Address)
	require.Len(t, res.Assembly, 3)
	require.NotEmpty(t, res.Strings)
	require.NotEmpty(t, res.TrustedFieldCandidates)
	require.Equal(t, "offset_0x12", res.TrustedFieldCandidates[0].Name)
	require.Equal(t, 2, res.TrustedFieldCandidates[0].Width)

	// Second analysis should be served from cache.
	res2, err := r.Analyze(context.Background(), req)
	require.NoError(t, err)
	require.True(t, res2.Cached)
	require.Equal(t, res.Address, res2.Address)
	require.Equal(t, res.Assembly, res2.Assembly)
}

func TestAnalyzeSymbolNotFound(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "testbin")
	require.NoError(t, os.WriteFile(binPath, []byte("test"), 0o644))
	cacheDir := filepath.Join(dir, "cache")

	fr := &fakeRunner{
		responses: map[string]string{
			"nm -n " + binPath: "0000000000012345 t _bar\n",
		},
	}

	cfg := config.ReAnalysisConfig{CacheDir: cacheDir, TimeoutSec: 5}
	r := newLocalRunnerWithFake(t, cfg, fr)

	_, err := r.Analyze(context.Background(), AnalysisRequest{
		BinaryPath:     binPath,
		FunctionSymbol: "foo",
		Build:          "testbuild",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "symbol \"foo\" not found")
}
