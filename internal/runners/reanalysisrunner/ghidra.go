package reanalysisrunner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/config"
)

// ghidraRunner implements Runner using Ghidra's headless analyzer.
type ghidraRunner struct {
	cfg        config.ReAnalysisConfig
	dispatcher *Dispatcher
	run        commandRunner
}

// NewGhidraRunner returns a Ghidra-backed Runner.
func NewGhidraRunner(cfg config.ReAnalysisConfig) Runner {
	return &ghidraRunner{
		cfg:        cfg,
		dispatcher: NewDispatcher(),
		run:        execCommandRunner{},
	}
}

// Analyze runs Ghidra headless against the requested binary/function.
func (r *ghidraRunner) Analyze(ctx context.Context, req AnalysisRequest) (AnalysisResult, error) {
	res := AnalysisResult{
		Binary:      req.BinaryPath,
		Function:    req.FunctionSymbol,
		Address:     req.FunctionAddress,
		Provider:    "ghidra",
		Limitations: []string{},
	}

	if err := r.dispatcher.Dispatch(PreExecuteEvent{Event: Event{Type: EventPreExecute, Request: req}}); err != nil {
		return res, err
	}

	if strings.TrimSpace(req.BinaryPath) == "" {
		return res, errors.New("binary_path is required")
	}
	absBinary, err := filepath.Abs(req.BinaryPath)
	if err != nil {
		return res, fmt.Errorf("binary path resolution failed: %w", err)
	}
	req.BinaryPath = absBinary
	if _, err := os.Stat(req.BinaryPath); err != nil {
		return res, fmt.Errorf("binary not accessible: %w", err)
	}
	if strings.TrimSpace(req.FunctionSymbol) == "" && strings.TrimSpace(req.FunctionAddress) == "" {
		return res, errors.New("function_symbol or function_address is required")
	}

	headless, ghidraHome, err := r.findHeadless()
	if err != nil {
		res.Limitations = append(res.Limitations, "ghidra not available: "+err.Error())
		return res, err
	}
	if err := r.javaPreflight(ctx); err != nil {
		res.Limitations = append(res.Limitations, "java/jdk preflight failed: "+err.Error())
		return res, err
	}
	pyGhidra, usePyGhidra, err := r.findPyGhidra(ghidraHome)
	if err != nil {
		res.Limitations = append(res.Limitations, "pyghidra not available: "+err.Error())
		return res, err
	}

	if cached, ok := readCache(r.cfg.CacheDir, req); ok {
		cached.Limitations = append(cached.Limitations, "served from local cache")
		return cached, nil
	}

	target := req.FunctionSymbol
	if strings.TrimSpace(target) == "" {
		target = req.FunctionAddress
	}

	projectDir, err := r.projectDir()
	if err != nil {
		res.Limitations = append(res.Limitations, "project dir error: "+err.Error())
		return res, err
	}
	defer os.RemoveAll(projectDir)

	scriptDir := r.scriptDir()
	scriptName := r.scriptName()
	if _, err := os.Stat(filepath.Join(scriptDir, scriptName)); err != nil {
		res.Limitations = append(res.Limitations, scriptName+" not found in "+scriptDir)
		return res, fmt.Errorf("ghidra script missing: %w", err)
	}

	outPath := filepath.Join(projectDir, "result.json")

	args := []string{
		projectDir,
		"TempProject",
		"-import", req.BinaryPath,
		"-scriptPath", scriptDir,
		"-postScript", scriptName,
		req.BinaryPath,
		target,
		outPath,
		"-deleteProject",
	}

	if usePyGhidra {
		args = append([]string{
			"-m", "pyghidra.ghidra_launch",
			"--install-dir", ghidraHome,
			"ghidra.app.util.headless.AnalyzeHeadless",
		}, args...)
	}

	if err := r.dispatcher.Dispatch(ExecuteEvent{Event: Event{Type: EventExecute, Request: req}}); err != nil {
		return res, err
	}

	ctx, cancel := context.WithTimeout(ctx, r.timeout())
	defer cancel()

	cmdEnv := os.Environ()
	cmdEnv = append(cmdEnv, "GHIDRA_HEADLESS_MAXMEM="+r.maxMem())

	cmdName := headless
	if usePyGhidra {
		cmdName = pyGhidra
	}
	_, runErr := r.run.RunWithEnv(ctx, cmdName, cmdEnv, args...)
	if runErr != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		// Headless can return non-zero even when the script succeeded; rely on
		// output file existence.
	}

	data, readErr := os.ReadFile(outPath)
	if readErr != nil {
		if runErr != nil {
			res.Limitations = append(res.Limitations, "ghidra headless failed: "+runErr.Error())
		}
		res.Limitations = append(res.Limitations, "no output JSON from Ghidra script")
		return res, fmt.Errorf("read ghidra output: %w", readErr)
	}

	if err := json.Unmarshal(data, &res); err != nil {
		res.Limitations = append(res.Limitations, "failed to parse Ghidra JSON")
		return res, fmt.Errorf("parse ghidra output: %w", err)
	}

	if err := r.dispatcher.Dispatch(PostExecuteEvent{Event: Event{Type: EventPostExecute, Request: req}, Result: &res}); err != nil {
		return res, err
	}

	_ = writeCache(r.cfg.CacheDir, req, res)

	r.dispatcher.Dispatch(ResultEvent{Event: Event{Type: EventResult, Request: req}, Result: res})
	return res, nil
}

func (r *ghidraRunner) timeout() time.Duration {
	if r.cfg.GhidraTimeoutSec > 0 {
		return time.Duration(r.cfg.GhidraTimeoutSec) * time.Second
	}
	return 600 * time.Second
}

func (r *ghidraRunner) maxMem() string {
	if r.cfg.GhidraMaxMem != "" {
		return r.cfg.GhidraMaxMem
	}
	return "8G"
}

func (r *ghidraRunner) javaPreflight(ctx context.Context) error {
	javaBin := "java"
	if home := strings.TrimSpace(os.Getenv("JAVA_HOME")); home != "" {
		javaBin = filepath.Join(home, "bin", "java")
	}
	out, err := r.run.Run(ctx, javaBin, "-version")
	if err != nil {
		return fmt.Errorf("java -version failed: %w (output: %s)", err, strings.TrimSpace(out))
	}
	outLower := strings.ToLower(out)
	if strings.Contains(outLower, "sigbus") || strings.Contains(outLower, "fatal error") || strings.Contains(outLower, "jvm crash") {
		return fmt.Errorf("java runtime is crashing; check JAVA_HOME and JDK installation (output: %s)", strings.TrimSpace(out))
	}
	return nil
}

func (r *ghidraRunner) findHeadless() (string, string, error) {
	if bin := strings.TrimSpace(r.cfg.GhidraHeadlessBin); bin != "" {
		if _, err := os.Stat(bin); err == nil {
			return bin, r.ghidraHomeFromBin(bin), nil
		}
		if lp, err := exec.LookPath(bin); err == nil {
			return lp, r.ghidraHomeFromBin(lp), nil
		}
		return "", "", fmt.Errorf("configured GhidraHeadlessBin not found: %s", bin)
	}
	candidates := []string{
		filepath.Join(r.cfg.GhidraHome, "support", "analyzeHeadless"),
	}
	if env := strings.TrimSpace(os.Getenv("GHIDRA_HOME")); env != "" {
		candidates = append(candidates, filepath.Join(env, "support", "analyzeHeadless"))
	}
	candidates = append(candidates,
		"/Applications/Ghidra.app/Contents/Resources/ghidra/support/analyzeHeadless",
		"analyzeHeadless",
	)
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if lp, err := exec.LookPath(c); err == nil {
			return lp, r.ghidraHomeFromBin(lp), nil
		}
		if _, err := os.Stat(c); err == nil {
			return c, r.ghidraHomeFromBin(c), nil
		}
	}
	return "", "", errors.New("analyzeHeadless not found; set GHIDRA_HOME or GhidraHeadlessBin")
}

func (r *ghidraRunner) ghidraHomeFromBin(bin string) string {
	// bin is expected to be <ghidra_home>/support/analyzeHeadless.
	dir := filepath.Dir(bin)
	if filepath.Base(dir) == "support" {
		return filepath.Dir(dir)
	}
	return ""
}

func (r *ghidraRunner) findPyGhidra(ghidraHome string) (string, bool, error) {
	if bin := strings.TrimSpace(r.cfg.GhidraPyGhidraBin); bin != "" {
		if _, err := os.Stat(bin); err == nil {
			return bin, true, nil
		}
		if lp, err := exec.LookPath(bin); err == nil {
			return lp, true, nil
		}
		return "", false, fmt.Errorf("configured GhidraPyGhidraBin not found: %s", bin)
	}
	if env := strings.TrimSpace(os.Getenv("APPLEWORM_GHIDRA_PYTHON")); env != "" {
		if _, err := os.Stat(env); err == nil {
			return env, true, nil
		}
		if lp, err := exec.LookPath(env); err == nil {
			return lp, true, nil
		}
		return "", false, fmt.Errorf("APPLEWORM_GHIDRA_PYTHON not found: %s", env)
	}
	// If the script is Python and we can discover a pyghidra-capable interpreter, use it.
	if strings.HasSuffix(r.scriptName(), ".py") {
		candidates := []string{}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidates = append(candidates, filepath.Join(home, ".pyghidra-venv", "bin", "python"))
		}
		candidates = append(candidates, "python3.13", "python3.12", "python3.11", "python3")
		for _, c := range candidates {
			if c == "" {
				continue
			}
			lp, err := exec.LookPath(c)
			if err != nil {
				continue
			}
			if r.hasPyGhidra(lp, ghidraHome) {
				return lp, true, nil
			}
		}
	}
	return "", false, nil
}

func (r *ghidraRunner) hasPyGhidra(python, ghidraHome string) bool {
	_, err := r.run.Run(context.Background(), python, "-c", "import pyghidra")
	return err == nil
}

func (r *ghidraRunner) projectDir() (string, error) {
	base := r.cfg.GhidraProjectDir
	if strings.TrimSpace(base) == "" {
		base = filepath.Join(cacheDir(r.cfg.CacheDir), "ghidra-projects")
		// Ghidra rejects project path components that start with '.', including
		// the default .cache directory. Fall back to a non-hidden work dir.
		if hasDotComponent(base) {
			base = "appleworm-re-ghidra-projects"
		}
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(absBase, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(absBase, "ghidra-project-*")
}

// hasDotComponent reports whether any path component starts with '.'.
func hasDotComponent(p string) bool {
	for _, part := range strings.Split(filepath.Clean(p), string(filepath.Separator)) {
		if strings.HasPrefix(part, ".") {
			return true
		}
	}
	return false
}

func (r *ghidraRunner) scriptDir() string {
	if strings.TrimSpace(r.cfg.GhidraScriptPath) != "" {
		return r.cfg.GhidraScriptPath
	}
	return "scripts/ghidra"
}

func (r *ghidraRunner) scriptName() string {
	if strings.TrimSpace(r.cfg.GhidraScriptName) != "" {
		return r.cfg.GhidraScriptName
	}
	return "ExportFunction.py"
}
