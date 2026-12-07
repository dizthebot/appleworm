package reanalysisrunner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/config"
)

// commandRunner abstracts shelling out so tests can inject canned output.
type commandRunner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
	RunWithEnv(ctx context.Context, name string, env []string, args ...string) (string, error)
}

// execCommandRunner is the real command runner.
type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (execCommandRunner) RunWithEnv(ctx context.Context, name string, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// localRunner implements Runner using on-box tools: otool, nm, strings, ipsw.
type localRunner struct {
	cfg        config.ReAnalysisConfig
	dispatcher *Dispatcher
	run        commandRunner
}

// NewLocalRunner returns a local-tool-backed Runner.
func NewLocalRunner(cfg config.ReAnalysisConfig) Runner {
	return &localRunner{
		cfg:        cfg,
		dispatcher: NewDispatcher(),
		run:        execCommandRunner{},
	}
}

// Analyze runs the local RE pipeline for a single function.
func (r *localRunner) Analyze(ctx context.Context, req AnalysisRequest) (AnalysisResult, error) {
	res := AnalysisResult{
		Binary:      req.BinaryPath,
		Function:    req.FunctionSymbol,
		Address:     req.FunctionAddress,
		Provider:    "local",
		Limitations: defaultLimitations(),
	}

	if err := r.dispatcher.Dispatch(PreExecuteEvent{Event: Event{Type: EventPreExecute, Request: req}}); err != nil {
		return res, err
	}

	if strings.TrimSpace(req.BinaryPath) == "" {
		return res, errors.New("binary_path is required")
	}
	if _, err := os.Stat(req.BinaryPath); err != nil {
		return res, fmt.Errorf("binary not accessible: %w", err)
	}
	if strings.TrimSpace(req.FunctionSymbol) == "" && strings.TrimSpace(req.FunctionAddress) == "" {
		return res, errors.New("function_symbol or function_address is required")
	}

	if cached, ok := readCache(r.cfg.CacheDir, req); ok {
		cached.Limitations = append(cached.Limitations, "served from local cache")
		return cached, nil
	}

	ctx, cancel := context.WithTimeout(ctx, r.timeout())
	defer cancel()

	isCache := isDyldSharedCache(req.BinaryPath)

	// Resolve symbol → address.
	addr := req.FunctionAddress
	if strings.TrimSpace(addr) == "" {
		var err error
		if isCache {
			addr, err = r.symbolAddressCache(ctx, req.BinaryPath, req.FunctionSymbol)
		} else {
			addr, err = r.symbolAddressMachO(ctx, req.BinaryPath, req.FunctionSymbol)
		}
		if err != nil {
			res.Limitations = append(res.Limitations, "symbol resolution failed: "+err.Error())
			return res, fmt.Errorf("resolve %q: %w", req.FunctionSymbol, err)
		}
		res.Address = addr
	}

	// Disassemble.
	if err := r.dispatcher.Dispatch(ExecuteEvent{Event: Event{Type: EventExecute, Request: req}}); err != nil {
		return res, err
	}

	var assembly []string
	var err error
	if isCache {
		assembly, err = r.disassembleCache(ctx, req.BinaryPath, addr)
	} else {
		assembly, err = r.disassembleMachO(ctx, req.BinaryPath, req.FunctionSymbol)
	}
	if err != nil {
		res.Limitations = append(res.Limitations, "disassembly failed: "+err.Error())
		return res, fmt.Errorf("disassemble: %w", err)
	}
	res.Assembly = assembly

	// Basic strings (best-effort; not cross-referenced).
	stringsOut, _ := r.runStrings(ctx, req.BinaryPath)
	res.Strings = stringsOut

	res.TrustedFieldCandidates = extractCandidates(assembly)

	if err := r.dispatcher.Dispatch(PostExecuteEvent{Event: Event{Type: EventPostExecute, Request: req}, Result: &res}); err != nil {
		return res, err
	}

	_ = writeCache(r.cfg.CacheDir, req, res)

	r.dispatcher.Dispatch(ResultEvent{Event: Event{Type: EventResult, Request: req}, Result: res})
	return res, nil
}

func (r *localRunner) timeout() time.Duration {
	if r.cfg.TimeoutSec > 0 {
		return time.Duration(r.cfg.TimeoutSec) * time.Second
	}
	return 60 * time.Second
}

func defaultLimitations() []string {
	return []string{
		"callers not implemented in local provider",
		"callees not implemented in local provider",
		"xrefs not implemented in local provider",
		"strings are not cross-referenced to instructions",
		"trusted-field candidates are heuristic only",
	}
}

func isDyldSharedCache(path string) bool {
	base := filepath.Base(path)
	if strings.Contains(base, "dyld_shared_cache") {
		return true
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	hdr := make([]byte, 16)
	if _, err := f.Read(hdr); err != nil {
		return false
	}
	magic := string(hdr[:4])
	return magic == "dyld"
}

var nmAddrLine = regexp.MustCompile(`^\s*([0-9a-fA-F]+)\s+\S\s+(.+)$`)

// instructionLineRe matches an otool line for an extracted Mach-O that does
// not include a colon after the address: "000000018d657540\tpacibsp".
var instructionLineRe = regexp.MustCompile(`^[0-9a-fA-F]{8,}[[:space:]]+\S+`)

func (r *localRunner) symbolAddressMachO(ctx context.Context, binary, symbol string) (string, error) {
	out, err := r.run.Run(ctx, toolPath(r.cfg.NMBin, "nm"), "-n", binary)
	if err != nil && out == "" {
		return "", err
	}
	// Prefer exact match on the mangled/unnamed symbol.
	target := symbol
	if !strings.HasPrefix(target, "_") {
		target = "_" + target
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		m := nmAddrLine.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		addr, name := m[1], m[2]
		if name == target {
			return "0x" + strings.ToLower(addr), nil
		}
	}
	return "", fmt.Errorf("symbol %q not found in %s", symbol, binary)
}

var addrFromOutput = regexp.MustCompile(`0x[0-9a-fA-F]+`)

func (r *localRunner) symbolAddressCache(ctx context.Context, cache, symbol string) (string, error) {
	bin := toolPath(r.cfg.IPSWBin, "ipsw")
	if env := strings.TrimSpace(os.Getenv("APPLEWORM_IPSW_BIN")); env != "" && r.cfg.IPSWBin == "" {
		bin = env
	}
	out, err := r.run.Run(ctx, bin, "dyld", "symaddr", cache, symbol)
	if err != nil && out == "" {
		return "", err
	}
	m := addrFromOutput.FindString(out)
	if m == "" {
		return "", fmt.Errorf("no address in ipsw output for %q", symbol)
	}
	return strings.ToLower(m), nil
}

func (r *localRunner) disassembleMachO(ctx context.Context, binary, symbol string) ([]string, error) {
	target := symbol
	if !strings.HasPrefix(target, "_") {
		target = "_" + target
	}
	// Use awk to carve out the function from otool -tV output. This avoids
	// parsing the entire framework in Go, which is exactly the stall the
	// macos-re-proof-workflow skill warns about. Both `symbol:` and
	// `address <symbol>:` label styles are handled by using a literal index.
	targetLabel := target + ":"
	script := fmt.Sprintf(`%s -tV %s | awk -v sym=%s 'BEGIN{slen=length(sym)} index($0, sym)==1{p=1;next} p && /^[A-Za-z0-9_].*:/{exit} p'`,
		shellQuoteArg(toolPath(r.cfg.OToolBin, "otool")), shellQuoteArg(binary), shellQuoteArg(targetLabel))
	out, err := r.run.Run(ctx, "/bin/sh", "-c", script)
	if err != nil && out == "" {
		return nil, err
	}
	lines := parseAssemblyLines(out)
	if len(lines) == 0 {
		return nil, fmt.Errorf("no assembly extracted for %q", symbol)
	}
	return lines, nil
}

func (r *localRunner) disassembleCache(ctx context.Context, cache, address string) ([]string, error) {
	scriptPath := filepath.Join("scripts", "ipsw-bounded-disass.sh")
	if _, err := os.Stat(scriptPath); err != nil {
		return nil, fmt.Errorf("ipsw-bounded-disass.sh not found at %s", scriptPath)
	}
	count := 256
	out, err := r.run.Run(ctx, scriptPath, cache, address, strconv.Itoa(count))
	if err != nil && out == "" {
		return nil, err
	}
	lines := parseAssemblyLines(out)
	if len(lines) == 0 {
		return nil, fmt.Errorf("no assembly extracted for %s", address)
	}
	return lines, nil
}

func (r *localRunner) runStrings(ctx context.Context, binary string) ([]string, error) {
	out, err := r.run.Run(ctx, toolPath(r.cfg.StringsBin, "strings"), "-a", binary)
	if err != nil && out == "" {
		return nil, err
	}
	var res []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 4 || len(line) > 128 {
			continue
		}
		// Skip pure hex blobs.
		if isHexString(line) {
			continue
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		res = append(res, line)
		if len(res) >= 200 {
			break
		}
	}
	return res, nil
}

func parseAssemblyLines(out string) []string {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Drop section headers and summary lines from ipsw.
		if strings.HasPrefix(line, "Segment:") || strings.HasPrefix(line, "Section:") || strings.HasPrefix(line, "File:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		// Drop symbol labels such as "0000000000012345 <_foo>:".
		if strings.HasPrefix(fields[1], "<") || strings.HasSuffix(fields[1], ">:") {
			continue
		}
		// Require either a colon (ipsw/otool on dyld cache) or a leading
		// address token (otool on extracted Mach-O).
		if !strings.Contains(line, ":") && !instructionLineRe.MatchString(line) {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

var hexOnly = regexp.MustCompile(`^[0-9a-fA-F]+$`)

func isHexString(s string) bool {
	// A printable string that is only hex is likely not meaningful text.
	return hexOnly.MatchString(s) && len(s) >= 8
}

var loadOffsetRe = regexp.MustCompile(`(?i)\b(ldr[bh]?|ldp)\s+\w+,\s*\[.*?#(0x[0-9a-fA-F]+|\d+)\]`)

func extractCandidates(assembly []string) []TrustedFieldCandidate {
	var candidates []TrustedFieldCandidate
	seen := make(map[string]bool)
	for _, line := range assembly {
		m := loadOffsetRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		op, offset := m[1], m[2]
		width := 4
		switch strings.ToLower(op) {
		case "ldrb":
			width = 1
		case "ldrh":
			width = 2
		case "ldp":
			width = 8
		}
		name := "offset_" + offset
		if seen[name] {
			continue
		}
		seen[name] = true
		candidates = append(candidates, TrustedFieldCandidate{
			Name:       name,
			Offset:     offset,
			Width:      width,
			Feeds:      "load",
			SourceLine: line,
		})
		if len(candidates) >= 20 {
			break
		}
	}
	return candidates
}

func shellQuoteArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func toolPath(cfgValue, fallback string) string {
	if strings.TrimSpace(cfgValue) != "" {
		return cfgValue
	}
	return fallback
}
