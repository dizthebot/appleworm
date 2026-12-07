// Command appleworm-re performs structured static analysis of an Apple binary and
// prints an AnalysisResult JSON. It is the CLI front-end for the
// reanalysisrunner seam.
//
// Build: go build -o bin/appleworm-re ./cmd/appleworm-re
//
// Usage examples:
//   appleworm-re -binary /System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO -function read_webp_chunk_header -build 25G72
//   appleworm-re -provider ghidra -binary ./-/ImageIO_extracted/ImageIO -function __ZN19AppleJPEGReadPlugin10initializeEP13IIODictionary -build pilot
//   cat request.json | appleworm-re -spec -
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
	"github.com/hazcod/appleworm/internal/runners/reanalysisrunner"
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

func main() {
	var (
		specPath   = flag.String("spec", "", "AnalysisRequest JSON file (default: read stdin)")
		binaryPath = flag.String("binary", "", "path to target binary or dyld shared cache")
		function   = flag.String("function", "", "function symbol to analyze")
		address    = flag.String("address", "", "hex function address (used when symbol is unavailable)")
		build      = flag.String("build", "", "target build string for cache namespacing")
		provider   = flag.String("provider", "", "reanalysis provider: local|ghidra")
		cacheDir   = flag.String("cache-dir", "", "cache directory (default .cache/appleworm-re)")
		timeout    = flag.Int("timeout", envInt("APPLEWORM_RE_TIMEOUT", 60), "analysis timeout in seconds")
	)
	flag.Parse()

	var raw []byte
	var err error
	if *specPath == "" && isTerminalStdin() {
		// No stdin and no spec path; flags must be enough.
		raw = nil
	} else if *specPath == "-" || (*specPath == "" && !isTerminalStdin()) {
		raw, err = io.ReadAll(os.Stdin)
	} else if *specPath != "" {
		raw, err = os.ReadFile(*specPath)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "appleworm-re: read spec:", err)
		os.Exit(2)
	}

	var req reanalysisrunner.AnalysisRequest
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			fmt.Fprintln(os.Stderr, "appleworm-re: parse spec:", err)
			os.Exit(2)
		}
	}

	// Flags override spec fields.
	if *binaryPath != "" {
		req.BinaryPath = *binaryPath
	}
	if *function != "" {
		req.FunctionSymbol = *function
	}
	if *address != "" {
		req.FunctionAddress = *address
	}
	if *build != "" {
		req.Build = *build
	}
	if *provider != "" {
		req.ProviderHint = *provider
	}

	if strings.TrimSpace(req.BinaryPath) == "" {
		fmt.Fprintln(os.Stderr, "appleworm-re: -binary or spec.binary_path is required")
		os.Exit(2)
	}
	if strings.TrimSpace(req.FunctionSymbol) == "" && strings.TrimSpace(req.FunctionAddress) == "" {
		fmt.Fprintln(os.Stderr, "appleworm-re: -function or -address is required")
		os.Exit(2)
	}

	cfg := config.ReAnalysisConfig{
		Enabled:    true,
		Provider:   env("APPLEWORM_RE_PROVIDER", req.ProviderHint),
		CacheDir:   env("APPLEWORM_RE_CACHE_DIR", *cacheDir),
		IPSWBin:    env("APPLEWORM_IPSW_BIN", ""),
		OToolBin:   env("APPLEWORM_OTOOL_BIN", ""),
		StringsBin: env("APPLEWORM_STRINGS_BIN", ""),
		NMBin:      env("APPLEWORM_NM_BIN", ""),
		TimeoutSec: *timeout,
	}

	runner := reanalysisrunner.NewRunner(cfg)
	res, err := runner.Analyze(context.Background(), req)
	if err != nil {
		res.Limitations = append(res.Limitations, "analysis error: "+err.Error())
	}

	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	if err != nil {
		os.Exit(1)
	}
}

func isTerminalStdin() bool {
	stat, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) == os.ModeCharDevice
}
