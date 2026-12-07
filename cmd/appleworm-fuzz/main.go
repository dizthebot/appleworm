// Command appleworm-fuzz runs one structure-aware mutated batch through the real parser on the
// target and prints a FuzzBatchResult JSON. A crash is a Gate-0 runtime artifact,
// preserved under the crash dir. The skills/runner call this directly through the
// fuzzrunner seam.
//
// Build: go build -o bin/appleworm-fuzz ./cmd/appleworm-fuzz
// Target config via env: APPLEWORM_TARGET_HOST (default 127.0.0.1), APPLEWORM_TARGET_USER, APPLEWORM_SSH_KEY,
// APPLEWORM_SCRATCH, APPLEWORM_CRASHDIR.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/hazcod/appleworm/internal/runners/fuzzrunner"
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

// loadWitnessFile reads a symbolic/concolic witness from disk and turns the CLI
// field description into the structured WitnessFile the fuzz loop consumes.
func loadWitnessFile(path, fieldsRaw string, length int, endian, hint string, preserve int) (types.WitnessFile, error) {
	var wf types.WitnessFile
	if endian != "be" {
		endian = "le"
	}
	switch length {
	case 1, 2, 4, 8:
	default:
		return wf, fmt.Errorf("unsupported witness-length %d (must be 1,2,4,8)", length)
	}
	if fieldsRaw == "" {
		return wf, fmt.Errorf("-witness-fields is required when -witness is given")
	}

	body, err := os.ReadFile(path)
	if err != nil {
		return wf, err
	}
	wf.Name = filepath.Base(path)
	wf.ContentB64 = base64.StdEncoding.EncodeToString(body)
	wf.PreserveLead = preserve

	for _, p := range strings.Split(fieldsRaw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		off, err := strconv.Atoi(p)
		if err != nil {
			return wf, fmt.Errorf("invalid witness field offset %q: %w", p, err)
		}
		if off < 0 || off+length > len(body) {
			return wf, fmt.Errorf("witness field offset %d out of range for file length %d", off, len(body))
		}
		wf.Fields = append(wf.Fields, types.WitnessField{
			Offset: off,
			Length: length,
			Endian: endian,
			Hint:   hint,
		})
	}
	if len(wf.Fields) == 0 {
		return wf, fmt.Errorf("no valid witness field offsets parsed from %q", fieldsRaw)
	}
	return wf, nil
}

func main() {
	format := flag.String("format", "", "format family, e.g. exr|usd|png|gif")
	batch := flag.Int("batch", 1500, "mutated inputs per batch")
	round := flag.Int64("round", 1, "mutation RNG seed (increment each batch)")
	witnessPath := flag.String("witness", "", "path to a symbolic/concolic witness file to seed from")
	witnessFields := flag.String("witness-fields", "", "comma-separated byte offsets of the trusted field(s) to mutate")
	witnessLength := flag.Int("witness-length", 4, "field length in bytes (1/2/4/8)")
	witnessEndian := flag.String("witness-endian", "le", "field endianness: le or be")
	witnessHint := flag.String("witness-hint", "count", "field hint: count|size|index|width|height")
	witnessPreserve := flag.Int("witness-preserve", 8, "bytes at start of witness that must not be mutated (e.g. magic)")

	// Disasm-anchor flags required by CLAUDE.md Gate 1.
	anchorFunction := flag.String("anchor-function", "", "vulnerable leaf function from RE/disassembly")
	anchorOffset := flag.Int("anchor-offset", 0, "byte offset of the trusted field in the sample")
	anchorField := flag.String("anchor-field", "", "trusted field semantic: count|size|index|width|height")
	anchorStrategy := flag.String("anchor-strategy", "", "mutation strategy: interesting32-le|interesting32-be|text-digits")
	coverageTarget := flag.String("coverage-target", "", "specific branch/function/sink the batch must reach")
	replayOracle := flag.String("replay-oracle", "", "deterministic replay checker for any crash/witness")
	semanticOracle := flag.String("semantic-oracle", "", "optional domain-state oracle for non-crash bugs")
	readbackOracle := flag.String("readback-oracle", "", "optional readback command/API proving state or leak")
	seedSHA256 := flag.String("seed-sha256", "", "sha256 of the decoding seed or witness bytes")
	anchorSurface := flag.String("anchor-surface", "", "canonical surface name for project memory")
	flag.Parse()
	if *format == "" {
		fmt.Fprintln(os.Stderr, "appleworm-fuzz: -format required (see appleworm-fuzz formats)")
		os.Exit(2)
	}
	if strings.TrimSpace(*anchorFunction) == "" ||
		strings.TrimSpace(*anchorField) == "" ||
		strings.TrimSpace(*anchorStrategy) == "" ||
		strings.TrimSpace(*coverageTarget) == "" ||
		strings.TrimSpace(*replayOracle) == "" ||
		strings.TrimSpace(*seedSHA256) == "" {
		fmt.Fprintln(os.Stderr, "appleworm-fuzz: -anchor-function, -anchor-field, -anchor-strategy, -coverage-target, -replay-oracle, and -seed-sha256 are required (CLAUDE.md Gate 1)")
		os.Exit(2)
	}

	tspec := types.FuzzBatchSpec{Format: *format, BatchSize: *batch, Round: *round, SemanticOracle: *semanticOracle, ReadbackOracle: *readbackOracle}
	if *witnessPath != "" {
		wf, err := loadWitnessFile(*witnessPath, *witnessFields, *witnessLength, *witnessEndian, *witnessHint, *witnessPreserve)
		if err != nil {
			fmt.Fprintln(os.Stderr, "appleworm-fuzz: witness:", err)
			os.Exit(2)
		}
		tspec.WitnessFiles = []types.WitnessFile{wf}
	}

	spec := fuzzrunner.FuzzBatchSpec{
		FuzzBatchSpec: tspec,
		DisasmAnchor: fuzzrunner.DisasmAnchor{
			Function:         *anchorFunction,
			Offset:           *anchorOffset,
			TrustedField:     *anchorField,
			MutationStrategy: *anchorStrategy,
			CoverageTarget:   *coverageTarget,
			ReplayOracle:     *replayOracle,
			SemanticOracle:   *semanticOracle,
			ReadbackOracle:   *readbackOracle,
			SeedSHA256:       *seedSHA256,
			Surface:          *anchorSurface,
		},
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
	runner := fuzzrunner.NewLocalRunner(cfg)
	res, err := runner.RunBatch(context.Background(), spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "appleworm-fuzz:", err)
		os.Exit(1)
	}
	out, _ := json.MarshalIndent(res.FuzzBatchResult, "", "  ")
	fmt.Println(string(out))
}
