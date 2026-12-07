package fuzzrunner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hazcod/appleworm/internal/runners/shared"
)

// AnchorGate rejects fuzz batches that do not document the vulnerable function,
// the trusted field, and the mutation strategy. CLAUDE.md Gate 1 requires every
// batch to be disasm-anchored and structure-preserving; this listener enforces
// that structurally before any target mutation occurs.
func AnchorGate(event interface{}) error {
	ev, ok := event.(PreExecuteEvent)
	if !ok {
		return nil
	}
	anchor := ev.Spec.DisasmAnchor
	var missing []string
	if strings.TrimSpace(anchor.Function) == "" {
		missing = append(missing, "Function")
	}
	if strings.TrimSpace(anchor.TrustedField) == "" {
		missing = append(missing, "TrustedField")
	}
	if strings.TrimSpace(anchor.MutationStrategy) == "" {
		missing = append(missing, "MutationStrategy")
	}
	if strings.TrimSpace(anchor.CoverageTarget) == "" {
		missing = append(missing, "CoverageTarget")
	}
	if strings.TrimSpace(anchor.ReplayOracle) == "" {
		missing = append(missing, "ReplayOracle")
	}
	if strings.TrimSpace(anchor.SeedSHA256) == "" {
		missing = append(missing, "SeedSHA256")
	}
	if len(missing) == 0 {
		return nil
	}
	detail := fmt.Sprintf("missing disasm anchor: %s", strings.Join(missing, ", "))
	if surface := strings.TrimSpace(anchor.Surface); surface != "" {
		recordMissingAnchor(surface, detail)
	}
	return fmt.Errorf("%s", detail)
}

// recordMissingAnchor writes a project memory stub so the missing anchor is
// visible to the operator and to future self-audit passes. The file is advisory
// and does not block the rejection.
func recordMissingAnchor(surface, detail string) {
	name := "project_" + sanitizeKey(surface) + "_disasm_anchor.md"
	path := filepath.Join(anchorMemoryRoot(), "memory-snapshot", name)
	body := fmt.Sprintf("# %s disasm anchor (auto-recorded)\n\nStatus: **REJECTED** — %s\n\nFill in:\n- Function:\n- Offset:\n- TrustedField:\n- MutationStrategy:\n- CoverageTarget:\n- ReplayOracle:\n- SeedSHA256:\n- Surface: %s\n", surface, detail, surface)
	_ = shared.SecureWriteFile(path, []byte(body))
}

func anchorMemoryRoot() string {
	if root := strings.TrimSpace(os.Getenv("APPLEWORM_ROOT")); root != "" {
		return root
	}
	dir, err := os.Getwd()
	if err != nil {
		return "."
	}
	for {
		if fileExists(filepath.Join(dir, ".git")) || fileExists(filepath.Join(dir, "go.mod")) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "."
		}
		dir = parent
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
