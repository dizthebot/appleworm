package integrity

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/types"
)

func TestAssessAgentResultPathWithSpaces(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "Archive Utility.app", "Contents", "MacOS", "Archive Utility")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("binary"), 0o644); err != nil {
		t.Fatal(err)
	}

	result := &types.AgentResult{
		Status: "completed",
		Findings: []types.AgentFinding{{
			ID:          "f1",
			Description: "valid app bundle path",
			Evidence:    "CMD: file " + path + "\nPATH: " + path + "\nOUTPUT: Mach-O",
		}},
	}

	for _, issue := range AssessAgentResult(result, Options{VerifyPaths: true}) {
		if issue.Type == "fabricated_path" {
			t.Fatalf("path with spaces flagged as fabricated: %+v", issue)
		}
	}
}
