package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistRegressionStdout(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(cwd)
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	if p := persistRegressionStdout("lead/x", "26C91", "   "); p != "" {
		t.Fatalf("blank rawLog should persist nothing, got %q", p)
	}

	p := persistRegressionStdout("root-SIP-via/PackageKit sip:p", "26C91", "ORACLE_VALID=1\nFSU_UNLINK=93\n")
	if p == "" {
		t.Fatal("expected a persisted path for non-empty rawLog")
	}
	if strings.ContainsAny(filepath.Base(p), "/ :") {
		t.Fatalf("lead not sanitized in filename: %s", filepath.Base(p))
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read persisted file: %v", err)
	}
	if !strings.Contains(string(b), "ORACLE_VALID=1") || !strings.Contains(string(b), "FSU_UNLINK=93") {
		t.Fatalf("persisted file missing side-effect content: %q", string(b))
	}
}
