package learning

import (
	"os"
	"path/filepath"
	"testing"
)

// SnapshotCrashEvidence copies a cited crash IPS into the durable store under DataRoot(). The runtime
// DataRoot is the repo-relative "data/learning", so the evidence path an observe row carries is
// "data/learning/crash-evidence/<hash>-<name>.ips" -- which crashIPSProves' "/"-or-"work/" prose guard
// rejected before any verdict logic ran (live 2026-12-13: 23 distinct non-harness victim crashes, 21
// controlled-write-candidates and a kernel panic, downgraded as "no runtime artifact").
func useRelativeDataRoot(t *testing.T) {
	t.Helper()
	old := DataRoot()
	t.Chdir(t.TempDir())
	SetDataRoot("data/learning")
	t.Cleanup(func() { SetDataRoot(old) })
}

func TestCrashIPSProvesAdmitsRelativeCrashEvidenceStore(t *testing.T) {
	src := writeFixtureIPS(t, "coresymbolicationd-oobread.ips", privilegedOOBReadIPSFixture)
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if !crashIPSProves(src, "0x0") {
		t.Fatal("fixture precondition: the absolute-path artifact must prove")
	}
	useRelativeDataRoot(t)
	snap := SnapshotCrashEvidence(src, raw)
	if filepath.IsAbs(snap) || filepath.Dir(snap) != filepath.Join("data", "learning", "crash-evidence") {
		t.Fatalf("precondition: want a repo-relative store path, got %q", snap)
	}
	if !crashIPSProves(snap, "0x0") {
		t.Fatalf("crashIPSProves(%q) = false; a snapshotted artifact in the durable crash-evidence store must prove exactly like its source", snap)
	}
}

func TestCrashIPSProvesStillRejectsRelativePathsOutsideTheStore(t *testing.T) {
	src := writeFixtureIPS(t, "coresymbolicationd-oobread.ips", privilegedOOBReadIPSFixture)
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	useRelativeDataRoot(t)
	for _, rel := range []string{"data/learning/other/x.ips", "tmp/x.ips", "data/learning/crash-evidence-old/x.ips"} {
		if err := os.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rel, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if crashIPSProves(rel, "0x0") {
			t.Fatalf("crashIPSProves(%q) = true; only the durable store (or absolute / work/ paths) is admitted", rel)
		}
	}
	if crashIPSProves("victim crashed with FAR 0x4141 in deflate", "0x4141414141") {
		t.Fatal("prose evidence must never prove")
	}
}
