package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorBinarySourceParityRejectsStaleBinary(t *testing.T) {
	ok, detail := doctorBinarySourceParity(
		"e8d129be37de7c62f8433337e57adc33c83640bc",
		"3ab21010bac9822888ba0705fb59b70666926236",
	)
	if ok {
		t.Fatal("stale binary revision must not pass source parity")
	}
	for _, want := range []string{"binary=e8d129be37de", "source=3ab21010bac9", "go build -o bin/appleworm-mem"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail %q missing %q", detail, want)
		}
	}
}

func TestDoctorBinarySourceParityAcceptsExactRevision(t *testing.T) {
	const revision = "3ab21010bac9822888ba0705fb59b70666926236"
	ok, detail := doctorBinarySourceParity(revision, revision)
	if !ok {
		t.Fatalf("matching binary/source revisions must pass: %s", detail)
	}
	if !strings.Contains(detail, "binary/source=3ab21010bac9") {
		t.Fatalf("detail %q does not name matching revision", detail)
	}
}

func TestDoctorBinarySourceParityRejectsModifiedBuild(t *testing.T) {
	const revision = "3ab21010bac9822888ba0705fb59b70666926236"
	ok, detail := doctorBinarySourceParityWithState(revision, revision, true)
	if ok {
		t.Fatal("modified binary must not pass source parity")
	}
	if !strings.Contains(detail, "vcs.modified=true") {
		t.Fatalf("detail %q does not identify modified build", detail)
	}
}

func TestDoctorBinarySourceRevisionIgnoresDataOnlyCommits(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=APPLEWORM Test",
			"GIT_AUTHOR_EMAIL=appleworm-test@example.invalid",
			"GIT_COMMITTER_NAME=APPLEWORM Test",
			"GIT_COMMITTER_EMAIL=appleworm-test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-q")
	if err := os.MkdirAll(filepath.Join(repo, "cmd", "appleworm-mem"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "cmd", "appleworm-mem", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "cmd/appleworm-mem/main.go")
	runGit("commit", "-q", "-m", "source")
	sourceRevision := runGit("rev-parse", "HEAD")

	if err := os.MkdirAll(filepath.Join(repo, "data", "intel"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "data", "intel", "watchlist.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "data/intel/watchlist.json")
	runGit("commit", "-q", "-m", "data only")
	if head := runGit("rev-parse", "HEAD"); head == sourceRevision {
		t.Fatal("test setup did not create a newer data-only commit")
	}

	got := currentGitRevisionForPaths(repo, doctorBinarySourcePaths)
	if got != sourceRevision {
		t.Fatalf("source revision=%s, want source commit %s", got, sourceRevision)
	}
	ok, detail := doctorBinarySourceParity(sourceRevision, got)
	if !ok {
		t.Fatalf("data-only commit must not stale the Go binary: %s", detail)
	}
}

// TestDoctorBinarySourceRevisionIgnoresTestOnlyCommits pins the 2026-10-03 false-WARN:
// commit 3f5a38eb changed only internal/variantdiff/miss_fix_test.go, a file `go build`
// never compiles into bin/appleworm-mem, yet the build-relevant path set counted it and the
// parity check demanded a no-op rebuild. The *_test.go exclude must drop it; a real
// compiled .go change under the same tree must still bump the revision (opposite edge).
func TestDoctorBinarySourceRevisionIgnoresTestOnlyCommits(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=APPLEWORM Test",
			"GIT_AUTHOR_EMAIL=appleworm-test@example.invalid",
			"GIT_COMMITTER_NAME=APPLEWORM Test",
			"GIT_COMMITTER_EMAIL=appleworm-test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-q")
	if err := os.MkdirAll(filepath.Join(repo, "internal", "variantdiff"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "variantdiff", "diff.go"), []byte("package variantdiff\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "internal/variantdiff/diff.go")
	runGit("commit", "-q", "-m", "compiled source")
	buildRevision := runGit("rev-parse", "HEAD")

	// Test-only commit: must NOT advance the build-relevant source revision.
	if err := os.WriteFile(filepath.Join(repo, "internal", "variantdiff", "miss_fix_test.go"), []byte("package variantdiff\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "internal/variantdiff/miss_fix_test.go")
	runGit("commit", "-q", "-m", "test only")
	if head := runGit("rev-parse", "HEAD"); head == buildRevision {
		t.Fatal("test setup did not create a newer test-only commit")
	}

	got := currentGitRevisionForPaths(repo, doctorBinarySourcePaths)
	if got != buildRevision {
		t.Fatalf("test-only commit bumped source revision to %s, want compiled commit %s", got, buildRevision)
	}
	ok, detail := doctorBinarySourceParityForRepo(repo, buildRevision, got, false)
	if !ok {
		t.Fatalf("binary built at the compiled-source commit must not stale on a later test-only commit: %s", detail)
	}

	// Opposite edge: a real compiled .go change under internal/ MUST advance the revision,
	// so a genuinely stale binary is still caught.
	if err := os.WriteFile(filepath.Join(repo, "internal", "variantdiff", "image_admission.go"), []byte("package variantdiff\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "internal/variantdiff/image_admission.go")
	runGit("commit", "-q", "-m", "more compiled source")
	compiledRevision := runGit("rev-parse", "HEAD")

	got2 := currentGitRevisionForPaths(repo, doctorBinarySourcePaths)
	if got2 != compiledRevision {
		t.Fatalf("compiled .go commit did not advance source revision: got %s, want %s", got2, compiledRevision)
	}
	if ok, _ := doctorBinarySourceParityForRepo(repo, buildRevision, got2, false); ok {
		t.Fatal("binary predating a compiled-source commit must still fail parity")
	}
}

func TestDoctorBinarySourceParityAcceptsCleanBinaryDescendantOfSourceRevision(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=APPLEWORM Test",
			"GIT_AUTHOR_EMAIL=appleworm-test@example.invalid",
			"GIT_COMMITTER_NAME=APPLEWORM Test",
			"GIT_COMMITTER_EMAIL=appleworm-test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-q")
	if err := os.MkdirAll(filepath.Join(repo, "cmd", "appleworm-mem"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "cmd", "appleworm-mem", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "cmd/appleworm-mem/main.go")
	runGit("commit", "-q", "-m", "source")
	sourceRevision := runGit("rev-parse", "HEAD")

	if err := os.MkdirAll(filepath.Join(repo, "runner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "runner", "hunt.mjs"), []byte("export {};\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "runner/hunt.mjs")
	runGit("commit", "-q", "-m", "runner only")
	binaryRevision := runGit("rev-parse", "HEAD")

	ok, detail := doctorBinarySourceParityForRepo(repo, binaryRevision, sourceRevision, false)
	if !ok {
		t.Fatalf("clean binary built after unchanged Go source must pass: %s", detail)
	}
	if !strings.Contains(detail, "binary="+shortDoctorRevision(binaryRevision)) ||
		!strings.Contains(detail, "source="+shortDoctorRevision(sourceRevision)) {
		t.Fatalf("detail %q must name binary and source revisions", detail)
	}
}

// TestDoctorBinarySourceParityAcceptsModifiedBinaryDescendantOfSourceRevision pins the live
// 2026-07-31 case: the M2 runtime tree is always dirty with data files, memory snapshots, and
// skill edits. A binary built from a descendant commit that contains the relevant Go-source
// revision is correct even when vcs.modified=true. The old logic treated any dirty tree as a
// hard parity failure.
func TestDoctorBinarySourceParityAcceptsModifiedBinaryDescendantOfSourceRevision(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=APPLEWORM Test",
			"GIT_AUTHOR_EMAIL=appleworm-test@example.invalid",
			"GIT_COMMITTER_NAME=APPLEWORM Test",
			"GIT_COMMITTER_EMAIL=appleworm-test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-q")
	if err := os.MkdirAll(filepath.Join(repo, "cmd", "appleworm-mem"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "cmd", "appleworm-mem", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "cmd/appleworm-mem/main.go")
	runGit("commit", "-q", "-m", "source")
	sourceRevision := runGit("rev-parse", "HEAD")

	if err := os.MkdirAll(filepath.Join(repo, "runner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "runner", "hunt.mjs"), []byte("export {};\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "runner/hunt.mjs")
	runGit("commit", "-q", "-m", "runner only")
	binaryRevision := runGit("rev-parse", "HEAD")

	ok, detail := doctorBinarySourceParityForRepo(repo, binaryRevision, sourceRevision, true)
	if !ok {
		t.Fatalf("modified binary built after unchanged Go source must pass: %s", detail)
	}
	if !strings.Contains(detail, "vcs.modified=true") {
		t.Fatalf("detail %q must note the modified flag was tolerated", detail)
	}
}

func TestDoctorBinarySourceParityRejectsDivergentBinary(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=APPLEWORM Test",
			"GIT_AUTHOR_EMAIL=appleworm-test@example.invalid",
			"GIT_COMMITTER_NAME=APPLEWORM Test",
			"GIT_COMMITTER_EMAIL=appleworm-test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-q")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-q", "-m", "base")
	base := runGit("rev-parse", "HEAD")

	runGit("checkout", "-q", "-b", "source")
	if err := os.MkdirAll(filepath.Join(repo, "cmd", "appleworm-mem"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "cmd", "appleworm-mem", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "cmd/appleworm-mem/main.go")
	runGit("commit", "-q", "-m", "source")
	sourceRevision := runGit("rev-parse", "HEAD")

	runGit("checkout", "-q", "-b", "binary", base)
	if err := os.MkdirAll(filepath.Join(repo, "runner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "runner", "hunt.mjs"), []byte("export {};\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "runner/hunt.mjs")
	runGit("commit", "-q", "-m", "divergent binary")
	binaryRevision := runGit("rev-parse", "HEAD")

	ok, detail := doctorBinarySourceParityForRepo(repo, binaryRevision, sourceRevision, false)
	if ok {
		t.Fatalf("divergent binary must not pass source parity: %s", detail)
	}
}

func TestDoctorBinaryOnDiskReadyRejectsZeroByteBinary(t *testing.T) {
	root := t.TempDir()
	mkdir := func(rel string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mkdir("bin")
	// RED shape: a 0-byte chmod+x file satisfies -x and stat but fails exec ENOEXEC.
	bin := filepath.Join(root, "bin", "appleworm-mem")
	if err := os.WriteFile(bin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	ok, detail := doctorBinaryOnDiskReady(root)
	if ok {
		t.Fatalf("doctorBinaryOnDiskReady = true for a 0-byte binary, detail=%q", detail)
	}
	if !strings.Contains(detail, "0 bytes") {
		t.Fatalf("detail should name the 0-byte cause, got %q", detail)
	}

	// A non-empty executable is ready.
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, detail := doctorBinaryOnDiskReady(root); !ok {
		t.Fatalf("doctorBinaryOnDiskReady = false for a real binary, detail=%q", detail)
	}

	// Missing and non-executable are not ready.
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	if ok, _ := doctorBinaryOnDiskReady(root); ok {
		t.Fatal("doctorBinaryOnDiskReady = true for a missing binary")
	}
	if err := os.WriteFile(bin, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, _ := doctorBinaryOnDiskReady(root); ok {
		t.Fatal("doctorBinaryOnDiskReady = true for a non-executable binary")
	}
}

// A POISONED vnode passes every stat check (regular, non-empty, +x) but the kernel SIGKILLs the
// exec — AMFI `load code signature error 2`, exit 137 — while `codesign -v` still PASSES. A
// stat-only predicate reports READY forever and the launcher's self-heal never fires. The exec
// probe is the only thing that catches it. This shim reproduces the exact shape: a real,
// executable, non-empty file that kills itself with SIGKILL on every run.
func TestDoctorBinaryOnDiskReadyRejectsPoisonedVnode(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin", "appleworm-mem")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nkill -9 $$\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(bin)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Mode()&0o111 == 0 {
		t.Fatalf("precondition: poison shim should be a regular, non-empty, +x file (err=%v, info=%v)", err, info)
	}
	ok, detail := doctorBinaryOnDiskReady(root)
	if ok {
		t.Fatalf("doctorBinaryOnDiskReady = true for a poisoned vnode (stat passes, exec SIGKILLs), detail=%q", detail)
	}
	if !strings.Contains(detail, "exec-probe") {
		t.Fatalf("detail should name the exec-probe failure, got %q", detail)
	}
	if !strings.Contains(detail, "codesign") {
		t.Fatalf("detail should name the codesign heal, got %q", detail)
	}
}

// A healthy binary that exits 2 (the usage path does this when given an unknown/absent subcommand)
// is exec-healthy, not a crash: the probe must accept 0 and 2 and reject only real exec failures.
func TestDoctorBinaryExecProbeAcceptsHealthyExitCodes(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin", "appleworm-mem")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, detail := doctorBinaryOnDiskReady(root); !ok {
		t.Fatalf("doctorBinaryOnDiskReady = false for a healthy exit-2 binary, detail=%q", detail)
	}
	if err := os.WriteFile(bin, []byte("plain text, no shebang\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ok, detail := doctorBinaryOnDiskReady(root); ok {
		t.Fatalf("doctorBinaryOnDiskReady = true for an ENOEXEC text file, detail=%q", detail)
	}
}
