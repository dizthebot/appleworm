package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func worktreeTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func worktreeTestRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	worktreeTestGit(t, root, "init", "-q", "-b", "main")
	if err := os.MkdirAll(filepath.Join(root, "runner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "runner", "a.mjs"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	worktreeTestGit(t, root, "add", "-A")
	worktreeTestGit(t, root, "commit", "-qm", "base")
	return root
}

// An overseer-owned linked worktree parked inside the runtime root is a workspace, not dirty source. The rule keys on git's own
// two-way worktree pointer, so every look-alike must keep counting as dirt.
func TestLinkedWorktreeStatusPathRecognizesOnlyRealLinkedWorktrees(t *testing.T) {
	root := worktreeTestRepo(t)
	worktreeTestGit(t, root, "worktree", "add", "-q", "--detach", filepath.Join(root, ".overseer-owned-chain"))
	worktreeTestGit(t, root, "worktree", "add", "-q", "-b", "overseer/x", filepath.Join(root, "work", "overseer-x"))

	for _, rel := range []string{".overseer-owned-chain", ".overseer-owned-chain/", "./.overseer-owned-chain/", "work/overseer-x/"} {
		if !linkedWorktreeStatusPath(root, rel) {
			t.Fatalf("%q is a real linked worktree of the checkout and must not count as source", rel)
		}
	}
	if !linkedWorktreeStatusPath(filepath.Join(root, "."), ".overseer-owned-chain/") {
		t.Fatal("absolute root with dot must recognize a linked worktree")
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	if !linkedWorktreeStatusPath(".", ".overseer-owned-chain/") {
		t.Fatal("relative runtime root must recognize a linked worktree")
	}

	// Plain untracked directory: still dirt.
	if err := os.MkdirAll(filepath.Join(root, "scratch"), 0o755); err != nil {
		t.Fatal(err)
	}
	if linkedWorktreeStatusPath(root, "scratch/") {
		t.Fatal("a plain untracked directory is not a worktree")
	}

	// Forged .git file naming a real admin dir: the back-pointer names a different .git file, so it does not qualify.
	admin := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(readTestFile(t, filepath.Join(root, ".overseer-owned-chain", ".git"))), "gitdir:"))
	if err := os.MkdirAll(filepath.Join(root, "forged"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "forged", ".git"), []byte("gitdir: "+admin+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if linkedWorktreeStatusPath(root, "forged/") {
		t.Fatal("a forged .git file must not be mistaken for a linked worktree")
	}

	// A worktree of ANOTHER repository sitting inside this root belongs to somebody else's object store.
	other := worktreeTestRepo(t)
	worktreeTestGit(t, other, "worktree", "add", "-q", "--detach", filepath.Join(root, "foreign-wt"))
	if linkedWorktreeStatusPath(root, "foreign-wt/") {
		t.Fatal("a worktree of a different repository is not a worktree of this checkout")
	}

	// A .git directory (a nested clone), a missing path, and escapes are all rejected.
	worktreeTestGit(t, root, "init", "-q", "-b", "main", filepath.Join(root, "nested-clone"))
	for _, rel := range []string{"nested-clone/", "does-not-exist/", "", "../outside/", "/etc/"} {
		if linkedWorktreeStatusPath(root, rel) {
			t.Fatalf("%q must not be classified as a linked worktree", rel)
		}
	}
}

func TestRuntimeDirtyFilterTreatsLinkedWorktreeAsNonSourceButKeepsRealDirt(t *testing.T) {
	root := worktreeTestRepo(t)
	worktreeTestGit(t, root, "worktree", "add", "-q", "--detach", filepath.Join(root, ".overseer-owned-chain"))
	if err := os.MkdirAll(filepath.Join(root, "scratch"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "scratch", "x"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "runner", "a.mjs"), []byte("a edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	status := worktreeTestGit(t, root, "status", "--porcelain")
	if !strings.Contains(status, "?? .overseer-owned-chain/") {
		t.Fatalf("fixture must reproduce the live status row, got:\n%s", status)
	}

	got := filteredRuntimeGitStatusLinesAt(root, status)
	want := []string{"M runner/a.mjs", "?? scratch/"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("worktree row must drop and real dirt must stay: got %#v want %#v", got, want)
	}

	// Without a root the pure-text path keeps the worktree row (it cannot read the pointers), so the old callers are unchanged.
	if text := filteredRuntimeGitStatusLines(status); len(text) != 3 {
		t.Fatalf("root-less filter must not guess: got %#v", text)
	}

	// Opposite edge: a TRACKED path that merely looks like a worktree row is never dropped (only untracked rows qualify).
	if rows := filteredRuntimeGitStatusLinesAt(root, " M .overseer-owned-chain\n"); len(rows) != 1 {
		t.Fatalf("a modified tracked path must stay dirty, got %#v", rows)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
