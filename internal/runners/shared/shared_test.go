package shared

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSecureTempDir(t *testing.T) {
	root := t.TempDir()
	dir, err := SecureTempDir(root)
	if err != nil {
		t.Fatalf("SecureTempDir: %v", err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat temp dir: %v", err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("temp dir mode = %o, want 0700", fi.Mode().Perm())
	}
	if !strings.HasPrefix(dir, root) {
		t.Fatalf("temp dir %q not under root %q", dir, root)
	}
}

func TestSecureWriteFileExclusive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "file.txt")
	if err := SecureWriteFile(path, []byte("hello")); err != nil {
		t.Fatalf("SecureWriteFile: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(data) != "hello" {
		t.Fatalf("content = %q, want hello", string(data))
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %o, want 0600", fi.Mode().Perm())
	}
}

func TestSecureWriteFileDoesNotFollowSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test skipped on windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := SecureWriteFile(link, []byte("new")); err == nil {
		t.Fatalf("expected error writing through symlink, got nil")
	}
	data, _ := os.ReadFile(target)
	if string(data) != "old" {
		t.Fatalf("symlink target was overwritten: %q", string(data))
	}
}

func TestSecureRemoveUnlinksSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test skipped on windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := SecureRemove(link); err != nil {
		t.Fatalf("SecureRemove symlink: %v", err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("symlink still exists")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("symlink target was removed: %v", err)
	}
}

func TestSecureRemoveRecursesRealDir(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sub, "file"), []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := SecureRemove(sub); err != nil {
		t.Fatalf("SecureRemove dir: %v", err)
	}
	if _, err := os.Stat(sub); !os.IsNotExist(err) {
		t.Fatalf("dir still exists")
	}
}

func TestScrubEnv(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"API_KEY=secret",
		"GH_TOKEN=secret",
		"USER=user",
		"MY_PASSWORD=secret",
		"AWS_SECRET_ACCESS_KEY=secret",
	}
	out := ScrubEnv(in)
	for _, e := range out {
		if strings.Contains(e, "=secret") {
			t.Fatalf("secret leaked in env: %s", e)
		}
	}
	if len(out) != 2 {
		t.Fatalf("ScrubEnv returned %d entries, want 2: %v", len(out), out)
	}
}

func TestDisposeProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process signal test skipped on windows")
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	pid := cmd.Process.Pid
	start := time.Now()
	if err := DisposeProcess(cmd.Process); err != nil {
		t.Fatalf("DisposeProcess: %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("DisposeProcess took too long")
	}
	// Verify the process is gone by sending signal 0.
	p, err := os.FindProcess(pid)
	if err != nil {
		t.Fatalf("find process: %v", err)
	}
	if err := p.Signal(syscall.Signal(0)); err == nil {
		t.Fatalf("process still alive after DisposeProcess")
	}
}
