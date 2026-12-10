package learning

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotCrashEvidence(t *testing.T) {
	root := t.TempDir()
	SetDataRoot(root)
	src := filepath.Join(t.TempDir(), "victim.ips")
	got := SnapshotCrashEvidence(src, []byte("abc"))
	if filepath.Dir(got) != filepath.Join(root, "crash-evidence") {
		t.Fatalf("not snapshotted: %s", got)
	}
	if b, err := os.ReadFile(got); err != nil || string(b) != "abc" {
		t.Fatalf("bad copy: %v %q", err, b)
	}
	if again := SnapshotCrashEvidence(got, []byte("abc")); again != got {
		t.Fatalf("durable path re-snapshotted: %s", again)
	}
	if SnapshotCrashEvidence(src, nil) != src {
		t.Fatal("empty bytes must return original path")
	}
	other := SnapshotCrashEvidence(src, []byte("abd"))
	if other == got {
		t.Fatal("distinct content collided")
	}
}
