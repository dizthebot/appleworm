package learning

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLeakEvidenceOKCommaList(t *testing.T) {
	d := t.TempDir()
	a, b, empty := filepath.Join(d, "a.txt"), filepath.Join(d, "b.txt"), filepath.Join(d, "e.txt")
	os.WriteFile(a, []byte("x"), 0o644)
	os.WriteFile(b, []byte("y"), 0o644)
	os.WriteFile(empty, nil, 0o644)
	if !leakEvidenceOK(a + "," + b) {
		t.Fatal("all-existing comma list must pass")
	}
	if leakEvidenceOK(a + "," + empty) {
		t.Fatal("empty part must fail")
	}
	if leakEvidenceOK(a + "," + filepath.Join(d, "missing.txt")) {
		t.Fatal("missing part must fail")
	}
	if leakEvidenceOK("leaked 32 bytes: 41 42") {
		t.Fatal("prose must fail")
	}
}
