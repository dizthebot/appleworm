package learning

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenEscalationSkipsAliasOfWalledArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	dir := t.TempDir()
	a, b, c := filepath.Join(dir, "a.ips"), filepath.Join(dir, "b.ips"), filepath.Join(dir, "c.ips")
	os.WriteFile(a, []byte("crash-bytes"), 0o644)
	os.WriteFile(b, []byte("crash-bytes"), 0o644)
	os.WriteFile(c, []byte("different-crash"), 0o644)
	OpenEscalation("alias1", "CoreSVG", "0x1", a)
	withEscalationLock(func() {
		m := readEscalations()
		e := m["alias1"]
		e.Status = StatusWalled
		m["alias1"] = e
		writeEscalations(m)
	})
	OpenEscalation("alias2", "CoreSVG", "0x1", b)
	if n := len(ListEscalations("open")); n != 0 {
		t.Fatalf("alias of walled artifact must not open, got %d", n)
	}
	OpenEscalation("distinct", "CoreSVG", "0x2", c)
	if n := len(ListEscalations("open")); n != 1 {
		t.Fatalf("distinct artifact must still open, got %d", n)
	}
}
