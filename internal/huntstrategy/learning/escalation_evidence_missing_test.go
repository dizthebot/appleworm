package learning

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEscalationEvidencePathMissing(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "victim.ips")
	if err := os.WriteFile(present, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, ev string
		want     bool
	}{
		{"absent path", filepath.Join(dir, "gone.ips"), true},
		{"present path", present, false},
		{"prose", "SIP-on victim crash in Preview", false},
		{"prose with slash", "see work/leads/x gone", false},
		{"empty", "", false},
		{"bare token", "none", false},
	}
	for _, c := range cases {
		if got := escalationEvidencePathMissing(c.ev); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
