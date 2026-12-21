package labresources

import (
	"os"
	"path/filepath"
	"testing"
)

func writeSeedState(t *testing.T, offerBuild string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "self_audit_state.json")
	body := `{"host_seed":{"offer_build":"` + offerBuild + `"}}`
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvSelfAuditState, p)
}

func writeStageableConfig(t *testing.T) {
	t.Helper()
	cfg := validLabResourcesYAML + `  bases:
    - name: macos-27.2-26b118-sipon
      macos_version: "27.2"
      build: 26B118
      sip: "on"
`
	p := filepath.Join(t.TempDir(), "lab-resources.yaml")
	if err := os.WriteFile(p, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvConfigPath, p)
}

func TestBuildStageableOnHost(t *testing.T) {
	writeStageableConfig(t)
	t.Setenv(EnvHostVersion, "27.3")
	t.Setenv(EnvHostBuild, "26C5056a")
	writeSeedState(t, "26D5036g")

	for _, tc := range []struct {
		name  string
		build string
		want  bool
	}{
		{"live host build", "26C5056a", true},
		{"host build case-insensitive", "26c5056A", true},
		{"registered tart base", "26B118", true},
		{"seed-offered build", "26D5036g", true},
		{"superseded unreachable build", "26C62", false},
		{"empty build", "", false},
	} {
		if got := BuildStageableOnHost(tc.build); got != tc.want {
			t.Errorf("%s: BuildStageableOnHost(%q)=%v want %v", tc.name, tc.build, got, tc.want)
		}
	}
}

func TestBuildStageableOnHostConservativeWithoutInventory(t *testing.T) {
	t.Setenv(EnvConfigPath, filepath.Join(t.TempDir(), "missing.yaml"))
	t.Setenv(EnvHostVersion, "27.3")
	t.Setenv(EnvHostBuild, "26C5056a")
	t.Setenv(EnvSelfAuditState, filepath.Join(t.TempDir(), "absent.json"))
	if !BuildStageableOnHost("26C5056a") {
		t.Error("host build must stay stageable without inventory")
	}
	if BuildStageableOnHost("26B118") {
		t.Error("no inventory and no seed state: only the host build is stageable")
	}
}
