package labresources

import (
	"os"
	"path/filepath"
	"testing"
)

const unregisterTestYAML = `
version: 1
runtime_host: m2
tart:
  clone_prefix: appleworm-vm
  sip_off_base: macos-26.5.2-25f84-sipoff
  sip_on_base: macos-26.5.2-25f84-sipon
  protected_bases:
    - macos-26.5.2-25f84-sipoff
    - macos-26.5.2-25f84-sipon
  bases:
    - name: macos-26.5.2-25f84-sipoff
      macos_version: 26.5.2
      build: 25F84
      sip: off
      role: verify-sipoff
      status: protected
    - name: macos-26.5.2-25f84-sipon
      macos_version: 26.5.2
      build: 25F84
      sip: on
      role: sip-dependent-verify
      status: protected
`

func registerTestVictim(t *testing.T) []byte {
	t.Helper()
	registered, err := RegisterProtectedTartBaseYAML([]byte(unregisterTestYAML), ProtectedTartBaseRegistration{
		Name: "macos-26.6-25g72-sipon", MacOSVersion: "26.6", Build: "25G72", SIP: "on", Role: "cve-victim",
		Notes: "round-trip victim",
	})
	if err != nil {
		t.Fatal(err)
	}
	return registered
}

func TestUnregisterProtectedTartBaseYAMLRoundTripsRegisteredVictim(t *testing.T) {
	out, err := UnregisterProtectedTartBaseYAML(registerTestVictim(t), "macos-26.6-25g72-sipon")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "lab-resources.yaml")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range res.ProtectedTartBases() {
		if name == "macos-26.6-25g72-sipon" {
			t.Fatalf("unregistered base still protected: %v", res.ProtectedTartBases())
		}
	}
	for _, base := range res.Tart.Bases {
		if base.Name == "macos-26.6-25g72-sipon" {
			t.Fatalf("unregistered base still in tart.bases: %+v", base)
		}
	}
	if res.SIPOffBase() != "macos-26.5.2-25f84-sipoff" || res.SIPOnBase() != "macos-26.5.2-25f84-sipon" {
		t.Fatalf("selected pair changed: off=%q on=%q", res.SIPOffBase(), res.SIPOnBase())
	}
	if got := len(res.ProtectedTartBases()); got != 2 {
		t.Fatalf("protected bases = %v, want only the selected pair", res.ProtectedTartBases())
	}
}

func TestUnregisterProtectedTartBaseYAMLRefusesSelectedManagedAndUnknown(t *testing.T) {
	registered := registerTestVictim(t)
	for _, tc := range []struct{ name, base string }{
		{"selected sip-on", "macos-26.5.2-25f84-sipon"},
		{"selected sip-off", "macos-26.5.2-25f84-sipoff"},
		{"unknown", "macos-99.0-99z999-sipon"},
		{"empty", "  "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := UnregisterProtectedTartBaseYAML(registered, tc.base); err == nil {
				t.Fatalf("UnregisterProtectedTartBaseYAML(%q) succeeded, want refusal", tc.base)
			}
		})
	}
}

func TestUnregisterProtectedTartBaseYAMLRefusesSelectedBaseEvenWithVictimRole(t *testing.T) {
	data := []byte(`
version: 1
runtime_host: m2
tart:
  clone_prefix: appleworm-vm
  sip_off_base: macos-26.5.2-25f84-sipoff
  sip_on_base: macos-26.5.2-25f84-sipon
  protected_bases:
    - macos-26.5.2-25f84-sipoff
    - macos-26.5.2-25f84-sipon
  bases:
    - name: macos-26.5.2-25f84-sipoff
      macos_version: 26.5.2
      build: 25F84
      sip: off
      role: verify-sipoff
      status: protected
    - name: macos-26.5.2-25f84-sipon
      macos_version: 26.5.2
      build: 25F84
      sip: on
      role: cve-victim
      status: protected
`)
	if _, err := UnregisterProtectedTartBaseYAML(data, "macos-26.5.2-25f84-sipon"); err == nil {
		t.Fatal("unregistering the selected SIP-on base succeeded; Validate must reject a protected_bases list that drops it")
	}
}
