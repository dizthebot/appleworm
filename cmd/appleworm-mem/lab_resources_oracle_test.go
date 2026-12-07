package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/labresources"
)

// stubTart puts a fake `tart` first on PATH so the registration oracle can be exercised
// without a live guest. guestExec resolves "tart" through PATH, so nothing in the product
// code needs a test-only config knob.
func stubTart(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "tart")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("write stub tart: %v", err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func answeringGuest(version, build, csrutil string) string {
	return "cat <<'EOF'\n" +
		"APPLEWORM_PV=" + version + "\n" +
		"APPLEWORM_BV=" + build + "\n" +
		"APPLEWORM_SIP=" + csrutil + "\n" +
		"EOF"
}

func victimRegistration() labresources.ProtectedTartBaseRegistration {
	return labresources.ProtectedTartBaseRegistration{
		Name:         "macos-26.5-25f71-sipon",
		MacOSVersion: "26.5",
		Build:        "25F71",
		SIP:          "on",
		Role:         "cve-victim",
		Notes:        "pre-fix CVE victim",
	}
}

const oracleTestYAML = `version: 1
runtime_host: m2
hosts:
  - id: m2
    name: runtime-host
    role: appleworm-runtime
    status: active
tart:
  clone_prefix: appleworm-vm
  sip_off_base: macos-27.0-26a5425a-sipoff
  sip_on_base: macos-27.0-26a5425a-sipon
  protected_bases:
    - macos-27.0-26a5425a-sipoff
    - macos-27.0-26a5425a-sipon
  bases:
    - name: macos-27.0-26a5425a-sipoff
      macos_version: "27.0"
      build: 26A5425a
      sip: off
      role: verify-sipoff
      status: protected
    - name: macos-27.0-26a5425a-sipon
      macos_version: "27.0"
      build: 26A5425a
      sip: on
      role: sip-dependent-verify
      status: protected
`

// GREEN: a guest that answers and agrees is registered, and the row carries the oracle's
// answer as provenance so the inventory stays falsifiable later.
func TestRegisterProtectedTartBaseAcceptsAgreeingGuest(t *testing.T) {
	stubTart(t, answeringGuest("26.5", "25F71", "System Integrity Protection status: enabled."))
	dir := t.TempDir()
	path := filepath.Join(dir, "lab-resources.yaml")
	if err := os.WriteFile(path, []byte(oracleTestYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := runRegisterProtectedTartBase(path, victimRegistration(), 10, time.Unix(1756000000, 0)); err != nil {
		t.Fatalf("agreeing guest must register, got %v", err)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := string(out)
	if !strings.Contains(body, "macos-26.5-25f71-sipon") {
		t.Fatalf("registered base missing from YAML:\n%s", body)
	}
	if !strings.Contains(body, "oracle: `tart exec macos-26.5-25f71-sipon` reported macOS 26.5/25F71 SIP=on") {
		t.Fatalf("registered base must carry oracle provenance in notes:\n%s", body)
	}
	if !strings.Contains(body, "pre-fix CVE victim") {
		t.Fatalf("operator notes must be preserved alongside provenance:\n%s", body)
	}
	res, err := labresources.Load(path)
	if err != nil {
		t.Fatalf("registered YAML must stay loadable: %v", err)
	}
	found := false
	for _, name := range res.ProtectedCVEVictimTartBases() {
		if name == "macos-26.5-25f71-sipon" {
			found = true
		}
	}
	if !found {
		t.Fatalf("registered guest must be selectable as a protected cve-victim base, got %v",
			res.ProtectedCVEVictimTartBases())
	}
}

// RED: the exact live defect. A retained guest with no Tart guest agent answers nothing, so
// it can never back a typed base -- registration must refuse and leave the YAML byte-identical.
func TestRegisterProtectedTartBaseRejectsUndrivableGuest(t *testing.T) {
	stubTart(t, "echo 'Failed to connect to the VM using its control socket, is the Tart Guest Agent running?' >&2\nexit 1")
	dir := t.TempDir()
	path := filepath.Join(dir, "lab-resources.yaml")
	if err := os.WriteFile(path, []byte(oracleTestYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := runRegisterProtectedTartBase(path, victimRegistration(), 10, time.Unix(1756000000, 0))
	if err == nil {
		t.Fatal("a guest that cannot answer tart exec must not be registrable")
	}
	if !strings.Contains(err.Error(), "did not answer the identity probe") {
		t.Fatalf("refusal must name the failed oracle, got %v", err)
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(after) != oracleTestYAML {
		t.Fatalf("refused registration must leave the inventory unchanged, got:\n%s", string(after))
	}
	// Proof the gate is load-bearing rather than redundant: the YAML layer alone accepts this
	// exact registration, so before the oracle nothing stopped an undrivable guest from being
	// minted as a typed cve-victim base and emitting a resource delta that re-admits parked leads.
	if _, yamlErr := labresources.RegisterProtectedTartBaseYAML([]byte(oracleTestYAML), victimRegistration()); yamlErr != nil {
		t.Fatalf("YAML-layer validation was expected to accept this registration (that is why the oracle exists), got %v", yamlErr)
	}
}

// RED: the guest disagrees with the asserted metadata. Each field is checked independently so
// the refusal names which claim the guest contradicted.
func TestRegisterProtectedTartBaseRejectsContradictingGuest(t *testing.T) {
	cases := []struct {
		name    string
		version string
		build   string
		csr     string
		want    string
	}{
		{"build-mismatch", "26.5", "25F79", "System Integrity Protection status: enabled.", `build flag="25F71" guest="25F79"`},
		{"version-mismatch", "26.4.1", "25F71", "System Integrity Protection status: enabled.", `macos-version flag="26.5" guest="26.4.1"`},
		{"sip-mismatch", "26.5", "25F71", "System Integrity Protection status: disabled.", `sip flag="on" guest="off"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubTart(t, answeringGuest(tc.version, tc.build, tc.csr))
			dir := t.TempDir()
			path := filepath.Join(dir, "lab-resources.yaml")
			if err := os.WriteFile(path, []byte(oracleTestYAML), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := runRegisterProtectedTartBase(path, victimRegistration(), 10, time.Unix(1756000000, 0))
			if err == nil {
				t.Fatal("a contradicting guest must not be registrable")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refusal must name the contradicted field %q, got %v", tc.want, err)
			}
			after, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if string(after) != oracleTestYAML {
				t.Fatalf("refused registration must leave the inventory unchanged, got:\n%s", string(after))
			}
		})
	}
}

// Opposite edge for the SIP reader: `csrutil status` under a custom configuration prints an
// "unknown" status followed by per-flag lines that each contain "enabled"/"disabled". A
// substring match would silently mint a base whose SIP state is a guess, so the word match
// must be exact and the ambiguous guest must be refused -- while the two ordinary answers
// still parse.
func TestCSRUtilSIPStateReadsTheStatusWordOnly(t *testing.T) {
	cases := []struct {
		line string
		want string
	}{
		{"System Integrity Protection status: enabled.", "on"},
		{"System Integrity Protection status: disabled.", "off"},
		{"System Integrity Protection status: unknown (Custom Configuration).", ""},
		{"System Integrity Protection status: unknown (Custom Configuration). Apple Internal: disabled", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := csrutilSIPState(tc.line); got != tc.want {
			t.Fatalf("csrutilSIPState(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

// RED: a guest that answers the probe but reports an incomplete identity (here: an ambiguous
// custom SIP configuration) is refused rather than registered on two-of-three fields.
func TestRegisterProtectedTartBaseRejectsIncompleteIdentity(t *testing.T) {
	stubTart(t, answeringGuest("26.5", "25F71", "System Integrity Protection status: unknown (Custom Configuration)."))
	dir := t.TempDir()
	path := filepath.Join(dir, "lab-resources.yaml")
	if err := os.WriteFile(path, []byte(oracleTestYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := runRegisterProtectedTartBase(path, victimRegistration(), 10, time.Unix(1756000000, 0))
	if err == nil {
		t.Fatal("an incomplete guest identity must not be registrable")
	}
	if !strings.Contains(err.Error(), "did not report a complete identity") {
		t.Fatalf("refusal must name the incomplete identity, got %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != oracleTestYAML {
		t.Fatalf("refused registration must leave the inventory unchanged, got:\n%s", string(after))
	}
}
