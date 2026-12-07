package labresources

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const validLabResourcesYAML = `
version: 1
tart:
  clone_prefix: appleworm-vm
  sip_off_base: macos-26.5-25f71-sipoff
  sip_on_base: macos-26.5-25f71-sipon
  protected_bases:
    - macos-26.5-25f71-sipoff
    - macos-26.5-25f71-sipon
  profiles:
    - id: headless-min
      default: true
      graphics: false
      network: guest-agent-only
      allowed_for: [cpu-parser, kernel-panic, iokit]
    - id: gui-victim
      graphics: true
      network: guest-agent-only
      allowed_for: [quicklook-preview, launchservices-gui]
    - id: network-victim
      graphics: false
      network: target-required
      allowed_for: [network-daemon, hostile-server-reply]
    - id: hardware-victim
      graphics: false
      network: hardware-required
      allowed_for: [usb, bluetooth, dockchannel]
`

func TestValidateRejectsTartHostBuildOverrides(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Resources)
		want   string
	}{
		{
			name: "verification target",
			mutate: func(r *Resources) {
				r.Tart.VerificationTarget = VerificationTarget{
					MacOSVersion: "26.6",
					Build:        "25G72",
					Reason:       "pin shipping build",
				}
			},
			want: "tart.verification_target is forbidden",
		},
		{
			name: "host exact exemption",
			mutate: func(r *Resources) {
				r.Tart.HostExactExemption = HostExactExemption{
					HostVersion:   "27.0",
					HostBuild:     "26A5388g",
					PinnedToBuild: "25G72",
					Reason:        "waive host match",
				}
			},
			want: "tart.host_exact_exemption is forbidden",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Resources{
				Version: 1,
				Tart: Tart{
					ClonePrefix:    "appleworm-vm",
					SIPOffBase:     "host-sipoff",
					SIPOnBase:      "host-sipon",
					ProtectedBases: []string{"host-sipoff", "host-sipon"},
				},
			}
			tc.mutate(&r)
			err := r.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestValidateAcceptsHostTrackingTartConfig(t *testing.T) {
	r := Resources{
		Version:     1,
		RuntimeHost: "m2",
		Hosts: []Host{{
			ID:          "m2",
			ExpectedSIP: "on",
		}},
		Tart: Tart{
			ClonePrefix:    "appleworm-vm",
			SIPOffBase:     "host-sipoff",
			SIPOnBase:      "host-sipon",
			ProtectedBases: []string{"host-sipoff", "host-sipon"},
		},
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("Validate() rejected host-tracking config: %v", err)
	}
}

func TestValidateRejectsUnknownHostExpectedSIP(t *testing.T) {
	r := Resources{
		Version:     1,
		RuntimeHost: "m2",
		Hosts: []Host{{
			ID:          "m2",
			ExpectedSIP: "maybe",
		}},
		Tart: Tart{
			ClonePrefix:    "appleworm-vm",
			SIPOffBase:     "host-sipoff",
			SIPOnBase:      "host-sipon",
			ProtectedBases: []string{"host-sipoff", "host-sipon"},
		},
	}
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), `host "m2" expected_sip`) {
		t.Fatalf("Validate() error = %v, want expected_sip validation", err)
	}
}

func TestRuntimeHostPromptNotesDoNotPinHostBuild(t *testing.T) {
	t.Setenv(EnvHostVersion, "99.0")
	t.Setenv(EnvHostBuild, "99Z999")
	path := filepath.Join("..", "..", "config", "lab-resources.yaml")
	res, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	appleBuild := regexp.MustCompile(`\b\d{2}[A-Z]\d{3,4}[A-Za-z]?\b`)
	for _, host := range res.Hosts {
		if host.ID != res.RuntimeHost {
			continue
		}
		if appleBuild.MatchString(host.Notes) {
			t.Fatalf("runtime host notes must not pin a build that drifts across beta updates: %q", host.Notes)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, "# Host-exact SIP-") && appleBuild.MatchString(line) {
			t.Fatalf("host-exact Tart comments must derive the build from structured base metadata, not prose: %q", line)
		}
	}
}

func TestRepoConfigUsesDynamicManagedTartBases(t *testing.T) {
	t.Setenv(EnvHostVersion, "99.0")
	t.Setenv(EnvHostBuild, "99Z999")
	path := filepath.Join("..", "..", "config", "lab-resources.yaml")
	res, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if res.ManagedSIPBaseSource() != managedTartBaseSourceLiveHost {
		t.Fatalf("managed SIP base source = %q, want live-host", res.ManagedSIPBaseSource())
	}
	if got := res.SIPOnBase(); got != "macos-99.0-99z999-sipon" {
		t.Fatalf("SIPOnBase() = %q", got)
	}
	if got := res.SIPOffBase(); got != "macos-99.0-99z999-sipoff" {
		t.Fatalf("SIPOffBase() = %q", got)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, forbidden := range []string{"sip_on_base:", "sip_off_base:", "macos-27.0", "26A434", "26a434"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("repo lab resources config must not hardcode managed Tart base selector %q:\n%s", forbidden, text)
		}
	}
}

func TestDynamicManagedTartBasesRejectHardcodedSelectedRows(t *testing.T) {
	t.Setenv(EnvHostVersion, "99.0")
	t.Setenv(EnvHostBuild, "99Z999")
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{
			name: "selected field",
			body: `
version: 1
tart:
  clone_prefix: appleworm-vm
  managed_sip_bases:
    source: live-host
  sip_on_base: macos-99.0-99z999-sipon
  protected_bases: []
`,
			want: "forbids hardcoded tart.sip_off_base/tart.sip_on_base",
		},
		{
			name: "managed base row",
			body: `
version: 1
tart:
  clone_prefix: appleworm-vm
  managed_sip_bases:
    source: live-host
  protected_bases: []
  bases:
    - name: macos-99.0-99z999-sipon
      role: sip-dependent-verify
`,
			want: "forbids hardcoded managed tart.bases entry",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lab-resources.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestValidateRejectsUnsafeTartProfileHostShares(t *testing.T) {
	r := Resources{
		Version: 1,
		Tart: Tart{
			ClonePrefix:    "appleworm-vm",
			SIPOffBase:     "host-sipoff",
			SIPOnBase:      "host-sipon",
			ProtectedBases: []string{"host-sipoff", "host-sipon"},
			Profiles: []TartVMProfile{
				{ID: "headless-min", Default: true, Graphics: false, Network: "guest-agent-only", HostShares: []string{"/Users/example"}},
				{ID: "gui-victim", Graphics: true, Network: "guest-agent-only"},
				{ID: "network-victim", Graphics: false, Network: "target-required"},
				{ID: "hardware-victim", Graphics: false, Network: "hardware-required"},
			},
		},
	}
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), "host_shares") {
		t.Fatalf("Validate() error = %v, want host_shares rejection", err)
	}
}

func TestEffectiveTartProfilesProvideRequiredDefaults(t *testing.T) {
	r := Resources{
		Version: 1,
		Tart: Tart{
			ClonePrefix:    "appleworm-vm",
			SIPOffBase:     "host-sipoff",
			SIPOnBase:      "host-sipon",
			ProtectedBases: []string{"host-sipoff", "host-sipon"},
		},
	}
	profiles := r.TartVMProfiles()
	if len(profiles) != 4 {
		t.Fatalf("default profile count=%d, want 4: %#v", len(profiles), profiles)
	}
	profile, ok := r.TartVMProfile("headless-min")
	if !ok || !profile.Default || profile.Graphics || profile.Network != "guest-agent-only" || len(profile.HostShares) != 0 {
		t.Fatalf("headless-min default profile=%+v ok=%v", profile, ok)
	}
}

func TestLoadFromEnvRequiresExplicitConfigPath(t *testing.T) {
	t.Setenv(EnvConfigPath, "")
	_, err := LoadFromEnv()
	if err == nil {
		t.Fatal("LoadFromEnv succeeded without explicit config path")
	}
	if !strings.Contains(err.Error(), "no default") {
		t.Fatalf("error = %q, want no-default message", err)
	}
}

func TestLoadRejectsLegacyDefaultBaseOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lab-resources.yaml")
	err := os.WriteFile(path, []byte(`
version: 1
tart:
  clone_prefix: appleworm-vm
  default_base: macos-26.5-25f71-sipoff
  sip_on_base: macos-26.5-25f71-sipon
  protected_bases:
    - macos-26.5-25f71-sipoff
    - macos-26.5-25f71-sipon
`), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Load(path)
	if err == nil {
		t.Fatal("Load succeeded with legacy default_base but no sip_off_base")
	}
	if !strings.Contains(err.Error(), "tart.sip_off_base required") {
		t.Fatalf("error = %q, want sip_off_base requirement", err)
	}
}

func TestRefreshTartBasesYAMLPreservesUnknownSections(t *testing.T) {
	out, err := RefreshTartBasesYAML([]byte(`
version: 1
runtime_host: m2
tart:
  clone_prefix: appleworm-vm
  sip_off_base: macos-26.5-25f71-sipoff
  sip_on_base: macos-26.5-25f71-sipon
  protected_bases:
    - macos-26.5-25f71-sipoff
    - macos-26.5-25f71-sipon
    - macos-26.4-25e246-sipon-cve
  bases:
    - name: macos-26.5-25f71-sipoff
      macos_version: "26.5"
      build: 25F71
      sip: off
      role: verify-sipoff
      status: protected
    - name: macos-26.5-25f71-sipon
      macos_version: "26.5"
      build: 25F71
      sip: on
      role: sip-dependent-verify
      status: protected
    - name: macos-26.4-25e246-sipoff
      macos_version: "26.4"
      build: 25E246
      sip: off
      role: verify-sipoff
      status: managed
    - name: macos-26.4-25e246-sipon-cve
      macos_version: "26.4"
      build: 25E246
      sip: on
      role: cve-victim
      status: protected
host_reaper:
  reclaim_roots:
    - "/Users/example/ipsw*"
`), TartBaseRefresh{
		MacOSVersion: "26.5.2",
		Build:        "25F84",
		SIPOffBase:   "macos-26.5.2-25f84-sipoff",
		SIPOnBase:    "macos-26.5.2-25f84-sipon",
	})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{
		"host_reaper:",
		`"/Users/example/ipsw*"`,
		"sip_off_base: macos-26.5.2-25f84-sipoff",
		"sip_on_base: macos-26.5.2-25f84-sipon",
		"- macos-26.5.2-25f84-sipoff",
		"- macos-26.5.2-25f84-sipon",
		"- macos-26.4-25e246-sipon-cve",
		"name: macos-26.4-25e246-sipon-cve",
		"name: macos-26.5.2-25f84-sipoff",
		"name: macos-26.5.2-25f84-sipon",
		"build: 25F84",
		"macos_version: 26.5.2",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("refreshed YAML missing %q:\n%s", want, text)
		}
	}
	for _, stale := range []string{"macos-26.5-25f71-sipoff", "macos-26.5-25f71-sipon", "macos-26.4-25e246-sipoff"} {
		if strings.Contains(text, stale) {
			t.Fatalf("refreshed YAML retained stale managed Tart base %q:\n%s", stale, text)
		}
	}
	path := filepath.Join(t.TempDir(), "lab-resources.yaml")
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if res.SIPOffBase() != "macos-26.5.2-25f84-sipoff" || res.SIPOnBase() != "macos-26.5.2-25f84-sipon" {
		t.Fatalf("refreshed bases = off %q on %q", res.SIPOffBase(), res.SIPOnBase())
	}
}

func TestRefreshTartBasesYAMLClearsStaleAquaProof(t *testing.T) {
	in := []byte("version: 1\nruntime_host: m2\ntart:\n  clone_prefix: appleworm-vm\n  sip_off_base: off\n  sip_on_base: on\n  protected_bases: [off, on]\n  bases:\n    - name: on\n      macos_version: '27.0'\n      build: BUILD\n      sip: on\n      role: sip-dependent-verify\n      status: protected\n      aqua_verified: true\n    - name: off\n      macos_version: '27.0'\n      build: BUILD\n      sip: off\n      role: verify-sipoff\n      status: protected\n")
	out, err := RefreshTartBasesYAML(in, TartBaseRefresh{MacOSVersion: "27.0", Build: "BUILD", SIPOffBase: "off", SIPOnBase: "on"})
	if err != nil {
		t.Fatal(err)
	}
	var got Resources
	if err := yaml.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	for _, base := range got.Tart.Bases {
		if base.Name == "on" && base.AquaVerified {
			t.Fatal("refresh retained Aqua proof from prior image")
		}
	}
}

func TestRefreshTartBasesYAMLDynamicConfigDoesNotWriteHostBuild(t *testing.T) {
	in := []byte(`
version: 1
runtime_host: m2
tart:
  clone_prefix: appleworm-vm
  managed_sip_bases:
    source: live-host
  protected_bases:
    - macos-26.4-25e246-sipon-cve
    - stale-managed-sipon
  bases:
    - name: stale-managed-sipon
      macos_version: "26.5"
      build: 25F71
      sip: on
      role: sip-dependent-verify
      status: protected
    - name: macos-26.4-25e246-sipon-cve
      macos_version: "26.4"
      build: 25E246
      sip: on
      role: cve-victim
      status: protected
  profiles:
    - id: headless-min
      default: true
      graphics: false
      network: guest-agent-only
    - id: gui-victim
      graphics: true
      network: guest-agent-only
    - id: network-victim
      graphics: false
      network: target-required
    - id: hardware-victim
      graphics: false
      network: hardware-required
`)
	out, err := RefreshTartBasesYAML(in, TartBaseRefresh{
		MacOSVersion: "27.0.1",
		Build:        "26A434",
		SIPOffBase:   "macos-27.0.1-26a434-sipoff",
		SIPOnBase:    "macos-27.0.1-26a434-sipon",
	})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, forbidden := range []string{
		"sip_on_base:",
		"sip_off_base:",
		"macos-27.0.1-26a434-sipon",
		"macos-27.0.1-26a434-sipoff",
		"build: 26A434",
		"stale-managed-sipon",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("dynamic refresh wrote forbidden managed base literal %q:\n%s", forbidden, text)
		}
	}
	if !strings.Contains(text, "managed_sip_bases:") || !strings.Contains(text, "source: live-host") {
		t.Fatalf("dynamic refresh lost managed_sip_bases:\n%s", text)
	}
	if !strings.Contains(text, "macos-26.4-25e246-sipon-cve") {
		t.Fatalf("dynamic refresh dropped protected CVE-victim base:\n%s", text)
	}
}

func TestRegisterProtectedTartBaseYAMLDoesNotChangeSelectedPair(t *testing.T) {
	input := []byte(`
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
	out, err := RegisterProtectedTartBaseYAML(input, ProtectedTartBaseRegistration{
		Name:         "macos-26.6-25g72-sipon",
		MacOSVersion: "26.6",
		Build:        "25G72",
		SIP:          "on",
		Role:         "cve-victim",
		Notes:        "Host-exact SIP-on base with a successful atomic verify-vm smoke.",
	})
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
	if res.SIPOffBase() != "macos-26.5.2-25f84-sipoff" || res.SIPOnBase() != "macos-26.5.2-25f84-sipon" {
		t.Fatalf("registration changed selected pair: off=%q on=%q", res.SIPOffBase(), res.SIPOnBase())
	}
	protected := false
	for _, name := range res.ProtectedTartBases() {
		if name == "macos-26.6-25g72-sipon" {
			protected = true
			break
		}
	}
	if !protected {
		t.Fatalf("registered base not protected: %+v", res.ProtectedTartBases())
	}
	var registered *Base
	for i := range res.Tart.Bases {
		if res.Tart.Bases[i].Name == "macos-26.6-25g72-sipon" {
			registered = &res.Tart.Bases[i]
			break
		}
	}
	if registered == nil {
		t.Fatal("registered base metadata missing")
	}
	if registered.MacOSVersion != "26.6" || registered.Build != "25G72" ||
		registered.SIP != "on" || registered.Role != "cve-victim" ||
		registered.Status != "protected" {
		t.Fatalf("registered metadata = %+v", *registered)
	}
}

func TestRegisterProtectedTartBaseYAMLRejectsUnsafeMetadata(t *testing.T) {
	for _, tc := range []struct {
		name string
		reg  ProtectedTartBaseRegistration
	}{
		{
			name: "invalid SIP state",
			reg: ProtectedTartBaseRegistration{
				Name: "candidate", MacOSVersion: "26.6", Build: "25G72", SIP: "unknown", Role: "cve-victim",
			},
		},
		{
			name: "selected-base role",
			reg: ProtectedTartBaseRegistration{
				Name: "candidate", MacOSVersion: "26.6", Build: "25G72", SIP: "on", Role: "sip-dependent-verify",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := RegisterProtectedTartBaseYAML([]byte(validLabResourcesYAML), tc.reg); err == nil {
				t.Fatalf("RegisterProtectedTartBaseYAML(%+v) succeeded, want rejection", tc.reg)
			}
		})
	}
}

func TestLoadUsesExplicitSIPBases(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lab-resources.yaml")
	if err := os.WriteFile(path, []byte(validLabResourcesYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.SIPOffBase(); got != "macos-26.5-25f71-sipoff" {
		t.Fatalf("SIPOffBase() = %q", got)
	}
	if got := res.SIPOnBase(); got != "macos-26.5-25f71-sipon" {
		t.Fatalf("SIPOnBase() = %q", got)
	}
}

func TestProtectedCVEVictimTartBasesRequiresTypedProtectedRole(t *testing.T) {
	r := Resources{Tart: Tart{
		ProtectedBases: []string{"historical-cve", "selected-verify", "missing-metadata", "wrong-status"},
		Bases: []Base{
			{Name: "historical-cve", Role: "cve-victim", Status: "protected"},
			{Name: "selected-verify", Role: "sip-dependent-verify", Status: "protected"},
			{Name: "unprotected-cve", Role: "cve-victim", Status: "protected"},
			{Name: "wrong-status", Role: "cve-victim", Status: "candidate"},
		},
	}}
	got := r.ProtectedCVEVictimTartBases()
	if len(got) != 1 || got[0] != "historical-cve" {
		t.Fatalf("ProtectedCVEVictimTartBases() = %v, want [historical-cve]", got)
	}
}
