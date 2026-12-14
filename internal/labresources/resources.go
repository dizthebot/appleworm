package labresources

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const EnvConfigPath = "APPLEWORM_LAB_RESOURCES_CONFIG"
const EnvHostVersion = "APPLEWORM_LAB_RESOURCES_HOST_VERSION"
const EnvHostBuild = "APPLEWORM_LAB_RESOURCES_HOST_BUILD"

const managedTartBaseSourceLiveHost = "live-host"

type Resources struct {
	Version     int        `json:"version" yaml:"version"`
	RuntimeHost string     `json:"runtime_host" yaml:"runtime_host"`
	Hosts       []Host     `json:"hosts" yaml:"hosts"`
	Tart        Tart       `json:"tart" yaml:"tart"`
	Hardware    []Hardware `json:"hardware" yaml:"hardware"`
}

type Host struct {
	ID           string   `json:"id" yaml:"id"`
	Name         string   `json:"name" yaml:"name"`
	Address      string   `json:"address" yaml:"address"`
	Role         string   `json:"role" yaml:"role"`
	Status       string   `json:"status" yaml:"status"`
	ExpectedSIP  string   `json:"expected_sip,omitempty" yaml:"expected_sip,omitempty"`
	Notes        string   `json:"notes" yaml:"notes"`
	Capabilities []string `json:"capabilities" yaml:"capabilities"`
}

type Tart struct {
	ClonePrefix string `json:"clone_prefix" yaml:"clone_prefix"`
	// MaxConcurrent caps concurrently running Tart VMs; see EffectiveTartMaxConcurrent (env overrides).
	MaxConcurrent      int             `json:"max_concurrent,omitempty" yaml:"max_concurrent,omitempty"`
	ManagedSIPBases    ManagedSIPBases `json:"managed_sip_bases,omitempty" yaml:"managed_sip_bases,omitempty"`
	SIPOffBase         string          `json:"sip_off_base" yaml:"sip_off_base"`
	SIPOffFallbackBase string          `json:"sip_off_fallback_base" yaml:"sip_off_fallback_base"`
	SIPOnBase          string          `json:"sip_on_base" yaml:"sip_on_base"`
	ProtectedBases     []string        `json:"protected_bases" yaml:"protected_bases"`
	Bases              []Base          `json:"bases" yaml:"bases"`
	Profiles           []TartVMProfile `json:"profiles" yaml:"profiles"`
	// VerificationTarget is retained only to reject legacy configurations with a clear
	// diagnostic. Managed SIP bases always track the live runtime-host build.
	VerificationTarget VerificationTarget `json:"verification_target" yaml:"verification_target"`
	// HostExactExemption is retained only to reject legacy configurations with a clear
	// diagnostic. A stale base is a typed lab blocker, never an admission exemption.
	HostExactExemption HostExactExemption `json:"host_exact_exemption" yaml:"host_exact_exemption"`
}

// ManagedSIPBases declares selected SIP verification bases as derived runtime state.
// The committed inventory records the policy; the current host product/build supplies
// the concrete base names and typed metadata at load time.
type ManagedSIPBases struct {
	Source string `json:"source" yaml:"source"`
}

// HostExactExemption waives the live-host-exact requirement for Tart SIP bases.
type HostExactExemption struct {
	HostVersion   string `json:"host_version" yaml:"host_version"`
	HostBuild     string `json:"host_build" yaml:"host_build"`
	PinnedToBuild string `json:"pinned_to_build" yaml:"pinned_to_build"`
	Reason        string `json:"reason" yaml:"reason"`
	ReviewAfter   string `json:"review_after" yaml:"review_after"`
}

// VerificationTarget is the pinned macOS version/build for APPLEWORM-managed SIP bases.
type VerificationTarget struct {
	MacOSVersion string `json:"macos_version" yaml:"macos_version"`
	Build        string `json:"build" yaml:"build"`
	Reason       string `json:"reason" yaml:"reason"`
	SetOn        string `json:"set_on" yaml:"set_on"`
}

type Base struct {
	Name         string   `json:"name" yaml:"name"`
	OldNames     []string `json:"old_names" yaml:"old_names"`
	MacOSVersion string   `json:"macos_version" yaml:"macos_version"`
	Build        string   `json:"build" yaml:"build"`
	SIP          string   `json:"sip" yaml:"sip"`
	Role         string   `json:"role" yaml:"role"`
	Status       string   `json:"status" yaml:"status"`
	AquaVerified bool     `json:"aqua_verified" yaml:"aqua_verified"`
	Notes        string   `json:"notes" yaml:"notes"`
}

// TartVMProfile describes the minimum VM feature posture needed by a class of
// victim. The profile is policy metadata: concrete Tart lifecycle still goes
// through verify-vm so isolation, cleanup, and provenance gates stay centralized.
type TartVMProfile struct {
	ID         string   `json:"id" yaml:"id"`
	Default    bool     `json:"default,omitempty" yaml:"default"`
	Graphics   bool     `json:"graphics" yaml:"graphics"`
	Network    string   `json:"network" yaml:"network"`
	HostShares []string `json:"host_shares,omitempty" yaml:"host_shares"`
	AllowedFor []string `json:"allowed_for,omitempty" yaml:"allowed_for"`
	Notes      string   `json:"notes,omitempty" yaml:"notes"`
}

type Hardware struct {
	ID           string   `json:"id" yaml:"id"`
	Type         string   `json:"type" yaml:"type"`
	Status       string   `json:"status" yaml:"status"`
	Host         string   `json:"host" yaml:"host"`
	Capabilities []string `json:"capabilities" yaml:"capabilities"`
	FirmwarePath string   `json:"firmware_path,omitempty" yaml:"firmware_path"`
	Notes        string   `json:"notes" yaml:"notes"`
}

func LoadFromEnv() (Resources, error) {
	path := strings.TrimSpace(os.Getenv(EnvConfigPath))
	if path == "" {
		return Resources{}, fmt.Errorf("%s required; no default lab resources path", EnvConfigPath)
	}
	return Load(path)
}

func Load(path string) (Resources, error) {
	if strings.TrimSpace(path) == "" {
		return Resources{}, errors.New("lab resources config path is empty")
	}
	resolved, data, err := readConfig(path)
	if err != nil {
		return Resources{}, err
	}
	var res Resources
	if err := yaml.Unmarshal(data, &res); err != nil {
		return Resources{}, fmt.Errorf("parse lab resources %s: %w", resolved, err)
	}
	if err := res.ResolveDynamicTartBasesFromHost(); err != nil {
		return Resources{}, fmt.Errorf("resolve dynamic Tart bases for %s: %w", resolved, err)
	}
	if err := res.Validate(); err != nil {
		return Resources{}, fmt.Errorf("invalid lab resources %s: %w", resolved, err)
	}
	return res, nil
}

func readConfig(path string) (string, []byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return path, data, nil
	}
	if filepath.IsAbs(path) {
		return path, nil, fmt.Errorf("read lab resources %s: %w", path, err)
	}
	wd, werr := os.Getwd()
	if werr != nil {
		return path, nil, fmt.Errorf("read lab resources %s: %w", path, err)
	}
	for dir := wd; ; dir = filepath.Dir(dir) {
		candidate := filepath.Join(dir, path)
		data, err := os.ReadFile(candidate)
		if err == nil {
			return candidate, data, nil
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	return path, nil, fmt.Errorf("read lab resources %s from %s or parents: %w", path, wd, os.ErrNotExist)
}

func (r Resources) Validate() error {
	if r.Version <= 0 {
		return errors.New("version required")
	}
	if r.Tart.VerificationTarget != (VerificationTarget{}) {
		return errors.New("tart.verification_target is forbidden: managed Tart SIP bases must track the live runtime-host build")
	}
	if r.Tart.HostExactExemption != (HostExactExemption{}) {
		return errors.New("tart.host_exact_exemption is forbidden: stale Tart bases must remain blocked until rebuilt for the live runtime-host build")
	}
	if strings.TrimSpace(r.Tart.ClonePrefix) == "" {
		return errors.New("tart.clone_prefix required")
	}
	if strings.TrimSpace(r.Tart.SIPOffBase) == "" {
		return errors.New("tart.sip_off_base required")
	}
	if strings.TrimSpace(r.Tart.SIPOnBase) == "" {
		return errors.New("tart.sip_on_base required")
	}
	if len(r.Tart.ProtectedBases) == 0 {
		return errors.New("tart.protected_bases required")
	}
	protected := map[string]bool{}
	for _, base := range r.Tart.ProtectedBases {
		protected[strings.TrimSpace(base)] = true
	}
	if !protected[r.SIPOffBase()] {
		return fmt.Errorf("tart.protected_bases must include tart.sip_off_base %q", r.SIPOffBase())
	}
	if !protected[r.SIPOnBase()] {
		return fmt.Errorf("tart.protected_bases must include tart.sip_on_base %q", r.SIPOnBase())
	}
	if fb := r.SIPOffFallbackBase(); fb != "" && !protected[fb] {
		return fmt.Errorf("tart.protected_bases must include tart.sip_off_fallback_base %q", fb)
	}
	for _, host := range r.Hosts {
		switch strings.ToLower(strings.TrimSpace(host.ExpectedSIP)) {
		case "", "on", "off":
		default:
			return fmt.Errorf("host %q expected_sip must be on, off, or empty", strings.TrimSpace(host.ID))
		}
	}
	if err := validateTartVMProfiles(r.Tart.Profiles); err != nil {
		return err
	}
	return nil
}

func (r Resources) ManagedSIPBaseSource() string {
	return strings.ToLower(strings.TrimSpace(r.Tart.ManagedSIPBases.Source))
}

func (r Resources) UsesDynamicManagedSIPBases() bool {
	return r.ManagedSIPBaseSource() != ""
}

func (r *Resources) ResolveDynamicTartBasesFromHost() error {
	if r == nil || !r.UsesDynamicManagedSIPBases() {
		return nil
	}
	version, build, err := liveHostMacOSVersionBuild()
	if err != nil {
		return err
	}
	return r.ResolveDynamicTartBases(version, build)
}

func (r *Resources) ResolveDynamicTartBases(version, build string) error {
	if r == nil || !r.UsesDynamicManagedSIPBases() {
		return nil
	}
	source := r.ManagedSIPBaseSource()
	if source != managedTartBaseSourceLiveHost {
		return fmt.Errorf("unsupported tart.managed_sip_bases.source %q", r.Tart.ManagedSIPBases.Source)
	}
	version = strings.TrimSpace(version)
	build = strings.TrimSpace(build)
	if version == "" || build == "" {
		return errors.New("live-host managed Tart bases require macOS version and build")
	}
	if strings.TrimSpace(r.Tart.SIPOffBase) != "" || strings.TrimSpace(r.Tart.SIPOnBase) != "" {
		return errors.New("tart.managed_sip_bases forbids hardcoded tart.sip_off_base/tart.sip_on_base")
	}
	for _, base := range r.Tart.Bases {
		if managedSelectedTartBaseRole(base.Role) {
			return fmt.Errorf("tart.managed_sip_bases forbids hardcoded managed tart.bases entry %q", strings.TrimSpace(base.Name))
		}
	}
	sipOff := ManagedTartBaseName(version, build, "off")
	sipOn := ManagedTartBaseName(version, build, "on")
	r.Tart.SIPOffBase = sipOff
	r.Tart.SIPOnBase = sipOn

	var protected []string
	seen := map[string]bool{}
	for _, name := range r.Tart.ProtectedBases {
		name = strings.TrimSpace(name)
		if name == "" || name == sipOff || name == sipOn {
			continue
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		protected = append(protected, name)
	}
	for _, name := range []string{sipOff, sipOn} {
		if !seen[name] {
			seen[name] = true
			protected = append(protected, name)
		}
	}
	r.Tart.ProtectedBases = protected

	r.Tart.Bases = append([]Base{
		{
			Name:         sipOff,
			MacOSVersion: version,
			Build:        build,
			SIP:          "off",
			Role:         "verify-sipoff",
			Status:       "protected",
			AquaVerified: false,
			Notes:        "Dynamically selected live-host SIP-off throwaway-clone base for panic-class reachability; SIP-off artifact, not package-ready for SIP-dependent claims.",
		},
		{
			Name:         sipOn,
			MacOSVersion: version,
			Build:        build,
			SIP:          "on",
			Role:         "sip-dependent-verify",
			Status:       "protected",
			AquaVerified: false,
			Notes:        "Dynamically selected live-host SIP-on base; SIP + Gatekeeper assessments + authenticated root enabled; guest-agent-drivable.",
		},
	}, r.Tart.Bases...)
	return nil
}

func ManagedTartBaseName(version, build, sip string) string {
	suffix := "sip" + strings.ToLower(strings.TrimSpace(sip))
	return fmt.Sprintf("macos-%s-%s-%s", strings.TrimSpace(version), strings.ToLower(strings.TrimSpace(build)), suffix)
}

func managedSelectedTartBaseRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "verify-sipoff", "sip-dependent-verify":
		return true
	default:
		return false
	}
}

func liveHostMacOSVersionBuild() (string, string, error) {
	version := strings.TrimSpace(os.Getenv(EnvHostVersion))
	build := strings.TrimSpace(os.Getenv(EnvHostBuild))
	var err error
	if version == "" {
		version, err = commandOutputTrim("sw_vers", "-productVersion")
		if err != nil {
			return "", "", fmt.Errorf("sw_vers -productVersion: %w", err)
		}
	}
	if build == "" {
		build, err = commandOutputTrim("sw_vers", "-buildVersion")
		if err != nil {
			return "", "", fmt.Errorf("sw_vers -buildVersion: %w", err)
		}
	}
	if version == "" || build == "" {
		return "", "", errors.New("sw_vers returned empty macOS version/build")
	}
	return version, build, nil
}

func commandOutputTrim(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).Output()
	return strings.TrimSpace(string(out)), err
}

func validateTartVMProfiles(profiles []TartVMProfile) error {
	if len(profiles) == 0 {
		return nil
	}
	required := map[string]bool{
		"headless-min":    false,
		"gui-victim":      false,
		"network-victim":  false,
		"hardware-victim": false,
	}
	seen := map[string]bool{}
	defaults := 0
	for _, profile := range profiles {
		id := strings.TrimSpace(profile.ID)
		if id == "" {
			return errors.New("tart.profiles[].id required")
		}
		if seen[id] {
			return fmt.Errorf("duplicate tart profile %q", id)
		}
		seen[id] = true
		if _, ok := required[id]; ok {
			required[id] = true
		}
		if profile.Default {
			defaults++
		}
		if len(profile.HostShares) > 0 {
			return fmt.Errorf("tart profile %q host_shares forbidden; verify-vm must not expose host paths to guest PoCs", id)
		}
		switch strings.TrimSpace(profile.Network) {
		case "", "disabled", "guest-agent-only", "target-required", "hardware-required":
		default:
			return fmt.Errorf("tart profile %q has unknown network policy %q", id, profile.Network)
		}
	}
	for id, ok := range required {
		if !ok {
			return fmt.Errorf("tart.profiles missing required profile %q", id)
		}
	}
	if defaults != 1 {
		return fmt.Errorf("tart.profiles must mark exactly one default profile, got %d", defaults)
	}
	defaultProfile, _ := tartVMProfileFrom(profiles, "headless-min")
	if !defaultProfile.Default {
		return errors.New("tart profile headless-min must be the default")
	}
	if defaultProfile.Graphics {
		return errors.New("tart profile headless-min must not enable graphics")
	}
	if strings.TrimSpace(defaultProfile.Network) == "target-required" || strings.TrimSpace(defaultProfile.Network) == "hardware-required" {
		return errors.New("tart profile headless-min must not expose target or hardware network paths")
	}
	return nil
}

func defaultTartVMProfiles() []TartVMProfile {
	return []TartVMProfile{
		{ID: "headless-min", Default: true, Graphics: false, Network: "guest-agent-only", AllowedFor: []string{"cpu-parser", "kernel-panic", "iokit"}},
		{ID: "gui-victim", Graphics: true, Network: "guest-agent-only", AllowedFor: []string{"quicklook-preview", "launchservices-gui"}},
		{ID: "network-victim", Graphics: false, Network: "target-required", AllowedFor: []string{"network-daemon", "hostile-server-reply"}},
		{ID: "hardware-victim", Graphics: false, Network: "hardware-required", AllowedFor: []string{"usb", "bluetooth", "dockchannel"}},
	}
}

func (r Resources) TartVMProfiles() []TartVMProfile {
	if len(r.Tart.Profiles) == 0 {
		return defaultTartVMProfiles()
	}
	out := make([]TartVMProfile, len(r.Tart.Profiles))
	copy(out, r.Tart.Profiles)
	return out
}

func (r Resources) TartVMProfile(id string) (TartVMProfile, bool) {
	return tartVMProfileFrom(r.TartVMProfiles(), id)
}

func tartVMProfileFrom(profiles []TartVMProfile, id string) (TartVMProfile, bool) {
	id = strings.TrimSpace(id)
	for _, profile := range profiles {
		if strings.TrimSpace(profile.ID) == id {
			return profile, true
		}
	}
	return TartVMProfile{}, false
}

func (r Resources) SIPOffBase() string {
	return strings.TrimSpace(r.Tart.SIPOffBase)
}

func (r Resources) SIPOffFallbackBase() string {
	return strings.TrimSpace(r.Tart.SIPOffFallbackBase)
}

func (r Resources) SIPOnBase() string {
	return strings.TrimSpace(r.Tart.SIPOnBase)
}

// VerificationTarget returns the pinned macOS version and build that APPLEWORM-managed SIP
// bases must match, or empty strings when no pin is configured. An empty result means
// callers fall back to the live host, preserving the original host-exact behaviour. A
// pin is only honoured when BOTH fields are set, so a half-filled block cannot silently
// widen which bases are accepted.
func (r Resources) VerificationTarget() (version, build string) {
	version = strings.TrimSpace(r.Tart.VerificationTarget.MacOSVersion)
	build = strings.TrimSpace(r.Tart.VerificationTarget.Build)
	if version == "" || build == "" {
		return "", ""
	}
	return version, build
}

// VerificationTargetReason returns the recorded justification for the pin. The pin
// moves runtime evidence off the live host, so it must never be silent: doctor output
// and the tart guard surface this string.
func (r Resources) VerificationTargetReason() string {
	return strings.TrimSpace(r.Tart.VerificationTarget.Reason)
}

// HostExactExemptionActive returns true when the live host version/build exactly
// matches a configured host-exact exemption. The exemption only applies when both
// fields are set so a half-filled block cannot silently accept drift.
func (r Resources) HostExactExemptionActive(hostVersion, hostBuild string) bool {
	ex := r.Tart.HostExactExemption
	v := strings.TrimSpace(ex.HostVersion)
	b := strings.TrimSpace(ex.HostBuild)
	return v != "" && b != "" && strings.TrimSpace(hostVersion) == v && strings.TrimSpace(hostBuild) == b
}

// HostExactExemptionDetail returns a human-readable summary of the active exemption.
func (r Resources) HostExactExemptionDetail() string {
	ex := r.Tart.HostExactExemption
	parts := []string{
		"host-exact exempt:",
		fmt.Sprintf("bases pinned to %s", strings.TrimSpace(ex.PinnedToBuild)),
	}
	if reason := strings.TrimSpace(ex.Reason); reason != "" {
		parts = append(parts, reason)
	}
	if review := strings.TrimSpace(ex.ReviewAfter); review != "" {
		parts = append(parts, "review after "+review)
	}
	return strings.Join(parts, " ")
}

func (r Resources) ProtectedTartBases() []string {
	seen := map[string]bool{}
	var out []string
	for _, base := range r.Tart.ProtectedBases {
		base = strings.TrimSpace(base)
		if base == "" || seen[base] {
			continue
		}
		seen[base] = true
		out = append(out, base)
	}
	return out
}

// ProtectedCVEVictimTartBases returns protected historical bases that are
// explicitly registered for vulnerable-build reproduction. Selected verify
// bases and free-form notes do not imply this role.
func (r Resources) ProtectedCVEVictimTartBases() []string {
	protected := make(map[string]bool, len(r.Tart.ProtectedBases))
	for _, name := range r.ProtectedTartBases() {
		protected[name] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, base := range r.Tart.Bases {
		name := strings.TrimSpace(base.Name)
		if name == "" || !protected[name] || seen[name] {
			continue
		}
		if strings.TrimSpace(base.Role) != "cve-victim" || strings.TrimSpace(base.Status) != "protected" {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func (r Resources) PromptSummary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "LAB RESOURCES: runtime_host=%s; tart_sip_off=%s; tart_sip_on=%s; tart_clone_prefix=%s.\n",
		emptyDash(r.RuntimeHost), emptyDash(r.Tart.SIPOffBase), emptyDash(r.Tart.SIPOnBase), emptyDash(r.Tart.ClonePrefix))
	var profileIDs []string
	for _, profile := range r.TartVMProfiles() {
		label := strings.TrimSpace(profile.ID)
		if profile.Default {
			label += "(default)"
		}
		profileIDs = append(profileIDs, label)
	}
	if len(profileIDs) > 0 {
		b.WriteString("TART_PROFILES: " + strings.Join(profileIDs, ",") + ".\n")
	}
	if len(r.Hardware) > 0 {
		b.WriteString("HARDWARE: ")
		for i, h := range r.Hardware {
			if i > 0 {
				b.WriteString("; ")
			}
			fmt.Fprintf(&b, "%s type=%s status=%s caps=%s", emptyDash(h.ID), emptyDash(h.Type), emptyDash(h.Status), strings.Join(h.Capabilities, ","))
		}
		b.WriteByte('\n')
	}
	b.WriteString("HW_AUTONOMY: run hardware autonomously if resource_preflight_passed + bounded_command + no_human_interaction. Record host-state evidence first. ASSISTED_ONLY: replug/cable, pairing/unlock/GUI-consent, paid-entitlement, separate-host wiring, non-isolatable host risk.")
	return strings.TrimSpace(b.String())
}

func (r Resources) JSON() string {
	b, _ := json.MarshalIndent(r, "", "  ")
	return string(b)
}

func emptyDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "-"
	}
	return strings.TrimSpace(v)
}

// TartBaseForBuild resolves a typed tart.bases entry by macOS BUILD, optionally
// constrained to a SIP state ("on"/"off"; empty matches either).
//
// This is the structured oracle behind the lab-base-absent admissibility gate:
// "is the guest this lead needs actually registered?" is answered from the typed
// base list in config/lab-resources.yaml, never from a lead note, a tart CLI
// string, or a phrase in an oracle result. A base that is present in `tart list`
// but absent from the typed config is deliberately NOT registered, because an
// unregistered image carries no build/SIP/role provenance.
func (r Resources) TartBaseForBuild(build, sip string) (Base, bool) {
	// Legacy typed builds like "27.2/26B118" resolve on their bare build.
	build = strings.ToLower(NormalizeAppleBuild(build))
	if build == "" {
		return Base{}, false
	}
	sip = normalizeSIPState(sip)
	for _, base := range r.Tart.Bases {
		if !strings.EqualFold(strings.TrimSpace(base.Build), build) {
			continue
		}
		if sip != "" && normalizeSIPState(base.SIP) != sip {
			continue
		}
		return base, true
	}
	return Base{}, false
}

// TartBaseRegisteredForBuild reports whether TartBaseForBuild resolves.
func (r Resources) TartBaseRegisteredForBuild(build, sip string) bool {
	_, ok := r.TartBaseForBuild(build, sip)
	return ok
}

// TartBaseRegisteredByName reports whether a typed tart.bases entry carries the
// given base NAME, including a recorded old name so a renamed base still
// resolves.
func (r Resources) TartBaseRegisteredByName(name string) bool {
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" {
		return false
	}
	for _, base := range r.Tart.Bases {
		if strings.EqualFold(strings.TrimSpace(base.Name), name) {
			return true
		}
		for _, old := range base.OldNames {
			if strings.EqualFold(strings.TrimSpace(old), name) {
				return true
			}
		}
	}
	return false
}

// normalizeSIPState canonicalizes the small SIP vocabulary used by typed bases
// and by feedback rows. An unrecognized value normalizes to "" (unconstrained)
// so a malformed SIP string widens the match instead of silently excluding a
// registered base and manufacturing a false "absent base" verdict.
func normalizeSIPState(sip string) string {
	switch strings.ToLower(strings.TrimSpace(sip)) {
	case "on", "enabled", "sipon", "sip-on", "true":
		return "on"
	case "off", "disabled", "sipoff", "sip-off", "false":
		return "off"
	default:
		return ""
	}
}
