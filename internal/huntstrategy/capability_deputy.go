// Package huntstrategy provides research-corpus-grounded strategy for the
// autonomous hunting agents. The capability-deputy emitter enumerates macOS
// LaunchDaemon/LaunchAgent Mach services that are reachable from the default
// App Sandbox profile and that are held by binaries carrying a capability
// entitlement (system-keychain, keychain-access-groups, tcc.allow,
// tcc.allow.overridable, storage-exempt.heritable). Each member of the
// intersection becomes a static lead for an authorization-state bug.
package huntstrategy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

const (
	capabilityDeputyRuleVersion = "capability-deputy-emitter/v1"
	capabilityDeputySkill       = "auth-bypass"
	capabilityDeputyPatternKind = "authorization-state-confusion"
)

// CapabilityDeputy is one LaunchDaemon/LaunchAgent that holds a capability
// entitlement and declares at least one Mach service reachable from the default
// App Sandbox profile.
type CapabilityDeputy struct {
	Label          string   `json:"label"`
	Program        string   `json:"program"`
	ProgramBase    string   `json:"program_base"`
	MachServices   []string `json:"mach_services"`
	ReachableNames []string `json:"reachable_names"`
	Capabilities   []string `json:"capabilities"`
	SystemKeychain bool     `json:"system_keychain"`
	KeychainGroups []string `json:"keychain_groups,omitempty"`
	Root           string   `json:"root"`
	Build          string   `json:"build,omitempty"`
}

// CapabilityDeputyCensus is the full per-build intersection result.
type CapabilityDeputyCensus struct {
	Unix                      int64              `json:"unix"`
	GeneratedAtUTC            string             `json:"generated_at_utc"`
	Build                     string             `json:"build,omitempty"`
	RuleVersion               string             `json:"rule_version"`
	SandboxProfiles           []string           `json:"sandbox_profiles"`
	Total                     int                `json:"total_capability_mach_daemons"`
	SystemKeychainHolders     int                `json:"system_keychain_holders"`
	Reachable                 int                `json:"sandbox_reachable_capability_deputies"`
	ReachableSystemKeychain   int                `json:"sandbox_reachable_system_keychain_holders"`
	Deputies                  []CapabilityDeputy `json:"deputies"`
	Artifact                  string             `json:"artifact,omitempty"`
}

// CapabilityDeputyOptions controls how the census is gathered. The zero value
// uses production defaults suitable for the current macOS host.
type CapabilityDeputyOptions struct {
	LaunchDaemonRoots []string
	SandboxProfiles   []string
	Entitlements      []string
	Build             string
	CodesignPath      string
	PlutilPath        string
	Now               time.Time

	// ReadMachServices is exposed so tests can avoid launching plutil.
	ReadMachServices func(path string) (map[string]bool, string, string, error)
	// ReadEntitlements is exposed so tests can avoid launching codesign.
	ReadEntitlements func(program string) (map[string]bool, error)
}

// DefaultCapabilityDeputyOptions returns options that reproduce the 26A428
// overseer verification: LaunchDaemons + LaunchAgents, application.sb plus
// appsandbox-common.sb, and the five capability entitlements.
func DefaultCapabilityDeputyOptions() CapabilityDeputyOptions {
	return CapabilityDeputyOptions{
		LaunchDaemonRoots: []string{
			"/System/Library/LaunchDaemons",
			"/System/Library/LaunchAgents",
		},
		SandboxProfiles: []string{
			"/System/Library/Sandbox/Profiles/application.sb",
			"/System/Library/Sandbox/Profiles/appsandbox-common.sb",
		},
		Entitlements: CapabilityDeputyEntitlements(),
		CodesignPath: "codesign",
		PlutilPath:   "plutil",
	}
}

// CapabilityDeputyEntitlements returns the entitlement keys that identify a
// capability deputy.
func CapabilityDeputyEntitlements() []string {
	return []string{
		"com.apple.private.system-keychain",
		"keychain-access-groups",
		"com.apple.private.tcc.allow",
		"com.apple.private.tcc.allow.overridable",
		"com.apple.private.security.storage-exempt.heritable",
	}
}

// DefaultCapabilityDeputyArtifactPath returns the canonical artifact path used
// by the appleworm-mem subcommand and the overseer.
func DefaultCapabilityDeputyArtifactPath() string {
	if env := strings.TrimSpace(os.Getenv("APPLEWORM_CAPABILITY_DEPUTY_ARTIFACT")); env != "" {
		return env
	}
	return filepath.Join("data", "intel", "capability_deputy_census_latest.json")
}

var globalNameRe = regexp.MustCompile(`\(\s*global-name\s+"([^"]+)"`)

// ParseSandboxGlobalNames extracts the quoted global-name entries from one or
// more Sandbox profile files. The regex matches the form used by application.sb
// and appsandbox-common.sb; it intentionally reproduces the 222-name intersection
// that yields 84 sandbox-reachable capability deputies on 26A428.
func ParseSandboxGlobalNames(paths []string) (map[string]bool, error) {
	names := make(map[string]bool)
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read sandbox profile %s: %w", path, err)
		}
		for _, m := range globalNameRe.FindAllStringSubmatch(string(data), -1) {
			if name := strings.TrimSpace(m[1]); name != "" {
				names[name] = true
			}
		}
	}
	return names, nil
}

// EnumerateCapabilityDeputies walks the configured LaunchDaemon/LaunchAgent
// roots, resolves each plist's program, reads its entitlements, and returns the
// set of capability deputies whose MachServices intersect the allowed sandbox
// global names.
func EnumerateCapabilityDeputies(opts CapabilityDeputyOptions) (CapabilityDeputyCensus, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	if len(opts.LaunchDaemonRoots) == 0 {
		opts.LaunchDaemonRoots = DefaultCapabilityDeputyOptions().LaunchDaemonRoots
	}
	if len(opts.SandboxProfiles) == 0 {
		opts.SandboxProfiles = DefaultCapabilityDeputyOptions().SandboxProfiles
	}
	if len(opts.Entitlements) == 0 {
		opts.Entitlements = CapabilityDeputyEntitlements()
	}
	if opts.ReadMachServices == nil {
		opts.ReadMachServices = defaultReadMachServices(opts.PlutilPath)
	}
	if opts.ReadEntitlements == nil {
		opts.ReadEntitlements = defaultReadEntitlements(opts.CodesignPath)
	}
	if strings.TrimSpace(opts.Build) == "" {
		opts.Build = currentBuildVersion()
	}

	globalNames, err := ParseSandboxGlobalNames(opts.SandboxProfiles)
	if err != nil {
		return CapabilityDeputyCensus{}, err
	}

	census := CapabilityDeputyCensus{
		Unix:            opts.Now.Unix(),
		GeneratedAtUTC:  opts.Now.Format(time.RFC3339),
		Build:           opts.Build,
		RuleVersion:     capabilityDeputyRuleVersion,
		SandboxProfiles: opts.SandboxProfiles,
	}

	entitlementSet := make(map[string]bool)
	for _, e := range opts.Entitlements {
		entitlementSet[e] = true
	}

	seen := make(map[string]bool)
	for _, root := range opts.LaunchDaemonRoots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".plist") {
				continue
			}
			plistPath := filepath.Join(root, entry.Name())
			machServices, label, program, err := opts.ReadMachServices(plistPath)
			if err != nil || len(machServices) == 0 || program == "" {
				continue
			}
			entitlements, err := opts.ReadEntitlements(program)
			if err != nil {
				continue
			}
			var caps []string
			systemKeychain := false
			for e := range entitlements {
				if entitlementSet[e] {
					caps = append(caps, e)
					if e == "com.apple.private.system-keychain" {
						systemKeychain = true
					}
				}
			}
			if len(caps) == 0 {
				continue
			}
			var reachable []string
			for s := range machServices {
				if globalNames[s] {
					reachable = append(reachable, s)
				}
			}
			if len(reachable) == 0 {
				continue
			}
			sort.Strings(reachable)

			key := label + "|" + program
			if seen[key] {
				continue
			}
			seen[key] = true

			sort.Strings(caps)
			census.Total++
			if systemKeychain {
				census.SystemKeychainHolders++
			}
			census.Reachable++
			if systemKeychain {
				census.ReachableSystemKeychain++
			}
			census.Deputies = append(census.Deputies, CapabilityDeputy{
				Label:          label,
				Program:        program,
				ProgramBase:    filepath.Base(program),
				MachServices:   sortedStrings(machServices),
				ReachableNames: reachable,
				Capabilities:   caps,
				SystemKeychain: systemKeychain,
				Root:           root,
				Build:          opts.Build,
			})
		}
	}

	sort.SliceStable(census.Deputies, func(i, j int) bool {
		if census.Deputies[i].SystemKeychain != census.Deputies[j].SystemKeychain {
			return census.Deputies[i].SystemKeychain
		}
		return strings.ToLower(census.Deputies[i].Label) < strings.ToLower(census.Deputies[j].Label)
	})

	return census, nil
}

// StaticLeads converts a census into one static lead per deputy. The leads are
// hypotheses, not Gate-0 proof; each names the required runtime artifact and
// the authorization-state bug shape.
func (c CapabilityDeputyCensus) StaticLeads() []learning.StaticLead {
	var leads []learning.StaticLead
	now := time.Now().Unix()
	for _, d := range c.Deputies {
		lead := learning.StaticLead{
			ID:           capabilityDeputyLeadID(c, d),
			Unix:         now,
			Source:       "capability-deputy-emitter",
			SourceBuild:  c.Build,
			TargetBuild:  c.Build,
			ImagePath:    d.Program,
			ImageSHA256:  "",
			RuleID:       "capability-deputy.intersection",
			RuleVersion:  capabilityDeputyRuleVersion,
			BacktestID:   "capability-deputy-known-finding:CVE-2026-84628,CVE-2026-84612",
			PatternKind:  capabilityDeputyPatternKind,
			TrustedField: "authorization-state",
			MissingCheck: "daemon XPC/Mach endpoint does not re-authorize the caller against the protected object, OR at least one exported selector mints a capability (bookmark->URL / FPSandboxingURLWrapper / sandbox_extension / security-scoped resource / file URL / inode / token) while omitting the access-specifier/entitlement/audit-token gate that a sibling selector on the same interface enforces (intra-interface authorization-gate omission)",
			Sink:         capabilityDeputySink(d.Capabilities),
			BoundaryHypothesis: fmt.Sprintf(
				"App Sandbox -> %s (%s); reachable Mach service(s): %s",
				d.Label, d.ProgramBase, strings.Join(d.ReachableNames, ", ")),
			RequiredRuntimeArtifact: capabilityDeputyRequiredArtifact(d),
			DisasmArtifact:          "capability-deputy census: application.sb global-name intersect capability entitlement holder; REQUIRED next step: class-dump the deputy's XPC/MIG interface and diff per-selector authorization gates (intra-interface authorization-gate omission differential, see auth-bypass)",
			ProvenanceSHA256:        capabilityDeputyProvenanceSHA(c, d),
			Skill:                   capabilityDeputySkill,
			RewardCeilingUSD:        capabilityDeputyReward(d),
			Status:                  "open",
			Notes: fmt.Sprintf(
				"capability-deputy %s on %s; capabilities=%s; mach_services=%s; reachable=%s; root=%s; REQUIRED method: intra-interface authorization-gate omission differential across ALL exported selectors (auth-bypass)",
				d.Label, c.Build, strings.Join(d.Capabilities, ","),
				strings.Join(d.MachServices, ","),
				strings.Join(d.ReachableNames, ","), d.Root),
		}
		leads = append(leads, lead)
	}
	return leads
}

func capabilityDeputySink(caps []string) string {
	if containsString(caps, "com.apple.private.system-keychain") || containsString(caps, "keychain-access-groups") {
		return "System Keychain / protected credential access"
	}
	if containsString(caps, "com.apple.private.tcc.allow") || containsString(caps, "com.apple.private.tcc.allow.overridable") {
		return "TCC-protected state access"
	}
	return "protected storage / state access"
}

func capabilityDeputyRequiredArtifact(d CapabilityDeputy) string {
	return fmt.Sprintf(
		"Gate-0 proof: class-dump ALL exported selectors of %s (%s) reachable over %s, find the selector that mints a capability (bookmark->URL / sandbox_extension / security-scoped resource / file URL / token) while omitting the access-specifier/entitlement/audit-token gate a sibling selector enforces, then from a stock sandboxed app drive that selector and observe unauthorized access to %s that the same app cannot obtain from a correctly-gated sibling in the same run (ORACLE_VALID=1); distinct Apple victim/consumer required; static census alone is not proof",
		d.Label, d.ProgramBase, strings.Join(d.ReachableNames, ", "), capabilityDeputySink(d.Capabilities))
}

func capabilityDeputyReward(d CapabilityDeputy) int {
	if d.SystemKeychain {
		return 250000
	}
	return 100000
}

func capabilityDeputyLeadID(c CapabilityDeputyCensus, d CapabilityDeputy) string {
	base := strings.ToLower(d.Label)
	base = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(base, "-")
	base = strings.Trim(base, "-")
	if base == "" {
		base = "capability-deputy"
	}
	if len(base) > 72 {
		base = strings.Trim(base[:72], "-")
	}
	h := sha256.New()
	for _, s := range []string{c.Build, d.Label, d.Program, strings.Join(d.Capabilities, ","), strings.Join(d.ReachableNames, ",")} {
		h.Write([]byte(strings.ToLower(strings.TrimSpace(s))))
		h.Write([]byte{0})
	}
	return "static-lead:capability-deputy-" + base + ":" + hex.EncodeToString(h.Sum(nil))[:12]
}

func capabilityDeputyProvenanceSHA(c CapabilityDeputyCensus, d CapabilityDeputy) string {
	h := sha256.New()
	for _, s := range []string{c.RuleVersion, c.Build, d.Label, d.Program, strings.Join(d.Capabilities, ","), strings.Join(d.ReachableNames, ",")} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// WriteCapabilityDeputyCensus writes the census artifact as indented JSON.
func WriteCapabilityDeputyCensus(path string, census CapabilityDeputyCensus) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	body, err := json.MarshalIndent(census, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	return os.WriteFile(path, body, 0o644)
}

// ReadCapabilityDeputyCensus reads a census artifact written by WriteCapabilityDeputyCensus.
func ReadCapabilityDeputyCensus(path string) (CapabilityDeputyCensus, error) {
	var census CapabilityDeputyCensus
	data, err := os.ReadFile(path)
	if err != nil {
		return census, err
	}
	if err := json.Unmarshal(data, &census); err != nil {
		return census, err
	}
	return census, nil
}

func defaultReadMachServices(plutilPath string) func(path string) (map[string]bool, string, string, error) {
	return func(path string) (map[string]bool, string, string, error) {
		if plutilPath == "" {
			plutilPath = "plutil"
		}
		out, err := exec.Command(plutilPath, "-convert", "json", "-o", "-", path).Output()
		if err != nil {
			return nil, "", "", err
		}
		var parsed struct {
			Label            string                 `json:"Label"`
			Program          string                 `json:"Program"`
			ProgramArguments []string               `json:"ProgramArguments"`
			MachServices     map[string]interface{} `json:"MachServices"`
		}
		if err := json.Unmarshal(out, &parsed); err != nil {
			return nil, "", "", err
		}
		program := strings.TrimSpace(parsed.Program)
		if program == "" && len(parsed.ProgramArguments) > 0 {
			program = strings.TrimSpace(parsed.ProgramArguments[0])
		}
		if program == "" {
			return nil, "", "", fmt.Errorf("no program in %s", path)
		}
		if _, err := os.Stat(program); err != nil {
			return nil, "", "", err
		}
		services := make(map[string]bool)
		for name, v := range parsed.MachServices {
			if name != "" && v != nil {
				services[name] = true
			}
		}
		return services, parsed.Label, program, nil
	}
}

var entitlementKeyRe = regexp.MustCompile(`<key>([^<]+)</key>`)

func defaultReadEntitlements(codesignPath string) func(program string) (map[string]bool, error) {
	return func(program string) (map[string]bool, error) {
		if codesignPath == "" {
			codesignPath = "codesign"
		}
		out, err := exec.Command(codesignPath, "-d", "--entitlements", "-", "--xml", program).Output()
		if err != nil {
			return nil, err
		}
		entitlements := make(map[string]bool)
		for _, m := range entitlementKeyRe.FindAllStringSubmatch(string(out), -1) {
			if key := strings.TrimSpace(m[1]); key != "" {
				entitlements[key] = true
			}
		}
		return entitlements, nil
	}
}

func currentBuildVersion() string {
	out, err := exec.Command("sw_vers", "-buildVersion").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func sortedStrings(m map[string]bool) []string {
	var out []string
	for s := range m {
		if s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
