package huntstrategy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSandboxGlobalNames(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "application.sb")
	require.NoError(t, os.WriteFile(profile, []byte(`
(allow mach-lookup (global-name "com.apple.devicecheckd"))
(allow mach-lookup
    (global-name "com.apple.mediaremoted.xpc")
    (global-name "com.apple.example"))
(global-name-prefix "com.apple.private.")
`), 0o644))

	names, err := ParseSandboxGlobalNames([]string{profile})
	require.NoError(t, err)
	assert.True(t, names["com.apple.devicecheckd"])
	assert.True(t, names["com.apple.mediaremoted.xpc"])
	assert.True(t, names["com.apple.example"])
	assert.False(t, names["com.apple.private"])
}

func TestEnumerateCapabilityDeputies(t *testing.T) {
	opts := CapabilityDeputyOptions{
		LaunchDaemonRoots: []string{"/fake/launchdaemons"},
		SandboxProfiles:   []string{},
		Entitlements:      CapabilityDeputyEntitlements(),
		Build:             "26A428",
		Now:               time.Date(2026, 9, 25, 7, 45, 0, 0, time.UTC),
		ReadMachServices: func(path string) (map[string]bool, string, string, error) {
			return map[string]bool{
				"com.apple.devicecheckd":    true,
				"com.apple.mediaremoted.xpc": true,
				"com.apple.unreachable":     true,
			}, "com.apple.devicecheckd", "/System/Library/devicecheckd", nil
		},
		ReadEntitlements: func(program string) (map[string]bool, error) {
			return map[string]bool{
				"com.apple.private.system-keychain": true,
				"keychain-access-groups":            true,
			}, nil
		},
	}
	// No sandbox profiles means no global names, so no deputies.
	census, err := EnumerateCapabilityDeputies(opts)
	require.NoError(t, err)
	assert.Equal(t, 0, census.Reachable)

	// Now give it a sandbox profile that allows devicecheckd only, and a
	// launchd plist file so EnumerateCapabilityDeputies has something to scan.
	dir := t.TempDir()
	profile := filepath.Join(dir, "application.sb")
	require.NoError(t, os.WriteFile(profile, []byte(`(allow mach-lookup (global-name "com.apple.devicecheckd"))`), 0o644))
	opts.SandboxProfiles = []string{profile}
	launchDir := filepath.Join(dir, "LaunchDaemons")
	require.NoError(t, os.MkdirAll(launchDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(launchDir, "com.apple.devicecheckd.plist"), []byte("<plist></plist>"), 0o644))
	opts.LaunchDaemonRoots = []string{launchDir}

	census, err = EnumerateCapabilityDeputies(opts)
	require.NoError(t, err)
	assert.Equal(t, 1, census.Reachable)
	assert.Equal(t, 1, census.ReachableSystemKeychain)
	assert.Len(t, census.Deputies, 1)
	assert.Equal(t, "com.apple.devicecheckd", census.Deputies[0].Label)
	assert.Equal(t, []string{"com.apple.devicecheckd"}, census.Deputies[0].ReachableNames)
	assert.True(t, census.Deputies[0].SystemKeychain)
}

func TestCapabilityDeputyCensusStaticLeads(t *testing.T) {
	census := CapabilityDeputyCensus{
		Build:    "26A428",
		Unix:     time.Date(2026, 9, 25, 7, 45, 0, 0, time.UTC).Unix(),
		Deputies: []CapabilityDeputy{
			{
				Label:          "com.apple.devicecheckd",
				Program:        "/System/Library/devicecheckd",
				ProgramBase:    "devicecheckd",
				ReachableNames: []string{"com.apple.devicecheckd"},
				Capabilities:   []string{"com.apple.private.system-keychain"},
				SystemKeychain: true,
			},
			{
				Label:          "com.apple.mediaremoted",
				Program:        "/System/Library/mediaremoted",
				ProgramBase:    "mediaremoted",
				ReachableNames: []string{"com.apple.mediaremoted.xpc"},
				Capabilities:   []string{"com.apple.private.tcc.allow"},
				SystemKeychain: false,
			},
		},
	}
	leads := census.StaticLeads()
	require.Len(t, leads, 2)

	devicecheck := leads[0]
	assert.True(t, strings.HasPrefix(devicecheck.ID, "static-lead:"))
	assert.Equal(t, "capability-deputy-emitter", devicecheck.Source)
	assert.Equal(t, "26A428", devicecheck.TargetBuild)
	assert.Equal(t, capabilityDeputyPatternKind, devicecheck.PatternKind)
	assert.Equal(t, "auth-bypass", devicecheck.Skill)
	assert.Equal(t, 250000, devicecheck.RewardCeilingUSD)
	assert.Contains(t, devicecheck.BoundaryHypothesis, "com.apple.devicecheckd")
	assert.Contains(t, devicecheck.RequiredRuntimeArtifact, "Gate-0 proof")
	assert.Contains(t, devicecheck.RequiredRuntimeArtifact, "selector", "lead must require enumerating all interface selectors")
	assert.Contains(t, devicecheck.MissingCheck, "sibling", "lead must name the sibling-gate omission shape (intra-interface differential)")
	assert.Contains(t, devicecheck.DisasmArtifact, "class-dump", "lead must route the lane into class-dumping the interface")

	mediaremote := leads[1]
	assert.Equal(t, 100000, mediaremote.RewardCeilingUSD)
	assert.Contains(t, mediaremote.Sink, "TCC")
}

func TestCapabilityDeputyCensusRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "census.json")
	census := CapabilityDeputyCensus{
		Build:   "26A428",
		Unix:    time.Date(2026, 9, 25, 7, 45, 0, 0, time.UTC).Unix(),
		Deputies: []CapabilityDeputy{
			{Label: "com.apple.devicecheckd", Program: "/System/Library/devicecheckd", SystemKeychain: true},
		},
	}
	require.NoError(t, WriteCapabilityDeputyCensus(path, census))
	loaded, err := ReadCapabilityDeputyCensus(path)
	require.NoError(t, err)
	assert.Equal(t, census.Build, loaded.Build)
	assert.Len(t, loaded.Deputies, 1)
	assert.Equal(t, "com.apple.devicecheckd", loaded.Deputies[0].Label)
}

func TestCapabilityDeputyStaticLeadValidation(t *testing.T) {
	census := CapabilityDeputyCensus{
		Build: "26A428",
		Deputies: []CapabilityDeputy{
			{
				Label:          "com.apple.devicecheckd",
				Program:        "/System/Library/devicecheckd",
				ReachableNames: []string{"com.apple.devicecheckd"},
				Capabilities:   []string{"com.apple.private.system-keychain"},
				SystemKeychain: true,
			},
		},
	}
	for _, lead := range census.StaticLeads() {
		require.NoError(t, learning.ValidateStaticLead(lead), lead.ID)
	}
}
