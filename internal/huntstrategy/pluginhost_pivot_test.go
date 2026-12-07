package huntstrategy

import (
	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEnumeratePluginHostPivotCandidatesFindsDisableLibValidationPlusTCCAllow is
// the "TCC-entitled plug-in host" Target-Flag conversion route
// (apple-target-flags SKILL.md §7 item 1), made into a derived, re-runnable
// tool instead of frozen wall-record prose. A pivot candidate must carry BOTH
// disable-library-validation (loads arbitrary code) AND a tcc.allow*
// entitlement (the load inherits a TCC grant) -- either alone is not a pivot.
func TestEnumeratePluginHostPivotCandidatesFindsDisableLibValidationPlusTCCAllow(t *testing.T) {
	opts := PluginHostPivotOptions{
		Roots: []string{"/fake/root"},
		Build: "26A5388g",
		Now:   time.Date(2026, 8, 7, 0, 0, 0, 0, time.UTC),
		ListExecutables: func(roots []string) ([]string, error) {
			return []string{"/fake/root/a", "/fake/root/b", "/fake/root/c"}, nil
		},
		ReadEntitlements: func(program string) (map[string]bool, error) {
			switch program {
			case "/fake/root/a":
				// disable-library-validation only -- loads arbitrary code but
				// grants no TCC capability: not a pivot target.
				return map[string]bool{"com.apple.security.cs.disable-library-validation": true}, nil
			case "/fake/root/b":
				// both entitlements: a genuine pivot target.
				return map[string]bool{
					"com.apple.security.cs.disable-library-validation": true,
					"com.apple.private.tcc.allow":                      true,
				}, nil
			default:
				// neither entitlement.
				return map[string]bool{"com.apple.private.system-keychain": true}, nil
			}
		},
	}

	census, err := EnumeratePluginHostPivotCandidates(opts)
	require.NoError(t, err)

	assert.Equal(t, 3, census.TotalScanned)
	assert.Equal(t, 2, census.DisableLibValidation)
	require.Len(t, census.PivotCandidates, 1)
	assert.Equal(t, "/fake/root/b", census.PivotCandidates[0].Path)
	assert.Equal(t, []string{"com.apple.private.tcc.allow"}, census.PivotCandidates[0].Entitlements)
	assert.Equal(t, "26A5388g", census.Build)
}

// TestEnumeratePluginHostPivotCandidatesReportsZeroPivotsHonestly mirrors the
// real 26A5388g finding this tool replaces: disable-library-validation exists
// on real binaries, but none also carries a tcc.allow* entitlement, so there
// is no pivot target -- that must be a live, re-derivable "0", not a frozen
// number that only ever gets copy-pasted forward.
func TestEnumeratePluginHostPivotCandidatesReportsZeroPivotsHonestly(t *testing.T) {
	opts := PluginHostPivotOptions{
		Roots: []string{"/fake/root"},
		ListExecutables: func(roots []string) ([]string, error) {
			return []string{"/fake/root/a", "/fake/root/b"}, nil
		},
		ReadEntitlements: func(program string) (map[string]bool, error) {
			return map[string]bool{"com.apple.security.cs.disable-library-validation": true}, nil
		},
	}

	census, err := EnumeratePluginHostPivotCandidates(opts)
	require.NoError(t, err)

	assert.Equal(t, 2, census.DisableLibValidation)
	assert.Empty(t, census.PivotCandidates)
}

// TestEnumeratePluginHostPivotCandidatesDedupsRepeatedPaths guards against a
// root list that overlaps (e.g. a symlinked directory reachable from two of
// the configured roots) double-counting the same binary.
func TestEnumeratePluginHostPivotCandidatesDedupsRepeatedPaths(t *testing.T) {
	opts := PluginHostPivotOptions{
		Roots: []string{"/fake/root-one", "/fake/root-two"},
		ListExecutables: func(roots []string) ([]string, error) {
			return []string{"/fake/root/a", "/fake/root/a"}, nil
		},
		ReadEntitlements: func(program string) (map[string]bool, error) {
			return map[string]bool{
				"com.apple.security.cs.disable-library-validation": true,
				"com.apple.private.tcc.allow.overridable":          true,
			}, nil
		},
	}

	census, err := EnumeratePluginHostPivotCandidates(opts)
	require.NoError(t, err)

	assert.Equal(t, 1, census.TotalScanned)
	require.Len(t, census.PivotCandidates, 1)
}

// TestEnumeratePluginHostPivotCandidatesDefaultsRootsAndBuild proves the
// skill's "re-run the enumeration on a build bump" instruction is actually
// backed by a zero-config default, not just an injectable test seam.
func TestEnumeratePluginHostPivotCandidatesDefaultsRootsAndBuild(t *testing.T) {
	called := false
	opts := PluginHostPivotOptions{
		ListExecutables: func(roots []string) ([]string, error) {
			called = true
			assert.Equal(t, DefaultPluginHostPivotOptions().Roots, roots)
			return nil, nil
		},
		ReadEntitlements: func(program string) (map[string]bool, error) {
			return nil, nil
		},
	}

	_, err := EnumeratePluginHostPivotCandidates(opts)
	require.NoError(t, err)
	assert.True(t, called, "zero-value Roots must fall back to the default root list")
}

func TestPluginHostPivotCensusStaticLeadsOnlyForActualPivots(t *testing.T) {
	census := PluginHostPivotCensus{
		Build:                "26A5388g",
		Unix:                 time.Date(2026, 8, 7, 0, 0, 0, 0, time.UTC).Unix(),
		TotalScanned:         2830,
		DisableLibValidation: 33,
		PivotCandidates: []PluginHostPivotCandidate{
			{Path: "/usr/libexec/examplehost", Entitlements: []string{"com.apple.private.tcc.allow"}},
		},
	}

	leads := census.StaticLeads()
	require.Len(t, leads, 1, "one lead per actual pivot candidate, not per disable-library-validation hit")

	lead := leads[0]
	assert.Equal(t, "26A5388g", lead.TargetBuild)
	assert.Equal(t, "/usr/libexec/examplehost", lead.ImagePath)
	assert.Equal(t, pluginHostPivotPatternKind, lead.PatternKind)
	assert.Equal(t, "apple-target-flags", lead.Skill)
	assert.Contains(t, lead.BoundaryHypothesis, "/usr/libexec/examplehost")
	assert.Contains(t, lead.RequiredRuntimeArtifact, "Gate-0")
	require.NoError(t, learning.ValidateStaticLead(lead))
}

func TestPluginHostPivotCensusStaticLeadsEmptyWhenNoPivots(t *testing.T) {
	census := PluginHostPivotCensus{Build: "26A5388g", TotalScanned: 2830, DisableLibValidation: 33}
	assert.Empty(t, census.StaticLeads())
}

func TestPluginHostPivotCensusStaticLeadsDeriveSinkAndRewardFromEntitlement(t *testing.T) {
	unconditional := PluginHostPivotCensus{
		Build: "26A5388g",
		PivotCandidates: []PluginHostPivotCandidate{
			{Path: "/usr/libexec/unconditional", Entitlements: []string{"com.apple.private.tcc.allow"}},
		},
	}
	overridable := PluginHostPivotCensus{
		Build: "26A5388g",
		PivotCandidates: []PluginHostPivotCandidate{
			{Path: "/usr/libexec/overridable", Entitlements: []string{"com.apple.private.tcc.allow.overridable"}},
		},
	}

	uLead := unconditional.StaticLeads()[0]
	oLead := overridable.StaticLeads()[0]

	assert.NotEqual(t, uLead.Sink, oLead.Sink,
		"an unconditional grant and a user-overridable one are different severities and must not share a sink string")
	assert.Equal(t, 250000, uLead.RewardCeilingUSD, "unconditional com.apple.private.tcc.allow matches the top Target-Flag tier")
	assert.Equal(t, 100000, oLead.RewardCeilingUSD)
}
