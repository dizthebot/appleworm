package huntstrategy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Target-Flag conversion route 1 from apple-target-flags SKILL.md §7: pivot a
// uid=501 code-exec primitive into a TCC Target Flag by finding an
// already-signed binary that both (a) disables library validation -- so an
// attacker-supplied dylib loads into it -- and (b) already carries a
// com.apple.private.tcc.allow* entitlement, so the load inherits a live TCC
// grant. Either entitlement alone is not a pivot target.
//
// This replaces a one-off manual enumeration ("2830 executables across 5
// directories, 0 pivots") that had no backing tool, so the wall record's own
// "re-run the enumeration on a build bump" instruction had nothing to invoke.
const (
	pluginHostPivotRuleVersion            = "pluginhost-pivot/v1"
	pluginHostPivotPatternKind            = "tcc-target-flag-plugin-host-pivot"
	pluginHostPivotSkill                  = "apple-target-flags"
	pluginHostDisableLibraryValidationKey = "com.apple.security.cs.disable-library-validation"
	pluginHostTCCAllowPrefix              = "com.apple.private.tcc.allow"
)

// PluginHostPivotCandidate is one binary that carries both entitlements and
// is therefore a genuine plug-in-host pivot target.
type PluginHostPivotCandidate struct {
	Path         string   `json:"path"`
	Entitlements []string `json:"entitlements"`
}

// PluginHostPivotCensus is the full per-build enumeration result.
type PluginHostPivotCensus struct {
	Unix                 int64                      `json:"unix"`
	GeneratedAtUTC       string                     `json:"generated_at_utc"`
	Build                string                     `json:"build,omitempty"`
	RuleVersion          string                     `json:"rule_version"`
	Roots                []string                   `json:"roots"`
	TotalScanned         int                        `json:"total_scanned"`
	DisableLibValidation int                        `json:"disable_library_validation_count"`
	PivotCandidates      []PluginHostPivotCandidate `json:"pivot_candidates"`
	Artifact             string                     `json:"artifact,omitempty"`
}

// PluginHostPivotOptions controls how the census is gathered. The zero value
// uses production defaults suitable for the current macOS host.
type PluginHostPivotOptions struct {
	Roots        []string
	Build        string
	CodesignPath string
	Now          time.Time

	// ListExecutables is exposed so tests can avoid walking the real
	// filesystem.
	ListExecutables func(roots []string) ([]string, error)
	// ReadEntitlements is exposed so tests can avoid launching codesign; it
	// shares the exact reader capability-deputy census uses.
	ReadEntitlements func(program string) (map[string]bool, error)
}

// DefaultPluginHostPivotOptions returns the roots apple-target-flags SKILL.md
// §7 enumerated by hand: the only places Apple ships a binary/bundle that
// could plausibly be loaded into by an attacker with arbitrary-code-exec at
// uid=501.
func DefaultPluginHostPivotOptions() PluginHostPivotOptions {
	return PluginHostPivotOptions{
		Roots: []string{
			"/System/Applications",
			"/System/Library",
			"/usr/libexec",
			"/usr/sbin",
			"/System/iOSSupport",
		},
	}
}

// EnumeratePluginHostPivotCandidates walks the configured roots and reports
// every executable that carries BOTH disable-library-validation and a
// tcc.allow* entitlement. An empty PivotCandidates list with a non-zero
// DisableLibValidation count is the honest "route refuted, here is today's
// evidence" result -- not a hardcoded wall.
func EnumeratePluginHostPivotCandidates(opts PluginHostPivotOptions) (PluginHostPivotCensus, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	if len(opts.Roots) == 0 {
		opts.Roots = DefaultPluginHostPivotOptions().Roots
	}
	if strings.TrimSpace(opts.Build) == "" {
		opts.Build = currentBuildVersion()
	}
	if opts.ListExecutables == nil {
		opts.ListExecutables = defaultListExecutables
	}
	if opts.ReadEntitlements == nil {
		opts.ReadEntitlements = defaultReadEntitlements(opts.CodesignPath)
	}

	paths, err := opts.ListExecutables(opts.Roots)
	if err != nil {
		return PluginHostPivotCensus{}, err
	}

	census := PluginHostPivotCensus{
		Unix:           opts.Now.Unix(),
		GeneratedAtUTC: opts.Now.Format(time.RFC3339),
		Build:          opts.Build,
		RuleVersion:    pluginHostPivotRuleVersion,
		Roots:          opts.Roots,
	}

	seen := make(map[string]bool)
	for _, path := range paths {
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		census.TotalScanned++

		entitlements, err := opts.ReadEntitlements(path)
		if err != nil || !entitlements[pluginHostDisableLibraryValidationKey] {
			continue
		}
		census.DisableLibValidation++

		var tccKeys []string
		for key := range entitlements {
			if strings.HasPrefix(key, pluginHostTCCAllowPrefix) {
				tccKeys = append(tccKeys, key)
			}
		}
		if len(tccKeys) == 0 {
			continue
		}
		sort.Strings(tccKeys)
		census.PivotCandidates = append(census.PivotCandidates, PluginHostPivotCandidate{
			Path:         path,
			Entitlements: tccKeys,
		})
	}

	sort.Slice(census.PivotCandidates, func(i, j int) bool {
		return census.PivotCandidates[i].Path < census.PivotCandidates[j].Path
	})
	return census, nil
}

// StaticLeads converts each ACTUAL pivot candidate (both entitlements
// present) into one static hypothesis. A binary that only carries
// disable-library-validation is not a lead on its own -- it grants no TCC
// capability to pivot into -- so DisableLibValidation hits with no matching
// PivotCandidates produce zero leads, honestly.
func (c PluginHostPivotCensus) StaticLeads() []learning.StaticLead {
	var leads []learning.StaticLead
	now := time.Now().Unix()
	for _, candidate := range c.PivotCandidates {
		leads = append(leads, learning.StaticLead{
			ID:           pluginHostPivotLeadID(c, candidate),
			Unix:         now,
			Source:       "pluginhost-pivot-emitter",
			SourceBuild:  c.Build,
			TargetBuild:  c.Build,
			ImagePath:    candidate.Path,
			RuleVersion:  pluginHostPivotRuleVersion,
			PatternKind:  pluginHostPivotPatternKind,
			TrustedField: "code-signature entitlements",
			MissingCheck: "binary disables library validation while also carrying a TCC grant entitlement",
			Sink:         pluginHostPivotSink(candidate.Entitlements),
			BoundaryHypothesis: fmt.Sprintf(
				"uid=501 code-exec -> load an attacker dylib into %s (disable-library-validation) -> inherit %s",
				candidate.Path, strings.Join(candidate.Entitlements, ", ")),
			RequiredRuntimeArtifact: fmt.Sprintf(
				"Gate-0 proof: an attacker dylib actually loads into %s from a uid=501 code-exec primitive and a TCC-gated "+
					"action it could not otherwise perform is observed; static entitlement census alone is not proof",
				candidate.Path),
			DisasmArtifact:   "pluginhost-pivot census: codesign entitlement intersection (disable-library-validation + tcc.allow*)",
			Skill:            pluginHostPivotSkill,
			RewardCeilingUSD: pluginHostPivotReward(candidate.Entitlements),
			Status:           "open",
			Notes: fmt.Sprintf(
				"pluginhost-pivot %s on %s; entitlements=%s; scanned=%d; disable-library-validation=%d",
				candidate.Path, c.Build, strings.Join(candidate.Entitlements, ","), c.TotalScanned, c.DisableLibValidation),
		})
	}
	return leads
}

// pluginHostPivotSink names which TCC grant was actually found, mirroring
// capabilityDeputySink: an unconditional com.apple.private.tcc.allow and a
// user-overridable com.apple.private.tcc.allow.overridable are different
// severities and must not collapse into one flat description.
func pluginHostPivotSink(entitlements []string) string {
	if containsString(entitlements, "com.apple.private.tcc.allow") {
		return "TCC-protected state access (unconditional grant via com.apple.private.tcc.allow)"
	}
	if containsString(entitlements, "com.apple.private.tcc.allow.overridable") {
		return "TCC-protected state access (user-overridable grant via com.apple.private.tcc.allow.overridable)"
	}
	return "TCC-protected state access"
}

// pluginHostPivotReward mirrors capabilityDeputyReward's severity split: an
// unconditional grant the user cannot revoke matches the top Target-Flag
// tier; a user-overridable one is one tier down.
func pluginHostPivotReward(entitlements []string) int {
	if containsString(entitlements, "com.apple.private.tcc.allow") {
		return 250000
	}
	return 100000
}

var pluginHostPivotIDSanitizeRe = regexp.MustCompile(`[^a-z0-9]+`)

func pluginHostPivotLeadID(c PluginHostPivotCensus, candidate PluginHostPivotCandidate) string {
	base := pluginHostPivotIDSanitizeRe.ReplaceAllString(strings.ToLower(filepath.Base(candidate.Path)), "-")
	base = strings.Trim(base, "-")
	if base == "" {
		base = "pluginhost-pivot"
	}
	h := sha256.New()
	for _, s := range []string{c.Build, candidate.Path, strings.Join(candidate.Entitlements, ",")} {
		h.Write([]byte(strings.ToLower(strings.TrimSpace(s))))
		h.Write([]byte{0})
	}
	return "static-lead:pluginhost-pivot-" + base + ":" + hex.EncodeToString(h.Sum(nil))[:12]
}

// defaultListExecutables walks the real filesystem for regular files with at
// least one executable bit set. Permission errors on individual entries are
// skipped rather than aborting the whole walk -- a locked-down subtree must
// not hide results from the rest of the roots.
func defaultListExecutables(roots []string) ([]string, error) {
	var out []string
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if info.Mode()&0o111 == 0 {
				return nil
			}
			out = append(out, path)
			return nil
		})
	}
	return out, nil
}
