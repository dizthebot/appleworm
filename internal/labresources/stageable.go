package labresources

import (
	"encoding/json"
	"os"
	"strings"
)

// EnvSelfAuditState overrides the path of the self-audit state file that records the build
// the host's enrolled seed channel currently offers (host_seed.offer_build, written by
// scripts/self_audit.py host_seed_freshness). Default: data/self_audit_state.json.
const EnvSelfAuditState = "APPLEWORM_SELF_AUDIT_STATE"

const defaultSelfAuditState = "data/self_audit_state.json"

// LiveHostVersionBuild returns the runtime host's macOS product version and build
// (env-pinnable via EnvHostVersion/EnvHostBuild for tests).
func LiveHostVersionBuild() (version, build string, err error) {
	return liveHostMacOSVersionBuild()
}

// LiveHostBuild returns the normalized live host build, or "" when it cannot be read.
func LiveHostBuild() string {
	_, build, err := liveHostMacOSVersionBuild()
	if err != nil {
		return ""
	}
	return NormalizeAppleBuild(build)
}

// HostSeedOfferBuild returns the normalized build the host's enrolled seed channel offers
// (the typed host_seed.offer_build state), or "" when none is recorded/readable.
func HostSeedOfferBuild() string {
	path := strings.TrimSpace(os.Getenv(EnvSelfAuditState))
	if path == "" {
		path = defaultSelfAuditState
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var st struct {
		HostSeed struct {
			OfferBuild string `json:"offer_build"`
		} `json:"host_seed"`
	}
	if json.Unmarshal(raw, &st) != nil {
		return ""
	}
	return NormalizeAppleBuild(st.HostSeed.OfferBuild)
}

// BuildStageable is the pure predicate behind BuildStageableOnHost: a Tart SIP base can be
// staged for build iff it is the live host build, is already a registered Tart base, or is
// the build the enrolled seed offers (host-seed-autoupdate installs it, then tart-base-refresh
// rebuilds the bases for it). Any other build can never get a base on this host.
func (r Resources) BuildStageable(build, hostBuild, seedOfferBuild string) bool {
	b := NormalizeAppleBuild(build)
	if b == "" {
		return false
	}
	for _, known := range []string{hostBuild, seedOfferBuild} {
		if k := NormalizeAppleBuild(known); k != "" && strings.EqualFold(k, b) {
			return true
		}
	}
	return r.TartBaseRegisteredForBuild(b, "")
}

// BuildStageableOnHost is the single source of truth for "can a Tart base for this build
// ever exist on the runtime host". Missing inventory degrades conservatively to host-build /
// seed-offer only (never a false "registered").
func BuildStageableOnHost(build string) bool {
	res, _ := LoadFromEnv() // zero Resources on error: no registered bases
	return res.BuildStageable(build, LiveHostBuild(), HostSeedOfferBuild())
}
