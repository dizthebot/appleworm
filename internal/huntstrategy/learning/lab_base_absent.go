package learning

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/appleworm/internal/labresources"
)

// failure_subtype=tart-vm used to be a single broadcast key covering two
// DISJOINT blocker classes:
//
//  1. lane health / fleet contention - the base IS registered; clone, boot, cap,
//     or guest-agent failed. A host-exact `verify-vm -smoke` PASS genuinely
//     clears this, and the fleet-scoped resource_delta route un-parks it.
//  2. absent historical base - the lead needs an exact pre-fix victim build
//     (25F84, 25G72, 25E253, ...) that is not in typed tart.bases. No host-exact
//     smoke can ever produce that guest.
//
// Sharing one key meant every lane-health resource_delta un-parked class-2 leads
// that immediately re-parked, and made class-2 demand invisible to the producer
// that would have to stage the missing guests. `lab-base-absent` is the typed key
// for class 2 and is deliberately NOT in resourceSubtypeCapabilityRefutation: a
// host-exact smoke says nothing about an absent historical base.
//
// The hunt prompt (runner/hunter-contracts.mjs BLOCKING_CALL_DEADLINE_CONTRACT)
// already states this typing rule, but nothing enforced it at the WRITE point, so
// mistyped rows kept landing. The gate below enforces it from the row's OWN typed
// required base/build against the typed base registry - structured fields only,
// never a substring of the lead, target, or oracle result.
const labBaseAbsentSubtype = "lab-base-absent"

// labResourcesConfigRelPath is the typed lab inventory, relative to the APPLEWORM
// checkout root.
var labResourcesConfigRelPath = filepath.Join("config", "lab-resources.yaml")

var (
	labResourcesMu     sync.Mutex
	labResourcesCache  labresources.Resources
	labResourcesStamp  time.Time
	labResourcesCached bool
)

const labResourcesCacheTTL = 30 * time.Second

// labResourcesConfigPath resolves the typed lab inventory the same way the rest
// of the package anchors its state: explicit env override first, then the
// checkout root derived from the lead work root.
func labResourcesConfigPath() string {
	if p := strings.TrimSpace(os.Getenv(labresources.EnvConfigPath)); p != "" {
		return p
	}
	return filepath.Join(filepath.Dir(filepath.Dir(leadRoot())), labResourcesConfigRelPath)
}

// LabResourcesInventory returns the typed lab inventory, re-read at most once per
// TTL so bulk ledger normalization does not parse the YAML per row.
func LabResourcesInventory() (labresources.Resources, bool) {
	labResourcesMu.Lock()
	defer labResourcesMu.Unlock()
	if labResourcesCached && time.Since(labResourcesStamp) < labResourcesCacheTTL {
		return labResourcesCache, labResourcesCache.Version != 0
	}
	res, err := labresources.Load(labResourcesConfigPath())
	if err != nil {
		res = labresources.Resources{}
	}
	labResourcesCache = res
	labResourcesStamp = time.Now()
	labResourcesCached = true
	return res, err == nil
}

// ResetLabResourcesCache drops the memoized inventory. Tests that write a config
// on disk call this so the next read observes it.
func ResetLabResourcesCache() {
	labResourcesMu.Lock()
	defer labResourcesMu.Unlock()
	labResourcesCache = labresources.Resources{}
	labResourcesCached = false
	labResourcesStamp = time.Time{}
}

var (
	liveHostBuildMu    sync.Mutex
	liveHostBuildCache string
	liveHostBuildStamp time.Time
)

// liveHostBuild returns the normalized macOS build the runtime host is running
// now. CurrentHostBuild execs sw_vers and this is consulted per ledger row on
// read paths, so the answer is memoized for labResourcesCacheTTL. It is a
// variable so tests can pin the live host build.
var liveHostBuild = func() string {
	liveHostBuildMu.Lock()
	defer liveHostBuildMu.Unlock()
	if !liveHostBuildStamp.IsZero() && time.Since(liveHostBuildStamp) < labResourcesCacheTTL {
		return liveHostBuildCache
	}
	liveHostBuildCache = labresources.NormalizeAppleBuild(CurrentHostBuild())
	liveHostBuildStamp = time.Now()
	return liveHostBuildCache
}

// FeedbackRequiredLabBaseRegistered reports whether the guest a row declares it
// needs is present in the typed base registry, and whether the row declared one
// at all.
//
// declared=false means the row named no required base/build. That is NOT
// evidence either way: an undeclared row stays on whatever subtype the writer
// chose, because guessing the class from prose is exactly the substring gate this
// change exists to remove.
func FeedbackRequiredLabBaseRegistered(r FeedbackRecord) (registered, declared bool) {
	base := strings.TrimSpace(r.RequiredBase)
	build := labresources.NormalizeAppleBuild(r.RequiredBuild)
	if base == "" && build == "" {
		return false, false
	}
	res, ok := LabResourcesInventory()
	if !ok {
		// No readable inventory: refuse to manufacture an absence verdict.
		return true, false
	}
	if build != "" {
		sip := ""
		if r.SIPEnabled {
			sip = "on"
		}
		if res.TartBaseRegisteredForBuild(build, sip) {
			return true, true
		}
		// A build registered under the other SIP state is still a registered
		// build; only a build absent from the typed list is a class-2 blocker.
		if sip != "" && res.TartBaseRegisteredForBuild(build, "") {
			return true, true
		}
	}
	if base != "" && res.TartBaseRegisteredByName(base) {
		return true, true
	}
	if hostExactRequirementSuperseded(r, res) {
		return true, true
	}
	return false, true
}

// hostExactRequirement reports whether a lab-base requirement asked for the build the host itself ran when the
// row was written ("the live host's own base") rather than a specific historical victim build. The one
// definition shared by the supersession rule and the escalation park backfill.
func hostExactRequirement(hostBuild, requiredBuild string) bool {
	required := labresources.NormalizeAppleBuild(requiredBuild)
	return required != "" && strings.EqualFold(labresources.NormalizeAppleBuild(hostBuild), required)
}

// hostExactRequirementSuperseded reports whether a row's required build was the
// live host's own build when the row was written, and the host has since moved to
// a build whose base is registered.
//
// Tart bases track the live host build (the host auto-updates to the newest
// seed). A row whose typed HostEnv.Build equals its RequiredBuild asked for "the
// live host's base"; once the host runs another build whose base (with the row's
// SIP requirement, strictly: no fallback to the other SIP state) is registered,
// the requirement moved with the host and is satisfied. A lead that still needs
// the old build re-asserts it while the host runs a different build, which types
// the row as a specific requirement (HostEnv.Build != RequiredBuild) that never
// supersedes, so the rule self-corrects. Base-name-only rows (no build) never
// supersede.
func hostExactRequirementSuperseded(r FeedbackRecord, res labresources.Resources) bool {
	if r.HostEnv == nil {
		return false
	}
	if !hostExactRequirement(r.HostEnv.Build, r.RequiredBuild) {
		return false
	}
	required := labresources.NormalizeAppleBuild(r.RequiredBuild)
	live := labresources.NormalizeAppleBuild(liveHostBuild())
	if live == "" || strings.EqualFold(live, required) {
		return false
	}
	sip := ""
	if r.SIPEnabled {
		sip = "on"
	}
	return res.TartBaseRegisteredForBuild(live, sip)
}

// applyFeedbackLabBaseAbsentRetype corrects a tart-vm row whose own typed
// required base/build proves it is an absent-historical-base blocker.
//
// Retype, not clear: the resource IS absent, so the lead must stay parked. What
// changes is WHICH key it is parked on, so that a fleet lane-health delta no
// longer speaks for it and so the base-demand queue can route the missing guest
// to the producer. The original claim is preserved in
// FailureSubtypeRetyped/RetypedBy.
func applyFeedbackLabBaseAbsentRetype(r FeedbackRecord) FeedbackRecord {
	if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
		return r
	}
	// A resource_delta row ANNOUNCES the resource arrived; its subtype is the
	// broadcast key, not a blocker claim. Never retype it, for the same reason
	// applyFeedbackCapabilityRefutation never refutes it.
	if r.ResourceDelta {
		return r
	}
	originalSubtype := strings.TrimSpace(r.FailureSubtype)
	if !strings.EqualFold(originalSubtype, "tart-vm") && !strings.EqualFold(originalSubtype, "prerequisite-missing") {
		return r
	}
	registered, declared := FeedbackRequiredLabBaseRegistered(r)
	if !declared || registered {
		return r
	}
	r.FailureSubtypeRetyped = originalSubtype
	r.FailureSubtypeRetypedBy = strings.TrimSpace(strings.Join([]string{
		strings.TrimSpace(r.RequiredBase),
		strings.TrimSpace(r.RequiredBuild),
	}, " "))
	r.FailureSubtype = labBaseAbsentSubtype
	return r
}

// LabBaseDemand is one deduplicated producer work item: an exact lab guest that
// blocked leads are waiting on. It is the tart analogue of
// `apple-cves variant-demand` - a routable list the base producer can consume
// instead of reading lead prose.
type LabBaseDemand struct {
	Build     string   `json:"build"`
	SIP       string   `json:"sip,omitempty"`
	Base      string   `json:"base,omitempty"`
	Leads     []string `json:"leads"`
	LeadCount int      `json:"lead_count"`
	Rows      int      `json:"rows"`
	LatestRow int64    `json:"latest_unix"`
	// Typed reports whether the group key came from the row's typed
	// RequiredBuild/RequiredBase. Untyped demand is aggregated into a single
	// group so the unroutable remainder stays VISIBLE and measurable instead of
	// being silently dropped or guessed at from prose.
	Typed bool `json:"typed"`
}

// LabBaseDemandQueue aggregates lab-base-absent observations into deduplicated,
// lead-count-ranked demand for exact guests.
//
// Only rows that are still blocked contribute: a resource_delta row announces the
// guest arrived, and a build already present in typed tart.bases is not demand.
// limit bounds how many ledger rows are scanned (0 = all).
func LabBaseDemandQueue(limit int) []LabBaseDemand {
	rows := FeedbackRecords(limit)
	type group struct {
		demand LabBaseDemand
		leads  map[string]bool
	}
	groups := map[string]*group{}
	for _, r := range rows {
		if !strings.EqualFold(strings.TrimSpace(r.Kind), "observation") {
			continue
		}
		if r.ResourceDelta {
			continue
		}
		// Legacy rows may carry "27.2/26B118"; group and check inventory on the
		// canonical bare build.
		build := labresources.NormalizeAppleBuild(r.RequiredBuild)
		base := strings.TrimSpace(r.RequiredBase)
		if st := strings.ToLower(strings.TrimSpace(r.FailureSubtype)); st != labBaseAbsentSubtype {
			// An upstream blocker (gui-session, tart-vm) keeps its own subtype
			// and resource_delta key, but a typed required build/base it
			// carries is still demand once the inventory lacks it; untyped
			// rows of these subtypes are not base demand.
			if (st != "gui-session" && st != "tart-vm") || (build == "" && base == "") {
				continue
			}
		}
		sip := ""
		if r.SIPEnabled {
			sip = "on"
		}
		typed := build != "" || base != ""
		if typed {
			// Demand that the inventory already satisfies (including a
			// host-exact requirement the live host has moved past) is not
			// demand. An unreadable inventory reports declared=false, so the
			// row still counts.
			if registered, declared := FeedbackRequiredLabBaseRegistered(r); declared && registered {
				continue
			}
		}
		key := "untyped"
		if typed {
			key = strings.ToLower(build + "|" + sip + "|" + base)
		}
		g := groups[key]
		if g == nil {
			g = &group{
				demand: LabBaseDemand{Build: build, SIP: sip, Base: base, Typed: typed},
				leads:  map[string]bool{},
			}
			groups[key] = g
		}
		g.demand.Rows++
		if r.Unix > g.demand.LatestRow {
			g.demand.LatestRow = r.Unix
		}
		if lead := strings.TrimSpace(r.Lead); lead != "" && !g.leads[lead] {
			g.leads[lead] = true
			g.demand.Leads = append(g.demand.Leads, lead)
		}
	}
	out := make([]LabBaseDemand, 0, len(groups))
	for _, g := range groups {
		sort.Strings(g.demand.Leads)
		g.demand.LeadCount = len(g.demand.Leads)
		out = append(out, g.demand)
	}
	sort.Slice(out, func(i, j int) bool {
		// Typed, routable demand outranks the untyped remainder regardless of
		// size: the producer can only act on an exact build.
		if out[i].Typed != out[j].Typed {
			return out[i].Typed
		}
		if out[i].LeadCount != out[j].LeadCount {
			return out[i].LeadCount > out[j].LeadCount
		}
		if out[i].Rows != out[j].Rows {
			return out[i].Rows > out[j].Rows
		}
		return out[i].Build < out[j].Build
	})
	return out
}

// canonicalizeFeedbackRequiredBuild is the write gate for RequiredBuild: any
// recognised "<version><sep><build>" spelling is stored as the bare build (the
// demand builder resolves the version from the build). An unrecognised string is
// kept as-is so it stays visibly malformed. See labresources.CanonicalAppleBuild.
func canonicalizeFeedbackRequiredBuild(r FeedbackRecord) FeedbackRecord {
	r.RequiredBuild = labresources.NormalizeAppleBuild(r.RequiredBuild)
	return r
}
