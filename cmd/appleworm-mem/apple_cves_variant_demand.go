package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/variantdiff"
)

// appleCVEVariantDemandBuild is one build the loop provably needs staged,
// aggregated over every blocked row that named it.
type appleCVEVariantDemandBuild struct {
	Build          string   `json:"build"`
	Version        string   `json:"version"`
	Platform       string   `json:"platform,omitempty"`
	SourceKind     string   `json:"source_kind,omitempty"`
	Rows           int      `json:"rows"`
	MaxPriority    float64  `json:"max_priority"`
	Sides          []string `json:"sides"`
	RequiredInputs []string `json:"required_inputs"`
	RequiredImages []string `json:"required_images,omitempty"`
	// MissingInputs names exactly which required input is not staged:
	// "dyld", "kernelcache", or "components:<image>". Without it a build with
	// a staged cache but two absent component binaries looked identical to a
	// never-staged build, so the stager could not target the real gap.
	MissingInputs []string `json:"missing_inputs,omitempty"`
	LeadKeys      []string `json:"lead_keys"`
}

// appleCVEVariantDemandPair binds a chain-derived typed pair to the row that
// demands it. The pair KIND is the structured signal the stager and the
// coverage ledger key off; prose in status_reason is not.
type appleCVEVariantDemandPair struct {
	LeadKey string `json:"lead_key"`
	appleCVEVariantPair
}

// appleCVEVariantDemandReport is the machine-readable replacement for the
// markdown source-request pile. Prior to this, the only route from "row N is
// blocked on pair X->Y" to "stage build X" was a hunt cycle writing a prose
// file under work/overseer-source-requests/ and hoping a human read it; 33 of
// those accumulated for the same manifest-window defect. This report is derived
// from the typed demand relation and the variant-target manifest, so the demand
// is deduplicated, ranked, and consumable without reading prose.
type appleCVEVariantDemandReport struct {
	// ManifestReadable/ManifestBuilds describe the RESOLVER's target list only.
	// They are reported so an operator can tell "the resolver has not named this
	// build yet" apart from "the resolver named it but nothing staged it"; they
	// do not decide whether a build counts as staged.
	ManifestReadable bool `json:"manifest_readable"`
	ManifestBuilds   int  `json:"manifest_builds"`
	DemandRows       int  `json:"demand_rows"`
	// DerivedPairs names every chain-derived pair with the KIND that explains
	// it, so a consumer/stager can tell a mid-beta or train-boundary window
	// apart from the same-line pair without re-deriving it from build tokens.
	DerivedPairs  []appleCVEVariantDemandPair  `json:"derived_pairs"`
	MissingBuilds []appleCVEVariantDemandBuild `json:"missing_builds"`
	StagedBuilds  []string                     `json:"staged_builds"`
	// OpenCapKeptBuilds, when the resident-build cap is active (N>0), is the
	// SINGLE authority for the cap: the Go report filters DerivedPairs/
	// MissingBuilds/StagedBuilds to it, and the Python reaper (open_demand_model)
	// intersects its open/partner/referenced sets with it, so one cap decision
	// bounds BOTH the stager and the reaper. Empty/absent = no cap in effect.
	OpenCapKeptBuilds []string `json:"open_cap_kept_builds,omitempty"`
}

// buildAppleCVEVariantDemandReport ranks demanded builds that are NOT staged as
// usable variant inputs on this host. Ranking is rows desc, then max row
// priority desc, then build ascending, so the output is deterministic and a
// checker can reproduce it.
//
// "Staged" is decided by appleCVEMacOSDyldInputReady -- the same extracted/live
// dyld-input oracle every other variant gate uses -- and NEVER by membership in
// data/intel/macos_variant_targets.json. That manifest is written by
// scripts/appledb-resolve-ipsw.py and carries title/version/build/source/
// ipsw_url: it records that the resolver NAMED a build, not that the stager ever
// downloaded or extracted it. Crediting it here reported every freshly-resolved
// build as satisfied demand, so the overseer's staging queue stayed empty while
// the rows stayed blocked. Measured 2026-09-04: the resolver added 26.6.2/25G83
// to the manifest, no work/variant-diff/*/25G83__MacOS existed, and
// variant-demand answered missing_builds=0 already_staged=9 -- and the same
// false credit was hiding 25B78, 25C56 and 25D125 too.
//
// It deliberately FAILS OPEN in both directions: an unreadable manifest still
// reports every demanded build (the manifest no longer decides anything), and an
// absent/incomplete extraction reports the build as MISSING rather than
// crediting it, because "the input could not be found" must never look like
// "there is nothing to stage".
// appleCVEVariantDemandOpenCapN reads the optional resident-build cap. A value
// <= 0 (the shipped default, and any unset/unparseable value) disables the cap,
// so the demand report is byte-identical to the uncapped behavior. Operators
// raise it deliberately to bound variant-diff resident disk; see the cap block
// in buildAppleCVEVariantDemandReportForRows.
func appleCVEVariantDemandOpenCapN() int {
	raw := strings.TrimSpace(os.Getenv("APPLEWORM_VARIANT_DEMAND_OPEN_CAP_N"))
	if raw == "" {
		// Fall back to the persistent loop-wide file so every consumer of the
		// demand report -- reaper, stager, loop, each a separate process spawned
		// from a different parent env -- reads the SAME cap. A per-process env
		// would drift and could make the stager re-stage a build the reaper just
		// shed. cwd-relative like data/intel/* and data/learning/* in this pkg
		// (the binary runs with WorkingDirectory=ROOT).
		if b, err := os.ReadFile(filepath.Join("data", "variant_open_cap_n")); err == nil {
			raw = strings.TrimSpace(string(b))
		}
	}
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// appleCVEVariantDemandCapKeptBuilds selects the build set to retain when the
// resident-build cap is active (capN > 0). It ranks diff PAIRS by the higher
// priority of their two build endpoints (the same CVSS-adjusted signal that
// orders MissingBuilds) and greedily admits whole pairs until capN distinct
// builds are covered. Admitting whole pairs -- never a lone build -- guarantees
// every retained build still has its diff partner retained, so the stager never
// stages a build the differ cannot pair (the waste a per-build cap would cause).
// The highest-value pair is always admitted even if it alone needs two builds,
// so capN=1 degenerates to "one pair" rather than "no diffs". Pure and
// filesystem-free so it is unit-testable in isolation from the report builder.
func appleCVEVariantDemandCapKeptBuilds(derived []appleCVEVariantDemandPair, priority map[string]float64, capN int) map[string]bool {
	pairPriority := func(pair appleCVEVariantDemandPair) float64 {
		p := 0.0
		if v, ok := priority[strings.TrimSpace(pair.OldBuild)]; ok && v > p {
			p = v
		}
		if v, ok := priority[strings.TrimSpace(pair.NewBuild)]; ok && v > p {
			p = v
		}
		return p
	}
	order := append([]appleCVEVariantDemandPair(nil), derived...)
	sort.SliceStable(order, func(i, j int) bool {
		pi, pj := pairPriority(order[i]), pairPriority(order[j])
		if pi != pj {
			return pi > pj
		}
		if order[i].OldBuild != order[j].OldBuild {
			return order[i].OldBuild < order[j].OldBuild
		}
		return order[i].NewBuild < order[j].NewBuild
	})
	kept := map[string]bool{}
	for _, pair := range order {
		ob, nb := strings.TrimSpace(pair.OldBuild), strings.TrimSpace(pair.NewBuild)
		need := 0
		if ob != "" && !kept[ob] {
			need++
		}
		if nb != "" && !kept[nb] {
			need++
		}
		if len(kept)+need > capN && len(kept) > 0 {
			continue
		}
		if ob != "" {
			kept[ob] = true
		}
		if nb != "" {
			kept[nb] = true
		}
	}
	return kept
}

func buildAppleCVEVariantDemandReport(demands []intelligence.AppleCVEVariantDemand, priorities map[string]float64) appleCVEVariantDemandReport {
	rows := make([]intelligence.AppleCVEMatrixRow, 0, len(priorities))
	for leadKey, priority := range priorities {
		rows = append(rows, intelligence.AppleCVEMatrixRow{LeadKey: leadKey, Priority: priority})
	}
	return buildAppleCVEVariantDemandReportForRows(demands, rows)
}

func normalizeAppleCVEVariantManifestSourceKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "full-installer", "installassistant", "install-assistant":
		return "full-installer"
	case "ipsw", "restore-ipsw":
		return "ipsw"
	default:
		return ""
	}
}

func appleCVEVariantDemandPlatform(row intelligence.AppleCVEMatrixRow, build string, macOSBuilds map[string]bool) string {
	if macOSBuilds[strings.TrimSpace(build)] {
		return "macos"
	}
	product := strings.ToLower(strings.Join([]string{row.Product, row.ReleaseName}, " "))
	switch {
	case strings.Contains(product, "ipados"):
		return "ipados"
	case strings.Contains(product, "iphone os"), strings.Contains(product, "ios"):
		return "ios"
	case strings.Contains(product, "macos"), strings.Contains(product, "safari"):
		return "macos"
	default:
		// Explicit typed demand rows that predate platform metadata are macOS-host
		// demand unless the product proves otherwise; fail open for existing ledgers.
		return "macos"
	}
}

// appleCVEVariantDemandStagingBlockers are the typed diff_blocker_code values
// that mean "the diff cannot run because a variant input is missing". Rows
// parked with one of these still need builds staged. Any other stated blocker
// (upstream-embargoed, hardware-absent, etc.) describes a post-input state and
// must not keep the staging lane alive for that row.
var appleCVEVariantDemandStagingBlockers = map[string]bool{
	"":              true, // legacy/unstated: infer from context, treat as input-blocked
	"none":          true,
	"missing-input": true,
	"missing-pair":  true,
	"extraction":    true,
	"cache-miss":    true,
	"catalog-miss":  true,
}

// appleCVEVariantDemandNeedsDiffSubstatus is the single definition of the
// needs-diff substatuses that expect variant-diff inputs. missing-version-cache
// rows are demoted there by apple_cves.go repair "so the producer services it",
// so they must derive staging demand exactly like queued-diff rows.
func appleCVEVariantDemandNeedsDiffSubstatus(status, substatus string) bool {
	return status == "needs-diff" && (substatus == "queued-diff" || substatus == "missing-version-cache")
}

// appleCVEVariantDemandRowActionable reports whether a lead row is in a state
// that genuinely expects variant-diff inputs. Persisted variant-demand rows can
// outlive the matrix row's status (e.g., a row parked as deferred/evidence-ref-missing),
// and counting those demands keeps staging work alive for rows that will never
// consume it. A row is actionable only when it is queued for diff or parked
// specifically because its same-line predecessor is absent.
func appleCVEVariantDemandRowActionable(row intelligence.AppleCVEMatrixRow) bool {
	status := strings.ToLower(strings.TrimSpace(row.Status))
	substatus := strings.ToLower(strings.TrimSpace(row.StatusSubstatus))
	blocker := strings.ToLower(strings.TrimSpace(row.DiffBlockerCode))
	// Legacy persisted demands and direct unit-test rows may carry no status.
	// Failing open here preserves the report's existing behavior for real demands.
	if status == "" {
		return true
	}
	if appleCVEVariantDemandNeedsDiffSubstatus(status, substatus) {
		return true
	}
	// deferred/blocked rows carry a typed diff blocker. Only staging blockers
	// (missing-pair, missing-input, cache-miss, catalog-miss, ...) still need
	// their inputs staged. upstream-embargoed and post-diff blockers describe a
	// diff that is complete or blocked on non-input attribution; keeping them in
	// variant demand makes builds look permanently missing when the real gap is
	// elsewhere. deferred/no-same-line-predecessor rows wait for a chain extension.
	// Every other deferred substatus (evidence-ref-missing, historical-victim-required,
	// below-chain-floor, ...) has a non-staging reason and must not generate demand.
	if status == "deferred" && substatus == "blocked" && appleCVEVariantDemandStagingBlockers[blocker] {
		return true
	}
	if status == "deferred" && substatus == intelligence.AppleCVESubstatusNoSameLinePredecessor {
		return true
	}
	return false
}

// appleCVEVariantDemandSourceUnavailable reports whether the matching producer
// already proved that the required source build is not currently served.
func appleCVEVariantDemandSourceUnavailable(platform, version, build string, now time.Time) bool {
	platform = variantDemandStageNormalizePlatform(platform)
	if platform == "mixed" {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	key := variantDemandStageNegativeKey(platform, version, build)
	paths := []string{filepath.Join("work", fmt.Sprintf("variant-demand-stage-%s-negative.json", platform))}
	if platform == "macos" {
		paths = append(paths, filepath.Join("work", "variant-demand-stage-negative.json"))
	}
	for _, path := range paths {
		cache := loadVariantDemandStageNegativeCache(path)
		if rec, ok := cache.valid(key, now, variantDemandStageDefaultNegativeTTL); ok && strings.TrimSpace(rec.Reason) != "" {
			return true
		}
	}
	return false
}

// buildAppleCVEVariantDemandReportForRows joins persisted demand relations with the
// canonical matrix. The matrix supplies two facts the old demand-only report
// could not know: queued-diff rows whose pair is derivable without a manual
// mark, and whether each row needs dyld, kernelcache, or both input lanes.
func buildAppleCVEVariantDemandReportForRows(demands []intelligence.AppleCVEVariantDemand, rows []intelligence.AppleCVEMatrixRow) appleCVEVariantDemandReport {
	chain, readable := appleCVEMacOSVariantChain()
	manifestBuilds := map[string]bool{}
	manifestSourceKinds := map[string]string{}
	for _, entry := range chain {
		if build := strings.TrimSpace(entry.Build); build != "" {
			manifestBuilds[build] = true
			manifestSourceKinds[build] = normalizeAppleCVEVariantManifestSourceKind(entry.SourceKind)
		}
	}
	// Backport depth is derived in-place from the matrix rows already loaded: a
	// CVE carried by more than one release line of the same product is a same-day
	// backport, and each OTHER line's own same-line pair is a clean localization
	// window the three kinds in apple_cves_variant_pair_kinds.go cannot express.
	// This needs no backport_depth column and hardcodes no train name.
	cveReleaseLines := appleCVEVariantCVEReleaseLines(rows)
	rowByLead := map[string]intelligence.AppleCVEMatrixRow{}
	for _, row := range rows {
		leadKey := strings.TrimSpace(row.LeadKey)
		if leadKey != "" {
			rowByLead[leadKey] = row
		}
	}
	seenDemand := map[string]bool{}
	var derived []appleCVEVariantDemandPair
	for _, demand := range demands {
		seenDemand[demand.LeadKey+"\x00"+demand.OldBuild+"\x00"+demand.NewBuild] = true
	}
	for _, row := range rows {
		queuedDiff := appleCVEVariantDemandNeedsDiffSubstatus(
			strings.ToLower(strings.TrimSpace(row.Status)), strings.ToLower(strings.TrimSpace(row.StatusSubstatus)))
		staleNoSameLinePark := strings.EqualFold(strings.TrimSpace(row.Status), "deferred") &&
			strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), appleCVESubstatusNoSameLinePredecessor)
		if (!queuedDiff && !staleNoSameLinePark) || !appleCVEHostActionableProduct(row) {
			continue
		}
		// Every structurally distinct pair that can carry this row's fix, not
		// only the same-line one. See apple_cves_variant_pair_kinds.go: the
		// single-pair rule made mid-beta fixes (CVE-2026-43690) and
		// train-boundary fix batches (CVE-2026-65365 and eight siblings)
		// invisible, so audits read already-patched bytes and wrote a false
		// "class exhausted" wall.
		rowInputReady := func(build string) bool {
			needsInput := false
			for _, image := range row.TargetImages {
				if len(appleCVEVariantStandaloneComponentTargets([]string{image})) > 0 {
					needsInput = true
					if !appleCVEMacOSStandaloneInputReady(build, image) {
						return false
					}
					continue
				}
				needsInput = true
				if appleCVETargetsRequireKernelcache([]string{image}) {
					if !appleCVEVariantKernelBuildReady(build) {
						return false
					}
				} else if !appleCVEMacOSDyldInputReady(build) {
					return false
				}
			}
			if appleCVERequiresKernelVariantInput(row) {
				needsInput = true
				if !appleCVEVariantKernelBuildReady(build) {
					return false
				}
			}
			return needsInput
		}
		for _, pair := range appleCVEMacOSVariantPairsForVersionWithStaged(row.Version, rowInputReady) {
			key := row.LeadKey + "\x00" + pair.OldBuild + "\x00" + pair.NewBuild
			if seenDemand[key] {
				continue
			}
			demands = append(demands, intelligence.AppleCVEVariantDemand{LeadKey: row.LeadKey, OldVersion: pair.OldVersion, OldBuild: pair.OldBuild, NewVersion: pair.NewVersion, NewBuild: pair.NewBuild})
			seenDemand[key] = true
			derived = append(derived, appleCVEVariantDemandPair{LeadKey: row.LeadKey, appleCVEVariantPair: pair})
		}

		// Sibling-train same-day fix pairs. For a CVE carried by more than one
		// release line (backport depth >= 2), each OTHER line's own same-line
		// (previous-shipping -> fix) pair localizes the same fix in an
		// isolated-delta window. The row's own line only offers the noisy
		// beta->GM pool that forced "no CVE-level attribution claimed: 27 rows
		// share this build pair" review after review. Attributed to THIS row's
		// lead so the stager fetches the sibling build for it. Fails closed on
		// every unresolvable sibling version, identical to the kinds above.
		cve := strings.ToUpper(strings.TrimSpace(row.CVEID))
		rowVersion := normalizeAppleCVEVariantVersion(row.Version)
		if cve != "" && rowVersion != "" {
			lines := cveReleaseLines[cve+"\x00"+strings.ToLower(strings.TrimSpace(row.Product))]
			if len(lines) >= 2 {
				siblings := make([]string, 0, len(lines))
				for v := range lines {
					if v != rowVersion {
						siblings = append(siblings, v)
					}
				}
				sort.Strings(siblings)
				for _, sv := range siblings {
					oldSide, newSide, resolved := appleCVEMacOSAdjacentVariantPairSides(sv)
					if !resolved {
						continue
					}
					oldVersion, oldBuild, oldErr := intelligence.ParseAppleCVEVariantPairSide(oldSide)
					newVersion, newBuild, newErr := intelligence.ParseAppleCVEVariantPairSide(newSide)
					if oldErr != nil || newErr != nil {
						continue
					}
					oldVersion, oldBuild = strings.TrimSpace(oldVersion), strings.TrimSpace(oldBuild)
					newVersion, newBuild = strings.TrimSpace(newVersion), strings.TrimSpace(newBuild)
					if oldVersion == "" || oldBuild == "" || newVersion == "" || newBuild == "" || oldBuild == newBuild {
						continue
					}
					key := row.LeadKey + "\x00" + oldBuild + "\x00" + newBuild
					if seenDemand[key] {
						continue
					}
					demands = append(demands, intelligence.AppleCVEVariantDemand{LeadKey: row.LeadKey, OldVersion: oldVersion, OldBuild: oldBuild, NewVersion: newVersion, NewBuild: newBuild})
					seenDemand[key] = true
					derived = append(derived, appleCVEVariantDemandPair{LeadKey: row.LeadKey, appleCVEVariantPair: appleCVEVariantPair{
						PairKind:   appleCVEVariantPairKindSiblingTrainSameDayFix,
						OldVersion: oldVersion,
						OldBuild:   oldBuild,
						NewVersion: newVersion,
						NewBuild:   newBuild,
					}})
				}
			}
		}
	}
	dyldReady := map[string]bool{}
	kernelReady := map[string]bool{}
	staged := func(build, lane, platform string) bool {
		cache := dyldReady
		key := build + "\x00" + platform
		if lane == "kernelcache" {
			cache = kernelReady
			key = build
		}
		if ready, seen := cache[key]; seen {
			return ready
		}
		ready := appleCVEVariantDemandDyldInputReady(build, platform)
		if lane == "kernelcache" {
			ready = appleCVEVariantKernelBuildReady(build)
		}
		cache[key] = ready
		return ready
	}
	report := appleCVEVariantDemandReport{
		ManifestReadable: readable,
		ManifestBuilds:   len(manifestBuilds),
		DemandRows:       len(demands),
		DerivedPairs:     derived,
	}
	type agg struct {
		build     string
		version   string
		priority  float64
		sides     map[string]bool
		leadKeys  map[string]bool
		leadOrder []string
		platforms map[string]bool
		lanes     map[string]bool
		images    map[string]bool
	}
	all := map[string]*agg{}
	note := func(build, version, side, leadKey, platform, lane string, images []string, priority float64) {
		build = strings.TrimSpace(build)
		if build == "" {
			return
		}
		entry := all[build]
		if entry == nil {
			entry = &agg{build: build, version: strings.TrimSpace(version), sides: map[string]bool{}, leadKeys: map[string]bool{}, platforms: map[string]bool{}, lanes: map[string]bool{}, images: map[string]bool{}}
			all[build] = entry
		}
		entry.sides[side] = true
		if platform = strings.TrimSpace(platform); platform != "" {
			entry.platforms[platform] = true
		}
		entry.lanes[lane] = true
		for _, image := range images {
			entry.images[image] = true
		}
		if priority > entry.priority {
			entry.priority = priority
		}
		if leadKey != "" && !entry.leadKeys[leadKey] {
			entry.leadKeys[leadKey] = true
			entry.leadOrder = append(entry.leadOrder, leadKey)
		}
	}
	for _, d := range demands {
		row := rowByLead[d.LeadKey]
		if !appleCVEVariantDemandRowActionable(row) {
			continue
		}
		components := appleCVEVariantStandaloneComponentTargets(row.TargetImages)
		lanes := map[string]bool{}
		for _, image := range row.TargetImages {
			if len(appleCVEVariantStandaloneComponentTargets([]string{image})) > 0 {
				lanes["components"] = true
			} else if appleCVETargetsRequireKernelcache([]string{image}) {
				lanes["kernelcache"] = true
			} else {
				lanes["dyld"] = true
			}
		}
		if appleCVERequiresKernelVariantInput(row) {
			lanes["kernelcache"] = true
		}
		if len(lanes) == 0 {
			lanes["dyld"] = true
		}
		for lane := range lanes {
			images := []string(nil)
			if lane == "components" {
				images = components
			}
			note(d.OldBuild, d.OldVersion, "old", d.LeadKey, appleCVEVariantDemandPlatform(row, d.OldBuild, manifestBuilds), lane, images, row.Priority)
			note(d.NewBuild, d.NewVersion, "new", d.LeadKey, appleCVEVariantDemandPlatform(row, d.NewBuild, manifestBuilds), lane, images, row.Priority)
		}
	}
	// Resident-build cap (default OFF; APPLEWORM_VARIANT_DEMAND_OPEN_CAP_N<=0 is a
	// strict no-op leaving the report byte-identical). When N>0, retain only the
	// diff pairs whose build endpoints rank highest, so the variant-diff resident
	// set is bounded and victim-VM disk is not starved by breadth staging. The
	// stager targets MissingBuilds and the reaper protects via DerivedPairs, both
	// derived from THIS one report, so a single cap here bounds BOTH with no second
	// cap site (SSOT) and none of the stager/reaper thrash a reclaim-only cap would
	// cause (the reaper reclaims the shed builds because they left the demand set,
	// and the stager never re-targets them because they left MissingBuilds).
	if capN := appleCVEVariantDemandOpenCapN(); capN > 0 {
		priorityByBuild := make(map[string]float64, len(all))
		for b, e := range all {
			priorityByBuild[b] = e.priority
		}
		kept := appleCVEVariantDemandCapKeptBuilds(derived, priorityByBuild, capN)
		keptList := make([]string, 0, len(kept))
		for b := range kept {
			keptList = append(keptList, b)
		}
		sort.Strings(keptList)
		report.OpenCapKeptBuilds = keptList
		for b := range all {
			if !kept[b] {
				delete(all, b)
			}
		}
		var filtered []appleCVEVariantDemandPair
		for _, pair := range derived {
			if kept[strings.TrimSpace(pair.OldBuild)] && kept[strings.TrimSpace(pair.NewBuild)] {
				filtered = append(filtered, pair)
			}
		}
		report.DerivedPairs = filtered
	}
	for _, entry := range all {
		sides := make([]string, 0, len(entry.sides))
		for side := range entry.sides {
			sides = append(sides, side)
		}
		sort.Strings(sides)
		platforms := make([]string, 0, len(entry.platforms))
		for platform := range entry.platforms {
			platforms = append(platforms, platform)
		}
		sort.Strings(platforms)
		platform := ""
		if len(platforms) == 1 {
			platform = platforms[0]
		} else if len(platforms) > 1 {
			platform = "mixed"
		}
		lanes := make([]string, 0, len(entry.lanes))
		var missingInputs []string
		for lane := range entry.lanes {
			lanes = append(lanes, lane)
			if lane == "components" {
				for image := range entry.images {
					if !appleCVEMacOSStandaloneInputReady(entry.build, image) {
						missingInputs = append(missingInputs, "components:"+image)
					}
				}
			} else if !staged(entry.build, lane, platform) {
				missingInputs = append(missingInputs, lane)
			}
		}
		ready := len(missingInputs) == 0
		sort.Strings(lanes)
		sort.Strings(missingInputs)
		images := make([]string, 0, len(entry.images))
		for image := range entry.images {
			images = append(images, image)
		}
		sort.Strings(images)
		if !ready && appleCVEVariantDemandSourceUnavailable(platform, entry.version, entry.build, time.Now().UTC()) {
			continue
		}
		if ready {
			report.StagedBuilds = append(report.StagedBuilds, entry.build)
			continue
		}
		leads := append([]string(nil), entry.leadOrder...)
		sort.Strings(leads)
		report.MissingBuilds = append(report.MissingBuilds, appleCVEVariantDemandBuild{
			Build:          entry.build,
			Version:        entry.version,
			Platform:       platform,
			SourceKind:     manifestSourceKinds[entry.build],
			Rows:           len(entry.leadKeys),
			MaxPriority:    entry.priority,
			Sides:          sides,
			RequiredInputs: lanes,
			RequiredImages: images,
			MissingInputs:  missingInputs,
			LeadKeys:       leads,
		})
	}
	sort.Slice(report.MissingBuilds, func(i, j int) bool {
		a, b := report.MissingBuilds[i], report.MissingBuilds[j]
		if a.Rows != b.Rows {
			return a.Rows > b.Rows
		}
		if a.MaxPriority != b.MaxPriority {
			return a.MaxPriority > b.MaxPriority
		}
		return a.Build < b.Build
	})
	sort.Strings(report.StagedBuilds)
	return report
}

func appleCVEVariantDemandPriorities(ctx context.Context, store *intelligence.AppleCVEStore) map[string]float64 {
	priorities := map[string]float64{}
	rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "all", Limit: 0})
	if err != nil {
		return priorities
	}
	for _, row := range rows {
		key := strings.TrimSpace(row.LeadKey)
		if key == "" {
			continue
		}
		if row.Priority > priorities[key] {
			priorities[key] = row.Priority
		}
	}
	return priorities
}

// appleCVEVariantCVEReleaseLines maps each CVE (keyed by id + product) to the
// set of distinct normalized release-line versions carrying it across the whole
// matrix. Backport depth is len(set); depth >= 2 means Apple shipped the same
// fix in more than one line of the same product on the same day, so every OTHER
// line's same-line pair is a clean localization window. Keyed by product so a
// coincidental version-number collision across products (macOS 26.6.1 vs iOS
// 26.6.1) never inflates depth. Derived purely from rows already loaded: no
// backport_depth column and no train name is required.
func appleCVEVariantCVEReleaseLines(rows []intelligence.AppleCVEMatrixRow) map[string]map[string]bool {
	m := map[string]map[string]bool{}
	for _, row := range rows {
		cve := strings.ToUpper(strings.TrimSpace(row.CVEID))
		if cve == "" {
			continue
		}
		version := normalizeAppleCVEVariantVersion(row.Version)
		if version == "" {
			continue
		}
		key := cve + "\x00" + strings.ToLower(strings.TrimSpace(row.Product))
		if m[key] == nil {
			m[key] = map[string]bool{}
		}
		m[key][version] = true
	}
	return m
}

func appleCVEVariantDemandRows(ctx context.Context, store *intelligence.AppleCVEStore) []intelligence.AppleCVEMatrixRow {
	rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "all", Limit: 0})
	if err != nil {
		return nil
	}
	return rows
}

func printAppleCVEVariantDemand(report appleCVEVariantDemandReport, limit int) {
	fmt.Printf("apple-cves variant-demand: demand_rows=%d manifest_builds=%d manifest_readable=%t missing_builds=%d already_staged=%d\n",
		report.DemandRows, report.ManifestBuilds, report.ManifestReadable, len(report.MissingBuilds), len(report.StagedBuilds))
	if len(report.MissingBuilds) == 0 {
		fmt.Println("  no unstaged build is demanded by a typed apple-CVE variant pair")
		return
	}
	for i, b := range report.MissingBuilds {
		if limit > 0 && i >= limit {
			fmt.Printf("  ... %d more demanded build(s) suppressed by -n %d\n", len(report.MissingBuilds)-limit, limit)
			break
		}
		fmt.Printf("  %2d. build=%s version=%s rows=%d max_priority=%.0f sides=%s inputs=%s leads=%s\n",
			i+1, b.Build, emptyAppleCVEValue(b.Version, "unknown"), b.Rows, b.MaxPriority,
			strings.Join(b.Sides, ","), strings.Join(b.RequiredInputs, ","), strings.Join(b.LeadKeys, ","))
	}
}

// appleCVEVariantDemandDyldInputReady is the platform-aware dyld readiness
// predicate for variant demand. The macOS predicate only inspects the macOS
// variant work dir, so iOS/iPadOS demand whose caches the stager extracted into
// work/variant-diff-ios or work/variant-diff-ipados stayed "missing" forever:
// on 2026-10-15 23G71/23F84 (47 rows) were reported unstaged for 58h while both
// mobile work dirs held complete, provenance-matched caches, which kept the
// variant autostage actuator relaunching with no demand progress.
func appleCVEVariantDemandDyldInputReady(build, platform string) bool {
	switch variantDemandStageNormalizePlatform(platform) {
	case "ios", "ipados":
		return appleCVEVariantMobileDyldInputReady(build)
	default:
		return appleCVEMacOSDyldInputReady(build)
	}
}

// appleCVEVariantMobileDyldInputReady reports whether any iOS/iPadOS variant
// work dir holds a complete, provenance-matched device dyld cache for build.
// iOS and iPadOS share build identifiers and the CVE rows name both products,
// so either mobile lane satisfies the demand. __MacOS roots are never credited
// here: a mobile build must be backed by a device cache.
func appleCVEVariantMobileDyldInputReady(build string) bool {
	build = strings.TrimSpace(build)
	if build == "" || strings.ContainsAny(build, "*?[/") {
		return false
	}
	roots := appleCVEVariantDiffWorkDirs()
	if len(roots) <= 1 {
		return false
	}
	for _, workDir := range roots[1:] {
		for _, side := range []string{"old", "new"} {
			matches, _ := filepath.Glob(filepath.Join(workDir, side, build+"__*"))
			sort.Strings(matches)
			for _, m := range matches {
				suffix := strings.TrimPrefix(filepath.Base(m), build+"__")
				if suffix == "" || suffix == "MacOS" || strings.ContainsAny(suffix, "-.") {
					continue
				}
				p := filepath.Join(m, "dyld_shared_cache_arm64e")
				if appleCVEMacOSDyldCacheComplete(p) && variantdiff.ValidateStagedDyldCacheProvenance(p, build) == nil {
					return true
				}
			}
		}
	}
	return false
}
