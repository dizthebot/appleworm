package main

import (
	"strings"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// Typed variant pair KINDS. A pair kind names WHY a pair exists, so a consumer
// can tell the three structurally distinct fix windows apart instead of
// re-deriving them from build tokens.
//
// Why this exists at all: until now the chain produced exactly ONE pair per
// apple-CVE row -- the newest same-line (N-1 -> N) pair from
// appleCVEMacOSAdjacentVariantBuildPair. Apple lands most pre-release security
// fixes MID-BETA-CYCLE and ships a release's whole accumulated batch in the
// FIRST beta of the next train, so both of those windows were structurally
// invisible to the loop. Two measured misses, both on com.apple.filesystems.smbfs:
//
//   - CVE-2026-43690 (_notify_main locking): the entire fix is a 4-of-794
//     function delta INSIDE the 27.0 beta train (26A5388g -> 26A5416b). Every
//     smbfs diff APPLEWORM ran used a shipping pair, so the row sat at needs-diff
//     with last_diffed empty while the bytes were already on disk.
//   - CVE-2026-65365 and its eight advisory siblings: the batch lives in the
//     TRAIN-BOUNDARY pair (last shipping build of train N -> first staged beta
//     of train N+1). No APPLEWORM pair rule ever emitted that pair. The delta is
//     real and observable -- _smb2_mc_parse_client_interface_array gains a
//     family-derived sockaddr minimum across it -- but nothing asked for it.
//
// Consequence of the single-pair rule: every smbfs audit between 2026-08 and
// 2026-09-11 read ALREADY-PATCHED bytes, reported Apple's fixes as inherent
// hardening, and wrote a false "length-trust class EXHAUSTED" wall that closed
// two leads. Emitting the pairs is the root-cause fix; a per-surface prose
// correction is not.
const (
	// appleCVEVariantPairKindSameLine is the pre-existing pair: the row's fix
	// build against its same-line N-1. Kept byte-identical to what every
	// readiness gate already uses so this producer is additive.
	appleCVEVariantPairKindSameLine = "same-line"
	// appleCVEVariantPairKindIntraTrainBeta is a consecutive beta->beta pair
	// inside one release line. Highest signal per byte: a 4-function delta in a
	// 794-function kext is unambiguous.
	appleCVEVariantPairKindIntraTrainBeta = "intra-train-beta"
	// appleCVEVariantPairKindShippingToNextTrainFirstBeta is the last shipping
	// build of the previous train against the first staged build of this row's
	// train. This is where a release's accumulated security batch lands.
	appleCVEVariantPairKindShippingToNextTrainFirstBeta = "shipping-to-next-train-first-beta"
	// appleCVEVariantPairKindSiblingTrainSameDayFix is the same-line
	// (previous-shipping -> fix) pair of ANOTHER release line that carries the
	// SAME CVE on the same day. Apple lands a depth>=2 fix in several lineages at
	// once; the sibling line's security-only update is the cleanest localization
	// window because its whole delta is that day's fix set, where this row's own
	// line only offers a noisy beta->GM pool. The three kinds above can only ever
	// express THIS row's line, so a backported CVE's cleanest pair was
	// structurally invisible until this kind. Both sides are shipping builds of
	// the sibling line; the pair is attributed to the demanding row's lead.
	appleCVEVariantPairKindSiblingTrainSameDayFix = "sibling-train-same-day-fix"
)

// appleCVEVariantPair is one fully-named old->new pair plus the kind that
// explains it. Both sides carry version AND build because the demand relation
// stores them per side; a half-named pair can never be staged.
type appleCVEVariantPair struct {
	PairKind   string `json:"pair_kind"`
	OldVersion string `json:"old_version"`
	OldBuild   string `json:"old_build"`
	NewVersion string `json:"new_version"`
	NewBuild   string `json:"new_build"`
}

// appleCVEVariantTrainOf returns the numeric MAJOR train of a release version
// ("27.0" -> "27", "26.6.1" -> "26"). Derived from the version's shape; no
// train is hardcoded, so a future train needs no code change.
func appleCVEVariantTrainOf(version string) (string, bool) {
	v := normalizeAppleCVEVariantVersion(version)
	if v == "" {
		return "", false
	}
	major := strings.Split(v, ".")[0]
	if major == "" {
		return "", false
	}
	for _, r := range major {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	return major, true
}

// appleCVEVariantReleaseLineIndexes returns the chain indexes of the row's
// release line, OLDEST FIRST.
//
// The line is the set of chain entries sharing the row's exact normalized
// version. A row whose version names only the train ("macOS 27", the shape
// appleCVEVariantFirstOfTrainVersion already recognises) carries no dotted
// component and can never match "27.0" by equality, so it falls back to every
// entry in its train -- otherwise the exact rows this fix targets, the
// first-of-train CVE rows, would derive nothing at all.
//
// That fallback was DOCUMENTED but not implemented: AppleOSVersionSameLine
// ("27.2","27") is false and "27" is not itself a chain entry, so a macOS 27
// row resolved an EMPTY line, appleCVEMacOSVariantPairsForVersion emitted zero
// pairs, and appleCVEMacOSAdjacentDyldPairReady (which needs a same-line pair
// from appleCVEMacOSAdjacentVariantBuildPair) could never fire. Every macOS 27
// row -- including CVE-2026-86942 -- sat needs-diff/queued-diff/"awaiting
// variant diff inputs" forever while the fixed bytes were already staged. The
// train-only branch below is that missing fallback; a dotted version keeps the
// exact-match arm and is untouched when it matches.
//
// Order: within one version run the manifest is newest-first (the invariant
// appleCVEMacOSVariantPredecessorIndex already relies on), so the run is
// reversed. Across versions inside a train the comparison order decides, which
// is stable under any append order.
func appleCVEVariantReleaseLineIndexes(targets []appleCVEMacOSVariantChainEntry, version string) []int {
	want := normalizeAppleCVEVariantVersion(version)
	if want == "" {
		return nil
	}
	var idx []int
	for i, entry := range targets {
		if intelligence.AppleOSVersionSameLine(entry.Version, want) {
			idx = append(idx, i)
		}
	}
	// Loose-version fallback, ordered most-specific first and ONLY when the
	// exact-match arm found nothing, so a row that DID match is never widened.
	//
	// Apple publishes advisories under loose version strings that are not
	// themselves chain entries ("macOS Golden Gate 27", "macOS Tahoe 26.7"),
	// while the manifest carries only the fully dotted builds ("27.2", "26.7.2").
	// Two shapes must both resolve or those rows stay permanently un-ready:
	//   - dotted-but-unmatched ("26.7"): adopt the deeper line under it
	//     ("26.7.1", "26.7.2").
	//   - train-only ("27"): adopt the whole train ("27.2").
	if len(idx) == 0 {
		for i, entry := range targets {
			if strings.HasPrefix(normalizeAppleCVEVariantVersion(entry.Version), want+".") {
				idx = append(idx, i)
			}
		}
	}
	if len(idx) == 0 {
		if train, ok := appleCVEVariantTrainOf(want); ok {
			for i, entry := range targets {
				if entryTrain, ok := appleCVEVariantTrainOf(entry.Version); ok && entryTrain == train {
					idx = append(idx, i)
				}
			}
		}
	}
	appleCVEVariantSortChainIndexesOldestFirst(targets, idx)
	return idx
}

// appleCVEVariantSortChainIndexesOldestFirst orders chain indexes oldest->newest
// in place: by version comparison first, then by REVERSE manifest position for
// same-version entries (a version run is written newest-first). Insertion sort
// keeps it stable and allocation-free for the handful of entries a line holds.
func appleCVEVariantSortChainIndexesOldestFirst(targets []appleCVEMacOSVariantChainEntry, idx []int) {
	older := func(a, b int) bool {
		av := normalizeAppleCVEVariantVersion(targets[a].Version)
		bv := normalizeAppleCVEVariantVersion(targets[b].Version)
		if av != bv {
			if appleCVEVariantVersionOlder(av, bv) {
				return true
			}
			if appleCVEVariantVersionOlder(bv, av) {
				return false
			}
		}
		// Same version (or unorderable): later manifest position is older.
		return a > b
	}
	for i := 1; i < len(idx); i++ {
		for j := i; j > 0 && older(idx[j], idx[j-1]); j-- {
			idx[j], idx[j-1] = idx[j-1], idx[j]
		}
	}
}

// appleCVEVariantNewestIndexOfOlderTrain returns the chain index of the NEWEST
// entry belonging to the newest train strictly older than train, or -1.
func appleCVEVariantNewestIndexOfOlderTrain(targets []appleCVEMacOSVariantChainEntry, train string) int {
	best := -1
	for i := range targets {
		entryTrain, ok := appleCVEVariantTrainOf(targets[i].Version)
		if !ok || entryTrain == train || !appleCVEVariantVersionOlder(entryTrain, train) {
			continue
		}
		if strings.TrimSpace(targets[i].Build) == "" {
			continue
		}
		if best == -1 {
			best = i
			continue
		}
		if appleCVEVariantVersionOlder(normalizeAppleCVEVariantVersion(targets[best].Version), normalizeAppleCVEVariantVersion(targets[i].Version)) {
			best = i
		}
	}
	return best
}

// appleCVEMacOSVariantPairsForVersion returns every structurally distinct
// old->new pair that can carry the fix for a row at this version, each tagged
// with its kind, derived entirely from the variant-target manifest.
//
// Ordering is deterministic: same-line first (it is what every existing gate
// already resolves), then intra-train beta pairs oldest->newest, then the
// train-boundary pair. Pairs are deduplicated on (old build, new build), so a
// line whose newest consecutive pair IS the same-line pair reports it once, as
// same-line.
//
// Fails CLOSED on every unobservable input, exactly like the single-pair
// chooser it extends: an unreadable manifest, an empty version, a side missing
// a build, or a degenerate old==new pair yields nothing rather than an
// unstageable invention.
func appleCVEMacOSVariantPairsForVersion(version string) []appleCVEVariantPair {
	return appleCVEMacOSVariantPairsForVersionWithStaged(version, nil)
}

// appleCVEMacOSVariantPairsForVersionWithStaged keeps the canonical ideal
// pairs and, when their previous-train side is not staged, adds the newest
// staged build from that same train. This makes an existing diffable window
// usable without hiding demand for the newest shipping build.
func appleCVEMacOSVariantPairsForVersionWithStaged(version string, staged func(string) bool) []appleCVEVariantPair {
	targets, ok := appleCVEMacOSVariantChain()
	if !ok {
		return nil
	}
	var pairs []appleCVEVariantPair
	seen := map[string]bool{}
	add := func(kind, oldVersion, oldBuild, newVersion, newBuild string) {
		oldVersion, oldBuild = strings.TrimSpace(oldVersion), strings.TrimSpace(oldBuild)
		newVersion, newBuild = strings.TrimSpace(newVersion), strings.TrimSpace(newBuild)
		if oldVersion == "" || oldBuild == "" || newVersion == "" || newBuild == "" || oldBuild == newBuild {
			return
		}
		key := oldBuild + "\x00" + newBuild
		if seen[key] {
			return
		}
		seen[key] = true
		pairs = append(pairs, appleCVEVariantPair{
			PairKind:   kind,
			OldVersion: oldVersion,
			OldBuild:   oldBuild,
			NewVersion: newVersion,
			NewBuild:   newBuild,
		})
	}

	if oldSide, newSide, resolved := appleCVEMacOSAdjacentVariantPairSides(version); resolved {
		oldVersion, oldBuild, oldErr := intelligence.ParseAppleCVEVariantPairSide(oldSide)
		newVersion, newBuild, newErr := intelligence.ParseAppleCVEVariantPairSide(newSide)
		if oldErr == nil && newErr == nil {
			add(appleCVEVariantPairKindSameLine, oldVersion, oldBuild, newVersion, newBuild)
		}
	}

	line := appleCVEVariantReleaseLineIndexes(targets, version)
	for i := 0; i+1 < len(line); i++ {
		older, newer := targets[line[i]], targets[line[i+1]]
		add(appleCVEVariantPairKindIntraTrainBeta, older.Version, older.Build, newer.Version, newer.Build)
	}

	// Train boundary. Emitted only when the row's line OPENS its train, i.e. the
	// line's oldest entry is also the oldest entry of the whole train. For a
	// mid-train row like 26.6 the train already opened builds earlier and the
	// boundary pair belongs to that opening row, not this one; emitting it here
	// would demand multi-GB inputs no 26.6 audit reads.
	if len(line) > 0 {
		if train, ok := appleCVEVariantTrainOf(targets[line[0]].Version); ok {
			var trainIdx []int
			for i := range targets {
				if entryTrain, ok := appleCVEVariantTrainOf(targets[i].Version); ok && entryTrain == train {
					trainIdx = append(trainIdx, i)
				}
			}
			appleCVEVariantSortChainIndexesOldestFirst(targets, trainIdx)
			if len(trainIdx) > 0 && trainIdx[0] == line[0] {
				if prev := appleCVEVariantNewestIndexOfOlderTrain(targets, train); prev >= 0 {
					shipping, firstBeta := targets[prev], targets[line[0]]
					add(appleCVEVariantPairKindShippingToNextTrainFirstBeta,
						shipping.Version, shipping.Build, firstBeta.Version, firstBeta.Build)
					if staged != nil && !staged(shipping.Build) {
						previousTrain, _ := appleCVEVariantTrainOf(shipping.Version)
						fallback := -1
						for i := range targets {
							candidateTrain, valid := appleCVEVariantTrainOf(targets[i].Version)
							if !valid || candidateTrain != previousTrain || !staged(targets[i].Build) {
								continue
							}
							if fallback == -1 || appleCVEVariantVersionOlder(
								normalizeAppleCVEVariantVersion(targets[fallback].Version),
								normalizeAppleCVEVariantVersion(targets[i].Version)) {
								fallback = i
							}
						}
						if fallback >= 0 {
							candidate := targets[fallback]
							add(appleCVEVariantPairKindShippingToNextTrainFirstBeta,
								candidate.Version, candidate.Build, firstBeta.Version, firstBeta.Build)
						}
					}
				}
			}
		}
	}
	return pairs
}
