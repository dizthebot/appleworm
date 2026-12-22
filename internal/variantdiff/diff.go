package variantdiff

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultIPSWToolPath = "ipsw"
	defaultIPSWDyldArch = "arm64e"
	// The default target image set covers ~27 security-relevant frameworks/daemons
	// across macOS/iOS/iPadOS. A global cap of 25 starved every non-WebKit image
	// because WebKit produced enough changed-function candidates to fill the budget
	// by itself. 100 leaves room for several leads per image while still bounding
	// RAM/disassembly cost.
	defaultIPSWMaxLeads       = 100
	defaultIPSWCommandTimeout = 2 * time.Hour
	maxIPSWDisassemblyTimeout = 30 * time.Second
)

// ipswSymbolCacheWarmTimeout bounds the first symbol-dependent ipsw command per dyld shared cache.
// ipsw builds its address<->symbol cache (<dsc>.a2s, ~1.7 GB) lazily inside that command; measured
// 46 s on the runtime host, so the 30 s per-function cap killed every build mid-way and no cache was
// ever written. Unexported var so tests can lower it.
var ipswSymbolCacheWarmTimeout = 10 * time.Minute

// ipswSymbolCacheWarm records, per dyld shared cache path, the single in-process warm-up attempt.
// The first symbol-dependent command runs under ipswSymbolCacheWarmTimeout (it IS the warm-up: ipsw
// builds the a2s cache inside it, so no extra command or second cache walk is needed); concurrent
// callers wait for it, and every later command uses the normal timeout. A failed warm-up is recorded
// the same way, so a hopeless cache costs one long timeout per process, not one per function.
var (
	ipswSymbolCacheWarmMu sync.Mutex
	ipswSymbolCacheWarm   = map[string]chan struct{}{}
)

func resetIPSWSymbolCacheWarmState() {
	ipswSymbolCacheWarmMu.Lock()
	defer ipswSymbolCacheWarmMu.Unlock()
	ipswSymbolCacheWarm = map[string]chan struct{}{}
}

// runIPSWSymbolCommand runs an ipsw command that needs the address<->symbol cache of cachePath.
func runIPSWSymbolCommand(ctx context.Context, timeout time.Duration, toolPath, cachePath string, args ...string) (string, error) {
	ipswSymbolCacheWarmMu.Lock()
	done, warming := ipswSymbolCacheWarm[cachePath]
	if !warming {
		done = make(chan struct{})
		ipswSymbolCacheWarm[cachePath] = done
	}
	ipswSymbolCacheWarmMu.Unlock()
	if warming {
		select {
		case <-done:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		return runIPSWCommand(ctx, timeout, toolPath, args...)
	}
	defer close(done)
	// The warm-up builds the whole a2s cache: keep it on the guard's global (memory-capped) slot
	// pool, never the wide per-function lane.
	ctx = withoutDisasmLane(ctx)
	warmTimeout := ipswSymbolCacheWarmTimeout
	if warmTimeout < timeout {
		warmTimeout = timeout
	}
	started := time.Now()
	output, err := runIPSWCommand(ctx, warmTimeout, toolPath, args...)
	elapsed := time.Since(started)
	reportIPSWSymbolCacheWarm(cachePath, elapsed, err)
	if err != nil && elapsed < timeout {
		// Failed faster than a normal command may run: ipsw cannot have spent the build time (e.g. an
		// image-resolution error raised before the symbol walk), so this attempt says nothing about the
		// cache. Re-arm so the next symbol-dependent call warms instead of re-entering the per-call
		// build-kill loop.
		ipswSymbolCacheWarmMu.Lock()
		if ipswSymbolCacheWarm[cachePath] == done {
			delete(ipswSymbolCacheWarm, cachePath)
		}
		ipswSymbolCacheWarmMu.Unlock()
	}
	return output, err
}

// defaultIPSWTargetImages is the built-in security-relevant image set used when
// the caller does not supply an explicit -images list. It is exported so the
// watchlist merger can distinguish "default coverage run" from "operator-scoped
// run" and avoid appending watchlist images to a narrowly-targeted diff.
var defaultIPSWTargetImages = composeDefaultIPSWTargetImages()

func composeDefaultIPSWTargetImages() []string {
	images := []string{
		"/System/Library/Frameworks/ImageIO.framework/ImageIO",
		"/usr/lib/libAppleEXR.dylib",
		"/System/Library/PrivateFrameworks/AudioToolboxCore.framework/Versions/A/AudioToolboxCore",
		"/System/Library/Frameworks/AudioToolbox.framework/Versions/A/AudioToolbox",
		"/usr/lib/usd/libusd_ms.dylib",
		"/System/Library/Frameworks/ModelIO.framework/Versions/A/ModelIO",
		"/System/Library/PrivateFrameworks/USDKit.framework/Versions/A/USDKit",
		"/System/Library/Frameworks/CoreText.framework/CoreText",
		"/usr/lib/system/libcorecrypto.dylib",
		"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics",
		"/System/Library/Frameworks/PDFKit.framework/PDFKit",
		"/System/Library/PrivateFrameworks/CorePDF.framework/CorePDF",
		"/System/Library/PrivateFrameworks/AppleJPEG.framework/AppleJPEG",
		"/System/Library/PrivateFrameworks/IMCore.framework/IMCore",
		"/usr/lib/libarchive.2.dylib",
		"/usr/lib/libxml2.2.dylib",
		"/usr/lib/system/libxpc.dylib",
	}
	images = append(images, WebKitFamilyImages()...)
	images = append(images, []string{
		"/System/Library/PrivateFrameworks/Sharing.framework/Sharing",
		"/System/Library/PrivateFrameworks/Rapport.framework/Rapport",
		"/System/Library/PrivateFrameworks/WirelessProximity.framework/WirelessProximity",
		"/System/Library/PrivateFrameworks/CoreWiFi.framework/CoreWiFi",
		"/System/Library/PrivateFrameworks/WiFiAnalytics.framework/WiFiAnalytics",
		"/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth",
		"/System/Library/PrivateFrameworks/NearbySessions.framework/NearbySessions",
		"/System/Library/PrivateFrameworks/Proximity.framework/Proximity",
	}...)
	return images
}

// webKitFamilyImages is the SINGLE canonical WebKit-family DSC install-name set.
// It previously existed as three independent copies (this watchlist,
// internal/intelligence appleCVEWebKitTargets, and the cmd/appleworm-mem component
// image map), and all three omitted WebCore -- so every WebKit DOM /
// security-policy CVE was diffed against images that structurally cannot
// contain the fix and reported lead_count=0 as "clean" (CVE-2026-64728
// WebCore::SecurityContext::enforceSandboxFlags; same class as the earlier
// CVE-2024-44155 target-map gap). Every consumer now reads this one list, so
// adding an image once fixes the whole family instead of drifting again.
//
// Derived from the cache's own dylib table, not hardcoded per build:
//
//	ipsw dyld info --dylibs <cache> | grep WebCore.framework/Versions/A/WebCore
//
// The four images below were read off the 25F84 arm64e cache dylib table at
// WebKit's own LC_ID version (624.2.5.11.8); do not copy them from prose. At
// diff time expandWebKitFamilyTargets re-derives the whole family from the
// cache in hand, so a WebKit-versioned image Apple adds later is picked up
// without touching this fallback.
var webKitFamilyImages = []string{
	"/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore",
	"/System/Library/Frameworks/WebKit.framework/WebKit",
	"/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/WebCore",
	"/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libANGLE-shared.dylib",
	"/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebCore.framework/Versions/A/Frameworks/libwebrtc.dylib",
	"/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebKitLegacy.framework/Versions/A/WebKitLegacy",
	"/System/Library/PrivateFrameworks/WebGPU.framework/Versions/A/WebGPU",
}

// WebKitFamilyImages returns a copy of the canonical WebKit-family image set so
// a caller that appends to or mutates the result cannot corrupt it for every
// other consumer.
func WebKitFamilyImages() []string {
	out := make([]string, len(webKitFamilyImages))
	copy(out, webKitFamilyImages)
	return out
}

// IPSWCrossVersionDiffInput configures the N-1 to N dyld cache diff seeder
// for macOS, iOS, or iPadOS.
type IPSWCrossVersionDiffInput struct {
	SessionID            string   `json:"session_id"`
	Platform             string   `json:"platform,omitempty"`
	Product              string   `json:"product,omitempty"`
	Device               string   `json:"device,omitempty"`
	OldVersion           string   `json:"old_version,omitempty"`
	NewVersion           string   `json:"new_version,omitempty"`
	OldBuild             string   `json:"old_build,omitempty"`
	NewBuild             string   `json:"new_build,omitempty"`
	OldIPSWPath          string   `json:"old_ipsw_path,omitempty"`
	NewIPSWPath          string   `json:"new_ipsw_path,omitempty"`
	OldDyldCachePath     string   `json:"old_dyld_cache_path,omitempty"`
	NewDyldCachePath     string   `json:"new_dyld_cache_path,omitempty"`
	WorkDir              string   `json:"work_dir,omitempty"`
	IPSWToolPath         string   `json:"ipsw_tool_path,omitempty"`
	DyldArch             string   `json:"dyld_arch,omitempty"`
	TargetImages         []string `json:"target_images,omitempty"`
	ExplicitTargetImages bool     `json:"explicit_target_images,omitempty"`
	// TargetSymbols, when non-empty, restricts fingerprinting + disassembly
	// refinement to functions whose symbol matches one of these names. It is the
	// scope that lets a recompile-dominated large image be diffed at its
	// advisory-named candidate leaves without the whole-image refinement budget
	// blowing the deadline. ExplicitTargetSymbols forces completion_status to
	// partial-symbol-scope so an empty result is never read as full coverage.
	TargetSymbols         []string      `json:"target_symbols,omitempty"`
	ExplicitTargetSymbols bool          `json:"explicit_target_symbols,omitempty"`
	SecurityKeywords      []string      `json:"security_keywords,omitempty"`
	MaxLeads              int           `json:"max_leads,omitempty"`
	CommandTimeout        time.Duration `json:"command_timeout,omitempty"`
}

// LeadRef is the compact hypothesis emitted by seeders for later Gate-0 validation.
type LeadRef struct {
	ID              string   `json:"id"`
	Source          string   `json:"source"`
	LeadType        string   `json:"lead_type"`
	TargetBinary    string   `json:"target_binary"`
	TargetFunction  string   `json:"target_function"`
	ChangedFunction string   `json:"changed_function,omitempty"`
	SiblingFunction string   `json:"sibling_function,omitempty"`
	OldVersion      string   `json:"old_version"`
	NewVersion      string   `json:"new_version"`
	Hypothesis      string   `json:"hypothesis"`
	Evidence        string   `json:"evidence"`
	Confidence      float64  `json:"confidence"`
	Rank            float64  `json:"rank"`
	Tags            []string `json:"tags,omitempty"`
	// Skill is the STRUCTURED skill route for this lead. The router used to pick a skill by
	// keyword-matching TargetBinary, TargetFunction, Hypothesis and Tags joined into one
	// lowercase blob, so a lead mentioning an unrelated surface in its hypothesis was routed
	// to the wrong skill, and renaming a binary silently rerouted it. Seeders set this; the
	// keyword router remains only as a fallback for leads that predate the field.
	Skill    string            `json:"skill,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// IPSWFunctionFingerprint is the symbol-level unit used to diff dyld cache images.
type IPSWFunctionFingerprint struct {
	Image             string `json:"image"`
	Symbol            string `json:"symbol"`
	Address           string `json:"address,omitempty"`
	Size              int    `json:"size,omitempty"`
	BytesSHA256       string `json:"bytes_sha256,omitempty"`
	FingerprintSource string `json:"fingerprint_source,omitempty"`
	// BodyDecode is the typed result of the removed-code data-start check:
	// "code" (decoded real instructions), "disasm-failed" (inconclusive, kept),
	// or empty when the check did not apply. Downstream keys off this field,
	// never off evidence prose.
	BodyDecode string `json:"body_decode,omitempty"`
}

type ipswFunctionChange struct {
	Old  IPSWFunctionFingerprint
	New  IPSWFunctionFingerprint
	Rank float64
	Tags []string
}

// Run fetches or consumes macOS N-1/N IPSWs, extracts dyld caches, fingerprints
// security-relevant functions, and emits changed-function plus unpatched-sibling leads.
// It is the Temporal-free core: cmd/appleworm-mem calls it directly, and the activities
// package wraps it (adding the Temporal logger) for the worker. defaultWorkDir is the
// research output dir used when input.WorkDir is empty.
func Run(ctx context.Context, input IPSWCrossVersionDiffInput, defaultWorkDir string) ([]LeadRef, error) {
	leads, _, err := RunWithAdmission(ctx, input, defaultWorkDir)
	return leads, err
}

// RunWithAdmission is Run plus the structured per-image admission record. A
// caller that writes a sidecar MUST use this form: without the admission record
// an empty lead slice cannot be told apart from "no requested image was ever
// resolvable", and that ambiguity is what let scoped CVE rows rot at
// completion_status "complete" with lead_count 0 forever.
func RunWithAdmission(ctx context.Context, input IPSWCrossVersionDiffInput, defaultWorkDir string) ([]LeadRef, ImageAdmission, error) {
	input, toolPath, err := resolveIPSWDyldCachePaths(ctx, input, defaultWorkDir)
	if err != nil {
		return nil, ImageAdmission{}, err
	}
	requestedImages := append([]string(nil), input.TargetImages...)
	policyLeads := collectPolicyTextDiffLeads(ctx, input.OldDyldCachePath, input.NewDyldCachePath, input)
	var binaryImages []string
	for _, image := range input.TargetImages {
		if !isPolicyTextTarget(image) {
			binaryImages = append(binaryImages, image)
		}
	}
	input.TargetImages = binaryImages
	uuidResolved := make(map[string]bool)
	oldCache := input.OldDyldCachePath
	newCache := input.NewDyldCachePath
	for _, cachePath := range []string{oldCache, newCache} {
		if err := removeEmptyAddr2SymSidecar(cachePath); err != nil {
			return nil, ImageAdmission{}, fmt.Errorf("reject empty addr2sym sidecar for %s: %w", cachePath, err)
		}
	}
	if len(input.TargetImages) == 0 {
		return policyLeads, runImageAdmission(requestedImages, uuidResolved, nil, nil, oldCache, newCache), nil
	}
	// WebKit-family widening for default coverage: its initial image set was
	// structurally incapable of seeing a fix that landed in a sibling
	// WebKit-versioned image (libANGLE-shared.dylib for CVE-2026-43709). Re-derive
	// the family from the cache's own dylib table so the scope follows what Apple
	// actually shipped instead of a literal list that drifts every release.
	// An explicit image set is a bounded caller claim and must stay exact.
	if webKitFamilyExpansionEnabled(input) {
		if expanded := expandWebKitFamilyTargets(ctx, toolPath, newCache, input.TargetImages); len(expanded) > len(input.TargetImages) {
			input.TargetImages = expanded
			// Admission classifies REQUESTED images; credit the widened set so the
			// derived images are reported as compared rather than silently diffed.
			requestedImages = dedupeStrings(append(requestedImages, expanded...))
		}
	}
	// LC_UUID pre-gate: a dylib whose Mach-O LC_UUID is identical across the two
	// caches was NOT rebuilt between the versions, so no code changed and every
	// changed-function/sibling lead it could produce is a phantom by construction.
	// This is the primary defense against the cross-image address-resolution class
	// that fabricated the libxpc __xpc_plist_parse_xml "guard-added" leads: libxpc
	// was byte-identical (equal LC_UUID) across 23E246->23E254, yet the size/starts
	// diff still emitted leads because a stale address slipped in from a neighboring
	// image. Dropping equal-UUID images up front makes that impossible.
	kept, resolvedBoth := filterImagesWithDivergentUUIDDetailed(ctx, toolPath, oldCache, newCache, input)
	// An image whose LC_UUID resolved on BOTH sides was readable on each side of
	// the pair, so it counts as compared even when it is byte-identical (dropped)
	// or stripped of symbols (kept but fingerprint-less).
	for key := range resolvedBoth {
		uuidResolved[key] = true
	}
	if kept != nil {
		input.TargetImages = kept
		if len(input.TargetImages) == 0 {
			// Every requested image is byte-identical across the two builds: there
			// is nothing to diff. Return no leads rather than fabricating them.
			return policyLeads, runImageAdmission(requestedImages, uuidResolved, nil, nil, oldCache, newCache), nil
		}
	}
	oldFns, err := collectIPSWFingerprints(ctx, toolPath, oldCache, input)
	if err != nil {
		return nil, ImageAdmission{}, fmt.Errorf("collect old function fingerprints: %w", err)
	}
	newFns, err := collectIPSWFingerprints(ctx, toolPath, newCache, input)
	if err != nil {
		return nil, ImageAdmission{}, fmt.Errorf("collect new function fingerprints: %w", err)
	}
	ctx = withIPSWDisasmPrefetch(ctx)
	cachePathFor := func(cacheLabel string) string {
		if cacheLabel == "old" {
			return oldCache
		}
		return newCache
	}
	disasmPlan := func(plan func(add func(cachePath string, fn IPSWFunctionFingerprint))) {
		prefetchIPSWDisassemblyPlan(ctx, toolPath, input, plan)
	}
	disasmPlan(func(add func(string, IPSWFunctionFingerprint)) {
		refineEqualSizeFallbackFingerprints(oldFns, newFns, input.SecurityKeywords, input.MaxLeads, func(cacheLabel string, fn IPSWFunctionFingerprint) (string, error) {
			add(cachePathFor(cacheLabel), fn)
			return "", errDisasmPlanOnly
		})
	})
	oldFns, newFns = refineEqualSizeFallbackFingerprints(oldFns, newFns, input.SecurityKeywords, input.MaxLeads, func(cacheLabel string, fn IPSWFunctionFingerprint) (string, error) {
		return disassembleIPSWFunction(ctx, toolPath, cachePathFor(cacheLabel), fn, input)
	})
	disasmPlan(func(add func(string, IPSWFunctionFingerprint)) {
		filterRemovedFunctionDataStarts(oldFns, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
			add(oldCache, fn)
			return "", errDisasmPlanOnly
		})
	})
	oldFns = filterRemovedFunctionDataStarts(oldFns, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
		return disassembleIPSWFunction(ctx, toolPath, oldCache, fn, input)
	})
	// The next two stages are state-dependent (claimed survivors, early match exit). The plan runs them
	// with bodies that never match, i.e. the no-match request set, which is what almost every removed
	// function produces; a miss only costs a serial call, never a different result.
	disasmPlan(func(add func(string, IPSWFunctionFingerprint)) {
		filterRemovedFunctionMaskedBodySurvivors(oldFns, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
			add(oldCache, fn)
			return "ret", nil
		}, func(fn IPSWFunctionFingerprint) (string, error) {
			add(newCache, fn)
			return "", nil
		})
	})
	oldFns = filterRemovedFunctionMaskedBodySurvivors(oldFns, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
		return disassembleIPSWFunction(ctx, toolPath, oldCache, fn, input)
	}, func(fn IPSWFunctionFingerprint) (string, error) {
		return disassembleIPSWFunction(ctx, toolPath, newCache, fn, input)
	})
	disasmPlan(func(add func(string, IPSWFunctionFingerprint)) {
		filterRemovedFunctionRenamedCalleeSuperset(oldFns, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
			add(oldCache, fn)
			return "bl _planA\nbl _planB\n", nil
		}, func(fn IPSWFunctionFingerprint) (string, error) {
			add(newCache, fn)
			return "", nil
		})
	})
	oldFns = filterRemovedFunctionRenamedCalleeSuperset(oldFns, newFns, func(fn IPSWFunctionFingerprint) (string, error) {
		return disassembleIPSWFunction(ctx, toolPath, oldCache, fn, input)
	}, func(fn IPSWFunctionFingerprint) (string, error) {
		return disassembleIPSWFunction(ctx, toolPath, newCache, fn, input)
	})
	oldFns = filterRemovedFunctionObjCSelectorRename(oldFns, newFns)
	admission := runImageAdmission(requestedImages, uuidResolved, oldFns, newFns, oldCache, newCache)
	admission.MarkFingerprintGaps(input.TargetImages, oldFns, newFns)
	// STRING-LITERAL CHANNEL. Runs independently of the function channel and of
	// disassembly refinement: the 25G76->25G83 ImageIO symbol delta was dominated by
	// unrelated GIF churn, so the function channel pointed away from
	// _CGImageCreateByScaling while the added guard string named its overflowed
	// expression outright. Folding this into the refinement path would let the same
	// noise suppress it again.
	guardStringLeads, degenerateStringBaselines := collectGuardStringDiffLeads(ctx, toolPath, oldCache, newCache, input)
	admission.StringBaselineDegenerate = degenerateStringBaselines
	inventoryLeads := collectNewSurfaceBinaryInventoryLeads(ctx, oldCache, newCache, input)
	base, changes, siblingIndex := buildIPSWCrossVersionLeadCandidates(oldFns, newFns, input)
	admission.MarkFunctionDeltas(input.TargetImages, len(changes))
	base = mergeLeadRefs(input.MaxLeads, inventoryLeads, base)
	modifiedLeads := collectModifiedSurfaceBinaryInventoryLeads(ctx, oldCache, newCache, oldFns, newFns, input)
	base = mergeLeadRefs(input.MaxLeads, base, modifiedSurfaceBinaryLeadsWithoutExistingFunctionLead(modifiedLeads, base))
	disasmPlan(func(add func(string, IPSWFunctionFingerprint)) {
		refineIPSWCrossVersionLeadsWithDisassembly(base, changes, siblingIndex, func(cacheLabel string, fn IPSWFunctionFingerprint) (string, error) {
			add(cachePathFor(cacheLabel), fn)
			return "", errDisasmPlanOnly
		})
	})
	refined, deliberate := refineIPSWCrossVersionLeadsWithDisassembly(base, changes, siblingIndex, func(cacheLabel string, fn IPSWFunctionFingerprint) (string, error) {
		return disassembleIPSWFunction(ctx, toolPath, cachePathFor(cacheLabel), fn, input)
	})
	// Disassembly refinement ENRICHES leads with added-guard / missing-guard evidence.
	// When it deliberately ran and filtered everything out (e.g., every added guard is
	// arithmetic noise), return the deliberate result — do NOT fall back to the raw
	// size/byte diff leads, which would resurrect the dead hypothesis. Only fall back
	// when refinement could not run at all (disasm unavailable or no guard signal).
	if deliberate {
		result := mergeLeadRefs(input.MaxLeads, policyLeads, guardStringLeads, refined)
		admission.MarkQualifiedLeads(input.TargetImages, len(result))
		persistPatchedFunctionLeaves(result)
		return result, admission, nil
	}
	result := mergeLeadRefs(input.MaxLeads, policyLeads, guardStringLeads, markUnavailableIPSWGuardRefinement(base))
	admission.MarkQualifiedLeads(input.TargetImages, len(result))
	persistPatchedFunctionLeaves(result)
	return result, admission, nil
}

// persistPatchedFunctionLeaves appends patched-function diff leads to a durable JSONL so the
// offline incomplete-fix back-version scanner (scripts/enforce_incomplete_fix_scan.py) can
// auto-extract each leaf's replace-type OLD signature and scan every cached build for a copy
// Apple missed when it shipped the patch. Purely additive + best-effort: any error (including a
// panic) is swallowed and the leads slice is never mutated, so this can never affect lead
// production. It only records the STRUCTURED fields the scanner needs (image/symbol/old+new
// build); the replace-type gate is applied downstream by incomplete_fix_from_diff.py, which
// declines insert/reorder/reloc/thunk diffs. Bounded by a size guard so a stalled consumer
// cannot grow the file without limit.
func persistPatchedFunctionLeaves(leads []LeadRef) {
	defer func() { _ = recover() }()
	if len(leads) == 0 {
		return
	}
	path := filepath.Join("data", "learning", "patched_function_leaves.jsonl")
	if st, err := os.Stat(path); err == nil && st.Size() > 5<<20 {
		return // consumer is behind; skip until it drains the backlog
	}
	var rows [][]byte
	for _, l := range leads {
		if l.LeadType != "patched_function" {
			continue
		}
		sym := l.ChangedFunction
		if sym == "" {
			sym = l.TargetFunction
		}
		if sym == "" || l.OldVersion == "" || l.NewVersion == "" {
			continue
		}
		rec := map[string]string{
			"image":       l.TargetBinary,
			"symbol":      sym,
			"old_version": l.OldVersion,
			"new_version": l.NewVersion,
			"lead_id":     l.ID,
		}
		if b, err := json.Marshal(rec); err == nil {
			rows = append(rows, b)
		}
	}
	if len(rows) == 0 {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	for _, r := range rows {
		if _, err := f.Write(append(r, '\n')); err != nil {
			return
		}
	}
}

func webKitFamilyExpansionEnabled(input IPSWCrossVersionDiffInput) bool {
	return !input.ExplicitTargetImages
}

const unrefinedIPSWFunctionLeadRankCap = 0.25

// markUnavailableIPSWGuardRefinement makes the degraded byte-hash fallback
// explicit and prevents it from competing with machine-disassembly-refined
// function leads. File-level inventory rows describe a different fact and keep
// their original rank and metadata.
func markUnavailableIPSWGuardRefinement(leads []LeadRef) []LeadRef {
	marked := make([]LeadRef, len(leads))
	copy(marked, leads)
	for i := range marked {
		if marked[i].LeadType != "patched_function" && marked[i].LeadType != "unpatched_sibling" {
			continue
		}
		metadata := make(map[string]string, len(marked[i].Metadata)+2)
		for key, value := range marked[i].Metadata {
			metadata[key] = value
		}
		marked[i].Metadata = metadata
		ensureMetadata(&marked[i])
		marked[i].Metadata["guard_refinement"] = "unavailable"
		marked[i].Metadata["guard_refinement_reason"] = "no-successful-disassembly"
		marked[i].Rank = clampFloat(marked[i].Rank, 0, unrefinedIPSWFunctionLeadRankCap)
	}
	return marked
}

func resolveIPSWDyldCachePaths(ctx context.Context, input IPSWCrossVersionDiffInput, defaultWorkDir string) (IPSWCrossVersionDiffInput, string, error) {
	input = normalizeIPSWInput(input, defaultWorkDir)
	if err := input.validate(); err != nil {
		return input, "", err
	}
	toolPath, err := lookPathIPSW(input.IPSWToolPath)
	if err != nil {
		return input, "", err
	}
	if err := os.MkdirAll(input.WorkDir, 0o750); err != nil {
		return input, "", fmt.Errorf("create ipsw diff workdir: %w", err)
	}
	oldCache, err := resolveIPSWDyldCache(ctx, toolPath, input, false)
	if err != nil {
		return input, toolPath, fmt.Errorf("resolve old dyld cache: %w", err)
	}
	newCache, err := resolveIPSWDyldCache(ctx, toolPath, input, true)
	if err != nil {
		return input, toolPath, fmt.Errorf("resolve new dyld cache: %w", err)
	}
	if err := validateResolvedDyldCacheBuild(oldCache, input.OldBuild, input.WorkDir); err != nil {
		return input, toolPath, fmt.Errorf("resolve old dyld cache provenance: %w", err)
	}
	if err := validateResolvedDyldCacheBuild(newCache, input.NewBuild, input.WorkDir); err != nil {
		return input, toolPath, fmt.Errorf("resolve new dyld cache provenance: %w", err)
	}
	input.OldDyldCachePath = oldCache
	input.NewDyldCachePath = newCache
	return input, toolPath, nil
}

// BuildIPSWCrossVersionLeads ranks changed functions and unchanged sibling functions.
func BuildIPSWCrossVersionLeads(oldFns, newFns []IPSWFunctionFingerprint, input IPSWCrossVersionDiffInput) []LeadRef {
	leads, _, _ := buildIPSWCrossVersionLeadCandidates(oldFns, newFns, input)
	return leads
}

func buildIPSWCrossVersionLeadCandidates(oldFns, newFns []IPSWFunctionFingerprint, input IPSWCrossVersionDiffInput) ([]LeadRef, []ipswFunctionChange, map[string]IPSWFunctionFingerprint) {
	input = applyIPSWLeadDefaults(input)
	oldByKey := fingerprintMap(oldFns)
	newByKey := fingerprintMap(newFns)
	newSurfaceLeads := buildNewSurfaceBinaryLeads(oldFns, newFns, input)
	signatureChangedLeads, signatureChangedOldSymbols := buildSignatureChangedFunctionLeads(oldFns, newFns, input)
	changedKeys := make(map[string]bool)
	changes := make([]ipswFunctionChange, 0)

	for key, newFn := range newByKey {
		oldFn, ok := oldByKey[key]
		if !ok || !fingerprintChanged(oldFn, newFn) {
			continue
		}
		// WebKit IPC::Connection::cancelReply<T> bodies synthesize local async-reply
		// cancellation values and tear them down; repeated 26.x diffs showed size,
		// optional/expected discriminator, and refcount destructor expansion there,
		// not attacker-controlled decode guards. Drop the whole changed-function class
		// before ranking so it cannot starve real WebKit/JSC variant rows.
		if IsLocalAsyncReplyCodegenFunction(newFn.Symbol) {
			continue
		}
		// IPC::handleMessage<T> dispatch wrappers ICF-churn across every WebKit build
		// for the same reason; the real decode lives in ArgumentCoder<T>::decode.
		if IsLocalIPCHandleMessageCodegenFunction(newFn.Symbol) {
			continue
		}
		// Same-image assertion: a changed-function pair must resolve to the SAME
		// dylib on both sides. functionKey already keys on image so the map path
		// guarantees this, but a text-fallback parse can attach a neighboring
		// image's address to a symbol; drop any cross-image pair so a libxpc
		// symbol can never be diffed against a MediaToolbox function.
		if !strings.EqualFold(strings.TrimSpace(oldFn.Image), strings.TrimSpace(newFn.Image)) {
			continue
		}
		// Address-synthesized names (sub_/func_<vaddr>) carry no identity across builds:
		// after a cache relayout the same vaddr holds an unrelated function (measured
		// CoreSpotlight 26C5047e->26C5056a: 624 B stream loop vs 48 B lazy init). Pair them
		// only when the body size is plausibly the same function (<=2x apart).
		if syntheticAddressSymbolHex(newFn.Symbol) != "" && syntheticPairSizeDiverges(oldFn.Size, newFn.Size) {
			continue
		}
		rank, tags := rankIPSWChange(oldFn, newFn, input.SecurityKeywords)
		changes = append(changes, ipswFunctionChange{Old: oldFn, New: newFn, Rank: rank, Tags: tags})
		changedKeys[key] = true
	}
	sort.SliceStable(changes, func(i, j int) bool {
		if changes[i].Rank == changes[j].Rank {
			return changes[i].New.Symbol < changes[j].New.Symbol
		}
		return changes[i].Rank > changes[j].Rank
	})

	leads := make([]LeadRef, 0, input.MaxLeads)
	for _, lead := range newSurfaceLeads {
		if len(leads) >= input.MaxLeads {
			break
		}
		leads = append(leads, lead)
	}
	for _, lead := range signatureChangedLeads {
		if len(leads) >= input.MaxLeads {
			break
		}
		leads = append(leads, lead)
	}
	siblingIndex := make(map[string]IPSWFunctionFingerprint)
	// Per-image cap: a single noisy framework (e.g. WebKit) can otherwise starve
	// every other target image. Reserve enough budget for each image to surface
	// a few changed-function + sibling candidates.
	perImageCap := 12
	if input.MaxLeads > 0 && input.MaxLeads/len(input.TargetImages) > perImageCap {
		perImageCap = input.MaxLeads / len(input.TargetImages)
	}
	perImageCount := make(map[string]int)
	// Old-minus-new lane: a fix that DELETES the vulnerable leaf forms no
	// changed-function pair, so it is invisible to the loop above. Reserve a
	// bounded share of the budget for it before the changed lane fills up,
	// otherwise a noisy image (WebKit) keeps the whole class undetectable.
	removedLeads := buildRemovedFunctionLeads(oldFns, newFns, input)
	if len(signatureChangedOldSymbols) > 0 {
		filtered := removedLeads[:0]
		for _, lead := range removedLeads {
			key := functionKey(IPSWFunctionFingerprint{Image: lead.TargetBinary, Symbol: lead.TargetFunction})
			if !signatureChangedOldSymbols[key] {
				filtered = append(filtered, lead)
			}
		}
		removedLeads = filtered
	}
	changedBudget := input.MaxLeads - removedFunctionLaneReserve(input.MaxLeads, len(removedLeads))
	for _, change := range changes {
		if len(leads) >= changedBudget {
			break
		}
		img := strings.ToLower(strings.TrimSpace(change.New.Image))
		if perImageCount[img] >= perImageCap {
			continue
		}
		leads = append(leads, changedIPSWLead(change, input))
		perImageCount[img]++
		for _, sibling := range findUnpatchedIPSWSiblings(change, oldFns, newByKey, changedKeys, input.SecurityKeywords, 2) {
			if len(leads) >= changedBudget {
				break
			}
			sibImg := strings.ToLower(strings.TrimSpace(sibling.Image))
			if perImageCount[sibImg] >= perImageCap {
				continue
			}
			leads = append(leads, siblingIPSWLead(change, sibling, input))
			perImageCount[sibImg]++
			siblingIndex[functionKey(sibling)] = sibling
		}
	}
	removedPerImageCount := make(map[string]int)
	for _, lead := range removedLeads {
		if len(leads) >= input.MaxLeads {
			break
		}
		img := strings.ToLower(strings.TrimSpace(lead.TargetBinary))
		if removedPerImageCount[img] >= perImageCap {
			continue
		}
		leads = append(leads, lead)
		removedPerImageCount[img]++
	}
	return leads, changes, siblingIndex
}

func normalizeIPSWInput(input IPSWCrossVersionDiffInput, defaultWorkDir string) IPSWCrossVersionDiffInput {
	input = applyIPSWLeadDefaults(input)
	if input.SessionID == "" {
		input.SessionID = fmt.Sprintf("ipsw-cross-version-%d", time.Now().Unix())
	}
	if input.IPSWToolPath == "" {
		input.IPSWToolPath = defaultIPSWToolPath
	}
	if input.DyldArch == "" {
		input.DyldArch = defaultIPSWDyldArch
	}
	if input.CommandTimeout <= 0 {
		input.CommandTimeout = defaultIPSWCommandTimeout
	}
	if input.Device == "" {
		input.Device = input.Product
	}
	if input.Device == "" && strings.EqualFold(strings.TrimSpace(input.Platform), "macos") {
		if model, err := hostModel(); err == nil && model != "" {
			input.Device = model
		}
	}
	if input.WorkDir == "" {
		root := os.TempDir()
		if defaultWorkDir != "" {
			root = defaultWorkDir
		}
		input.WorkDir = filepath.Join(root, "ipsw-cross-version-diff", input.SessionID)
	}
	return input
}

// WithDefaults returns a copy of the input with the built-in security-relevant
// target image set and keywords applied. Exported so callers (e.g. cmd/appleworm-mem
// cache-key computation) can produce a stable identifier that matches the actual
// images the diff engine will use.
func (input IPSWCrossVersionDiffInput) WithDefaults() IPSWCrossVersionDiffInput {
	return applyIPSWLeadDefaults(input)
}

func applyIPSWLeadDefaults(input IPSWCrossVersionDiffInput) IPSWCrossVersionDiffInput {
	if input.MaxLeads <= 0 {
		input.MaxLeads = defaultIPSWMaxLeads
	}
	if len(input.SecurityKeywords) == 0 {
		input.SecurityKeywords = []string{"airdrop", "archive", "audio", "audiotoolbox", "awdl", "bluetooth", "cche", "color", "corecrypto", "coretext", "daemon", "decode", "deserialize", "exr", "font", "image", "imessage", "ipc", "iokit", "json", "mdns", "modelio", "network", "parse", "pdf", "plist", "proximity", "rapport", "sandbox", "sharing", "tcc", "unmarshal", "usd", "usdc", "usb", "video", "wave", "webkit", "wireless", "xpc", "xml"}
	}
	if len(input.TargetImages) == 0 {
		input.TargetImages = append([]string(nil), defaultIPSWTargetImages...)
	}
	// Merge hunter-classified miss-retrospective improvements so the next diff
	// cycle automatically covers surfaces that previously produced a miss.
	MergeSurfaceWatchlistIntoInput(&input)
	return input
}

// imageSetEqual reports whether a and b contain the same image paths, ignoring
// case and order. Used to decide whether a diff input is still using the default
// coverage set (and should therefore receive watchlist augmentations) or has been
// explicitly scoped by the operator.
func imageSetEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, x := range a {
		seen[strings.ToLower(strings.TrimSpace(x))]++
	}
	for _, x := range b {
		k := strings.ToLower(strings.TrimSpace(x))
		seen[k]--
		if seen[k] < 0 {
			return false
		}
	}
	return true
}

func (input IPSWCrossVersionDiffInput) validate() error {
	if input.OldDyldCachePath == "" && input.OldIPSWPath == "" && input.OldVersion == "" && input.OldBuild == "" {
		return fmt.Errorf("old dyld cache, old ipsw path, old version, or old build is required")
	}
	if input.NewDyldCachePath == "" && input.NewIPSWPath == "" && input.NewVersion == "" && input.NewBuild == "" {
		return fmt.Errorf("new dyld cache, new ipsw path, new version, or new build is required")
	}
	if input.DyldArch != defaultIPSWDyldArch {
		return fmt.Errorf("unsupported dyld arch %q: APPLEWORM macOS variant diff is arm64e-only on M2", input.DyldArch)
	}
	if input.OldVersion != "" && input.NewVersion != "" && input.OldVersion == input.NewVersion && input.OldBuild == input.NewBuild {
		return fmt.Errorf("old and new macOS versions must differ")
	}
	if input.OldBuild != "" && input.NewBuild != "" && input.OldBuild == input.NewBuild {
		return fmt.Errorf("old and new macOS builds must differ")
	}
	return nil
}

func lookPathIPSW(tool string) (string, error) {
	if strings.ContainsRune(tool, os.PathSeparator) {
		if _, err := os.Stat(tool); err != nil {
			return "", fmt.Errorf("ipsw tool not found at %s: %w", tool, err)
		}
		return tool, nil
	}
	path, err := exec.LookPath(tool)
	if err != nil {
		return "", fmt.Errorf("ipsw tool %q not found in PATH: %w", tool, err)
	}
	return path, nil
}

func resolveIPSWDyldCache(ctx context.Context, toolPath string, input IPSWCrossVersionDiffInput, newer bool) (string, error) {
	cachePath, ipswPath, version, build, label := input.OldDyldCachePath, input.OldIPSWPath, input.OldVersion, input.OldBuild, "old"
	if newer {
		cachePath, ipswPath, version, build, label = input.NewDyldCachePath, input.NewIPSWPath, input.NewVersion, input.NewBuild, "new"
	}
	if cachePath != "" {
		if _, err := os.Stat(cachePath); err != nil {
			return "", fmt.Errorf("dyld cache %s does not exist: %w", cachePath, err)
		}
		return cachePath, nil
	}
	outDir := filepath.Join(input.WorkDir, label)
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return "", err
	}
	// Map a marketing version (e.g. 26.4.1) to its build id (e.g. 25E253) so staged
	// caches under <label>/<build>__MacOS/ are found without forcing the caller to
	// remember build numbers. If the mapping file is missing or the version is not
	// listed, fall back to the original version string.
	if strings.TrimSpace(build) == "" && strings.TrimSpace(version) != "" {
		if mapped := resolveBuildFromVersion(input.Platform, version, applewormRepoRoot()); mapped != "" {
			build = mapped
		}
	}
	// If the requested build matches the live host, use the running system's
	// dyld_shared_cache. On macOS 15+ the live cache lives under Preboot/Cryptexes
	// and is always complete, avoiding a heavy download/extract for the current
	// build (e.g. 26.5.2/25F84).
	if hostCache := liveHostDyldCache(input.DyldArch); hostCache != "" {
		if hostBuild, err := hostBuildVersion(); err == nil && strings.EqualFold(strings.TrimSpace(hostBuild), strings.TrimSpace(build)) {
			if dyldCacheLooksComplete(hostCache) {
				return hostCache, nil
			}
		}
	}
	// Prefer a STAGED cache already on disk before hitting the network. The loop
	// stages caches out of band under work/variant-diff/<label>/<build>__MacOS/,
	// and ipsw's version-based download 404s when the caller passes a BUILD string
	// (e.g. 25F80) as the version. Match the build/version the caller gave against
	// the staged subdirs so a staged pair diffs offline instead of failing.
	rejectedStaged := make([]string, 0, 2)
	for _, key := range []string{build, version} {
		if strings.TrimSpace(key) == "" {
			continue
		}
		for _, sub := range []string{key + "__MacOS", key} {
			c, err := findDyldCache(filepath.Join(outDir, sub), input.DyldArch)
			if err != nil || c == "" {
				continue
			}
			// Unconditional set-wide provenance gate: a staged member that is a
			// symlink out of the staging root has host-mutable bytes, so the
			// directory label is not a claim about any particular build.
			if member, target, escapes := stagedDyldCacheSymlinkEscape(c, input.WorkDir); escapes {
				rejectedStaged = append(rejectedStaged, fmt.Sprintf("%s: staged member %s is a symlink to %s outside %s (host-mutable bytes, build label unverifiable)", c, member, target, input.WorkDir))
				continue
			}
			if strings.TrimSpace(build) != "" {
				if err := validateDyldCacheProvenance(c, build); err != nil {
					rejectedStaged = append(rejectedStaged, fmt.Sprintf("%s: %v", c, err))
					continue
				}
			}
			return c, nil
		}
	}
	resolved, err := func() (string, error) {
		if ipswPath != "" {
			return extractIPSWDyldCache(ctx, toolPath, ipswPath, outDir, build, input)
		}
		return downloadMacOSDyldCache(ctx, toolPath, version, build, outDir, input)
	}()
	if err != nil && len(rejectedStaged) > 0 {
		// Never let an inadmissible staged cache fail silently: the caller must see
		// WHY the offline fast path was refused, or the fix looks like a download bug.
		return resolved, fmt.Errorf("%w; refused staged cache(s): %s", err, strings.Join(rejectedStaged, "; "))
	}
	return resolved, err
}

// hostBuildVersion returns the host macOS build version (e.g. 25F84) or an error.
func hostBuildVersion() (string, error) {
	out, err := exec.Command("sw_vers", "-buildVersion").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// hostModel returns the host Mac model identifier (e.g. Mac14,5) or an error.
// This is the value ipsw's --device flag expects when a restore image contains
// multiple SystemOS DMGs.
func hostModel() (string, error) {
	out, err := exec.Command("sysctl", "-n", "hw.model").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// liveHostDyldCache returns the path to the running system's dyld_shared_cache for
// the requested architecture, or "" if the platform layout is unrecognized.
func liveHostDyldCache(arch string) string {
	if arch == "" {
		arch = defaultIPSWDyldArch
	}
	cache := filepath.Join("/System", "Volumes", "Preboot", "Cryptexes", "OS", "System", "Library", "dyld", "dyld_shared_cache_"+arch)
	if _, err := os.Stat(cache); err == nil {
		return cache
	}
	// Fallback for older macOS layouts.
	cache = filepath.Join("/System", "Library", "dyld", "dyld_shared_cache_"+arch)
	if _, err := os.Stat(cache); err == nil {
		return cache
	}
	return ""
}

// applewormRepoRoot returns the repository root used to locate data/intel variant
// target files. It mirrors the heuristic in slackbot.DefaultRepoRoot but avoids
// an import cycle.
func applewormRepoRoot() string {
	if root := strings.TrimSpace(os.Getenv("APPLEWORM_ROOT")); root != "" {
		return root
	}
	if exe, err := os.Executable(); err == nil {
		if root := filepath.Clean(filepath.Join(filepath.Dir(exe), "..")); root != "" {
			return root
		}
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return "."
}

type variantTarget struct {
	Version string `json:"version"`
	Build   string `json:"build"`
}

// resolveBuildFromVersion maps a marketing version to its build id using the
// platform's variant target file (data/intel/<platform>_variant_targets.json).
// It returns "" when the file is missing or the version is not listed.
func resolveBuildFromVersion(platform, version, repoRoot string) string {
	platform = strings.ToLower(strings.TrimSpace(platform))
	if platform == "" {
		platform = "macos"
	}
	version = strings.TrimSpace(version)
	if version == "" || repoRoot == "" {
		return ""
	}
	path := filepath.Join(repoRoot, "data", "intel", platform+"_variant_targets.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var targets []variantTarget
	if err := json.Unmarshal(b, &targets); err != nil {
		return ""
	}
	for _, t := range targets {
		if strings.TrimSpace(t.Version) == version && strings.TrimSpace(t.Build) != "" {
			return strings.TrimSpace(t.Build)
		}
	}
	return ""
}

func downloadMacOSDyldCache(ctx context.Context, toolPath, version, build, outDir string, input IPSWCrossVersionDiffInput) (string, error) {
	version = strings.TrimSpace(version)
	build = strings.TrimSpace(build)
	if version == "" && build == "" {
		return "", fmt.Errorf("macOS version or build is required for IPSW download")
	}
	absOutDir, err := filepath.Abs(outDir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(absOutDir, 0o750); err != nil {
		return "", err
	}
	args := []string{"download", "ipsw", "--macos"}
	if build != "" {
		args = append(args, "--build", build)
	} else {
		args = append(args, "--version", version)
	}
	args = append(args, "--output", absOutDir, "--confirm", "--dyld")
	if input.Device != "" {
		args = append(args, "--device", input.Device)
	}
	if input.DyldArch != "" {
		args = append(args, "--dyld-arch", input.DyldArch)
	}
	output, err := runIPSWCommandInDir(ctx, input.CommandTimeout, absOutDir, toolPath, args...)
	if err != nil {
		return "", err
	}
	cache, err := findDyldCacheForBuild(absOutDir, build, input.DyldArch)
	if err != nil {
		return "", fmt.Errorf("download completed but dyld cache was not found: %w; output=%s", err, tailString(output, 1200))
	}
	if err := writeDyldCacheProvenance(cache, dyldCacheProvenance{Build: build}); err != nil {
		return "", fmt.Errorf("record downloaded dyld cache provenance: %w", err)
	}
	return cache, nil
}

func extractIPSWDyldCache(ctx context.Context, toolPath, ipswPath, outDir, build string, input IPSWCrossVersionDiffInput) (string, error) {
	// A prior extraction that was interrupted (RAM/disk pressure, timeout, kill)
	// leaves a TRUNCATED cache dir under outDir/<build>__MacOS/: the small header
	// stub plus a few tail subcaches (.07/.10/.11/.atlas/.map) but missing the
	// large code subcaches (.01-.06). dyldCacheLooksComplete rejects it, so the
	// staged-cache fast path is skipped and we land here to re-extract. But
	// `ipsw extract` does not reliably overwrite an existing partial layout, so
	// the truncated dir is STICKY: it never self-heals and permanently blocks
	// every diff pair that needs that build (the macOS ready_pairs=0/4 stall on
	// 25F84). Prune any incomplete extraction under outDir first so the extract
	// starts from a clean directory. This kills the whole class regardless of
	// which build or interruption cause produced the partial tree.
	pruneIncompleteDyldExtractions(outDir, input.DyldArch)
	args := []string{"extract", "--dyld", "--output", outDir}
	if input.DyldArch != "" {
		args = append(args, "--dyld-arch", input.DyldArch)
	}
	if input.Device != "" {
		args = append(args, "--device", input.Device)
	}
	args = append(args, ipswPath)
	output, err := runIPSWCommand(ctx, input.CommandTimeout, toolPath, args...)
	if err != nil {
		return "", err
	}
	cache, err := findDyldCacheForBuild(outDir, build, input.DyldArch)
	if err != nil {
		return "", fmt.Errorf("extract completed but dyld cache was not found: %w; output=%s", err, tailString(output, 1200))
	}
	ipswSHA, err := fileSHA256(ipswPath)
	if err != nil {
		return "", fmt.Errorf("hash IPSW provenance source: %w", err)
	}
	if err := writeDyldCacheProvenance(cache, dyldCacheProvenance{Build: build, IPSWSHA256: ipswSHA}); err != nil {
		return "", fmt.Errorf("record extracted dyld cache provenance: %w", err)
	}
	return cache, nil
}

// findDyldCacheForBuild prevents a shared old/new staging side from returning a
// cache left by an earlier pair. When the producer supplied a build identity,
// only that build's extraction directory is admissible.
func findDyldCacheForBuild(outDir, build, arch string) (string, error) {
	build = strings.TrimSpace(build)
	if build != "" {
		exactDir := filepath.Join(outDir, build+"__MacOS")
		if cache, err := findDyldCache(exactDir, arch); err == nil && cache != "" {
			return cache, nil
		}
		matches, err := filepath.Glob(filepath.Join(outDir, build+"__*"))
		if err != nil {
			return "", err
		}
		var caches []string
		var rejected []string
		for _, dir := range matches {
			if filepath.Clean(dir) == filepath.Clean(exactDir) {
				continue
			}
			info, err := os.Stat(dir)
			if err != nil || !info.IsDir() {
				continue
			}
			cache, err := findDyldCache(dir, arch)
			if err != nil || cache == "" {
				if err != nil {
					rejected = append(rejected, fmt.Sprintf("%s: %v", dir, err))
				}
				continue
			}
			caches = append(caches, cache)
		}
		sort.Strings(caches)
		switch len(caches) {
		case 1:
			return caches[0], nil
		case 0:
			err := fmt.Errorf("no dyld_shared_cache_%s found under %s", arch, exactDir)
			if len(rejected) > 0 {
				return "", fmt.Errorf("%w; rejected staged build directories: %s", err, strings.Join(rejected, "; "))
			}
			return "", err
		default:
			return "", fmt.Errorf("ambiguous dyld cache lookup for build %s under %s: found %d model-labeled cache roots: %s", build, outDir, len(caches), strings.Join(caches, ", "))
		}
	}
	base := "dyld_shared_cache"
	if strings.TrimSpace(arch) != "" {
		base += "_" + strings.TrimSpace(arch)
	}
	var matches []string
	_ = filepath.WalkDir(outDir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry != nil && !entry.IsDir() && entry.Name() == base {
			matches = append(matches, path)
		}
		return nil
	})
	if len(matches) != 1 {
		return "", fmt.Errorf("ambiguous build-less dyld cache lookup under %s: found %d exact cache roots; supply build identity", outDir, len(matches))
	}
	if !dyldCacheLooksComplete(matches[0]) {
		return "", fmt.Errorf("dyld cache %s looks incomplete (missing expected subcaches); will re-extract", matches[0])
	}
	return matches[0], nil
}

type dyldCacheProvenance struct {
	Build       string `json:"build"`
	IPSWSHA256  string `json:"ipsw_sha256,omitempty"`
	CacheSHA256 string `json:"cache_sha256"`
}

func dyldCacheProvenancePath(cache string) string { return cache + ".appleworm-provenance.json" }

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeDyldCacheProvenance(cache string, p dyldCacheProvenance) error {
	// The staged directory is an independent build identity. Never stamp a
	// different build onto bytes already filed under that directory: a later
	// read would reject the cache, while earlier consumers could trust the new
	// sidecar as evidence for the wrong pair.
	if dir := filepath.Base(filepath.Dir(cache)); strings.Contains(dir, "__") {
		stagedBuild := strings.SplitN(dir, "__", 2)[0]
		if stagedBuild != "" && !strings.EqualFold(stagedBuild, strings.TrimSpace(p.Build)) {
			return fmt.Errorf("staged cache provenance write build mismatch: directory=%q requested=%q", stagedBuild, p.Build)
		}
	}
	sha, err := fileSHA256(cache)
	if err != nil {
		return err
	}
	p.Build = strings.TrimSpace(p.Build)
	p.CacheSHA256 = sha
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(dyldCacheProvenancePath(cache), b, 0o640)
}

func validateDyldCacheProvenance(cache, expectedBuild string) error {
	return validateDyldCacheProvenanceWithHash(cache, expectedBuild, fileSHA256)
}

func validateDyldCacheProvenanceWithHash(cache, expectedBuild string, hash func(string) (string, error)) error {
	b, err := os.ReadFile(dyldCacheProvenancePath(cache))
	if err != nil {
		return fmt.Errorf("missing staged cache provenance: %w", err)
	}
	var p dyldCacheProvenance
	if err := json.Unmarshal(b, &p); err != nil {
		return fmt.Errorf("invalid staged cache provenance: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(p.Build), strings.TrimSpace(expectedBuild)) {
		return fmt.Errorf("staged cache build mismatch: recorded=%q expected=%q", p.Build, expectedBuild)
	}
	sha, err := hash(cache)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(p.CacheSHA256), sha) {
		return fmt.Errorf("staged cache hash mismatch: recorded=%q actual=%q", p.CacheSHA256, sha)
	}
	return nil
}

type admissionProvenanceResult struct {
	cacheSize, sidecarSize   int64
	cacheMtime, sidecarMtime time.Time
	err                      error
}

var admissionProvenanceMemo = struct {
	sync.Mutex
	results map[string]admissionProvenanceResult
}{results: make(map[string]admissionProvenanceResult)}

// Queue admission can inspect the same multi-gigabyte cache for thousands of
// CVE rows. Hash each unchanged cache revision once per process. Execution uses
// validateDyldCacheProvenance directly and always hashes the actual bytes.
func validateStagedDyldCacheProvenanceForAdmission(cache, expectedBuild string, hash func(string) (string, error)) error {
	cacheInfo, cacheErr := os.Stat(cache)
	sidecarInfo, sidecarErr := os.Stat(dyldCacheProvenancePath(cache))
	if cacheErr != nil || sidecarErr != nil {
		return validateDyldCacheProvenanceWithHash(cache, expectedBuild, hash)
	}
	key := cache + "\x00" + expectedBuild
	admissionProvenanceMemo.Lock()
	defer admissionProvenanceMemo.Unlock()
	if prior, ok := admissionProvenanceMemo.results[key]; ok &&
		prior.cacheSize == cacheInfo.Size() && prior.sidecarSize == sidecarInfo.Size() &&
		prior.cacheMtime.Equal(cacheInfo.ModTime()) && prior.sidecarMtime.Equal(sidecarInfo.ModTime()) {
		return prior.err
	}
	err := validateDyldCacheProvenanceWithHash(cache, expectedBuild, hash)
	admissionProvenanceMemo.results[key] = admissionProvenanceResult{
		cacheSize: cacheInfo.Size(), sidecarSize: sidecarInfo.Size(),
		cacheMtime: cacheInfo.ModTime(), sidecarMtime: sidecarInfo.ModTime(), err: err,
	}
	return err
}

// ValidateStagedDyldCacheProvenance is the queue admission check. A complete
// cache without its matching sidecar must not be offered as an executable
// variant-diff input. Execution calls validateDyldCacheProvenance directly.
func ValidateStagedDyldCacheProvenance(cache, expectedBuild string) error {
	return validateStagedDyldCacheProvenanceForAdmission(cache, expectedBuild, fileSHA256)
}

// validateResolvedDyldCacheBuild closes the explicit-path admission gap. Cache
// paths discovered by resolveIPSWDyldCache are validated there, but callers may
// provide -old-cache/-new-cache directly. Any APPLEWORM-staged cache (or cache that
// carries an APPLEWORM provenance sidecar) must still match the requested build.
// Host/system caches live outside WorkDir and intentionally remain admissible.
func validateResolvedDyldCacheBuild(cache, expectedBuild, workDir string) error {
	if strings.TrimSpace(cache) == "" || strings.TrimSpace(expectedBuild) == "" {
		return nil
	}
	staged := false
	if strings.TrimSpace(workDir) != "" {
		if rel, err := filepath.Rel(workDir, cache); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			staged = true
		}
	}
	if _, err := os.Stat(dyldCacheProvenancePath(cache)); err == nil {
		staged = true
	}
	if !staged {
		return nil
	}
	return validateDyldCacheProvenance(cache, expectedBuild)
}

// filterImagesWithDivergentUUID reads each requested image's Mach-O LC_UUID from
// the old and new caches and returns only the images whose UUID DIFFERS (i.e. the
// dylib was actually rebuilt). It delegates the decision to imagesWithDivergentUUID
// so the policy is unit-testable without a live cache.
func filterImagesWithDivergentUUID(ctx context.Context, toolPath, oldCache, newCache string, input IPSWCrossVersionDiffInput) []string {
	kept, _ := filterImagesWithDivergentUUIDDetailed(ctx, toolPath, oldCache, newCache, input)
	return kept
}

// filterImagesWithDivergentUUIDDetailed also returns the set of images whose
// LC_UUID resolved on BOTH sides. That set is the cheapest available proof that
// the engine could read bytes for an image on each side of the pair, so the
// admission record reuses it instead of paying for a second probe.
//
// Fast path (preferred): a single `ipsw dyld info --dylibs --diff --json` gives
// added/removed/changed images in ~1-2s, and the extraction-produced .map files
// prove image presence on each side. This avoids the previous O(n) `ipsw dyld
// macho` loop that serialized thousands of subprocess calls and appeared to hang
// on the 27.2 beta cache.
func filterImagesWithDivergentUUIDDetailed(ctx context.Context, toolPath, oldCache, newCache string, input IPSWCrossVersionDiffInput) ([]string, map[string]bool) {
	images := expandDyldImageList(input.TargetImages)
	resolvedBoth := make(map[string]bool)
	if len(images) == 0 {
		return nil, resolvedBoth
	}

	newMap, newErr := readDyldCacheMap(newCache)
	if newErr != nil {
		// .map file for the new cache is absent or unreadable: fall back to the slow
		// per-image probe. This path is slow but preserves behavior for caches that
		// pre-date the extraction-produced .map file.
		return imagesWithDivergentUUIDDetailed(images, func(cache, image string) string {
			return readIPSWImageUUID(ctx, toolPath, cache, image, input)
		}, oldCache, newCache)
	}

	changed, err := diffDyldImageUUIDs(ctx, toolPath, oldCache, newCache, input)
	if err != nil {
		// Fast diff failed (unrecognized cache format, ipsw outage, etc.). Fall back
		// to the slow per-image probe rather than dropping the pre-gate entirely.
		return imagesWithDivergentUUIDDetailed(images, func(cache, image string) string {
			return readIPSWImageUUID(ctx, toolPath, cache, image, input)
		}, oldCache, newCache)
	}

	kept := make([]string, 0, len(images))
	resolvedAny := false
	for _, image := range images {
		inNew := newMap[image]
		if changed[image] {
			// The fast diff command loads both caches; a changed image exists on both
			// sides and is the canonical keep case.
			resolvedAny = true
			if key := normalizeImageKey(image); key != "" {
				resolvedBoth[key] = true
			}
			kept = append(kept, image)
			continue
		}
		if !inNew {
			// Not in the new cache and not reported changed/added/removed: fail open.
			kept = append(kept, image)
			continue
		}
		// Image is in the new cache and was not reported as changed/added/removed by
		// the diff. It must be unchanged across the two caches (equal LC_UUID), so it
		// exists on both sides and can be dropped.
		resolvedAny = true
		if key := normalizeImageKey(image); key != "" {
			resolvedBoth[key] = true
		}
	}
	if !resolvedAny {
		return nil, resolvedBoth
	}
	return kept, resolvedBoth
}

// imagesWithDivergentUUID is the pure decision core of the LC_UUID pre-gate,
// factored out from the ipsw exec so it is unit-testable. uuidOf(cache, image)
// returns the image's LC_UUID or "" if unknown. It returns only the images whose
// old/new UUID differ, fails OPEN on any unknown UUID (keeps the image), and
// returns nil when NO UUID pair could be resolved so the caller leaves the image
// list untouched and preserves prior behavior.
func imagesWithDivergentUUID(images []string, uuidOf func(cache, image string) string, oldCache, newCache string) []string {
	kept, _ := imagesWithDivergentUUIDDetailed(images, uuidOf, oldCache, newCache)
	return kept
}

// imagesWithDivergentUUIDDetailed is imagesWithDivergentUUID plus the
// both-sides-resolved set, keyed by normalized image path.
func imagesWithDivergentUUIDDetailed(images []string, uuidOf func(cache, image string) string, oldCache, newCache string) ([]string, map[string]bool) {
	resolvedBoth := make(map[string]bool)
	if len(images) == 0 || uuidOf == nil {
		return nil, resolvedBoth
	}
	kept := make([]string, 0, len(images))
	resolvedAny := false
	for _, image := range images {
		oldUUID := uuidOf(oldCache, image)
		newUUID := uuidOf(newCache, image)
		if oldUUID == "" || newUUID == "" {
			kept = append(kept, image) // fail open: cannot verify => keep
			continue
		}
		resolvedAny = true
		if key := normalizeImageKey(image); key != "" {
			resolvedBoth[key] = true
		}
		if !strings.EqualFold(oldUUID, newUUID) {
			kept = append(kept, image)
		}
		// equal UUID => byte-identical => drop.
	}
	if !resolvedAny {
		return nil, resolvedBoth // no decision made; caller keeps original list
	}
	return kept, resolvedBoth
}

// dyldDiffResult is the parsed output of `ipsw dyld info --dylibs --diff --json`.
type dyldDiffResult struct {
	Added   []dyldDiffEntry `json:"added"`
	Removed []dyldDiffEntry `json:"removed"`
	Changed []dyldDiffEntry `json:"changed"`
}

type dyldDiffEntry struct {
	Name       string `json:"name"`
	OldVersion string `json:"old_version"`
	NewVersion string `json:"new_version"`
}

// readDyldCacheMap parses the .map file produced alongside a dyld_shared_cache
// and returns the set of image paths it contains. The .map file is written by
// the extraction step; reading it is O(size-of-map) and avoids thousands of
// `ipsw dyld macho` subprocess calls.
func readDyldCacheMap(cachePath string) (map[string]bool, error) {
	mapPath := cachePath + ".map"
	data, err := os.ReadFile(mapPath)
	if err != nil {
		return nil, err
	}
	images := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "mapping ") {
			continue
		}
		if strings.HasPrefix(line, "/") {
			images[line] = true
		}
	}
	return images, nil
}

// diffDyldImageUUIDs returns the set of images whose LC_UUID or source-version
// differs between oldCache and newCache, using a single `ipsw dyld info --dylibs
// --diff --json` invocation. This is the fast path: it replaces the previous
// per-image `ipsw dyld macho` loop that serialized thousands of subprocess calls.
func diffDyldImageUUIDs(ctx context.Context, toolPath, oldCache, newCache string, input IPSWCrossVersionDiffInput) (map[string]bool, error) {
	timeout := input.CommandTimeout
	if timeout <= 0 || timeout > 5*time.Minute {
		timeout = 5 * time.Minute
	}
	output, err := runIPSWCommand(ctx, timeout, toolPath, "dyld", "info", "--dylibs", "--diff", "--json", oldCache, newCache)
	if err != nil {
		return nil, err
	}
	var result dyldDiffResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		return nil, fmt.Errorf("parse dyld diff json: %w", err)
	}
	changed := make(map[string]bool)
	for _, list := range [][]dyldDiffEntry{result.Added, result.Removed, result.Changed} {
		for _, e := range list {
			if e.Name != "" {
				changed[e.Name] = true
			}
		}
	}
	return changed, nil
}

// ipswImageUUIDRe matches the LC_UUID token ipsw prints in a Mach-O header dump,
// e.g. "LC_UUID  UUID: A08D6F00-102F-31A3-92D5-E65AC7B776DF".
var ipswImageUUIDRe = regexp.MustCompile(`(?i)\b([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})\b`)

// readIPSWImageUUID returns the LC_UUID of image within cachePath, or "" if it
// cannot be determined. It asks ipsw for the Mach-O header only (no heavy
// symbols/starts pass) and extracts the first UUID token.
func readIPSWImageUUID(ctx context.Context, toolPath, cachePath, image string, input IPSWCrossVersionDiffInput) string {
	timeout := input.CommandTimeout
	if timeout <= 0 || timeout > 5*time.Minute {
		timeout = 5 * time.Minute
	}
	for _, args := range [][]string{
		{"dyld", "macho", cachePath, image, "--json"},
		{"dyld", "macho", cachePath, image},
	} {
		output, err := runIPSWCommand(ctx, timeout, toolPath, args...)
		if err != nil {
			continue
		}
		if m := ipswImageUUIDRe.FindStringSubmatch(output); len(m) == 2 {
			return strings.ToUpper(m[1])
		}
	}
	// Fallback for component binaries not in the dyld_shared_cache (e.g. gamed,
	// PrintingPrivate, file-system bundles, and bounded .app bundles such as
	// System Settings). variant-refresh.sh extracts these into
	// <build>__MacOS/components/ beside the cache; the host build side is available
	// on the live filesystem.
	if p := standaloneMachOPathForImage(cachePath, image); p != "" {
		if u := readStandaloneMachOUUID(ctx, toolPath, p, input); u != "" {
			return u
		}
	}
	return ""
}

// ipswErrorImageMissing reports whether err indicates the requested image is
// simply absent from the dyld_shared_cache, as opposed to a tool/timeout/RAM
// failure that should abort the pair.
func ipswErrorImageMissing(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "image not in") || strings.Contains(s, "not found in cache") || strings.Contains(s, "not found")
}

func collectIPSWFingerprints(ctx context.Context, toolPath, cachePath string, input IPSWCrossVersionDiffInput) ([]IPSWFunctionFingerprint, error) {
	var out []IPSWFunctionFingerprint
	var failures []string
	allMissing := true
	images := expandDyldImageList(input.TargetImages)
	if len(images) == 0 {
		return nil, fmt.Errorf("no exact dyld image candidates after normalizing target images")
	}
	seen := make(map[string]bool)
	for i := 0; i < len(images) && i < 64; i++ {
		image := images[i]
		if seen[image] {
			continue
		}
		seen[image] = true
		fingerprints, err := collectIPSWImageFingerprints(ctx, toolPath, cachePath, image, input)
		if err != nil {
			failures = append(failures, err.Error())
			if !ipswErrorImageMissing(err) {
				allMissing = false
				// Umbrella frameworks have no text or symbols of their own. Follow
				// only their explicit re-export edges, never ordinary load dylibs.
				if header, headerErr := runIPSWCommand(ctx, input.CommandTimeout, toolPath, "dyld", "macho", cachePath, image); headerErr == nil {
					for _, child := range ipswReexportImages(header) {
						if !seen[child] && len(images) < 64 {
							images = append(images, child)
						}
					}
				}
			}
			continue
		}
		if len(fingerprints) > 0 {
			allMissing = false
		}
		out = append(out, fingerprints...)
	}
	if len(out) == 0 {
		if allMissing {
			// Every requested image is absent from this cache. Treat as an empty
			// diffable surface rather than a hard failure so the other side can
			// still contribute and the pair does not abort.
			return nil, nil
		}
		return nil, fmt.Errorf("no function fingerprints collected from %s: %s", cachePath, strings.Join(failures, "; "))
	}
	return filterFingerprintsBySymbol(dedupeFingerprints(out), input.TargetSymbols), nil
}

func ipswReexportImages(header string) []string {
	var images []string
	for _, line := range strings.Split(header, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[1] != "LC_REEXPORT_DYLIB" || !strings.HasPrefix(fields[2], "/") {
			continue
		}
		images = append(images, fields[2])
	}
	return images
}

// filterFingerprintsBySymbol narrows a fingerprint set to functions whose symbol
// matches one of the requested names, so the downstream disassembly refinement
// runs over the named candidate leaves only. Matching is case-insensitive and
// underscore-tolerant (the LC_SYMTAB symbol usually carries a leading '_' the
// advisory name omits) and also accepts substring containment so a demangled
// advisory name matches a mangled C++ symbol. An empty wanted set is a no-op so
// unscoped runs are unchanged. Header/pseudo fingerprints (empty symbol) are
// retained because the admission channel keys off them for image resolution.
func filterFingerprintsBySymbol(fns []IPSWFunctionFingerprint, wanted []string) []IPSWFunctionFingerprint {
	if len(wanted) == 0 {
		return fns
	}
	norm := func(s string) string {
		return strings.ToLower(strings.TrimLeft(strings.TrimSpace(s), "_"))
	}
	wants := make([]string, 0, len(wanted))
	for _, w := range wanted {
		if n := norm(w); n != "" {
			wants = append(wants, n)
		}
	}
	if len(wants) == 0 {
		return fns
	}
	out := make([]IPSWFunctionFingerprint, 0, len(fns))
	for _, fn := range fns {
		sym := strings.TrimSpace(fn.Symbol)
		if sym == "" {
			out = append(out, fn)
			continue
		}
		ns := norm(sym)
		for _, w := range wants {
			if ns == w || strings.Contains(ns, w) {
				out = append(out, fn)
				break
			}
		}
	}
	return out
}

// removeEmptyAddr2SymSidecar prevents ipsw from accepting a corrupt adjacent
// symbol cache. A zero-byte .a2s can make symaddr return a stale foreign-build
// address with exit status zero, so absence is safer than passing it downstream.
func removeEmptyAddr2SymSidecar(cachePath string) error {
	sidecar := cachePath + ".a2s"
	info, err := os.Stat(sidecar)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Size() != 0 {
		return nil
	}
	// A concurrent worker (or another process) may have removed it already.
	if rmErr := os.Remove(sidecar); rmErr != nil && !os.IsNotExist(rmErr) {
		return rmErr
	}
	return nil
}

func collectIPSWImageFingerprints(ctx context.Context, toolPath, cachePath, image string, input IPSWCrossVersionDiffInput) ([]IPSWFunctionFingerprint, error) {
	attempts := [][]string{
		{"dyld", "macho", cachePath, image, "--symbols", "--starts", "--json"},
		{"dyld", "macho", cachePath, image, "--symbols", "--json"},
		{"dyld", "macho", cachePath, image, "--symbols"},
	}
	var failures []string
	var symbolsOutput string
	for _, args := range attempts {
		output, err := runIPSWCommand(ctx, input.CommandTimeout, toolPath, args...)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", image, err))
			continue
		}
		if hasIPSWArg(args, "--symbols") && !hasIPSWArg(args, "--json") {
			symbolsOutput = output
		}
		parseOutput := output
		if hasIPSWArg(args, "--symbols") && !hasIPSWArg(args, "--starts") && strings.Contains(output, "(__TEXT,__text)") {
			startsOutput, startsErr := runIPSWCommand(ctx, input.CommandTimeout, toolPath, "dyld", "macho", cachePath, image, "--starts")
			if startsErr != nil {
				failures = append(failures, fmt.Sprintf("%s: starts fallback for ipsw %s failed: %v", image, strings.Join(args, " "), startsErr))
			}
			if strings.TrimSpace(startsOutput) != "" {
				parseOutput = startsOutput + "\n" + output
			}
		}
		fingerprints := parseIPSWFunctionFingerprints(image, parseOutput)
		if len(fingerprints) > 0 {
			// Decide from the returned data, not the requested flags. Current ipsw
			// accepts --symbols --starts --json but can omit the starts section;
			// trusting the command line leaves every symbol at size zero and makes
			// equal-size body refinement impossible.
			if hasIPSWArg(args, "--symbols") && fingerprintsNeedStarts(fingerprints) {
				splitSymbols := output
				if hasIPSWArg(args, "--json") {
					// JSON function nodes cannot be concatenated with the plain
					// function-start list and parsed as text. Fetch the plain symbol
					// table for the join instead.
					splitSymbols = ""
				}
				joined, joinErr := collectIPSWImageFingerprintsFromSplitText(ctx, toolPath, cachePath, image, splitSymbols, input)
				if joinErr == nil && countSizedFingerprints(joined) > countSizedFingerprints(fingerprints) {
					return joined, nil
				}
			}
			if hasIPSWArg(args, "--symbols") && hasIPSWArg(args, "--json") {
				plainSymbols, symbolsErr := runIPSWCommand(ctx, input.CommandTimeout, toolPath, "dyld", "macho", cachePath, image, "--symbols")
				if symbolsErr != nil {
					failures = append(failures, fmt.Sprintf("%s: requested-image symbol provenance failed: %v", image, symbolsErr))
					continue
				}
				if !fingerprintAddressesMatchRequestedImageSymbols(fingerprints, parseIPSWFunctionFingerprints(image, plainSymbols)) {
					joined, joinErr := collectIPSWImageFingerprintsFromSplitText(ctx, toolPath, cachePath, image, plainSymbols, input)
					if joinErr == nil && len(joined) > 0 {
						return joined, nil
					}
					failures = append(failures, fmt.Sprintf("%s: stale JSON address could not be rebuilt from requested-image symbols: %v", image, joinErr))
					continue
				}
			}
			return fingerprints, nil
		}
		failures = append(failures, fmt.Sprintf("%s: ipsw %s produced no parseable function symbols", image, strings.Join(args, " ")))
	}
	if strings.TrimSpace(symbolsOutput) != "" {
		fingerprints, err := collectIPSWImageFingerprintsFromSplitText(ctx, toolPath, cachePath, image, symbolsOutput, input)
		if err == nil && len(fingerprints) > 0 {
			return fingerprints, nil
		}
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: split symbols/starts fallback failed: %v", image, err))
		}
	}
	if fingerprints, err := collectIPSWExtractedMachOFingerprints(ctx, toolPath, cachePath, image, input); err == nil && len(fingerprints) > 0 {
		return fingerprints, nil
	} else if err != nil {
		failures = append(failures, fmt.Sprintf("%s: extracted Mach-O fallback failed: %v", image, err))
	}
	if p := standaloneMachOPathForImage(cachePath, image); p != "" {
		fingerprints, err := collectStandaloneMachOFingerprints(ctx, p, image)
		if err == nil && len(fingerprints) > 0 {
			return fingerprints, nil
		}
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: standalone Mach-O fallback failed: %v", image, err))
		}
	}
	return nil, fmt.Errorf("%s", strings.Join(failures, "; "))
}

func hasIPSWArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func collectIPSWImageFingerprintsFromSplitText(ctx context.Context, toolPath, cachePath, image, symbolsOutput string, input IPSWCrossVersionDiffInput) ([]IPSWFunctionFingerprint, error) {
	if strings.TrimSpace(symbolsOutput) == "" {
		output, err := runIPSWCommand(ctx, input.CommandTimeout, toolPath, "dyld", "macho", cachePath, image, "--symbols")
		if err != nil {
			return nil, err
		}
		symbolsOutput = output
	}
	startsOutput, startsErr := runIPSWCommand(ctx, input.CommandTimeout, toolPath, "dyld", "macho", cachePath, image, "--starts")
	if startsErr == nil && strings.TrimSpace(startsOutput) != "" {
		fingerprints := parseIPSWFunctionFingerprints(image, startsOutput+"\n"+symbolsOutput)
		if len(fingerprints) > 0 {
			return fingerprints, nil
		}
	}
	fingerprints := parseIPSWFunctionFingerprints(image, symbolsOutput)
	if len(fingerprints) > 0 {
		return fingerprints, nil
	}
	if startsErr != nil {
		return nil, startsErr
	}
	return nil, fmt.Errorf("split symbols/starts output produced no parseable function symbols")
}

func fingerprintsNeedStarts(fingerprints []IPSWFunctionFingerprint) bool {
	for _, fn := range fingerprints {
		if fn.Address != "" && fn.Size == 0 {
			return true
		}
	}
	return false
}

func countSizedFingerprints(fingerprints []IPSWFunctionFingerprint) int {
	count := 0
	for _, fn := range fingerprints {
		if fn.Size > 0 {
			count++
		}
	}
	return count
}

func fingerprintAddressesMatchRequestedImageSymbols(primary, requestedImage []IPSWFunctionFingerprint) bool {
	if len(primary) == 0 || len(requestedImage) == 0 {
		return false
	}
	verified := fingerprintMap(requestedImage)
	for _, fn := range primary {
		candidate, ok := verified[functionKey(fn)]
		if !ok {
			return false
		}
		_, primaryAddress, primaryOK := firstHexAddressToken(fn.Address)
		_, candidateAddress, candidateOK := firstHexAddressToken(candidate.Address)
		if !primaryOK || !candidateOK || primaryAddress != candidateAddress {
			return false
		}
	}
	return true
}

func collectIPSWExtractedMachOFingerprints(ctx context.Context, toolPath, cachePath, image string, input IPSWCrossVersionDiffInput) ([]IPSWFunctionFingerprint, error) {
	timeout := input.CommandTimeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	tmpDir, err := os.MkdirTemp("", "ipsw-macho-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	extractOutput, err := runIPSWCommand(ctx, timeout, toolPath, "dyld", "extract", cachePath, image, "--output", tmpDir)
	if err != nil {
		return nil, err
	}
	machoPath, err := findExtractedMachO(tmpDir, image)
	if err != nil {
		return nil, fmt.Errorf("find extracted Mach-O: %w; output=%s", err, tailString(extractOutput, 1200))
	}

	var chunks []string
	var failures []string
	if output, err := runBoundedLocalCommand(ctx, timeout, "nm", "-m", machoPath); err == nil {
		chunks = append(chunks, output)
	} else {
		failures = append(failures, err.Error())
	}
	if output, err := runBoundedLocalCommand(ctx, timeout, "otool", "-Iv", machoPath); err == nil {
		chunks = append(chunks, output)
	} else {
		failures = append(failures, err.Error())
	}
	fingerprints := parseIPSWFunctionFingerprints(image, strings.Join(chunks, "\n"))
	if len(fingerprints) > 0 {
		return fingerprints, nil
	}
	return nil, fmt.Errorf("extracted Mach-O nm/otool produced no fingerprints: %s", strings.Join(failures, "; "))
}

func findExtractedMachO(root, image string) (string, error) {
	leaf := filepath.Base(image)
	var matches []string
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry == nil || entry.IsDir() {
			return nil
		}
		if entry.Name() == leaf || strings.EqualFold(filepath.Base(path), leaf) {
			matches = append(matches, path)
		}
		return nil
	})
	sort.Strings(matches)
	if len(matches) == 0 {
		return "", fmt.Errorf("no extracted file named %s under %s", leaf, root)
	}
	return matches[0], nil
}

// componentTreeDirFromCachePath locates the sibling "components" directory that
// variant-refresh.sh extracts for standalone component binaries (e.g. printing,
// Game Center, file-system plugins, bounded .app bundles) which are NOT in the
// dyld_shared_cache.
// Cache paths from ipsw extraction look like .../<build>__<device>/dyld_shared_cache_*
// (modern ipsw labels the device, e.g. __Mac14,5; older layouts used __MacOS or
// nested the cache under raw/<build>__<device>/). The components tree is staged
// directly under the build-scoped root, so we walk up until we find it. If the
// cache root has no components, we fall back to a sibling <build>__MacOS/components
// tree staged by the shell wrapper for backward compatibility.
func componentTreeDirFromCachePath(cachePath string) string {
	abs, err := filepath.Abs(cachePath)
	if err != nil {
		return ""
	}
	dir := filepath.Dir(abs)
	var root string
	for dir != "/" && dir != "." {
		base := filepath.Base(dir)
		if strings.Contains(base, "__") {
			root = dir
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if root == "" {
		return ""
	}
	preferred := filepath.Join(root, "components")
	if _, err := os.Stat(preferred); err == nil {
		return preferred
	}
	// Backward compatibility: shell wrapper may have staged components under the
	// legacy __MacOS root while the cache lives in a device-specific root.
	build := strings.SplitN(filepath.Base(root), "__", 2)[0]
	if build == "" {
		return preferred
	}
	legacy := filepath.Join(filepath.Dir(root), build+"__MacOS", "components")
	if _, err := os.Stat(legacy); err == nil {
		return legacy
	}
	return preferred
}

// standaloneMachOPathForImage resolves a target image path to a standalone Mach-O
// file when the image is absent from the dyld_shared_cache.
//
// Provenance rule: a build-scoped staged side (.../<build>__MacOS/...) may ONLY
// source the component tree staged beside that exact cache. Falling back to the
// live filesystem there would fingerprint the HOST build's binary while the lead
// is labelled with the staged build, silently mislabelling every standalone
// component variant lead (e.g. old=25D2140 components/usr/sbin/cupsd vs
// new=live-host cupsd reported as 25E246). The live-filesystem fallback is valid
// only for the host-build side, whose input is the live Preboot cache and
// therefore has no build-scoped component tree.
func standaloneMachOPathForImage(cachePath, image string) string {
	return componentFilePathForImage(cachePath, image)
}

// componentFilePathForImage resolves any staged regular file by exact build
// identity. Mach-O and text-policy consumers apply their own type admission.
func componentFilePathForImage(cachePath, image string) string {
	image = filepath.Clean("/" + strings.TrimSpace(image))
	if compDir := componentTreeDirFromCachePath(cachePath); compDir != "" {
		p := filepath.Join(compDir, image)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
		return sameBuildComponentPathAcrossSides(compDir, image)
	}
	if st, err := os.Stat(image); err == nil && !st.IsDir() {
		return image
	}
	return ""
}

func isPolicyTextTarget(image string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(image)))
	return ext == ".sb" || ext == ".conf"
}

func collectPolicyTextDiffLeads(ctx context.Context, oldCache, newCache string, input IPSWCrossVersionDiffInput) []LeadRef {
	var leads []LeadRef
	for _, image := range input.TargetImages {
		if !isPolicyTextTarget(image) {
			continue
		}
		oldPath := componentFilePathForImage(oldCache, image)
		newPath := componentFilePathForImage(newCache, image)
		if oldPath == "" || newPath == "" {
			continue
		}
		oldBytes, oldErr := os.ReadFile(oldPath)
		newBytes, newErr := os.ReadFile(newPath)
		if oldErr != nil || newErr != nil || string(oldBytes) == string(newBytes) {
			continue
		}
		oldHash := sha256.Sum256(oldBytes)
		newHash := sha256.Sum256(newBytes)
		delta := boundedPolicyLineDelta(string(oldBytes), string(newBytes), 80)
		cleanImage := filepath.Clean("/" + strings.TrimPrefix(strings.TrimSpace(image), "/"))
		idHash := sha256.Sum256([]byte(strings.Join([]string{input.OldBuild, input.NewBuild, cleanImage, hex.EncodeToString(oldHash[:]), hex.EncodeToString(newHash[:])}, "\x00")))
		lead := LeadRef{
			ID: "policy-text-diff-" + hex.EncodeToString(idHash[:6]), Source: "ipsw-cross-version-diff",
			LeadType: "policy_text_diff", TargetBinary: cleanImage, TargetFunction: "sandbox-policy-rule-delta",
			OldVersion: firstNonEmpty(input.OldVersion, input.OldBuild), NewVersion: firstNonEmpty(input.NewVersion, input.NewBuild),
			Hypothesis: "Apple changed a shipped sandbox policy rule across the adjacent build pair; attribute the affected operation and consumer before runtime conversion.",
			Evidence:   delta, Confidence: 0.72, Rank: 0.72,
			Tags:     []string{"ipsw", "cross-version", "policy-text", "sandbox-profile"},
			Metadata: map[string]string{"platform": strings.ToLower(input.Platform), "old_file_sha256": hex.EncodeToString(oldHash[:]), "new_file_sha256": hex.EncodeToString(newHash[:]), "old_component_path": oldPath, "new_component_path": newPath, "evidence_source": "staged-policy-text", "target_function_source": "policy-line-delta"},
		}
		leads = append(leads, lead)
	}
	sortLeadRefs(leads)
	if input.MaxLeads > 0 && len(leads) > input.MaxLeads {
		leads = leads[:input.MaxLeads]
	}
	return leads
}

func boundedPolicyLineDelta(oldText, newText string, limit int) string {
	oldLines, newLines := strings.Split(oldText, "\n"), strings.Split(newText, "\n")
	oldSet, newSet := map[string]bool{}, map[string]bool{}
	for _, line := range oldLines {
		oldSet[line] = true
	}
	for _, line := range newLines {
		newSet[line] = true
	}
	parts := []string{"bounded policy line delta:"}
	for _, line := range oldLines {
		if line != "" && !newSet[line] {
			parts = append(parts, "-"+line)
		}
	}
	for _, line := range newLines {
		if line != "" && !oldSet[line] {
			parts = append(parts, "+"+line)
		}
	}
	if limit > 0 && len(parts) > limit+1 {
		parts = append(parts[:limit+1], "...truncated...")
	}
	return strings.Join(parts, "\n")
}

// sameBuildComponentPathAcrossSides resolves a component image from the SAME
// build staged under a different pair side. variant-refresh stages component
// trees at <work>/<side>/<build>__MacOS/components, but a build that is the
// "new" side of one pair is the "old" side of the next, so extraction lands on
// only one side and the other side keeps an empty (marker-only) tree. Keying the
// lookup on the exact <build>__MacOS directory name reuses bytes already on disk
// without touching provenance: only an identical build token matches, so a
// different build is never borrowed.
func sameBuildComponentPathAcrossSides(compDir, image string) string {
	buildDir := filepath.Dir(compDir)    // <work>/<side>/<build>__MacOS
	sideDir := filepath.Dir(buildDir)    // <work>/<side>
	workDir := filepath.Dir(sideDir)     // <work>
	buildName := filepath.Base(buildDir) // <build>__MacOS
	if buildName == "" || buildName == "." || workDir == "" || workDir == "." {
		return ""
	}
	entries, err := os.ReadDir(workDir)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() || filepath.Join(workDir, entry.Name()) == sideDir {
			continue
		}
		candidate := filepath.Join(workDir, entry.Name(), buildName, "components", image)
		if st, statErr := os.Stat(candidate); statErr == nil && !st.IsDir() {
			return candidate
		}
	}
	return ""
}

// readStandaloneMachOUUID returns the LC_UUID of a standalone Mach-O file using
// the same ipsw macho helper the dyld cache path uses.
func readStandaloneMachOUUID(ctx context.Context, toolPath, path string, input IPSWCrossVersionDiffInput) string {
	timeout := input.CommandTimeout
	if timeout <= 0 || timeout > 5*time.Minute {
		timeout = 5 * time.Minute
	}
	for _, args := range [][]string{
		{"macho", path, "--json"},
		{"macho", path},
	} {
		output, err := runIPSWCommand(ctx, timeout, toolPath, args...)
		if err != nil {
			continue
		}
		if m := ipswImageUUIDRe.FindStringSubmatch(output); len(m) == 2 {
			return strings.ToUpper(m[1])
		}
	}
	return ""
}

// collectStandaloneMachOFingerprints fingerprints a standalone Mach-O file (not
// inside a dyld_shared_cache) using the local nm/otool toolchain. This covers
// component binaries such as /usr/libexec/gamed, PrintingPrivate, and file-system
// bundles that variant-refresh.sh extracts from IPSWs into <build>__MacOS/components/.
func collectStandaloneMachOFingerprints(ctx context.Context, machoPath, image string) ([]IPSWFunctionFingerprint, error) {
	var chunks []string
	var failures []string
	if output, err := runBoundedLocalCommand(ctx, 0, "nm", "-m", machoPath); err == nil {
		chunks = append(chunks, output)
	} else {
		failures = append(failures, err.Error())
	}
	if output, err := runBoundedLocalCommand(ctx, 0, "otool", "-Iv", machoPath); err == nil {
		chunks = append(chunks, output)
	} else {
		failures = append(failures, err.Error())
	}
	fingerprints := parseIPSWFunctionFingerprints(image, strings.Join(chunks, "\n"))
	if len(fingerprints) > 0 {
		return fingerprints, nil
	}
	return nil, fmt.Errorf("standalone Mach-O nm/otool produced no fingerprints: %s", strings.Join(failures, "; "))
}

func runBoundedLocalCommand(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, name, args...)
	output, err := cmd.CombinedOutput()
	text := string(output)
	if cmdCtx.Err() != nil {
		return text, fmt.Errorf("%s timed out: %w", name, cmdCtx.Err())
	}
	if err != nil {
		return text, fmt.Errorf("%s %s failed: %w: %s", name, strings.Join(args, " "), err, tailString(text, 1200))
	}
	return text, nil
}

func parseIPSWFunctionFingerprints(image, output string) []IPSWFunctionFingerprint {
	var raw any
	dec := json.NewDecoder(strings.NewReader(output))
	dec.UseNumber()
	if err := dec.Decode(&raw); err == nil {
		var out []IPSWFunctionFingerprint
		walkFingerprintJSON(raw, image, &out)
		if len(out) > 0 {
			return dedupeFingerprints(out)
		}
	}
	if out := parseIPSWTextFunctionFingerprints(image, output); len(out) > 0 {
		return dedupeFingerprints(out)
	}
	var out []IPSWFunctionFingerprint
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		addr := ""
		for _, field := range fields {
			if parsedAddr, _, ok := firstHexAddressToken(field); ok {
				addr = parsedAddr
				break
			}
		}
		symbol := canonicalSymbol(fields[len(fields)-1])
		if addr != "" && validSymbol(symbol) {
			out = append(out, IPSWFunctionFingerprint{Image: image, Symbol: symbol, Address: addr, BytesSHA256: fallbackFingerprintHash(symbol, addr, 0)})
		}
	}
	return dedupeFingerprints(out)
}

func parseIPSWTextFunctionFingerprints(image, output string) []IPSWFunctionFingerprint {
	var starts []uint64
	type textSymbol struct {
		address string
		addr    uint64
		symbol  string
	}
	var symbols []textSymbol
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		fields := strings.Fields(trimmed)
		if len(fields) == 1 {
			if _, addr, ok := firstHexAddressToken(fields[0]); ok {
				starts = append(starts, addr)
			}
			continue
		}
		if !strings.Contains(line, "(__TEXT,__text)") {
			continue
		}
		address, addr, ok := firstHexAddressToken(line)
		if !ok {
			continue
		}
		symbol := textSymbolName(line)
		if validSymbol(symbol) {
			symbols = append(symbols, textSymbol{address: address, addr: addr, symbol: symbol})
		}
	}
	if len(symbols) == 0 && len(starts) == 0 {
		return nil
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	out := make([]IPSWFunctionFingerprint, 0, len(symbols)+len(starts))
	namedStarts := make(map[uint64]bool, len(symbols))
	for _, sym := range symbols {
		namedStarts[sym.addr] = true
		size := functionTextSize(sym.addr, starts)
		out = append(out, IPSWFunctionFingerprint{
			Image:             image,
			Symbol:            sym.symbol,
			Address:           sym.address,
			Size:              size,
			BytesSHA256:       fallbackFingerprintHash(sym.symbol, sym.address, size),
			FingerprintSource: "symbol-size",
		})
	}
	for _, start := range starts {
		if namedStarts[start] {
			continue
		}
		size := functionTextSize(start, starts)
		if size <= 0 {
			continue
		}
		address := fmt.Sprintf("0x%x", start)
		symbol := fmt.Sprintf("sub_%x", start)
		out = append(out, IPSWFunctionFingerprint{
			Image:             image,
			Symbol:            symbol,
			Address:           address,
			Size:              size,
			BytesSHA256:       fallbackFingerprintHash(symbol, address, size),
			FingerprintSource: "function-start-size",
		})
	}
	return dedupeFingerprints(out)
}

func parseIPSWStartAddresses(output string) []uint64 {
	seen := make(map[uint64]bool)
	var starts []uint64
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.Contains(trimmed, "(__TEXT,__text)") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) != 1 {
			continue
		}
		_, addr, ok := firstHexAddressToken(fields[0])
		if ok && !seen[addr] {
			seen[addr] = true
			starts = append(starts, addr)
		}
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	return starts
}

func firstHexAddressToken(line string) (string, uint64, bool) {
	for _, field := range strings.Fields(line) {
		token := strings.Trim(field, ",:;[]()")
		lower := strings.ToLower(token)
		hexText := ""
		switch {
		case strings.HasPrefix(lower, "0x"):
			hexText = lower[2:]
		case isBareHexAddressToken(lower):
			hexText = lower
		default:
			continue
		}
		parsed, err := strconv.ParseUint(hexText, 16, 64)
		if err != nil {
			continue
		}
		return fmt.Sprintf("0x%x", parsed), parsed, true
	}
	return "", 0, false
}

func isBareHexAddressToken(token string) bool {
	if len(token) < 6 {
		return false
	}
	hasDigit := false
	for _, r := range token {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'a' && r <= 'f':
		default:
			return false
		}
	}
	return hasDigit
}

func textSymbolName(line string) string {
	parts := strings.Split(line, "\t")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := canonicalSymbol(parts[i])
		if candidate != "" && !strings.Contains(candidate, "(__TEXT,__text)") {
			return candidate
		}
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return ""
	}
	return canonicalSymbol(fields[len(fields)-1])
}

func functionTextSize(addr uint64, starts []uint64) int {
	for _, start := range starts {
		if start > addr {
			delta := start - addr
			if delta <= uint64(^uint(0)>>1) {
				return int(delta)
			}
			return 0
		}
	}
	return 0
}

func walkFingerprintJSON(value any, image string, out *[]IPSWFunctionFingerprint) {
	switch node := value.(type) {
	case map[string]any:
		if fp, ok := fingerprintFromMap(image, node); ok {
			*out = append(*out, fp)
			return
		}
		for _, child := range node {
			walkFingerprintJSON(child, image, out)
		}
	case []any:
		for _, child := range node {
			walkFingerprintJSON(child, image, out)
		}
	}
}

func fingerprintFromMap(image string, node map[string]any) (IPSWFunctionFingerprint, bool) {
	symbol := canonicalSymbol(firstString(node, "symbol", "name", "function", "function_name", "demangled", "mangled"))
	if !validSymbol(symbol) {
		return IPSWFunctionFingerprint{}, false
	}
	address := firstString(node, "address", "addr", "start", "vaddr", "vmaddr", "offset")
	size := firstInt(node, "size", "length", "byte_size")
	hashValue := firstString(node, "sha256", "hash", "bytes_sha256", "digest")
	bytesValue := firstString(node, "bytes", "opcodes")
	if address == "" && size == 0 && hashValue == "" && bytesValue == "" {
		return IPSWFunctionFingerprint{}, false
	}
	if img := firstString(node, "image", "dylib", "install_name", "path"); looksLikeImage(img) {
		image = img
	}
	if hashValue == "" {
		if bytesValue != "" {
			hashValue = sha256String(bytesValue)
		} else {
			hashValue = fallbackFingerprintHash(symbol, address, size)
		}
	}
	source := "provided-hash"
	if bytesValue != "" {
		source = "body-bytes"
	} else if firstString(node, "sha256", "hash", "bytes_sha256", "digest") == "" {
		source = "symbol-size"
	}
	return IPSWFunctionFingerprint{Image: image, Symbol: symbol, Address: address, Size: size, BytesSHA256: hashValue, FingerprintSource: source}, true
}

func fallbackFingerprintHash(symbol, address string, size int) string {
	if size > 0 {
		return sha256String(symbol + "|size=" + strconv.Itoa(size))
	}
	return sha256String(symbol + "|size=unknown")
}

type fallbackFingerprintCandidate struct {
	key   string
	score int
}

// refineEqualSizeFallbackFingerprints closes the symbol|size blind spot without
// disassembling an entire cache. ipsw's symbol table often carries no function
// bytes, so equal-size patches otherwise compare equal and never reach the
// existing disassembly refinement. Re-hash a bounded, security-ranked set of
// common equal-size fallback functions from machine disassembly on both sides.
func refineEqualSizeFallbackFingerprints(oldFns, newFns []IPSWFunctionFingerprint, keywords []string, limit int, disassemble func(string, IPSWFunctionFingerprint) (string, error)) ([]IPSWFunctionFingerprint, []IPSWFunctionFingerprint) {
	if limit <= 0 {
		limit = defaultIPSWMaxLeads
	}
	oldOut := append([]IPSWFunctionFingerprint(nil), oldFns...)
	newOut := append([]IPSWFunctionFingerprint(nil), newFns...)
	oldIndex := make(map[string]int, len(oldOut))
	for i, fn := range oldOut {
		oldIndex[functionKey(fn)] = i
	}
	candidates := make([]fallbackFingerprintCandidate, 0)
	for _, fn := range newOut {
		oldI, ok := oldIndex[functionKey(fn)]
		if !ok ||
			(fn.FingerprintSource != "symbol-size" && fn.FingerprintSource != "function-start-size") ||
			(oldOut[oldI].FingerprintSource != "symbol-size" && oldOut[oldI].FingerprintSource != "function-start-size") ||
			fn.Size <= 0 || fn.Size != oldOut[oldI].Size {
			continue
		}
		candidates = append(candidates, fallbackFingerprintCandidate{key: functionKey(fn), score: keywordHits(fn.Image+" "+fn.Symbol, keywords)})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].key < candidates[j].key
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	newIndex := make(map[string]int, len(newOut))
	for i, fn := range newOut {
		newIndex[functionKey(fn)] = i
	}
	for _, candidate := range candidates {
		oldI, newI := oldIndex[candidate.key], newIndex[candidate.key]
		oldBody, oldErr := disassemble("old", oldOut[oldI])
		newBody, newErr := disassemble("new", newOut[newI])
		if oldErr != nil || newErr != nil || strings.TrimSpace(oldBody) == "" || strings.TrimSpace(newBody) == "" {
			continue
		}
		oldOut[oldI].BytesSHA256 = sha256String(normalizeDisassemblyForFingerprint(oldBody))
		newOut[newI].BytesSHA256 = sha256String(normalizeDisassemblyForFingerprint(newBody))
		oldOut[oldI].FingerprintSource = "machine-disassembly"
		newOut[newI].FingerprintSource = "machine-disassembly"
	}
	return oldOut, newOut
}

var disassemblyAddressRe = regexp.MustCompile(`(?i)0x[0-9a-f]+`)

var disassemblySynthesizedTargetRe = regexp.MustCompile(`(?i)\b(?:loc|sub|func)_[0-9a-f]+\b`)

var disassemblyOpcodeByteRe = regexp.MustCompile(`^[0-9a-fA-F]{2}$`)

var disassemblyRegRe = regexp.MustCompile(`(?i)\b[xw](?:[0-9]|[12][0-9]|30)\b`)

var disassemblyTrailingImmRe = regexp.MustCompile(`(?i)#-?0x[0-9a-f]+(\]!?)?$`)

// maskAdrpPageOffset replaces the page-offset immediate on an instruction that
// consumes a register written by an earlier adrp in the same body. Those
// :lo12: immediates move with the referenced global exactly like the adrp page
// operand, so relocation alone otherwise yields a phantom hash delta. tracked
// maps adrp-written 64-bit register names (x8) to true and is updated in place.
func maskAdrpPageOffset(line, mnemonic string, tracked map[string]bool) string {
	rest := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(line), mnemonic))
	regs := disassemblyRegRe.FindAllString(rest, -1)
	norm := func(r string) string { return "x" + strings.ToLower(r)[1:] }
	if len(regs) == 0 {
		return line
	}
	if mnemonic == "adrp" {
		tracked[norm(regs[0])] = true
		return line
	}
	isMem := strings.HasPrefix(mnemonic, "ldr") || strings.HasPrefix(mnemonic, "str") ||
		strings.HasPrefix(mnemonic, "ldp") || strings.HasPrefix(mnemonic, "stp") ||
		strings.HasPrefix(mnemonic, "ldur") || strings.HasPrefix(mnemonic, "stur")
	isAdd := mnemonic == "add"
	storeOnly := strings.HasPrefix(mnemonic, "str") || strings.HasPrefix(mnemonic, "stp") || strings.HasPrefix(mnemonic, "stur")
	if !isMem && !isAdd {
		// Any other instruction overwrites its first register operand.
		if mnemonic != "cmp" && mnemonic != "cmn" && mnemonic != "tst" && !strings.HasPrefix(mnemonic, "b") && !strings.HasPrefix(mnemonic, "cb") && !strings.HasPrefix(mnemonic, "tb") && mnemonic != "ret" {
			delete(tracked, norm(regs[0]))
		}
		return line
	}
	var base string
	if isAdd {
		if len(regs) < 2 {
			return line
		}
		base = norm(regs[1])
	} else {
		open := strings.Index(rest, "[")
		if open < 0 {
			return line
		}
		inner := disassemblyRegRe.FindString(rest[open:])
		if inner == "" {
			return line
		}
		base = norm(inner)
	}
	out := line
	if tracked[base] && disassemblyTrailingImmRe.MatchString(strings.TrimSpace(line)) {
		out = disassemblyTrailingImmRe.ReplaceAllStringFunc(strings.TrimSpace(line), func(m string) string {
			if strings.HasSuffix(m, "]!") {
				return "<pc-relative-lo12>]!"
			}
			if strings.HasSuffix(m, "]") {
				return "<pc-relative-lo12>]"
			}
			return "<pc-relative-lo12>"
		})
	}
	if isAdd || !storeOnly {
		delete(tracked, norm(regs[0]))
	}
	return out
}

// bodyAliasLabel returns the symbol of a bare label line (single token ending
// in ':', no mnemonic), e.g. ipsw's inserted "_objc_msgSend$sel:arg:" alias
// lines; "" otherwise.
func bodyAliasLabel(raw string) string {
	if semi := strings.Index(raw, ";"); semi >= 0 {
		raw = raw[:semi]
	}
	f := strings.Fields(raw)
	if len(f) != 1 || strings.HasPrefix(strings.ToLower(f[0]), "0x") {
		return ""
	}
	// ipsw prints the inserted selector alias both with and without a colon.
	if !strings.HasSuffix(f[0], ":") && !strings.HasPrefix(f[0], "_objc_msgSend$") {
		return ""
	}
	return strings.TrimSuffix(f[0], ":")
}

func normalizeDisassemblyForFingerprint(disassembly string) string {
	lines := make([]string, 0)
	adrpRegs := map[string]bool{}
	rawLines := strings.Split(disassembly, "\n")
	bodyLabels := map[string]bool{}
	for i, raw := range rawLines {
		if l := bodyAliasLabel(raw); i > 0 && strings.HasPrefix(l, "_objc_msgSend$") {
			bodyLabels[l] = true
		}
	}
	for i, line := range rawLines {
		if l := bodyAliasLabel(line); i > 0 && bodyLabels[l] {
			continue
		}
		line = strings.TrimSpace(line)
		if colon := strings.Index(line, ":"); colon >= 0 && strings.HasPrefix(strings.ToLower(line), "0x") {
			line = strings.TrimSpace(line[colon+1:])
		}
		// ipsw annotations: "; loc_1b38a172c" label lines and trailing
		// "; ⤵ 0x8" branch comments carry absolute addresses, not semantics.
		if semi := strings.Index(line, ";"); semi >= 0 {
			line = strings.TrimSpace(line[:semi])
		}
		fields := strings.Fields(line)
		// ipsw dsc disass prints the opcode bytes before the mnemonic
		// ("0x1b38a16e4:  7f 23 03 d5   pacibsp"). Those bytes encode the
		// PC-relative immediates this normalizer exists to mask, so a relocated
		// body would never hash equal. Drop up to four leading byte columns.
		var opBytes []string
		for dropped := 0; dropped < 4 && len(fields) > 1 && disassemblyOpcodeByteRe.MatchString(fields[0]); dropped++ {
			opBytes = append(opBytes, fields[0])
			fields = fields[1:]
		}
		// ipsw can rewrite the whole operand list of tbz/tbnz to a lone
		// "_objc_msgSend$sel" alias; recover the register from the opcode bytes.
		if len(fields) == 2 && len(opBytes) == 4 && strings.HasPrefix(fields[1], "_objc_msgSend$") {
			if m := strings.ToLower(fields[0]); m == "tbz" || m == "tbnz" {
				if w, err := strconv.ParseUint(opBytes[3]+opBytes[2]+opBytes[1]+opBytes[0], 16, 32); err == nil && (w>>25)&0x3f == 0x1b {
					fields = []string{m, "x" + strconv.Itoa(int(w&0x1f)) + ",", "#0x0,", "0x0"}
				}
			}
		}
		line = strings.Join(fields, " ")
		if len(fields) == 0 {
			continue
		}
		mnemonic := strings.ToLower(fields[0])
		if mnemonic == "adr" || mnemonic == "adrp" || mnemonic == "bl" || mnemonic == "b" || strings.HasPrefix(mnemonic, "b.") || strings.HasPrefix(mnemonic, "cb") || strings.HasPrefix(mnemonic, "tb") {
			line = disassemblyAddressRe.ReplaceAllString(line, "<pc-relative>")
			// Address-synthesized targets (loc_/sub_/func_<hex>) move with the
			// image; ipsw also prints the same target as 0x... on one build and
			// sub_... on the next. Named callees stay unmasked.
			line = disassemblySynthesizedTargetRe.ReplaceAllString(line, "<pc-relative>")
			// Intra-function branch re-symbolicated to an alias label that
			// ipsw also printed inside this same body.
			if mnemonic != "bl" && len(fields) > 1 && bodyLabels[strings.TrimSuffix(fields[len(fields)-1], ":")] {
				fields[len(fields)-1] = "<pc-relative>"
				line = strings.Join(fields, " ")
			}
		}
		line = maskAdrpPageOffset(line, mnemonic, adrpRegs)
		lines = append(lines, strings.Join(strings.Fields(line), " "))
	}
	return strings.Join(lines, "\n")
}

func fingerprintMap(functions []IPSWFunctionFingerprint) map[string]IPSWFunctionFingerprint {
	mapped := make(map[string]IPSWFunctionFingerprint, len(functions))
	for _, fn := range functions {
		if fn.Image != "" && validSymbol(fn.Symbol) {
			mapped[functionKey(fn)] = fn
		}
	}
	return mapped
}

func itaniumQualifiedName(symbol string) string {
	symbol = canonicalSymbol(symbol)
	if !strings.HasPrefix(symbol, "__ZN") {
		return ""
	}
	i := len("__ZN")
	for i < len(symbol) && strings.ContainsRune("KVr", rune(symbol[i])) {
		i++
	}
	components := 0
	for i < len(symbol) {
		if symbol[i] == 'E' {
			if components < 2 {
				return ""
			}
			return symbol[:i+1]
		}
		start := i
		for i < len(symbol) && symbol[i] >= '0' && symbol[i] <= '9' {
			i++
		}
		if start == i {
			return ""
		}
		length, err := strconv.Atoi(symbol[start:i])
		if err != nil || length <= 0 || i+length > len(symbol) {
			return ""
		}
		i += length
		components++
	}
	return ""
}

func signatureBucketKey(fn IPSWFunctionFingerprint) string {
	qualified := itaniumQualifiedName(fn.Symbol)
	if qualified == "" || strings.TrimSpace(fn.Image) == "" {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(fn.Image)) + "::" + strings.ToLower(qualified)
}

func buildSignatureChangedFunctionLeads(oldFns, newFns []IPSWFunctionFingerprint, input IPSWCrossVersionDiffInput) ([]LeadRef, map[string]bool) {
	oldBuckets := make(map[string][]IPSWFunctionFingerprint)
	newBuckets := make(map[string][]IPSWFunctionFingerprint)
	for _, fn := range oldFns {
		if key := signatureBucketKey(fn); key != "" {
			oldBuckets[key] = append(oldBuckets[key], fn)
		}
	}
	for _, fn := range newFns {
		if key := signatureBucketKey(fn); key != "" {
			newBuckets[key] = append(newBuckets[key], fn)
		}
	}
	var leads []LeadRef
	changedOldSymbols := make(map[string]bool)
	for bucket, oldBucket := range oldBuckets {
		if input.MaxLeads > 0 && len(leads) >= input.MaxLeads {
			break
		}
		newBucket := newBuckets[bucket]
		if len(newBucket) == 0 {
			continue
		}
		overlap := false
		newSymbols := make(map[string]bool, len(newBucket))
		for _, fn := range newBucket {
			newSymbols[canonicalSymbol(fn.Symbol)] = true
		}
		for _, fn := range oldBucket {
			if newSymbols[canonicalSymbol(fn.Symbol)] {
				overlap = true
				break
			}
		}
		if overlap {
			continue
		}
		for _, oldFn := range oldBucket {
			for _, newFn := range newBucket {
				if input.MaxLeads > 0 && len(leads) >= input.MaxLeads {
					break
				}
				rank, tags := rankIPSWChange(oldFn, newFn, input.SecurityKeywords)
				// A disjoint Itanium signature bucket proves an ABI/API feature
				// replacement, not a patched function body. Keep it as an audit seed,
				// but cap the producer score so security-keyword names cannot promote
				// ordinary upstream signature churn over concrete guard/body deltas.
				if rank > 0.25 {
					rank = 0.25
				}
				oldLabel := versionLabel(input.OldVersion, input.OldBuild, "N-1")
				newLabel := versionLabel(input.NewVersion, input.NewBuild, "N")
				id := stableLeadID(platformDisplayName(input), "signature-changed", newFn.Image, oldFn.Symbol, newFn.Symbol, oldLabel, newLabel)
				leads = append(leads, LeadRef{
					ID: id, Source: "ipsw-cross-version-diff", LeadType: "signature_changed_function",
					TargetBinary: newFn.Image, TargetFunction: newFn.Symbol, ChangedFunction: newFn.Symbol,
					OldVersion: oldLabel, NewVersion: newLabel,
					Hypothesis: fmt.Sprintf("Apple changed the parameter signature of %s in %s between %s and %s; inspect the newly supplied context/authority inputs and the old leaf for a missing validation or permission check.", itaniumQualifiedName(newFn.Symbol), newFn.Image, oldLabel, newLabel),
					Evidence:   fmt.Sprintf("disjoint Itanium signature bucket: old=%s size=%d -> new=%s size=%d", oldFn.Symbol, oldFn.Size, newFn.Symbol, newFn.Size),
					Confidence: clampFloat(0.25+rank*0.4, 0, 0.40), Rank: rank,
					Tags: dedupeStrings(append([]string{"ipsw", "cross-version", "signature-change", "miss-retrospective"}, tags...)),
					Metadata: map[string]string{
						"pattern_kind":   "mangled-signature-churn",
						"qualified_name": itaniumQualifiedName(newFn.Symbol), "old_symbol": oldFn.Symbol, "new_symbol": newFn.Symbol,
						"old_address": oldFn.Address, "new_address": newFn.Address,
						"old_size": strconv.Itoa(oldFn.Size), "new_size": strconv.Itoa(newFn.Size),
						"old_hash": oldFn.BytesSHA256, "new_hash": newFn.BytesSHA256,
						"guard_refinement": "not-applicable", "guard_refinement_reason": "signature-change-is-independent-typed-signal",
					},
				})
				changedOldSymbols[functionKey(oldFn)] = true
			}
		}
	}
	sortLeadRefs(leads)
	return leads, changedOldSymbols
}

func fingerprintChanged(oldFn, newFn IPSWFunctionFingerprint) bool {
	// An unknown-size JSON symbol can point at a neighboring instruction. Its
	// hash is not body proof; this previously minted changed-leaf rows from a
	// 16-byte thunk versus a zero-size, misattributed address. Require either
	// bounded sizes on both sides or disassembly of both symbol bodies.
	if oldFn.Size == 0 || newFn.Size == 0 {
		return oldFn.FingerprintSource == "machine-disassembly" && newFn.FingerprintSource == "machine-disassembly" &&
			oldFn.BytesSHA256 != "" && newFn.BytesSHA256 != "" && oldFn.BytesSHA256 != newFn.BytesSHA256
	}
	return oldFn.BytesSHA256 != "" && newFn.BytesSHA256 != "" && oldFn.BytesSHA256 != newFn.BytesSHA256 || oldFn.Size != newFn.Size
}

func rankIPSWChange(oldFn, newFn IPSWFunctionFingerprint, keywords []string) (float64, []string) {
	score := 0.40
	tags := []string{"ipsw", "cross-version", "patched-function"}
	if keywordHits(newFn.Image, keywords) > 0 {
		score += 0.20
		tags = append(tags, "security-relevant-image")
	}
	hits := matchedKeywords(newFn.Image+" "+newFn.Symbol, keywords)
	if len(hits) > 0 {
		score += minFloat(0.25, float64(len(hits))*0.06)
		tags = append(tags, hits...)
	}
	if oldFn.Size != 0 && newFn.Size != 0 {
		score += minFloat(0.15, float64(absInt(newFn.Size-oldFn.Size))/512.0)
	}
	if oldFn.BytesSHA256 != "" && newFn.BytesSHA256 != "" && oldFn.BytesSHA256 != newFn.BytesSHA256 {
		score += 0.10
	}
	return clampFloat(score, 0, 1), dedupeStrings(tags)
}

type newSurfaceBinaryCandidate struct {
	Image          string
	Functions      []IPSWFunctionFingerprint
	FileKind       string
	FileSHA256     string
	FileSize       int64
	EvidenceSource string
}

type modifiedSurfaceBinaryCandidate struct {
	Image                string
	TargetFunction       string
	TargetFunctionSource string
	Symbols              []string
	FileKind             string
	OldFileSHA256        string
	NewFileSHA256        string
	OldFileSize          int64
	NewFileSize          int64
	OldPath              string
	NewPath              string
	EvidenceSource       string
	FunctionSpans        *functionSpanComparison
	ChangedFunctions     []string
	FunctionSpanError    string
	CStringAdded         []string
	CStringRemoved       []string
	CStringAddedCount    int
	CStringRemovedCount  int
	CStringError         string
}

func buildNewSurfaceBinaryLeads(oldFns, newFns []IPSWFunctionFingerprint, input IPSWCrossVersionDiffInput) []LeadRef {
	oldImages := fingerprintImageSet(oldFns)
	newByImage := fingerprintsByImage(newFns)
	targets := normalizedImageSet(expandDyldImageList(input.TargetImages))
	candidates := make([]newSurfaceBinaryCandidate, 0)
	for key, fns := range newByImage {
		if oldImages[key] {
			continue
		}
		image := firstFingerprintImage(fns)
		if image == "" || len(targets) > 0 && !targets[normalizeImageKey(image)] {
			continue
		}
		_, watched := SurfaceBinaryWatchlistMatch(image)
		if !newSurfaceBinaryEligible(image, watched) {
			continue
		}
		candidates = append(candidates, newSurfaceBinaryCandidate{
			Image:          image,
			Functions:      fns,
			FileKind:       inferredSurfaceFileKind(image),
			EvidenceSource: "fingerprint-set",
		})
	}
	leads := make([]LeadRef, 0, len(candidates))
	for _, candidate := range candidates {
		leads = append(leads, newSurfaceBinaryLead(candidate, input))
	}
	sortLeadRefs(leads)
	return leads
}

func collectModifiedSurfaceBinaryInventoryLeads(ctx context.Context, oldCache, newCache string, oldFns, newFns []IPSWFunctionFingerprint, input IPSWCrossVersionDiffInput) []LeadRef {
	images := expandDyldImageList(input.TargetImages)
	if len(images) == 0 {
		return nil
	}
	oldByImage := fingerprintsByImage(oldFns)
	newByImage := fingerprintsByImage(newFns)
	seen := make(map[string]bool)
	candidates := make([]modifiedSurfaceBinaryCandidate, 0)
	for _, image := range images {
		key := normalizeImageKey(image)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		oldPath := standaloneMachOPathForImage(oldCache, image)
		newPath := standaloneMachOPathForImage(newCache, image)
		if oldPath == "" || newPath == "" {
			continue
		}
		oldKind := surfaceExecutableKind(oldPath)
		newKind := surfaceExecutableKind(newPath)
		if oldKind == "" || newKind == "" {
			continue
		}
		oldSHA, err := sha256File(ctx, oldPath)
		if err != nil {
			continue
		}
		newSHA, err := sha256File(ctx, newPath)
		if err != nil {
			continue
		}
		if strings.EqualFold(oldSHA, newSHA) {
			continue
		}
		oldInfo, oldStatErr := os.Stat(oldPath)
		newInfo, newStatErr := os.Stat(newPath)
		if oldStatErr != nil || newStatErr != nil {
			continue
		}
		symbols := nonHeaderFingerprintSymbols(newByImage[key], 8)
		if len(symbols) == 0 {
			symbols = nonHeaderFingerprintSymbols(oldByImage[key], 8)
		}
		targetFunction := "standalone_binary_file_hash_diff"
		targetFunctionSource := "file-hash-marker"
		if len(symbols) > 0 {
			targetFunction = symbols[0]
			targetFunctionSource = "symbol-sample"
		}
		// Shipping standalone components are stripped, so symbol-keyed
		// fingerprints yield nothing and the lead would degrade to a whole-file
		// hash marker that can never satisfy the "changed leaf (binary:function)"
		// required artifact. LC_FUNCTION_STARTS survives stripping: compare the
		// pair at function granularity and either name the changed leaves or
		// prove the pair is recompile-dominated.
		comparison, changedNames, spanErr := compareStandaloneFunctionStarts(oldPath, newPath)
		// A changed file hash with identical function bodies has no changed code
		// leaf to attribute. Keep it out of the hunt queue at the producer.
		if comparison != nil && comparison.ChangedCount == 0 {
			continue
		}
		var cstringAdded, cstringRemoved []string
		cstringAddedCount, cstringRemovedCount := 0, 0
		cstringErr := ""
		if comparison != nil && comparison.RecompileDominated {
			cstringAdded, cstringRemoved, cstringAddedCount, cstringRemovedCount, err = compareStandaloneCStrings(oldPath, newPath, maxReportedStandaloneCStringDelta)
			if err != nil {
				cstringErr = err.Error()
			}
		}
		if comparison != nil && comparison.LeafIsolable && len(changedNames) > 0 {
			targetFunction = changedNames[0]
			targetFunctionSource = "function-starts-body-hash"
		}
		candidates = append(candidates, modifiedSurfaceBinaryCandidate{
			Image:                filepath.Clean("/" + strings.TrimPrefix(strings.TrimSpace(image), "/")),
			TargetFunction:       targetFunction,
			TargetFunctionSource: targetFunctionSource,
			Symbols:              symbols,
			FunctionSpans:        comparison,
			ChangedFunctions:     changedNames,
			FunctionSpanError:    spanErr,
			CStringAdded:         cstringAdded,
			CStringRemoved:       cstringRemoved,
			CStringAddedCount:    cstringAddedCount,
			CStringRemovedCount:  cstringRemovedCount,
			CStringError:         cstringErr,
			FileKind:             firstNonEmpty(newKind, oldKind, "mach-o"),
			OldFileSHA256:        oldSHA,
			NewFileSHA256:        newSHA,
			OldFileSize:          oldInfo.Size(),
			NewFileSize:          newInfo.Size(),
			OldPath:              oldPath,
			NewPath:              newPath,
			EvidenceSource:       "standalone-component-tree",
		})
	}
	if len(candidates) == 0 {
		return nil
	}
	leads := make([]LeadRef, 0, len(candidates))
	for _, candidate := range candidates {
		leads = append(leads, modifiedSurfaceBinaryLead(candidate, input))
	}
	sortLeadRefs(leads)
	const maxModifiedSurfaceBinaryLeads = 20
	if len(leads) > maxModifiedSurfaceBinaryLeads {
		leads = leads[:maxModifiedSurfaceBinaryLeads]
	}
	return leads
}

func modifiedSurfaceBinaryLeadsWithoutExistingFunctionLead(modified, existing []LeadRef) []LeadRef {
	if len(modified) == 0 || len(existing) == 0 {
		return modified
	}
	covered := make(map[string]bool)
	for _, lead := range existing {
		if lead.LeadType != "patched_function" && lead.LeadType != "unpatched_sibling" && lead.LeadType != removedFunctionLeadType && lead.LeadType != "signature_changed_function" {
			continue
		}
		if key := normalizeImageKey(lead.TargetBinary); key != "" {
			covered[key] = true
		}
	}
	out := modified[:0]
	for _, lead := range modified {
		if !covered[normalizeImageKey(lead.TargetBinary)] {
			out = append(out, lead)
		}
	}
	return out
}

func collectNewSurfaceBinaryInventoryLeads(ctx context.Context, oldCache, newCache string, input IPSWCrossVersionDiffInput) []LeadRef {
	oldRoot := componentTreeDirFromCachePath(oldCache)
	newRoot := componentTreeDirFromCachePath(newCache)
	if oldRoot == "" || newRoot == "" {
		return nil
	}
	if st, err := os.Stat(oldRoot); err != nil || !st.IsDir() {
		return nil
	}
	if st, err := os.Stat(newRoot); err != nil || !st.IsDir() {
		return nil
	}
	watchedPaths := surfaceBinaryWatchlistPathSet()
	oldInv := surfaceComponentFiles(ctx, oldRoot, watchedPaths)
	newInv := surfaceComponentFiles(ctx, newRoot, watchedPaths)
	oldFiles := oldInv.Files
	newFiles := newInv.Files
	if len(newFiles) == 0 {
		return nil
	}
	// "Absent from the old build" is only evidence when the old-side walk actually entered the
	// candidate's path scope. A partial component extraction that never walked the scope produces
	// an uninformative miss, not a new surface, so an old side with no eligible files at all can
	// never support a new_surface_binary claim.
	if len(oldFiles) == 0 {
		return nil
	}
	// A truncated walk decides membership in filesystem order, which makes both the positives and
	// the negatives order-dependent. Refuse the lane rather than emit order-dependent leads.
	if oldInv.Truncated > 0 || newInv.Truncated > 0 {
		return nil
	}
	candidates := make([]newSurfaceBinaryCandidate, 0)
	for rel, file := range newFiles {
		if _, ok := oldFiles[rel]; ok {
			continue
		}
		if !oldInv.CoversScopeOf(rel) {
			continue
		}
		image := "/" + filepath.ToSlash(rel)
		entry, watched := SurfaceBinaryWatchlistMatch(image)
		if !newSurfaceBinaryEligible(image, watched) {
			continue
		}
		if !watched && !securityRelevantSurfaceBinaryPath(image) {
			continue
		}
		candidate := newSurfaceBinaryCandidate{
			Image:          image,
			FileKind:       file.Kind,
			FileSize:       file.Size,
			EvidenceSource: "component-tree",
		}
		if sha, err := sha256File(ctx, file.Path); err == nil {
			candidate.FileSHA256 = sha
		}
		if watched && entry != nil && entry.Value != "" {
			candidate.Image = entry.Value
		}
		candidates = append(candidates, candidate)
	}
	if len(candidates) == 0 {
		return nil
	}
	leads := make([]LeadRef, 0, len(candidates))
	for _, candidate := range candidates {
		leads = append(leads, newSurfaceBinaryLead(candidate, input))
	}
	sortLeadRefs(leads)
	const maxInventoryNewSurfaceLeads = 20
	if len(leads) > maxInventoryNewSurfaceLeads {
		leads = leads[:maxInventoryNewSurfaceLeads]
	}
	return leads
}

type surfaceComponentFile struct {
	Path string
	Kind string
	Size int64
}

// surfaceComponentInventory is what a component-tree walk actually observed: the eligible files, the
// directory scopes the walk entered, and how many eligible files the cap dropped. Membership in
// Files answers "was it there"; Dirs is the only field that can answer "did we even look there".
type surfaceComponentInventory struct {
	Files     map[string]surfaceComponentFile
	Dirs      map[string]bool
	Truncated int
}

// surfaceComponentScopeDepth is the number of leading path components that define a surface scope
// (for example System/Library/Frameworks, System/Library/PrivateFrameworks, usr/local/bin). Measured
// on the staged corpus, partial extractions differ from complete ones exactly at this level: a
// ~730-file tree carries System/Library/PrivateFrameworks and no System/Library/Frameworks at all,
// so a shallower test (System/Library) admits the whole uncovered population and a deeper test
// (the candidate's own bundle directory) rejects every genuinely new bundle.
const surfaceComponentScopeDepth = 3

func surfaceComponentScopeKey(rel string) string {
	rel = strings.Trim(filepath.ToSlash(rel), "/")
	if rel == "" {
		return ""
	}
	parts := strings.Split(rel, "/")
	if len(parts) <= 1 {
		return ""
	}
	// Drop the file component; the scope is a directory.
	parts = parts[:len(parts)-1]
	if len(parts) > surfaceComponentScopeDepth {
		parts = parts[:surfaceComponentScopeDepth]
	}
	return strings.Join(parts, "/")
}

// CoversScopeOf reports whether this walk entered the path scope that rel lives in. It is the guard
// that keeps an unwalked scope from being read as a negative.
func (inv surfaceComponentInventory) CoversScopeOf(rel string) bool {
	scope := surfaceComponentScopeKey(rel)
	if scope == "" {
		return false
	}
	return inv.Dirs[scope]
}

func surfaceComponentFiles(ctx context.Context, root string, watchedPaths map[string]bool) surfaceComponentInventory {
	inv := surfaceComponentInventory{Files: make(map[string]surfaceComponentFile), Dirs: make(map[string]bool)}
	out := inv.Files
	const maxSurfaceComponentFiles = 5000
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		if entry.IsDir() {
			if slash := filepath.ToSlash(rel); slash != "." {
				inv.Dirs[slash] = true
			}
			return nil
		}
		image := "/" + filepath.ToSlash(rel)
		if !securityRelevantSurfaceBinaryPath(image) && !watchedPaths[normalizeImageKey(image)] {
			return nil
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		kind := surfaceExecutableKind(path)
		if kind == "" {
			return nil
		}
		// Count the drop instead of aborting the walk: an accurate truncation count is what lets the
		// caller refuse an order-dependent verdict, and SkipAll would also lose the directory
		// coverage the rest of the tree still carries.
		if len(out) >= maxSurfaceComponentFiles {
			inv.Truncated++
			return nil
		}
		out[filepath.ToSlash(rel)] = surfaceComponentFile{Path: path, Kind: kind, Size: info.Size()}
		return nil
	})
	return inv
}

func surfaceBinaryWatchlistPathSet() map[string]bool {
	out := make(map[string]bool)
	wl, err := loadMergedSurfaceWatchlist()
	if err != nil {
		return out
	}
	for _, entry := range wl.NewBinaries {
		if key := normalizeImageKey(entry.Value); key != "" {
			out[key] = true
		}
	}
	return out
}

func newSurfaceBinaryLead(candidate newSurfaceBinaryCandidate, input IPSWCrossVersionDiffInput) LeadRef {
	oldLabel := versionLabel(input.OldVersion, input.OldBuild, "N-1")
	newLabel := versionLabel(input.NewVersion, input.NewBuild, "N")
	platform := platformDisplayName(input)
	image := strings.TrimSpace(candidate.Image)
	entry, watched := SurfaceBinaryWatchlistMatch(image)
	rank, tags := rankNewSurfaceBinary(candidate, input.SecurityKeywords, entry, watched)
	symbols := sampleFingerprintSymbols(candidate.Functions, 8)
	targetFunction := ""
	if len(symbols) > 0 {
		targetFunction = symbols[0]
	}
	id := stableLeadID(platform, "new-binary", image, oldLabel, newLabel)
	lead := LeadRef{
		ID:             id,
		Source:         "ipsw-cross-version-diff",
		LeadType:       "new_surface_binary",
		TargetBinary:   image,
		TargetFunction: targetFunction,
		OldVersion:     oldLabel,
		NewVersion:     newLabel,
		Hypothesis:     fmt.Sprintf("%s appears in %s %s but was absent from %s; triage it as a newly exposed Apple attack surface and require Gate-0 runtime proof before any vulnerability claim.", image, platform, newLabel, oldLabel),
		Evidence:       newSurfaceBinaryEvidence(candidate, symbols),
		Confidence:     clampFloat(0.40+rank*0.45, 0, 0.92),
		Rank:           rank,
		Tags:           tags,
		Metadata: map[string]string{
			"platform":           strings.ToLower(platform),
			"old_present":        "false",
			"new_present":        "true",
			"new_function_count": strconv.Itoa(len(candidate.Functions)),
			"new_symbols_sample": strings.Join(symbols, ","),
			"file_kind":          firstNonEmpty(candidate.FileKind, inferredSurfaceFileKind(image)),
			"evidence_source":    candidate.EvidenceSource,
		},
	}
	if candidate.FileSHA256 != "" {
		lead.Metadata["file_sha256"] = candidate.FileSHA256
	}
	if candidate.FileSize > 0 {
		lead.Metadata["file_size"] = strconv.FormatInt(candidate.FileSize, 10)
	}
	if watched && entry != nil {
		lead.Metadata["surface"] = strings.TrimSpace(entry.Surface)
		lead.Metadata["watchlist_why"] = strings.TrimSpace(entry.Why)
		lead.Metadata["watchlist_added_by"] = strings.TrimSpace(entry.AddedBy)
		if entry.AddedUnix > 0 {
			lead.Metadata["watchlist_added_unix"] = strconv.FormatInt(entry.AddedUnix, 10)
		}
		lead.Metadata["frameworks"] = strings.Join(entry.Frameworks, ",")
		lead.Metadata["boundaries"] = strings.Join(entry.Boundaries, ",")
		lead.Metadata["launchd_labels"] = strings.Join(entry.LaunchdLabels, ",")
		lead.Metadata["unified_log_subsystems"] = strings.Join(entry.UnifiedLogSubsystems, ",")
	}
	ensureMetadata(&lead)
	return lead
}

func newSurfaceBinaryEvidence(candidate newSurfaceBinaryCandidate, symbols []string) string {
	parts := []string{fmt.Sprintf("new surface binary diff: %s present only on new side", candidate.Image)}
	if candidate.EvidenceSource != "" {
		parts = append(parts, "source="+candidate.EvidenceSource)
	}
	if candidate.FileKind != "" {
		parts = append(parts, "kind="+candidate.FileKind)
	}
	if candidate.FileSize > 0 {
		parts = append(parts, "size="+strconv.FormatInt(candidate.FileSize, 10))
	}
	if candidate.FileSHA256 != "" {
		parts = append(parts, "sha256="+shortHash(candidate.FileSHA256))
	}
	if len(candidate.Functions) > 0 {
		parts = append(parts, fmt.Sprintf("fingerprints=%d", len(candidate.Functions)))
	}
	if len(symbols) > 0 {
		parts = append(parts, "sample_symbols="+strings.Join(symbols, ","))
	}
	return strings.Join(parts, "; ")
}

func rankNewSurfaceBinary(candidate newSurfaceBinaryCandidate, keywords []string, entry *SurfaceBinaryEntry, watched bool) (float64, []string) {
	image := candidate.Image
	score := 0.56
	tags := []string{"ipsw", "cross-version", "new-surface-binary"}
	if watched {
		score += 0.18
		tags = append(tags, "watchlist-new-binary")
		if entry != nil {
			if entry.Surface != "" {
				tags = append(tags, "surface-"+tagSlug(entry.Surface))
			}
			tags = append(tags, entry.Tags...)
			for _, boundary := range entry.Boundaries {
				tags = append(tags, tagSlug(boundary))
			}
		}
	}
	if securityRelevantSurfaceBinaryPath(image) {
		score += 0.08
		tags = append(tags, "surface-executable-path")
	}
	if candidate.FileKind == "script" {
		score -= 0.08
		tags = append(tags, "script")
	}
	hits := matchedKeywords(image+" "+strings.Join(sampleFingerprintSymbols(candidate.Functions, 8), " "), keywords)
	if len(hits) > 0 {
		score += minFloat(0.18, float64(len(hits))*0.05)
		tags = append(tags, hits...)
	}
	if len(candidate.Functions) > 0 {
		score += 0.04
	}
	return clampFloat(score, 0, 1), dedupeStrings(tags)
}

func modifiedSurfaceBinaryLead(candidate modifiedSurfaceBinaryCandidate, input IPSWCrossVersionDiffInput) LeadRef {
	oldLabel := versionLabel(input.OldVersion, input.OldBuild, "N-1")
	newLabel := versionLabel(input.NewVersion, input.NewBuild, "N")
	platform := platformDisplayName(input)
	image := strings.TrimSpace(candidate.Image)
	rank, tags := rankModifiedSurfaceBinary(candidate, input.SecurityKeywords)
	id := stableLeadID(platform, "modified-binary", image, oldLabel, newLabel)
	lead := LeadRef{
		ID:             id,
		Source:         "ipsw-cross-version-diff",
		LeadType:       "modified_surface_binary",
		TargetBinary:   image,
		TargetFunction: candidate.TargetFunction,
		OldVersion:     oldLabel,
		NewVersion:     newLabel,
		Hypothesis:     modifiedSurfaceBinaryHypothesis(candidate, image, platform, oldLabel, newLabel),
		Evidence:       modifiedSurfaceBinaryEvidence(candidate),
		Confidence:     clampFloat(0.38+rank*0.42, 0, 0.82),
		Rank:           rank,
		Tags:           tags,
		Metadata: map[string]string{
			"platform":               strings.ToLower(platform),
			"old_present":            "true",
			"new_present":            "true",
			"old_file_sha256":        candidate.OldFileSHA256,
			"new_file_sha256":        candidate.NewFileSHA256,
			"old_file_size":          strconv.FormatInt(candidate.OldFileSize, 10),
			"new_file_size":          strconv.FormatInt(candidate.NewFileSize, 10),
			"file_kind":              candidate.FileKind,
			"evidence_source":        candidate.EvidenceSource,
			"symbol_sample":          strings.Join(candidate.Symbols, ","),
			"target_function_source": candidate.TargetFunctionSource,
		},
	}
	applyFunctionStartsMetadata(&lead, candidate)
	applyStandaloneCStringMetadata(&lead, candidate)
	if candidate.OldPath != "" {
		lead.Metadata["old_component_path"] = candidate.OldPath
	}
	if candidate.NewPath != "" {
		lead.Metadata["new_component_path"] = candidate.NewPath
	}
	ensureMetadata(&lead)
	return lead
}

const maxReportedStandaloneCStringDelta = 24

func applyStandaloneCStringMetadata(lead *LeadRef, candidate modifiedSurfaceBinaryCandidate) {
	if lead == nil || candidate.FunctionSpans == nil || !candidate.FunctionSpans.RecompileDominated {
		return
	}
	if lead.Metadata == nil {
		lead.Metadata = map[string]string{}
	}
	lead.Metadata["cstring_added_count"] = strconv.Itoa(candidate.CStringAddedCount)
	lead.Metadata["cstring_removed_count"] = strconv.Itoa(candidate.CStringRemovedCount)
	if candidate.CStringError != "" {
		lead.Metadata["cstring_status"] = "unavailable"
		lead.Metadata["cstring_error"] = candidate.CStringError
		return
	}
	lead.Metadata["cstring_status"] = "compared"
	if raw, err := json.Marshal(candidate.CStringAdded); err == nil {
		lead.Metadata["cstring_added"] = string(raw)
	}
	if raw, err := json.Marshal(candidate.CStringRemoved); err == nil {
		lead.Metadata["cstring_removed"] = string(raw)
	}
}

func modifiedSurfaceBinaryEvidence(candidate modifiedSurfaceBinaryCandidate) string {
	parts := []string{fmt.Sprintf("standalone component file sha256 changed: %s old=%s size=%d -> new=%s size=%d", candidate.Image, shortHash(candidate.OldFileSHA256), candidate.OldFileSize, shortHash(candidate.NewFileSHA256), candidate.NewFileSize)}
	if candidate.EvidenceSource != "" {
		parts = append(parts, "source="+candidate.EvidenceSource)
	}
	if candidate.FileKind != "" {
		parts = append(parts, "kind="+candidate.FileKind)
	}
	if len(candidate.Symbols) > 0 {
		parts = append(parts, "sample_symbols="+strings.Join(candidate.Symbols, ","))
	}
	return strings.Join(parts, "; ")
}

// compareStandaloneFunctionStarts diffs a standalone Mach-O pair at
// LC_FUNCTION_STARTS granularity. It returns nil with a reason string when
// either side cannot be parsed, so the caller degrades to the file-hash marker
// instead of asserting a leaf it cannot back.
func compareStandaloneFunctionStarts(oldPath, newPath string) (*functionSpanComparison, []string, string) {
	oldSpans, err := standaloneFunctionSpans(oldPath)
	if err != nil {
		return nil, nil, fmt.Sprintf("old: %v", err)
	}
	newSpans, err := standaloneFunctionSpans(newPath)
	if err != nil {
		return nil, nil, fmt.Sprintf("new: %v", err)
	}
	comparison := compareFunctionSpans(oldSpans, newSpans)
	return &comparison, changedFunctionNames(comparison.Changed, maxReportedChangedFunctions), ""
}

// applyFunctionStartsMetadata writes the structured function-starts verdict onto
// the lead. Consumers gate on these typed fields, never on hypothesis prose.
func applyFunctionStartsMetadata(lead *LeadRef, candidate modifiedSurfaceBinaryCandidate) {
	if lead == nil {
		return
	}
	if lead.Metadata == nil {
		lead.Metadata = map[string]string{}
	}
	comparison := candidate.FunctionSpans
	if comparison == nil {
		lead.Metadata["function_starts_status"] = "unavailable"
		if candidate.FunctionSpanError != "" {
			lead.Metadata["function_starts_error"] = candidate.FunctionSpanError
		}
		return
	}
	lead.Metadata["old_function_count"] = strconv.Itoa(comparison.OldCount)
	lead.Metadata["new_function_count"] = strconv.Itoa(comparison.NewCount)
	lead.Metadata["changed_function_count"] = strconv.Itoa(comparison.ChangedCount)
	lead.Metadata["changed_function_ratio"] = strconv.FormatFloat(comparison.ChangedRatio, 'f', 4, 64)
	if len(candidate.ChangedFunctions) > 0 {
		lead.Metadata["changed_functions"] = strings.Join(candidate.ChangedFunctions, ",")
	}
	switch {
	case comparison.LeafIsolable:
		lead.Metadata["function_starts_status"] = "leaf-isolable"
	case comparison.RecompileDominated:
		lead.Metadata["function_starts_status"] = "recompile-dominated"
		lead.Metadata["recompile_dominated"] = "true"
	default:
		lead.Metadata["function_starts_status"] = "no-changed-function"
	}
}

// modifiedSurfaceBinaryHypothesis states what the function-starts comparison
// actually proved, so a recompile-dominated pair exits build-bounded instead of
// re-leasing forever against a "changed leaf" artifact it cannot produce.
func modifiedSurfaceBinaryHypothesis(candidate modifiedSurfaceBinaryCandidate, image, platform, oldLabel, newLabel string) string {
	header := fmt.Sprintf("%s is present on both sides but its standalone Mach-O bytes changed between %s %s and %s.", image, platform, oldLabel, newLabel)
	comparison := candidate.FunctionSpans
	if comparison == nil {
		return header + " LC_FUNCTION_STARTS could not be compared (" + firstNonEmpty(candidate.FunctionSpanError, "no function-starts table") + "); inspect the old/new standalone binary pair to locate the semantic leaf, then require Gate-0 runtime proof before any vulnerability claim."
	}
	switch {
	case comparison.LeafIsolable:
		return fmt.Sprintf("%s LC_FUNCTION_STARTS body-hash comparison isolates %d changed function(s) out of %d (ratio %.4f) after masking PC-relative immediates: %s. Disassemble those exact leaves on both sides, then require Gate-0 runtime proof before any vulnerability claim.", header, comparison.ChangedCount, comparison.NewCount, comparison.ChangedRatio, strings.Join(candidate.ChangedFunctions, ", "))
	case comparison.RecompileDominated:
		if candidate.CStringError != "" {
			return fmt.Sprintf("%s LC_FUNCTION_STARTS body-hash comparison shows %d of %d functions changed (ratio %.4f), so no changed leaf is isolable. The independent __cstring oracle was unavailable (%s); repair that oracle or use an independent source/advisory anchor before declaring this pair terminal.", header, comparison.ChangedCount, comparison.NewCount, comparison.ChangedRatio, candidate.CStringError)
		}
		if candidate.CStringAddedCount > 0 || candidate.CStringRemovedCount > 0 {
			return fmt.Sprintf("%s LC_FUNCTION_STARTS body-hash comparison shows %d of %d functions changed (ratio %.4f), so no changed leaf is isolable, but the stable __cstring set changed (%d added, %d removed). Added sample: %s. Removed sample: %s. Resolve xrefs for these literals to name the semantic leaf, then require Gate-0 runtime proof before any vulnerability claim.", header, comparison.ChangedCount, comparison.NewCount, comparison.ChangedRatio, candidate.CStringAddedCount, candidate.CStringRemovedCount, quotedStringSample(candidate.CStringAdded), quotedStringSample(candidate.CStringRemoved))
		}
		return fmt.Sprintf("%s LC_FUNCTION_STARTS body-hash comparison shows %d of %d functions changed (ratio %.4f) after masking PC-relative immediates, i.e. the component was rebuilt wholesale across this build boundary and carries NO isolable changed leaf. This pair is build-bounded terminal for changed-leaf attribution: do not re-run the same standalone diff. Re-open only on an adjacent build pair whose changed set drops to at most %d nameable functions, or with an independent source/advisory anchor.", header, comparison.ChangedCount, comparison.NewCount, comparison.ChangedRatio, maxNameableChangedFunctions)
	default:
		return fmt.Sprintf("%s LC_FUNCTION_STARTS body-hash comparison finds every one of the %d new-side functions byte-identical to an old-side function after masking PC-relative immediates, so the whole-file hash delta lives outside __TEXT (data, signature, or linkedit). No changed code leaf exists in this pair.", header, comparison.NewCount)
	}
}

func rankModifiedSurfaceBinary(candidate modifiedSurfaceBinaryCandidate, keywords []string) (float64, []string) {
	score := 0.52
	text := candidate.Image + " " + candidate.TargetFunction + " " + strings.Join(candidate.Symbols, " ")
	tags := []string{"ipsw", "cross-version", "modified-surface-binary", "standalone-component"}
	if securityRelevantSurfaceBinaryPath(candidate.Image) {
		score += 0.10
		tags = append(tags, "surface-executable-path")
	}
	if candidate.FileKind == "mach-o" || candidate.FileKind == "macho-or-dyld-image" {
		score += 0.04
	}
	hits := matchedKeywords(text, keywords)
	if len(hits) > 0 {
		score += minFloat(0.18, float64(len(hits))*0.05)
		tags = append(tags, hits...)
	}
	if candidate.OldFileSize > 0 && candidate.NewFileSize > 0 {
		delta := candidate.NewFileSize - candidate.OldFileSize
		if delta < 0 {
			delta = -delta
		}
		score += minFloat(0.10, float64(delta)/4096.0)
	}
	return clampFloat(score, 0, 1), dedupeStrings(tags)
}

func newSurfaceBinaryEligible(image string, watched bool) bool {
	if watched {
		return true
	}
	return securityRelevantSurfaceBinaryPath(image)
}

func securityRelevantSurfaceBinaryPath(image string) bool {
	low := normalizeImageKey(image)
	switch {
	case strings.HasPrefix(low, "/usr/libexec/"):
		return true
	case strings.HasPrefix(low, "/usr/sbin/"):
		return true
	case strings.HasPrefix(low, "/usr/local/bin/"):
		return true
	case strings.Contains(low, ".xpc/contents/macos/"):
		return true
	case strings.Contains(low, ".appex/contents/macos/"):
		return true
	case strings.Contains(low, ".component/contents/macos/"):
		return true
	default:
		return false
	}
}

func inferredSurfaceFileKind(image string) string {
	low := strings.ToLower(strings.TrimSpace(image))
	if strings.HasSuffix(low, ".sh") {
		return "script"
	}
	if securityRelevantSurfaceBinaryPath(image) || strings.Contains(low, ".framework/") || strings.Contains(low, ".dylib") {
		return "macho-or-dyld-image"
	}
	return ""
}

func surfaceExecutableKind(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 4)
	n, _ := io.ReadFull(f, buf)
	if n >= 2 && buf[0] == '#' && buf[1] == '!' {
		return "script"
	}
	if n < 4 {
		return ""
	}
	switch hex.EncodeToString(buf[:4]) {
	case "feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "bebafeca", "cafebabf", "bfbafeca":
		return "mach-o"
	default:
		return ""
	}
}

func sha256File(ctx context.Context, path string) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	default:
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fingerprintImageSet(functions []IPSWFunctionFingerprint) map[string]bool {
	out := make(map[string]bool)
	for _, fn := range functions {
		if key := normalizeImageKey(fn.Image); key != "" {
			out[key] = true
		}
	}
	return out
}

func fingerprintsByImage(functions []IPSWFunctionFingerprint) map[string][]IPSWFunctionFingerprint {
	out := make(map[string][]IPSWFunctionFingerprint)
	for _, fn := range functions {
		key := normalizeImageKey(fn.Image)
		if key == "" {
			continue
		}
		out[key] = append(out[key], fn)
	}
	return out
}

func firstFingerprintImage(functions []IPSWFunctionFingerprint) string {
	for _, fn := range functions {
		if strings.TrimSpace(fn.Image) != "" {
			return strings.TrimSpace(fn.Image)
		}
	}
	return ""
}

func normalizedImageSet(images []string) map[string]bool {
	out := make(map[string]bool, len(images))
	for _, image := range images {
		if key := normalizeImageKey(image); key != "" {
			out[key] = true
		}
	}
	return out
}

func normalizeImageKey(image string) string {
	image = strings.TrimSpace(image)
	if image == "" {
		return ""
	}
	return strings.ToLower(filepath.Clean("/" + strings.TrimPrefix(image, "/")))
}

func sampleFingerprintSymbols(functions []IPSWFunctionFingerprint, limit int) []string {
	if limit <= 0 {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, minInt(limit, len(functions)))
	for _, fn := range functions {
		sym := canonicalSymbol(fn.Symbol)
		if sym == "" || seen[sym] {
			continue
		}
		seen[sym] = true
		out = append(out, sym)
		if len(out) >= limit {
			break
		}
	}
	sort.Strings(out)
	return out
}

func nonHeaderFingerprintSymbols(functions []IPSWFunctionFingerprint, limit int) []string {
	symbols := sampleFingerprintSymbols(functions, limit+4)
	out := make([]string, 0, minInt(limit, len(symbols)))
	for _, symbol := range symbols {
		if isMachOHeaderSymbol(symbol) {
			continue
		}
		out = append(out, symbol)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func isMachOHeaderSymbol(symbol string) bool {
	symbol = strings.TrimLeft(canonicalSymbol(symbol), "_")
	return symbol == "mh_execute_header" || symbol == "mh_dylib_header" || symbol == "mh_bundle_header"
}

func tagSlug(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	prevDash := false
	for _, r := range value {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		if ok {
			b.WriteRune(r)
			prevDash = false
			continue
		}
		if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func mergeLeadRefs(max int, groups ...[]LeadRef) []LeadRef {
	byID := make(map[string]LeadRef)
	for _, group := range groups {
		for _, lead := range group {
			if strings.TrimSpace(lead.ID) == "" {
				continue
			}
			if existing, ok := byID[lead.ID]; ok {
				byID[lead.ID] = mergeDuplicateLeadRef(existing, lead)
				continue
			}
			byID[lead.ID] = lead
		}
	}
	merged := make([]LeadRef, 0, len(byID))
	for _, lead := range byID {
		merged = append(merged, lead)
	}
	sortLeadRefs(merged)
	if max > 0 && len(merged) > max {
		return merged[:max]
	}
	return merged
}

func mergeDuplicateLeadRef(a, b LeadRef) LeadRef {
	keep, extra := a, b
	if b.Rank > a.Rank || b.Rank == a.Rank && len(b.Metadata) > len(a.Metadata) {
		keep, extra = b, a
	}
	ensureMetadata(&keep)
	for k, v := range extra.Metadata {
		if strings.TrimSpace(v) == "" {
			continue
		}
		if strings.TrimSpace(keep.Metadata[k]) == "" {
			keep.Metadata[k] = v
		}
	}
	keep.Tags = dedupeStrings(append(keep.Tags, extra.Tags...))
	if strings.TrimSpace(keep.Evidence) != strings.TrimSpace(extra.Evidence) && strings.TrimSpace(extra.Evidence) != "" {
		keep.Evidence = strings.TrimSpace(keep.Evidence + "\n" + extra.Evidence)
	}
	return keep
}

func sortLeadRefs(leads []LeadRef) {
	sort.SliceStable(leads, func(i, j int) bool {
		if leads[i].Rank == leads[j].Rank {
			return leads[i].ID < leads[j].ID
		}
		return leads[i].Rank > leads[j].Rank
	})
}

func findUnpatchedIPSWSiblings(change ipswFunctionChange, oldFns []IPSWFunctionFingerprint, newByKey map[string]IPSWFunctionFingerprint, changedKeys map[string]bool, keywords []string, limit int) []IPSWFunctionFingerprint {
	// The changed function itself never decodes attacker bytes: it's a send-side
	// IPC::Connection::sendSync<T> template (constructs+sends, blocks for reply).
	// Any "unpatched sibling lacks the guard" lead built off it is structurally
	// false regardless of which sibling the keyword matcher picks, since disasm
	// diffs on a sendSync<T> specialization reflect send-side codegen churn
	// (e.g. added telemetry/logging calls), never a missing bounds/size guard.
	if IsSendSideChangedFunction(change.New.Symbol) {
		return nil
	}
	if IsLocalAsyncReplyCodegenFunction(change.New.Symbol) {
		return nil
	}
	if IsLocalIPCHandleMessageCodegenFunction(change.New.Symbol) {
		return nil
	}
	var out []IPSWFunctionFingerprint
	seen := make(map[string]bool)
	for _, oldFn := range oldFns {
		key := functionKey(oldFn)
		newFn, ok := newByKey[key]
		if seen[key] || changedKeys[key] || key == functionKey(change.Old) || !ok || fingerprintChanged(oldFn, newFn) {
			continue
		}
		seen[key] = true
		if !strings.EqualFold(oldFn.Image, change.Old.Image) || !siblingSymbols(change.Old.Symbol, oldFn.Symbol, keywords) {
			continue
		}
		// Skip send-side allocator / refcount / capacity-thunk siblings. These cannot be
		// parser dispatch sites that receive attacker-controlled wire bytes, so "lacks the
		// patched guard" is structurally false. Emitting them creates aliased dead-code
		// leads that starve the variant-diff lane (e.g. IPC::Encoder::operator new paired
		// with every changed Connection::sendSync<T> template).
		if IsSendSideDeadCodeSibling(oldFn.Symbol) {
			continue
		}
		// Skip no-input static accessors when the changed sibling is an IPC ArgumentCoder
		// encode/decode leaf. The differ's keyword/common-prefix match pairs unrelated
		// WebPreferencesKey::*Key() getters and webPageGroupMap() with real decode paths
		// because both contain "WebKit"; the getter consumes no attacker bytes and cannot
		// be missing a size-exact guard. Confirmed dead-code class on multiple M2 cycles.
		if IsParserDeadCodeSibling(oldFn.Symbol, change.New.Symbol) {
			continue
		}
		out = append(out, oldFn)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// IsSendSideDeadCodeSibling reports whether a sibling symbol is a sender-side allocator,
// refcount thunk, or container-capacity helper that cannot decode attacker-controlled input.
// These symbols produce phantom "unpatched sibling" leads when paired with decode-side
// patched functions because the shared image/keyword match is coincidental, not a real
// missing guard. Matching is intentionally broad on canonical/mangled forms.
func IsSendSideDeadCodeSibling(symbol string) bool {
	s := strings.ToLower(strings.TrimSpace(symbol))
	if s == "" {
		return false
	}
	patterns := []string{
		"encodernw",             // IPC::Encoder::operator new (mangled __ZN...EncodernwEm)
		"encoder::operator new", // demangled form
		"operatornewslow",       // IPC::Encoder::operatorNewSlow allocator thunk
		"encodeheader",          // IPC::Encoder::encodeHeader outbound serializer
		"fastmalloc",
		"::operator new",
		"reservecapacity",
		"controlblock",
		"retaincount",
		"releasecount",
		"_release",
		"_retain",
	}
	for _, p := range patterns {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// IsSendSideChangedFunction reports whether the CHANGED function itself is a
// send-side IPC::Connection::sendSync<T> specialization: it constructs and
// transmits a synchronous IPC message and blocks for the reply, but never
// decodes attacker-controlled wire bytes. A disasm diff on such a function
// (e.g. added telemetry/logging calls in a newer build) can never represent a
// "missing size-exact guard" fix, so sibling-lead generation must be skipped
// for the whole change regardless of which sibling the keyword matcher picks.
func IsSendSideChangedFunction(symbol string) bool {
	s := strings.ToLower(strings.TrimSpace(symbol))
	if s == "" {
		return false
	}
	patterns := []string{
		"8sendsync",  // mangled IPC::Connection::sendSync<T> (Itanium length-prefixed "sendSync")
		"sendsync<",  // demangled template instantiation
		"::sendsync", // demangled non-template qualified form
	}
	for _, p := range patterns {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// IsLocalAsyncReplyCodegenFunction reports whether a WebKit IPC::Connection::cancelReply<T>
// specialization is only local cancellation/error construction plus C++ optional/expected/
// refcount teardown codegen. These changed bodies do not decode attacker-controlled IPC
// wire bytes; treating their discriminator/destructor branches as security guards caused
// recurring WebKit variant-diff false positives.
func IsLocalAsyncReplyCodegenFunction(symbol string) bool {
	s := strings.ToLower(strings.TrimSpace(symbol))
	if s == "" {
		return false
	}
	patterns := []string{
		"10connection11cancelreply", // mangled IPC::Connection::cancelReply<T>
		"connection11cancelreply",
		"connection::cancelreply", // demangled form
	}
	for _, p := range patterns {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// IsLocalIPCHandleMessageCodegenFunction reports whether a symbol is a WebKit
// IPC::handleMessage<Messages::...> / handleMessageAsync<...> dispatch-wrapper template
// instantiation. These wrappers are pure generated dispatch glue (ICF-folded / inlined
// into the receiver's didReceiveMessage across builds); they decode no attacker-controlled
// wire bytes themselves. A wrapper appearing/vanishing/changing is never a security fix on
// its own: the real decode happens in the message's ArgumentCoder<T>::decode leaf and the
// receiver method, which are their own meaningful rows. Treating the wrapper as a removed
// or changed vulnerable leaf produced recurring WebKit variant-diff codegen phantoms.
func IsLocalIPCHandleMessageCodegenFunction(symbol string) bool {
	s := strings.ToLower(strings.TrimSpace(symbol))
	if s == "" {
		return false
	}
	patterns := []string{
		"3ipc13handlemessage",      // mangled IPC::handleMessage<> (Itanium arity 13)
		"3ipc18handlemessageasync", // mangled IPC::handleMessageAsync<> (Itanium arity 18)
		"ipc::handlemessage",       // demangled form (covers handleMessageAsync too)
	}
	for _, p := range patterns {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// ipcHandleMessageType extracts the distinctive message-type token from an
// IPC::handleMessage<Messages::Receiver::MessageName, ...> symbol (e.g.
// "changefontattributes"), lowercased. handleMessage<> is templated on the message type
// FIRST, then the receiver object and member-function-pointer types, so the message name is
// the first template argument. Parses the demangled angle-bracketed form when present,
// otherwise the first Itanium nested-name group after "handleMessage". Empty when no type
// is parseable.
func ipcHandleMessageType(symbol string) string {
	s := strings.TrimSpace(symbol)
	h := strings.Index(s, "handleMessage")
	if h < 0 {
		return ""
	}
	// Demangled form: locate the '<' that opens the template arg list (covers both
	// handleMessage< and handleMessageAsync<) and read its FIRST top-level argument.
	if lt := strings.IndexByte(s[h:], '<'); lt >= 0 {
		inner := s[h+lt+1:]
		depth := 0
		end := len(inner)
		for k := 0; k < len(inner); k++ {
			c := inner[k]
			if c == '<' {
				depth++
			} else if c == '>' {
				if depth == 0 {
					end = k
					break
				}
				depth--
			} else if c == ',' && depth == 0 {
				end = k
				break
			}
		}
		arg := inner[:end]
		if k := strings.LastIndex(arg, "::"); k >= 0 {
			arg = arg[k+2:]
		}
		if arg = strings.TrimSpace(arg); arg != "" {
			return strings.ToLower(arg)
		}
	}
	// Mangled fallback: first Itanium nested-name group after "handleMessage".
	return firstItaniumNestedLeaf(s[h+len("handleMessage"):])
}

// firstItaniumNestedLeaf parses the first template argument of a mangled handleMessage
// symbol. The tail begins with 'I' (template args); the first argument is a nested name
// group ("N" ... "E") whose last length-prefixed identifier is the message type
// (e.g. Messages::WebPage::ChangeFontAttributes -> "changefontattributes"). Returns the
// leaf lowercased, or "" when it cannot parse.
func firstItaniumNestedLeaf(s string) string {
	i := 0
	if i < len(s) && s[i] == 'I' { // template-args start
		i++
	}
	if i < len(s) && s[i] == 'N' { // nested-name start
		i++
	}
	last := ""
	for i < len(s) {
		if s[i] == 'E' { // end of this nested name
			break
		}
		if s[i] < '0' || s[i] > '9' {
			i++
			continue
		}
		n := 0
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			n = n*10 + int(s[i]-'0')
			i++
		}
		if n <= 0 || i+n > len(s) {
			break
		}
		last = s[i : i+n]
		i += n
	}
	return strings.ToLower(strings.TrimSpace(last))
}

// IsParserDeadCodeSibling reports whether an unpatched-sibling pairing is a known
// false-positive shape: the changed function is a real IPC ArgumentCoder encode/decode
// leaf, but the candidate sibling is a zero-input static accessor (WebPreferencesKey
// getters, webPageGroupMap, etc.) that consumes no attacker-controlled bytes and has
// nothing to guard. The differ's image/keyword match groups them only because both live
// in WebKit.framework, producing phantom "missing size-exact guard" leads.
func IsParserDeadCodeSibling(siblingSymbol, changedSymbol string) bool {
	sib := strings.ToLower(strings.TrimSpace(siblingSymbol))
	chg := strings.ToLower(strings.TrimSpace(changedSymbol))
	if sib == "" || chg == "" {
		return false
	}
	// The changed side must be an IPC ArgumentCoder encode/decode leaf.
	if !strings.Contains(chg, "argumentcoder") {
		return false
	}
	if !strings.Contains(chg, "encode") && !strings.Contains(chg, "decode") {
		return false
	}
	// The sibling side must be a no-input static accessor.
	if strings.Contains(sib, "webpreferenceskey") {
		return true
	}
	if strings.Contains(sib, "webpagegroupmap") {
		return true
	}
	// Mangled WebPreferencesKey::*Key() symbols end in "keyev" (KeyEv).
	if strings.HasSuffix(sib, "keyev") {
		return true
	}
	return false
}

func platformDisplayName(input IPSWCrossVersionDiffInput) string {
	switch strings.ToLower(strings.TrimSpace(input.Platform)) {
	case "ios":
		return "iOS"
	case "ipados":
		return "iPadOS"
	case "macos", "":
		return "macOS"
	default:
		return input.Platform
	}
}

func changedIPSWLead(change ipswFunctionChange, input IPSWCrossVersionDiffInput) LeadRef {
	oldLabel := versionLabel(input.OldVersion, input.OldBuild, "N-1")
	newLabel := versionLabel(input.NewVersion, input.NewBuild, "N")
	platform := platformDisplayName(input)
	id := stableLeadID(platform, "changed", change.New.Image, change.New.Symbol, oldLabel, newLabel)
	lead := LeadRef{
		ID:              id,
		Source:          "ipsw-cross-version-diff",
		LeadType:        "patched_function",
		TargetBinary:    change.New.Image,
		TargetFunction:  change.New.Symbol,
		ChangedFunction: change.New.Symbol,
		OldVersion:      oldLabel,
		NewVersion:      newLabel,
		Hypothesis:      fmt.Sprintf("Apple changed %s in %s between %s %s and %s; inspect the N-1 body for the fixed root cause. REQUIRED APPLEWORM miss-retrospective action: classify why our prior variant-diff / static-audit / fuzz coverage missed this patch, then run the exact command in miss_retrospective_command. Allowed classes: missing-guard-pattern, missing-surface, missing-symbol, benign-codegen-false-negative, semantic-false-positive, new-attack-class, coverage-gap.", change.New.Symbol, change.New.Image, platform, oldLabel, newLabel),
		Evidence:        fmt.Sprintf("ipsw dyld macho symbol diff: %s size=%d sha256=%s -> %s size=%d sha256=%s", change.Old.Symbol, change.Old.Size, shortHash(change.Old.BytesSHA256), change.New.Symbol, change.New.Size, shortHash(change.New.BytesSHA256)),
		Confidence:      clampFloat(0.45+change.Rank*0.45, 0, 0.95),
		Rank:            change.Rank,
		Tags:            dedupeStrings(append([]string{"miss-retrospective"}, change.Tags...)),
		Metadata: map[string]string{
			"old_address":            change.Old.Address,
			"new_address":            change.New.Address,
			"old_size":               strconv.Itoa(change.Old.Size),
			"new_size":               strconv.Itoa(change.New.Size),
			"old_hash":               change.Old.BytesSHA256,
			"new_hash":               change.New.BytesSHA256,
			"old_fingerprint_source": change.Old.FingerprintSource,
			"new_fingerprint_source": change.New.FingerprintSource,
			"platform":               strings.ToLower(platform),
		},
	}
	ensureMetadata(&lead)
	lead.Metadata["miss_retrospective_class"] = "TBD"
	lead.Metadata["miss_retrospective_contract"] = "classify the miss and run the miss_retrospective_command before hunting"
	lead.Metadata["miss_retrospective_command"] = fmt.Sprintf("./bin/appleworm-mem variant-miss-fix -lead %s -class <CLASS> -details '<why missed>' [-image %s] [-symbol %s] [-keyword <keyword>] [-pattern <pattern>]", id, change.New.Image, change.New.Symbol)
	return lead
}

func siblingIPSWLead(change ipswFunctionChange, sibling IPSWFunctionFingerprint, input IPSWCrossVersionDiffInput) LeadRef {
	oldLabel := versionLabel(input.OldVersion, input.OldBuild, "N-1")
	newLabel := versionLabel(input.NewVersion, input.NewBuild, "N")
	rank := clampFloat(change.Rank-0.05, 0, 1)
	platform := platformDisplayName(input)
	id := stableLeadID(platform, "sibling", sibling.Image, sibling.Symbol, change.New.Symbol, oldLabel, newLabel)
	lead := LeadRef{
		ID:              id,
		Source:          "ipsw-cross-version-diff",
		LeadType:        "unpatched_sibling",
		TargetBinary:    sibling.Image,
		TargetFunction:  sibling.Symbol,
		ChangedFunction: change.New.Symbol,
		SiblingFunction: sibling.Symbol,
		OldVersion:      oldLabel,
		NewVersion:      newLabel,
		Hypothesis:      fmt.Sprintf("%s did not change while sibling %s was patched in %s on %s; test whether the same fix pattern is absent here. REQUIRED APPLEWORM miss-retrospective action: classify why our prior variant-diff / static-audit / fuzz coverage missed the patched sibling, then run the exact command in miss_retrospective_command. Allowed classes: missing-guard-pattern, missing-surface, missing-symbol, benign-codegen-false-negative, semantic-false-positive, new-attack-class, coverage-gap.", sibling.Symbol, change.New.Symbol, sibling.Image, platform),
		Evidence:        fmt.Sprintf("unchanged sibling candidate from same dyld image: sibling=%s size=%d sha256=%s; patched_sibling=%s old_sha256=%s new_sha256=%s", sibling.Symbol, sibling.Size, shortHash(sibling.BytesSHA256), change.New.Symbol, shortHash(change.Old.BytesSHA256), shortHash(change.New.BytesSHA256)),
		Confidence:      clampFloat(0.40+rank*0.40, 0, 0.90),
		Rank:            rank,
		Tags:            dedupeStrings(append([]string{"ipsw", "cross-version", "unpatched-sibling", "miss-retrospective"}, matchedKeywords(sibling.Image+" "+sibling.Symbol, input.SecurityKeywords)...)),
		Metadata: map[string]string{
			"sibling_address":  sibling.Address,
			"sibling_size":     strconv.Itoa(sibling.Size),
			"sibling_hash":     sibling.BytesSHA256,
			"changed_size_old": strconv.Itoa(change.Old.Size),
			"changed_size_new": strconv.Itoa(change.New.Size),
			"platform":         strings.ToLower(platform),
		},
	}
	ensureMetadata(&lead)
	lead.Metadata["miss_retrospective_class"] = "TBD"
	lead.Metadata["miss_retrospective_contract"] = "classify the miss and run the miss_retrospective_command before hunting"
	lead.Metadata["miss_retrospective_command"] = fmt.Sprintf("./bin/appleworm-mem variant-miss-fix -lead %s -class <CLASS> -details '<why missed>' [-image %s] [-symbol %s] [-keyword <keyword>] [-pattern <pattern>]", id, sibling.Image, sibling.Symbol)
	return lead
}

type ipswDisassembleFunc func(cacheLabel string, fn IPSWFunctionFingerprint) (string, error)

type ipswGuardContext struct {
	Change          ipswFunctionChange
	OldDisasm       string
	NewDisasm       string
	OldGuardDisasm  string
	NewGuardDisasm  string
	OldPatterns     []string
	NewPatterns     []string
	Added           []string
	AddedGuardSites []ipswGuardSite
	// AddedFieldConstraints preserves semantic validation that coarse guard-family
	// counts cannot see: a field load at a stable object offset, compared with an
	// immediate, followed by a conditional reject. Register allocation is excluded
	// from the identity so ordinary codegen churn does not manufacture a delta.
	AddedFieldConstraints []string
	// Removed carries the guard patterns the N-1 body had and the N body no longer
	// has, count-confirmed so register-allocation churn cannot fake a loss. A guard
	// Apple DELETED is the REVERSED class the rulebook ranks as a high-priority lead;
	// before this existed every guard helper walked newSites only, so a pure removal
	// produced no sites and the change was dropped before it could be scored.
	Removed            []string
	RemovedGuardSites  []ipswGuardSite
	RemovedGuardDisasm string
	// JumpTableLoweringRemoval is set when the vanished bounds-branch is only the
	// inverse of the benign if-chain->jump-table codegen artifact: N-1 dispatched via
	// a jump table whose cmp/b.hi range check is required codegen, N lowered the same
	// switch back to a comparison chain. Nothing was un-protected; consumers suppress.
	JumpTableLoweringRemoval bool
	DataShapeSignals         []string
	// BenignJumpTableCodegen is set when the added bounds-branch guard is only the
	// range check the compiler emits when it lowers an if-else comparison chain into
	// a jump table (the recurring libxpc __xpc_plist_parse_xml 23D8133->23E246
	// false positive), not a real memory-safety fix. Consumers suppress or downgrade.
	BenignJumpTableCodegen bool
	// ArithmeticNoiseGuard is set when the only "added" guards are weak immediate-
	// constant bounds checks (e.g., "cmp wN, #1; b.lt") and the N-1 body already
	// contains multiple real bounds/overflow/checked guards. Such a diff is not a
	// removed memory-safety guard; emitting the lead resurrects a dead hypothesis.
	ArithmeticNoiseGuard bool
	// WatchlistBenignCodegen is set when the changed symbol/disasm matches a
	// hunter-confirmed benign-codegen pattern recorded via variant-miss-fix. This
	// prevents known compiler artifacts from starving the queue.
	WatchlistBenignCodegen bool
	// WatchlistSemanticFalsePositive is set when the lead id OR the exact changed
	// symbol is already recorded in the semantic-false-positive watchlist, i.e. a
	// prior cycle disproved this exact hypothesis with source/disassembly evidence.
	// Until this existed the ledger was write-only: variant-miss-fix persisted the
	// disproof and no diff path ever read it back, so a killed leaf re-entered the
	// queue at full rank under a fresh lead id (IPC::Connection::processIncomingMessage,
	// disproved 2026-07-31, top of queue again 2026-09-04 at priority 186).
	WatchlistSemanticFalsePositive bool
	// SemanticFalsePositiveLeadID / SemanticFalsePositiveWhy carry the prior
	// disproof so the demoted row states which cycle killed it and why, instead of
	// forcing the next reader to re-derive the same verdict.
	SemanticFalsePositiveLeadID string
	SemanticFalsePositiveWhy    string
	// LocalAsyncReplyCodegen is set for WebKit IPC::Connection::cancelReply<T>
	// template churn. The body constructs/destroys local cancellation reply state,
	// so added size/type/lifetime-looking branches are not attacker-input guards.
	LocalAsyncReplyCodegen bool
	// PredicateDelta carries the authorization / state-management predicate-term
	// signal. It is the only signal that keeps a changed function alive when no
	// memory-safety guard was added or removed.
	PredicateDelta predicateTermDelta
}

type ipswGuardSite struct {
	Pattern   string
	Signature string
	StartLine int
	EndLine   int
}

// refineIPSWCrossVersionLeadsWithDisassembly returns the disassembly-refined lead set
// and a deliberate flag. deliberate is true when disassembly was available and the
// guard heuristics made an intentional keep/drop decision; the caller must NOT fall
// back to the unrefined byte-diff leads in that case, because doing so would resurrect
// leads that were structurally classified as dead.
func refineIPSWCrossVersionLeadsWithDisassembly(leads []LeadRef, changes []ipswFunctionChange, siblingIndex map[string]IPSWFunctionFingerprint, disassemble ipswDisassembleFunc) ([]LeadRef, bool) {
	if len(leads) == 0 || len(changes) == 0 || disassemble == nil {
		return nil, false
	}
	// Only disassemble changes that an emitted lead actually references. The second
	// loop below uses contexts[changeKey] keyed off lead.ChangedFunction, so building
	// a context for every change (often hundreds in a big framework) disassembles
	// old+new for functions no lead will ever cite — the dominant first-run cost.
	// Bounding to lead-referenced changes is behavior-equivalent and far faster.
	needed := make(map[string]bool, len(leads))
	for _, lead := range leads {
		needed[functionKey(IPSWFunctionFingerprint{Image: lead.TargetBinary, Symbol: lead.ChangedFunction})] = true
	}
	contexts := make(map[string]ipswGuardContext, len(leads))
	successfulDisassembly := false
	for _, change := range changes {
		if !needed[functionKey(change.New)] {
			continue
		}
		if IsLocalAsyncReplyCodegenFunction(change.New.Symbol) || IsLocalIPCHandleMessageCodegenFunction(change.New.Symbol) {
			contexts[functionKey(change.New)] = ipswGuardContext{
				Change:                 change,
				LocalAsyncReplyCodegen: true,
			}
			continue
		}
		oldDisasm, oldErr := disassemble("old", change.Old)
		newDisasm, newErr := disassemble("new", change.New)
		if oldErr != nil || newErr != nil || strings.TrimSpace(newDisasm) == "" {
			continue
		}
		successfulDisassembly = true
		oldSites := detectIPSWGuardSites(oldDisasm)
		newSites := detectIPSWGuardSites(newDisasm)
		addedSites := addedIPSWGuardSites(oldSites, newSites)
		addedFieldConstraints := addedIPSWFieldConstraints(
			detectIPSWFieldConstraints(oldDisasm),
			detectIPSWFieldConstraints(newDisasm),
		)
		// A fix that REPLACES a computed call argument with a constant adds no guard
		// site and removes no guard family, so it must be admitted on its own typed
		// signal or the whole idiom stays structurally invisible (CVE-2026-43740).
		addedSites = append(addedSites, addedIPSWConstantFoldedCallArgSites(oldDisasm, newDisasm)...)
		removedSites := removedIPSWGuardSites(oldSites, newSites)
		oldCounts := detectIPSWGuardPatternCounts(oldDisasm)
		newCounts := detectIPSWGuardPatternCounts(newDisasm)
		oldPatterns := ipswGuardPatternsFromCounts(oldCounts)
		newPatterns := ipswGuardPatternsFromCounts(newCounts)
		added := ipswGuardPatternsFromSites(addedSites)
		removed := realRemovedIPSWGuardPatterns(removedSites, oldCounts, newCounts)
		// A changed function with neither an added nor a removed guard carries no
		// memory-safety signal either way. Gating on added sites alone silently threw
		// away every REVERSED candidate, which is the dominant shape on a major-version
		// bump where refactors drop checks rather than add them.
		//
		// Guard families alone are still not the whole security signal. An advisory
		// phrased "an authorization issue was addressed", "a logic issue was addressed
		// with improved state management", or "a permissions issue was addressed" fixes
		// a PREDICATE, not a bounds check, so it presents zero added and zero removed
		// guard sites and used to be dropped here — reported as lead_count=0 with
		// completion_status=complete, a silent false negative that reads as "the pair is
		// clean" (CVE-2026-64743 MDMClientLibrary, CVE-2026-64746 Contacts). Keep those
		// changes alive on the typed predicate-term delta, which is bounded to calls whose
		// boolean result a conditional branch actually consumes.
		predicateDelta := detectPredicateTermDelta(oldDisasm, newDisasm)
		if len(addedSites) == 0 && len(addedFieldConstraints) == 0 && len(removed) == 0 && predicateDelta.Empty() {
			continue
		}
		benignCodegen := ipswAddedGuardIsBenignJumpTableCodegen(addedSites, oldDisasm, newDisasm)
		arithmeticNoise := ipswAddedGuardIsArithmeticNoise(addedSites, oldDisasm, newDisasm)
		oldBuild, newBuild := "", ""
		for _, lead := range leads {
			if functionKey(IPSWFunctionFingerprint{Image: lead.TargetBinary, Symbol: lead.ChangedFunction}) == functionKey(change.New) {
				oldBuild, newBuild = lead.OldVersion, lead.NewVersion
				break
			}
		}
		watchlistBenign := BenignCodegenWatchlistMatch(change.New.Symbol, newDisasm, oldBuild, newBuild)
		contexts[functionKey(change.New)] = ipswGuardContext{
			Change:                   change,
			OldDisasm:                compactDisasmSnippet(oldDisasm),
			NewDisasm:                compactDisasmSnippet(newDisasm),
			OldGuardDisasm:           extractIPSWGuardEvidence(oldDisasm, oldPatterns),
			NewGuardDisasm:           extractIPSWGuardSiteEvidence(newDisasm, addedSites),
			OldPatterns:              oldPatterns,
			NewPatterns:              newPatterns,
			Added:                    added,
			AddedGuardSites:          addedSites,
			AddedFieldConstraints:    addedFieldConstraints,
			Removed:                  removed,
			RemovedGuardSites:        removedSites,
			RemovedGuardDisasm:       extractIPSWGuardSiteEvidence(oldDisasm, removedSites),
			JumpTableLoweringRemoval: ipswRemovedGuardIsJumpTableLowering(removedSites, oldDisasm, newDisasm),
			DataShapeSignals:         ipswDataShapeSignals(oldDisasm + "\n" + newDisasm),
			BenignJumpTableCodegen:   benignCodegen,
			ArithmeticNoiseGuard:     arithmeticNoise,
			WatchlistBenignCodegen:   watchlistBenign,
			PredicateDelta:           predicateDelta,
		}
	}
	if len(contexts) == 0 {
		if !successfulDisassembly {
			return nil, false
		}
		refined := make([]LeadRef, 0, len(leads))
		for _, lead := range leads {
			if leadTypeSkipsGuardRefinement(lead.LeadType) {
				refined = append(refined, lead)
			}
		}
		return refined, true
	}

	refined := make([]LeadRef, 0, len(leads))
	for _, lead := range leads {
		if leadTypeSkipsGuardRefinement(lead.LeadType) {
			refined = append(refined, lead)
			continue
		}
		changeKey := functionKey(IPSWFunctionFingerprint{Image: lead.TargetBinary, Symbol: lead.ChangedFunction})
		ctx, ok := contexts[changeKey]
		if !ok {
			continue
		}
		// The durable-negative ledger is consulted per lead, not per context, because
		// the exact lead id is only known here. ctx is a copy, so the flag never leaks
		// into a sibling lead that shares the same changed function.
		if entry, matched := SemanticFalsePositiveWatchlistMatch(lead.ID, lead.ChangedFunction); matched {
			ctx.WatchlistSemanticFalsePositive = true
			ctx.SemanticFalsePositiveLeadID = strings.TrimSpace(entry.LeadID)
			ctx.SemanticFalsePositiveWhy = strings.TrimSpace(entry.WhyWrong)
		}
		if ctx.LocalAsyncReplyCodegen {
			continue
		}
		if ctx.ArithmeticNoiseGuard && len(ctx.Removed) == 0 {
			// The diff only added weak immediate-constant bounds checks while the old body
			// already carried multiple real guards. This is not a removed memory-safety
			// guard; dropping it prevents the dead hypothesis from starving the queue.
			// A count-confirmed removal alongside the noise is the opposite case: something
			// real did go missing, so the lead must survive to be tagged guard-removed.
			continue
		}
		switch lead.LeadType {
		case "patched_function":
			refined = append(refined, refineChangedIPSWLeadWithDisassembly(lead, ctx))
		case "unpatched_sibling":
			if ctx.BenignJumpTableCodegen || ctx.WatchlistBenignCodegen || ctx.WatchlistSemanticFalsePositive {
				// The "patched sibling" only gained a jump-table range check via if-chain->jump-table
				// codegen, not a real guard, so "this sibling lacks the added bounds-branch" is vacuous
				// (the recurring libxpc _xref_dispose / __xpc_message_request_get_transport phantoms).
				continue
			}
			sibling, ok := siblingIndex[functionKey(IPSWFunctionFingerprint{Image: lead.TargetBinary, Symbol: lead.SiblingFunction})]
			if !ok {
				continue
			}
			siblingDisasm, err := disassemble("new", sibling)
			if err != nil || strings.TrimSpace(siblingDisasm) == "" {
				continue
			}
			siblingCounts := detectIPSWGuardPatternCounts(siblingDisasm)
			siblingPatterns := ipswGuardPatternsFromCounts(siblingCounts)
			siblingSites := append(detectIPSWGuardSites(siblingDisasm), detectIPSWCallArgConstantSites(splitDisasmLines(siblingDisasm))...)
			missing := missingIPSWAddedGuardSitePatterns(ctx.AddedGuardSites, siblingSites)
			if len(missing) == 0 {
				continue
			}
			sharedShape := intersectStrings(ctx.DataShapeSignals, ipswDataShapeSignals(siblingDisasm))
			if !hasActionableIPSWDataShapeOverlap(sharedShape) {
				continue
			}
			refined = append(refined, refineSiblingIPSWLeadWithDisassembly(lead, ctx, sibling, compactDisasmSnippet(siblingDisasm), extractIPSWSiblingRelevantEvidence(siblingDisasm), siblingPatterns, missing, sharedShape))
		}
	}
	return refined, true
}

// ipswAddedHasRealGuard reports whether the added guard patterns include a genuine
// memory-safety guard family, as opposed to only "size-exact" equality branches
// (b.eq/b.ne), which are overwhelmingly feature/enum/type dispatch rather than
// size validation. Used to avoid labeling a feature change as a confident
// "guard-added" fix.
func ipswAddedHasRealGuard(added []string) bool {
	for _, p := range added {
		if ipswGuardPatternIsRealGuard(p) {
			return true
		}
	}
	return false
}

// ipswGuardPatternIsRealGuard reports whether a single guard pattern belongs to a
// genuine memory-safety family. Split out of ipswAddedHasRealGuard so the removal side
// applies the identical bar to a lost guard that the addition side applies to a gained
// one.
func ipswGuardPatternIsRealGuard(pattern string) bool {
	switch pattern {
	case "overflow-high-half", "bounds-branch", "checked-arithmetic-helper",
		"lifetime-retain-release", "lock-or-thread-affinity", "lock-acquire", "type-discriminator-check",
		ipswConstantFoldedCallArgPattern:
		return true
	}
	return false
}

// ipswAddedGuardIsBenignJumpTableCodegen reports whether an "added bounds-branch"
// guard is only the range check the compiler emits when it lowers an if-else
// comparison chain into a jump table, rather than a real memory-safety fix. This
// is the recurring false positive behind the libxpc __xpc_plist_parse_xml
// 23D8133->23E246 "guard-added" lead (and its _xref_dispose /
// __xpc_message_request_get_transport sibling phantoms): OLD dispatches a
// plist-type switch via a cmp/b.eq/b.gt comparison chain with a default
// fall-through (bounds-safe by construction, no computed index), NEW lowers the
// same switch to a jump table whose cmp/b.hi range check is REQUIRED codegen. The
// class is confined tightly: it fires only when the sole added guard is
// bounds-branch, NEW newly introduces a computed jump-table dispatch, and OLD had
// a comparison chain and no jump table of its own.
func ipswAddedGuardIsBenignJumpTableCodegen(addedSites []ipswGuardSite, oldDisasm, newDisasm string) bool {
	if len(addedSites) == 0 {
		return false
	}
	for _, site := range addedSites {
		if site.Pattern != "bounds-branch" {
			// A real overflow / checked-arithmetic guard was added alongside; never benign.
			return false
		}
	}
	if !ipswDisasmHasJumpTableDispatch(newDisasm) {
		return false
	}
	if ipswDisasmHasJumpTableDispatch(oldDisasm) {
		// OLD already dispatched via a jump table, so NEW did not newly introduce the
		// range check as if-chain->jump-table codegen; the diff may be a real guard.
		return false
	}
	return ipswDisasmHasComparisonChainDispatch(oldDisasm)
}

// ipswAddedGuardIsArithmeticNoise reports whether the only added "guards" are weak
// immediate-constant bounds checks (e.g., "cmp wN, #1; b.lt") in a function whose
// N-1 body already contains multiple real bounds/overflow/checked guards. Apple
// frequently refactors loops and adds prologue sanity checks that look like new
// bounds branches but do not remove an existing memory-safety guard. Emitting these
// as variant-diff leads resurrects a dead hypothesis every cycle (cf. the CoreText
// _vImageCompressionDecode_BGRA8888 23F77->23F84 iOS lead).
func ipswAddedGuardIsArithmeticNoise(addedSites []ipswGuardSite, oldDisasm, newDisasm string) bool {
	if len(addedSites) == 0 {
		return false
	}
	for _, site := range addedSites {
		if site.Pattern == "overflow-high-half" || site.Pattern == "checked-arithmetic-helper" {
			// A real overflow/checked-arithmetic guard was added; not noise.
			return false
		}
	}
	oldCounts := detectIPSWGuardPatternCounts(oldDisasm)
	realOld := oldCounts["overflow-high-half"] + oldCounts["bounds-branch"] + oldCounts["checked-arithmetic-helper"]
	const minExistingRealGuards = 3
	if realOld < minExistingRealGuards {
		return false
	}
	newLines := splitDisasmLines(newDisasm)
	for _, site := range addedSites {
		if !ipswBoundsSiteIsWeakImmediate(site, newLines) {
			return false
		}
	}
	return true
}

// ipswBoundsSiteIsWeakImmediate reports whether a bounds-branch guard site is a
// signed ordered comparison against a small immediate constant (0 or 1). These are
// overwhelmingly prologue/loop-index noise, not newly introduced memory-safety
// guards, when the old body is already heavily guarded.
func ipswBoundsSiteIsWeakImmediate(site ipswGuardSite, newLines []string) bool {
	if site.Pattern != "bounds-branch" {
		return false
	}
	parts := strings.Split(site.Signature, ":")
	if len(parts) < 3 {
		return false
	}
	branch := strings.ToLower(strings.TrimSpace(parts[2]))
	switch branch {
	case "b.lt", "b.le", "b.ge", "b.gt":
	default:
		return false
	}
	if site.StartLine < 0 || site.StartLine >= len(newLines) {
		return false
	}
	imm := parseIPSWCmpImmediate(newLines[site.StartLine])
	return imm >= 0 && imm <= 1
}

// parseIPSWCmpImmediate extracts the smallest immediate constant appearing in a cmp
// instruction line, or -1 if no immediate is found.
func parseIPSWCmpImmediate(line string) int64 {
	text := instructionText(line)
	fields := strings.Fields(text)
	if len(fields) == 0 || !strings.HasPrefix(strings.ToLower(fields[0]), "cmp") {
		return -1
	}
	var minVal int64 = -1
	for _, m := range cmpImmediateRe.FindAllStringSubmatch(text, -1) {
		var v int64
		tok := strings.ToLower(m[1])
		if strings.HasPrefix(tok, "0x") {
			u, err := strconv.ParseInt(tok[2:], 16, 64)
			if err != nil {
				continue
			}
			v = u
		} else {
			u, err := strconv.ParseInt(tok, 10, 64)
			if err != nil {
				continue
			}
			v = u
		}
		if minVal < 0 || v < minVal {
			minVal = v
		}
	}
	return minVal
}

// cmpImmediateRe matches ARM64 immediate operands in ipsw disassembly, e.g.
// "#0x1", "#1", "#0x0".
var cmpImmediateRe = regexp.MustCompile(`#(0x[0-9a-fA-F]+|\d+)`)

// ipswDisasmHasJumpTableDispatch reports whether the disassembly contains a
// computed jump-table dispatch: a scaled table load (ldr/ldrsw Xd, [Xn, Xm, lsl
// #2|#3]) feeding a register-indirect branch (br/braa/brab Xn) within a few
// instructions. That load+br pair is the ARM64 shape a jump table lowers to.
func ipswDisasmHasJumpTableDispatch(disasm string) bool {
	lines := splitDisasmLines(disasm)
	for i, line := range lines {
		text := strings.ToLower(instructionText(line))
		if !strings.HasPrefix(text, "ldrsw") && !strings.HasPrefix(text, "ldr ") {
			continue
		}
		if !ipswMemOperandScaledByWordOrDouble(text) {
			continue
		}
		for j := i; j < len(lines) && j <= i+5; j++ {
			if ipswIsRegisterIndirectBranch(lines[j]) {
				return true
			}
		}
	}
	return false
}

// ipswMemOperandScaledByWordOrDouble reports whether an instruction scales its index
// register by 4 or 8 bytes ("lsl #2" / "lsl #3"), the shift a jump-table entry load
// (4-byte offset table) or 8-byte pointer table uses. ipsw prints the shift amount in
// hex ("lsl #0x2"), not decimal, so both spellings are accepted; the amount is matched
// exactly so a larger shift such as "lsl #0x20" / "lsl #24" does not masquerade as word
// or double scaling. This hex spelling is why the earlier decimal-only "#2"/"#3"
// substring check never fired on real ipsw output (the recurring libxpc
// __xpc_plist_parse_xml benign-codegen false positive slipped through unsuppressed).
func ipswMemOperandScaledByWordOrDouble(text string) bool {
	for _, form := range []string{"lsl #0x2", "lsl #2", "lsl #0x3", "lsl #3"} {
		idx := strings.Index(text, form)
		if idx < 0 {
			continue
		}
		end := idx + len(form)
		if end < len(text) && ipswIsHexDigitByte(text[end]) {
			continue
		}
		return true
	}
	return false
}

// ipswIsHexDigitByte reports whether b is an ASCII hexadecimal digit, used to reject a
// shift amount whose spelling only shares a prefix with #2/#3 (e.g. #0x20, #24).
func ipswIsHexDigitByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// ipswIsRegisterIndirectBranch reports whether the instruction is an unconditional
// register-indirect branch (br / braa / brab / braaz / brabz Xn) used for a
// computed jump, as opposed to a direct b/bl/b.cond to a literal address.
func ipswIsRegisterIndirectBranch(line string) bool {
	switch instructionMnemonic(line) {
	case "br", "braa", "brab", "braaz", "brabz":
	default:
		return false
	}
	rest := strings.TrimSpace(instructionText(line))
	if idx := strings.IndexAny(rest, " \t"); idx >= 0 {
		rest = strings.TrimSpace(rest[idx+1:])
	}
	return strings.HasPrefix(rest, "x") || strings.HasPrefix(rest, "w")
}

// ipswDisasmHasComparisonChainDispatch reports whether the disassembly dispatches
// via an if-else comparison chain: at least three cmp-against-immediate sites each
// followed shortly by a conditional branch. A switch lowered as an if-chain
// (bounds-safe through its default fall-through) matches; a single bounds check
// does not.
func ipswDisasmHasComparisonChainDispatch(disasm string) bool {
	lines := splitDisasmLines(disasm)
	chain := 0
	for i, line := range lines {
		text := strings.ToLower(instructionText(line))
		if !strings.HasPrefix(text, "cmp") || !strings.Contains(text, "#") {
			continue
		}
		for j := i + 1; j < len(lines) && j <= i+3; j++ {
			if strings.HasPrefix(instructionMnemonic(lines[j]), "b.") {
				chain++
				break
			}
		}
	}
	return chain >= 3
}

func refineChangedIPSWLeadWithDisassembly(lead LeadRef, ctx ipswGuardContext) LeadRef {
	// Enforce the Removed contract at the scoring boundary as well as in the
	// current site/count producer. Other producers and persisted contexts must
	// never promote a guard family that the N body still contains.
	newPatternSet := make(map[string]bool, len(ctx.NewPatterns))
	for _, pattern := range ctx.NewPatterns {
		newPatternSet[pattern] = true
	}
	removed := ctx.Removed[:0]
	for _, pattern := range ctx.Removed {
		if !newPatternSet[pattern] {
			removed = append(removed, pattern)
		}
	}
	ctx.Removed = removed

	lead.Evidence = strings.TrimSpace(lead.Evidence + "\n" + fmt.Sprintf("machine disassembly refinement: new guard patterns: %s; old guard patterns: %s\nold_disasm:\n%s\nnew_disasm:\n%s", strings.Join(ctx.NewPatterns, ","), strings.Join(ctx.OldPatterns, ","), ctx.OldDisasm, ctx.NewDisasm))
	if ctx.OldGuardDisasm != "" || ctx.NewGuardDisasm != "" {
		lead.Evidence = strings.TrimSpace(lead.Evidence + "\n" + fmt.Sprintf("old_guard_disasm:\n%s\nnew_guard_disasm:\n%s", ctx.OldGuardDisasm, ctx.NewGuardDisasm))
	}
	guardTag := "guard-added"
	confBoost, rankBoost := 0.05, 0.03
	if !ipswAddedHasRealGuard(ctx.Added) && len(ctx.AddedFieldConstraints) == 0 {
		// only "size-exact" (b.eq/b.ne) sites changed: equality/enum dispatch, not a memory-safety
		// guard. Surface the lead but label it honestly and PENALIZE its rank so feature changes do
		// not outrank real bounds/overflow fixes (cf. the ImageIO convertFloatHDR CGColorSpace gate).
		guardTag = "branch-changed"
		confBoost, rankBoost = 0.0, -0.10
	}
	if len(ctx.Removed) > 0 && !ctx.JumpTableLoweringRemoval {
		// REVERSED: N-1 carried a real bounds/overflow/checked-arithmetic guard that N no
		// longer has, confirmed by whole-body pattern counts so register churn cannot fake
		// it. The rulebook ranks a mitigation Apple removed as a high-priority lead, above
		// an added guard: the added-guard case tells you where Apple already fixed
		// something, the removed-guard case tells you where the shipping build is now
		// unprotected. This must win over the branch-changed demotion above, because a pure
		// removal has no added sites at all and would otherwise be scored as a feature
		// change.
		guardTag = "guard-removed"
		confBoost, rankBoost = 0.10, 0.15
		if lead.Metadata == nil {
			lead.Metadata = map[string]string{}
		}
		lead.Metadata["removed_guard_patterns"] = strings.Join(ctx.Removed, ",")
		if ctx.RemovedGuardDisasm != "" {
			lead.Evidence = strings.TrimSpace(lead.Evidence + "\n" + fmt.Sprintf("removed_guard_patterns: %s\nremoved_guard_disasm (present in N-1, absent in N):\n%s", strings.Join(ctx.Removed, ","), ctx.RemovedGuardDisasm))
		}
	}
	if ctx.BenignJumpTableCodegen {
		// The only added guard is the range check the compiler emits when it lowers an if-else
		// comparison chain (bounds-safe by construction via its default fall-through) into a jump
		// table whose cmp/b.hi is REQUIRED codegen. This is the recurring libxpc __xpc_plist_parse_xml
		// 23D8133->23E246 false positive, not a security fix. Structurally mark it and drive it to the
		// bottom so it can never re-surface as a top-yield lead; downstream gates key on the tag/flag.
		guardTag = "codegen-jumptable-benign"
		confBoost, rankBoost = -0.40, -0.40
	}
	if ctx.WatchlistBenignCodegen {
		guardTag = "codegen-watchlist-benign"
		confBoost, rankBoost = -0.45, -0.45
		if lead.Metadata == nil {
			lead.Metadata = map[string]string{}
		}
		lead.Metadata["benign_codegen_watchlist"] = "true"
	}
	if ctx.WatchlistSemanticFalsePositive {
		// A prior cycle falsified this exact hypothesis against exact bytes. Demote it
		// below every live hypothesis and carry the disproof, so the next reader spends
		// zero minutes re-deriving the same verdict; do not delete it, because a later
		// build can still patch the same symbol for a different reason.
		guardTag = "semantic-false-positive-watchlist"
		confBoost, rankBoost = -0.45, -0.45
		if lead.Metadata == nil {
			lead.Metadata = map[string]string{}
		}
		lead.Metadata["semantic_false_positive_watchlist"] = "true"
		if ctx.SemanticFalsePositiveLeadID != "" {
			lead.Metadata["semantic_false_positive_lead_id"] = ctx.SemanticFalsePositiveLeadID
		}
		if ctx.SemanticFalsePositiveWhy != "" {
			lead.Metadata["semantic_false_positive_why"] = ctx.SemanticFalsePositiveWhy
			lead.Evidence = strings.TrimSpace(lead.Evidence + "\n" + fmt.Sprintf("semantic_false_positive_watchlist: hypothesis already disproved under lead %s: %s", ctx.SemanticFalsePositiveLeadID, ctx.SemanticFalsePositiveWhy))
		}
	}
	// Predicate-only class: no guard was added and none was removed, so this is not a
	// memory-safety lead and must not be scored on the guard ladder. Retype it so
	// downstream ranking, triage, and skill routing can key on a structured lead_type
	// instead of guessing from prose, and cap its rank so widening the gate above cannot
	// let authz/state churn crowd out real bounds/overflow leads in -top N.
	predicateOnly := len(ctx.AddedGuardSites) == 0 && len(ctx.AddedFieldConstraints) == 0 && len(ctx.Removed) == 0 && !ctx.PredicateDelta.Empty()
	if predicateOnly {
		lead.LeadType = "patched_predicate"
		guardTag = "authz-state-delta"
		confBoost, rankBoost = 0.0, 0.0
	}
	lead.Tags = dedupeStrings(append(lead.Tags, "machine-disasm-refined", guardTag))
	lead.Confidence = clampFloat(lead.Confidence+confBoost, 0, 0.98)
	lead.Rank = clampFloat(lead.Rank+rankBoost, 0, 1)
	if predicateOnly {
		lead.Rank = minFloat(lead.Rank, predicateOnlyIPSWLeadRankCap)
	}
	ensureMetadata(&lead)
	lead.Metadata["old_vaddr"] = ctx.Change.Old.Address
	lead.Metadata["new_vaddr"] = ctx.Change.New.Address
	lead.Metadata["guard_patterns_old"] = strings.Join(ctx.OldPatterns, ",")
	lead.Metadata["guard_patterns_new"] = strings.Join(ctx.NewPatterns, ",")
	lead.Metadata["guard_patterns_added"] = strings.Join(ctx.Added, ",")
	if len(ctx.AddedFieldConstraints) > 0 {
		lead.Metadata["field_constraints_added"] = strings.Join(ctx.AddedFieldConstraints, ",")
		lead.Evidence = strings.TrimSpace(lead.Evidence + "\nfield_constraints_added: " + strings.Join(ctx.AddedFieldConstraints, ","))
	}
	lead.Metadata["old_guard_disasm"] = ctx.OldGuardDisasm
	lead.Metadata["new_guard_disasm"] = ctx.NewGuardDisasm
	if ctx.BenignJumpTableCodegen {
		lead.Metadata["benign_codegen"] = "if-chain->jump-table"
	}
	// Emit the predicate delta as structured lead fields on every refined change, not
	// only the predicate-only ones: a guard fix that also narrows its authorization
	// predicate should still expose which terms moved.
	if len(ctx.PredicateDelta.AddedTerms) > 0 {
		lead.Metadata["added_predicate_terms"] = strings.Join(ctx.PredicateDelta.AddedTerms, ",")
	}
	if len(ctx.PredicateDelta.RemovedTerms) > 0 {
		lead.Metadata["removed_predicate_terms"] = strings.Join(ctx.PredicateDelta.RemovedTerms, ",")
	}
	if len(ctx.PredicateDelta.AddedCallTargets) > 0 {
		lead.Metadata["added_call_targets"] = strings.Join(ctx.PredicateDelta.AddedCallTargets, ",")
	}
	if len(ctx.PredicateDelta.RemovedCallTargets) > 0 {
		lead.Metadata["removed_call_targets"] = strings.Join(ctx.PredicateDelta.RemovedCallTargets, ",")
	}
	return lead
}

func refineSiblingIPSWLeadWithDisassembly(lead LeadRef, ctx ipswGuardContext, sibling IPSWFunctionFingerprint, siblingDisasm, siblingRelevantDisasm string, siblingPatterns, missing, sharedShape []string) LeadRef {
	triggerHint := headlessTriggerHintForImage(lead.TargetBinary)
	lead.Hypothesis = strings.TrimSpace(lead.Hypothesis + " Machine disassembly shows the patched sibling added " + strings.Join(ctx.Added, ",") + " while this sibling lacks " + strings.Join(missing, ",") + ". " + triggerHint)
	lead.Evidence = strings.TrimSpace(lead.Evidence + "\n" + fmt.Sprintf("machine disassembly refinement: patched_new_vaddr=%s sibling_vaddr=%s missing_guard_patterns=%s data_shape_overlap=%s\npatched_new_disasm:\n%s\nsibling_disasm:\n%s", ctx.Change.New.Address, sibling.Address, strings.Join(missing, ","), strings.Join(sharedShape, ","), ctx.NewDisasm, siblingDisasm))
	if ctx.NewGuardDisasm != "" || siblingRelevantDisasm != "" {
		lead.Evidence = strings.TrimSpace(lead.Evidence + "\n" + fmt.Sprintf("patched_guard_disasm:\n%s\nsibling_relevant_disasm:\n%s", ctx.NewGuardDisasm, siblingRelevantDisasm))
	}
	lead.Tags = dedupeStrings(append(lead.Tags, "machine-disasm-refined", "sibling-lacks-added-guard"))
	for _, pattern := range missing {
		lead.Tags = append(lead.Tags, "missing-"+pattern)
	}
	lead.Tags = dedupeStrings(lead.Tags)
	lead.Confidence = clampFloat(lead.Confidence+0.15, 0, 0.98)
	lead.Rank = clampFloat(lead.Rank+0.08, 0, 1)
	ensureMetadata(&lead)
	lead.Metadata["patched_new_vaddr"] = ctx.Change.New.Address
	lead.Metadata["sibling_vaddr"] = sibling.Address
	lead.Metadata["guard_patterns_added"] = strings.Join(ctx.Added, ",")
	lead.Metadata["sibling_guard_patterns"] = strings.Join(siblingPatterns, ",")
	lead.Metadata["missing_guard_patterns"] = strings.Join(missing, ",")
	lead.Metadata["data_shape_overlap"] = strings.Join(sharedShape, ",")
	lead.Metadata["patched_guard_disasm"] = ctx.NewGuardDisasm
	lead.Metadata["sibling_relevant_disasm"] = siblingRelevantDisasm
	lead.Metadata["headless_trigger_hint"] = triggerHint
	return lead
}

// disassembleIPSWFunction memoizes verified per-function disassembly on disk,
// keyed by the dyld cache identity (path, size, mtime) plus vaddr/symbol/image.
// A drain killed at its deadline therefore keeps every completed function and
// the retry resumes instead of re-spawning thousands of ipsw processes. Only
// successful, already-verified results are stored; errors are never memoized.
func disassembleIPSWFunction(ctx context.Context, toolPath, cachePath string, fn IPSWFunctionFingerprint, input IPSWCrossVersionDiffInput) (string, error) {
	memo := ipswDisasmMemoPath(input.WorkDir, cachePath, fn)
	if memo != "" {
		if data, err := os.ReadFile(memo); err == nil && len(data) > 0 {
			return string(data), nil
		}
	}
	// A parallel prefetch that already ran this exact call hands back its (non-persisted) result once,
	// so the serial stage sees what it would have computed itself and never repeats a failed call.
	if text, err, ok := takePrefetchedDisasm(ctx, cachePath, fn); ok {
		return text, err
	}
	text, _, err := disassembleIPSWFunctionFresh(ctx, toolPath, cachePath, fn, input, memo)
	return text, err
}

// disassembleIPSWFunctionFresh runs the uncached disassembly and persists a non-empty success to memo.
// persisted reports whether the result is now on disk.
func disassembleIPSWFunctionFresh(ctx context.Context, toolPath, cachePath string, fn IPSWFunctionFingerprint, input IPSWCrossVersionDiffInput, memo string) (text string, persisted bool, err error) {
	text, err = disassembleIPSWFunctionUncached(ctx, toolPath, cachePath, fn, input)
	if err == nil && memo != "" && strings.TrimSpace(text) != "" {
		persisted = writeIPSWDisasmMemo(memo, text)
	}
	return text, persisted, err
}

// writeIPSWDisasmMemo writes via a unique temp file and an atomic rename so concurrent writers and
// readers (parallel workers, or another variantdiff process sharing the work dir) never see a torn file.
func writeIPSWDisasmMemo(memo, text string) bool {
	if os.MkdirAll(filepath.Dir(memo), 0o755) != nil {
		return false
	}
	f, err := os.CreateTemp(filepath.Dir(memo), filepath.Base(memo)+".*.tmp")
	if err != nil {
		return false
	}
	tmp := f.Name()
	_, werr := f.WriteString(text)
	cerr := f.Close()
	if werr != nil || cerr != nil || os.Chmod(tmp, 0o644) != nil || os.Rename(tmp, memo) != nil {
		_ = os.Remove(tmp)
		return false
	}
	return true
}

func ipswDisasmMemoPath(workDir, cachePath string, fn IPSWFunctionFingerprint) string {
	if strings.TrimSpace(workDir) == "" {
		return ""
	}
	st, err := os.Stat(cachePath)
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	// Canonicalize so relative and absolute spellings of the same cache share one memo store.
	if abs, aerr := filepath.Abs(cachePath); aerr == nil {
		cachePath = abs
	}
	if real, rerr := filepath.EvalSymlinks(cachePath); rerr == nil {
		cachePath = real
	}
	cacheKey := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d", cachePath, st.Size(), st.ModTime().UnixNano())))
	fnKey := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(fn.Address)) + "|" + fn.Symbol + "|" + fn.Image))
	return filepath.Join(workDir, "cache", "disasm", hex.EncodeToString(cacheKey[:8]), hex.EncodeToString(fnKey[:12])+".txt")
}

func disassembleIPSWFunctionUncached(ctx context.Context, toolPath, cachePath string, fn IPSWFunctionFingerprint, input IPSWCrossVersionDiffInput) (string, error) {
	// Other materializers may leave an empty sidecar after the initial diff
	// admission check. Inspect it at the point ipsw opens the cache as well.
	if err := checkAddr2SymSidecar(ctx, cachePath); err != nil {
		return "", fmt.Errorf("reject empty addr2sym sidecar for %s: %w", cachePath, err)
	}
	timeout := disassemblyCommandTimeout(input.CommandTimeout)
	args := []string{"dsc", "disass", cachePath, "--json", "--quiet"}
	if strings.TrimSpace(fn.Address) != "" {
		args = append(args, "--vaddr", fn.Address)
	} else if strings.TrimSpace(fn.Symbol) != "" {
		if syntheticAddressSymbolHex(strings.TrimSpace(fn.Symbol)) != "" {
			return "", fmt.Errorf("cannot disassemble %s in %s: address-synthesized name with no address is not a public symbol", fn.Symbol, fn.Image)
		}
		args = append(args, "--symbol", fn.Symbol)
		if strings.TrimSpace(fn.Image) != "" {
			args = append(args, "--symbol-image", fn.Image)
		}
	} else {
		return "", fmt.Errorf("cannot disassemble %s: missing address and symbol", fn.Image)
	}
	var output string
	var err error
	if strings.TrimSpace(fn.Address) == "" {
		output, err = runIPSWSymbolCommand(ctx, timeout, toolPath, cachePath, args...)
	} else {
		output, err = runIPSWCommand(ctx, timeout, toolPath, args...)
	}
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(fn.Address) != "" {
		resolved, ok := ipswDisassemblyStartAddress(output)
		if !ok || resolved != strings.ToLower(fn.Address) {
			return "", fmt.Errorf("vaddr %s for %s resolved start %s", fn.Address, fn.Symbol, resolved)
		}
		if err := verifyIPSWVaddrAttribution(ctx, toolPath, cachePath, fn, timeout); err != nil {
			// When the addr2sym sidecar is missing or unbuildable, the vaddr body is
			// already start-address-verified above; that is sufficient provenance.
			// Do NOT fall through to the symbol+image path, which is also a2s-dependent
			// and would fail with the same unavailable error.
			if isA2sUnavailableError(err) {
				return extractIPSWDisassemblyText(output), nil
			}
			// A vaddr can be a valid instruction boundary in a different image (or in
			// the middle of a different symbol). Never publish those bytes. Resolve
			// again through the requested symbol+image pair, which is the authoritative
			// provenance carried by the fingerprint.
			if strings.TrimSpace(fn.Symbol) == "" || strings.TrimSpace(fn.Image) == "" {
				return "", err
			}
			// An address-synthesized name is not a public symbol: the symbol-image lookup
			// can only fail, so do not spend an ipsw invocation proving it again.
			if syntheticAddressSymbolHex(strings.TrimSpace(fn.Symbol)) != "" {
				return "", fmt.Errorf("%w; no symbol-image fallback for address-synthesized name %s", err, fn.Symbol)
			}
			fallback, fallbackErr := runIPSWSymbolCommand(ctx, timeout, toolPath, cachePath,
				"dsc", "disass", cachePath, "--json", "--quiet",
				"--symbol", fn.Symbol, "--symbol-image", fn.Image)
			if fallbackErr != nil {
				return "", fmt.Errorf("%w; symbol-image fallback: %v", err, fallbackErr)
			}
			return extractIPSWDisassemblyText(fallback), nil
		}
	}
	return extractIPSWDisassemblyText(output), nil
}

func disassemblyCommandTimeout(commandTimeout time.Duration) time.Duration {
	if commandTimeout <= 0 || commandTimeout > maxIPSWDisassemblyTimeout {
		return maxIPSWDisassemblyTimeout
	}
	return commandTimeout
}

// a2sUnavailableError signals that `ipsw dyld a2s` could not build or read the
// addr2sym sidecar, not that the attribution mismatched. The caller may fall back
// to the already start-address-verified `--vaddr` disassembly, which is sufficient
// provenance when a2s cannot run.
type a2sUnavailableError struct {
	reason string
}

func (e *a2sUnavailableError) Error() string { return e.reason }

func isA2sUnavailableError(err error) bool {
	var a2sErr *a2sUnavailableError
	return errors.As(err, &a2sErr)
}

func a2sUnavailableReason(text string, underlying error) string {
	reason := "a2s unavailable"
	if underlying != nil {
		reason += ": " + underlying.Error()
	}
	tail := strings.ToLower(tailString(text, 400))
	if tail != "" {
		reason += "; " + tail
	}
	return reason
}

func isA2sUnavailableOutput(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, "failed to read header") ||
		strings.Contains(low, "eof") ||
		strings.Contains(low, "no such file or directory") ||
		strings.TrimSpace(text) == ""
}

func verifyIPSWVaddrAttribution(ctx context.Context, toolPath, cachePath string, fn IPSWFunctionFingerprint, timeout time.Duration) error {
	output, err := runIPSWSymbolCommand(ctx, timeout, toolPath, cachePath, "dyld", "a2s", cachePath, fn.Address)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
			isA2sUnavailableOutput(output) {
			return &a2sUnavailableError{reason: a2sUnavailableReason(output, err)}
		}
		return fmt.Errorf("attribute vaddr %s for %s: %w", fn.Address, fn.Symbol, err)
	}
	if isA2sUnavailableOutput(output) {
		return &a2sUnavailableError{reason: a2sUnavailableReason(output, nil)}
	}
	image, symbol, offset, ok := parseIPSWAddr2SymAttribution(output)
	if !ok {
		return fmt.Errorf("attribute vaddr %s for %s: unparseable a2s output", fn.Address, fn.Symbol)
	}
	if normalizeImageKey(image) != normalizeImageKey(fn.Image) || !attributionSymbolsMatch(symbol, fn.Symbol) || offset != 0 {
		return fmt.Errorf("vaddr %s attribution mismatch: got image=%s symbol=%s offset=%d, want image=%s symbol=%s offset=0",
			fn.Address, image, symbol, offset, fn.Image, fn.Symbol)
	}
	return nil
}

// attributionSymbolsMatch treats address-synthesized names (sub_/func_/loc_<hex>)
// with the same hex as equal: ipsw names unnamed starts func_<hex> while the
// fingerprint carries sub_<hex>.
func attributionSymbolsMatch(got, want string) bool {
	got, want = canonicalSymbol(got), canonicalSymbol(want)
	if got == want {
		return true
	}
	g := syntheticAddressSymbolHex(got)
	return g != "" && g == syntheticAddressSymbolHex(want)
}

// syntheticAddressSymbolHex returns the lower-case hex (leading zeros trimmed) of an
// address-synthesized name (sub_/func_/loc_<hex>), or "" for a real symbol. The fingerprinter
// names unnamed function starts sub_<hex> and ipsw names them func_<hex>; neither is a public
// symbol, so `dsc disass --symbol <name>` can never resolve one (measured 2026-12-13: "public
// symbol sub_1a53acca4 not found in image JavaScriptCore", func_ identical). Real Mach-O symbols
// carry a leading underscore, so "_sub_1000" is a real name, not a synthetic one.
func syntheticAddressSymbolHex(name string) string {
	for _, prefix := range []string{"sub_", "func_", "loc_"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok && rest != "" {
			if _, err := strconv.ParseUint(rest, 16, 64); err == nil {
				return strings.ToLower(strings.TrimLeft(rest, "0"))
			}
		}
	}
	return ""
}

func parseIPSWAddr2SymAttribution(output string) (image, symbol string, offset uint64, ok bool) {
	for _, line := range strings.Split(stripANSI(output), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "•"))
		if idx := strings.Index(line, "dylib="); idx >= 0 {
			value := line[idx+len("dylib="):]
			if end := strings.IndexAny(value, " \t"); end >= 0 {
				value = value[:end]
			}
			image = strings.TrimSpace(value)
			continue
		}
		colon := strings.Index(line, ":")
		plus := strings.LastIndex(line, " + ")
		if colon > 0 && plus <= colon {
			// ipsw omits " + 0" at an exact symbol start: "0x184b68870: func_184b68870".
			if _, _, isAddr := firstHexAddressToken(line[:colon]); isAddr {
				if name := strings.TrimSpace(line[colon+1:]); name != "" {
					symbol, offset = name, 0
				}
			}
			continue
		}
		if colon < 0 || plus <= colon {
			continue
		}
		symbol = strings.TrimSpace(line[colon+1 : plus])
		parsed, err := strconv.ParseUint(strings.TrimSpace(line[plus+3:]), 0, 64)
		if err == nil {
			offset = parsed
		}
	}
	return image, symbol, offset, image != "" && symbol != ""
}

func ipswDisassemblyStartAddress(output string) (string, bool) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(output), &raw); err != nil {
		return "", false
	}
	if len(raw) != 1 {
		return "", false
	}
	for _, instructions := range raw {
		var rows []map[string]any
		if err := json.Unmarshal(instructions, &rows); err != nil || len(rows) == 0 {
			return "", false
		}
		for _, key := range []string{"addr", "address", "vaddr"} {
			switch value := rows[0][key].(type) {
			case float64:
				return fmt.Sprintf("0x%x", uint64(value)), true
			case string:
				normalized, _, ok := firstHexAddressToken(value)
				return normalized, ok
			}
		}
		return "", false
	}
	return "", false
}

func extractIPSWDisassemblyText(output string) string {
	var raw any
	dec := json.NewDecoder(strings.NewReader(output))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return strings.TrimSpace(output)
	}
	var lines []string
	walkDisassemblyJSON(raw, &lines)
	if len(lines) == 0 {
		return strings.TrimSpace(output)
	}
	return strings.Join(dedupeStrings(lines), "\n")
}

func walkDisassemblyJSON(value any, lines *[]string) {
	switch node := value.(type) {
	case map[string]any:
		address := normalizeIPSWDisassemblyAddress(firstString(node, "address", "addr", "vaddr", "pc"))
		text := firstString(node, "disass", "disassembly", "asm", "text", "line")
		mnemonic := firstString(node, "mnemonic", "op", "operation")
		operands := firstString(node, "op_str", "operands", "operand", "args")
		switch {
		case text != "" && strings.ContainsAny(strings.ToLower(text), "abcdefghijklmnopqrstuvwxyz"):
			*lines = append(*lines, formatIPSWDisassemblyLine(address, text))
		case mnemonic != "":
			line := strings.TrimSpace(strings.Join([]string{address + ":", mnemonic, operands}, " "))
			*lines = append(*lines, strings.TrimSpace(strings.TrimPrefix(line, ":")))
		}
		for _, child := range node {
			walkDisassemblyJSON(child, lines)
		}
	case []any:
		for _, child := range node {
			walkDisassemblyJSON(child, lines)
		}
	}
}

func normalizeIPSWDisassemblyAddress(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(address), "0x") {
		return strings.ToLower(address)
	}
	parsed, err := strconv.ParseUint(address, 10, 64)
	if err != nil {
		return address
	}
	return fmt.Sprintf("0x%x", parsed)
}

func formatIPSWDisassemblyLine(address, text string) string {
	text = strings.TrimSpace(text)
	if text == "" || strings.HasPrefix(strings.ToLower(text), "0x") || address == "" {
		return text
	}
	return address + ": " + text
}

func detectIPSWGuardPatterns(disasm string) []string {
	return ipswGuardPatternsFromCounts(detectIPSWGuardPatternCounts(disasm))
}

func ipswGuardPatternsFromCounts(counts map[string]int) []string {
	var patterns []string
	for _, pattern := range ipswGuardPatternOrder() {
		if counts[pattern] > 0 {
			patterns = append(patterns, pattern)
		}
	}
	return patterns
}

// predicateOnlyIPSWLeadRankCap bounds a predicate-only (authz / state-management)
// lead so widening the guard gate cannot let this class crowd out memory-safety
// leads in -top N ranking. It sits above the unrefined byte-hash fallback cap and
// below a refined guard-added/guard-removed lead.
const predicateOnlyIPSWLeadRankCap = 0.55

// predicateSite is one authorization / state-management predicate term: a call whose
// boolean result is immediately consumed by a conditional branch. This is the machine
// shape of "an authorization issue was addressed", "a logic issue was addressed with
// improved state management", and "a permissions issue was addressed" — advisory classes
// that fix a PREDICATE rather than a bounds check and therefore produce zero added and
// zero removed memory-safety guard sites.
//
// The signature is call target plus branch mnemonic and carries no address, so it is
// stable across builds. Because the call target is part of the signature, all three
// real-world shapes register as a delta: a newly added predicate term, an existing call
// whose result is newly branched on, a substituted state source feeding the same
// decision, and a branch-polarity flip (removed term + added term).
type predicateSite struct {
	CallTarget string
	Branch     string
	StartLine  int
	EndLine    int
}

func (s predicateSite) Signature() string { return s.CallTarget + ":" + s.Branch }

// predicateTermDelta is the typed predicate-only signal. Empty() keys on the
// branch-feeding term sets only: gating on any changed call target would admit
// essentially every changed function and destroy the value of the guard gate, so the
// broader call-target delta is carried as structured evidence, not as an admission test.
type predicateTermDelta struct {
	AddedTerms         []string
	RemovedTerms       []string
	AddedCallTargets   []string
	RemovedCallTargets []string
}

func (d predicateTermDelta) Empty() bool {
	return len(d.AddedTerms) == 0 && len(d.RemovedTerms) == 0
}

// predicateBranchMnemonics are the conditional branches that consume a boolean call
// result. b.eq/b.ne only qualify when an intervening cmp tests the return register.
var predicateBranchMnemonics = []string{"cbz", "cbnz", "tbz", "tbnz", "b.eq", "b.ne"}

// predicateCallWindow bounds how far after a call a consuming branch may sit. A wider
// window starts matching unrelated later branches; the return register is dead after the
// next call anyway, which is the real terminator.
const predicateCallWindow = 6

// detectPredicateTermDelta derives the added/removed predicate terms and call targets
// between two disassembly bodies.
func detectPredicateTermDelta(oldDisasm, newDisasm string) predicateTermDelta {
	oldSites := detectPredicateTermSites(oldDisasm)
	newSites := detectPredicateTermSites(newDisasm)
	return predicateTermDelta{
		AddedTerms:         missingPredicateSignatures(newSites, oldSites),
		RemovedTerms:       missingPredicateSignatures(oldSites, newSites),
		AddedCallTargets:   missingCallTargets(newDisasm, oldDisasm),
		RemovedCallTargets: missingCallTargets(oldDisasm, newDisasm),
	}
}

// detectPredicateTermSites finds every call whose return value is tested by a
// conditional branch before the register is clobbered by the next call.
func detectPredicateTermSites(disasm string) []predicateSite {
	lines := splitDisasmLines(disasm)
	if len(lines) == 0 {
		return nil
	}
	var sites []predicateSite
	for i, line := range lines {
		target := predicateCallTarget(line)
		if target == "" {
			continue
		}
		sawReturnCompare := false
		for j := i + 1; j < len(lines) && j <= i+predicateCallWindow; j++ {
			// The return register is dead once another call executes.
			if predicateCallTarget(lines[j]) != "" || isIndirectCallLine(lines[j]) {
				break
			}
			text := strings.ToLower(instructionText(lines[j]))
			if strings.HasPrefix(text, "cmp") && predicateOperandsUseReturnRegister(text) {
				sawReturnCompare = true
				continue
			}
			branch := matchingIPSWBranchMnemonic(lines[j], predicateBranchMnemonics)
			if branch == "" {
				continue
			}
			if branch == "b.eq" || branch == "b.ne" {
				if !sawReturnCompare {
					continue
				}
			} else if !predicateOperandsUseReturnRegister(text) {
				continue
			}
			sites = append(sites, predicateSite{CallTarget: target, Branch: branch, StartLine: i, EndLine: j})
			break
		}
	}
	return sites
}

// predicateCallTarget returns the symbolic target of a direct `bl` call, or "" when the
// line is not a direct call. ObjC selector stubs (`_objc_msgSend$<sel>`) resolve here to
// the selector-bearing symbol the disassembler already prints, so the term names the
// selector rather than a raw address.
func predicateCallTarget(line string) string {
	text := instructionText(line)
	fields := strings.Fields(text)
	if len(fields) < 2 || strings.ToLower(fields[0]) != "bl" {
		return ""
	}
	target := strings.TrimSpace(fields[1])
	target = strings.Trim(target, "\"")
	if target == "" || strings.HasPrefix(target, "0x") || strings.HasPrefix(target, "#") {
		// An unresolved numeric branch target is not a stable cross-build identity.
		return ""
	}
	if idx := strings.Index(target, ";"); idx >= 0 {
		target = strings.TrimSpace(target[:idx])
	}
	if sel := strings.Index(target, "_objc_msgSend$"); sel >= 0 {
		target = target[sel+len("_objc_msgSend$"):]
	}
	return strings.TrimSuffix(target, ":")
}

func isIndirectCallLine(line string) bool {
	text := strings.ToLower(instructionText(line))
	return strings.HasPrefix(text, "blr")
}

// predicateOperandsUseReturnRegister reports whether an instruction tests the AArch64
// return register (x0/w0), which is where a boolean call result lands.
func predicateOperandsUseReturnRegister(text string) bool {
	fields := strings.Fields(text)
	if len(fields) < 2 {
		return false
	}
	for _, operand := range strings.Split(strings.Join(fields[1:], " "), ",") {
		operand = strings.ToLower(strings.TrimSpace(operand))
		operand = strings.Trim(operand, "[]!")
		if operand == "x0" || operand == "w0" {
			return true
		}
	}
	return false
}

// missingPredicateSignatures returns the signatures present in have but absent from want.
func missingPredicateSignatures(have, want []predicateSite) []string {
	if len(have) == 0 {
		return nil
	}
	known := make(map[string]bool, len(want))
	for _, site := range want {
		known[site.Signature()] = true
	}
	var out []string
	for _, site := range have {
		if known[site.Signature()] {
			continue
		}
		out = append(out, site.Signature())
	}
	return dedupeStrings(out)
}

// missingCallTargets returns direct-call targets present in have but absent from want.
func missingCallTargets(haveDisasm, wantDisasm string) []string {
	known := make(map[string]bool)
	for _, line := range splitDisasmLines(wantDisasm) {
		if target := predicateCallTarget(line); target != "" {
			known[target] = true
		}
	}
	var out []string
	for _, line := range splitDisasmLines(haveDisasm) {
		target := predicateCallTarget(line)
		if target == "" || known[target] {
			continue
		}
		out = append(out, target)
	}
	return dedupeStrings(out)
}

func detectIPSWGuardSites(disasm string) []ipswGuardSite {
	lines := splitDisasmLines(disasm)
	if len(lines) == 0 {
		return nil
	}
	var sites []ipswGuardSite
	sites = append(sites, detectIPSWOverflowGuardSites(lines)...)
	sites = append(sites, detectIPSWCompareBranchGuardSites(lines, "bounds-branch", []string{"b.hs", "b.hi", "b.ls", "b.lo", "b.cs", "b.cc", "b.ge", "b.gt", "b.le", "b.lt"})...)
	sites = append(sites, detectIPSWCompareBranchGuardSites(lines, "size-exact", []string{"b.ne", "b.eq"})...)
	sites = append(sites, detectIPSWCheckedArithmeticGuardSites(lines)...)
	sites = append(sites, detectIPSWSymbolGuardSites(lines, "lifetime-retain-release", ipswLifetimeGuardNeedles())...)
	sites = append(sites, detectIPSWSymbolGuardSites(lines, "lock-or-thread-affinity", ipswLockAffinityGuardNeedles())...)
	sites = append(sites, detectIPSWLockAcquireSites(lines)...)
	sites = append(sites, detectIPSWSymbolGuardSites(lines, "type-discriminator-check", ipswTypeGuardNeedles())...)
	sites = append(sites, detectIPSWMemoryInitializationSites(lines)...)
	return sites
}

// detectIPSWMemoryInitializationSites identifies explicit zero-fill operations added
// before a read/copyout. These are security-relevant fix signals even when the
// function is size-stable or shrinks, and therefore belong in the same semantic
// admission path as added bounds and lifetime guards.
func detectIPSWMemoryInitializationSites(lines []string) []ipswGuardSite {
	var sites []ipswGuardSite
	for i, line := range lines {
		mnemonic := instructionMnemonic(line)
		operands := instructionOperands(line)
		switch mnemonic {
		case "str", "stur", "strb", "strh", "stp":
			if len(operands) >= 2 && canonicalARMRegister(operands[0]) == "zr" {
				sites = append(sites, ipswGuardSite{Pattern: "memory-initialization", Signature: "memory-initialization:zero-store:" + mnemonic, StartLine: i, EndLine: i})
			}
		case "movi":
			if len(operands) < 2 || !strings.Contains(strings.ToLower(strings.Join(operands[1:], ",")), "#0") {
				continue
			}
			zeroVector := canonicalARMVectorRegister(operands[0])
			if zeroVector == "" {
				continue
			}
			for j := i + 1; j < len(lines) && j <= i+4; j++ {
				storeMnemonic := instructionMnemonic(lines[j])
				if storeMnemonic != "str" && storeMnemonic != "stur" && storeMnemonic != "stp" {
					continue
				}
				storeOperands := instructionOperands(lines[j])
				if len(storeOperands) >= 2 && canonicalARMVectorRegister(storeOperands[0]) == zeroVector {
					sites = append(sites, ipswGuardSite{Pattern: "memory-initialization", Signature: "memory-initialization:vector-zero-store:" + storeMnemonic, StartLine: i, EndLine: j})
					break
				}
			}
		case "bl", "blr":
			target := strings.ToLower(predicateCallTarget(line))
			isZeroHelper := strings.Contains(target, "bzero") || strings.Contains(target, "calloc")
			if strings.Contains(target, "memset") {
				isZeroHelper = ipswCallArgumentIsImmediate(lines, i, "1", 0)
			}
			if isZeroHelper {
				sites = append(sites, ipswGuardSite{Pattern: "memory-initialization", Signature: "memory-initialization:zero-helper:" + target, StartLine: i, EndLine: i})
			}
		}
	}
	return sites
}

func ipswCallArgumentIsImmediate(lines []string, callLine int, register string, immediate int64) bool {
	for i := callLine - 1; i >= 0 && i >= callLine-4; i-- {
		mnemonic := instructionMnemonic(lines[i])
		operands := instructionOperands(lines[i])
		if len(operands) < 2 || canonicalARMRegister(operands[0]) != register {
			continue
		}
		if mnemonic != "mov" && mnemonic != "movz" {
			return false
		}
		value, ok := armImmediateInt64(operands[1])
		return ok && value == immediate
	}
	return false
}

func canonicalARMVectorRegister(operand string) string {
	register := strings.ToLower(strings.TrimSpace(strings.Split(operand, ".")[0]))
	if len(register) < 2 || !strings.Contains("bhsdqv", register[:1]) {
		return ""
	}
	if _, err := strconv.Atoi(register[1:]); err != nil {
		return ""
	}
	return register[1:]
}

// detectIPSWFieldConstraints returns semantic identities for immediate checks on
// values loaded from object fields. Coarse compare signatures deliberately erase
// registers, but that also erases which field is being validated. Including the
// stable field offset and immediate preserves that distinction without depending
// on symbols, builds, virtual addresses, or register allocation.
func detectIPSWFieldConstraints(disasm string) []string {
	lines := splitDisasmLines(disasm)
	var constraints []string
	for _, site := range detectIPSWGuardSites(disasm) {
		if site.Pattern != "bounds-branch" && site.Pattern != "size-exact" {
			continue
		}
		if site.StartLine < 0 || site.StartLine >= len(lines) {
			continue
		}
		cmpOperands := instructionOperands(lines[site.StartLine])
		if len(cmpOperands) < 2 {
			continue
		}
		comparedRegister := canonicalARMRegister(cmpOperands[0])
		imm := parseIPSWCmpImmediate(lines[site.StartLine])
		if comparedRegister == "" || imm < 0 {
			continue
		}
		for i := site.StartLine - 1; i >= 0 && i >= site.StartLine-4; i-- {
			if ipswInstructionWritesRegister(lines[i], comparedRegister) {
				mnemonic := instructionMnemonic(lines[i])
				if mnemonic != "ldr" && mnemonic != "ldur" && mnemonic != "ldrb" && mnemonic != "ldurb" && mnemonic != "ldrh" && mnemonic != "ldursw" && mnemonic != "ldrsw" {
					break
				}
				operands := instructionOperands(lines[i])
				if len(operands) < 2 || canonicalARMRegister(operands[0]) != comparedRegister {
					break
				}
				base, offset, ok := armMemoryOperandBaseAndOffset(operands, 1)
				if !ok || base == "sp" {
					break
				}
				branch := ""
				if parts := strings.Split(site.Signature, ":"); len(parts) >= 3 {
					branch = parts[2]
				}
				constraints = append(constraints, fmt.Sprintf("offset=0x%x:imm=%d:branch=%s", offset, imm, branch))
				break
			}
		}
	}
	return constraints
}

func addedIPSWFieldConstraints(oldConstraints, newConstraints []string) []string {
	oldCounts := make(map[string]int, len(oldConstraints))
	for _, constraint := range oldConstraints {
		oldCounts[constraint]++
	}
	var added []string
	for _, constraint := range newConstraints {
		if oldCounts[constraint] > 0 {
			oldCounts[constraint]--
			continue
		}
		added = append(added, constraint)
	}
	return dedupeStrings(added)
}

func detectIPSWOverflowGuardSites(lines []string) []ipswGuardSite {
	var sites []ipswGuardSite
	for i, line := range lines {
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "umulh") && !strings.Contains(lower, "smulh") {
			continue
		}
		for j := i; j < len(lines) && j <= i+4; j++ {
			if containsAnyText(strings.ToLower(lines[j]), []string{"cmp", "cbnz", "tbnz", "b.ne", "b.hs", "b.cs", "b.vs"}) {
				sites = append(sites, ipswGuardSite{
					Pattern:   "overflow-high-half",
					Signature: "overflow-high-half:" + instructionMnemonic(line) + ":" + overflowGuardShape(lines[j]),
					StartLine: i,
					EndLine:   j,
				})
				break
			}
		}
	}
	return sites
}

func detectIPSWCompareBranchGuardSites(lines []string, pattern string, branches []string) []ipswGuardSite {
	var sites []ipswGuardSite
	for i, line := range lines {
		if !strings.Contains(strings.ToLower(line), "cmp") {
			continue
		}
		if pattern == "size-exact" && ipswSizeExactComparisonIsBenign(lines, i) {
			continue
		}
		for j := i + 1; j < len(lines) && j <= i+4; j++ {
			branch := matchingIPSWBranchMnemonic(lines[j], branches)
			if branch == "" {
				continue
			}
			sites = append(sites, ipswGuardSite{
				Pattern:   pattern,
				Signature: canonicalIPSWCompareBranchSignature(pattern, line, branch),
				StartLine: i,
				EndLine:   j,
			})
			break
		}
	}
	return sites
}

// canonicalIPSWCompareBranchSignature keeps the compare threshold in the guard
// identity and normalizes equivalent ARM64 condition-code spellings. LLVM freely
// rewrites x <= k as x < k+1 (and the inverse forms) while allocating different
// registers, so raw branch mnemonics create false added/removed guards. Conversely,
// dropping every non-zero immediate makes genuinely different thresholds identical.
func canonicalIPSWCompareBranchSignature(pattern, compareLine, branch string) string {
	shape := compareOperandShape(compareLine)
	branch = strings.ToLower(strings.TrimSpace(branch))
	imm := parseIPSWCmpImmediate(compareLine)
	if imm < 0 {
		// compareOperandShape deliberately erases register identity, so it also erases
		// whether LLVM swapped the two operands. Fold inverse predicates for reg-reg
		// compares onto one representative; otherwise an operand swap manufactures an
		// added/removed guard even though the comparison is unchanged.
		if shape == "reg-reg" {
			switch branch {
			case "b.lt", "b.gt":
				branch = "b.gt"
			case "b.le", "b.ge":
				branch = "b.ge"
			case "b.lo", "b.cc", "b.hi":
				branch = "b.hi"
			case "b.ls", "b.hs", "b.cs":
				branch = "b.hs"
			}
		}
		return pattern + ":" + shape + ":" + branch
	}
	switch branch {
	case "b.ls":
		branch, imm = "b.lo", imm+1
	case "b.hi":
		branch, imm = "b.hs", imm+1
	case "b.ge":
		branch, imm = "b.gt", imm-1
	case "b.lt":
		branch, imm = "b.le", imm-1
	case "b.cs":
		branch = "b.hs"
	case "b.cc":
		branch = "b.lo"
	}
	return fmt.Sprintf("%s:%s:%s:imm=%d", pattern, shape, branch, imm)
}

// ipswSizeExactComparisonIsBenign is the SINGLE list of compare shapes that are
// codegen/teardown rather than a decoded-size equality guard.
//
// It exists because the list was duplicated: detectIPSWCompareBranchGuardSites
// (site level, drives the guard-added tag and the yield row) and
// countIPSWCompareBranchSites (count level, drives guard_patterns_*) each carried
// their own copy of the same disjunction. Adding a suppressor to one and not the
// other silently produces a function whose size-exact COUNT is suppressed while its
// added SITE is not, which still tags the row guard-added and still floats it into
// the queue -- the suppression looks landed and does nothing. Both callers now read
// this one predicate, so a shape can never be benign in one view and a guard in the
// other.
func ipswSizeExactComparisonIsBenign(lines []string, cmpIndex int) bool {
	return ipswComparisonConsumesCASResult(lines, cmpIndex) ||
		ipswComparisonConsumesBlockByrefFlag(lines, cmpIndex) ||
		ipswComparisonConsumesAtomicAddReturn(lines, cmpIndex)
}

// ipswComparisonConsumesCASResult recognizes the canonical ARM64 lock/refcount
// sequence `cas* expected, desired, [address]; cmp expected, #value`. CAS writes
// the observed memory value back to its first operand, so the following equality
// branch validates synchronization state; it is not a decoded-size equality
// guard. Treating it as size-exact repeatedly promoted exception-cleanup thunks
// above real parser diffs.
// ipswCASLookbackWindow bounds how far back a compare may sit from the cas* whose
// result it consumes. WTF's refcount teardown puts the CAS retry pair
// (`cmp expected, observed` + `b.ne <retry>`) between the cas* and the
// last-reference compare, so two intervening lines must be tolerated; three is
// enough headroom and keeps the suppressor from swallowing distant real guards.
const ipswCASLookbackWindow = 3

// ipswInstructionWritesRegister reports whether an instruction redefines reg.
// Flag-setting compares and branches write no general register, so they may sit
// between a cas* and the compare that consumes its result without breaking the
// data dependency.
func ipswInstructionWritesRegister(line, reg string) bool {
	mnemonic := instructionMnemonic(line)
	switch {
	case mnemonic == "cmp", mnemonic == "cmn", mnemonic == "tst", mnemonic == "teq":
		return false
	case strings.HasPrefix(mnemonic, "b"), strings.HasPrefix(mnemonic, "cbz"),
		strings.HasPrefix(mnemonic, "cbnz"), strings.HasPrefix(mnemonic, "tbz"),
		strings.HasPrefix(mnemonic, "tbnz"):
		return false
	}
	operands := instructionOperands(line)
	if len(operands) == 0 {
		return false
	}
	return canonicalARMRegister(operands[0]) == reg
}

// ipswComparisonConsumesCASResult reports whether a size-exact compare is really
// an inlined atomic refcount/lock teardown rather than a decoded-size guard.
//
// On ARM64 `CAS<A><L> <Xs>, <Xt>, [<Xn>]`, Xs is the expected/observed register
// and Xt is the DESIRED value being stored. WTF's tagged refcount teardown
// (ThreadSafeWeakPtrControlBlock::strongDeref and friends) computes the
// decremented count into the DESIRED register and tests THAT for the last
// reference, with the CAS retry pair sitting in between:
//
//	sub  x9, x8, #0x2      ; desired = count-1, tag preserved
//	mov  x11, x8
//	casl x11, x9, [x10]    ; x11 = expected/observed, x9 = desired
//	cmp  x11, x8
//	b.ne <retry>
//	cmp  x9, #0x1          ; last-reference test on the DESIRED value
//
// Accepting only operand 0 and only the strictly adjacent line meant every N
// build that inlined a destructor its N-1 called out of line emitted this
// teardown as an ADDED size-exact guard site and floated the row into the yield
// queue. Register provenance decides this, never the compare immediate:
// RefCounted::deref compares #1 while tagged teardown uses shifted constants.
func ipswComparisonConsumesCASResult(lines []string, cmpIndex int) bool {
	if cmpIndex <= 0 || cmpIndex >= len(lines) {
		return false
	}
	cmpOperands := instructionOperands(lines[cmpIndex])
	if len(cmpOperands) == 0 {
		return false
	}
	cmpRegister := canonicalARMRegister(cmpOperands[0])
	if cmpRegister == "" {
		return false
	}
	for back := 1; back <= ipswCASLookbackWindow && cmpIndex-back >= 0; back++ {
		candidate := lines[cmpIndex-back]
		if strings.HasPrefix(instructionMnemonic(candidate), "cas") {
			casOperands := instructionOperands(candidate)
			for index := 0; index < len(casOperands) && index < 2; index++ {
				if canonicalARMRegister(casOperands[index]) == cmpRegister {
					return true
				}
			}
			return false
		}
		// Anything that redefines the compared register between here and the
		// cas* breaks the dependency: the compare is then a real guard.
		if ipswInstructionWritesRegister(candidate, cmpRegister) {
			return false
		}
	}
	return false
}

// ipswComparisonConsumesAtomicAddReturn recognizes the canonical ARM64 inlined
// refcount deref `ldadd* <value>, <dest>, [addr]; cmp <dest>, #n`. The atomic
// add-return writes the PRE-operation memory value into its destination operand,
// so the following equality branch is a last-reference test feeding a destructor,
// not a decoded-size guard.
//
// Without this, any N build that inlines a destructor its N-1 called out of line
// emits every teardown site (and its landing-pad clones) as an ADDED size-exact
// guard site, tagging the function guard-added/branch-changed. Measured on
// 25F84->25G72 WebCore `NativePromise::ThenCallback::processResult` (432B -> 644B):
// three added sites, all the same inlined `~NativePromiseProducer`, floated the row
// to the top of the unified yield queue at priority 134 / $750k ceiling with no
// security-relevant delta. It is a WTF NativePromise.h header change, so it fans out
// across the template family -- 40 NativePromise, 35 ThenCallback and 50 __ZN3WTF
// rows on that pair alone.
//
// The test is register provenance only, never the compare immediate: RefCounted::deref
// compares #1 but ThreadSafeRefCounted and WeakPtr teardown use other constants. Like
// the CAS helper it is strictly adjacent-line, so it cannot swallow an unrelated
// comparison whose register was redefined in between.
func ipswComparisonConsumesAtomicAddReturn(lines []string, cmpIndex int) bool {
	if cmpIndex <= 0 || cmpIndex >= len(lines) {
		return false
	}
	cmpOperands := instructionOperands(lines[cmpIndex])
	if len(cmpOperands) == 0 {
		return false
	}
	cmpRegister := canonicalARMRegister(cmpOperands[0])
	if cmpRegister == "" {
		return false
	}
	previous := lines[cmpIndex-1]
	// ldadd, ldadda, ldaddl, ldaddal (and their b/h size variants).
	if !strings.HasPrefix(instructionMnemonic(previous), "ldadd") {
		return false
	}
	// LDADD<A><L> <Ws>, <Wt>, [<Xn|SP>] -- Wt (operand index 1) receives the value
	// held in memory BEFORE the add. Only a compare of that destination is teardown.
	atomicOperands := instructionOperands(previous)
	return len(atomicOperands) > 1 && canonicalARMRegister(atomicOperands[1]) == cmpRegister
}

// ipswComparisonConsumesBlockByrefFlag recognizes an Objective-C __block BOOL
// state read: load the byref forwarding pointer, byte-load the local flag, then
// compare it. That equality controls block-local flow, not decoded input size.
func ipswComparisonConsumesBlockByrefFlag(lines []string, cmpIndex int) bool {
	if cmpIndex <= 0 || cmpIndex >= len(lines) {
		return false
	}
	cmpOperands := instructionOperands(lines[cmpIndex])
	if len(cmpOperands) == 0 {
		return false
	}
	cmpRegister := canonicalARMRegister(cmpOperands[0])
	if cmpRegister == "" {
		return false
	}
	byteLoadIndex, forwardedRegister := ipswByteLoadDefiningRegister(lines, cmpIndex, cmpRegister)
	if byteLoadIndex < 0 || forwardedRegister == "" {
		return false
	}
	ptrLoadIndex, ptrBase, ptrOffset, ptrOffsetOK := ipswPointerLoadDefiningRegister(lines, byteLoadIndex, forwardedRegister)
	if ptrLoadIndex < 0 {
		return false
	}
	if ptrBase == "sp" && ptrOffsetOK {
		stackBase := ptrOffset - 0x8
		return stackBase >= 0 &&
			ipswHasStackBlockByrefInit(lines, ptrLoadIndex, stackBase) &&
			ipswHasBlockObjectDispose(lines, cmpIndex, stackBase)
	}
	return ptrOffsetOK && ptrOffset == 0x8 && ipswHasBlockObjectDispose(lines, cmpIndex, -1)
}

func ipswByteLoadDefiningRegister(lines []string, cmpIndex int, wantRegister string) (int, string) {
	for i := cmpIndex - 1; i >= 0 && i >= cmpIndex-4; i-- {
		mnemonic := instructionMnemonic(lines[i])
		if mnemonic != "ldrb" && mnemonic != "ldurb" {
			continue
		}
		operands := instructionOperands(lines[i])
		if len(operands) < 2 || canonicalARMRegister(operands[0]) != wantRegister {
			continue
		}
		base, _, _ := armMemoryOperandBaseAndOffset(operands, 1)
		baseRegister := canonicalARMRegister(base)
		if baseRegister == "" {
			continue
		}
		return i, baseRegister
	}
	return -1, ""
}

func ipswPointerLoadDefiningRegister(lines []string, beforeIndex int, wantRegister string) (int, string, int64, bool) {
	for i := beforeIndex - 1; i >= 0 && i >= beforeIndex-6; i-- {
		mnemonic := instructionMnemonic(lines[i])
		if mnemonic != "ldr" && mnemonic != "ldur" {
			continue
		}
		operands := instructionOperands(lines[i])
		if len(operands) < 2 || canonicalARMRegister(operands[0]) != wantRegister {
			continue
		}
		base, offset, offsetOK := armMemoryOperandBaseAndOffset(operands, 1)
		return i, base, offset, offsetOK
	}
	return -1, "", 0, false
}

func ipswHasStackBlockByrefInit(lines []string, beforeIndex int, stackBase int64) bool {
	start := beforeIndex - 16
	if start < 0 {
		start = 0
	}
	hasByrefHeader := false
	hasFlagInit := false
	for i := start; i < beforeIndex; i++ {
		operands := instructionOperands(lines[i])
		switch instructionMnemonic(lines[i]) {
		case "stp":
			if len(operands) < 3 || (operands[0] != "xzr" && operands[1] != "xzr") {
				continue
			}
			base, offset, ok := armMemoryOperandBaseAndOffset(operands, 2)
			if ok && base == "sp" && offset == stackBase {
				hasByrefHeader = true
			}
		case "strb", "sturb":
			if len(operands) < 2 || operands[0] != "wzr" {
				continue
			}
			base, offset, ok := armMemoryOperandBaseAndOffset(operands, 1)
			if ok && base == "sp" && offset == stackBase+0x18 {
				hasFlagInit = true
			}
		}
	}
	return hasByrefHeader && hasFlagInit
}

func ipswHasBlockObjectDispose(lines []string, cmpIndex int, stackBase int64) bool {
	start := cmpIndex - 4
	if start < 0 {
		start = 0
	}
	end := cmpIndex + 16
	if end >= len(lines) {
		end = len(lines) - 1
	}
	for i := start; i <= end; i++ {
		if !strings.Contains(strings.ToLower(lines[i]), "block_object_dispose") {
			continue
		}
		if stackBase < 0 {
			return true
		}
		for j := i - 4; j < i; j++ {
			if j < start {
				continue
			}
			operands := instructionOperands(lines[j])
			if instructionMnemonic(lines[j]) != "add" || len(operands) < 3 {
				continue
			}
			offset, ok := armImmediateInt64(operands[2])
			if operands[0] == "x0" && operands[1] == "sp" && ok && offset == stackBase {
				return true
			}
		}
	}
	return false
}

func armMemoryOperandBaseAndOffset(operands []string, start int) (string, int64, bool) {
	if start < 0 || start >= len(operands) {
		return "", 0, false
	}
	text := strings.Join(operands[start:], ",")
	open := strings.Index(text, "[")
	close := strings.Index(text, "]")
	if open < 0 || close <= open {
		return "", 0, false
	}
	parts := strings.Split(text[open+1:close], ",")
	if len(parts) == 0 {
		return "", 0, false
	}
	base := strings.ToLower(strings.TrimSpace(parts[0]))
	if len(parts) < 2 {
		return base, 0, false
	}
	offset, ok := armImmediateInt64(parts[1])
	return base, offset, ok
}

func armImmediateInt64(value string) (int64, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.Trim(value, "[]")
	value = strings.TrimPrefix(value, "#")
	if value == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(value, 0, 64)
	return n, err == nil
}

func instructionOperands(line string) []string {
	text := instructionText(line)
	fields := strings.Fields(text)
	if len(fields) < 2 {
		return nil
	}
	rest := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
	parts := strings.Split(rest, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if operand := strings.ToLower(strings.TrimSpace(part)); operand != "" {
			out = append(out, operand)
		}
	}
	return out
}

func canonicalARMRegister(operand string) string {
	operand = strings.ToLower(strings.TrimSpace(operand))
	if !isARMRegisterOperand(operand) || operand == "sp" {
		return ""
	}
	if operand == "xzr" || operand == "wzr" {
		return "zr"
	}
	return operand[1:]
}

// --- constant-folded call argument (Apple security-fix idiom) ---
//
// A recurring Apple fix shape is not "add a bounds check" but "stop passing a
// wrong offset; pass the constant". CVE-2026-43740 (JavaScriptCore
// JSC::Yarr::YarrGenerator<...>::matchBackreference, 25F80 0x1a3b3a6a0 ->
// 25F84 0x1a3b4ada8) is the reference instance: N-1 computed the first argument
// as `ldr w8,[x25,#0x78]; ldr w9,[x22,#0x28]; subs w1,w8,w9; b.lo <Checked<>
// underflow trap>` before `bl readCharacter`, and N replaced the whole
// computation with `mov w1, #0`.
//
// Under the guard-family vocabulary alone that diff is invisible: the compare
// detectors key on a literal `cmp`, so the `subs`/`b.lo` trap is not a site at
// all, whole-body guard counts are byte-identical (bounds-branch 2, size-exact 5
// on both sides), no field constraint moved and the predicate delta is empty --
// so the change is dropped by the "no added guard, no removed guard, no
// predicate" gate before it can ever be ranked, and the row-scoped
// 25F80__25F84 JavaScriptCore diff emitted zero Yarr leads.
//
// detectIPSWCallArgConstantSites gives every direct call a register-free
// constant-argument fingerprint: which ARM64 argument INDEXES the call site
// materializes from an immediate, and with which value. Register allocation is
// erased, so ordinary codegen churn cannot manufacture a delta, and the
// immediate is normalized numerically so `#0x6` and `#6` are one identity.
func detectIPSWCallArgConstantSites(lines []string) []ipswGuardSite {
	var sites []ipswGuardSite
	for i := range lines {
		if instructionMnemonic(lines[i]) != "bl" {
			continue
		}
		constants := map[int]string{}
		resolved := map[int]bool{}
		start := i
		for j := i - 1; j >= 0 && j >= i-ipswCallArgProvenanceWindow; j-- {
			mnemonic := instructionMnemonic(lines[j])
			// Argument registers cannot survive an earlier call or a return, so the
			// previous control-transfer is the honest provenance boundary.
			if mnemonic == "bl" || mnemonic == "blr" || mnemonic == "ret" || mnemonic == "retab" || mnemonic == "retaa" {
				break
			}
			operands := instructionOperands(lines[j])
			if len(operands) < 2 {
				continue
			}
			idx := ipswARMArgumentRegisterIndex(operands[0])
			if idx < 0 || resolved[idx] {
				continue
			}
			// The FIRST writer found walking backwards is the LAST writer in program
			// order, so an earlier `mov` cannot masquerade as the argument's source
			// once a computation has already claimed that index.
			resolved[idx] = true
			if mnemonic != "mov" {
				continue
			}
			source := strings.TrimSpace(operands[1])
			value, ok := ipswNormalizedImmediate(source)
			if !ok {
				continue
			}
			constants[idx] = value
			start = j
		}
		if len(constants) < ipswMinConstantCallArgs {
			continue
		}
		sites = append(sites, ipswGuardSite{
			Pattern:   ipswConstantFoldedCallArgPattern,
			Signature: ipswCallArgConstantSignature(constants),
			StartLine: start,
			EndLine:   i,
		})
	}
	return sites
}

const (
	ipswConstantFoldedCallArgPattern = "constant-folded-call-arg"
	// ipswCallArgProvenanceWindow bounds the backward walk that resolves where a
	// call's argument registers came from.
	ipswCallArgProvenanceWindow = 10
	// ipswMinConstantCallArgs keeps the fingerprint anchored: a lone `mov w0,#0`
	// before a call is ubiquitous and carries no identity, so a site needs at least
	// two immediate-materialized argument indexes to be a comparable shape.
	ipswMinConstantCallArgs = 2
)

// ipswARMArgumentRegisterIndex returns the ARM64 argument-register index (0-7)
// for x0-x7/w0-w7 and -1 for anything else. It is deliberately stricter than
// canonicalARMRegister, which also canonicalizes vector/float registers whose
// numbering would otherwise collide with the integer argument registers.
func ipswARMArgumentRegisterIndex(operand string) int {
	operand = strings.ToLower(strings.TrimSpace(operand))
	if len(operand) != 2 {
		return -1
	}
	if operand[0] != 'x' && operand[0] != 'w' {
		return -1
	}
	if operand[1] < '0' || operand[1] > '7' {
		return -1
	}
	return int(operand[1] - '0')
}

// ipswNormalizedImmediate maps an immediate operand (or a zero register) to a
// build-stable decimal identity so hex/decimal spelling differences between
// disassembly runs cannot fake a changed constant.
func ipswNormalizedImmediate(operand string) (string, bool) {
	operand = strings.ToLower(strings.TrimSpace(operand))
	if operand == "wzr" || operand == "xzr" {
		return "0", true
	}
	if !strings.HasPrefix(operand, "#") {
		return "", false
	}
	text := strings.TrimSpace(strings.TrimPrefix(operand, "#"))
	if text == "" {
		return "", false
	}
	if value, err := strconv.ParseInt(text, 0, 64); err == nil {
		return strconv.FormatInt(value, 10), true
	}
	if value, err := strconv.ParseUint(text, 0, 64); err == nil {
		return strconv.FormatUint(value, 10), true
	}
	return "", false
}

func ipswCallArgConstantSignature(constants map[int]string) string {
	indexes := make([]int, 0, len(constants))
	for idx := range constants {
		indexes = append(indexes, idx)
	}
	sort.Ints(indexes)
	parts := make([]string, 0, len(indexes))
	for _, idx := range indexes {
		parts = append(parts, fmt.Sprintf("a%d=%s", idx, constants[idx]))
	}
	return ipswConstantFoldedCallArgPattern + ":" + strings.Join(parts, ",")
}

func ipswCallArgConstantsFromSignature(signature string) map[int]string {
	prefix := ipswConstantFoldedCallArgPattern + ":"
	if !strings.HasPrefix(signature, prefix) {
		return nil
	}
	constants := map[int]string{}
	for _, part := range strings.Split(strings.TrimPrefix(signature, prefix), ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || !strings.HasPrefix(key, "a") {
			continue
		}
		idx, err := strconv.Atoi(strings.TrimPrefix(key, "a"))
		if err != nil {
			continue
		}
		constants[idx] = value
	}
	return constants
}

// addedIPSWConstantFoldedCallArgSites returns the N call sites where an argument
// that N-1 COMPUTED is now materialized from an immediate, with every other
// constant argument of that call unchanged.
//
// The strict-superset rule is what separates the fix idiom from ordinary
// constant churn: a call whose constant merely CHANGES value (a1=1 -> a1=2)
// shares an argument index with a disagreeing value, matches no N-1 site, and is
// not emitted. Only a call whose N-1 constant set is a proper subset of its N
// constant set -- i.e. an argument gained a constant it did not have -- is a
// fold. Nothing here is keyed to a symbol, image, build, or address.
func addedIPSWConstantFoldedCallArgSites(oldDisasm, newDisasm string) []ipswGuardSite {
	newSites := detectIPSWCallArgConstantSites(splitDisasmLines(newDisasm))
	if len(newSites) == 0 {
		return nil
	}
	oldSites := detectIPSWCallArgConstantSites(splitDisasmLines(oldDisasm))
	if len(oldSites) == 0 {
		return nil
	}
	oldConstants := make([]map[int]string, 0, len(oldSites))
	oldSignatures := make(map[string]bool, len(oldSites))
	for _, site := range oldSites {
		oldSignatures[site.Signature] = true
		oldConstants = append(oldConstants, ipswCallArgConstantsFromSignature(site.Signature))
	}
	var added []ipswGuardSite
	seen := make(map[string]bool, len(newSites))
	for _, site := range newSites {
		if oldSignatures[site.Signature] || seen[site.Signature] {
			continue
		}
		constants := ipswCallArgConstantsFromSignature(site.Signature)
		if len(constants) == 0 {
			continue
		}
		for _, prior := range oldConstants {
			if len(prior) >= len(constants) {
				continue
			}
			subset := true
			for idx, value := range prior {
				if constants[idx] != value {
					subset = false
					break
				}
			}
			if !subset {
				continue
			}
			seen[site.Signature] = true
			added = append(added, site)
			break
		}
	}
	return added
}

func detectIPSWCheckedArithmeticGuardSites(lines []string) []ipswGuardSite {
	var sites []ipswGuardSite
	for i, line := range lines {
		if containsAnyText(strings.ToLower(line), []string{"__os_mul_overflow", "os_mul_overflow", "safeint", "checked"}) {
			sites = append(sites, ipswGuardSite{
				Pattern:   "checked-arithmetic-helper",
				Signature: "checked-arithmetic-helper:" + checkedArithmeticHelperShape(line),
				StartLine: i,
				EndLine:   i,
			})
		}
	}
	return sites
}

func detectIPSWSymbolGuardSites(lines []string, pattern string, needles []string) []ipswGuardSite {
	var sites []ipswGuardSite
	for i, line := range lines {
		if shape := ipswSymbolGuardShape(line, needles); shape != "" {
			sites = append(sites, ipswGuardSite{
				Pattern:   pattern,
				Signature: pattern + ":" + shape,
				StartLine: i,
				EndLine:   i,
			})
		}
	}
	return sites
}

func addedIPSWGuardSites(oldSites, newSites []ipswGuardSite) []ipswGuardSite {
	oldCounts := guardSiteSignatureCounts(oldSites)
	var added []ipswGuardSite
	for _, site := range newSites {
		if oldCounts[site.Signature] > 0 {
			oldCounts[site.Signature]--
			continue
		}
		added = append(added, site)
	}
	return added
}

// removedIPSWGuardSites returns the guard sites the N-1 body had that the N body no
// longer has. It is the exact mirror of addedIPSWGuardSites, and it exists because
// every guard helper in this file walked newSites only: a function whose bounds check
// Apple DELETED produced zero added sites, so it was dropped before scoring. On a
// major-version bump that is the dominant shape, since refactors lose checks more
// often than they gain them.
func removedIPSWGuardSites(oldSites, newSites []ipswGuardSite) []ipswGuardSite {
	newCounts := guardSiteSignatureCounts(newSites)
	var removed []ipswGuardSite
	for _, site := range oldSites {
		if newCounts[site.Signature] > 0 {
			newCounts[site.Signature]--
			continue
		}
		removed = append(removed, site)
	}
	return removed
}

// realRemovedIPSWGuardPatterns narrows removed sites to the ones worth a lead. Two
// filters, both required:
//
//   - the pattern must be a genuine memory-safety guard family, never "size-exact"
//     equality dispatch, matching the bar ipswAddedHasRealGuard applies to additions;
//   - the whole-body count for that pattern must actually drop between N-1 and N. A
//     guard recompiled with different registers keeps its family but changes its site
//     signature, so signature-level removal alone fires on ordinary codegen churn —
//     which a new major-version toolchain produces in bulk.
func realRemovedIPSWGuardPatterns(removedSites []ipswGuardSite, oldCounts, newCounts map[string]int) []string {
	var out []string
	for _, pattern := range ipswGuardPatternsFromSites(removedSites) {
		if !ipswGuardPatternIsRealGuard(pattern) {
			continue
		}
		if newCounts[pattern] >= oldCounts[pattern] {
			continue
		}
		out = append(out, pattern)
	}
	return dedupeStrings(out)
}

// ipswRemovedGuardIsJumpTableLowering reports whether a vanished bounds-branch is only
// the inverse of the benign if-chain->jump-table artifact: N-1 dispatched through a
// jump table whose cmp/b.hi range check is REQUIRED codegen, and N lowered the same
// switch back to a comparison chain that is bounds-safe by construction. Nothing was
// un-protected. This reuses the added-side classifier with the builds swapped, so the
// two directions cannot drift apart.
func ipswRemovedGuardIsJumpTableLowering(removedSites []ipswGuardSite, oldDisasm, newDisasm string) bool {
	return ipswAddedGuardIsBenignJumpTableCodegen(removedSites, newDisasm, oldDisasm)
}

func missingIPSWAddedGuardSitePatterns(addedSites, siblingSites []ipswGuardSite) []string {
	siblingCounts := guardSiteSignatureCounts(siblingSites)
	var missing []string
	for _, site := range addedSites {
		if siblingCounts[site.Signature] > 0 {
			siblingCounts[site.Signature]--
			continue
		}
		missing = append(missing, site.Pattern)
	}
	return dedupeStrings(missing)
}

func ipswGuardPatternsFromSites(sites []ipswGuardSite) []string {
	var patterns []string
	for _, ordered := range ipswGuardPatternOrder() {
		for _, site := range sites {
			if site.Pattern == ordered {
				patterns = append(patterns, ordered)
				break
			}
		}
	}
	return patterns
}

func guardSiteSignatureCounts(sites []ipswGuardSite) map[string]int {
	counts := make(map[string]int, len(sites))
	for _, site := range sites {
		if site.Signature != "" {
			counts[site.Signature]++
		}
	}
	return counts
}

func matchingIPSWBranchMnemonic(line string, branches []string) string {
	mnemonic := instructionMnemonic(line)
	for _, branch := range branches {
		if mnemonic == branch {
			return branch
		}
	}
	return ""
}

func instructionMnemonic(line string) string {
	text := instructionText(line)
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return ""
	}
	return strings.ToLower(strings.Trim(fields[0], ",:;"))
}

func instructionText(line string) string {
	line = strings.TrimSpace(line)
	if idx := strings.Index(line, ":"); idx >= 0 {
		line = strings.TrimSpace(line[idx+1:])
	}
	return stripARM64RawByteColumn(line)
}

// stripARM64RawByteColumn removes the raw-encoding column that `ipsw dsc disass`
// prints in its default (non-`--json`) mode:
//
//	0x1a94c9108:  49 fd ab c8   casl	x11, x9, [x10]
//
// Every mnemonic/operand helper in this package is built on instructionText, so
// without this the first field parses as "49" and EVERY guard suppressor silently
// fails open: the CAS/atomic-refcount teardown is no longer recognized and its
// compare is re-counted as an added size-exact guard -- exactly the false
// guard-added lead class 63a3ce48 and the CAS desired-operand fix exist to kill.
// The failure is also ASYMMETRIC: the site view resolves the branch by exact
// mnemonic and collapses to zero sites, while the count view substring-matches
// the branch and keeps counting, so the two views disagree precisely where
// TestSizeExactSiteAndCountViewsAgreeOnBenignShapes asserts they cannot.
// Measured on work/leads/ipsw-cross-version-diff_macos_ipswxd-ff47da765be70f79
// evidence: size-exact count=3/3/4 against sites=0/0/0 on the same three files.
//
// arm64 instructions are fixed 32-bit, so the column is exactly four 2-hex-digit
// tokens followed by the mnemonic. Requiring all four (and a surviving mnemonic)
// keeps a real 2-character mnemonic from ever being eaten.
func stripARM64RawByteColumn(text string) string {
	const arm64InstructionBytes = 4
	fields := strings.Fields(text)
	if len(fields) <= arm64InstructionBytes {
		return text
	}
	for i := 0; i < arm64InstructionBytes; i++ {
		if !isTwoDigitHexByte(fields[i]) {
			return text
		}
	}
	if isTwoDigitHexByte(fields[arm64InstructionBytes]) {
		// A fifth byte-shaped token means this is not the fixed-width arm64
		// encoding column; leave the line untouched rather than guess.
		return text
	}
	return strings.Join(fields[arm64InstructionBytes:], " ")
}

func isTwoDigitHexByte(token string) bool {
	if len(token) != 2 {
		return false
	}
	for _, r := range token {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

func compareOperandShape(line string) string {
	text := instructionText(line)
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return "unknown"
	}
	rest := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
	operands := strings.Split(rest, ",")
	if len(operands) < 2 {
		return "unknown"
	}
	return operandShape(operands[0]) + "-" + operandShape(operands[1])
}

func operandShape(operand string) string {
	operand = strings.ToLower(strings.TrimSpace(operand))
	operand = strings.Trim(operand, "[]")
	switch {
	case operand == "":
		return "empty"
	case strings.HasPrefix(operand, "#0x0") || operand == "#0":
		return "imm0"
	case strings.HasPrefix(operand, "#"):
		return "imm"
	case isARMRegisterOperand(operand):
		return "reg"
	case strings.Contains(operand, "["):
		return "mem"
	default:
		return "other"
	}
}

func isARMRegisterOperand(operand string) bool {
	if operand == "xzr" || operand == "wzr" || operand == "sp" {
		return true
	}
	if len(operand) < 2 {
		return false
	}
	prefix := operand[0]
	if prefix != 'x' && prefix != 'w' {
		return false
	}
	for _, r := range operand[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func overflowGuardShape(line string) string {
	mnemonic := instructionMnemonic(line)
	if mnemonic == "cmp" {
		return "cmp-" + compareOperandShape(line)
	}
	if mnemonic != "" {
		return mnemonic
	}
	return "unknown"
}

func checkedArithmeticHelperShape(line string) string {
	lower := strings.ToLower(line)
	for _, helper := range []string{"__os_mul_overflow", "os_mul_overflow", "safeint", "checked"} {
		if strings.Contains(lower, helper) {
			return helper
		}
	}
	return "helper"
}

func ipswSymbolGuardShape(line string, needles []string) string {
	lower := strings.ToLower(line)
	for _, needle := range needles {
		if strings.Contains(lower, needle) {
			return compactDisasmSignalToken(needle)
		}
	}
	return ""
}

func compactDisasmSignalToken(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	lastDash := false
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case !lastDash:
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func ipswLifetimeGuardNeedles() []string {
	return []string{
		"weakptr",
		"checkedptr",
		"refptr",
		"refcount",
		"protectedthis",
		"adoptref",
		"ensureprotected",
		"releasesoon",
		"deref",
		"_objc_retain",
		"_objc_release",
		"retain",
		"release",
	}
}

func ipswLockAffinityGuardNeedles() []string {
	return []string{
		"lockholder",
		"locker<",
		"os_unfair_lock",
		"pthread_mutex",
		"wtf::lock",
		"assertismainthread",
		"ismainthread",
		"dispatch_assert_queue",
		"workqueue",
	}
}

func ipswLockAcquireCallNeedles() []string {
	return []string{
		"wtf4lock8lockslow", "wtf4lock10unlockslow",
		"wtf4lock4lock", "wtf4lock6unlock",
	}
}

// detectIPSWLockAcquireSites keeps the race-fix signal separate from generic
// CAS/refcount churn. A symbolic WTF::Lock call is sufficient; inline atomics
// require an acquire and release CAS on the same memory base.
func detectIPSWLockAcquireSites(lines []string) []ipswGuardSite {
	sites := detectIPSWSymbolGuardSites(lines, "lock-acquire", ipswLockAcquireCallNeedles())
	acquire := make(map[string]int)
	for i, line := range lines {
		mnemonic := instructionMnemonic(line)
		if mnemonic != "casab" && mnemonic != "casalb" && mnemonic != "caslb" {
			continue
		}
		operands := instructionOperands(line)
		if len(operands) < 3 {
			continue
		}
		base := strings.Trim(strings.TrimSpace(operands[len(operands)-1]), "[]!")
		base = canonicalARMRegister(base)
		if base == "" {
			continue
		}
		if mnemonic == "casab" || mnemonic == "casalb" {
			acquire[base] = i
			continue
		}
		if start, ok := acquire[base]; ok {
			sites = append(sites, ipswGuardSite{Pattern: "lock-acquire", Signature: "lock-acquire:paired-cas:" + base, StartLine: start, EndLine: i})
		}
	}
	return sites
}

func ipswTypeGuardNeedles() []string {
	return []string{
		"dynamicdowncast",
		"checkeddynamicdowncast",
		"checkeddowncast",
		"jsdynamiccast",
		"jscast",
		"structureid",
		"classinfo",
		"typeinfo",
		"isa<",
		"is<",
	}
}

func detectIPSWGuardPatternCounts(disasm string) map[string]int {
	lines := splitDisasmLines(disasm)
	counts := make(map[string]int)
	counts["overflow-high-half"] = countIPSWOverflowHighHalfGuardSites(lines)
	counts["bounds-branch"] = countIPSWCompareBranchSites(lines, []string{"b.hs", "b.hi", "b.ls", "b.lo", "b.cs", "b.cc", "b.ge", "b.gt", "b.le", "b.lt"}, false)
	counts["size-exact"] = countIPSWCompareBranchSites(lines, []string{"b.ne", "b.eq"}, true)
	counts["checked-arithmetic-helper"] = countIPSWCheckedArithmeticHelperSites(lines)
	counts["lifetime-retain-release"] = len(detectIPSWSymbolGuardSites(lines, "lifetime-retain-release", ipswLifetimeGuardNeedles()))
	counts["lock-or-thread-affinity"] = len(detectIPSWSymbolGuardSites(lines, "lock-or-thread-affinity", ipswLockAffinityGuardNeedles()))
	counts["lock-acquire"] = len(detectIPSWLockAcquireSites(lines))
	counts["type-discriminator-check"] = len(detectIPSWSymbolGuardSites(lines, "type-discriminator-check", ipswTypeGuardNeedles()))
	counts["memory-initialization"] = len(detectIPSWMemoryInitializationSites(lines))
	for pattern, count := range counts {
		if count <= 0 {
			delete(counts, pattern)
		}
	}
	return counts
}

func ipswGuardPatternOrder() []string {
	return []string{"overflow-high-half", "bounds-branch", "size-exact", "checked-arithmetic-helper", "lifetime-retain-release", "lock-or-thread-affinity", "lock-acquire", "type-discriminator-check", "memory-initialization", ipswConstantFoldedCallArgPattern}
}

func countIPSWOverflowHighHalfGuardSites(lines []string) int {
	count := 0
	for i, line := range lines {
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "umulh") && !strings.Contains(lower, "smulh") {
			continue
		}
		for j := i; j < len(lines) && j <= i+4; j++ {
			if containsAnyText(strings.ToLower(lines[j]), []string{"cmp", "cbnz", "tbnz", "b.ne", "b.hs", "b.cs", "b.vs"}) {
				count++
				break
			}
		}
	}
	return count
}

// countIPSWCompareBranchSites is the COUNT view of the same guard sites
// detectIPSWCompareBranchGuardSites enumerates, so it is defined as that
// detector rather than as a second copy of the walk.
//
// The two views used to be independent loops that differed in two ways: the
// count view resolved the branch by SUBSTRING (`containsAnyText`) while the site
// view resolved it by EXACT MNEMONIC, and each carried its own copy of the
// suppression condition. 63a3ce48 fixed the second half by hoisting the
// suppression into ipswSizeExactComparisonIsBenign, but a shared predicate
// cannot keep two different walks in agreement -- a function whose size-exact
// COUNT is suppressed while its added SITE still tags the row guard-added floats
// into the queue with the suppression looking landed and changing nothing.
// Sharing the walk makes that drift structurally impossible instead of merely
// test-asserted, and it removes the substring branch match (a branch-target
// symbol containing "b.lt"/"b.eq" used to be counted as a guard).
func countIPSWCompareBranchSites(lines []string, branches []string, excludeCASResults bool) int {
	pattern := "bounds-branch"
	if excludeCASResults {
		pattern = "size-exact"
	}
	return len(detectIPSWCompareBranchGuardSites(lines, pattern, branches))
}

func countIPSWCheckedArithmeticHelperSites(lines []string) int {
	count := 0
	for _, line := range lines {
		if containsAnyText(strings.ToLower(line), []string{"__os_mul_overflow", "os_mul_overflow", "safeint", "checked"}) {
			count++
		}
	}
	return count
}

func extractIPSWGuardEvidence(disasm string, patterns []string) string {
	lines := splitDisasmLines(disasm)
	if len(lines) == 0 || len(patterns) == 0 {
		return ""
	}
	selected := make(map[int]bool)
	for _, pattern := range patterns {
		switch pattern {
		case "overflow-high-half":
			for i, line := range lines {
				lower := strings.ToLower(line)
				if strings.Contains(lower, "umulh") || strings.Contains(lower, "smulh") {
					addDisasmLineWindow(selected, len(lines), i, 0, 4)
				}
			}
		case "bounds-branch":
			selectCompareBranchEvidence(lines, selected, []string{"b.hs", "b.hi", "b.ls", "b.lo", "b.cs", "b.cc", "b.ge", "b.gt", "b.le", "b.lt"})
		case "size-exact":
			selectCompareBranchEvidence(lines, selected, []string{"b.ne", "b.eq"})
		case "checked-arithmetic-helper":
			for i, line := range lines {
				if containsAnyText(strings.ToLower(line), []string{"__os_mul_overflow", "os_mul_overflow", "safeint", "checked"}) {
					addDisasmLineWindow(selected, len(lines), i, 0, 2)
				}
			}
		case "lifetime-retain-release":
			selectSymbolGuardEvidence(lines, selected, ipswLifetimeGuardNeedles())
		case "lock-or-thread-affinity":
			selectSymbolGuardEvidence(lines, selected, ipswLockAffinityGuardNeedles())
		case "lock-acquire":
			for _, site := range detectIPSWLockAcquireSites(lines) {
				addDisasmLineWindow(selected, len(lines), site.StartLine, 0, site.EndLine-site.StartLine+1)
			}
		case "type-discriminator-check":
			selectSymbolGuardEvidence(lines, selected, ipswTypeGuardNeedles())
		}
	}
	return compactSelectedDisasmLines(lines, selected, 32, 4000)
}

func extractIPSWGuardSiteEvidence(disasm string, sites []ipswGuardSite) string {
	lines := splitDisasmLines(disasm)
	if len(lines) == 0 || len(sites) == 0 {
		return ""
	}
	selected := make(map[int]bool)
	for _, site := range sites {
		start := site.StartLine
		if start < 0 {
			start = 0
		}
		end := site.EndLine
		if end < start {
			end = start
		}
		if end >= len(lines) {
			end = len(lines) - 1
		}
		for i := start; i <= end; i++ {
			selected[i] = true
		}
	}
	return compactSelectedDisasmLines(lines, selected, 32, 4000)
}

func selectCompareBranchEvidence(lines []string, selected map[int]bool, branches []string) {
	for i, line := range lines {
		if !strings.Contains(strings.ToLower(line), "cmp") {
			continue
		}
		for j := i + 1; j < len(lines) && j <= i+4; j++ {
			if containsAnyText(strings.ToLower(lines[j]), branches) {
				addDisasmLineWindow(selected, len(lines), i, 0, j-i)
				break
			}
		}
	}
}

func selectSymbolGuardEvidence(lines []string, selected map[int]bool, needles []string) {
	for i, line := range lines {
		if ipswSymbolGuardShape(line, needles) != "" {
			addDisasmLineWindow(selected, len(lines), i, 1, 1)
		}
	}
}

func extractIPSWSiblingRelevantEvidence(disasm string) string {
	lines := splitDisasmLines(disasm)
	if len(lines) == 0 {
		return ""
	}
	selected := make(map[int]bool)
	sinkNeedles := []string{
		" mul ", "\tmul", ": mul",
		" add ", "\tadd", ": add",
		" sub ", "\tsub", ": sub",
		" ldr ", "\tldr", ": ldr",
		" str ", "\tstr", ": str",
		" blr ", "\tblr", ": blr",
		" braa ", "\tbraa", ": braa",
		" brab ", "\tbrab", ": brab",
		"_memcpy", "_memmove", "_malloc", "alloc", "copy",
		"_objc_msgsend", "objc_msgsend",
	}
	sinkNeedles = append(sinkNeedles, ipswLifetimeGuardNeedles()...)
	sinkNeedles = append(sinkNeedles, ipswLockAffinityGuardNeedles()...)
	sinkNeedles = append(sinkNeedles, ipswTypeGuardNeedles()...)
	for i, line := range lines {
		if containsAnyText(strings.ToLower(line), sinkNeedles) {
			addDisasmLineWindow(selected, len(lines), i, 1, 1)
		}
	}
	if len(selected) == 0 {
		for i := 0; i < len(lines) && i < 12; i++ {
			selected[i] = true
		}
	}
	return compactSelectedDisasmLines(lines, selected, 32, 4000)
}

func ipswDataShapeSignals(disasm string) []string {
	var signals []string
	for _, line := range splitDisasmLines(disasm) {
		lower := strings.ToLower(line)
		mnemonic := instructionMnemonic(line)
		switch mnemonic {
		case "mul", "madd", "msub", "umulh", "smulh":
			signals = append(signals, "arith:"+mnemonic)
		case "add", "sub":
			signals = append(signals, "arith:"+mnemonic)
		case "lsl", "lsr", "asr":
			signals = append(signals, "shift:"+mnemonic)
		}
		if strings.HasPrefix(mnemonic, "ldr") || strings.HasPrefix(mnemonic, "str") {
			if offset := firstImmediateOperand(line); offset != "" {
				signals = append(signals, "field:"+offset)
			}
		}
		switch {
		case containsAnyText(lower, []string{"_memcpy", "memcpy"}):
			signals = append(signals, "sink:memcpy")
		case containsAnyText(lower, []string{"_memmove", "memmove"}):
			signals = append(signals, "sink:memmove")
		case containsAnyText(lower, []string{"_bcopy", "bcopy"}):
			signals = append(signals, "sink:bcopy")
		case containsAnyText(lower, []string{"_malloc", " malloc"}):
			signals = append(signals, "sink:malloc")
		case containsAnyText(lower, []string{"_calloc", " calloc"}):
			signals = append(signals, "sink:calloc")
		case containsAnyText(lower, []string{"_realloc", " realloc"}):
			signals = append(signals, "sink:realloc")
		case instructionIsIndirectCallSink(mnemonic):
			signals = append(signals, "sink:indirect-call")
		case containsAnyText(lower, []string{"_objc_msgsend", "objc_msgsend"}):
			signals = append(signals, "sink:objc-msgsend")
		}
		if shape := ipswSymbolGuardShape(line, ipswLifetimeGuardNeedles()); shape != "" {
			signals = append(signals, "lifetime:"+shape)
		}
		if shape := ipswSymbolGuardShape(line, ipswLockAffinityGuardNeedles()); shape != "" {
			signals = append(signals, "concurrency:"+shape)
		}
		if shape := ipswSymbolGuardShape(line, ipswTypeGuardNeedles()); shape != "" {
			signals = append(signals, "type:"+shape)
		}
	}
	return dedupeStrings(signals)
}

func instructionIsIndirectCallSink(mnemonic string) bool {
	switch strings.ToLower(strings.TrimSpace(mnemonic)) {
	case "blr", "braa", "brab", "braaz", "brabz":
		return true
	default:
		return false
	}
}

func hasActionableIPSWDataShapeOverlap(sharedShape []string) bool {
	for _, signal := range sharedShape {
		if strings.HasPrefix(signal, "arith:") ||
			strings.HasPrefix(signal, "shift:") ||
			strings.HasPrefix(signal, "sink:") ||
			strings.HasPrefix(signal, "lifetime:") ||
			strings.HasPrefix(signal, "concurrency:") ||
			strings.HasPrefix(signal, "type:") {
			return true
		}
	}
	return false
}

func firstImmediateOperand(line string) string {
	text := instructionText(line)
	for _, part := range strings.Split(text, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		part = strings.Trim(part, "[]")
		if strings.HasPrefix(part, "#0x") {
			return strings.TrimPrefix(part, "#")
		}
	}
	return ""
}

func splitDisasmLines(disasm string) []string {
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(disasm), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func addDisasmLineWindow(selected map[int]bool, lineCount, center, before, after int) {
	start := center - before
	if start < 0 {
		start = 0
	}
	end := center + after
	if end >= lineCount {
		end = lineCount - 1
	}
	for i := start; i <= end; i++ {
		selected[i] = true
	}
}

func compactSelectedDisasmLines(lines []string, selected map[int]bool, maxLines, maxBytes int) string {
	if len(lines) == 0 || len(selected) == 0 {
		return ""
	}
	if maxLines <= 0 {
		maxLines = len(lines)
	}
	var out []string
	for i, line := range lines {
		if selected[i] {
			out = append(out, line)
			if len(out) >= maxLines {
				out = append(out, "... truncated ...")
				break
			}
		}
	}
	text := strings.Join(out, "\n")
	if maxBytes > 0 && len(text) > maxBytes {
		text = text[:maxBytes] + "\n... truncated ..."
	}
	return text
}

func compactDisasmSnippet(disasm string) string {
	lines := strings.Split(strings.TrimSpace(disasm), "\n")
	const maxLines = 48
	if len(lines) > maxLines {
		lines = lines[:maxLines]
		lines = append(lines, "... truncated ...")
	}
	out := strings.Join(lines, "\n")
	const maxBytes = 6000
	if len(out) > maxBytes {
		out = out[:maxBytes] + "\n... truncated ..."
	}
	return out
}

func differenceStrings(left, right []string) []string {
	rightSet := make(map[string]bool, len(right))
	for _, value := range right {
		rightSet[value] = true
	}
	var out []string
	for _, value := range left {
		if value != "" && !rightSet[value] {
			out = append(out, value)
		}
	}
	return dedupeStrings(out)
}

func intersectStrings(left, right []string) []string {
	rightSet := make(map[string]bool, len(right))
	for _, value := range right {
		if value != "" {
			rightSet[value] = true
		}
	}
	var out []string
	for _, value := range left {
		if value != "" && rightSet[value] {
			out = append(out, value)
		}
	}
	return dedupeStrings(out)
}

func containsAnyText(text string, needles []string) bool {
	for _, needle := range needles {
		if needle != "" && strings.Contains(text, needle) {
			return true
		}
	}
	return false
}

func ensureMetadata(lead *LeadRef) {
	if lead.Metadata == nil {
		lead.Metadata = make(map[string]string)
	}
}

func headlessTriggerHintForImage(image string) string {
	lower := strings.ToLower(image)
	switch {
	case strings.Contains(lower, "imageio") || strings.Contains(lower, "appleexr") || strings.Contains(lower, "applejpeg"):
		return "CPU-only headless trigger: CGImageSourceCreateWithURL/CreateWithData, CGImageSourceCreateImageAtIndex, then CGDataProviderCopyData to force decode."
	case strings.Contains(lower, "modelio") || strings.Contains(lower, "usd"):
		return "CPU-only headless trigger: MDLAsset initWithURL plus object traversal; avoid SceneKit, RealityKit, Preview, and rendering."
	case strings.Contains(lower, "audiotoolbox"):
		return "CPU-only headless trigger: AudioFileStreamOpen plus AudioFileStreamParseBytes over a malformed stream."
	case strings.Contains(lower, "coretext"):
		return "CPU-only headless trigger: CTFontManagerCreateFontDescriptorsFromURL or CTFontCreateWithGraphicsFont over a malformed font file."
	case strings.Contains(lower, "pdf") || strings.Contains(lower, "coregraphics"):
		return "CPU-only headless trigger: CGPDFDocumentCreateWithProvider and page/object enumeration; avoid QuickLook and Preview."
	default:
		return "CPU-only headless trigger required: use a small compiled harness or CLI that exercises the parser without GUI, GPU, QuickLook, or Preview."
	}
}

var ansiEscapeRE = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")

// stripANSI removes terminal color/escape sequences so the text parsers see clean
// addresses and symbols regardless of ipsw's color behaviour.
func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b") {
		return s
	}
	return ansiEscapeRE.ReplaceAllString(s, "")
}

func runIPSWCommand(ctx context.Context, timeout time.Duration, toolPath string, args ...string) (string, error) {
	return runIPSWCommandInDir(ctx, timeout, "", toolPath, args...)
}

func runIPSWCommandInDir(ctx context.Context, timeout time.Duration, cwd, toolPath string, args ...string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Guard every ipsw exec. acquire = free-RAM preflight + concurrency cap;
	// run = per-process RSS-cap SIGKILL + bounded output. ipsw parsing a
	// dyld_shared_cache has hit ~49 GB and OOM-panicked the host.
	// Light per-function disassembly commands issued by the parallel prefetch run in
	// their own bounded lane; every other command keeps the guard's global slot pool.
	guard := ipswG
	sem := guard.sem
	if lane := disasmLaneFrom(ctx); lane != nil {
		sem = lane
	}
	if err := guard.acquireSem(cmdCtx, sem); err != nil {
		return "", fmt.Errorf("ipsw %s gated: %w", strings.Join(args, " "), err)
	}
	defer guard.releaseSem(sem)
	cmd := exec.CommandContext(cmdCtx, toolPath, args...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	// ipsw colorizes its output even to a pipe in some environments; the ANSI
	// escapes break the symbol/starts parser (it falls back to a size-less parse,
	// which makes every function look changed by address shift). Force plain output
	// at the source and strip any residual escapes defensively.
	cmd.Env = append(os.Environ(), "NO_COLOR=1", "CLICOLOR=0", "TERM=dumb")
	started := time.Now()
	text, err := guard.run(cmdCtx, cmd)
	reportIPSWProgress(args, time.Since(started), err)
	text = stripANSI(text)
	if cmdCtx.Err() != nil {
		return text, fmt.Errorf("ipsw %s timed out: %w", strings.Join(args, " "), cmdCtx.Err())
	}
	if err != nil {
		return text, fmt.Errorf("ipsw %s failed: %w: %s", strings.Join(args, " "), err, tailString(text, 1200))
	}
	return text, nil
}

func findDyldCache(root, arch string) (string, error) {
	arch = strings.TrimSpace(arch)
	var matches []string
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry != nil && !entry.IsDir() && strings.Contains(entry.Name(), "dyld_shared_cache") && (arch == "" || strings.Contains(entry.Name(), arch)) {
			matches = append(matches, path)
		}
		return nil
	})
	if len(matches) == 0 {
		if arch != "" {
			return "", fmt.Errorf("no dyld_shared_cache_%s found under %s", arch, root)
		}
		return "", fmt.Errorf("no dyld_shared_cache found under %s", root)
	}
	sort.Strings(matches)
	cache := matches[0]
	// Modern dyld_shared_cache files are split into a small header plus numbered
	// subcaches (.01, .02, ...). Older/incomplete extractions sometimes leave only
	// the header and a few subcaches, which makes ipsw fail with "no such file or
	// directory" for a missing subcache. Reject those so the caller re-extracts.
	if !dyldCacheLooksComplete(cache) {
		return "", fmt.Errorf("dyld cache %s looks incomplete (missing expected subcaches); will re-extract", cache)
	}
	return cache, nil
}

// dyldCacheLooksComplete returns true if the cache directory contains the main
// header and, when subcaches are present, the expected ".01" subcache. The exact
// subcache suffixes vary by format (.01, .02.dylddata, .03.dyldreadonly, ...),
// but a split cache that is missing ".01" is definitely incomplete. Single-file
// caches (tests, older formats) pass through untouched.
func dyldCacheLooksComplete(cache string) bool {
	dir := filepath.Dir(cache)
	base := filepath.Base(cache)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	hasSubcache := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == base {
			continue
		}
		if strings.HasPrefix(name, base+".") {
			hasSubcache = true
			if strings.HasPrefix(name, base+".01") {
				return true
			}
		}
	}
	// No subcache files at all: accept (single-file cache or test fixture).
	if !hasSubcache {
		return true
	}
	return false
}

// stagedDyldCacheSymlinkEscape reports the first member of a staged cache SET
// (the main file plus every numbered subcache) that is a symlink resolving
// OUTSIDE stagingRoot, together with its target.
//
// A build-labeled staged directory is a CLAIM ABOUT BYTES, and a symlink makes
// those bytes mutable by host state. Observed on the runtime host:
// work/variant-diff/new/26A5388g__MacOS/ carried 38 symlinks into
// /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/. They were honest
// when the host ran 26A5388g and silently began serving 26A428 bytes when the
// host updated, so admitting that tree diffs the new build against ITSELF and
// returns a clean verdict. Because only SOME members were symlinks, the tree
// also mixed two builds' bytes into one cache, which corrupts fingerprints
// rather than merely nulling them.
//
// validateDyldCacheProvenance cannot catch this: it hashes the MAIN cache file
// only, and it is skipped entirely when the caller passes a version with no
// build. The set-wide symlink check is therefore a separate, unconditional gate.
func stagedDyldCacheSymlinkEscape(cache, stagingRoot string) (member string, target string, escapes bool) {
	root := strings.TrimSpace(stagingRoot)
	if root == "" {
		return "", "", false
	}
	// Resolve the ROOT through symlinks as well, or the prefix comparison
	// false-rejects every member on a host where the staging path itself sits
	// behind a symlink (/var -> /private/var on macOS).
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	if evaluated, err := filepath.EvalSymlinks(root); err == nil {
		root = evaluated
	}
	root = filepath.Clean(root) + string(filepath.Separator)

	dir := filepath.Dir(cache)
	base := filepath.Base(cache)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", "", false
	}
	members := make([]string, 0, len(entries)+1)
	for _, e := range entries {
		name := e.Name()
		if name != base && !strings.HasPrefix(name, base+".") {
			continue
		}
		if strings.HasSuffix(name, ".appleworm-provenance.json") {
			continue
		}
		members = append(members, filepath.Join(dir, name))
	}
	sort.Strings(members)
	for _, path := range members {
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			// A staged member whose target cannot be resolved is not admissible
			// either: its bytes are undefined.
			return path, "", true
		}
		if abs, err := filepath.Abs(resolved); err == nil {
			resolved = abs
		}
		if !strings.HasPrefix(filepath.Clean(resolved)+string(filepath.Separator), root) {
			return path, resolved, true
		}
	}
	return "", "", false
}

// pruneIncompleteDyldExtractions removes, under outDir, any immediate
// subdirectory that holds a split dyld_shared_cache_<arch> whose subcaches are
// INCOMPLETE (per dyldCacheLooksComplete). An interrupted `ipsw extract` leaves
// such a truncated tree behind; because a partial layout is not reliably
// overwritten on the next extract, it would otherwise permanently block every
// diff pair needing that build. This makes a once-interrupted extraction
// self-heal on the next refresh. It is deliberately conservative: it only ever
// removes a cache-bearing subdir that FAILS the completeness check, never a
// complete cache and never a non-cache directory, and it tolerates all IO
// errors (best-effort cleanup; the subsequent extract is the real oracle).
func pruneIncompleteDyldExtractions(outDir, arch string) {
	if strings.TrimSpace(outDir) == "" {
		return
	}
	base := "dyld_shared_cache_arm64e"
	if strings.TrimSpace(arch) != "" {
		base = "dyld_shared_cache_" + arch
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sub := filepath.Join(outDir, e.Name())
		cache := filepath.Join(sub, base)
		fi, err := os.Stat(cache)
		if err != nil || fi.IsDir() {
			continue // no cache of this arch in this subdir: leave it untouched
		}
		if dyldCacheLooksComplete(cache) {
			continue // complete cache: never remove
		}
		// Truncated extraction: remove the whole stale subtree so the next
		// `ipsw extract` writes a clean, complete layout.
		_ = os.RemoveAll(sub)
	}
}

func firstString(node map[string]any, keys ...string) string {
	value, ok := firstValue(node, keys...)
	if !ok || value == nil {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case json.Number:
		return typed.String()
	default:
		return strings.TrimSpace(fmt.Sprint(typed))
	}
}

func firstInt(node map[string]any, keys ...string) int {
	value, ok := firstValue(node, keys...)
	if !ok || value == nil {
		return 0
	}
	switch typed := value.(type) {
	case json.Number:
		parsed, _ := strconv.ParseInt(typed.String(), 0, 64)
		return int(parsed)
	case float64:
		return int(typed)
	case string:
		parsed, _ := strconv.ParseInt(strings.TrimSpace(typed), 0, 64)
		return int(parsed)
	default:
		return 0
	}
}

func firstValue(node map[string]any, keys ...string) (any, bool) {
	for _, key := range keys {
		if value, ok := node[key]; ok {
			return value, true
		}
	}
	for actual, value := range node {
		for _, key := range keys {
			if strings.EqualFold(actual, key) {
				return value, true
			}
		}
	}
	return nil, false
}

func dedupeFingerprints(functions []IPSWFunctionFingerprint) []IPSWFunctionFingerprint {
	seen := make(map[string]bool)
	out := make([]IPSWFunctionFingerprint, 0, len(functions))
	for _, fn := range functions {
		key := functionKey(fn)
		if key != "::" && !seen[key] {
			seen[key] = true
			out = append(out, fn)
		}
	}
	return out
}

func functionKey(fn IPSWFunctionFingerprint) string {
	return strings.ToLower(strings.TrimSpace(fn.Image)) + "::" + strings.ToLower(canonicalSymbol(fn.Symbol))
}

func canonicalSymbol(symbol string) string {
	symbol = strings.TrimSpace(symbol)
	return strings.Trim(symbol, "\"`:,;")
}

// maxSymbolNameLen caps symbol tokens only to reject garbage lines. Real local
// names routinely exceed 256 chars (long ObjC initializers, libc++ __tree /
// Swift generic instantiations); dropping them turned them into sub_<addr>
// fingerprints that never match by name across builds and seeded
// removed_function phantoms on every intra-image shift.
const maxSymbolNameLen = 4096

func validSymbol(symbol string) bool {
	symbol = strings.TrimSpace(symbol)
	return symbol != "" && len(symbol) <= maxSymbolNameLen && !strings.Contains(symbol, "\n") && !looksLikeImage(symbol)
}

func looksLikeImage(value string) bool {
	return strings.Contains(value, ".framework/") ||
		strings.Contains(value, ".dylib") ||
		strings.Contains(strings.ToLower(value), ".xpc/contents/macos/") ||
		strings.HasPrefix(value, "/usr/libexec/") ||
		strings.HasPrefix(value, "/usr/sbin/") ||
		strings.HasPrefix(value, "/usr/local/bin/") ||
		strings.HasPrefix(value, "/System/Library/")
}

func siblingSymbols(left, right string, keywords []string) bool {
	leftLower, rightLower := strings.ToLower(left), strings.ToLower(right)
	for _, keyword := range keywords {
		keyword = strings.ToLower(strings.TrimSpace(keyword))
		if len(keyword) >= 3 && strings.Contains(leftLower, keyword) && strings.Contains(rightLower, keyword) {
			return true
		}
	}
	return commonPrefixLen(leftLower, rightLower) >= 8
}

func matchedKeywords(text string, keywords []string) []string {
	lower := strings.ToLower(text)
	var out []string
	for _, keyword := range keywords {
		keyword = strings.ToLower(strings.TrimSpace(keyword))
		if keyword != "" && strings.Contains(lower, keyword) {
			out = append(out, keyword)
		}
	}
	return dedupeStrings(out)
}

func keywordHits(text string, keywords []string) int { return len(matchedKeywords(text, keywords)) }

func dedupeStrings(values []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, value := range values {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func versionLabel(version, build, fallback string) string {
	if version == "" && build == "" {
		return fallback
	}
	if version == "" {
		return build
	}
	if build == "" {
		return version
	}
	return version + " (" + build + ")"
}

func stableLeadID(parts ...string) string {
	hash := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "ipswxd-" + hex.EncodeToString(hash[:])[:16]
}

func sha256String(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}

func shortHash(value string) string {
	if value == "" {
		return "n/a"
	}
	if len(value) <= 12 {
		return value
	}
	return value[:12]
}

func tailString(value string, max int) string {
	value = strings.TrimSpace(value)
	if max <= 0 || len(value) <= max {
		return value
	}
	return value[len(value)-max:]
}

func absInt(value int) int {
	if value < 0 {
		return -value
	}
	return value
}

func minFloat(left, right float64) float64 {
	if left < right {
		return left
	}
	return right
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func clampFloat(value, minValue, maxValue float64) float64 {
	if value < minValue {
		return minValue
	}
	if value > maxValue {
		return maxValue
	}
	return value
}

func commonPrefixLen(left, right string) int {
	limit := len(left)
	if len(right) < limit {
		limit = len(right)
	}
	for i := 0; i < limit; i++ {
		if left[i] != right[i] {
			return i
		}
	}
	return limit
}

// syntheticPairSizeDiverges reports whether two same-vaddr synthetic-name function bodies
// differ in size by more than 2x, or exactly one size is unknown, so they cannot be the same
// function across a relayout.
func syntheticPairSizeDiverges(oldSize, newSize int) bool {
	if oldSize <= 0 && newSize <= 0 {
		return false
	}
	if oldSize <= 0 || newSize <= 0 {
		return true
	}
	lo, hi := oldSize, newSize
	if lo > hi {
		lo, hi = hi, lo
	}
	return hi > 2*lo
}
