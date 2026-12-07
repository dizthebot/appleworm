package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/variantdiff"
)

// cmdDiff is the operator-owned re-homing of the daemon's macOS-update variant
// capability. It runs the Temporal-free cross-version dyld diff (internal/variantdiff)
// and prints ranked patched-function + unpatched-sibling leads as JSON, so the
// hunt cycle can ground its brainstorm in the real N-1 -> N diff via a skill,
// instead of the agent running ipsw by hand each cycle. Results are cached by
// (old, new, arch, images) so concurrent workers recompute at most once per release.
func cmdDiff(args []string) {
	opts, err := parseDiffCommandOptions(args, flag.ExitOnError)
	if err != nil {
		fmt.Fprintln(os.Stderr, "diff:", err)
		os.Exit(2)
	}
	if _, err := runDiffOptions(opts, os.Stdout, os.Stderr, os.Exit); err != nil {
		if exitErr, ok := err.(diffRunExitError); ok {
			if !exitErr.Silent {
				fmt.Fprintln(os.Stderr, "diff:", exitErr.Err)
			}
			os.Exit(exitErr.Code)
		}
		fmt.Fprintln(os.Stderr, "diff:", err)
		os.Exit(1)
	}
}

type diffRunResult struct {
	CachePath string
	Leads     []variantdiff.Lead
	Sidecar   diffCacheSidecar
	FromCache bool
	Skipped   bool
}

type diffRunExitError struct {
	Code   int
	Err    error
	Silent bool
}

func (e diffRunExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("diff exited %d", e.Code)
	}
	return e.Err.Error()
}

func runDiffOptions(opts diffCommandOptions, stdout, stderr io.Writer, watchdogExit func(int)) (diffRunResult, error) {
	// Per-image macho dumps are light (~GBs, not the 49 GB full-cache case), so a
	// lower free-RAM gate is safe and lets the diff run on a busy host; the RSS
	// SIGKILL cap stays the real OOM backstop. iOS/iPadOS full dyld cache extraction
	// can legitimately spike higher, so variant-refresh.sh can raise the cap.
	variantdiff.ConfigureIPSWGuard(0, opts.MinFreeGB, opts.MaxRSSGB, 0)
	// Work-unit progress on stderr (one line per completed ipsw command, at most every 30 s): variant-refresh.sh
	// runs this under an idle watchdog fed by our output, which killed every silent fingerprinting pass (2026-10-20).
	variantdiff.SetProgressWriter(stderr, 30*time.Second)
	defer variantdiff.SetProgressWriter(nil, 0)

	in := variantdiff.Input{
		OldVersion:       opts.OldVersion,
		NewVersion:       opts.NewVersion,
		OldBuild:         opts.OldBuild,
		NewBuild:         opts.NewBuild,
		Platform:         opts.Platform,
		OldDyldCachePath: opts.OldDyldCachePath,
		NewDyldCachePath: opts.NewDyldCachePath,
		OldIPSWPath:      opts.OldIPSWPath,
		NewIPSWPath:      opts.NewIPSWPath,
		DyldArch:         opts.DyldArch,
		MaxLeads:         opts.MaxLeads,
		WorkDir:          opts.WorkDir,
		CommandTimeout:   opts.Timeout,
	}
	in.TargetImages = append(in.TargetImages, opts.TargetImages...)

	// Whether the caller explicitly scoped the image set. The built-in default
	// set is broad best-effort coverage whose entries legitimately may not exist
	// in a given pair; an explicit -images list is the coverage CLAIM being
	// tested, so an unresolved entry there means the run did not cover its scope.
	imagesExplicitlyScoped := len(in.TargetImages) > 0
	in.ExplicitTargetImages = imagesExplicitlyScoped

	// Symbol scope narrows the diff to named leaves so a recompile-dominated large
	// image finishes inside the budget. It forces completion_status to
	// partial-symbol-scope so the unexamined functions are never read as covered.
	in.TargetSymbols = append(in.TargetSymbols, opts.TargetSymbols...)
	symbolsExplicitlyScoped := len(in.TargetSymbols) > 0
	in.ExplicitTargetSymbols = symbolsExplicitlyScoped

	// Apply defaults before computing the cache key so the filename reflects the
	// actual target image set the diff engine will use. Previously an empty
	// -images flag produced an empty hash (e3b0c442), making every default run
	// share a misleading key and preventing cache invalidation when the built-in
	// target list changed.
	in = in.WithDefaults()
	if opts.AutoDeadline && opts.Deadline == 0 {
		opts.Deadline = variantDiffDeadlineForImageCount(len(in.TargetImages))
	}

	cachePath := filepath.Join(opts.WorkDir, "leads", diffCacheKey(in)+".json")
	sidecarPath := cachePath + ".sidecar"
	result := diffRunResult{CachePath: cachePath}
	runCtx := context.Background()
	if opts.Deadline > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(runCtx, opts.Deadline)
		defer cancel()
	}
	started := time.Now()
	if opts.Deadline > 0 && watchdogExit != nil {
		// A blocked cache read or child pipe can prevent the normal deadline
		// checkpoints from running while this process owns the exclusive flock.
		stop := startDiffDeadlineWatchdog(runCtx, 2*time.Second, func() {
			emitDiffDeadlineExceededTo(stdout, stderr, cachePath, in, opts.Deadline, time.Since(started))
		}, watchdogExit)
		defer stop()
	}
	resolved, err := variantdiff.ResolveDyldCachePaths(runCtx, in, opts.WorkDir)
	if diffRunDeadlineExceeded(runCtx) {
		emitDiffDeadlineExceededTo(stdout, stderr, cachePath, resolved, opts.Deadline, time.Since(started))
		return result, diffRunExitError{Code: 2, Err: errors.New("deadline exceeded"), Silent: true}
	}
	if err != nil {
		return result, err
	}
	in = resolved

	wlHash, _ := variantdiff.WatchlistHash()
	if wlHash == "" {
		wlHash = "unknown"
	}
	currentSpec := diffCacheSidecar{
		WatchlistHash:   wlHash,
		MaxLeads:        opts.MaxLeads,
		TimeoutSeconds:  int(opts.Timeout.Seconds()),
		DeadlineSeconds: int(opts.Deadline.Seconds()),
		TargetImages:    in.TargetImages,
	}
	currentSpec = withCacheSetProvenance(currentSpec, in)
	if mismatch := diffCacheBuildIdentityMismatch(cachePath, currentSpec); mismatch != "" {
		return result, errors.New(mismatch)
	}
	currentSpec.SpecHash = diffSpecHash(in, opts.MaxLeads, wlHash, currentSpec.OldCacheSetManifestSHA256, currentSpec.NewCacheSetManifestSHA256)
	if !currentSpec.CacheProvenanceComplete {
		return result, fmt.Errorf("cache provenance incomplete after resolving dyld caches old=%q new=%q", currentSpec.OldCache, currentSpec.NewCache)
	}

	if !opts.Refresh {
		cached, sidecar, cacheOK := loadDiffCache(cachePath, sidecarPath)
		if cacheOK && diffCacheCurrent(sidecar, currentSpec) {
			if !imagesExplicitlyScoped {
				if err := withDiffWritePressureLock(func() error { return retireSupersededDefaultDiffCaches(cachePath) }); err != nil {
					return result, fmt.Errorf("failed to retire superseded default cache: %w", err)
				}
			}
			result.Leads = cached
			result.Sidecar = sidecar
			result.FromCache = true
			if opts.SkipIfCurrent {
				fmt.Fprintf(stdout, `{"skipped":true,"reason":"cache spec hash and cache provenance match","cache":%q,"watchlist_hash":%q,"spec_hash":%q}`+"\n", cachePath, wlHash, sidecar.SpecHash)
				result.Skipped = true
				return result, nil
			}
			emitLeadsTo(stdout, cached, opts.Top)
			return result, nil
		}
		// Spec mismatch: APPLEWORM improved or inputs changed since this cache was written.
		// Fall through and recompute.
	}

	leads, admission, err := variantdiff.RunWithAdmission(runCtx, in, opts.WorkDir)
	// The budget check comes FIRST and does not depend on err: sub-stages such as
	// the LC_UUID pre-gate swallow child errors, so an expired run can return
	// partial leads with a nil error. Serving those as a completed diff would let
	// a truncated result be marked diffed.
	if diffRunDeadlineExceeded(runCtx) {
		emitDiffDeadlineExceededTo(stdout, stderr, cachePath, in, opts.Deadline, time.Since(started))
		return result, diffRunExitError{Code: 2, Err: errors.New("deadline exceeded"), Silent: true}
	}
	if err != nil {
		return result, err
	}
	currentSpec.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	currentSpec.LeadCount = len(leads)
	currentSpec.ElapsedSeconds = int(time.Since(started).Seconds())
	currentSpec = withImageAdmission(currentSpec, admission, imagesExplicitlyScoped, symbolsExplicitlyScoped)
	if err := withDiffWritePressureLock(func() error {
		if err := writeDiffCache(cachePath, sidecarPath, leads, currentSpec); err != nil {
			return err
		}
		if !imagesExplicitlyScoped {
			return retireSupersededDefaultDiffCaches(cachePath)
		}
		return nil
	}); err != nil {
		return result, fmt.Errorf("failed to write cache: %w", err)
	}
	// Default target sets evolve as coverage improves. Their content-derived cache
	// key changes, but consumers enumerate every leads JSON, so leaving the previous
	// default artifact beside the replacement re-serves stale leads indefinitely.
	// Retire only unscoped artifacts for this exact build-pair/arch after the new
	// cache and sidecar are durable. Explicit -images runs are independent coverage
	// claims and must remain available.
	if currentSpec.CompletionStatus == variantdiff.CompletionStatusPartialImages {
		// Grep-able marker beside the structured sidecar: an empty `[]` from a
		// partially-admitted run must never read as a clean negative.
		fmt.Fprintf(stderr, "diff: PARTIAL_IMAGE_ADMISSION=1 leads=%d unresolved=%s\n",
			len(leads), strings.Join(admission.Unresolved, ","))
	}
	result.Leads = leads
	result.Sidecar = currentSpec
	emitLeadsTo(stdout, leads, opts.Top)
	return result, nil
}

type diffCommandOptions struct {
	OldVersion       string
	NewVersion       string
	OldBuild         string
	NewBuild         string
	OldDyldCachePath string
	NewDyldCachePath string
	OldIPSWPath      string
	NewIPSWPath      string
	TargetImages     []string
	TargetSymbols    []string
	DyldArch         string
	Platform         string
	MaxLeads         int
	Top              int
	WorkDir          string
	Refresh          bool
	SkipIfCurrent    bool
	MinFreeGB        float64
	MaxRSSGB         float64
	Timeout          time.Duration
	Deadline         time.Duration
	AutoDeadline     bool
}

func parseDiffCommandOptions(args []string, handling flag.ErrorHandling) (diffCommandOptions, error) {
	var opts diffCommandOptions
	var images string
	var symbols string
	fs := flag.NewFlagSet("diff", handling)
	if handling == flag.ContinueOnError {
		fs.SetOutput(io.Discard)
	}
	fs.StringVar(&opts.OldVersion, "old", "", "old macOS version (N-1), e.g. 26.4.1")
	fs.StringVar(&opts.NewVersion, "new", "", "new macOS version (N), e.g. 26.5")
	fs.StringVar(&opts.OldBuild, "old-build", "", "old build id, e.g. 25E253")
	fs.StringVar(&opts.NewBuild, "new-build", "", "new build id, e.g. 25F71")
	fs.StringVar(&opts.OldDyldCachePath, "old-cache", "", "path to old dyld_shared_cache (skips download)")
	fs.StringVar(&opts.NewDyldCachePath, "new-cache", "", "path to new dyld_shared_cache (skips download)")
	fs.StringVar(&opts.OldIPSWPath, "old-ipsw", "", "path to old IPSW (extract cache from)")
	fs.StringVar(&opts.NewIPSWPath, "new-ipsw", "", "path to new IPSW (extract cache from)")
	fs.StringVar(&images, "images", "", "comma-separated target image paths (default: built-in security set)")
	fs.StringVar(&symbols, "symbols", "", "comma-separated function symbols to scope the diff to (large recompiled images: diff only these leaves; sets completion_status=partial-symbol-scope)")
	fs.StringVar(&opts.DyldArch, "arch", "arm64e", "dyld arch")
	fs.StringVar(&opts.Platform, "platform", "macos", "platform label: macos|ios|ipados")
	fs.IntVar(&opts.MaxLeads, "max-leads", 25, "max leads to emit")
	fs.IntVar(&opts.Top, "top", 0, "print only top N leads (0 = all)")
	fs.StringVar(&opts.WorkDir, "work-dir", defaultDiffWorkDir(), "working dir for caches + leads")
	fs.BoolVar(&opts.Refresh, "refresh", false, "recompute even if a cached result exists")
	fs.BoolVar(&opts.SkipIfCurrent, "skip-if-current", false, "exit 0 immediately if the cached result is current")
	fs.Float64Var(&opts.MinFreeGB, "min-free-gb", 2.0, "refuse to launch ipsw below this free RAM")
	fs.Float64Var(&opts.MaxRSSGB, "max-rss-gb", 0, "override the default RSS SIGKILL cap")
	fs.DurationVar(&opts.Timeout, "timeout", 5*time.Minute, "per-ipsw-command timeout")
	fs.DurationVar(&opts.Deadline, "deadline", 0, "overall wall-clock budget for the whole diff")
	fs.BoolVar(&opts.AutoDeadline, "auto-deadline", false, "derive the overall wall-clock budget from target-image count")
	if err := rejectMissingFlagValues(args, fs); err != nil {
		return diffCommandOptions{}, err
	}
	if err := fs.Parse(args); err != nil {
		return diffCommandOptions{}, err
	}
	if fs.NArg() > 0 {
		return diffCommandOptions{}, fmt.Errorf("unexpected positional diff argument %q", fs.Arg(0))
	}
	opts.OldVersion = strings.TrimSpace(opts.OldVersion)
	opts.NewVersion = strings.TrimSpace(opts.NewVersion)
	opts.OldBuild = strings.TrimSpace(opts.OldBuild)
	opts.NewBuild = strings.TrimSpace(opts.NewBuild)
	opts.OldDyldCachePath = strings.TrimSpace(opts.OldDyldCachePath)
	opts.NewDyldCachePath = strings.TrimSpace(opts.NewDyldCachePath)
	opts.OldIPSWPath = strings.TrimSpace(opts.OldIPSWPath)
	opts.NewIPSWPath = strings.TrimSpace(opts.NewIPSWPath)
	opts.DyldArch = strings.TrimSpace(opts.DyldArch)
	opts.Platform = strings.TrimSpace(opts.Platform)
	opts.WorkDir = strings.TrimSpace(opts.WorkDir)
	opts.TargetImages = append(opts.TargetImages, parseDiffImagesFlag(images)...)
	opts.TargetSymbols = append(opts.TargetSymbols, parseDiffImagesFlag(symbols)...)
	return opts, nil
}

func validateDiffCommandArgs(args []string) error {
	_, err := parseDiffCommandOptions(args, flag.ContinueOnError)
	return err
}

type flagBoolValue interface {
	IsBoolFlag() bool
}

func rejectMissingFlagValues(args []string, fs *flag.FlagSet) error {
	requiresValue := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		if boolValue, ok := f.Value.(flagBoolValue); ok && boolValue.IsBoolFlag() {
			return
		}
		requiresValue[f.Name] = true
	})
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		name := strings.TrimLeft(arg, "-")
		if eq := strings.Index(name, "="); eq >= 0 {
			value := name[eq+1:]
			name = name[:eq]
			if requiresValue[name] && strings.TrimSpace(value) == "" {
				return fmt.Errorf("flag -%s requires a value", name)
			}
			continue
		}
		if !requiresValue[name] {
			continue
		}
		if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
			next := "<end>"
			if i+1 < len(args) {
				next = args[i+1]
			}
			return fmt.Errorf("flag -%s requires a value before %s", name, next)
		}
		i++
	}
	return nil
}

func withDiffWritePressureLock(write func() error) error {
	release, err := acquireDiffWritePressureLock()
	if err != nil {
		return err
	}
	defer release()
	return write()
}

// withImageAdmission stamps the per-image admission record onto the sidecar and
// derives the typed completion status from it. A scoped run that never resolved
// one of its requested images is recorded as partial-image-admission, so a
// consumer can no longer read its empty lead set as "diffed, nothing changed".
func withImageAdmission(spec diffCacheSidecar, admission variantdiff.ImageAdmission, scoped, symbolsScoped bool) diffCacheSidecar {
	spec.ImagesRequested = admission.Requested
	spec.ImagesResolvedDSC = admission.ResolvedDSC
	spec.ImagesResolvedOnDisk = admission.ResolvedOnDisk
	spec.ImagesUnresolved = admission.Unresolved
	spec.ImagesFingerprintEmpty = admission.FingerprintEmpty
	spec.OldFingerprintCount = admission.OldFingerprintCount
	spec.NewFingerprintCount = admission.NewFingerprintCount
	spec.FunctionDeltaCount = admission.FunctionDeltaCount
	spec.NoFunctionDelta = admission.NoFunctionDelta
	spec.NoQualifiedLeads = admission.NoQualifiedLeads
	spec.FingerprintEvidenceRecorded = true
	spec.ImagesExplicitlyScoped = scoped
	spec.SymbolsExplicitlyScoped = symbolsScoped
	spec.CompletionStatus = admission.CompletionStatus(scoped, symbolsScoped)
	return spec
}

type diffCacheSidecar struct {
	WatchlistHash  string   `json:"watchlist_hash"`
	SpecHash       string   `json:"spec_hash"`
	MaxLeads       int      `json:"max_leads"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	TargetImages   []string `json:"target_images"`
	LeadCount      int      `json:"lead_count"`
	CreatedAt      string   `json:"created_at"`

	// Bounded-run + cache-set provenance. These are the structured fields a
	// consumer gates on before treating a leads artifact as fresh and
	// attributable; older sidecars written before this engine leave them zero,
	// which reads as cache_provenance_complete=false rather than as a silent pass.
	DeadlineSeconds           int    `json:"deadline_seconds"`
	ElapsedSeconds            int    `json:"elapsed_seconds"`
	CompletionStatus          string `json:"completion_status,omitempty"`
	OldCache                  string `json:"old_cache,omitempty"`
	NewCache                  string `json:"new_cache,omitempty"`
	OldCacheSetManifestSHA256 string `json:"old_cache_set_manifest_sha256,omitempty"`
	NewCacheSetManifestSHA256 string `json:"new_cache_set_manifest_sha256,omitempty"`
	OldCacheSetFiles          int    `json:"old_cache_set_files,omitempty"`
	NewCacheSetFiles          int    `json:"new_cache_set_files,omitempty"`
	OldCacheSetBytes          int64  `json:"old_cache_set_bytes,omitempty"`
	NewCacheSetBytes          int64  `json:"new_cache_set_bytes,omitempty"`
	CacheProvenanceComplete   bool   `json:"cache_provenance_complete"`

	// Per-image admission. images_unresolved names requested target images the
	// engine never read on EITHER side (absent from the dyld shared cache and
	// absent from the staged standalone component tree). Together with
	// completion_status these make an empty lead set unambiguous.
	ImagesRequested             []string `json:"images_requested,omitempty"`
	ImagesResolvedDSC           []string `json:"images_resolved_dsc,omitempty"`
	ImagesResolvedOnDisk        []string `json:"images_resolved_ondisk,omitempty"`
	ImagesUnresolved            []string `json:"images_unresolved,omitempty"`
	ImagesFingerprintEmpty      []string `json:"images_fingerprint_empty,omitempty"`
	OldFingerprintCount         int      `json:"old_fingerprint_count"`
	NewFingerprintCount         int      `json:"new_fingerprint_count"`
	FunctionDeltaCount          int      `json:"function_delta_count"`
	NoFunctionDelta             bool     `json:"no_function_delta,omitempty"`
	NoQualifiedLeads            bool     `json:"no_qualified_leads,omitempty"`
	FingerprintEvidenceRecorded bool     `json:"fingerprint_evidence_recorded"`
	ImagesExplicitlyScoped      bool     `json:"images_explicitly_scoped,omitempty"`
	SymbolsExplicitlyScoped     bool     `json:"symbols_explicitly_scoped,omitempty"`
}

// withCacheSetProvenance pins which cache SET produced a leads artifact. A lead
// artifact with no cache identity cannot be told apart from a stale one produced
// by a different or truncated staged tree, so consumers gate on the structured
// cache_provenance_complete field rather than on the artifact's mere existence.
func withCacheSetProvenance(spec diffCacheSidecar, in variantdiff.Input) diffCacheSidecar {
	spec.OldCache = in.OldDyldCachePath
	spec.NewCache = in.NewDyldCachePath
	spec.OldCacheSetManifestSHA256, spec.OldCacheSetFiles, spec.OldCacheSetBytes = variantdiff.CacheSetManifestHash(in.OldDyldCachePath)
	spec.NewCacheSetManifestSHA256, spec.NewCacheSetFiles, spec.NewCacheSetBytes = variantdiff.CacheSetManifestHash(in.NewDyldCachePath)
	spec.CacheProvenanceComplete = spec.OldCacheSetManifestSHA256 != "" && spec.NewCacheSetManifestSHA256 != ""
	return spec
}

func diffCacheCurrent(sidecar, current diffCacheSidecar) bool {
	if sidecar.SpecHash == "" || sidecar.SpecHash != current.SpecHash {
		return false
	}
	if sidecar.CompletionStatus != variantdiff.CompletionStatusComplete {
		return false
	}
	if sidecar.ImagesExplicitlyScoped && !sidecar.FingerprintEvidenceRecorded {
		return false
	}
	if !sidecar.CacheProvenanceComplete || !current.CacheProvenanceComplete {
		return false
	}
	if sidecar.OldCache == "" || sidecar.NewCache == "" || sidecar.OldCache != current.OldCache || sidecar.NewCache != current.NewCache {
		return false
	}
	if sidecar.OldCacheSetManifestSHA256 == "" || sidecar.OldCacheSetManifestSHA256 != current.OldCacheSetManifestSHA256 {
		return false
	}
	if sidecar.NewCacheSetManifestSHA256 == "" || sidecar.NewCacheSetManifestSHA256 != current.NewCacheSetManifestSHA256 {
		return false
	}
	if sidecar.OldCacheSetFiles != current.OldCacheSetFiles || sidecar.NewCacheSetFiles != current.NewCacheSetFiles {
		return false
	}
	return sidecar.OldCacheSetBytes == current.OldCacheSetBytes && sidecar.NewCacheSetBytes == current.NewCacheSetBytes
}

var diffCacheAppleBuildRE = regexp.MustCompile(`^[0-9]{2}[A-Z][A-Za-z0-9]+$`)

// diffCacheBuildIdentityMismatch answers whether a leads artifact's FILENAME
// build pair disagrees with the caches that actually produced it. It is decided
// PER SIDE and fails closed: a side whose build identity resolves and disagrees
// with the filename is a mismatch even when the OTHER side is unobservable.
//
// The previous both-sides-must-resolve form was fail-open, and that is exactly
// how work/variant-diff/leads/26A5421a__26A5425a__arm64e__0abae7bb.json shipped
// 25 ImageIO rows: its sidecar names old_cache=.../25D2140__MacOS/... and
// new_cache=<live host cache>. The live-cache side resolved to "", so the whole
// predicate returned "" and the six-build-old OLD cache was never named -- at
// the producer (`appleworm-mem diff`), at `apple-cves mark`, or in yield-next. Only
// a side that genuinely cannot be resolved is allowed to stay silent, which is
// what keeps legacy sidecars with no cache fields admissible.
func diffCacheBuildIdentityMismatch(artifactPath string, sidecar diffCacheSidecar) string {
	name := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(artifactPath), ".sidecar"), ".json")
	parts := strings.Split(name, "__")
	if len(parts) < 2 || !diffCacheAppleBuildRE.MatchString(parts[0]) || !diffCacheAppleBuildRE.MatchString(parts[1]) {
		return ""
	}
	oldBuild := diffCachePathBuildIdentity(sidecar.OldCache)
	newBuild := diffCachePathBuildIdentity(sidecar.NewCache)
	if oldBuild == "" && newBuild == "" {
		return ""
	}
	oldOK := oldBuild == "" || parts[0] == oldBuild
	newOK := newBuild == "" || parts[1] == newBuild
	if oldOK && newOK {
		return ""
	}
	return fmt.Sprintf("filename/cache build mismatch: filename=%s->%s resolved_cache=%s->%s artifact=%s",
		parts[0], parts[1], diffCacheBuildIdentityLabel(oldBuild), diffCacheBuildIdentityLabel(newBuild), artifactPath)
}

func diffCacheBuildIdentityLabel(build string) string {
	if strings.TrimSpace(build) == "" {
		return "unresolved"
	}
	return build
}

// diffCacheLiveHostBuildIdentity resolves the RUNNING system's dyld shared cache
// to the host build. The live cache is the one input path that carries no
// <BUILD>__ directory component, so without this every pair with a live-cache
// side was unobservable and fell straight through the identity check.
func diffCacheLiveHostBuildIdentity(cachePath string) string {
	if !variantDiffInputLooksLikeLiveCache(cachePath) {
		return ""
	}
	build := strings.TrimSpace(hostOSForYieldNext().Build)
	if !diffCacheAppleBuildRE.MatchString(build) {
		return ""
	}
	return build
}

func diffCachePathBuildIdentity(cachePath string) string {
	if build := diffCacheLiveHostBuildIdentity(cachePath); build != "" {
		return build
	}
	for dir := filepath.Dir(strings.TrimSpace(cachePath)); dir != "." && dir != string(filepath.Separator); dir = filepath.Dir(dir) {
		base := filepath.Base(dir)
		if build, _, ok := strings.Cut(base, "__"); ok && diffCacheAppleBuildRE.MatchString(build) {
			return build
		}
		next := filepath.Dir(dir)
		if next == dir {
			break
		}
	}
	return ""
}

// diffRunDeadlineExceeded decides budget exhaustion from the run context ALONE,
// never from variantdiff.Run's error. Sub-stages such as the LC_UUID pre-gate
// swallow child errors, so an expired run can return partial leads with a nil
// error; keying on the error would let that truncated result be cached and
// marked diffed.
func diffRunDeadlineExceeded(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.DeadlineExceeded)
}

// startDiffDeadlineWatchdog is the final bound on an exclusive diff holder.
// Context cancellation gives child process groups a short chance to exit; if
// a blocking operation still has not returned, process death releases flock.
func startDiffDeadlineWatchdog(ctx context.Context, grace time.Duration, emit func(), exit func(int)) func() {
	stopped := make(chan struct{})
	go func() {
		select {
		case <-stopped:
			return
		case <-ctx.Done():
		}
		if !diffRunDeadlineExceeded(ctx) {
			return
		}
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-stopped:
			return
		case <-timer.C:
			emit()
			exit(2)
		}
	}()
	return func() { close(stopped) }
}

// emitDiffDeadlineExceeded prints the typed budget-exhaustion record. It is a
// structured stdout record plus a grep-able stderr marker, and it deliberately
// writes NO cache: the queue command chains the diff into
// `apple-cves mark -status diffed`, so a non-zero exit is what keeps an
// unfinished diff from advancing a CVE row.
func emitDiffDeadlineExceeded(cachePath string, in variantdiff.Input, budget, elapsed time.Duration) {
	emitDiffDeadlineExceededTo(os.Stdout, os.Stderr, cachePath, in, budget, elapsed)
}

func emitDiffDeadlineExceededTo(stdout, stderr io.Writer, cachePath string, in variantdiff.Input, budget, elapsed time.Duration) {
	oldHash, _, _ := variantdiff.CacheSetManifestHash(in.OldDyldCachePath)
	newHash, _, _ := variantdiff.CacheSetManifestHash(in.NewDyldCachePath)
	rec := map[string]any{
		"deadline_exceeded":             true,
		"completion_status":             "deadline-exceeded",
		"deadline_seconds":              int(budget.Seconds()),
		"elapsed_seconds":               int(elapsed.Seconds()),
		"old_build":                     in.OldBuild,
		"new_build":                     in.NewBuild,
		"target_images":                 in.TargetImages,
		"cache":                         cachePath,
		"old_cache_set_manifest_sha256": oldHash,
		"new_cache_set_manifest_sha256": newHash,
		"note":                          "no leads cache written; this row must not be marked diffed",
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err == nil {
		fmt.Fprintln(stdout, string(b))
	}
	fmt.Fprintf(stderr, "diff: DEADLINE_EXCEEDED=1 budget=%s elapsed=%s pair=%s->%s\n",
		budget, elapsed.Round(time.Second), in.OldBuild, in.NewBuild)
}

// diffSpecVersion is bumped whenever the classifier itself changes what it can see, so
// cached lead sidecars written by an older, blinder engine are recomputed instead of
// served. v5: sidecars must pin resolved old/new cache-set provenance before
// cache hits or skip-if-current decisions are trusted.
const diffSpecVersion = "v6-explicit-image-scope"

func diffSpecHash(in variantdiff.Input, maxLeads int, wlHash, oldCacheSetHash, newCacheSetHash string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(diffSpecVersion))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(in.Platform))))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(in.OldBuild))))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(in.NewBuild))))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(in.DyldArch))))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(fmt.Sprintf("max_leads=%d", maxLeads)))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(fmt.Sprintf("timeout=%d", int(in.CommandTimeout.Seconds()))))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(wlHash))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(strings.TrimSpace(oldCacheSetHash)))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(strings.TrimSpace(newCacheSetHash)))
	_, _ = h.Write([]byte("\x00"))
	for _, img := range in.TargetImages {
		_, _ = h.Write([]byte(strings.TrimSpace(img)))
		_, _ = h.Write([]byte("\x00"))
	}
	// Symbol scope narrows which leaves were examined, so a symbol-scoped result
	// is a different coverage claim than the full-image run and must not share its
	// cache key (or a scoped partial would be served as the whole-image answer).
	_, _ = h.Write([]byte("\x01symbols\x00"))
	for _, sym := range in.TargetSymbols {
		_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(sym))))
		_, _ = h.Write([]byte("\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func loadDiffCache(cachePath, sidecarPath string) ([]variantdiff.Lead, diffCacheSidecar, bool) {
	var empty diffCacheSidecar
	b, err := os.ReadFile(cachePath)
	if err != nil {
		return nil, empty, false
	}
	var leads []variantdiff.Lead
	if json.Unmarshal(b, &leads) != nil {
		return nil, empty, false
	}
	raw, err := os.ReadFile(sidecarPath)
	if err != nil {
		return nil, empty, false
	}
	var sidecar diffCacheSidecar
	if json.Unmarshal(raw, &sidecar) != nil {
		return nil, empty, false
	}
	return leads, sidecar, true
}

func writeDiffCache(cachePath, sidecarPath string, leads []variantdiff.Lead, sidecar diffCacheSidecar) error {
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o750); err != nil {
		return err
	}
	if leads == nil {
		leads = []variantdiff.Lead{}
	}
	leadsBytes, err := json.MarshalIndent(leads, "", "  ")
	if err != nil {
		return err
	}
	sidecarBytes, err := json.MarshalIndent(sidecar, "", "  ")
	if err != nil {
		return err
	}
	// Atomic writes so an interrupted refresh cannot leave a partial cache that
	// looks valid but is incomplete.
	cacheTmp := cachePath + ".tmp"
	sideTmp := sidecarPath + ".tmp"
	if err := os.WriteFile(cacheTmp, append(leadsBytes, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(sideTmp, append(sidecarBytes, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Rename(cacheTmp, cachePath); err != nil {
		return err
	}
	return os.Rename(sideTmp, sidecarPath)
}

func retireSupersededDefaultDiffCaches(currentPath string) error {
	dir := filepath.Dir(currentPath)
	base := strings.TrimSuffix(filepath.Base(currentPath), ".json")
	lastSep := strings.LastIndex(base, "__")
	if lastSep < 0 {
		return fmt.Errorf("cache name %q has no content-hash separator", filepath.Base(currentPath))
	}
	prefix := base[:lastSep+2]
	currentRaw, err := os.ReadFile(currentPath + ".sidecar")
	if err != nil {
		return err
	}
	var current diffCacheSidecar
	if err := json.Unmarshal(currentRaw, &current); err != nil {
		return err
	}
	if current.OldCache == "" || current.NewCache == "" {
		return fmt.Errorf("current cache sidecar lacks resolved input identity")
	}
	matches, err := filepath.Glob(filepath.Join(dir, prefix+"*.json"))
	if err != nil {
		return err
	}
	for _, candidate := range matches {
		if candidate == currentPath {
			continue
		}
		raw, err := os.ReadFile(candidate + ".sidecar")
		if err != nil {
			// A cache with no readable sidecar has unknown scope. Preserve it rather
			// than risk deleting an explicit historical coverage run.
			continue
		}
		var sidecar diffCacheSidecar
		if json.Unmarshal(raw, &sidecar) != nil || sidecar.ImagesExplicitlyScoped {
			continue
		}
		if sidecar.OldCache != current.OldCache || sidecar.NewCache != current.NewCache {
			continue
		}
		if err := os.Remove(candidate); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Remove(candidate + ".sidecar"); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func emitLeads(leads []variantdiff.Lead, top int) {
	emitLeadsTo(os.Stdout, leads, top)
}

func emitLeadsTo(w io.Writer, leads []variantdiff.Lead, top int) {
	if top > 0 && top < len(leads) {
		leads = leads[:top]
	}
	out, _ := json.MarshalIndent(leads, "", "  ")
	fmt.Fprintln(w, string(out))
}

func defaultDiffWorkDir() string {
	if d := strings.TrimSpace(os.Getenv("APPLEWORM_DIFF_WORKDIR")); d != "" {
		return d
	}
	return filepath.Join("work", "variant-diff")
}

// parseDiffImagesFlag is the ONE definition of how the comma-joined `-images`
// value becomes a target-image set. Any producer that predicts this command's
// artifact path (the yield queue's variant-diff row) must hash the list this
// returns, not the list it started from: a token the transport cannot round-trip
// is re-split here into different entries, and the content-derived cache
// filename then differs from the one the generated `test -s` chain names.
func parseDiffImagesFlag(value string) []string {
	var out []string
	for _, im := range strings.Split(value, ",") {
		if s := strings.TrimSpace(im); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// diffCacheKey identifies a diff by its two endpoints + arch + the target image
// set, so re-running for the same release pair returns the cached leads instantly.
func diffCacheKey(in variantdiff.Input) string {
	// Include the platform in the cache key so iOS/iPadOS/macos diffs for the
	// same build pair never share a cache file if their workdirs ever converge.
	keyParts := append([]string{strings.ToLower(strings.TrimSpace(in.Platform))}, in.TargetImages...)
	if len(in.TargetSymbols) > 0 {
		keyParts = append(keyParts, "\x01symbols")
		keyParts = append(keyParts, in.TargetSymbols...)
	}
	h := sha256.Sum256([]byte(strings.Join(keyParts, ",")))
	oldKey := firstNonEmptyDiff(in.OldBuild, in.OldVersion, filepath.Base(in.OldDyldCachePath), filepath.Base(in.OldIPSWPath))
	newKey := firstNonEmptyDiff(in.NewBuild, in.NewVersion, filepath.Base(in.NewDyldCachePath), filepath.Base(in.NewIPSWPath))
	arch := in.DyldArch
	if arch == "" {
		arch = "arm64e"
	}
	return sanitizeDiffKey(oldKey) + "__" + sanitizeDiffKey(newKey) + "__" + arch + "__" + hex.EncodeToString(h[:])[:8]
}

func firstNonEmptyDiff(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" && s != "." && s != "/" {
			return s
		}
	}
	return "unknown"
}

func sanitizeDiffKey(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, s)
}

// cmdVariantMissFix is the hunter-callable router for variant-diff miss
// retrospectives. A lead tagged with miss-retrospective MUST be classified into
// one of the six known buckets; this command maps the bucket to a concrete,
// bounded code/data change and records a paired feedback action/observation so
// the self-improvement loop can measure whether the same miss recurs.
func cmdVariantMissFix(args []string) {
	fs := flag.NewFlagSet("variant-miss-fix", flag.ExitOnError)
	leadID := fs.String("lead", "", "stable lead key/id")
	class := fs.String("class", "", "miss class: missing-guard-pattern | missing-surface | missing-symbol | benign-codegen-false-negative | semantic-false-positive | new-attack-class | coverage-gap")
	details := fs.String("details", "", "why the miss happened; free text")
	image := fs.String("image", "", "image/framework path (for missing-surface)")
	symbol := fs.String("symbol", "", "function symbol (for missing-symbol / benign-codegen-false-negative / semantic-false-positive)")
	keyword := fs.String("keyword", "", "security keyword (for missing-surface)")
	pattern := fs.String("pattern", "", "guard pattern or disasm hint (for missing-guard-pattern / benign-codegen-false-negative / semantic-false-positive)")
	provenance := fs.String("provenance", "", "source/build/artifact provenance for this classification")
	addedBy := fs.String("added-by", "", "worker id (default $APPLEWORM_WORKER or appleworm-variant-miss-fix)")
	_ = fs.Parse(args)

	if strings.TrimSpace(*leadID) == "" {
		fmt.Fprintln(os.Stderr, "variant-miss-fix: -lead required")
		os.Exit(2)
	}
	if strings.TrimSpace(*class) == "" {
		fmt.Fprintln(os.Stderr, "variant-miss-fix: -class required")
		os.Exit(2)
	}
	if strings.TrimSpace(*details) == "" {
		fmt.Fprintln(os.Stderr, "variant-miss-fix: -details required")
		os.Exit(2)
	}
	if strings.TrimSpace(*addedBy) == "" {
		*addedBy = os.Getenv("APPLEWORM_WORKER")
	}
	if strings.TrimSpace(*addedBy) == "" {
		*addedBy = "appleworm-variant-miss-fix"
	}

	input := variantdiff.MissRetrospectiveFixInput{
		Lead: variantdiff.Lead{
			ID:              *leadID,
			TargetBinary:    *image,
			TargetFunction:  *symbol,
			SiblingFunction: *symbol,
		},
		Class:      variantdiff.MissRetrospectiveClass(*class),
		Details:    *details,
		Image:      *image,
		Symbol:     *symbol,
		Keyword:    *keyword,
		Pattern:    *pattern,
		Provenance: *provenance,
		AddedBy:    *addedBy,
	}
	if strings.TrimSpace(input.Provenance) == "" {
		input.Provenance = variantMissFixDerivedProvenance(input)
	}

	memoryWrite, err := variantdiff.ApplyMissRetrospectiveFix(input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "variant-miss-fix:", err)
		os.Exit(1)
	}
	fmt.Println("applied variant-miss-fix")
	fmt.Println("memory-write:", memoryWrite)
}

func variantMissFixDerivedProvenance(in variantdiff.MissRetrospectiveFixInput) string {
	sourceRev := strings.TrimSpace(currentGitHead())
	if sourceRev == "" {
		sourceRev = "UNKNOWN"
	}
	targetBuild := strings.TrimSpace(learning.CurrentBuild())
	if targetBuild == "" {
		targetBuild = "UNKNOWN"
	}
	sumInput := strings.Join([]string{
		"lead=" + strings.TrimSpace(in.Lead.ID),
		"class=" + strings.TrimSpace(string(in.Class)),
		"details=" + strings.TrimSpace(in.Details),
		"image=" + strings.TrimSpace(in.Image),
		"symbol=" + strings.TrimSpace(in.Symbol),
		"keyword=" + strings.TrimSpace(in.Keyword),
		"pattern=" + strings.TrimSpace(in.Pattern),
	}, "\x00")
	sum := sha256.Sum256([]byte(sumInput))
	return fmt.Sprintf("source_rev=%s;target_build=%s;input_sha256=%s;artifact_sha256=PENDING",
		sourceRev, targetBuild, hex.EncodeToString(sum[:]))
}

// killedFPBenignCodegenSymbol extracts the concrete function symbol from the
// typed coverage location ("binary[:function]") recorded on a KILLED-FP
// observation. Suppression is only ever anchored on the function half; a
// binary-only location returns "" so a whole image is never suppressed.
func killedFPBenignCodegenSymbol(location string) string {
	// Single source of truth with the data-layer guard in
	// RecordFalsePositiveClassified so the CLI and the record layer never drift.
	return learning.BenignCodegenLocationSymbol(location)
}

// routeKilledFPToBenignCodegen closes the variant-diff learning loop: a KILLED-FP
// typed compiler-codegen-phantom teaches the differ's benign-codegen suppressor
// instead of being buried in the false-positive ledger. Returns a status line for
// the operator; it never fails the observation, because recording the disproof is
// the primary effect and suppression is the derived one.
func routeKilledFPToBenignCodegen(disproofClass, lead, location, disproof string, builds ...string) string {
	if learning.NormalizeFalsePositiveDisproofClass(disproofClass) != "compiler-codegen-phantom" {
		return ""
	}
	symbol := killedFPBenignCodegenSymbol(location)
	if symbol == "" {
		return "benign_codegen_suppression=skipped reason=no-function-in-location (pass -location 'binary:function' to teach the differ)"
	}
	oldBuild, newBuild := "", ""
	if len(builds) == 2 && strings.TrimSpace(builds[0]) != "" && strings.TrimSpace(builds[1]) != "" {
		oldBuild, newBuild = builds[0], builds[1]
	}
	added, err := variantdiff.RecordBenignCodegenFalsePositive(variantdiff.BenignCodegenPatternInput{
		LeadID:   lead,
		Symbol:   symbol,
		OldBuild: oldBuild,
		NewBuild: newBuild,
		Why:      disproof,
		AddedBy:  "appleworm-mem-observe-killed-fp",
	})
	if err != nil {
		return fmt.Sprintf("benign_codegen_suppression=refused symbol=%s reason=%v", symbol, err)
	}
	if !added {
		return fmt.Sprintf("benign_codegen_suppression=already-present symbol=%s", symbol)
	}
	return fmt.Sprintf("benign_codegen_suppression=added symbol=%s", symbol)
}
