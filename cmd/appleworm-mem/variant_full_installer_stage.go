package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

type fullInstallerManifestRow struct {
	Title                   string `json:"title"`
	Version                 string `json:"version"`
	Build                   string `json:"build"`
	SourceType              string `json:"source_type"`
	InstallAssistantVersion string `json:"installassistant_version"`
}

type fullInstallerBlockedBuild struct {
	Version      string `json:"version"`
	Build        string `json:"build"`
	Reason       string `json:"reason"`
	Phase        string `json:"phase,omitempty"`
	Detail       string `json:"detail,omitempty"`
	FreeGB       int    `json:"free_gb,omitempty"`
	FloorGB      int    `json:"floor_gb,omitempty"`
	DeficitGB    int    `json:"deficit_gb,omitempty"`
	ObservedUnix int64  `json:"observed_unix,omitempty"`
}

type fullInstallerStageDemand struct {
	rows           int
	maxPriority    float64
	requiredInputs map[string]bool
	requiredImages []string
	// componentPattern, when set, replaces requiredImages as the selector for standalone components: an
	// absolute-path regexp (the variant-refresh COMPONENT_EXTRACT_PATTERN carrier shapes). It is only set by the
	// components-repair mode, which also sets componentsDir/componentMarkers.
	componentPattern string
	// componentsDir is the exact <side>/<build>__<device>/components directory the caller will read.
	componentsDir string
	// componentsOnly forbids staging dyld/kernelcache as a side effect (repair of an already cache-backed build).
	componentsOnly bool
}

type fullInstallerStageOptions struct {
	platform      string
	manifest      string
	workDir       string
	kernelDir     string
	cacheDir      string
	installerRoot string
	limit         int
	minFreeGB     int
	freeGB        int
	fetch         bool
	all           bool
	dryRun        bool
	jsonOut       bool
	resolve       bool
	timeout       time.Duration
	// repair* select the components-only repair mode (see runVariantComponentsRepair).
	repairBuild   string
	repairPattern string
	repairDir     string
}

const (
	fullInstallerBlockedMarkerTTL       = 6 * time.Hour
	fullInstallerDefaultFetchTimeoutSec = 20 * 60
)

type fullInstallerRootCandidate struct {
	path           string
	cleanupOnStage bool
}

type fullInstallerMaterializeResult struct {
	dyld       bool
	kernel     bool
	components map[string]bool
	source     string
	// fetchSource is the typed provenance of the installer root the inputs came from. It is a
	// fullInstallerFetchSource constant, never prose, so summaries and gates can key off it.
	fetchSource fullInstallerFetchSource
	// stepErrs records, per required input kind ("dyld", "kernelcache", "components"), the extractor error that
	// kept an OTA archive from yielding it, so a final failure can be typed instead of a generic "no system root".
	stepErrs map[string]error
}

// Typed blocker reasons for the modern (macOS 13+) InstallAssistant layout, where SharedSupport.dmg carries a
// com_apple_MobileAsset_MacSoftwareUpdate/*.zip OTA asset instead of a mountable system root.
const (
	// fullInstallerReasonOTAExtractFailed: an OTA asset zip was found but ipsw failed extracting a required input.
	fullInstallerReasonOTAExtractFailed = "ota-extract-failed"
	// fullInstallerReasonComponentNotInPayload: ipsw ran cleanly but the OTA payload lacks a required input.
	fullInstallerReasonComponentNotInPayload = "component-not-in-payload"
	// fullInstallerReasonAssetLayoutUnknown: neither a system root nor an OTA asset zip exists anywhere in the installer.
	fullInstallerReasonAssetLayoutUnknown = "asset-layout-unknown"
	// fullInstallerReasonDMGAttachFailed: every nested disk image failed to attach, so the layout was never seen.
	fullInstallerReasonDMGAttachFailed = "dmg-attach-failed"
	// fullInstallerReasonIPSWMissing: the ipsw tool needed to read the OTA asset is not installed.
	fullInstallerReasonIPSWMissing = "ipsw-missing"
)

// errFullInstallerIPSWMissing marks fullInstallerIPSWPath failures so they classify without message wording.
var errFullInstallerIPSWMissing = errors.New("ipsw tool not found in PATH or Homebrew fallbacks")

// fullInstallerLayoutDiagnostics is what materializeFullInstallerFromRoot observed while walking an installer.
type fullInstallerLayoutDiagnostics struct {
	archives   int
	dmgs       int
	attachErrs []error
	stepErrs   map[string]error
}

// fullInstallerFetchSource names how the installer root a build was staged from was obtained.
type fullInstallerFetchSource string

const (
	// fullInstallerFetchSourceLocalRoot is an operator-supplied root or an installer app already on the host.
	fullInstallerFetchSourceLocalRoot fullInstallerFetchSource = "local-root"
	// fullInstallerFetchSourceCatalog is the InstallAssistant.pkg the live Software Update sucatalog names.
	fullInstallerFetchSourceCatalog fullInstallerFetchSource = "catalog"
	// fullInstallerFetchSourceAppleDB is the InstallAssistant.pkg AppleDB records for a build the live
	// sucatalog no longer lists (superseded point releases); the bytes still come from Apple's CDN.
	fullInstallerFetchSourceAppleDB fullInstallerFetchSource = "appledb-installassistant"
	// fullInstallerFetchSourceSoftwareUpdate is softwareupdate --fetch-full-installer.
	fullInstallerFetchSourceSoftwareUpdate fullInstallerFetchSource = "softwareupdate"
	// fullInstallerFetchSourceCachedPackage is an InstallAssistant.pkg an earlier pass already downloaded into the
	// full-installer cache. It is expanded offline: no catalog or AppleDB lookup, no download.
	fullInstallerFetchSourceCachedPackage fullInstallerFetchSource = "cached-package"
)

// errFullInstallerCatalogMiss marks a sucatalog that parsed fine but lists no InstallAssistant.pkg for the
// demanded version/build. It is the typed trigger for the AppleDB fallback; its text is unchanged because the
// legacy classifier and operators still read it.
var errFullInstallerCatalogMiss = errors.New("catalog has no InstallAssistant.pkg")

// fullInstallerReasonError carries the typed stage blocker reason with the error, so classification of the
// AppleDB route never depends on message wording. Untagged errors still classify through the legacy text rules.
type fullInstallerReasonError struct {
	reason string
	err    error
}

func (e *fullInstallerReasonError) Error() string { return e.err.Error() }
func (e *fullInstallerReasonError) Unwrap() error { return e.err }

type fullInstallerDiskFloorError struct {
	FreeGB      int
	RequiredGB  int
	BaseFloorGB int
	ScratchGB   int
}

func (e *fullInstallerDiskFloorError) Error() string {
	return fmt.Sprintf("free %dGB below full-installer package disk floor %dGB (floor %dGB + package+expand scratch %dGB)",
		e.FreeGB, e.RequiredGB, e.BaseFloorGB, e.ScratchGB)
}

type fullInstallerCatalogPackage struct {
	ProductID string
	Version   string
	Build     string
	URL       string
	Size      int64
	Digest    string
}

type fullInstallerCatalog struct {
	Products map[string]fullInstallerCatalogProduct `json:"Products"`
}

type fullInstallerCatalogProduct struct {
	Distributions    map[string]string         `json:"Distributions"`
	Packages         []fullInstallerCatalogPkg `json:"Packages"`
	ExtendedMetaInfo map[string]any            `json:"ExtendedMetaInfo"`
}

type fullInstallerCatalogPkg struct {
	URL    string `json:"URL"`
	Size   int64  `json:"Size"`
	Digest string `json:"Digest"`
}

type fullInstallerProductMetadataRow struct {
	CachedProductKey string            `json:"cachedProductKey"`
	AuxInfo          map[string]string `json:"auxinfo"`
	Tags             []string          `json:"tags"`
}

func cmdVariantFullInstallerStage(args []string) {
	opts := fullInstallerStageOptions{
		platform:  "macos",
		manifest:  filepath.Join("data", "intel", "macos_variant_targets.json"),
		workDir:   defaultDiffWorkDir(),
		kernelDir: filepath.Join("work", "variant-kernel"),
		cacheDir:  filepath.Join("work", "full-installers"),
		limit:     envIntDefault("APPLEWORM_VARIANT_FULL_INSTALLER_LIMIT", 1),
		minFreeGB: fullInstallerDefaultMinFreeGB(),
		freeGB:    -1,
		fetch:     true,
		timeout:   time.Duration(envIntDefault("APPLEWORM_FULL_INSTALLER_FETCH_TIMEOUT_SEC", fullInstallerDefaultFetchTimeoutSec)) * time.Second,
	}
	fs := flag.NewFlagSet("variant-full-installer-stage", flag.ExitOnError)
	fs.StringVar(&opts.platform, "platform", opts.platform, "platform to stage (macos only)")
	fs.StringVar(&opts.manifest, "manifest", opts.manifest, "macOS variant target manifest")
	fs.StringVar(&opts.workDir, "work-dir", opts.workDir, "variant diff work directory")
	fs.StringVar(&opts.kernelDir, "kernel-dir", opts.kernelDir, "variant kernel work directory")
	fs.StringVar(&opts.cacheDir, "cache-dir", opts.cacheDir, "APPLEWORM cache for downloaded full-installer packages")
	fs.StringVar(&opts.installerRoot, "installer-root", "", "existing installer app, mounted system root, or extracted full-installer root")
	fs.IntVar(&opts.limit, "limit", opts.limit, "maximum full-installer builds to stage this pass; 0 means all selected rows")
	fs.IntVar(&opts.minFreeGB, "min-free-gb", opts.minFreeGB, "minimum free GB on /System/Volumes/Data before fetch/extract")
	fs.IntVar(&opts.freeGB, "free-gb", opts.freeGB, "override observed free GB for hermetic tests")
	timeoutSec := fs.Int("timeout-sec", int(opts.timeout/time.Second), "maximum seconds for fetch/download/extract operations")
	fs.BoolVar(&opts.fetch, "fetch", opts.fetch, "fetch missing installers with softwareupdate")
	noFetch := fs.Bool("no-fetch", false, "do not fetch; only use -installer-root or already-present installer apps")
	fs.BoolVar(&opts.all, "all", false, "process every source_type=full-installer manifest row, not only current typed demand")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "print intended work without fetching or extracting")
	fs.BoolVar(&opts.jsonOut, "json", false, "emit JSON summary")
	fs.BoolVar(&opts.resolve, "resolve", false, "with -dry-run: look up (metadata only, no package download) the catalog/AppleDB source and size of builds with no local source")
	fs.StringVar(&opts.repairBuild, "repair-components", "", "components-only mode: stage the standalone components of this already cache-backed build from its local installer/OTA source (never fetches)")
	fs.StringVar(&opts.repairPattern, "extract-pattern", "", "with -repair-components: absolute-path regexp selecting the components to stage")
	fs.StringVar(&opts.repairDir, "components-dir", "", "with -repair-components: the components directory the caller reads (<side>/<build>__<device>/components)")
	_ = fs.Parse(args)
	if *noFetch {
		opts.fetch = false
	}
	if *timeoutSec <= 0 {
		fmt.Fprintln(os.Stderr, "variant-full-installer-stage: --timeout-sec must be positive")
		os.Exit(2)
	}
	opts.timeout = time.Duration(*timeoutSec) * time.Second
	if strings.TrimSpace(opts.platform) != "macos" {
		fmt.Fprintln(os.Stderr, "variant-full-installer-stage: only --platform macos is supported")
		os.Exit(2)
	}
	if opts.repairBuild != "" {
		opts.fetch = false
		if err := runVariantComponentsRepair(opts); err != nil {
			fmt.Fprintln(os.Stderr, "variant-full-installer-stage:", err)
			os.Exit(1)
		}
		return
	}
	if err := runVariantFullInstallerStage(opts); err != nil {
		fmt.Fprintln(os.Stderr, "variant-full-installer-stage:", err)
		os.Exit(1)
	}
}

func runVariantFullInstallerStage(opts fullInstallerStageOptions) error {
	rows, err := loadFullInstallerManifest(opts.manifest)
	if err != nil {
		return err
	}
	demand := map[string]fullInstallerStageDemand{}
	if !opts.all {
		demand = fullInstallerStageDemandMap()
	}
	sourceBlocked := loadFullInstallerSourceBlockedBuilds()
	selected := selectFullInstallerRows(rows, demand, opts.all, 0, func(row fullInstallerManifestRow) bool {
		version, build := fullInstallerRowVersionBuild(row)
		source, _ := fullInstallerOrderingSource(opts, version, build)
		return source != ""
	})
	var remoteResolver func(version, build string) string
	if opts.dryRun && opts.resolve {
		remoteResolver = newFullInstallerRemoteSourceResolver(opts)
	}
	blocked := []fullInstallerBlockedBuild{}
	visitedBuilds := map[string]bool{}
	staged := []string{}
	stagedSources := map[string]fullInstallerFetchSource{}
	skipped := []string{}
	planned := []string{}
	materialized := 0
	attempted := 0
	if len(selected) == 0 {
		if !opts.dryRun {
			clearFullInstallerBlockedMarker()
		}
		return emitFullInstallerStageSummary(opts, staged, skipped, planned, blocked)
	}
	for _, row := range selected {
		if opts.limit > 0 && materialized >= opts.limit {
			break
		}
		version, build := fullInstallerRowVersionBuild(row)
		if version == "" || build == "" {
			blocked = append(blocked, fullInstallerBlockedBuild{Version: version, Build: build, Reason: "manifest-incomplete", Phase: "select", ObservedUnix: time.Now().Unix()})
			continue
		}
		visitedBuilds[build] = true
		need := demand[build]
		if opts.all && len(need.requiredInputs) == 0 {
			need.requiredInputs = map[string]bool{"dyld": true, "kernelcache": true}
		}
		if fullInstallerDemandAlreadyReady(build, need) {
			skipped = append(skipped, build)
			continue
		}
		if prior, ok := sourceBlocked[build]; ok {
			blocked = append(blocked, prior)
			continue
		}
		free, ferr := fullInstallerObservedFreeGB(opts)
		if ferr != nil {
			blocked = append(blocked, fullInstallerBlockedBuild{Version: version, Build: build, Reason: "disk-probe-failed", Phase: "preflight", Detail: ferr.Error(), ObservedUnix: time.Now().Unix()})
			continue
		}
		if free < opts.minFreeGB {
			blocked = append(blocked, fullInstallerBlockedBuild{
				Version: version, Build: build, Reason: "disk-floor", Phase: "preflight",
				Detail: fmt.Sprintf("free %dGB below full-installer floor %dGB", free, opts.minFreeGB), ObservedUnix: time.Now().Unix(),
			})
			break
		}
		if opts.dryRun {
			fmt.Printf("DRY_RUN: would materialize macOS %s (%s) full installer inputs=%s images=%s%s\n",
				version, build, fullInstallerInputList(need.requiredInputs), strings.Join(need.requiredImages, ","),
				fullInstallerSourceSuffix(opts, version, build, remoteResolver))
			planned = append(planned, build)
			materialized++
			continue
		}
		attempted++
		result, stageErr := materializeFullInstallerBuild(opts, version, build, need)
		if stageErr != nil {
			// An earlier pass (or a concurrent one) may have staged every required input while this build was
			// re-planned from a stale demand snapshot. Satisfied inputs are a skip, never a blocker.
			if fullInstallerDemandAlreadyReady(build, need) {
				skipped = append(skipped, build)
				continue
			}
			reason := classifyFullInstallerStageError(stageErr)
			blocked = append(blocked, fullInstallerBlockedBuildFromError(version, build, "materialize", stageErr))
			if opts.limit > 0 && attempted >= opts.limit && fullInstallerStageBlockerConsumesAttempt(reason, opts) {
				break
			}
			continue
		}
		if missing := fullInstallerMissingInputsAfterMaterialize(need, result); len(missing) > 0 {
			blocked = append(blocked, fullInstallerBlockedBuild{Version: version, Build: build, Reason: "missing-extracted-input", Phase: "materialize", Detail: strings.Join(missing, ","), ObservedUnix: time.Now().Unix()})
			continue
		}
		staged = append(staged, build)
		stagedSources[build] = result.fetchSource
		materialized++
	}
	// A bounded pass may stop before visiting every selected build. Carry only
	// still-missing source blockers, preserving each build's original age.
	for _, row := range selected {
		if opts.dryRun {
			break
		}
		build := strings.TrimSpace(row.Build)
		prior, ok := sourceBlocked[build]
		if !ok || visitedBuilds[build] {
			continue
		}
		need := demand[build]
		if opts.all && len(need.requiredInputs) == 0 {
			need.requiredInputs = map[string]bool{"dyld": true, "kernelcache": true}
		}
		if !fullInstallerDemandAlreadyReady(build, need) {
			blocked = append(blocked, prior)
		}
	}
	if !opts.dryRun {
		if len(blocked) > 0 {
			_ = writeFullInstallerBlockedMarker(opts, blocked)
		} else {
			clearFullInstallerBlockedMarker()
		}
	}
	if err := emitFullInstallerStageSummaryWithSources(opts, staged, skipped, planned, blocked, stagedSources); err != nil {
		return err
	}
	if len(blocked) > 0 {
		return fmt.Errorf("%d full-installer build(s) blocked", len(blocked))
	}
	return nil
}

func envIntDefault(name string, def int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return n
}

func fullInstallerDefaultMinFreeGB() int {
	return envIntDefault("APPLEWORM_FULL_INSTALLER_STAGE_MIN_FREE_GB", envIntDefault("APPLEWORM_MACOS_STAGE_MIN_FREE_GB", 50))
}

func loadFullInstallerManifest(path string) ([]fullInstallerManifestRow, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", path, err)
	}
	var rows []fullInstallerManifestRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	return rows, nil
}

func fullInstallerStageDemandMap() map[string]fullInstallerStageDemand {
	dbPath := intelDBPath()
	store, err := intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		return nil
	}
	defer store.Close()
	ctx := context.Background()
	demands, err := store.AppleCVEVariantDemands(ctx)
	if err != nil {
		return nil
	}
	report := buildAppleCVEVariantDemandReportForRows(demands, appleCVEVariantDemandRows(ctx, store))
	out := map[string]fullInstallerStageDemand{}
	for _, row := range report.MissingBuilds {
		if normalizeAppleCVEVariantManifestSourceKind(row.SourceKind) != "full-installer" {
			continue
		}
		req := map[string]bool{}
		for _, input := range row.RequiredInputs {
			input = strings.TrimSpace(input)
			if input != "" {
				req[input] = true
			}
		}
		out[row.Build] = fullInstallerStageDemand{
			rows:           row.Rows,
			maxPriority:    row.MaxPriority,
			requiredInputs: req,
			requiredImages: append([]string(nil), row.RequiredImages...),
		}
	}
	return out
}

// fullInstallerRowVersionBuild is the one derivation of the (version, build) a manifest row stages.
func fullInstallerRowVersionBuild(row fullInstallerManifestRow) (version, build string) {
	version = strings.TrimSpace(row.InstallAssistantVersion)
	if version == "" {
		version = strings.TrimSpace(row.Version)
	}
	return version, strings.TrimSpace(row.Build)
}

// selectFullInstallerRows orders the full-installer rows to stage. Typed demand priority leads; at equal priority a
// build whose installer source is already on this host (localSource, nil means no preference) goes first, because it
// costs no download and cannot burn the pass's attempt on an unreachable catalog; then the manifest's own order
// (newest build first); then demand volume. limit > 0 truncates the ordered result.
func selectFullInstallerRows(rows []fullInstallerManifestRow, demand map[string]fullInstallerStageDemand, all bool, limit int, localSource func(fullInstallerManifestRow) bool) []fullInstallerManifestRow {
	type rankedRow struct {
		row   fullInstallerManifestRow
		index int
		local bool
	}
	var ranked []rankedRow
	for i, row := range rows {
		build := strings.TrimSpace(row.Build)
		if build == "" || normalizeAppleCVEVariantManifestSourceKind(row.SourceType) != "full-installer" {
			continue
		}
		if !all {
			if _, ok := demand[build]; !ok {
				continue
			}
		}
		ranked = append(ranked, rankedRow{row: row, index: i, local: localSource != nil && localSource(row)})
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		a := demand[strings.TrimSpace(ranked[i].row.Build)]
		b := demand[strings.TrimSpace(ranked[j].row.Build)]
		if a.maxPriority != b.maxPriority {
			return a.maxPriority > b.maxPriority
		}
		if ranked[i].local != ranked[j].local {
			return ranked[i].local
		}
		if ranked[i].index != ranked[j].index {
			return ranked[i].index < ranked[j].index
		}
		if a.rows != b.rows {
			return a.rows > b.rows
		}
		return strings.TrimSpace(ranked[i].row.Build) < strings.TrimSpace(ranked[j].row.Build)
	})
	selected := make([]fullInstallerManifestRow, 0, len(ranked))
	for _, r := range ranked {
		selected = append(selected, r.row)
	}
	if limit > 0 && len(selected) > limit {
		return selected[:limit]
	}
	return selected
}

// fullInstallerOrderingSource is the local-source probe used only to order the plan; tests that exercise
// per-candidate behavior independent of ordering replace it.
var fullInstallerOrderingSource = fullInstallerLocalSource

// fullInstallerLocalSource reports the installer source for a build that is already on this host: an installer
// root/app that can serve it, or an InstallAssistant.pkg cached by an earlier pass (with its size). Empty means the
// build would have to be fetched.
func fullInstallerLocalSource(opts fullInstallerStageOptions, version, build string) (fullInstallerFetchSource, int64) {
	if len(fullInstallerInitialRootCandidates(opts.installerRoot, version, build)) > 0 {
		return fullInstallerFetchSourceLocalRoot, 0
	}
	_, pkgPath, _ := fullInstallerPackageStagePaths(opts, build)
	if info, err := os.Stat(pkgPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		return fullInstallerFetchSourceCachedPackage, info.Size()
	}
	return "", 0
}

// fullInstallerSourceSuffix renders the dry-run source description: the local source and size when one exists,
// otherwise the metadata-resolved remote source when -resolve is on, otherwise an explicit unresolved marker.
func fullInstallerSourceSuffix(opts fullInstallerStageOptions, version, build string, remote func(version, build string) string) string {
	if source, size := fullInstallerLocalSource(opts, version, build); source != "" {
		return fmt.Sprintf(" source=%s size_bytes=%d", source, size)
	}
	if remote != nil {
		return remote(version, build)
	}
	return " source=fetch size_bytes=unresolved"
}

// newFullInstallerRemoteSourceResolver returns a metadata-only resolver (sucatalog and distribution files, then the
// AppleDB record). It never downloads a package. The catalog is read once per resolver.
func newFullInstallerRemoteSourceResolver(opts fullInstallerStageOptions) func(version, build string) string {
	timeout := minDuration(opts.timeout, 2*time.Minute)
	var catalogJSON []byte
	var catalogErr error
	var once sync.Once
	loadCatalog := func() {
		catalogURL, err := fullInstallerCatalogURL()
		if err != nil {
			catalogErr = err
			return
		}
		raw, err := readFullInstallerURL(catalogURL, timeout)
		if err != nil {
			catalogErr = fmt.Errorf("catalog fetch failed: %w", err)
			return
		}
		catalogJSON, catalogErr = fullInstallerCatalogBytesToJSON(raw)
	}
	return func(version, build string) string {
		once.Do(loadCatalog)
		lastErr := catalogErr
		if catalogErr == nil {
			hint, _ := fullInstallerProductIDFromMetadata(version, build)
			pkg, err := resolveFullInstallerCatalogPackage(catalogJSON, version, build, hint, func(rawURL string) ([]byte, error) {
				return readFullInstallerURL(rawURL, timeout)
			})
			if err == nil {
				return fmt.Sprintf(" source=%s size_bytes=%d", fullInstallerFetchSourceCatalog, pkg.Size)
			}
			lastErr = err
		}
		read := func(rawURL string) ([]byte, error) { return fullInstallerAppleDBReadURLFunc(rawURL, timeout) }
		pkg, err := resolveAppleDBInstallAssistantPackage(version, build, read)
		if err == nil {
			return fmt.Sprintf(" source=%s size_bytes=%d", fullInstallerFetchSourceAppleDB, pkg.Size)
		}
		if lastErr == nil {
			lastErr = err
		}
		return fmt.Sprintf(" source=none reason=%s", classifyFullInstallerStageError(lastErr))
	}
}

func fullInstallerDemandAlreadyReady(build string, need fullInstallerStageDemand) bool {
	if len(need.requiredInputs) == 0 {
		return appleCVEMacOSDyldInputReady(build)
	}
	for input := range need.requiredInputs {
		switch input {
		case "dyld":
			if !appleCVEMacOSDyldInputReady(build) {
				return false
			}
		case "kernelcache":
			if !appleCVEVariantKernelBuildReady(build) {
				return false
			}
		case "components":
			for _, image := range need.requiredImages {
				if !appleCVEMacOSStandaloneInputReady(build, image) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func fullInstallerObservedFreeGB(opts fullInstallerStageOptions) (int, error) {
	if opts.freeGB >= 0 {
		return opts.freeGB, nil
	}
	var st syscall.Statfs_t
	target := "/System/Volumes/Data"
	if err := syscall.Statfs(target, &st); err != nil {
		target = "."
		if err := syscall.Statfs(target, &st); err != nil {
			return 0, err
		}
	}
	return int((st.Bavail * uint64(st.Bsize)) / (1024 * 1024 * 1024)), nil
}

func materializeFullInstallerBuild(opts fullInstallerStageOptions, version, build string, need fullInstallerStageDemand) (fullInstallerMaterializeResult, error) {
	roots := fullInstallerInitialRootCandidates(opts.installerRoot, version, build)
	var cleanupRoots []string
	defer func() {
		for _, root := range cleanupRoots {
			_ = os.RemoveAll(root)
		}
	}()
	var catalogErr error
	fetchSource := fullInstallerFetchSourceLocalRoot
	if len(roots) == 0 && opts.fetch {
		root, err := fetchFullInstallerCatalogPackage(opts, version, build)
		switch {
		case err == nil:
			roots = append(roots, fullInstallerRootCandidate{path: root})
			cleanupRoots = append(cleanupRoots, root)
			fetchSource = fullInstallerFetchSourceCatalog
		case errors.Is(err, errFullInstallerCatalogMiss):
			// The live sucatalog no longer lists this build (a superseded point release); AppleDB still
			// records the InstallAssistant.pkg Apple's CDN serves. Try it before softwareupdate, which
			// cannot fetch superseded versions either.
			appleDBRoot, appleDBErr := fetchFullInstallerAppleDBPackage(opts, version, build)
			switch {
			case appleDBErr == nil:
				roots = append(roots, fullInstallerRootCandidate{path: appleDBRoot})
				cleanupRoots = append(cleanupRoots, appleDBRoot)
				fetchSource = fullInstallerFetchSourceAppleDB
			case appleDBRouteUnusable(appleDBErr):
				// AppleDB cannot supply it either: still a catalog miss, softwareupdate may still try.
				catalogErr = fmt.Errorf("%w; appledb installassistant fallback: %w", err, appleDBErr)
			default:
				// AppleDB supplied a package and staging it failed: report that typed failure instead of a
				// catalog miss, and do not fall through to a second multi-GB download via softwareupdate.
				catalogErr = fmt.Errorf("appledb installassistant fallback after sucatalog miss: %w", appleDBErr)
			}
		default:
			catalogErr = err
		}
	}
	if len(roots) == 0 {
		// Neither a local root nor a catalog/AppleDB package was available (fetch off, offline, or the build is
		// superseded and unlisted). A package an earlier pass already downloaded is still on disk: expand it
		// offline instead of reporting a source blocker for bytes the host holds.
		cachedRoot, ok, err := expandCachedFullInstallerPackage(opts, build)
		if err != nil {
			return fullInstallerMaterializeResult{}, err
		}
		if ok {
			roots = append(roots, fullInstallerRootCandidate{path: cachedRoot})
			cleanupRoots = append(cleanupRoots, cachedRoot)
			fetchSource = fullInstallerFetchSourceCachedPackage
		}
	}
	if len(roots) == 0 && opts.fetch && fullInstallerSoftwareUpdateFallbackAllowed(catalogErr) {
		if err := fetchFullInstallerFunc(version, opts.timeout); err != nil {
			if removed := cleanupFullInstallerSoftwareUpdateStubs(); len(removed) > 0 {
				err = fmt.Errorf("%w; removed empty softwareupdate installer stub(s): %s", err, strings.Join(removed, ","))
			}
			if catalogErr != nil {
				return fullInstallerMaterializeResult{}, fmt.Errorf("catalog package fetch failed: %v; softwareupdate fetch failed: %w", catalogErr, err)
			}
			return fullInstallerMaterializeResult{}, err
		}
		roots = fullInstallerInitialRootCandidates("", version, build)
		if len(roots) == 0 {
			mismatchErr := fmt.Errorf("softwareupdate fetched %s but no installer app matched %s/%s", version, version, build)
			if removed := cleanupFullInstallerSoftwareUpdateStubs(); len(removed) > 0 {
				mismatchErr = fmt.Errorf("%w; removed empty softwareupdate installer stub(s): %s", mismatchErr, strings.Join(removed, ","))
			}
			if catalogErr != nil {
				return fullInstallerMaterializeResult{}, fmt.Errorf("catalog package fetch failed: %v; %w", catalogErr, mismatchErr)
			}
			return fullInstallerMaterializeResult{}, mismatchErr
		}
		fetchSource = fullInstallerFetchSourceSoftwareUpdate
	}
	if len(roots) == 0 {
		if catalogErr != nil {
			return fullInstallerMaterializeResult{}, catalogErr
		}
		return fullInstallerMaterializeResult{}, errors.New("no installer root found; pass -installer-root or allow softwareupdate fetch")
	}
	var lastErr error
	for _, root := range roots {
		result, err := materializeFullInstallerFromRoot(opts, root.path, build, need)
		if err == nil {
			result.fetchSource = fetchSource
			if root.cleanupOnStage {
				if cleanupErr := removeFullInstallerAfterStage(root.path); cleanupErr != nil {
					return result, cleanupErr
				}
			}
			return result, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no usable full-installer root")
	}
	return fullInstallerMaterializeResult{}, lastErr
}

// expandCachedFullInstallerPackage expands the cached InstallAssistant.pkg for build, if one exists, into its
// expanded root. ok=false with a nil error means there is no cached package. The package cache directory is keyed by
// build and only ever receives a package after its size check (the download lands as .partial first).
func expandCachedFullInstallerPackage(opts fullInstallerStageOptions, build string) (root string, ok bool, err error) {
	_, pkgPath, expandedRoot := fullInstallerPackageStagePaths(opts, build)
	info, statErr := os.Stat(pkgPath)
	if statErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return "", false, nil
	}
	if err := ensureFullInstallerPackageDisk(opts, fullInstallerCatalogPackage{Size: info.Size()}); err != nil {
		return "", false, &fullInstallerReasonError{reason: "disk-floor", err: err}
	}
	if err := expandFullInstallerPackage(pkgPath, expandedRoot, opts.timeout); err != nil {
		_ = os.RemoveAll(expandedRoot)
		return "", false, &fullInstallerReasonError{reason: "package-expand-failed", err: fmt.Errorf("cached package expand failed: %w", err)}
	}
	return expandedRoot, true, nil
}

func removeFullInstallerAfterStage(root string) error {
	root = strings.TrimSpace(root)
	if root == "" || !fullInstallerAutoDiscoveredApp(root) {
		return nil
	}
	if err := os.RemoveAll(root); err != nil {
		return fmt.Errorf("full-installer cleanup failed for %s: %w", root, err)
	}
	return nil
}

func cleanupFullInstallerSoftwareUpdateStubs() []string {
	var removed []string
	for _, app := range fullInstallerAutoDiscoveredAppPaths() {
		if !fullInstallerAutoDiscoveredApp(app) || !fullInstallerSharedSupportEmpty(app) {
			continue
		}
		if err := os.RemoveAll(app); err == nil {
			removed = append(removed, app)
		}
	}
	return removed
}

func fullInstallerSharedSupportEmpty(app string) bool {
	entries, err := os.ReadDir(filepath.Join(app, "Contents", "SharedSupport"))
	return err == nil && len(entries) == 0
}

// fullInstallerInitialRoots returns installer roots to try for one requested
// build. Explicit and APPLEWORM_FULL_INSTALLER_ROOT roots are operator-chosen and
// trusted as-is. Auto-discovered /Applications installers are admitted only when
// they can serve THIS version/build: a stub app with no SharedSupport payload
// (left by a failed softwareupdate postinstall), an app whose DTPlatformVersion
// names a different macOS version, or an app whose DTPlatformBuild names a
// different build is skipped. Without this, any installer on the host made
// len(roots)>0, suppressed the catalog fetch for every requested build, and
// reported extract-source-missing or copied stale inputs under fresh provenance.
func fullInstallerInitialRoots(explicit, version, build string) []string {
	candidates := fullInstallerInitialRootCandidates(explicit, version, build)
	roots := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		roots = append(roots, candidate.path)
	}
	return roots
}

func fullInstallerInitialRootCandidates(explicit, version, build string) []fullInstallerRootCandidate {
	seen := map[string]bool{}
	var roots []fullInstallerRootCandidate
	add := func(path string, cleanupOnStage bool) {
		path = strings.TrimSpace(path)
		if path == "" || seen[path] {
			return
		}
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			seen[path] = true
			roots = append(roots, fullInstallerRootCandidate{path: path, cleanupOnStage: cleanupOnStage})
		}
	}
	add(explicit, false)
	if explicit != "" {
		return roots
	}
	if env := strings.TrimSpace(os.Getenv("APPLEWORM_FULL_INSTALLER_ROOT")); env != "" {
		for _, part := range filepath.SplitList(env) {
			add(part, false)
		}
	}
	for _, match := range fullInstallerAutoDiscoveredAppPaths() {
		if fullInstallerAppServesVersion(match, version, build) {
			add(match, fullInstallerAutoDiscoveredApp(match))
		}
	}
	return roots
}

func fullInstallerAutoDiscoveredAppPaths() []string {
	var out []string
	var globs []string
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_FULL_INSTALLER_APP_DIRS")); raw != "" {
		for _, dir := range strings.Split(raw, string(os.PathListSeparator)) {
			dir = strings.TrimSpace(dir)
			if dir != "" {
				globs = append(globs, filepath.Join(dir, "Install macOS*.app"))
			}
		}
	} else {
		globs = []string{"/Applications/Install macOS*.app", filepath.Join(os.Getenv("HOME"), "Applications", "Install macOS*.app")}
	}
	for _, glob := range globs {
		matches, _ := filepath.Glob(glob)
		out = append(out, matches...)
	}
	sort.Slice(out, func(i, j int) bool {
		ai, _ := os.Stat(out[i])
		aj, _ := os.Stat(out[j])
		if ai == nil || aj == nil {
			return out[i] < out[j]
		}
		return ai.ModTime().After(aj.ModTime())
	})
	return out
}

func fullInstallerAutoDiscoveredApp(path string) bool {
	path = filepath.Clean(strings.TrimSpace(path))
	base := filepath.Base(path)
	if !strings.HasPrefix(base, "Install macOS") || !strings.HasSuffix(base, ".app") {
		return false
	}
	parent := filepath.Dir(path)
	if parent == "/Applications" {
		return true
	}
	homeApps := filepath.Join(os.Getenv("HOME"), "Applications")
	return homeApps != "Applications" && parent == filepath.Clean(homeApps)
}

// fullInstallerAppServesVersion reports whether an auto-discovered installer app
// can plausibly materialize the requested version: it must carry a non-empty
// Contents/SharedSupport payload, and when its Info.plist names platform
// version/build fields those fields must match the request. Apple sometimes
// reports a coarse DTPlatformVersion for patch installers, so an exact build
// match is authoritative when the request includes a build.
func fullInstallerAppServesVersion(app, version, build string) bool {
	entries, err := os.ReadDir(filepath.Join(app, "Contents", "SharedSupport"))
	if err != nil || len(entries) == 0 {
		return false
	}
	wantBuild := strings.TrimSpace(build)
	if wantBuild != "" {
		haveBuild := fullInstallerAppPlatformBuild(app)
		if haveBuild == wantBuild {
			return true
		}
		return fullInstallerAppSharedSupportServesVersion(app, version, build)
	}
	want := strings.TrimSpace(version)
	if want != "" {
		have := fullInstallerAppPlatformVersion(app)
		if have == want {
			return true
		}
		return fullInstallerAppSharedSupportServesVersion(app, version, build)
	}
	return true
}

func fullInstallerAppSharedSupportServesVersion(app, version, build string) bool {
	dmg := filepath.Join(app, "Contents", "SharedSupport", "SharedSupport.dmg")
	if info, err := os.Stat(dmg); err != nil || !info.Mode().IsRegular() {
		return false
	}
	mounts, err := attachDMG(dmg)
	if err != nil {
		return false
	}
	defer func() {
		for i := len(mounts) - 1; i >= 0; i-- {
			_ = exec.Command("hdiutil", "detach", mounts[i]).Run()
		}
	}()
	for _, mount := range mounts {
		for _, archive := range fullInstallerOTAArchivesUnderRoot(mount) {
			if fullInstallerOTAArchiveServesVersion(archive, version, build) {
				return true
			}
		}
	}
	return false
}

func fullInstallerOTAArchiveServesVersion(archive, version, build string) bool {
	ipsw, err := fullInstallerIPSWPath()
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, ipsw, "info", archive).CombinedOutput()
	if err != nil {
		return false
	}
	text := string(out)
	wantBuild := strings.TrimSpace(build)
	if wantBuild != "" && !strings.Contains(text, "BuildVersion = "+wantBuild) {
		return false
	}
	wantVersion := strings.TrimSpace(version)
	if wantVersion != "" && !strings.Contains(text, "Version = "+wantVersion+" ") && !strings.Contains(text, "Version = "+wantVersion+"\n") {
		return false
	}
	return true
}

var fullInstallerPlatformVersionRE = regexp.MustCompile(`<key>DTPlatformVersion</key>\s*<string>([^<]+)</string>`)
var fullInstallerPlatformBuildRE = regexp.MustCompile(`<key>DTPlatformBuild</key>\s*<string>([^<]+)</string>`)

func fullInstallerAppPlatformVersion(app string) string {
	return fullInstallerAppPlistString(app, "DTPlatformVersion", fullInstallerPlatformVersionRE)
}

func fullInstallerAppPlatformBuild(app string) string {
	return fullInstallerAppPlistString(app, "DTPlatformBuild", fullInstallerPlatformBuildRE)
}

func fullInstallerAppPlistString(app, key string, re *regexp.Regexp) string {
	plist := filepath.Join(app, "Contents", "Info.plist")
	if data, err := os.ReadFile(plist); err == nil {
		if m := re.FindSubmatch(data); m != nil {
			return strings.TrimSpace(string(m[1]))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", key, "raw", "-o", "-", plist).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// errFullInstallerMaterializerStalled marks a softwareupdate fetch that was alive but made no
// observable progress (no command output, no byte delta under the progress roots) for the stall
// window. Process liveness is not progress: before this watchdog the stager held a zero-byte
// softwareupdate for the full timeout and could not emit a typed stall, so agents hand-wrote
// unstamped blocked markers that the loader ignored and self-audit mis-aged.
var errFullInstallerMaterializerStalled = errors.New("materializer-stalled")

var fullInstallerProgressRoots = []string{"/Library/Updates"}

var fullInstallerProgressPoll = 15 * time.Second

func fullInstallerStallWindow() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_FULL_INSTALLER_STALL_SEC")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 10 * time.Minute
}

type fullInstallerLockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *fullInstallerLockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *fullInstallerLockedBuffer) snapshot() (int, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len(), b.buf.String()
}

func fullInstallerProgressBytes(roots []string) int64 {
	var total int64
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if !d.IsDir() {
				if info, ierr := d.Info(); ierr == nil {
					total += info.Size()
				}
			}
			return nil
		})
	}
	return total
}

// runFullInstallerFetchWatched runs cmd until it exits, the timeout fires, or neither its output
// nor the byte count under roots changes for window. On a stall it kills the worker-owned process
// group and returns errFullInstallerMaterializerStalled with the last checked delta.
func runFullInstallerFetchWatched(name string, args []string, timeout, window, poll time.Duration, roots []string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out := &fullInstallerLockedBuffer{}
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	kill := func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
		}
		<-done
	}
	startBytes := fullInstallerProgressBytes(roots)
	lastOut, _ := out.snapshot()
	lastBytes := startBytes
	lastProgress := time.Now()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			_, text := out.snapshot()
			return strings.TrimSpace(text), err
		case <-ticker.C:
			if time.Now().After(deadline) {
				kill()
				_, text := out.snapshot()
				return strings.TrimSpace(text), context.DeadlineExceeded
			}
			n, _ := out.snapshot()
			b := fullInstallerProgressBytes(roots)
			if n != lastOut || b != lastBytes {
				lastOut, lastBytes, lastProgress = n, b, time.Now()
				continue
			}
			if time.Since(lastProgress) >= window {
				kill()
				_, text := out.snapshot()
				return strings.TrimSpace(text), fmt.Errorf("%w: no output or byte delta under %s for %s (bytes %d before, %d at stall; output %dB); worker-owned process terminated; TARGET_TRIGGER_SENT=0",
					errFullInstallerMaterializerStalled, strings.Join(roots, ","), window, startBytes, b, n)
			}
		}
	}
}

func fetchFullInstaller(version string, timeout time.Duration) error {
	out, err := runFullInstallerFetchWatched("/usr/sbin/softwareupdate",
		[]string{"--fetch-full-installer", "--full-installer-version", version},
		timeout, fullInstallerStallWindow(), fullInstallerProgressPoll, fullInstallerProgressRoots)
	if errors.Is(err, errFullInstallerMaterializerStalled) {
		return fmt.Errorf("softwareupdate fetch %s: %w", version, err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("softwareupdate fetch timed out after %s", timeout)
	}
	if err != nil {
		return fmt.Errorf("softwareupdate fetch failed: %w: %s", err, out)
	}
	return nil
}

var fetchFullInstallerFunc = fetchFullInstaller

func fetchFullInstallerCatalogPackage(opts fullInstallerStageOptions, version, build string) (string, error) {
	catalogURL, err := fullInstallerCatalogURL()
	if err != nil {
		return "", fmt.Errorf("catalog fetch failed: %w", err)
	}
	productHint, hintErr := fullInstallerProductIDFromMetadata(version, build)
	catalogBytes, err := readFullInstallerURL(catalogURL, minDuration(opts.timeout, 2*time.Minute))
	if err != nil {
		return "", fmt.Errorf("catalog fetch failed: %w", err)
	}
	catalogJSON, err := fullInstallerCatalogBytesToJSON(catalogBytes)
	if err != nil {
		return "", fmt.Errorf("catalog parse failed: %w", err)
	}
	pkg, err := resolveFullInstallerCatalogPackage(catalogJSON, version, build, productHint, func(rawURL string) ([]byte, error) {
		return readFullInstallerURL(rawURL, minDuration(opts.timeout, 2*time.Minute))
	})
	if err != nil {
		if hintErr != nil {
			return "", fmt.Errorf("%w; product metadata hint failed: %v", err, hintErr)
		}
		return "", err
	}
	if err := ensureFullInstallerPackageDisk(opts, pkg); err != nil {
		return "", err
	}
	cacheDir, pkgPath, expandedRoot := fullInstallerPackageStagePaths(opts, build)
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return "", fmt.Errorf("catalog package cache failed: %w", err)
	}
	if !fullInstallerPackageReady(pkgPath, pkg.Size) {
		if err := downloadFullInstallerPackage(pkg.URL, pkgPath, pkg.Size, opts.timeout); err != nil {
			return "", fmt.Errorf("catalog package download failed: %w", err)
		}
	}
	if err := expandFullInstallerPackage(pkgPath, expandedRoot, opts.timeout); err != nil {
		return "", fmt.Errorf("catalog package expand failed: %w", err)
	}
	return expandedRoot, nil
}

// fullInstallerPackageStagePaths is the one definition of where a fetched InstallAssistant.pkg is cached and
// expanded. The catalog and AppleDB routes both call it, so both stage into the same installer root.
func fullInstallerPackageStagePaths(opts fullInstallerStageOptions, build string) (cacheDir, pkgPath, expandedRoot string) {
	cacheDir = filepath.Join(opts.cacheDir, sanitizeFullInstallerCacheToken(build))
	return cacheDir, filepath.Join(cacheDir, "InstallAssistant.pkg"), filepath.Join(cacheDir, "expanded")
}

// When the live Software Update sucatalog lists no InstallAssistant.pkg for a build, the package can still be
// served from Apple's CDN, and AppleDB records it per build. A sucatalog miss is therefore retried against AppleDB
// before the softwareupdate fallback (which only offers currently shipping versions). AppleDB is third-party
// data: it only nominates a URL. That URL must be on an Apple-operated host, and Apple's own distribution file
// beside the package must declare exactly the demanded BUILD and VERSION before anything large is downloaded.
const appleDBDefaultBaseURL = "https://api.appledb.dev/ios/macOS"

var (
	// errAppleDBLookupFailed: no record could be obtained (bad build token, transport, HTTP status, not JSON).
	errAppleDBLookupFailed = errors.New("appledb lookup failed")
	// errAppleDBIdentityMismatch: the record is not for the demanded macOS version/build.
	errAppleDBIdentityMismatch = errors.New("appledb record is for a different build")
	// errAppleDBNoInstallAssistant: the record carries no installassistant link that may be used.
	errAppleDBNoInstallAssistant = errors.New("appledb has no usable installassistant source")
	// errAppleDBPackageUnavailable: a link was selected but the package cannot be fetched reliably.
	errAppleDBPackageUnavailable = errors.New("appledb installassistant package unavailable")
)

// fullInstallerAppleDBReadURLFunc is the seam through which the AppleDB record lookup reads its URL.
var fullInstallerAppleDBReadURLFunc = readFullInstallerURL

var appleDBBuildTokenRE = regexp.MustCompile(`^[0-9A-Za-z]+$`)

type appleDBRecord struct {
	OSStr       string            `json:"osStr"`
	Version     string            `json:"version"`
	Build       string            `json:"build"`
	UniqueBuild string            `json:"uniqueBuild"`
	Sources     []json.RawMessage `json:"sources"`
}

type appleDBSource struct {
	Type   string         `json:"type"`
	Size   json.Number    `json:"size"`
	Hashes map[string]any `json:"hashes"`
	Links  []appleDBLink  `json:"links"`
}

// sizeBytes reads the recorded size tolerantly (plain integer, 1.3656161186e10, or a quoted number); anything
// that is not a positive whole number is no size, which resolveAppleDBInstallAssistantPackage then refuses.
func (s appleDBSource) sizeBytes() int64 {
	f, err := strconv.ParseFloat(s.Size.String(), 64)
	if err != nil || f <= 0 || f != float64(int64(f)) {
		return 0
	}
	return int64(f)
}

func (s appleDBSource) sha1() string {
	digest, _ := s.Hashes["sha1"].(string)
	return digest
}

type appleDBLink struct {
	URL    string `json:"url"`
	Active *bool  `json:"active"`
}

func fullInstallerAppleDBBaseURL() string {
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL")); raw != "" {
		return strings.TrimRight(raw, "/")
	}
	return appleDBDefaultBaseURL
}

// fullInstallerAppleDBDownloadHostTrusted reports whether a package URL taken from an AppleDB record may be
// downloaded: http(s) on an Apple-operated host. An operator who explicitly points the lookup at their own
// mirror (APPLEWORM_FULL_INSTALLER_APPLEDB_URL) vouches for that mirror's host only; AppleDB's own host never
// qualifies, so a record cannot nominate its own host to serve the multi-GB package.
func fullInstallerAppleDBDownloadHostTrusted(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, domain := range []string{"apple.com", "cdn-apple.com"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_FULL_INSTALLER_APPLEDB_URL")); raw != "" {
		mirror, mirrorErr := url.Parse(raw)
		builtin, _ := url.Parse(appleDBDefaultBaseURL)
		if mirrorErr == nil && mirror.Hostname() != "" && !strings.EqualFold(mirror.Hostname(), builtin.Hostname()) {
			return strings.EqualFold(mirror.Hostname(), host)
		}
	}
	return false
}

func appleDBRecordIsMacOS(osStr string) bool {
	switch strings.ToLower(strings.TrimSpace(osStr)) {
	case "macos", "mac os x", "os x":
		return true
	}
	return false
}

// lookupAppleDBInstallAssistant fetches <base>;<build>.json and returns the InstallAssistant.pkg AppleDB
// records for exactly this macOS version/build: the first active https link under an installassistant source
// (an active http link when no https one exists), with that source's recorded size and sha1 as Digest.
func lookupAppleDBInstallAssistant(version, build string, fetch func(string) ([]byte, error)) (fullInstallerCatalogPackage, error) {
	version = strings.TrimSpace(version)
	build = strings.TrimSpace(build)
	if !appleDBBuildTokenRE.MatchString(build) {
		return fullInstallerCatalogPackage{}, fmt.Errorf("%w: %q is not a build identifier", errAppleDBLookupFailed, build)
	}
	raw, err := fetch(fullInstallerAppleDBBaseURL() + ";" + build + ".json")
	if err != nil {
		return fullInstallerCatalogPackage{}, fmt.Errorf("%w: %w", errAppleDBLookupFailed, err)
	}
	var rec appleDBRecord
	if err := json.Unmarshal(bytes.TrimSpace(raw), &rec); err != nil {
		return fullInstallerCatalogPackage{}, fmt.Errorf("%w: record for %s/%s is not JSON: %v", errAppleDBLookupFailed, version, build, err)
	}
	recBuild := strings.TrimSpace(rec.Build)
	if !appleDBRecordIsMacOS(rec.OSStr) || strings.TrimSpace(rec.Version) != version ||
		(!strings.EqualFold(recBuild, build) && !strings.EqualFold(strings.TrimSpace(rec.UniqueBuild), build)) {
		return fullInstallerCatalogPackage{}, fmt.Errorf("%w: %s/%s requested but the record is %q %s (%s)",
			errAppleDBIdentityMismatch, version, build, rec.OSStr, rec.Version, rec.Build)
	}
	var httpsPkg, httpPkg fullInstallerCatalogPackage
	sources, inactive, notHTTP, malformed := 0, 0, 0, 0
	var untrusted []string
	for _, rawSource := range rec.Sources {
		var peek struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(rawSource, &peek) != nil || !strings.EqualFold(peek.Type, "installassistant") {
			continue
		}
		sources++
		var src appleDBSource
		if json.Unmarshal(rawSource, &src) != nil {
			malformed++
			continue
		}
		for _, link := range src.Links {
			link.URL = strings.TrimSpace(link.URL)
			u, perr := url.Parse(link.URL)
			switch {
			case link.Active != nil && !*link.Active:
				inactive++
			case perr != nil || (u.Scheme != "https" && u.Scheme != "http"):
				notHTTP++
			case !fullInstallerAppleDBDownloadHostTrusted(link.URL):
				untrusted = append(untrusted, u.Hostname())
			default:
				pkg := fullInstallerCatalogPackage{Version: rec.Version, Build: recBuild, URL: link.URL, Size: src.sizeBytes(), Digest: src.sha1()}
				if u.Scheme == "https" && httpsPkg.URL == "" {
					httpsPkg = pkg
				} else if u.Scheme == "http" && httpPkg.URL == "" {
					httpPkg = pkg
				}
			}
		}
	}
	switch {
	case httpsPkg.URL != "":
		return httpsPkg, nil
	case httpPkg.URL != "":
		return httpPkg, nil
	case sources == 0:
		return fullInstallerCatalogPackage{}, fmt.Errorf("%w for %s/%s: record lists no installassistant source", errAppleDBNoInstallAssistant, version, build)
	}
	return fullInstallerCatalogPackage{}, fmt.Errorf("%w for %s/%s: %d installassistant source(s) but no usable link (inactive=%d non-http=%d untrusted-hosts=%s malformed=%d)",
		errAppleDBNoInstallAssistant, version, build, sources, inactive, notHTTP, strings.Join(untrusted, ","), malformed)
}

// appleDBInstallAssistantURL returns the swcdn InstallAssistant.pkg URL AppleDB records for version/build.
func appleDBInstallAssistantURL(version, build string, fetch func(string) ([]byte, error)) (string, error) {
	pkg, err := lookupAppleDBInstallAssistant(version, build, fetch)
	if err != nil {
		return "", err
	}
	return pkg.URL, nil
}

// resolveAppleDBInstallAssistantPackage is appleDBInstallAssistantURL plus the recorded size. A package with no
// recorded size is refused: size is what the disk preflight and the post-download validation key off, and
// without it a multi-GB download would run unchecked.
func resolveAppleDBInstallAssistantPackage(version, build string, fetch func(string) ([]byte, error)) (fullInstallerCatalogPackage, error) {
	pkg, err := lookupAppleDBInstallAssistant(version, build, fetch)
	if err != nil {
		return fullInstallerCatalogPackage{}, err
	}
	if pkg.Size <= 0 {
		return fullInstallerCatalogPackage{}, fmt.Errorf("%w for %s/%s: AppleDB records no size for %s", errAppleDBPackageUnavailable, version, build, pkg.URL)
	}
	return pkg, nil
}

// appleDBRouteUnusable reports whether err means AppleDB could not supply a package at all (as opposed to a
// package that was supplied and then failed to stage). Only an unusable route leaves the build a catalog miss.
func appleDBRouteUnusable(err error) bool {
	return errors.Is(err, errAppleDBLookupFailed) || errors.Is(err, errAppleDBIdentityMismatch) ||
		errors.Is(err, errAppleDBNoInstallAssistant) || errors.Is(err, errAppleDBPackageUnavailable)
}

// preflightFullInstallerAppleDBPackage HEADs the recorded package before any multi-GB transfer. Only definitive
// answers block: the CDN no longer serves it (403/404/410), or reports a size other than AppleDB's. Transport
// errors, 5xx and HEAD-hostile servers fall through to the GET, which validates size itself.
func preflightFullInstallerAppleDBPackage(pkg fullInstallerCatalogPackage, timeout time.Duration) error {
	req, err := http.NewRequest(http.MethodHead, pkg.URL, nil)
	if err != nil {
		return nil
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return fmt.Errorf("%w for %s/%s: CDN answered %s for %s", errAppleDBPackageUnavailable, pkg.Version, pkg.Build, resp.Status, pkg.URL)
	case resp.StatusCode >= 200 && resp.StatusCode < 300 && resp.ContentLength >= 0 && resp.ContentLength != pkg.Size:
		return fmt.Errorf("%w for %s/%s: CDN reports size %d but AppleDB records size %d for %s",
			errAppleDBPackageUnavailable, pkg.Version, pkg.Build, resp.ContentLength, pkg.Size, pkg.URL)
	}
	return nil
}

// fetchFullInstallerAppleDBPackage stages the InstallAssistant.pkg AppleDB records for a build the sucatalog
// lacks, into the same <cache-dir>/<build> root the catalog route uses, and returns the expanded root. Order:
// lookup, identity proof (Apple's sibling distribution file), disk floor, CDN preflight, download, expand. Errors
// that mean "AppleDB cannot supply this build" satisfy appleDBRouteUnusable; every other failure carries its own
// typed reason.
func fetchFullInstallerAppleDBPackage(opts fullInstallerStageOptions, version, build string) (string, error) {
	lookupTimeout := minDuration(opts.timeout, 2*time.Minute)
	read := func(rawURL string) ([]byte, error) { return fullInstallerAppleDBReadURLFunc(rawURL, lookupTimeout) }
	pkg, err := resolveAppleDBInstallAssistantPackage(version, build, read)
	if err != nil {
		return "", err
	}
	if err := verifyAppleDBPackageIdentity(pkg, version, build, read); err != nil {
		return "", err
	}
	if err := ensureFullInstallerPackageDisk(opts, pkg); err != nil {
		return "", &fullInstallerReasonError{reason: "disk-floor", err: err}
	}
	cacheDir, pkgPath, expandedRoot := fullInstallerPackageStagePaths(opts, build)
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return "", &fullInstallerReasonError{reason: "extract-failed", err: fmt.Errorf("appledb package cache failed: %w", err)}
	}
	if !fullInstallerPackageReady(pkgPath, pkg.Size) {
		if err := preflightFullInstallerAppleDBPackage(pkg, lookupTimeout); err != nil {
			return "", err
		}
		if err := downloadFullInstallerPackage(pkg.URL, pkgPath, pkg.Size, opts.timeout); err != nil {
			return "", &fullInstallerReasonError{reason: "package-download-failed", err: fmt.Errorf("appledb package download failed: %w", err)}
		}
	}
	if err := expandFullInstallerPackage(pkgPath, expandedRoot, opts.timeout); err != nil {
		_ = os.RemoveAll(expandedRoot)
		return "", &fullInstallerReasonError{reason: "package-expand-failed", err: fmt.Errorf("appledb package expand failed: %w", err)}
	}
	return expandedRoot, nil
}

var appleDBPackageLayoutRE = regexp.MustCompile(`^(/.*/)([0-9]{3}-[0-9]{5})-[A-Za-z]_[A-Za-z0-9]+/[A-Za-z0-9]+/InstallAssistant\.pkg$`)

// appleDBDistributionURL derives, from an AppleDB package URL, the distribution file Apple publishes beside it
// (<product>.English.dist in the same directory): the very artifact the catalog route trusts for identity.
// Apple lays every installer package out as <product>-A_<token>/<hash>/InstallAssistant.pkg; a URL that does not
// follow that layout has no locatable identity and is refused.
func appleDBDistributionURL(pkgURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(pkgURL))
	if err != nil {
		return "", err
	}
	m := appleDBPackageLayoutRE.FindStringSubmatch(u.Path)
	if m == nil || strings.Contains(u.Path, "..") {
		return "", fmt.Errorf("%s is not <product>-<token>/<hash>/InstallAssistant.pkg", pkgURL)
	}
	dir := u.Path[:strings.LastIndex(u.Path, "/")+1]
	u.Path, u.RawPath, u.RawQuery, u.Fragment = dir+m[2]+".English.dist", "", "", ""
	return u.String(), nil
}

// verifyAppleDBPackageIdentity proves, before anything large is downloaded, that the package AppleDB nominated is
// the demanded macOS version/build: the distribution file Apple publishes beside it must declare exactly that
// BUILD and VERSION, the same proof the catalog route requires. AppleDB's own version/build claim is third-party
// data, and the installer app inside the package cannot stand in for it: its Info.plist DTPlatformBuild is the
// SDK build (23J519 inside the 23J520 package) and its SharedSupport only exists after the postinstall script.
func verifyAppleDBPackageIdentity(pkg fullInstallerCatalogPackage, version, build string, fetch func(string) ([]byte, error)) error {
	distURL, err := appleDBDistributionURL(pkg.URL)
	if err != nil {
		return fmt.Errorf("%w for %s/%s: cannot locate the package's distribution file to prove its identity: %v", errAppleDBPackageUnavailable, version, build, err)
	}
	raw, err := fetch(distURL)
	if err != nil {
		return fmt.Errorf("%w for %s/%s: distribution file %s: %v", errAppleDBPackageUnavailable, version, build, distURL, err)
	}
	distVersion, distBuild := parseFullInstallerDistributionIdentity(string(raw))
	if distVersion != version || distBuild != build {
		return fmt.Errorf("%w: %s/%s requested but the package's distribution declares %q/%q (%s)", errAppleDBIdentityMismatch, version, build, distVersion, distBuild, distURL)
	}
	return nil
}

func fullInstallerCatalogURL() (string, error) {
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_FULL_INSTALLER_CATALOG_URL")); raw != "" {
		return raw, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "CatalogURL").Output()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		return strings.TrimSpace(string(out)), nil
	}
	return "", errors.New("Software Update CatalogURL unavailable; set APPLEWORM_FULL_INSTALLER_CATALOG_URL or use softwareupdate fallback")
}

func fullInstallerProductIDFromMetadata(version, build string) (string, error) {
	paths := []string{}
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_FULL_INSTALLER_PRODUCT_METADATA")); raw != "" {
		paths = append(paths, raw)
	} else {
		paths = append(paths,
			"/Library/Updates/ProductMetadata.plist",
			"/System/Volumes/Data/Library/Updates/ProductMetadata.plist",
		)
	}
	var errs []string
	for _, path := range paths {
		rows, err := readFullInstallerProductMetadata(path)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		for _, row := range rows {
			if strings.TrimSpace(row.CachedProductKey) == "" {
				continue
			}
			if row.AuxInfo["VERSION"] != version || row.AuxInfo["BUILD"] != build {
				continue
			}
			if !fullInstallerMetadataTagsInstaller(row.Tags) {
				continue
			}
			return strings.TrimSpace(row.CachedProductKey), nil
		}
	}
	if len(errs) > 0 {
		return "", errors.New(strings.Join(errs, "; "))
	}
	return "", nil
}

func readFullInstallerProductMetadata(path string) ([]fullInstallerProductMetadataRow, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("empty metadata path")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, errors.New("empty metadata")
	}
	if raw[0] != '[' {
		jsonBytes, err := fullInstallerPlistFileToJSON(path)
		if err != nil {
			return nil, err
		}
		raw = bytes.TrimSpace(jsonBytes)
	}
	var rows []fullInstallerProductMetadataRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func fullInstallerPlistFileToJSON(path string) ([]byte, error) {
	return fullInstallerPlistPathToJSON(path)
}

func fullInstallerPlistPathToJSON(path string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", path).CombinedOutput()
	if err != nil {
		fallback, fallbackErr := fullInstallerPythonPlistPathToJSON(path)
		if fallbackErr == nil {
			return fallback, nil
		}
		return nil, fmt.Errorf("plutil convert %s: %w: %s; python plistlib fallback: %v", path, err, strings.TrimSpace(string(out)), fallbackErr)
	}
	return out, nil
}

func fullInstallerPythonPlistPathToJSON(path string) ([]byte, error) {
	python := strings.TrimSpace(os.Getenv("APPLEWORM_PYTHON"))
	if python == "" {
		python = "/usr/bin/python3"
	}
	script := `
import datetime
import json
import plistlib
import sys

def clean(value):
    if isinstance(value, dict):
        return {str(k): clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)

with open(sys.argv[1], "rb") as f:
    payload = plistlib.load(f)
json.dump(clean(payload), sys.stdout, separators=(",", ":"))
`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "-c", script, path).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s plistlib convert %s: %w: %s", python, path, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func fullInstallerMetadataTagsInstaller(tags []string) bool {
	for _, tag := range tags {
		if strings.HasPrefix(strings.TrimSpace(tag), "SUBUNDLE:com.apple.InstallAssistant.") {
			return true
		}
	}
	return false
}

func readFullInstallerURL(raw string, timeout time.Duration) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty URL")
	}
	if strings.HasPrefix(raw, "file://") {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, err
		}
		return os.ReadFile(u.Path)
	}
	if !strings.Contains(raw, "://") {
		return os.ReadFile(raw)
	}
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET %s returned %s", raw, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func fullInstallerCatalogBytesToJSON(raw []byte) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, errors.New("empty catalog")
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		raw, err = io.ReadAll(zr)
		closeErr := zr.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		raw = bytes.TrimSpace(raw)
	}
	if len(raw) > 0 && raw[0] == '{' {
		return raw, nil
	}
	tmp, err := os.CreateTemp("", "appleworm-full-installer-catalog-*.plist")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	return fullInstallerPlistPathToJSON(tmpPath)
}

func resolveFullInstallerCatalogPackage(catalogJSON []byte, version, build, productHint string, fetchDist func(string) ([]byte, error)) (fullInstallerCatalogPackage, error) {
	var catalog fullInstallerCatalog
	if err := json.Unmarshal(catalogJSON, &catalog); err != nil {
		return fullInstallerCatalogPackage{}, err
	}
	version = strings.TrimSpace(version)
	build = strings.TrimSpace(build)
	productHint = strings.TrimSpace(productHint)
	var productIDs []string
	if productHint != "" {
		if _, ok := catalog.Products[productHint]; ok {
			productIDs = append(productIDs, productHint)
		}
	}
	for productID := range catalog.Products {
		if productID != productHint {
			productIDs = append(productIDs, productID)
		}
	}
	if productHint == "" {
		sort.Strings(productIDs)
	} else if len(productIDs) > 1 {
		sort.Strings(productIDs[1:])
	}
	var distErrs []string
	for _, productID := range productIDs {
		product := catalog.Products[productID]
		pkg, ok := selectFullInstallerCatalogPackage(product)
		if !ok {
			continue
		}
		distURL := selectFullInstallerDistributionURL(product.Distributions)
		if distURL == "" {
			continue
		}
		dist, err := fetchDist(distURL)
		if err != nil {
			if len(distErrs) < 3 {
				distErrs = append(distErrs, fmt.Sprintf("%s: %v", productID, err))
			}
			continue
		}
		distVersion, distBuild := parseFullInstallerDistributionIdentity(string(dist))
		if distVersion != version || distBuild != build {
			continue
		}
		return fullInstallerCatalogPackage{
			ProductID: productID,
			Version:   distVersion,
			Build:     distBuild,
			URL:       pkg.URL,
			Size:      pkg.Size,
			Digest:    pkg.Digest,
		}, nil
	}
	distDetail := ""
	if len(distErrs) > 0 {
		distDetail = "; distribution errors: " + strings.Join(distErrs, "; ")
	}
	return fullInstallerCatalogPackage{}, fmt.Errorf("%w for %s/%s%s", errFullInstallerCatalogMiss, version, build, distDetail)
}

func selectFullInstallerCatalogPackage(product fullInstallerCatalogProduct) (fullInstallerCatalogPkg, bool) {
	if !fullInstallerCatalogProductLooksLikeInstaller(product) {
		return fullInstallerCatalogPkg{}, false
	}
	var fallback fullInstallerCatalogPkg
	for _, pkg := range product.Packages {
		base := strings.ToLower(filepath.Base(pkg.URL))
		switch base {
		case "installassistant.pkg":
			return pkg, true
		case "installassistantauto.pkg":
			if fallback.URL == "" {
				fallback = pkg
			}
		}
	}
	return fallback, fallback.URL != ""
}

func fullInstallerCatalogProductLooksLikeInstaller(product fullInstallerCatalogProduct) bool {
	if _, ok := product.ExtendedMetaInfo["InstallAssistantPackageIdentifiers"]; ok {
		return true
	}
	for _, pkg := range product.Packages {
		base := strings.ToLower(filepath.Base(pkg.URL))
		if base == "installassistant.pkg" || base == "installassistantauto.pkg" {
			return true
		}
	}
	return false
}

func selectFullInstallerDistributionURL(dists map[string]string) string {
	if len(dists) == 0 {
		return ""
	}
	for _, key := range []string{"English", "en", "en_US"} {
		if raw := strings.TrimSpace(dists[key]); raw != "" {
			return raw
		}
	}
	keys := make([]string, 0, len(dists))
	for key := range dists {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if raw := strings.TrimSpace(dists[key]); raw != "" {
			return raw
		}
	}
	return ""
}

var (
	fullInstallerDistFlatIdentityRE = regexp.MustCompile(`\bBUILD\s+([0-9A-Za-z]+)\s+VERSION\s+([0-9][0-9.]*)\b`)
	fullInstallerDistAuxinfoRE      = regexp.MustCompile(`(?s)<auxinfo>(.*?)</auxinfo>`)
	fullInstallerDistBuildKeyRE     = regexp.MustCompile(`<key>BUILD</key>\s*<string>\s*([0-9A-Za-z]+)\s*</string>`)
	fullInstallerDistVersionKeyRE   = regexp.MustCompile(`<key>VERSION</key>\s*<string>\s*([0-9][0-9.]*)\s*</string>`)
)

// parseFullInstallerDistributionIdentity returns the macOS version/build a Software Update distribution file
// declares in its <auxinfo> block. Apple serves them as a plist dict (<key>BUILD</key><string>..</string>), so
// that form is read from inside <auxinfo> only; the flattened "BUILD x VERSION y" text is kept because earlier
// fixtures and renderings use it. Both values are required: a partial identity is never returned.
func parseFullInstallerDistributionIdentity(text string) (version, build string) {
	if m := fullInstallerDistFlatIdentityRE.FindStringSubmatch(text); len(m) == 3 {
		return strings.TrimSpace(m[2]), strings.TrimSpace(m[1])
	}
	aux := fullInstallerDistAuxinfoRE.FindStringSubmatch(text)
	if len(aux) != 2 {
		return "", ""
	}
	buildKey := fullInstallerDistBuildKeyRE.FindStringSubmatch(aux[1])
	versionKey := fullInstallerDistVersionKeyRE.FindStringSubmatch(aux[1])
	if len(buildKey) != 2 || len(versionKey) != 2 {
		return "", ""
	}
	return strings.TrimSpace(versionKey[1]), strings.TrimSpace(buildKey[1])
}

func ensureFullInstallerPackageDisk(opts fullInstallerStageOptions, pkg fullInstallerCatalogPackage) error {
	if pkg.Size <= 0 {
		return nil
	}
	free, err := fullInstallerObservedFreeGB(opts)
	if err != nil {
		return err
	}
	packageGB := int((pkg.Size + (1024 * 1024 * 1024) - 1) / (1024 * 1024 * 1024))
	required := opts.minFreeGB + (2 * packageGB)
	if free < required {
		return &fullInstallerDiskFloorError{
			FreeGB: free, RequiredGB: required, BaseFloorGB: opts.minFreeGB, ScratchGB: required - opts.minFreeGB,
		}
	}
	return nil
}

func fullInstallerBlockedBuildFromError(version, build, phase string, err error) fullInstallerBlockedBuild {
	row := fullInstallerBlockedBuild{
		Version: version, Build: build, Reason: classifyFullInstallerStageError(err), Phase: phase,
		Detail: err.Error(), ObservedUnix: time.Now().Unix(),
	}
	var diskFloor *fullInstallerDiskFloorError
	if errors.As(err, &diskFloor) {
		row.FreeGB = diskFloor.FreeGB
		row.FloorGB = diskFloor.RequiredGB
		row.DeficitGB = maxInt(0, diskFloor.RequiredGB-diskFloor.FreeGB)
	}
	return row
}

func fullInstallerPackageReady(path string, size int64) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if size > 0 && info.Size() != size {
		return false
	}
	return true
}

func downloadFullInstallerPackage(rawURL, dst string, size int64, timeout time.Duration) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	tmp := dst + ".partial"
	_ = os.Remove(tmp)
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("GET %s returned %s", rawURL, resp.Status)
	}
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if size > 0 {
		info, err := os.Stat(tmp)
		if err != nil {
			_ = os.Remove(tmp)
			return err
		}
		if info.Size() != size {
			_ = os.Remove(tmp)
			return fmt.Errorf("downloaded package size %d != catalog size %d", info.Size(), size)
		}
	}
	return os.Rename(tmp, dst)
}

func expandFullInstallerPackage(pkgPath, expandedRoot string, timeout time.Duration) error {
	if err := os.RemoveAll(expandedRoot); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(expandedRoot), 0o750); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/pkgutil", "--expand-full", pkgPath, expandedRoot).CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("pkgutil expand timed out after %s", timeout)
	}
	if err != nil {
		return fmt.Errorf("pkgutil --expand-full failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func sanitizeFullInstallerCacheToken(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "unknown"
	}
	re := regexp.MustCompile(`[^0-9A-Za-z._-]+`)
	return re.ReplaceAllString(raw, "_")
}

func fullInstallerSoftwareUpdateFallbackAllowed(err error) bool {
	if err == nil {
		return true
	}
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("APPLEWORM_FULL_INSTALLER_SOFTWAREUPDATE_FALLBACK")))
	if mode == "0" || mode == "false" || mode == "off" {
		return false
	}
	reason := classifyFullInstallerStageError(err)
	return reason == "catalog-fetch" || reason == "catalog-miss"
}

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if b <= 0 || a < b {
		return a
	}
	return b
}

func materializeFullInstallerFromRoot(opts fullInstallerStageOptions, root, build string, need fullInstallerStageDemand) (fullInstallerMaterializeResult, error) {
	var mounted []string
	defer func() {
		for i := len(mounted) - 1; i >= 0; i-- {
			_ = exec.Command("hdiutil", "detach", mounted[i]).Run()
		}
	}()
	roots := fullInstallerRootCandidates(root)
	queue := append([]string(nil), roots...)
	seen := map[string]bool{}
	seenArchives := map[string]bool{}
	result := fullInstallerMaterializeResult{components: map[string]bool{}}
	diag := fullInstallerLayoutDiagnostics{stepErrs: map[string]error{}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur == "" || seen[cur] {
			continue
		}
		seen[cur] = true
		if fullInstallerRootCanSatisfy(cur, need) {
			part, err := copyFullInstallerInputs(opts, cur, build, need)
			if err == nil {
				result = mergeFullInstallerResult(result, part)
				result.source = cur
				if len(fullInstallerMissingInputsAfterMaterialize(need, result)) == 0 {
					return result, nil
				}
			}
		}
		for _, archive := range fullInstallerOTAArchivesUnderRoot(cur) {
			if seenArchives[archive] {
				continue
			}
			seenArchives[archive] = true
			diag.archives++
			part, err := copyFullInstallerInputsFromOTAArchive(opts, archive, build, need)
			for input, stepErr := range part.stepErrs {
				diag.stepErrs[input] = stepErr
			}
			if err == nil {
				result = mergeFullInstallerResult(result, part)
				if len(fullInstallerMissingInputsAfterMaterialize(need, result)) == 0 {
					return result, nil
				}
			}
		}
		for _, dmg := range fullInstallerNestedDMGs(cur) {
			diag.dmgs++
			mounts, err := attachDMG(dmg)
			if err != nil {
				diag.attachErrs = append(diag.attachErrs, fmt.Errorf("%s: %w", filepath.Base(dmg), err))
				continue
			}
			mounted = append(mounted, mounts...)
			queue = append(queue, mounts...)
		}
	}
	return result, classifyFullInstallerMaterializeFailure(root, need, result, diag)
}

// classifyFullInstallerMaterializeFailure turns what the walk observed into a typed blocker. The message keeps the
// legacy "no mounted full-installer system root yielded required inputs" text for operators; the reason tag, not
// that wording, is what classifyFullInstallerStageError reads.
func classifyFullInstallerMaterializeFailure(root string, need fullInstallerStageDemand, got fullInstallerMaterializeResult, diag fullInstallerLayoutDiagnostics) error {
	missing := fullInstallerMissingInputsAfterMaterialize(need, got)
	base := fmt.Errorf("no mounted full-installer system root yielded required inputs; root=%s missing=%s", root, strings.Join(missing, ","))
	tag := func(reason string, cause error) error {
		if cause != nil {
			return &fullInstallerReasonError{reason: reason, err: fmt.Errorf("%w: %v", base, cause)}
		}
		return &fullInstallerReasonError{reason: reason, err: base}
	}
	if diag.archives == 0 {
		if len(diag.attachErrs) > 0 && len(diag.attachErrs) == diag.dmgs {
			return tag(fullInstallerReasonDMGAttachFailed, diag.attachErrs[0])
		}
		return tag(fullInstallerReasonAssetLayoutUnknown, nil)
	}
	// An OTA asset was found. Blame the extractor for the first missing input kind that recorded an error.
	for _, input := range []string{"dyld", "kernelcache", "components"} {
		if !fullInstallerInputMissing(missing, input) {
			continue
		}
		if stepErr := diag.stepErrs[input]; stepErr != nil {
			if errors.Is(stepErr, errFullInstallerIPSWMissing) {
				return tag(fullInstallerReasonIPSWMissing, stepErr)
			}
			return tag(fullInstallerReasonOTAExtractFailed, fmt.Errorf("%s: %w", input, stepErr))
		}
	}
	return tag(fullInstallerReasonComponentNotInPayload, nil)
}

func fullInstallerInputMissing(missing []string, input string) bool {
	for _, m := range missing {
		if m == input || (input == "components" && strings.HasPrefix(m, "component:")) {
			return true
		}
	}
	return false
}

func fullInstallerRootCandidates(root string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" || seen[path] {
			return
		}
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			seen[path] = true
			out = append(out, path)
		}
	}
	add(root)
	add(filepath.Join(root, "Contents", "SharedSupport"))
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if path != root && strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator)) > 10 {
			return filepath.SkipDir
		}
		if d.Name() == "SharedSupport" && filepath.Base(filepath.Dir(path)) == "Contents" {
			add(path)
			add(filepath.Dir(filepath.Dir(path)))
			return filepath.SkipDir
		}
		return nil
	})
	return out
}

func fullInstallerRootCanSatisfy(root string, need fullInstallerStageDemand) bool {
	if len(need.requiredInputs) == 0 || need.requiredInputs["dyld"] {
		if _, ok := findDyldCacheUnderRoot(root); ok {
			return true
		}
	}
	if need.requiredInputs["kernelcache"] {
		if len(kernelcacheSourcesUnderRoot(root)) > 0 {
			return true
		}
	}
	if need.requiredInputs["components"] {
		if need.componentPattern != "" {
			for _, marker := range []string{"System", "usr"} {
				if info, err := os.Stat(filepath.Join(root, marker)); err == nil && info.IsDir() {
					return true
				}
			}
		}
		for _, image := range need.requiredImages {
			if _, err := os.Stat(filepath.Join(root, strings.TrimPrefix(image, "/"))); err == nil {
				return true
			}
		}
	}
	return false
}

func copyFullInstallerInputs(opts fullInstallerStageOptions, root, build string, need fullInstallerStageDemand) (fullInstallerMaterializeResult, error) {
	result := fullInstallerMaterializeResult{components: map[string]bool{}, source: root}
	if len(need.requiredInputs) == 0 || need.requiredInputs["dyld"] || (need.requiredInputs["components"] && !need.componentsOnly) {
		if cache, ok := findDyldCacheUnderRoot(root); ok {
			if err := copyDyldCacheSet(cache, filepath.Join(opts.workDir, "new", build+"__MacOS"), build, "full-installer:"+root); err != nil {
				return result, err
			}
			result.dyld = true
		}
	}
	if need.requiredInputs["components"] && need.componentPattern != "" {
		re, err := regexp.Compile(need.componentPattern)
		if err != nil {
			return result, fmt.Errorf("component pattern: %w", err)
		}
		outRoot := fullInstallerComponentsOutRoot(opts, build, need)
		staged, err := copyFullInstallerComponentTree(root, outRoot, re)
		if err != nil {
			return result, err
		}
		for _, image := range staged {
			result.components[image] = true
		}
	} else if need.requiredInputs["components"] {
		outRoot := fullInstallerComponentsOutRoot(opts, build, need)
		for _, image := range need.requiredImages {
			src := filepath.Join(root, strings.TrimPrefix(image, "/"))
			if info, err := os.Stat(src); err == nil && info.Mode().IsRegular() {
				dst := filepath.Join(outRoot, strings.TrimPrefix(image, "/"))
				if err := copyRegularFile(src, dst); err != nil {
					return result, err
				}
				result.components[image] = true
			}
		}
		if len(result.components) > 0 {
			_ = os.WriteFile(filepath.Join(outRoot, ".components_extracted"), []byte("full-installer\n"), 0o644)
		}
	}
	if need.requiredInputs["kernelcache"] {
		sources := kernelcacheSourcesUnderRoot(root)
		if len(sources) > 0 {
			out := filepath.Join(opts.kernelDir, strings.ToUpper(build))
			for _, src := range sources {
				name := filepath.Base(src)
				if name == "kernel" {
					name = "kernel.live"
				}
				if err := copyRegularFile(src, filepath.Join(out, name)); err != nil {
					return result, err
				}
			}
			result.kernel = true
		}
	}
	return result, nil
}

func copyFullInstallerInputsFromOTAArchive(opts fullInstallerStageOptions, archive, build string, need fullInstallerStageDemand) (fullInstallerMaterializeResult, error) {
	source := "full-installer-ota:" + archive
	result := fullInstallerMaterializeResult{components: map[string]bool{}, source: source, stepErrs: map[string]error{}}
	tmp, err := os.MkdirTemp("", "appleworm-full-installer-ota-*")
	if err != nil {
		return result, err
	}
	defer os.RemoveAll(tmp)
	if len(need.requiredInputs) == 0 || need.requiredInputs["dyld"] {
		out := filepath.Join(tmp, "dyld")
		if err := extractFullInstallerOTADyld(archive, out, opts.timeout); err != nil {
			result.stepErrs["dyld"] = err
		} else if cache, ok := findDyldCacheUnderRoot(fullInstallerOTAExtractedRoot(out, build)); ok {
			if err := copyDyldCacheSet(cache, filepath.Join(opts.workDir, "new", build+"__MacOS"), build, source); err != nil {
				return result, err
			}
			result.dyld = true
		}
	}
	if need.requiredInputs["kernelcache"] {
		out := filepath.Join(tmp, "kernel")
		if err := extractFullInstallerOTAKernel(archive, out, opts.timeout); err != nil {
			result.stepErrs["kernelcache"] = err
		} else if sources := kernelcacheSourcesUnderRoot(fullInstallerOTAExtractedRoot(out, build)); len(sources) > 0 {
			dst := filepath.Join(opts.kernelDir, strings.ToUpper(build))
			for _, src := range sources {
				if err := copyRegularFile(src, filepath.Join(dst, filepath.Base(src))); err != nil {
					return result, err
				}
			}
			result.kernel = true
		}
	}
	if need.requiredInputs["components"] && need.componentPattern != "" {
		out := filepath.Join(tmp, "components")
		otaPattern, err := fullInstallerOTAPatternFromAbsolute(need.componentPattern)
		if err != nil {
			result.stepErrs["components"] = err
		} else if err := runFullInstallerIPSWOTAExtract([]string{"ota", "extract", archive, "--pattern", otaPattern, "--confirm", "--output", out}, opts.timeout); err != nil {
			result.stepErrs["components"] = err
		} else {
			// Every member the pattern selected is a component; stage them all beside the cache-backed build.
			outRoot := fullInstallerComponentsOutRoot(opts, build, need)
			staged, err := copyFullInstallerComponentTree(fullInstallerOTAExtractedRoot(out, build), outRoot, nil)
			if err != nil {
				return result, err
			}
			for _, image := range staged {
				result.components[image] = true
			}
		}
	} else if need.requiredInputs["components"] && len(need.requiredImages) > 0 {
		out := filepath.Join(tmp, "components")
		if err := extractFullInstallerOTAComponents(archive, out, need.requiredImages, opts.timeout); err != nil {
			result.stepErrs["components"] = err
		} else {
			// ipsw lays payload members out under <build>__MacOS/<absolute path>; stage them where the diff engine
			// (appleCVEMacOSStandaloneInputReady) looks: <build>__MacOS/components/<absolute path>.
			extracted := fullInstallerOTAExtractedRoot(out, build)
			outRoot := fullInstallerComponentsOutRoot(opts, build, need)
			for _, image := range need.requiredImages {
				src := filepath.Join(extracted, strings.TrimPrefix(filepath.Clean("/"+image), "/"))
				info, statErr := os.Stat(src)
				if statErr != nil || !info.Mode().IsRegular() || info.Size() == 0 {
					continue
				}
				dst := filepath.Join(outRoot, strings.TrimPrefix(filepath.Clean("/"+image), "/"))
				if err := copyRegularFile(src, dst); err != nil {
					return result, err
				}
				result.components[image] = true
			}
			if len(result.components) > 0 {
				_ = os.WriteFile(filepath.Join(outRoot, ".components_extracted"), []byte("full-installer-ota\n"), 0o644)
			}
		}
	}
	if !result.dyld && !result.kernel && len(result.components) == 0 {
		return result, errors.New("OTA archive yielded no requested full-installer inputs")
	}
	return result, nil
}

// fullInstallerOTAExtractedRoot returns the <build>__MacOS directory ipsw ota extract writes under out. The build
// named by the OTA's own Info.plist is preferred; a single other *__MacOS directory is accepted so a point-release
// naming difference never hides a successful extraction.
func fullInstallerOTAExtractedRoot(out, build string) string {
	exact := filepath.Join(out, build+"__MacOS")
	if info, err := os.Stat(exact); err == nil && info.IsDir() {
		return exact
	}
	matches, _ := filepath.Glob(filepath.Join(out, "*__MacOS"))
	if len(matches) == 1 {
		return matches[0]
	}
	return exact
}

// fullInstallerOTAComponentPattern builds the anchored regexp ipsw ota extract --pattern uses to pull exactly the
// demanded standalone images (absolute runtime paths) out of the OTA payload.
func fullInstallerOTAComponentPattern(images []string) string {
	var parts []string
	for _, image := range images {
		rel := strings.TrimPrefix(filepath.Clean("/"+strings.TrimSpace(image)), "/")
		if rel == "" {
			continue
		}
		parts = append(parts, regexp.QuoteMeta(rel))
	}
	sort.Strings(parts)
	return "(^|/)(" + strings.Join(parts, "|") + ")$"
}

func extractFullInstallerOTAComponents(archive, out string, images []string, timeout time.Duration) error {
	return runFullInstallerIPSWOTAExtract([]string{
		"ota", "extract", archive,
		"--pattern", fullInstallerOTAComponentPattern(images), "--confirm",
		"--output", out,
	}, timeout)
}

func extractFullInstallerOTADyld(archive, out string, timeout time.Duration) error {
	return runFullInstallerIPSWOTAExtract([]string{
		"ota", "extract", archive,
		"--dyld", "--dyld-arch", "arm64e", "--confirm",
		"--output", out,
	}, timeout)
}

func extractFullInstallerOTAKernel(archive, out string, timeout time.Duration) error {
	return runFullInstallerIPSWOTAExtract([]string{
		"ota", "extract", archive,
		"--kernel", "--flat",
		"--output", out,
	}, timeout)
}

var runFullInstallerIPSWOTAExtract = runFullInstallerIPSWOTAExtractDefault

func runFullInstallerIPSWOTAExtractDefault(args []string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 6 * time.Hour
	}
	ipsw, err := fullInstallerIPSWPath()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, ipsw, args...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("ipsw %s timed out after %s", strings.Join(args, " "), timeout)
	}
	if err != nil {
		return fmt.Errorf("ipsw %s failed: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func fullInstallerIPSWPath() (string, error) {
	if p, err := exec.LookPath("ipsw"); err == nil {
		return p, nil
	}
	for _, p := range []string{"/opt/homebrew/bin/ipsw", "/usr/local/bin/ipsw"} {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", errFullInstallerIPSWMissing
}

func findDyldCacheUnderRoot(root string) (string, bool) {
	for _, rel := range []string{
		filepath.Join("System", "Library", "dyld", "dyld_shared_cache_arm64e"),
		filepath.Join("System", "Volumes", "Preboot", "Cryptexes", "OS", "System", "Library", "dyld", "dyld_shared_cache_arm64e"),
	} {
		p := filepath.Join(root, rel)
		if appleCVEMacOSDyldCacheComplete(p) {
			return p, true
		}
	}
	found := ""
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || found != "" {
			return nil
		}
		if d.IsDir() {
			if path != root && strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator)) > 7 {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Base(path) == "dyld_shared_cache_arm64e" && appleCVEMacOSDyldCacheComplete(path) {
			found = path
		}
		return nil
	})
	return found, found != ""
}

func copyDyldCacheSet(cache, outDir, build, source string) error {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return err
	}
	base := filepath.Base(cache)
	srcDir := filepath.Dir(cache)
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name != base && !strings.HasPrefix(name, base+".") {
			continue
		}
		if strings.HasSuffix(name, ".a2s") || strings.HasSuffix(name, ".appleworm-provenance.json") {
			continue
		}
		if err := copyRegularFile(filepath.Join(srcDir, name), filepath.Join(outDir, name)); err != nil {
			return err
		}
	}
	main := filepath.Join(outDir, base)
	sum, err := fileSHA256(main)
	if err != nil {
		return err
	}
	sidecar := map[string]string{"build": build, "cache_sha256": sum, "source": source}
	raw, _ := json.Marshal(sidecar)
	return os.WriteFile(main+".appleworm-provenance.json", append(raw, '\n'), 0o644)
}

func kernelcacheSourcesUnderRoot(root string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(path string) {
		if seen[path] || !appleCVEKernelcachePathReady(path) {
			return
		}
		seen[path] = true
		out = append(out, path)
	}
	for _, glob := range []string{
		filepath.Join(root, "System", "Library", "KernelCollections", "*.kc"),
		filepath.Join(root, "System", "Library", "Kernels", "kernel"),
	} {
		matches, _ := filepath.Glob(glob)
		for _, match := range matches {
			add(match)
		}
	}
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator)) > 7 {
				return filepath.SkipDir
			}
			return nil
		}
		name := filepath.Base(path)
		if strings.HasPrefix(name, "kernelcache.release") || strings.HasSuffix(name, ".kc") || name == "kernel.live" {
			add(path)
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func fullInstallerOTAArchivesUnderRoot(root string) []string {
	var out []string
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator)) > 6 {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(filepath.Ext(path), ".zip") && strings.Contains(path, "MacSoftwareUpdate") {
			out = append(out, path)
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func fullInstallerNestedDMGs(root string) []string {
	var out []string
	skip := regexp.MustCompile(`(?i)(BaseSystem|Recovery|Diagnostics)`)
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || len(out) >= 12 {
			return nil
		}
		if d.IsDir() {
			if path != root && strings.Count(strings.TrimPrefix(path, root), string(filepath.Separator)) > 4 {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(filepath.Ext(path), ".dmg") && !skip.MatchString(filepath.Base(path)) {
			out = append(out, path)
		}
		return nil
	})
	return out
}

func attachDMG(path string) ([]string, error) {
	out, err := exec.Command("hdiutil", "attach", "-plist", "-nobrowse", "-readonly", path).CombinedOutput()
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile(`(?s)<key>mount-point</key>\s*<string>([^<]+)</string>`)
	var mounts []string
	for _, m := range re.FindAllStringSubmatch(string(out), -1) {
		if len(m) > 1 {
			mounts = append(mounts, m[1])
		}
	}
	if len(mounts) == 0 {
		return nil, errors.New("hdiutil attach returned no mount-point")
	}
	return mounts, nil
}

// fullInstallerComponentsOutRoot is where staged standalone components go: the caller-named directory in repair mode,
// otherwise the new-side <build>__MacOS/components tree the diff engine reads.
func fullInstallerComponentsOutRoot(opts fullInstallerStageOptions, build string, need fullInstallerStageDemand) string {
	if dir := strings.TrimSpace(need.componentsDir); dir != "" {
		return dir
	}
	return filepath.Join(opts.workDir, "new", build+"__MacOS", "components")
}

// copyFullInstallerComponentTree copies every non-empty regular file under root into outRoot at the same relative
// path. A non-nil re further selects files by absolute path ("/"+relative). It returns the absolute paths staged.
func copyFullInstallerComponentTree(root, outRoot string, re *regexp.Regexp) ([]string, error) {
	var staged []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		abs := "/" + filepath.ToSlash(rel)
		if re != nil && !re.MatchString(abs) {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() == 0 {
			return nil
		}
		if err := copyRegularFile(path, filepath.Join(outRoot, rel)); err != nil {
			return err
		}
		staged = append(staged, abs)
		return nil
	})
	sort.Strings(staged)
	return staged, err
}

// fullInstallerOTAPatternFromAbsolute rewrites an absolute-path regexp of the form ^(/alt1|/alt2|...)$ (the shape
// variant-refresh's COMPONENT_EXTRACT_PATTERN uses) into the relative form ipsw ota extract matches against: OTA
// payload paths carry no leading slash. The rewrite removes exactly the one "/" that opens each top-level
// alternative and leaves every other byte of the source untouched. It stays textual on purpose: ipsw hands the
// pattern to Apple's `aa extract -include-regex` (POSIX ERE), which rejects the (?:...) / (?-ms:\A...) spellings a
// regexp/syntax round trip emits. A pattern that is not of that shape, or whose alternative has no leading "/", is
// an error, never a silent partial rewrite.
func fullInstallerOTAPatternFromAbsolute(pattern string) (string, error) {
	if !strings.HasPrefix(pattern, "^(") || !strings.HasSuffix(pattern, ")$") {
		return "", errors.New("component pattern must have the form ^(/alt|/alt)$")
	}
	var out strings.Builder
	out.WriteString("^(")
	depth := 1
	atAltStart := true
	inBracket := false
	body := pattern[2:]
	for i := 0; i < len(body); i++ {
		c := body[i]
		if atAltStart {
			if c != '/' {
				return "", fmt.Errorf("component pattern alternative does not start with '/': %.40q", body[i:])
			}
			atAltStart = false
			continue
		}
		out.WriteByte(c)
		switch {
		case c == '\\' && i+1 < len(body):
			i++
			out.WriteByte(body[i])
		case inBracket:
			if c == ']' {
				inBracket = false
			}
		case c == '[':
			inBracket = true
			// '^' and a ']' right after '[' / '[^' are class members, not the end of the class.
			if i+1 < len(body) && body[i+1] == '^' {
				i++
				out.WriteByte(body[i])
			}
			if i+1 < len(body) && body[i+1] == ']' {
				i++
				out.WriteByte(body[i])
			}
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth < 0 {
				return "", errors.New("component pattern has unbalanced parentheses")
			}
		case c == '|' && depth == 1:
			atAltStart = true
		}
	}
	if depth != 0 || inBracket {
		return "", errors.New("component pattern has unbalanced groups")
	}
	rel := out.String()
	if _, err := regexp.Compile(rel); err != nil {
		return "", fmt.Errorf("component pattern rewrite: %w", err)
	}
	return rel, nil
}

// runVariantComponentsRepair stages the standalone components of an already cache-backed build that has no raw IPSW
// from the build's own installer: an installer app/root, or the InstallAssistant.pkg the full-installer stager cached.
// It never fetches, never touches dyld or kernelcache, and writes no completion marker: the selector and destination
// come from the caller (variant-refresh owns the carrier-shape pattern and decides, after its own verification, when
// the tree counts as staged), so this mode holds neither a component list nor marker semantics of its own.
func runVariantComponentsRepair(opts fullInstallerStageOptions) error {
	build := strings.TrimSpace(opts.repairBuild)
	if build == "" || strings.ContainsAny(build, "*?[/") {
		return fmt.Errorf("-repair-components: invalid build %q", opts.repairBuild)
	}
	pattern := strings.TrimSpace(opts.repairPattern)
	if pattern == "" {
		return errors.New("-repair-components requires -extract-pattern")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("-extract-pattern: %w", err)
	}
	dir := strings.TrimSpace(opts.repairDir)
	if dir == "" {
		return errors.New("-repair-components requires -components-dir")
	}
	version := ""
	if rows, err := loadFullInstallerManifest(opts.manifest); err == nil {
		for _, row := range rows {
			if strings.TrimSpace(row.Build) == build {
				version, _ = fullInstallerRowVersionBuild(row)
				break
			}
		}
	}
	need := fullInstallerStageDemand{
		requiredInputs:   map[string]bool{"components": true},
		componentPattern: pattern,
		componentsDir:    dir,
		componentsOnly:   true,
	}
	var remote func(version, build string) string
	if opts.resolve {
		remote = newFullInstallerRemoteSourceResolver(opts)
	}
	if opts.dryRun {
		fmt.Printf("DRY_RUN: would repair components for %s (%s) into %s%s\n", version, build, dir, fullInstallerSourceSuffix(opts, version, build, remote))
		return nil
	}
	free, ferr := fullInstallerObservedFreeGB(opts)
	if ferr != nil {
		return fmt.Errorf("components repair %s: disk probe failed: %w", build, ferr)
	}
	if free < opts.minFreeGB {
		fmt.Printf("BLOCKED_COMPONENT_REPAIR: %s reason=disk-floor detail=free %dGB below floor %dGB\n", build, free, opts.minFreeGB)
		return fmt.Errorf("components repair %s blocked: disk-floor", build)
	}
	if source, _ := fullInstallerLocalSource(opts, version, build); source == "" {
		// Repair never fetches: name what a stage pass would have to download instead of guessing at it.
		fmt.Printf("BLOCKED_COMPONENT_REPAIR: %s reason=installer-not-found detail=no local installer root or cached package;%s\n",
			build, fullInstallerSourceSuffix(opts, version, build, remote))
		return fmt.Errorf("components repair %s blocked: installer-not-found", build)
	}
	result, err := materializeFullInstallerBuild(opts, version, build, need)
	if err == nil {
		if missing := fullInstallerMissingInputsAfterMaterialize(need, result); len(missing) > 0 {
			err = fmt.Errorf("components repair staged nothing: %s", strings.Join(missing, ","))
		}
	}
	if err != nil {
		fmt.Printf("BLOCKED_COMPONENT_REPAIR: %s reason=%s detail=%s\n", build, classifyFullInstallerStageError(err), err.Error())
		return fmt.Errorf("components repair %s blocked", build)
	}
	fmt.Printf("REPAIRED_COMPONENTS: %s files=%d source=%s\n", build, len(result.components), result.fetchSource)
	return nil
}

func copyRegularFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", src)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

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
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func mergeFullInstallerResult(a, b fullInstallerMaterializeResult) fullInstallerMaterializeResult {
	if a.components == nil {
		a.components = map[string]bool{}
	}
	a.dyld = a.dyld || b.dyld
	a.kernel = a.kernel || b.kernel
	if b.source != "" {
		a.source = b.source
	}
	for k, v := range b.components {
		if v {
			a.components[k] = true
		}
	}
	return a
}

func fullInstallerMissingInputsAfterMaterialize(need fullInstallerStageDemand, got fullInstallerMaterializeResult) []string {
	req := need.requiredInputs
	if len(req) == 0 {
		req = map[string]bool{"dyld": true}
	}
	var missing []string
	for input := range req {
		switch input {
		case "dyld":
			if !got.dyld {
				missing = append(missing, "dyld")
			}
		case "kernelcache":
			if !got.kernel {
				missing = append(missing, "kernelcache")
			}
		case "components":
			if need.componentPattern != "" {
				if len(got.components) == 0 {
					missing = append(missing, "components")
				}
				break
			}
			for _, image := range need.requiredImages {
				if !got.components[image] {
					missing = append(missing, "component:"+image)
				}
			}
		}
	}
	sort.Strings(missing)
	return missing
}

func classifyFullInstallerStageError(err error) string {
	if errors.Is(err, errFullInstallerMaterializerStalled) {
		return "materializer-stalled"
	}
	// Typed verdicts win over wording, so the AppleDB route never depends on message text to classify.
	var tagged *fullInstallerReasonError
	if errors.As(err, &tagged) && tagged.reason != "" {
		return tagged.reason
	}
	if errors.Is(err, errFullInstallerCatalogMiss) {
		return "catalog-miss"
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "softwareupdate fetch failed") || strings.Contains(text, "softwareupdate fetch timed out"):
		return "softwareupdate-fetch"
	case strings.Contains(text, "no installer app matched"):
		return "softwareupdate-mismatch"
	case strings.Contains(text, "disk floor") || strings.Contains(text, "below full-installer"):
		return "disk-floor"
	case strings.Contains(text, "catalog has no installassistant"):
		return "catalog-miss"
	case strings.Contains(text, "catalog fetch") || strings.Contains(text, "catalog parse"):
		return "catalog-fetch"
	case strings.Contains(text, "catalog package download"):
		return "package-download-failed"
	case strings.Contains(text, "catalog package expand") || strings.Contains(text, "pkgutil"):
		return "package-expand-failed"
	case strings.Contains(text, "softwareupdate"):
		return "softwareupdate-fetch"
	case strings.Contains(text, "no installer root"):
		return "installer-not-found"
	case strings.Contains(text, "no mounted"):
		return "extract-source-missing"
	default:
		return "extract-failed"
	}
}

func fullInstallerStageBlockerConsumesAttempt(reason string, opts fullInstallerStageOptions) bool {
	return !(opts.fetch && reason == "catalog-miss")
}

func fullInstallerInputList(inputs map[string]bool) string {
	if len(inputs) == 0 {
		return "dyld"
	}
	var out []string
	for input := range inputs {
		out = append(out, input)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func fullInstallerSourceBlockerReason(reason string) bool {
	switch strings.TrimSpace(reason) {
	case "catalog-miss", "softwareupdate-fetch", "softwareupdate-mismatch", "upstream-embargoed", "materializer-stalled":
		return true
	default:
		return false
	}
}

func loadFullInstallerSourceBlockedBuilds() map[string]fullInstallerBlockedBuild {
	out := map[string]fullInstallerBlockedBuild{}
	raw, err := os.ReadFile(fullInstallerBlockedMarkerPath())
	if err != nil {
		return out
	}
	var doc struct {
		GeneratedUnix int64                       `json:"generated_unix"`
		BlockedBuilds []fullInstallerBlockedBuild `json:"blocked_builds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out
	}
	for _, row := range doc.BlockedBuilds {
		build := strings.TrimSpace(row.Build)
		if build == "" || !fullInstallerSourceBlockerReason(row.Reason) {
			continue
		}
		// Legacy markers have one document timestamp. New markers preserve each
		// build's first failure time so rewriting a sibling cannot renew its TTL.
		if row.ObservedUnix <= 0 {
			row.ObservedUnix = doc.GeneratedUnix
		}
		if row.ObservedUnix <= 0 || time.Since(time.Unix(row.ObservedUnix, 0)) > fullInstallerBlockedMarkerTTL {
			continue
		}
		out[build] = row
	}
	return out
}

func fullInstallerBlockedMarkerPath() string {
	return filepath.Join("work", "variant-full-installer-stage-blocked-macos.json")
}

func writeFullInstallerBlockedMarker(opts fullInstallerStageOptions, blocked []fullInstallerBlockedBuild) error {
	free, _ := fullInstallerObservedFreeGB(opts)
	floor := opts.minFreeGB
	now := time.Now()
	reasons := map[string]bool{}
	var reasonList []string
	for i := range blocked {
		if blocked[i].ObservedUnix <= 0 {
			blocked[i].ObservedUnix = now.Unix()
		}
		b := blocked[i]
		if b.Reason == "disk-floor" && b.FloorGB > floor {
			floor = b.FloorGB
			free = b.FreeGB
		}
		if b.Reason != "" && !reasons[b.Reason] {
			reasons[b.Reason] = true
			reasonList = append(reasonList, b.Reason)
		}
	}
	sort.Strings(reasonList)
	doc := map[string]any{
		"schema_version":  1,
		"lane":            "variant-full-installer-stage",
		"platform":        "macos",
		"generated_unix":  now.Unix(),
		"generated_at":    now.UTC().Format(time.RFC3339),
		"free_gb":         free,
		"floor_gb":        floor,
		"deficit_gb":      maxInt(0, floor-free),
		"blocked_count":   len(blocked),
		"blocked_builds":  blocked,
		"reasons":         reasonList,
		"log":             filepath.Join("logs", "variant-full-installer-stage.log"),
		"resolver":        "./bin/appleworm-mem variant-full-installer-stage --platform macos",
		"resource_source": "source_type=full-installer macOS variant target rows",
	}
	if err := os.MkdirAll("work", 0o750); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	tmp := fullInstallerBlockedMarkerPath() + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, fullInstallerBlockedMarkerPath())
}

func clearFullInstallerBlockedMarker() {
	_ = os.Remove(fullInstallerBlockedMarkerPath())
}

func emitFullInstallerStageSummary(opts fullInstallerStageOptions, staged, skipped, planned []string, blocked []fullInstallerBlockedBuild) error {
	return emitFullInstallerStageSummaryWithSources(opts, staged, skipped, planned, blocked, nil)
}

// emitFullInstallerStageSummaryWithSources also reports, per staged build, the typed fullInstallerFetchSource
// its installer root came from (FULL_INSTALLER_SOURCE lines, and staged_sources in the JSON summary).
func emitFullInstallerStageSummaryWithSources(opts fullInstallerStageOptions, staged, skipped, planned []string, blocked []fullInstallerBlockedBuild, sources map[string]fullInstallerFetchSource) error {
	if opts.jsonOut {
		doc := map[string]any{"staged": staged, "skipped": skipped, "planned": planned, "blocked": blocked}
		if len(sources) > 0 {
			doc["staged_sources"] = sources
		}
		raw, _ := json.MarshalIndent(doc, "", "  ")
		fmt.Println(string(raw))
		return nil
	}
	for _, build := range staged {
		fmt.Printf("STAGED_FULL_INSTALLER: %s\n", build)
		if source := sources[build]; source != "" {
			fmt.Printf("FULL_INSTALLER_SOURCE: %s source=%s\n", build, source)
		}
	}
	for _, build := range skipped {
		fmt.Printf("OK_FULL_INSTALLER: %s already materialized\n", build)
	}
	for _, build := range planned {
		fmt.Printf("PLANNED_FULL_INSTALLER: %s needs materialization\n", build)
	}
	for _, b := range blocked {
		fmt.Printf("BLOCKED_FULL_INSTALLER: %s/%s reason=%s phase=%s detail=%s\n", b.Version, b.Build, b.Reason, b.Phase, b.Detail)
	}
	fmt.Printf("DONE: full-installer-stage staged=%d skipped=%d planned=%d blocked=%d\n", len(staged), len(skipped), len(planned), len(blocked))
	return nil
}
