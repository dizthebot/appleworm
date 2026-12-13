package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

const variantDemandStageDefaultNegativeTTL = 24 * time.Hour

var variantDemandStageRestoreRE = regexp.MustCompile(`/[^/]*_([0-9][0-9.]*)_([0-9A-Za-z]+)_Restore\.ipsw$`)
var variantDemandStageFullInstallerRE = regexp.MustCompile(`(?s)Version:\s*([0-9][0-9.]*).*?Build:\s*([0-9A-Za-z]+)`)
var variantDemandStageBuildRE = regexp.MustCompile(`^([0-9]+)([A-Z])([0-9]+)([a-z]*)$`)

type variantDemandStageOptions struct {
	Platform              string
	Manifest              string
	DemandJSON            string
	AppleDBJSON           string
	FullInstallerListPath string
	NegativeCache         string
	Limit                 int
	ResolveTimeout        time.Duration
	NegativeTTL           time.Duration
	DryRun                bool
	JSONOut               bool
	Now                   time.Time
}

type variantDemandStageSummary struct {
	Platform          string `json:"platform"`
	Manifest          string `json:"manifest"`
	Admitted          int    `json:"admitted"`
	Unresolved        int    `json:"unresolved"`
	CatalogServed     int    `json:"catalog_served"`
	CachedUnresolved  int    `json:"cached_unresolved"`
	SkippedIncomplete int    `json:"skipped_incomplete"`
	SkippedManifest   int    `json:"skipped_manifest"`
	SkippedPlatform   int    `json:"skipped_platform"`
}

type variantDemandStageNegativeCache struct {
	Records map[string]variantDemandStageNegativeRecord `json:"records"`
}

type variantDemandStageNegativeRecord struct {
	Platform    string  `json:"platform"`
	Version     string  `json:"version"`
	Build       string  `json:"build"`
	Reason      string  `json:"reason"`
	Rows        int     `json:"rows"`
	MaxPriority float64 `json:"max_priority"`
	ObservedAt  string  `json:"observed_at"`
	// AppleDBImages is how many restore images the AppleDB answer that proved this miss parsed to. Zero (or a
	// record written before the field existed) means AppleDB never really answered, so the record proves nothing.
	AppleDBImages int `json:"appledb_images,omitempty"`
}

type variantDemandStageAppleDBImage struct {
	Version string
	Build   string
	URL     string
	SHA256  string
	Active  bool
	Devices []string
}

type variantDemandStageBuildSortKey struct {
	Parseable int
	Major     int
	Letter    string
	Released  int
	Sequence  int
	Suffix    string
	Raw       string
}

func cmdVariantDemandStage(args []string) {
	opts := variantDemandStageOptions{
		Platform:       "macos",
		Manifest:       filepath.Join("data", "intel", "macos_variant_targets.json"),
		NegativeCache:  filepath.Join("work", "variant-demand-stage-negative.json"),
		Limit:          envIntDefault("APPLEWORM_VARIANT_DEMAND_MAX_ADMIT", 4),
		ResolveTimeout: time.Duration(envIntDefault("APPLEWORM_VARIANT_DEMAND_RESOLVE_TIMEOUT_SEC", 5*60)) * time.Second,
		NegativeTTL:    envDurationDefault("APPLEWORM_VARIANT_DEMAND_NEGATIVE_TTL", variantDemandStageDefaultNegativeTTL),
		Now:            time.Now().UTC(),
	}
	if fixture := strings.TrimSpace(os.Getenv("APPLEWORM_SOFTWAREUPDATE_INSTALLERS_FIXTURE")); fixture != "" {
		opts.FullInstallerListPath = fixture
	}
	fs := flag.NewFlagSet("variant-demand-stage", flag.ExitOnError)
	fs.StringVar(&opts.Platform, "platform", opts.Platform, "variant platform to admit")
	fs.StringVar(&opts.Manifest, "manifest", opts.Manifest, "macOS variant target manifest")
	fs.StringVar(&opts.DemandJSON, "demand-json", opts.DemandJSON, "read apple-cves variant-demand JSON from file")
	fs.StringVar(&opts.AppleDBJSON, "appledb-json", opts.AppleDBJSON, "read AppleDB JSON fixture from file instead of querying ipsw")
	fs.StringVar(&opts.FullInstallerListPath, "full-installer-list", opts.FullInstallerListPath, "read softwareupdate --list-full-installers text from file")
	fs.StringVar(&opts.NegativeCache, "negative-cache", opts.NegativeCache, "durable unresolved source cache")
	fs.IntVar(&opts.Limit, "limit", opts.Limit, "maximum newly admitted manifest rows per pass")
	fs.DurationVar(&opts.ResolveTimeout, "resolve-timeout", opts.ResolveTimeout, "deadline for AppleDB/full-installer source discovery")
	fs.DurationVar(&opts.NegativeTTL, "negative-ttl", opts.NegativeTTL, "how long to skip a proven-unavailable source")
	fs.BoolVar(&opts.DryRun, "dry-run", opts.DryRun, "print intended changes without writing manifest/cache")
	fs.BoolVar(&opts.JSONOut, "json", opts.JSONOut, "emit JSON summary")
	_ = fs.Parse(args)
	summary, err := runVariantDemandStage(context.Background(), opts, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "variant-demand-stage:", err)
		os.Exit(1)
	}
	if opts.JSONOut {
		emitJSON(summary)
	}
}

func cmdVariantDemandAppBundles(args []string) {
	opts := variantDemandStageOptions{Platform: "macos"}
	jsonOut := false
	fs := flag.NewFlagSet("variant-demand-app-bundles", flag.ExitOnError)
	fs.StringVar(&opts.Platform, "platform", opts.Platform, "variant platform")
	fs.StringVar(&opts.DemandJSON, "demand-json", opts.DemandJSON, "read apple-cves variant-demand JSON file")
	fs.BoolVar(&jsonOut, "json", false, "emit JSON array")
	_ = fs.Parse(args)
	report, err := loadVariantDemandStageReport(context.Background(), opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "variant-demand-app-bundles:", err)
		os.Exit(1)
	}
	bundles := variantDemandAppBundlesFromReport(report, opts.Platform)
	if jsonOut {
		emitJSON(bundles)
		return
	}
	for _, bundle := range bundles {
		fmt.Println(bundle)
	}
}

func envDurationDefault(name string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return def
	}
	return d
}

func variantDemandStageNormalizePlatform(platform string) string {
	platform = strings.ToLower(strings.TrimSpace(platform))
	if platform == "" {
		return "macos"
	}
	return platform
}

func variantDemandStageSupportedPlatform(platform string) bool {
	switch variantDemandStageNormalizePlatform(platform) {
	case "macos", "ios", "ipados":
		return true
	default:
		return false
	}
}

func variantDemandStageDefaultManifest(platform string) string {
	switch variantDemandStageNormalizePlatform(platform) {
	case "ios":
		return filepath.Join("data", "intel", "ios_variant_targets.json")
	case "ipados":
		return filepath.Join("data", "intel", "ipados_variant_targets.json")
	default:
		return filepath.Join("data", "intel", "macos_variant_targets.json")
	}
}

func variantDemandStageAppleDBOS(platform string) string {
	switch variantDemandStageNormalizePlatform(platform) {
	case "ios":
		return "iOS"
	case "ipados":
		return "iPadOS"
	default:
		return "macOS"
	}
}

func runVariantDemandStage(ctx context.Context, opts variantDemandStageOptions, out io.Writer) (variantDemandStageSummary, error) {
	opts.Platform = variantDemandStageNormalizePlatform(opts.Platform)
	if opts.Manifest == "" || (opts.Platform != "macos" && opts.Manifest == filepath.Join("data", "intel", "macos_variant_targets.json")) {
		opts.Manifest = variantDemandStageDefaultManifest(opts.Platform)
	}
	if opts.NegativeCache == "" || (opts.Platform != "macos" && opts.NegativeCache == filepath.Join("work", "variant-demand-stage-negative.json")) {
		opts.NegativeCache = filepath.Join("work", fmt.Sprintf("variant-demand-stage-%s-negative.json", opts.Platform))
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	summary := variantDemandStageSummary{Platform: opts.Platform, Manifest: opts.Manifest}
	if !variantDemandStageSupportedPlatform(opts.Platform) {
		return summary, fmt.Errorf("unsupported --platform %s", opts.Platform)
	}
	report, err := loadVariantDemandStageReport(ctx, opts)
	if err != nil {
		return summary, err
	}
	manifestRows, err := loadVariantDemandStageManifest(opts.Manifest)
	if err != nil {
		return summary, err
	}
	manifestBuilds := variantDemandStageManifestBuilds(manifestRows)
	cache := loadVariantDemandStageNegativeCache(opts.NegativeCache)
	var store *intelligence.AppleCVEStore
	if _, statErr := os.Stat(intelDBPath()); statErr == nil {
		store, err = intelligence.NewAppleCVEStore(intelDBPath())
		if err != nil {
			return summary, fmt.Errorf("open apple CVE store: %w", err)
		}
		defer store.Close()
	}
	type selectedBuild struct {
		appleCVEVariantDemandBuild
		cacheKey string
	}
	var selected []selectedBuild
	for _, row := range report.MissingBuilds {
		platform := strings.ToLower(strings.TrimSpace(row.Platform))
		if platform == "" {
			platform = "macos"
		}
		if platform != opts.Platform {
			summary.SkippedPlatform++
			continue
		}
		version := strings.TrimSpace(row.Version)
		build := strings.TrimSpace(row.Build)
		if version == "" || build == "" {
			summary.SkippedIncomplete++
			continue
		}
		if manifestBuilds[build] {
			summary.SkippedManifest++
			continue
		}
		selected = append(selected, selectedBuild{
			appleCVEVariantDemandBuild: row,
			cacheKey:                   variantDemandStageNegativeKey(opts.Platform, version, build),
		})
	}
	sort.Slice(selected, func(i, j int) bool {
		a, b := selected[i].appleCVEVariantDemandBuild, selected[j].appleCVEVariantDemandBuild
		if a.MaxPriority != b.MaxPriority {
			return a.MaxPriority > b.MaxPriority
		}
		if a.Rows != b.Rows {
			return a.Rows > b.Rows
		}
		return a.Build < b.Build
	})
	if opts.Limit > 0 && len(selected) > opts.Limit {
		selected = selected[:opts.Limit]
	}
	if len(selected) == 0 {
		fmt.Fprintf(out, "OK: no unstaged typed variant demand; manifest already covers every demanded %s build or rows are other-platform/incomplete.\n", opts.Platform)
		return summary, nil
	}
	var appleDBImages []variantDemandStageAppleDBImage
	var appleDBLoaded bool
	var fullInstallers string
	var fullInstallersLoaded bool
	var fullInstallersReliable bool
	for _, demand := range selected {
		version := strings.TrimSpace(demand.Version)
		build := strings.TrimSpace(demand.Build)
		leads := strings.Join(demand.LeadKeys, ",")
		if rec, ok := cache.valid(demand.cacheKey, opts.Now, opts.NegativeTTL); ok {
			summary.CachedUnresolved++
			fmt.Fprintf(out, "NEGATIVE_CACHE_HIT: %s (%s) rows=%d max_priority=%.0f leads=%s reason=%s observed_at=%s\n", version, build, demand.Rows, demand.MaxPriority, leads, rec.Reason, rec.ObservedAt)
			if !opts.DryRun {
				if markErr := variantDemandStageMarkCatalogMiss(ctx, store, version, build, demand.LeadKeys, rec.Reason); markErr != nil {
					fmt.Fprintf(out, "MARK_CATALOG_MISS_ERROR: %s (%s): %v\n", version, build, markErr)
				}
			}
			continue
		}
		if !appleDBLoaded {
			appleDBImages, err = loadVariantDemandStageAppleDB(ctx, opts)
			if err != nil {
				return summary, err
			}
			appleDBLoaded = true
		}
		if img, ok := selectVariantDemandStageAppleDBImage(appleDBImages, version, build); ok {
			summary.Admitted++
			if !opts.DryRun {
				row := variantDemandStageIPSWManifestRow(img, opts.Platform, opts.Now)
				if err := upsertVariantDemandStageManifestRow(opts.Manifest, row); err != nil {
					return summary, err
				}
				manifestBuilds[img.Build] = true
				if clearErr := variantDemandStageClearCatalogMiss(ctx, store, version, build, demand.LeadKeys); clearErr != nil {
					fmt.Fprintf(out, "CLEAR_CATALOG_MISS_ERROR: %s (%s): %v\n", version, build, clearErr)
				}
			}
			fmt.Fprintf(out, "ADMIT: %s (%s) rows=%d max_priority=%.0f leads=%s -> %s\n", firstNonEmpty([]string{img.Version, version}, version), build, demand.Rows, demand.MaxPriority, leads, img.URL)
			continue
		}
		if opts.Platform == "macos" {
			if !fullInstallersLoaded {
				fullInstallers, fullInstallersReliable, err = loadVariantDemandStageFullInstallerList(ctx, opts)
				if err != nil {
					return summary, err
				}
				fullInstallersLoaded = true
			}
			if variantDemandStageFullInstallerServes(fullInstallers, version, build) {
				summary.CatalogServed++
				if !opts.DryRun {
					row := variantDemandStageFullInstallerManifestRow(version, build, opts.Now)
					if err := upsertVariantDemandStageManifestRow(opts.Manifest, row); err != nil {
						return summary, err
					}
					manifestBuilds[build] = true
					if clearErr := variantDemandStageClearCatalogMiss(ctx, store, version, build, demand.LeadKeys); clearErr != nil {
						fmt.Fprintf(out, "CLEAR_CATALOG_MISS_ERROR: %s (%s): %v\n", version, build, clearErr)
					}
				}
				fmt.Fprintf(out, "CATALOG-SERVED: %s (%s/%s) rows=%d leads=%s; served by Apple full-installer catalog, not an AppleDB restore IPSW; admitted source_type=full-installer into sorted manifest\n", version, version, build, demand.Rows, leads)
				continue
			}
		} else {
			fullInstallersReliable = true
		}
		summary.Unresolved++
		// AppleDB always lists restore images for a supported OS: an answer that parsed to none is a failed lookup
		// (unparseable output, empty response), never evidence the build is absent.
		appleDBReliable := len(appleDBImages) > 0
		reason := "not-in-appledb"
		if !appleDBReliable {
			reason = "appledb-unavailable"
			fmt.Fprintf(out, "UNRESOLVED: %s (%s) rows=%d leads=%s reason=%s; AppleDB answer parsed to no restore images, so no negative cache row is written\n", version, build, demand.Rows, leads, reason)
		} else if opts.Platform == "macos" && fullInstallersReliable {
			reason = "not-in-appledb-or-full-installer"
			fmt.Fprintf(out, "UNRESOLVED: %s (%s) rows=%d leads=%s; no AppleDB restore IPSW and no Apple full-installer serves version (check required-pair CVE row)\n", version, build, demand.Rows, leads)
		} else if opts.Platform == "macos" {
			reason = "appledb-miss-full-installer-catalog-unavailable"
			fmt.Fprintf(out, "UNRESOLVED: %s (%s) rows=%d leads=%s; AppleDB has no restore IPSW and full-installer catalog was unavailable, so no negative cache row is written\n", version, build, demand.Rows, leads)
		} else {
			fmt.Fprintf(out, "UNRESOLVED: %s (%s) rows=%d leads=%s; AppleDB has no restore IPSW for %s\n", version, build, demand.Rows, leads, opts.Platform)
		}
		if !opts.DryRun && opts.NegativeTTL > 0 && fullInstallersReliable && appleDBReliable {
			cache.set(demand.cacheKey, variantDemandStageNegativeRecord{
				Platform:      opts.Platform,
				Version:       version,
				Build:         build,
				Reason:        reason,
				Rows:          demand.Rows,
				MaxPriority:   demand.MaxPriority,
				ObservedAt:    opts.Now.Format(time.RFC3339),
				AppleDBImages: len(appleDBImages),
			})
			if markErr := variantDemandStageMarkCatalogMiss(ctx, store, version, build, demand.LeadKeys, reason); markErr != nil {
				fmt.Fprintf(out, "MARK_CATALOG_MISS_ERROR: %s (%s): %v\n", version, build, markErr)
			}
		}
	}
	if !opts.DryRun && opts.NegativeTTL > 0 {
		if err := saveVariantDemandStageNegativeCache(opts.NegativeCache, cache); err != nil {
			return summary, err
		}
	}
	fmt.Fprintf(out, "DONE: admitted=%d unresolved=%d catalog_served=%d cached_unresolved=%d manifest=%s\n", summary.Admitted, summary.Unresolved, summary.CatalogServed, summary.CachedUnresolved, opts.Manifest)
	return summary, nil
}

func variantDemandStageMarkCatalogMiss(ctx context.Context, store *intelligence.AppleCVEStore, version, build string, leadKeys []string, reason string) error {
	if store == nil || len(leadKeys) == 0 {
		return nil
	}
	evidence := fmt.Sprintf("Apple does not serve %s (%s) via AppleDB restore IPSW or full-installer catalog (reason=%s)", version, build, reason)
	var firstErr error
	for _, leadKey := range leadKeys {
		if strings.TrimSpace(leadKey) == "" {
			continue
		}
		if err := store.MarkLeadCatalogMiss(ctx, leadKey, evidence); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func variantDemandStageClearCatalogMiss(ctx context.Context, store *intelligence.AppleCVEStore, version, build string, leadKeys []string) error {
	if store == nil || len(leadKeys) == 0 {
		return nil
	}
	evidence := fmt.Sprintf("Apple now serves %s (%s); clearing catalog-miss blocker for cache-ready audit", version, build)
	var firstErr error
	for _, leadKey := range leadKeys {
		if strings.TrimSpace(leadKey) == "" {
			continue
		}
		if err := store.ClearLeadCatalogMiss(ctx, leadKey, evidence); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func variantDemandAppBundlesFromReport(report appleCVEVariantDemandReport, platform string) []string {
	platform = strings.ToLower(strings.TrimSpace(platform))
	if platform == "" {
		platform = "macos"
	}
	seen := map[string]bool{}
	for _, row := range report.MissingBuilds {
		rowPlatform := strings.ToLower(strings.TrimSpace(row.Platform))
		if rowPlatform != "" && rowPlatform != platform {
			continue
		}
		for _, image := range row.RequiredImages {
			if bundle, ok := variantDemandAppBundleRoot(image); ok {
				seen[bundle] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for bundle := range seen {
		out = append(out, bundle)
	}
	sort.Strings(out)
	return out
}

func variantDemandAppBundleRoot(image string) (string, bool) {
	image = strings.TrimSpace(image)
	if image == "" || !strings.HasPrefix(image, "/System/") {
		return "", false
	}
	const marker = ".app/Contents/MacOS/"
	idx := strings.Index(image, marker)
	if idx < 0 {
		return "", false
	}
	root := image[:idx+len(".app")]
	if root == "" || strings.Contains(root, "\n") {
		return "", false
	}
	return root, true
}

func loadVariantDemandStageReport(ctx context.Context, opts variantDemandStageOptions) (appleCVEVariantDemandReport, error) {
	if path := strings.TrimSpace(opts.DemandJSON); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return appleCVEVariantDemandReport{}, fmt.Errorf("read demand json %s: %w", path, err)
		}
		var report appleCVEVariantDemandReport
		if err := json.Unmarshal(raw, &report); err != nil {
			return appleCVEVariantDemandReport{}, fmt.Errorf("parse demand json %s: %w", path, err)
		}
		return report, nil
	}
	store, err := intelligence.NewAppleCVEStore(intelDBPath())
	if err != nil {
		return appleCVEVariantDemandReport{}, err
	}
	defer store.Close()
	demands, err := store.AppleCVEVariantDemands(ctx)
	if err != nil {
		return appleCVEVariantDemandReport{}, err
	}
	return buildAppleCVEVariantDemandReportForRows(demands, appleCVEVariantDemandRows(ctx, store)), nil
}

func loadVariantDemandStageManifest(path string) ([]map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", path, err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	return rows, nil
}

func variantDemandStageManifestBuilds(rows []map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, row := range rows {
		if build := strings.TrimSpace(stringFromAny(row["build"])); build != "" {
			out[build] = true
		}
	}
	return out
}

func loadVariantDemandStageAppleDB(ctx context.Context, opts variantDemandStageOptions) ([]variantDemandStageAppleDBImage, error) {
	if path := strings.TrimSpace(opts.AppleDBJSON); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read appledb json %s: %w", path, err)
		}
		return variantDemandStageAppleDBImages(raw), nil
	}
	var images []variantDemandStageAppleDBImage
	osName := variantDemandStageAppleDBOS(opts.Platform)
	for _, scope := range []string{"--release", "--beta"} {
		out, err := runVariantDemandStageCommand(ctx, opts.ResolveTimeout, "ipsw", "download", "appledb", "--os", osName, scope, "--urls", "--json")
		if err != nil {
			return nil, fmt.Errorf("appledb %s query failed: %w", scope, err)
		}
		images = append(images, variantDemandStageAppleDBImages(out)...)
	}
	return images, nil
}

func variantDemandStageAppleDBImages(raw []byte) []variantDemandStageAppleDBImage {
	var payload any
	// ipsw writes a progress line to stderr, which runVariantDemandStageCommand merges into the
	// captured bytes: decode the first offset that parses as a JSON value. Trying each '{'/'[' keeps
	// a bracket inside the noise (an ANSI color escape, a "[info]" tag) from hiding the payload.
	decoded := false
	for off := 0; off < len(raw); {
		i := bytes.IndexAny(raw[off:], "{[")
		if i < 0 {
			break
		}
		if err := json.NewDecoder(bytes.NewReader(raw[off+i:])).Decode(&payload); err == nil {
			decoded = true
			break
		}
		off += i + 1
	}
	if !decoded {
		return nil
	}
	var out []variantDemandStageAppleDBImage
	var scanLinks func(row map[string]any, releaseVersion, releaseBuild string)
	scanLinks = func(row map[string]any, releaseVersion, releaseBuild string) {
		sha := ""
		if hashes, ok := row["hashes"].(map[string]any); ok {
			sha = stringFromAny(hashes["sha2-256"])
		}
		if v := stringFromAny(row["sha256"]); v != "" {
			sha = v
		}
		if links, ok := row["links"].([]any); ok {
			for _, rawLink := range links {
				link, ok := rawLink.(map[string]any)
				if !ok {
					continue
				}
				url := firstNonEmpty([]string{stringFromAny(link["active_url"]), stringFromAny(link["url"])}, "")
				if img, ok := variantDemandStageAppleDBImageFromURL(url, sha, true); ok {
					if active, ok := link["active"].(bool); ok {
						img.Active = active
					}
					out = append(out, img)
				}
			}
		}
		if artifacts, ok := row["artifacts"].([]any); ok {
			for _, rawArtifact := range artifacts {
				artifact, ok := rawArtifact.(map[string]any)
				if !ok {
					continue
				}
				sourceType := strings.ToLower(stringFromAny(artifact["source_type"]))
				delivery := strings.ToLower(stringFromAny(artifact["delivery"]))
				if sourceType != "" && !strings.Contains(sourceType, "ipsw") && !strings.Contains(delivery, "ipsw") && !strings.Contains(delivery, "restore") {
					continue
				}
				url := firstNonEmpty([]string{stringFromAny(artifact["active_url"]), stringFromAny(artifact["url"])}, "")
				artifactSHA := firstNonEmpty([]string{stringFromAny(artifact["sha256"]), stringFromAny(artifact["sha1"]), sha}, "")
				if img, ok := variantDemandStageAppleDBImageFromURL(url, artifactSHA, true); ok {
					if devs, ok := artifact["devices"].([]any); ok {
						for _, d := range devs {
							if name := strings.TrimSpace(stringFromAny(d)); name != "" {
								img.Devices = append(img.Devices, name)
							}
						}
					}
					if releaseVersion != "" {
						img.Version = firstNonEmpty([]string{img.Version, releaseVersion}, releaseVersion)
					}
					if releaseBuild != "" {
						img.Build = firstNonEmpty([]string{img.Build, releaseBuild}, releaseBuild)
					}
					out = append(out, img)
				}
			}
		}
	}
	switch p := payload.(type) {
	case []any:
		for _, rawRow := range p {
			row, ok := rawRow.(map[string]any)
			if !ok {
				continue
			}
			scanLinks(row, "", "")
		}
	case map[string]any:
		if releases, ok := p["releases"].([]any); ok {
			for _, rawRelease := range releases {
				release, ok := rawRelease.(map[string]any)
				if !ok {
					continue
				}
				scanLinks(release, stringFromAny(release["version"]), stringFromAny(release["build"]))
			}
		}
	}
	return out
}

func variantDemandStageAppleDBImageFromURL(url, sha string, active bool) (variantDemandStageAppleDBImage, bool) {
	url = strings.TrimSpace(url)
	m := variantDemandStageRestoreRE.FindStringSubmatch(url)
	if len(m) != 3 {
		return variantDemandStageAppleDBImage{}, false
	}
	return variantDemandStageAppleDBImage{
		Version: m[1],
		Build:   m[2],
		URL:     url,
		SHA256:  strings.TrimSpace(sha),
		Active:  active,
	}, true
}

func selectVariantDemandStageAppleDBImage(images []variantDemandStageAppleDBImage, version, build string) (variantDemandStageAppleDBImage, bool) {
	bestScore := -1
	var best variantDemandStageAppleDBImage
	for _, img := range images {
		if strings.TrimSpace(img.Build) != build || strings.TrimSpace(img.URL) == "" {
			continue
		}
		score := 0
		if strings.TrimSpace(img.Version) == version {
			score += 2
		}
		if img.Active {
			score++
		}
		if score > bestScore {
			bestScore = score
			best = img
		}
	}
	return best, bestScore >= 0
}

func loadVariantDemandStageFullInstallerList(ctx context.Context, opts variantDemandStageOptions) (string, bool, error) {
	if path := strings.TrimSpace(opts.FullInstallerListPath); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", false, fmt.Errorf("read full-installer list %s: %w", path, err)
		}
		return string(raw), true, nil
	}
	out, err := runVariantDemandStageCommand(ctx, minDuration(opts.ResolveTimeout, 2*time.Minute), "/usr/sbin/softwareupdate", "--list-full-installers")
	if err != nil {
		return "", false, nil
	}
	return string(out), true, nil
}

func variantDemandStageFullInstallerServes(catalog, version, build string) bool {
	for _, m := range variantDemandStageFullInstallerRE.FindAllStringSubmatch(catalog, -1) {
		if len(m) == 3 && m[1] == version && m[2] == build {
			return true
		}
	}
	return false
}

func variantDemandStageIPSWManifestRow(img variantDemandStageAppleDBImage, platform string, now time.Time) map[string]any {
	osName := variantDemandStageAppleDBOS(platform)
	row := map[string]any{
		"title":       fmt.Sprintf("%s %s %s", osName, img.Version, img.Build),
		"version":     img.Version,
		"build":       img.Build,
		"source":      fmt.Sprintf("ipsw download appledb --os %s --urls --json (appleworm-mem variant-demand-stage), %s", osName, now.Format("2006-01-02")),
		"source_type": "ipsw",
		"ipsw_url":    img.URL,
	}
	if strings.TrimSpace(img.SHA256) != "" {
		row["sha256"] = strings.TrimSpace(img.SHA256)
	}
	return row
}

func variantDemandStageFullInstallerManifestRow(version, build string, now time.Time) map[string]any {
	return map[string]any{
		"title":                    fmt.Sprintf("macOS %s %s", version, build),
		"version":                  version,
		"build":                    build,
		"source":                   "softwareupdate --list-full-installers (appleworm-mem variant-demand-stage), " + now.Format("2006-01-02"),
		"source_type":              "full-installer",
		"installassistant_version": version,
		"ipsw_url":                 "",
	}
}

func upsertVariantDemandStageManifestRow(path string, row map[string]any) error {
	rows, err := loadVariantDemandStageManifest(path)
	if err != nil {
		return err
	}
	build := strings.TrimSpace(stringFromAny(row["build"]))
	if build == "" {
		return fmt.Errorf("manifest row missing build")
	}
	updated := false
	for i := range rows {
		if strings.TrimSpace(stringFromAny(rows[i]["build"])) != build {
			continue
		}
		for k, v := range row {
			rows[i][k] = v
		}
		delete(rows[i], "note")
		if stringFromAny(row["source_type"]) == "ipsw" {
			delete(rows[i], "installassistant_version")
		}
		updated = true
		break
	}
	if !updated {
		idx := variantDemandStageManifestInsertIndex(rows, build)
		rows = append(rows, nil)
		copy(rows[idx+1:], rows[idx:])
		rows[idx] = row
	}
	return writeVariantDemandStageJSONAtomic(path, rows)
}

func variantDemandStageManifestInsertIndex(rows []map[string]any, build string) int {
	key := variantDemandStageBuildSort(build)
	for i, row := range rows {
		other := variantDemandStageBuildSort(stringFromAny(row["build"]))
		if other.Parseable == 0 {
			continue
		}
		if variantDemandStageCompareBuildSort(key, other) > 0 {
			return i
		}
	}
	return len(rows)
}

func variantDemandStageBuildSort(build string) variantDemandStageBuildSortKey {
	build = strings.TrimSpace(build)
	m := variantDemandStageBuildRE.FindStringSubmatch(build)
	if len(m) != 5 {
		return variantDemandStageBuildSortKey{Raw: build}
	}
	major, _ := strconv.Atoi(m[1])
	seq, _ := strconv.Atoi(m[3])
	released := 1
	if strings.HasPrefix(m[3], "5") {
		released = 0
	}
	return variantDemandStageBuildSortKey{
		Parseable: 1,
		Major:     major,
		Letter:    m[2],
		Released:  released,
		Sequence:  seq,
		Suffix:    m[4],
		Raw:       build,
	}
}

func variantDemandStageCompareBuildSort(a, b variantDemandStageBuildSortKey) int {
	switch {
	case a.Parseable != b.Parseable:
		return a.Parseable - b.Parseable
	case a.Major != b.Major:
		return a.Major - b.Major
	case a.Letter != b.Letter:
		if a.Letter > b.Letter {
			return 1
		}
		return -1
	case a.Released != b.Released:
		return a.Released - b.Released
	case a.Sequence != b.Sequence:
		return a.Sequence - b.Sequence
	case a.Suffix != b.Suffix:
		if a.Suffix > b.Suffix {
			return 1
		}
		return -1
	case a.Raw != b.Raw:
		if a.Raw > b.Raw {
			return 1
		}
		return -1
	default:
		return 0
	}
}

func loadVariantDemandStageNegativeCache(path string) variantDemandStageNegativeCache {
	cache := variantDemandStageNegativeCache{Records: map[string]variantDemandStageNegativeRecord{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		return cache
	}
	_ = json.Unmarshal(raw, &cache)
	if cache.Records == nil {
		cache.Records = map[string]variantDemandStageNegativeRecord{}
	}
	return cache
}

func (c variantDemandStageNegativeCache) valid(key string, now time.Time, ttl time.Duration) (variantDemandStageNegativeRecord, bool) {
	if ttl <= 0 || c.Records == nil {
		return variantDemandStageNegativeRecord{}, false
	}
	rec, ok := c.Records[key]
	if !ok || rec.AppleDBImages <= 0 {
		return variantDemandStageNegativeRecord{}, false
	}
	observed, err := time.Parse(time.RFC3339, rec.ObservedAt)
	if err != nil {
		return variantDemandStageNegativeRecord{}, false
	}
	return rec, now.Sub(observed) >= 0 && now.Sub(observed) < ttl
}

func (c variantDemandStageNegativeCache) set(key string, rec variantDemandStageNegativeRecord) {
	if c.Records == nil {
		c.Records = map[string]variantDemandStageNegativeRecord{}
	}
	c.Records[key] = rec
}

func saveVariantDemandStageNegativeCache(path string, cache variantDemandStageNegativeCache) error {
	if path == "" {
		return nil
	}
	return writeVariantDemandStageJSONAtomic(path, cache)
}

func variantDemandStageNegativeKey(platform, version, build string) string {
	return strings.ToLower(strings.TrimSpace(platform)) + "|" + strings.TrimSpace(version) + "|" + strings.TrimSpace(build)
}

func writeVariantDemandStageJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func runVariantDemandStageCommand(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = append(os.Environ(), "NO_COLOR=1", "CLICOLOR=0", "TERM=dumb")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		return buf.Bytes(), err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return buf.Bytes(), fmt.Errorf("%w: %s", err, strings.TrimSpace(buf.String()))
		}
		return buf.Bytes(), nil
	case <-cmdCtx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		err := <-done
		if err == nil {
			err = cmdCtx.Err()
		}
		return buf.Bytes(), fmt.Errorf("timed out after %s: %w: %s", timeout, err, strings.TrimSpace(buf.String()))
	}
}

func stringFromAny(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case fmt.Stringer:
		return strings.TrimSpace(t.String())
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}
