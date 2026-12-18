package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"debug/macho"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/variantdiff"
)

var (
	appleCVEConcretePathTokenPattern   = regexp.MustCompile("(?:" + `^|[\s"'` + "`" + `([{=;:,])((?:/System/|/usr/|/bin/|/sbin/|/Applications/Xcode\.app/Contents/|work/variant-kernel/|work/variant-diff/)[^\s"'()[\]{}<>;]+)`)
	appleCVEDelimitedPathTokenPatterns = []*regexp.Regexp{
		regexp.MustCompile("`((?:/System/|/usr/|/bin/|/sbin/|/Applications/Xcode\\.app/Contents/|work/variant-kernel/|work/variant-diff/)[^`]+)`"),
		regexp.MustCompile(`"((?:/System/|/usr/|/bin/|/sbin/|/Applications/Xcode\.app/Contents/|work/variant-kernel/|work/variant-diff/)[^"]+)"`),
		regexp.MustCompile(`'((?:/System/|/usr/|/bin/|/sbin/|/Applications/Xcode\.app/Contents/|work/variant-kernel/|work/variant-diff/)[^']+)'`),
	}
	appleCVEEvidenceLocationTokensMemoMu sync.Mutex
	appleCVEEvidenceLocationTokensMemo   = map[string]appleCVEEvidenceLocationTokensMemoEntry{}
)

type appleCVEEvidenceLocationTokensMemoEntry struct {
	dependency string
	tokens     []string
}

func cmdAppleCVEs(args []string) {
	sub := "summary"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	dbPath := intelDBPath()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		fmt.Fprintln(os.Stderr, "apple-cves:", err)
		os.Exit(1)
	}
	store, err := intelligence.NewAppleCVEStore(dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "apple-cves:", err)
		os.Exit(1)
	}
	defer store.Close()
	ctx := context.Background()
	switch sub {
	case "sync":
		fs := flag.NewFlagSet("apple-cves sync", flag.ExitOnError)
		indexURL := fs.String("index-url", intelligence.DefaultAppleSecurityReleasesURL, "Apple security releases index URL")
		product := fs.String("product", "all", "product filter: macOS|iOS|iPadOS|Safari|all")
		limit := fs.Int("limit-releases", 0, "maximum matching advisories to fetch (0 = all)")
		sinceDays := fs.Int("since-days", 0, "only advisories released in last N days (0 = all)")
		refetchStale := fs.Int("refetch-stale-after-days", 0, "also re-fetch stored advisories whose body is older than N days, whatever their release date, so retro-added entries land (0 = default, negative = disable)")
		cvss := fs.Bool("cvss", true, "best-effort CVSS enrichment for Apple CVE rows")
		cvssBaseURL := fs.String("cvss-base-url", intelligence.DefaultCVEServicesURL, "CVSS lookup base URL (CVE Services by default; NVD REST base also supported)")
		cvssLookupLimit := fs.Int("cvss-lookup-limit", 120, "maximum external CVSS lookups per sync (0 disables external lookup)")
		noFeed := fs.Bool("no-feed", false, "do not upsert synced CVE rows into research-intel")
		feedLimit := fs.Int("feed-limit", 0, "maximum matrix rows to feed into research-intel (0 = all)")
		feedStatus := fs.String("feed-status", "all", "matrix status filter for research-intel feed")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		effectiveCVSSLimit := *cvssLookupLimit
		if !*cvss {
			effectiveCVSSLimit = 0
		}
		res, err := store.Sync(ctx, intelligence.AppleCVESyncOptions{
			IndexURL:              *indexURL,
			Product:               *product,
			LimitReleases:         *limit,
			SinceDays:             *sinceDays,
			RefetchStaleAfterDays: *refetchStale,
			CVSSBaseURL:           *cvssBaseURL,
			CVSSLookupLimit:       effectiveCVSSLimit,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves sync:", err)
			os.Exit(1)
		}
		// Best-effort: failures here (rate limits, offline) never fail the sync.
		if up, upErr := store.SyncUpstreamFixFiles(ctx, intelligence.UpstreamFixSyncOptions{Limit: 10, Throttle: intelligence.UpstreamFixThrottleFor()}); upErr != nil {
			fmt.Fprintln(os.Stderr, "apple-cves sync upstream-fix:", upErr)
		} else if up != nil && (up.Resolved > 0 || len(up.Errors) > 0) {
			fmt.Fprintf(os.Stderr, "apple-cves sync upstream-fix: considered=%d resolved=%d unresolved=%d errors=%d\n", up.Considered, up.Resolved, up.Unresolved, len(up.Errors))
		}
		if !*noFeed {
			feed, err := syncAppleCVEResearchIntelFeed(ctx, store, appleCVEResearchFeedSyncOptions{
				Product: *product,
				Status:  *feedStatus,
				Limit:   *feedLimit,
			})
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves sync feed:", err)
				os.Exit(1)
			}
			res.Feed = feed
		}
		if *jsonOut {
			emitJSON(res)
			return
		}
		fmt.Printf("apple-cves: fetched=%d refetched=%d advisories_changed=%d releases_seen=%d entries=%d rows=%d cvss_enriched=%d cvss_lookups=%d cvss_skipped=%d index=%s\n",
			res.Fetched, res.Refetched, res.AdvisoriesChanged, res.ReleasesSeen, res.Entries, res.Rows, res.CVSSEnriched, res.CVSSLookups, res.CVSSSkipped, res.IndexURL)
		if res.Feed != nil {
			fmt.Printf("apple-cves feed: rows_seen=%d emitted=%d cues_added=%d cues_updated=%d cues_retired=%d unclassified=%d manifest=%s ledger=%s\n",
				res.Feed.RowsSeen, len(res.Feed.NewCues), res.Feed.CuesAdded, res.Feed.CuesUpdated, res.Feed.CuesRetired, res.Feed.Unclassified, researchIntelManifestPath(), researchIntelRefreshLedgerPath())
		}
	case "index-lag":
		// FRESHNESS GATE. `apple-cves sync` is manual; nothing schedules it. When it
		// silently stops running, every downstream lane (variant diff, research-intel
		// cues, miss-review) goes blind without any gate firing -- that is how
		// CVE-2026-65346 (ImageIO, macOS 26.6.2) was never seen. This reports
		// advisories that Apple's index lists but the store never ingested, as
		// STRUCTURED fields for self_audit to gate on.
		fs := flag.NewFlagSet("apple-cves index-lag", flag.ExitOnError)
		indexURL := fs.String("index-url", intelligence.DefaultAppleSecurityReleasesURL, "Apple security releases index URL")
		product := fs.String("product", "all", "product filter: macOS|iOS|iPadOS|Safari|all")
		sinceDays := fs.Int("since-days", 180, "only count advisories released in the last N days as a gap (0 = all history)")
		refetchStale := fs.Int("refetch-stale-after-days", 0, "count an in-window stored advisory as stale when its body was last read more than N days ago (0 = default, negative = disable)")
		failOnLag := fs.Bool("fail-on-lag", false, "exit non-zero when the store is missing an indexed advisory")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		lag, err := store.AdvisoryIngestLag(ctx, intelligence.AppleCVESyncOptions{
			IndexURL:              *indexURL,
			Product:               *product,
			SinceDays:             *sinceDays,
			RefetchStaleAfterDays: *refetchStale,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves index-lag:", err)
			os.Exit(1)
		}
		if *jsonOut {
			emitJSON(lag)
		} else {
			fmt.Println(lag.Summary())
			for _, m := range lag.Missing {
				fmt.Printf("  MISSING %s | %s | %s | age=%.0fd\n", m.ReleaseDate, m.Title, m.URL, m.AgeDays)
			}
			for _, m := range lag.Stale {
				fmt.Printf("  STALE-BODY %s | %s | %s | unread=%.0fd\n", m.ReleaseDate, m.Title, m.URL, m.AgeDays)
			}
		}
		if *failOnLag && lag.MissingCount > 0 {
			os.Exit(2)
		}
	case "matrix":
		fs := flag.NewFlagSet("apple-cves matrix", flag.ExitOnError)
		product := fs.String("product", "all", "product filter: macOS|iOS|Safari|all")
		advisory := fs.String("advisory", "", "exact advisory URL filter")
		release := fs.String("release", "", "exact release name filter")
		version := fs.String("version", "", "exact version filter")
		status := fs.String("status", "all", "status filter: needs-diff|unmapped|diffed|covered|dead|all")
		missReviewStatus := fs.String("miss-review-status", "all", "miss review status filter: required|in-progress|complete|not-applicable|all")
		limit := fs.Int("n", 50, "maximum rows")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{
			Product:          *product,
			AdvisoryURL:      *advisory,
			ReleaseName:      *release,
			Version:          *version,
			Status:           *status,
			MissReviewStatus: *missReviewStatus,
			Limit:            *limit,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves matrix:", err)
			os.Exit(1)
		}
		if *jsonOut {
			emitJSON(rows)
			return
		}
		printAppleCVEMatrix(rows)
	case "leads":
		fs := flag.NewFlagSet("apple-cves leads", flag.ExitOnError)
		lead := fs.String("lead", "", "exact full lead key; bypasses compact sibling-release dedupe")
		product := fs.String("product", "all", "product filter: macOS|iOS|Safari|all")
		status := fs.String("status", "needs-diff", "status filter")
		limit := fs.Int("n", 20, "maximum leads")
		includeBlocked := fs.Bool("include-blocked", false, "include parked or blocked rows; exact -lead always bypasses filtering")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		rows, suppressed, err := queryAppleCVELeadRowsWithVisibility(ctx, store, *product, *status, *limit, *lead, *includeBlocked)
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves leads:", err)
			os.Exit(1)
		}
		notice := appleCVELeadParkedNotice(*status, len(rows), suppressed)
		if repark := appleCVELeadReparkNotice(*lead, *status, rows); repark != "" {
			if notice != "" {
				notice += "\n"
			}
			notice += repark
		}
		if *jsonOut {
			if notice != "" {
				fmt.Fprintln(os.Stderr, "apple-cves leads:", notice)
			}
			emitJSON(rows)
			return
		}
		printAppleCVELeads(rows)
		if notice != "" {
			fmt.Println(notice)
		}
	case "miss-reviews":
		fs := flag.NewFlagSet("apple-cves miss-reviews", flag.ExitOnError)
		product := fs.String("product", "all", "product filter: macOS|iOS|Safari|all")
		advisory := fs.String("advisory", "", "exact advisory URL filter")
		release := fs.String("release", "", "exact release name filter")
		version := fs.String("version", "", "exact version filter")
		status := fs.String("status", "required", "miss review status: required|in-progress|complete|not-applicable|all")
		grouped := fs.Bool("grouped", false, "group equivalent CVE/component rows behind one exact group close command")
		limit := fs.Int("n", 20, "maximum rows")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		queryLimit := *limit
		if *grouped {
			queryLimit = 0
		}
		rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{
			Product:          *product,
			AdvisoryURL:      *advisory,
			ReleaseName:      *release,
			Version:          *version,
			Status:           "all",
			MissReviewStatus: *status,
			Limit:            queryLimit,
			NewestFirst:      true,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves miss-reviews:", err)
			os.Exit(1)
		}
		if *grouped {
			if *jsonOut {
				emitJSON(buildAppleCVEMissReviewGroupSummaries(rows, *limit))
				return
			}
			printAppleCVEMissReviewGroups(rows, *limit)
			return
		}
		if *jsonOut {
			emitJSON(rows)
			return
		}
		printAppleCVEMissReviews(rows)
	case "miss-analysis":
		fs := flag.NewFlagSet("apple-cves miss-analysis", flag.ExitOnError)
		product := fs.String("product", "all", "product filter: macOS|iOS|Safari|all")
		advisory := fs.String("advisory", "", "exact advisory URL filter")
		release := fs.String("release", "", "exact release name filter")
		version := fs.String("version", "", "exact version filter")
		status := fs.String("status", "all", "matrix status filter")
		missReviewStatus := fs.String("miss-review-status", "all", "miss review status filter")
		limit := fs.Int("n", 0, "maximum rows (0 = all matching rows)")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{
			Product:          *product,
			AdvisoryURL:      *advisory,
			ReleaseName:      *release,
			Version:          *version,
			Status:           *status,
			MissReviewStatus: *missReviewStatus,
			Limit:            *limit,
			NewestFirst:      true,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves miss-analysis:", err)
			os.Exit(1)
		}
		report := buildAppleCVEMissAnalysis(rows, appleCVEMissAnalysisFilter{
			Product:          *product,
			AdvisoryURL:      *advisory,
			ReleaseName:      *release,
			Version:          *version,
			Status:           *status,
			MissReviewStatus: *missReviewStatus,
		})
		if *jsonOut {
			emitJSON(report)
			return
		}
		printAppleCVEMissAnalysis(report)
	case "enrich-vulnlookup":
		cmdAppleCVEsEnrichVulnLookup(ctx, store, args)
	case "enrich-public-research":
		cmdAppleCVEsEnrichPublicResearch(ctx, store, args)
	case "enrich-upstream-fix":
		cmdAppleCVEsEnrichUpstreamFix(ctx, store, args)
	case "mark":
		fs := flag.NewFlagSet("apple-cves mark", flag.ExitOnError)
		lead := fs.String("lead", "", "lead key from apple-cves leads")
		cve := fs.String("cve", "", "CVE id")
		advisory := fs.String("advisory", "", "advisory URL filter")
		product := fs.String("product", "", "product filter")
		component := fs.String("component", "", "component filter")
		status := fs.String("status", "", "new status: diffed|covered|dead|deferred|needs-diff|unmapped")
		evidence := fs.String("evidence", "", "diff evidence path or note")
		statusSubstatus := fs.String("status-substatus", "", "explicit typed status_substatus override for -lead marks")
		statusReason := fs.String("status-reason", "", "explicit typed status_reason override for -lead marks")
		targetImages := fs.String("target-images", "", "comma/newline separated concrete Apple images; authoritative structured mapping that REPLACES target_images and skips evidence prose scraping")
		blocker := fs.String("blocker", "", "typed variant-diff blocker: none|missing-input|missing-pair|extraction|cache-miss|catalog-miss|upstream-embargoed|arch-unsupported; authoritative structured signal that REPLACES evidence prose inference")
		requiredPairOld := fs.String("required-pair-old", "", "typed N-1 side of the variant pair this row needs staged, as <version>/<build> (e.g. 15.6.1/24G90); requires -lead and -required-pair-new")
		requiredPairNew := fs.String("required-pair-new", "", "typed N side of the variant pair this row needs staged, as <version>/<build> (e.g. 15.7/24G222); requires -lead and -required-pair-old")
		_ = fs.Parse(args)
		blockerCode, blockerErr := intelligence.NormalizeAppleCVEBlockerCode(*blocker)
		if blockerErr != nil {
			fmt.Fprintln(os.Stderr, "apple-cves mark:", blockerErr)
			os.Exit(1)
		}
		// A caller that declares -blocker missing-pair is stating "this row cannot be
		// diffed until a pair is staged". The pair flags used to be mandatory at that
		// point, which meant a caller who could not RESTATE the two builds had no typed
		// route at all and fell back to prose under work/overseer-source-requests/. The
		// chain already holds the adjacency, so derive it here and let the caller state
		// only the fact it actually has. Explicit flags always win; derivation only ever
		// fills a pair the caller left empty, and a row whose pair cannot be derived
		// still hits the original hard error below.
		pairSource := "stated"
		if blockerCode == intelligence.AppleCVEBlockerMissingPair &&
			strings.TrimSpace(*lead) != "" &&
			strings.TrimSpace(*requiredPairOld) == "" && strings.TrimSpace(*requiredPairNew) == "" {
			if row, findErr := appleCVEFindLeadRow(ctx, store, *lead); findErr == nil {
				if oldSide, newSide, ok := appleCVEMacOSAdjacentVariantPairSides(row.Version); ok {
					*requiredPairOld, *requiredPairNew = oldSide, newSide
					pairSource = "derived-from-chain"
				}
			}
		}
		if err := validateAppleCVERequiredPairFlags(*lead, *requiredPairOld, *requiredPairNew, blockerCode); err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves mark:", err)
			os.Exit(1)
		}
		explicitTargets := parseAppleCVETargetImagesFlag(*targetImages)
		if len(explicitTargets) > 0 {
			if err := validateAppleCVETargetImageOverride(explicitTargets); err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves mark:", err)
				os.Exit(1)
			}
			if err := validateAppleCVETargetImageSelector(*lead, explicitTargets); err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves mark:", err)
				os.Exit(1)
			}
		}
		effectiveStatus := normalizeAppleCVEMarkStatusForCLIWithBlocker(*status, blockerCode, *evidence)
		if strings.TrimSpace(*lead) != "" {
			effectiveStatus = strings.ToLower(strings.TrimSpace(*status))
		}
		if err := validateAppleCVEMarkSelectorForCacheAdmission(*lead, effectiveStatus); err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves mark:", err)
			os.Exit(1)
		}
		if len(explicitTargets) == 0 || strings.TrimSpace(*lead) == "" {
			if err := validateAppleCVEMarkEvidenceWithBlocker(effectiveStatus, *evidence, *lead, blockerCode); err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves mark:", err)
				os.Exit(1)
			}
		}
		contextOverride := appleCVEMarkStatusContextOverride{
			Substatus: *statusSubstatus,
			Reason:    *statusReason,
		}
		if contextOverride.any() && strings.TrimSpace(*lead) == "" {
			fmt.Fprintln(os.Stderr, "apple-cves mark: -status-substatus/-status-reason require -lead")
			os.Exit(1)
		}
		if strings.TrimSpace(*lead) != "" {
			result, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, *lead, effectiveStatus, *evidence, contextOverride, blockerCode, explicitTargets...)
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves mark:", err)
				os.Exit(1)
			}
			queryable := "unknown"
			if row, findErr := appleCVEFindLeadRow(ctx, store, result.LeadKey); findErr == nil {
				queryable = appleCVELeadQueryability(row)
			}
			demandLine := "unstated"
			if strings.TrimSpace(*requiredPairOld) != "" {
				demand, demandErr := store.RecordAppleCVEVariantDemand(ctx, result.LeadKey, *requiredPairOld, *requiredPairNew)
				if demandErr != nil {
					fmt.Fprintln(os.Stderr, "apple-cves mark:", demandErr)
					os.Exit(1)
				}
				demandLine = fmt.Sprintf("%s/%s->%s/%s(%s)", demand.OldVersion, demand.OldBuild, demand.NewVersion, demand.NewBuild, pairSource)
			}
			fmt.Printf("marked lead=%s status=%s disposition=%s queryable=%s blocker=%s required-pair=%s recheck=%s\n", result.LeadKey, result.Status, result.Disposition, queryable, emptyAppleCVEValue(blockerCode, "unstated"), demandLine, appleCVELeadRecheckCommand(result.LeadKey))
			return
		}
		if err := store.Mark(ctx, *cve, *advisory, *product, *component, effectiveStatus, *evidence); err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves mark:", err)
			os.Exit(1)
		}
		fmt.Printf("marked status=%s blocker=%s\n", effectiveStatus, emptyAppleCVEValue(blockerCode, "unstated"))
	case "variant-demand":
		fs := flag.NewFlagSet("apple-cves variant-demand", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "emit JSON")
		limit := fs.Int("n", 20, "maximum demanded builds to print (0 = all)")
		_ = fs.Parse(args)
		demands, err := store.AppleCVEVariantDemands(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves variant-demand:", err)
			os.Exit(1)
		}
		report := buildAppleCVEVariantDemandReportForRows(demands, appleCVEVariantDemandRows(ctx, store))
		if *asJSON {
			emitJSON(report)
			return
		}
		printAppleCVEVariantDemand(report, *limit)
	case "mark-miss-review":
		fs := flag.NewFlagSet("apple-cves mark-miss-review", flag.ExitOnError)
		lead := fs.String("lead", "", "lead key from apple-cves miss-reviews")
		cve := fs.String("cve", "", "CVE id")
		advisory := fs.String("advisory", "", "advisory URL filter")
		product := fs.String("product", "", "product filter")
		component := fs.String("component", "", "component filter")
		status := fs.String("status", "", "miss review status: required|in-progress|complete|not-applicable")
		rootCause := fs.String("root-cause", "", "typed root cause: no-prior-coverage|coverage-gap|methodology-gap|target-map-gap|cache-gap|infra-gap|triage-fold|duplicate-suppression|stale-negative|already-found|external-upstream|not-apple-delivered|not-bounty-scope|source-unavailable")
		applewormChange := fs.String("appleworm-change", "", "typed APPLEWORM change: source-patch|source-request|skill-update|rulebook-update|intel-update|coverage-requeue|queue-repair|lab-resource-escalation|submission-ledger-update|no-change-justified")
		evidence := fs.String("evidence", "", "durable evidence path or exact review note")
		groupKey := fs.String("group-key", "", "exact miss-review group key from apple-cves miss-reviews -grouped")
		prescribedLedgerPath := fs.String("prescribed-ledger-path", "", "ledger file the review prescribes editing, e.g. data/reachable_parsers.tsv")
		prescribedMatchKey := fs.String("prescribed-match-key", "", "match key that must exist in the prescribed ledger before the review can complete")
		_ = fs.Parse(args)
		if strings.TrimSpace(*groupKey) != "" {
			rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "all", MissReviewStatus: "all", Limit: 0})
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves mark-miss-review:", err)
				os.Exit(1)
			}
			n, err := markAppleCVEMissReviewGroup(ctx, store, rows, *groupKey, *status, *rootCause, *applewormChange, *evidence, *prescribedLedgerPath, *prescribedMatchKey)
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves mark-miss-review:", err)
				os.Exit(1)
			}
			fmt.Printf("marked miss_review rows=%d group=%s status=%s\n", n, strings.TrimSpace(*groupKey), strings.ToLower(strings.TrimSpace(*status)))
			return
		}
		n, err := store.MarkMissReview(ctx, *lead, *cve, *advisory, *product, *component, *status, *rootCause, *applewormChange, *evidence, *prescribedLedgerPath, *prescribedMatchKey, appleCVERepoRoot())
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves mark-miss-review:", err)
			os.Exit(1)
		}
		fmt.Printf("marked miss_review rows=%d status=%s\n", n, strings.ToLower(strings.TrimSpace(*status)))
	case "repair-cache":
		fs := flag.NewFlagSet("apple-cves repair-cache", flag.ExitOnError)
		lead := fs.String("lead", "", "lead key from apple-cves leads")
		all := fs.Bool("all", false, "repair every needs-diff row with a deterministic cache disposition")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		if *all {
			if strings.TrimSpace(*lead) != "" {
				fmt.Fprintln(os.Stderr, "apple-cves repair-cache: choose exactly one of -all or -lead")
				os.Exit(1)
			}
			result, err := repairAllAppleCVENeedsDiffCaches(ctx, store)
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves repair-cache:", err)
				os.Exit(1)
			}
			if *jsonOut {
				emitJSON(result)
				return
			}
			fmt.Printf("repair-cache: scanned=%d blocked=%d deferred=%d cache_ready=%d unchanged=%d\n", result.Scanned, result.Blocked, result.Deferred, result.CacheReady, result.Unchanged)
			return
		}
		result, err := repairAppleCVENeedsDiffCache(ctx, store, *lead)
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves repair-cache:", err)
			os.Exit(1)
		}
		if *jsonOut {
			emitJSON(result)
			return
		}
		fmt.Printf("repair-cache: lead=%s disposition=%s status=%s evidence=%s\n", result.LeadKey, result.Disposition, result.Status, result.Evidence)
	case "summary":
		fs := flag.NewFlagSet("apple-cves summary", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		summary, err := store.Summary(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves summary:", err)
			os.Exit(1)
		}
		if *jsonOut {
			emitJSON(summary)
			return
		}
		fmt.Printf("apple-cves: rows=%d statuses=%v products=%v\n", summary.Rows, summary.Statuses, summary.Products)
	case "queue-admission":
		fs := flag.NewFlagSet("apple-cves queue-admission", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		admission := appleCVELifecycleQueueAdmission()
		if *jsonOut {
			emitJSON(admission)
			return
		}
		fmt.Println(admission.Detail)
	case "audit":
		fs := flag.NewFlagSet("apple-cves audit", flag.ExitOnError)
		product := fs.String("product", "all", "product filter: macOS|iOS|Safari|all")
		status := fs.String("status", "all", "status filter")
		limit := fs.Int("n", 0, "maximum rows (0 = all)")
		fixDefer := fs.Bool("fix-defer", false, "defer unsafe needs-diff rows")
		fixMissing := fs.Bool("fix-missing", false, "replace missing evidence refs with a durable audit note")
		fixSubstatus := fs.Bool("fix-substatus", false, "recompute derived status context for rows whose taxonomy was resolved but still carry the unclassified-taxonomy substatus")
		fixUncertified := fs.Bool("fix-uncertified", false, "return diffed rows whose artifact no longer backs the certification to needs-diff/queued-diff")
		fixMissReview := fs.Bool("fix-miss-review", false, "close miss-review groups whose status already answers the retrospective question (covered/dead/diffed or environmental/infra blockers)")
		strict := fs.Bool("strict", false, "exit non-zero when a completed miss review is false-green (obligation-missing/stale-provenance/source-change-unbound); makes the audit a hard gate instead of a printed report")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: *product, Status: *status, Limit: *limit, NewestFirst: true})
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves audit:", err)
			os.Exit(1)
		}
		audit := auditAppleCVERows(rows)
		if *fixDefer {
			fixed, err := deferAppleCVEAuditFindings(ctx, store, rows, audit)
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves audit:", err)
				os.Exit(1)
			}
			audit.FixedDeferred = fixed
		}
		if *fixMissing {
			reportPath, err := writeAppleCVEAuditReport(audit)
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves audit:", err)
				os.Exit(1)
			}
			fixed, err := fixAppleCVEMissingEvidence(ctx, store, rows, audit, reportPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves audit:", err)
				os.Exit(1)
			}
			audit.FixedMissing = fixed
		}
		if *fixSubstatus {
			repaired, err := store.RepairStaleTaxonomySubstatus(ctx, false)
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves audit:", err)
				os.Exit(1)
			}
			audit.FixedSubstatus = len(repaired)
			for _, row := range repaired {
				// Repair progress goes to STDERR: `-json` promises a machine-parseable
				// stdout, and a caller only sees these lines when there IS work to do --
				// exactly when an automated actuator must still be able to parse the result.
				fmt.Fprintf(os.Stderr, "fixed stale-taxonomy-substatus cve=%s component=%s status=%s substatus=%s\n",
					row.CVEID, row.Component, row.Status, row.StatusSubstatus)
			}
		}
		if *fixUncertified {
			fixed, err := fixAppleCVEUncertifiedDiffs(ctx, store, rows, audit)
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves audit:", err)
				os.Exit(1)
			}
			audit.FixedUncertified = fixed
		}
		if *fixMissReview {
			fixed, err := fixAppleCVEMissReviews(ctx, store, rows)
			if err != nil {
				fmt.Fprintln(os.Stderr, "apple-cves audit:", err)
				if intelligence.IsAppleCVEStoreBusy(err) {
					os.Exit(75) // EX_TEMPFAIL: transient contention, committed progress kept
				}
				os.Exit(1)
			}
			audit.FixedMissReview = fixed
		}
		if *jsonOut {
			emitJSON(audit)
			if *strict && audit.MissReviewObligationUnmet > 0 {
				os.Exit(1)
			}
			return
		}
		printAppleCVEAudit(audit)
		if *strict && audit.MissReviewObligationUnmet > 0 {
			fmt.Fprintf(os.Stderr, "apple-cves audit -strict: %d completed miss review(s) are false-green\n", audit.MissReviewObligationUnmet)
			os.Exit(1)
		}
	case "auto-map":
		fs := flag.NewFlagSet("apple-cves auto-map", flag.ExitOnError)
		product := fs.String("product", "all", "product filter: macOS|iOS|Safari|all")
		lead := fs.String("lead", "", "map a single lead key instead of scanning")
		limit := fs.Int("n", 0, "maximum rows to map (0 = all)")
		dryRun := fs.Bool("dry-run", false, "list candidates without writing")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		result, err := autoMapAppleCVEs(ctx, store, autoMapAppleCVEsOptions{
			Product: *product,
			LeadKey: *lead,
			Limit:   *limit,
			DryRun:  *dryRun,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves auto-map:", err)
			os.Exit(1)
		}
		if *jsonOut {
			emitJSON(result)
			return
		}
		fmt.Printf("apple-cves auto-map: mapped=%d skipped=%d\n", len(result.Mapped), len(result.Skipped))
		for _, m := range result.Mapped {
			fmt.Printf("- %s %s -> needs-diff targets=%s\n", m.CVEID, m.LeadKey, strings.Join(m.Targets, ","))
		}
	case "refresh-inventory":
		fs := flag.NewFlagSet("apple-cves refresh-inventory", flag.ExitOnError)
		out := fs.String("out", "", "inventory output path (default APPLEWORM_CVE_HOST_INVENTORY or data/intel/apple_cve_host_inventory.json)")
		ifStale := fs.Bool("if-stale", false, "skip enumeration when the existing inventory matches the schema and host build")
		_ = fs.Parse(args)
		var inv *appleCVEHostInventory
		var err error
		if *ifStale {
			var fresh bool
			inv, fresh, err = refreshAppleCVEHostInventoryIfStale(*out)
			if err == nil && fresh {
				fmt.Printf("apple-cves refresh-inventory: fresh build=%s schema=%d\n", inv.Build, inv.Schema)
				return
			}
		} else {
			inv, err = refreshAppleCVEHostInventory(*out)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves refresh-inventory:", err)
			os.Exit(1)
		}
		fmt.Printf("apple-cves refresh-inventory: build=%s kexts=%d dsc_images=%d on_disk=%d\n", inv.Build, len(inv.Kexts), len(inv.DSC), len(inv.OnDisk))
	case "auto-diff-join":
		fs := flag.NewFlagSet("apple-cves auto-diff-join", flag.ExitOnError)
		product := fs.String("product", "all", "product filter: macOS|iOS|Safari|all")
		lead := fs.String("lead", "", "join a single lead key instead of scanning")
		limit := fs.Int("n", 0, "maximum rows to join (0 = all)")
		dryRun := fs.Bool("dry-run", false, "list candidates without writing")
		leadsDir := fs.String("leads-dir", "", "directory of pair-differ lead artifacts (default <APPLEWORM_DIFF_WORKDIR or work/variant-diff>/leads)")
		jsonOut := fs.Bool("json", false, "emit JSON")
		_ = fs.Parse(args)
		result, err := autoDiffJoinAppleCVEs(ctx, store, autoDiffJoinAppleCVEsOptions{
			Product:  *product,
			LeadKey:  *lead,
			Limit:    *limit,
			DryRun:   *dryRun,
			LeadsDir: *leadsDir,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "apple-cves auto-diff-join:", err)
			os.Exit(1)
		}
		if *dryRun {
			// stderr, so a parser of the stdout summary line is never disturbed.
			fmt.Fprintln(os.Stderr, "apple-cves auto-diff-join: dry-run, nothing written")
		}
		if *jsonOut {
			emitJSON(result)
			return
		}
		fmt.Printf("apple-cves auto-diff-join: joined=%d skipped=%d\n", len(result.Joined), len(result.Skipped))
		fmt.Printf("  leads: dir=%s files=%d unreadable=%d indexed=%d\n", result.LeadsDir, result.LeadFiles, result.LeadFilesSkipped, result.LeadsIndexed)
		for _, j := range result.Joined {
			fmt.Printf("- %s %s -> diffed targets=%s files=%d\n", j.CVEID, j.LeadKey, strings.Join(j.Targets, ","), len(j.LeadFiles))
			kexts := make([]string, 0, len(j.ChangedFunctions))
			for kext := range j.ChangedFunctions {
				kexts = append(kexts, kext)
			}
			sort.Strings(kexts)
			for _, kext := range kexts {
				fmt.Printf("    %s changed: %s\n", kext, strings.Join(j.ChangedFunctions[kext], ", "))
			}
		}
		printAutoDiffJoinSkipSummary(result.Skipped)
	default:
		fmt.Fprintln(os.Stderr, "apple-cves: expected sync|matrix|leads|miss-reviews|enrich-vulnlookup|enrich-public-research|mark|mark-miss-review|repair-cache|summary|audit|auto-map|refresh-inventory|auto-diff-join")
		os.Exit(2)
	}
}

func cmdAppleCVEsEnrichVulnLookup(ctx context.Context, store *intelligence.AppleCVEStore, args []string) {
	fs := flag.NewFlagSet("apple-cves enrich-vulnlookup", flag.ExitOnError)
	cve := fs.String("cve", "", "exact public CVE id to enrich")
	lead := fs.String("lead", "", "exact apple-cves lead key; enriches its CVE id")
	product := fs.String("product", "macOS", "batch product filter when -cve/-lead is omitted")
	status := fs.String("status", "needs-diff", "batch status filter when -cve/-lead is omitted")
	limit := fs.Int("n", 3, "maximum batch rows when -cve/-lead is omitted")
	baseURL := fs.String("base-url", intelligence.DefaultVulnLookupBaseURL, "Vulnerability-Lookup instance base URL")
	activity := fs.Bool("activity", false, "also fetch sightings/comments/bundles counts")
	dryRun := fs.Bool("dry-run", false, "fetch and print without persisting")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)

	cveIDs, err := appleCVEVulnLookupIDsForCLI(ctx, store, *cve, *lead, *product, *status, *limit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "apple-cves enrich-vulnlookup:", err)
		os.Exit(1)
	}
	client := intelligence.NewVulnLookupClient(*baseURL)
	result, err := store.EnrichVulnLookup(ctx, client, cveIDs, intelligence.VulnLookupEnrichOptions{
		IncludeActivity: *activity,
		DryRun:          *dryRun,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "apple-cves enrich-vulnlookup:", err)
		os.Exit(1)
	}
	if *jsonOut {
		emitJSON(result)
		return
	}
	printAppleCVEVulnLookupResult(result, *activity, client.BaseURL)
}

func cmdAppleCVEsEnrichPublicResearch(ctx context.Context, store *intelligence.AppleCVEStore, args []string) {
	fs := flag.NewFlagSet("apple-cves enrich-public-research", flag.ExitOnError)
	sourceURL := fs.String("url", intelligence.DefaultAppleCVEPublicResearchURL, "apple-cve.com data/db.js URL")
	dryRun := fs.Bool("dry-run", false, "fetch and parse without persisting")
	jsonOut := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(args)

	result, err := store.SyncPublicResearch(ctx, intelligence.AppleCVEPublicResearchSyncOptions{
		URL:    *sourceURL,
		DryRun: *dryRun,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "apple-cves enrich-public-research:", err)
		os.Exit(1)
	}
	if *jsonOut {
		emitJSON(result)
		return
	}
	fmt.Printf("apple-cves enrich-public-research: fetched=%d stored=%d pruned=%d dry_run=%t generated=%s sha256=%s url=%s\n",
		result.Fetched, result.Stored, result.Pruned, result.DryRun, result.Generated, result.RawSHA256, result.URL)
}

func cmdAppleCVEsEnrichUpstreamFix(ctx context.Context, store *intelligence.AppleCVEStore, args []string) {
	fs := flag.NewFlagSet("apple-cves enrich-upstream-fix", flag.ExitOnError)
	limit := fs.Int("n", 25, "max WebKit rows to look up per run")
	dryRun := fs.Bool("dry-run", false, "look up without persisting")
	apiBase := fs.String("api", intelligence.DefaultUpstreamFixAPIBase, "GitHub API base")
	_ = fs.Parse(args)
	res, err := store.SyncUpstreamFixFiles(ctx, intelligence.UpstreamFixSyncOptions{APIBase: *apiBase, Limit: *limit, DryRun: *dryRun, Throttle: intelligence.UpstreamFixThrottleFor()})
	if err != nil {
		fmt.Fprintln(os.Stderr, "apple-cves enrich-upstream-fix:", err)
		os.Exit(1)
	}
	emitJSON(res)
}

func appleCVEVulnLookupIDsForCLI(ctx context.Context, store *intelligence.AppleCVEStore, cveID, leadKey, product, status string, limit int) ([]string, error) {
	cveID = strings.TrimSpace(cveID)
	leadKey = strings.TrimSpace(leadKey)
	if cveID != "" && leadKey != "" {
		return nil, fmt.Errorf("choose exactly one of -cve or -lead")
	}
	if cveID != "" {
		normalized, err := intelligence.NormalizeVulnLookupCVEID(cveID)
		if err != nil {
			return nil, err
		}
		return []string{normalized}, nil
	}
	if leadKey != "" {
		row, err := appleCVEFindLeadRow(ctx, store, leadKey)
		if err != nil {
			return nil, err
		}
		return []string{row.CVEID}, nil
	}
	if limit <= 0 {
		return nil, fmt.Errorf("batch enrichment requires -n > 0")
	}
	rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: product, Status: status, Limit: limit, NewestFirst: true})
	if err != nil {
		return nil, err
	}
	var cveIDs []string
	for _, row := range rows {
		cveIDs = append(cveIDs, row.CVEID)
	}
	cveIDs = uniqueNonEmptyStrings(cveIDs)
	if len(cveIDs) == 0 {
		return nil, fmt.Errorf("no apple CVE rows matched product=%q status=%q", product, status)
	}
	return cveIDs, nil
}

func printAppleCVEVulnLookupResult(result *intelligence.VulnLookupBatchResult, activity bool, baseURL string) {
	if result == nil {
		return
	}
	fmt.Printf("apple-cves enrich-vulnlookup: fetched=%d stored=%d dry_run=%t activity=%t base=%s\n",
		result.Fetched, result.Stored, result.DryRun, activity, baseURL)
	for _, e := range result.Enrichments {
		fmt.Printf("- %s external_cvss=%.1f epss=%.5f kev=%d sightings=%d comments=%d bundles=%d cwes=%s refs=%d sha256=%s\n",
			e.CVEID, e.ExternalCVSSScore, e.EPSSScore, e.KEVCount, e.SightingCount, e.CommentCount, e.BundleCount,
			appleCVEVulnLookupList(e.ExternalCWEs), len(e.ExternalRefs), e.RawSHA256)
		if len(e.EndpointErrors) > 0 {
			fmt.Printf("  endpoint_warnings=%s\n", strings.Join(e.EndpointErrors, " | "))
		}
	}
}

func appleCVEVulnLookupList(values []string) string {
	values = uniqueNonEmptyStrings(values)
	if len(values) == 0 {
		return "[]"
	}
	return "[" + strings.Join(values, ",") + "]"
}

func validateAppleCVEMarkSelectorForCacheAdmission(leadKey, status string) error {
	if strings.EqualFold(strings.TrimSpace(status), "needs-diff") && strings.TrimSpace(leadKey) == "" {
		return fmt.Errorf("needs-diff requires -lead so exact component/cache admission can be evaluated")
	}
	return nil
}

// markAppleCVELeadWithCacheAdmission keeps the general mark entry point from
// bypassing the same exact-cache lifecycle contract enforced by auto-map and
// repair-cache. Mapping lifecycle and producer/cache readiness are separate:
// a concrete needs-diff mapping remains queryable while its disposition names
// the missing producer prerequisite.
type appleCVEMarkStatusContextOverride struct {
	Substatus string
	Reason    string
}

func (o appleCVEMarkStatusContextOverride) any() bool {
	return strings.TrimSpace(o.Substatus) != "" || strings.TrimSpace(o.Reason) != ""
}

func markAppleCVELeadWithCacheAdmission(ctx context.Context, store *intelligence.AppleCVEStore, leadKey, status, evidence string, explicitTargets ...string) (appleCVERepairCacheResult, error) {
	return markAppleCVELeadWithCacheAdmissionAndContext(ctx, store, leadKey, status, evidence, appleCVEMarkStatusContextOverride{}, explicitTargets...)
}

func markAppleCVELeadWithCacheAdmissionAndContext(ctx context.Context, store *intelligence.AppleCVEStore, leadKey, status, evidence string, contextOverride appleCVEMarkStatusContextOverride, explicitTargets ...string) (appleCVERepairCacheResult, error) {
	return markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx, store, leadKey, status, evidence, contextOverride, "", explicitTargets...)
}

func markAppleCVELeadWithCacheAdmissionContextAndBlocker(ctx context.Context, store *intelligence.AppleCVEStore, leadKey, status, evidence string, contextOverride appleCVEMarkStatusContextOverride, blockerCode string, explicitTargets ...string) (appleCVERepairCacheResult, error) {
	row, err := appleCVEFindLeadRow(ctx, store, leadKey)
	if err != nil {
		return appleCVERepairCacheResult{}, err
	}
	status = strings.ToLower(strings.TrimSpace(status))
	// A partial mark must not blank a column it did not name. -target-images marks
	// legitimately omit -evidence (the evidence validation below is skipped for
	// them), but the write path then persisted the empty string and destroyed an
	// already-recorded diff_evidence with exit 0 and no warning. Skipping the
	// VALIDATION of an absent field must never mean WRITING the absent field, so an
	// omitted -evidence inherits the persisted value for every downstream writer.
	if strings.TrimSpace(evidence) == "" {
		evidence = row.DiffEvidence
	}
	row.Status = status
	row.DiffEvidence = evidence
	if intelligence.AppleCVEBlockerCodeStated(blockerCode) {
		row.DiffBlockerCode = blockerCode
	}
	// Structured signal beats prose inference (CLAUDE.md "Structured signals,
	// not substring matching"). When the caller states the mapping in the typed
	// -target-images field it is authoritative: it REPLACES target_images
	// verbatim and no evidence scraping runs. This is also the only way a
	// mis-scraped row can be corrected without direct sqlite surgery, because
	// every inference path below prefers already-persisted target_images.
	if explicit := uniqueNonEmptyStrings(explicitTargets); len(explicit) > 0 {
		if err := validateAppleCVETargetImageOverrideForComponent(explicit, row.Component); err != nil {
			return appleCVERepairCacheResult{}, err
		}
		if err := validateAppleCVETargetProductProvenance(row.Product, evidence, explicit); err != nil {
			return appleCVERepairCacheResult{}, err
		}
		row.TargetImages = explicit
		return finishAppleCVEMarkLead(ctx, store, row, leadKey, status, evidence, explicit, explicit, contextOverride, blockerCode)
	}
	// Target identity and producer readiness are separate contracts. The current
	// evidence is authoritative when it names concrete Apple images: re-marking a
	// row with corrected evidence must replace stale inferred target_images.
	// Producer/cache paths mentioned by evidence are filtered out here and remain
	// inputs required to diff the images, not targets themselves. Explicit typed
	// targets above retain the strongest authority.
	images := appleCVEStructuredEvidenceTargetImagesForComponent(evidence, row.Component)
	evidenceTokens := appleCVEEvidenceLocationTokens(evidence)
	persistedImages := preferredAppleCVEConcreteTargetsForComponent(row.TargetImages, row.Component)
	// Prose paths in evidence are suggestions, never a write over a row that
	// already carries a clean concrete mapping: a status/blocker mark that
	// mentions /usr/bin/security in passing re-mapped Security.framework to the
	// CLI. Only the typed TARGET_IMAGES field (above) or -target-images may
	// replace a clean persisted mapping; prose may only fill a missing or
	// producer/support-only one.
	cleanPersisted := len(images) == 0 && len(persistedImages) > 0 && len(persistedImages) == len(row.TargetImages) &&
		!appleCVETargetImagesContainProducerOrSupport(row.TargetImages)
	if len(images) == 0 && !cleanPersisted {
		images = preferredAppleCVEConcreteTargetsForComponent(evidenceTokens, row.Component)
	}
	if len(images) == 0 && !cleanPersisted {
		images = preferredAppleCVEDiffImagesForComponent(evidenceTokens, row.Component)
	}
	var deterministicImages []string
	if !intelligence.AppleCVERequiresProductSpecificTargetEvidence(row.Product) {
		deterministicImages = preferredAppleCVEConcreteTargetsForComponent(appleCVEComponentImagesOnly(row), row.Component)
	}
	if len(images) == 0 && appleCVETargetImagesContainProducerOrSupport(row.TargetImages) && len(deterministicImages) > 0 {
		images = deterministicImages
	}
	if len(images) == 0 {
		images = persistedImages
	}
	if len(images) == 0 {
		images = deterministicImages
	}
	row.TargetImages = images
	if err := validateAppleCVETargetProductProvenance(row.Product, evidence, images); err != nil {
		return appleCVERepairCacheResult{}, err
	}
	return finishAppleCVEMarkLead(ctx, store, row, leadKey, status, evidence, images, nil, contextOverride, blockerCode)
}

func validateAppleCVETargetProductProvenance(product, evidence string, images []string) error {
	if !intelligence.AppleCVERequiresProductSpecificTargetEvidence(product) || len(images) == 0 {
		return nil
	}
	for _, image := range images {
		if strings.Contains(image, "/Contents/MacOS/") || strings.HasPrefix(image, "/System/Applications/") {
			return fmt.Errorf("macOS app target %q cannot map %s without a product-specific carrier", image, product)
		}
	}
	if info, err := os.Stat(strings.TrimSpace(evidence)); err == nil && !info.IsDir() && info.Size() <= 1<<20 {
		if b, err := os.ReadFile(strings.TrimSpace(evidence)); err == nil {
			evidence = string(b)
		}
	}
	fields := map[string]string{}
	for _, line := range strings.Split(evidence, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok {
			fields[strings.ToUpper(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	if !strings.EqualFold(fields["TARGET_PRODUCT"], product) || fields["TARGET_BUILD"] == "" ||
		!regexp.MustCompile(`^[0-9a-fA-F]{64}$`).MatchString(fields["TARGET_SOURCE_SHA256"]) {
		return fmt.Errorf("%s target_images require TARGET_PRODUCT, TARGET_BUILD, and TARGET_SOURCE_SHA256 from that product's staged image", product)
	}
	return nil
}

// validateAppleCVETargetImageSelector refuses a typed mapping the selected write
// path cannot persist. The -cve selector writes the whole CVE/product/component
// family through store.Mark, which has no target-images column, so an
// authoritative -target-images value passed with -cve used to be parsed,
// validated, and then dropped while the command printed success and exited 0.
// Silently discarding a structured field is worse than refusing it: the row keeps
// its wrong image and the caller believes it was corrected (CVE-2026-64783 stayed
// mapped to JavaScriptCore after an explicit WebCore mapping was "accepted").
func validateAppleCVETargetImageSelector(lead string, explicitTargets []string) error {
	if len(explicitTargets) == 0 || strings.TrimSpace(lead) != "" {
		return nil
	}
	return fmt.Errorf("-target-images requires -lead: the -cve selector cannot persist a per-row mapping; rerun with the lead key from 'apple-cves leads'")
}

// appleCVEStructuredEvidenceTargetImages extracts the authoritative mapping
// field from an evidence document. Evidence commonly also names cache inputs,
// inspection roots, and disproved siblings; those prose paths must not be
// promoted when the producer supplied an explicit TARGET_IMAGES contract.
func appleCVEStructuredEvidenceTargetImages(evidence string) []string {
	return appleCVEStructuredEvidenceTargetImagesForComponent(evidence, "")
}

func appleCVEStructuredEvidenceTargetImagesForComponent(evidence, component string) []string {
	text := evidence
	if info, err := os.Stat(strings.TrimSpace(evidence)); err == nil && !info.IsDir() && info.Size() <= 1<<20 {
		if b, err := os.ReadFile(strings.TrimSpace(evidence)); err == nil {
			text = string(b)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "TARGET_IMAGES") {
			continue
		}
		return preferredAppleCVEConcreteTargetsForComponent(parseAppleCVETargetImagesFlag(value), component)
	}
	return nil
}

// finishAppleCVEMarkLead persists the mapping lifecycle separately from cache
// readiness. A concrete mapping is successfully marked even when its exact
// historical inputs are absent; the persisted substatus remains the authority
// that prevents a diff lease until those inputs are produced.
func finishAppleCVEMarkLead(ctx context.Context, store *intelligence.AppleCVEStore, row intelligence.AppleCVEMatrixRow, leadKey, status, evidence string, images, validationTargets []string, contextOverride appleCVEMarkStatusContextOverride, blockerCode string) (appleCVERepairCacheResult, error) {
	disposition := "marked"
	substatus, reason := "queued-diff", "exact staged variant inputs are cache-ready"
	if strings.EqualFold(status, "needs-diff") && !appleCVEVariantDiffCacheReady(row) {
		substatus, reason = "missing-version-cache", appleCVEVariantMissingCacheEvidence(row)
	}
	// A COMPLETED diff must never inherit a queued-diff substatus. The default
	// above describes the needs-diff lifecycle; leaving it on a `diffed` write
	// made the row assert "the diff is done" and "this row is queued for a diff"
	// at the same time, and every gate/scheduler/queue view that keys off the
	// structured substatus (as CLAUDE.md requires) then read a false state.
	// Measured on apple-cve-cve-2026-28886-macos-26-4-coreutils: status=diffed
	// with status_substatus=queued-diff, unrepairable because the context
	// override refused any status other than needs-diff/deferred.
	if strings.EqualFold(status, "diffed") {
		if intelligence.AppleCVEBlockerCodePostDiff(blockerCode) {
			substatus = "blocked"
			reason = fmt.Sprintf("diff complete; conversion blocked on %s", strings.ToLower(strings.TrimSpace(blockerCode)))
		} else {
			substatus, reason = "", ""
		}
	}
	if contextOverride.any() {
		var err error
		substatus, reason, err = appleCVEMarkContextOverrideForStatus(status, evidence, contextOverride, images)
		if err != nil {
			return appleCVERepairCacheResult{}, err
		}
	}
	if err := validateAppleCVEMarkEvidenceTyped(status, evidence, leadKey, row.Component, validationTargets, blockerCode); err != nil {
		return appleCVERepairCacheResult{}, err
	}
	if strings.EqualFold(strings.TrimSpace(status), "diffed") {
		if detail := appleCVEKernelDiffPairNotBracketing(evidence, row.Version); detail != "" {
			return appleCVERepairCacheResult{}, errors.New(detail)
		}
	}
	if intelligence.AppleCVETerminalStatus(status) {
		if err := store.MarkLead(ctx, leadKey, status, evidence); err != nil {
			return appleCVERepairCacheResult{}, err
		}
		// A terminal verdict propagates across the CVE family through store.Mark, which
		// carries no target-images column. Image scope is a factual property of the CVE,
		// not of its triage state, so a caller who states the typed mapping on a covered
		// or dead row must still be able to correct it; without this there was no command
		// at all that could fix a wrong image once a row went terminal.
		if len(validationTargets) > 0 {
			if err := store.SetLeadTargetImages(ctx, leadKey, validationTargets); err != nil {
				return appleCVERepairCacheResult{}, err
			}
		}
	} else if status == "needs-diff" || strings.EqualFold(status, "diffed") || contextOverride.any() || intelligence.AppleCVEBlockerCodeStated(blockerCode) {
		// `diffed` is routed here unconditionally so the derived substatus above is
		// always PERSISTED. MarkLeadTargets carries no substatus column, so a
		// diffed mark that took that path left whatever the needs-diff lifecycle
		// had written -- the stale queued-diff this repairs.
		if err := store.MarkLeadTargetsWithBlocker(ctx, leadKey, status, substatus, reason, evidence, blockerCode, images); err != nil {
			return appleCVERepairCacheResult{}, err
		}
	} else if err := store.MarkLeadTargets(ctx, leadKey, status, evidence, images); err != nil {
		return appleCVERepairCacheResult{}, err
	}
	return appleCVERepairCacheResult{
		LeadKey: row.LeadKey, CVE: row.CVEID, Product: row.Product, Version: row.Version,
		Component: row.Component, Status: status, Evidence: evidence, Disposition: disposition,
	}, nil
}

func appleCVEMarkContextOverrideForStatus(status, evidence string, override appleCVEMarkStatusContextOverride, images []string) (string, string, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	substatus := strings.ToLower(strings.TrimSpace(override.Substatus))
	reason := strings.TrimSpace(override.Reason)
	if substatus == "" {
		return "", "", fmt.Errorf("-status-substatus is required when overriding status context")
	}
	if reason == "" {
		if status == "needs-diff" && substatus == intelligence.AppleCVESubstatusChangedLeafRequired {
			reason = "variant diff lacks CVE-specific changed-leaf attribution"
		} else if status == "diffed" && substatus == intelligence.AppleCVESubstatusNeedsReach {
			reason = "variant diff leaf attributed; runtime reachability unresolved"
		} else {
			return "", "", fmt.Errorf("-status-reason is required when overriding status context")
		}
	}
	switch status {
	case "needs-diff":
		if substatus != "queued-diff" && substatus != "missing-version-cache" && substatus != intelligence.AppleCVESubstatusChangedLeafRequired {
			return "", "", fmt.Errorf("needs-diff status_substatus must be queued-diff, missing-version-cache, or %s", intelligence.AppleCVESubstatusChangedLeafRequired)
		}
	case "deferred":
		if substatus != "blocked" && substatus != "historical-victim-required" {
			return "", "", fmt.Errorf("deferred status_substatus must be blocked or historical-victim-required")
		}
		if substatus == "historical-victim-required" && len(uniqueNonEmptyStrings(images)) == 0 {
			return "", "", fmt.Errorf("historical-victim-required requires concrete target_images")
		}
	case "diffed":
		// A finished diff whose conversion is blocked on an absent runtime
		// prerequisite has a true state to write. Without this case the row could
		// only carry the derived value, and a producer that knew the real state
		// had no command to record it.
		if substatus != "blocked" && substatus != intelligence.AppleCVESubstatusNeedsReach {
			return "", "", fmt.Errorf("diffed status_substatus must be blocked or %s; omit the override for a diff with no post-diff blocker", intelligence.AppleCVESubstatusNeedsReach)
		}
	default:
		return "", "", fmt.Errorf("status context override is only supported for needs-diff, diffed, or deferred marks")
	}
	return substatus, reason, nil
}

type autoMapAppleCVEsResult struct {
	Mapped  []autoMapAppleCVEsEntry `json:"mapped"`
	Skipped []autoMapAppleCVEsEntry `json:"skipped"`
}

type autoMapAppleCVEsEntry struct {
	CVEID    string   `json:"cve_id"`
	LeadKey  string   `json:"lead_key"`
	Status   string   `json:"status"`
	Targets  []string `json:"targets,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}

type autoMapAppleCVEsOptions struct {
	Product string
	LeadKey string
	Limit   int
	DryRun  bool
}

func autoMapAppleCVEs(ctx context.Context, store *intelligence.AppleCVEStore, opts autoMapAppleCVEsOptions) (autoMapAppleCVEsResult, error) {
	var result autoMapAppleCVEsResult
	var rows []intelligence.AppleCVEMatrixRow
	var err error
	if strings.TrimSpace(opts.LeadKey) != "" {
		row, err := appleCVEFindLeadRow(ctx, store, opts.LeadKey)
		if err != nil {
			return result, err
		}
		rows = []intelligence.AppleCVEMatrixRow{row}
	} else {
		rows, err = store.Matrix(ctx, intelligence.AppleCVEQuery{Product: opts.Product, Status: "unmapped", Limit: opts.Limit, NewestFirst: true})
		if err != nil {
			return result, err
		}
	}
	for _, row := range rows {
		if strings.ToLower(strings.TrimSpace(row.Status)) != "unmapped" {
			result.Skipped = append(result.Skipped, autoMapAppleCVEsEntry{CVEID: row.CVEID, LeadKey: row.LeadKey, Status: row.Status, Reason: "not unmapped"})
			continue
		}
		if intelligence.AppleCVERequiresProductSpecificTargetEvidence(row.Product) {
			result.Skipped = append(result.Skipped, autoMapAppleCVEsEntry{CVEID: row.CVEID, LeadKey: row.LeadKey, Status: row.Status, Reason: "product-specific target evidence required"})
			continue
		}
		images, evidence, ok := appleCVEAutoMapTarget(row)
		if !ok {
			reason := "no deterministic macOS mapping"
			if !appleCVEComponentLikelyCrossPlatform(row.Component) {
				reason = "component not cross-platform"
			}
			result.Skipped = append(result.Skipped, autoMapAppleCVEsEntry{CVEID: row.CVEID, LeadKey: row.LeadKey, Status: row.Status, Reason: reason})
			continue
		}
		if opts.DryRun {
			result.Mapped = append(result.Mapped, autoMapAppleCVEsEntry{CVEID: row.CVEID, LeadKey: row.LeadKey, Status: "needs-diff", Targets: images, Evidence: evidence})
			continue
		}
		mappedRow := row
		mappedRow.Status = "needs-diff"
		mappedRow.TargetImages = images
		mappedRow.DiffEvidence = evidence
		status := "needs-diff"
		substatus, reason := "queued-diff", "exact staged variant inputs are cache-ready"
		if !appleCVEVariantDiffCacheReady(mappedRow) {
			substatus, reason = "missing-version-cache", appleCVEVariantMissingCacheEvidence(mappedRow)
		}
		if err := validateAppleCVEMarkEvidence(status, evidence, row.LeadKey); err != nil {
			result.Skipped = append(result.Skipped, autoMapAppleCVEsEntry{CVEID: row.CVEID, LeadKey: row.LeadKey, Status: row.Status, Reason: "evidence validation: " + err.Error()})
			continue
		}
		if err := store.MarkLeadTargetsWithContext(ctx, row.LeadKey, status, substatus, reason, evidence, images); err != nil {
			result.Skipped = append(result.Skipped, autoMapAppleCVEsEntry{CVEID: row.CVEID, LeadKey: row.LeadKey, Status: row.Status, Reason: "mark failed: " + err.Error()})
			continue
		}
		result.Mapped = append(result.Mapped, autoMapAppleCVEsEntry{CVEID: row.CVEID, LeadKey: row.LeadKey, Status: status, Targets: images, Evidence: evidence})
	}
	return result, nil
}

// `apple-cves auto-diff-join` marks needs-diff rows `diffed` when the deterministic pair
// differ ALREADY produced leads for the row's image at the row's version. The cycle it
// replaces (finalizeAppleCVEVariantDiffIntentArtifact) is the contract it must match:
//
//   - a lead counts only if it is a CONCRETE changed-leaf row (appleCVEVariantDiffConcreteLeafRow),
//     so a bare file-hash marker never certifies a diff;
//   - the evidence goes through the SAME diffed admission as `apple-cves mark -status diffed`
//     (validateAppleCVEMarkEvidenceTyped: sidecar completion and build identity, XNU-core
//     section, typed blocker), and the write is store.MarkLeadTargetsWithBlocker: the call
//     finishAppleCVEMarkLead makes for a diffed mark, and the one auto-map's
//     MarkLeadTargetsWithContext wraps with an empty blocker code. Passing the row's own code
//     through (rather than that wrapper's "") is the only difference;
//   - lead version labels resolve through appleCVEVariantCacheVersionLabel, the build-manifest
//     resolution the cache-readiness reader (appleCVEVariantCacheVersions) applies, because
//     generated labels have drifted.
//
// The join is NOT CVE attribution: it records that a diff of the row's image exists and which
// artifacts hold it. Triage still decides which changed leaf, if any, is the advisory fix.
const (
	// appleCVEAutoDiffJoinSubstatus is the status_substatus written WITH the mark. It is NOT
	// durable: the store's open-time backfill (preserveAppleCVEStatusContextOnBackfill) has no case
	// for it, so the next NewAppleCVEStore re-derives the substatus (needs-triage for a classified
	// row). Verified by re-opening the store after a join. The durable provenance of a join is the
	// typed AUTO_DIFF_JOIN evidence block; keeping the substatus needs a case in
	// internal/intelligence, which this command cannot add.
	appleCVEAutoDiffJoinSubstatus       = "auto-diff-join"
	appleCVEAutoDiffJoinEvidenceVersion = "v1"
)

// Typed skip reasons. Gates and tests key off these constants, never off message prose.
const (
	autoDiffJoinSkipNotNeedsDiff        = "not needs-diff"
	autoDiffJoinSkipProductSpecific     = "product-specific target evidence required"
	autoDiffJoinSkipNotMacOS            = "not a macOS or Safari row"
	autoDiffJoinSkipChangedLeafRequired = "targeted diff already ran without a concrete changed leaf"
	autoDiffJoinSkipNoVersion           = "row has no version"
	autoDiffJoinSkipNoTarget            = "no concrete target image"
	autoDiffJoinSkipNoLeadMatch         = "no lead match"
	autoDiffJoinSkipAmbiguous           = "ambiguous image basename"
	autoDiffJoinSkipNoConcreteLead      = "matched leads carry no concrete changed leaf"
)

type autoDiffJoinAppleCVEsEntry struct {
	CVEID     string         `json:"cve_id"`
	LeadKey   string         `json:"lead_key"`
	Status    string         `json:"status"`
	Targets   []string       `json:"targets,omitempty"`
	LeadFiles []string       `json:"lead_files,omitempty"`
	LeadTypes map[string]int `json:"lead_types,omitempty"`
	// ChangedFunctions maps a kernel target kext to the changed functions its diff artifact lists.
	ChangedFunctions map[string][]string `json:"changed_functions,omitempty"`
	Evidence         string              `json:"evidence,omitempty"`
	Reason           string              `json:"reason,omitempty"`
}

type autoDiffJoinAppleCVEsResult struct {
	Joined           []autoDiffJoinAppleCVEsEntry `json:"joined"`
	Skipped          []autoDiffJoinAppleCVEsEntry `json:"skipped"`
	LeadsDir         string                       `json:"leads_dir"`
	LeadFiles        int                          `json:"lead_files"`
	LeadFilesSkipped int                          `json:"lead_files_skipped"`
	LeadsIndexed     int                          `json:"leads_indexed"`
}

type autoDiffJoinAppleCVEsOptions struct {
	Product  string
	LeadKey  string
	Limit    int
	DryRun   bool
	LeadsDir string
}

// autoDiffJoinLeadsDir resolves the lead-artifact directory. An explicit value wins; the
// default is derived from the work dir every other lead-cache reader uses
// (APPLEWORM_DIFF_WORKDIR, else work/variant-diff), never hardcoded here.
func autoDiffJoinLeadsDir(explicit string) string {
	if dir := strings.TrimSpace(explicit); dir != "" {
		return dir
	}
	return filepath.Join(defaultDiffWorkDir(), "leads")
}

type autoDiffJoinKey struct {
	base    string
	version string
}

type autoDiffJoinLead struct {
	file     string
	binary   string
	leadType string
	concrete bool
}

type autoDiffJoinIndex struct {
	leads   []autoDiffJoinLead
	byKey   map[autoDiffJoinKey][]int
	files   int
	skipped int
}

// readAutoDiffJoinLeadRows accepts the two shapes the lead producers write: a JSON array of
// lead objects, or one bare lead object (the shape applyAppleCVEVariantTriageJSON also reads).
func readAutoDiffJoinLeadRows(path string) ([]map[string]any, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err == nil {
		return rows, true
	}
	var single map[string]any
	if err := json.Unmarshal(raw, &single); err != nil || len(single) == 0 {
		return nil, false
	}
	return []map[string]any{single}, true
}

// loadAutoDiffJoinIndex indexes every lead by (image basename, resolved new_version). A
// missing directory is an error, not an empty index: joined=0 would read as "nothing
// matched" and hide that nothing was looked at.
func loadAutoDiffJoinIndex(dir string) (*autoDiffJoinIndex, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read leads dir: %w", err)
	}
	builds := appleCVEMacOSVariantBuildVersions()
	index := &autoDiffJoinIndex{byKey: map[autoDiffJoinKey][]int{}}
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		rows, ok := readAutoDiffJoinLeadRows(path)
		if !ok {
			index.skipped++
			continue
		}
		index.files++
		for _, row := range rows {
			binary := appleCVEVariantDiffString(row["target_binary"])
			version := appleCVEVariantCacheVersionLabel(appleCVEVariantDiffString(row["new_version"]), builds)
			if binary == "" || version == "" {
				continue
			}
			leadType := appleCVEVariantDiffString(row["lead_type"])
			if leadType == "" {
				leadType = "unknown"
			}
			key := autoDiffJoinKey{base: filepath.Base(binary), version: version}
			index.byKey[key] = append(index.byKey[key], len(index.leads))
			index.leads = append(index.leads, autoDiffJoinLead{
				file:     path,
				binary:   binary,
				leadType: leadType,
				concrete: appleCVEVariantDiffConcreteLeafRow(row),
			})
		}
	}
	return index, nil
}

// autoDiffJoinMatch is what the index holds for one row: the lead ids that belong to it, the
// target images that had no usable lead (so a partial join is visible instead of overclaimed),
// and whether any image was refused for basename ambiguity.
type autoDiffJoinMatch struct {
	selected  []int
	unmatched []string
	ambiguous bool
}

// match selects the leads that belong to a row: each target image's (basename, version)
// bucket, narrowed so a basename shared by DISTINCT binaries cannot certify the wrong one.
// An exact path match wins; a basename that resolves to a single binary is accepted even
// when the directories differ (the join the measurement was made with); a basename that
// resolves to several binaries, none equal to the row's image, is ambiguous and matches
// nothing. Lead ids are returned in index order.
func (index *autoDiffJoinIndex) match(images []string, version string) autoDiffJoinMatch {
	var out autoDiffJoinMatch
	seen := map[int]bool{}
	for _, image := range images {
		bucket := index.byKey[autoDiffJoinKey{base: filepath.Base(image), version: version}]
		if len(bucket) == 0 {
			out.unmatched = append(out.unmatched, image)
			continue
		}
		binaries := map[string]bool{}
		for _, id := range bucket {
			binaries[index.leads[id].binary] = true
		}
		want := ""
		switch {
		case binaries[image]:
			want = image
		case len(binaries) == 1:
			for binary := range binaries {
				want = binary
			}
		default:
			out.ambiguous = true
			out.unmatched = append(out.unmatched, image)
			continue
		}
		for _, id := range bucket {
			if index.leads[id].binary == want && !seen[id] {
				seen[id] = true
				out.selected = append(out.selected, id)
			}
		}
	}
	sort.Ints(out.selected)
	return out
}

// autoDiffJoinEvidenceField renders one typed KEY: value line. An always-present key with no
// trailing space keeps the schema stable when the value list is empty.
func autoDiffJoinEvidenceField(key string, values []string) string {
	if len(values) == 0 {
		return key + ":"
	}
	return key + ": " + strings.Join(values, ", ")
}

// autoDiffJoinEvidence is the typed KEY: value block written to diff_evidence. Every line is a
// structured field; none is prose. LEAD_FILES and LEAD_TYPE_COUNTS describe only the CONCRETE
// leads that justified the mark, never the hash markers that were set aside. A row joins when
// ANY of its target images has leads; UNMATCHED_TARGET_IMAGES names the rest, so the mark never
// reads as full coverage of a multi-image row.
func autoDiffJoinEvidence(version string, targets, matchedImages, unmatched, leadFiles []string, leadTypes map[string]int) string {
	types := make([]string, 0, len(leadTypes))
	for leadType := range leadTypes {
		types = append(types, leadType)
	}
	sort.Strings(types)
	counts := make([]string, 0, len(types))
	for _, leadType := range types {
		counts = append(counts, fmt.Sprintf("%s=%d", leadType, leadTypes[leadType]))
	}
	field := autoDiffJoinEvidenceField
	return strings.Join([]string{
		"AUTO_DIFF_JOIN: " + appleCVEAutoDiffJoinEvidenceVersion,
		"JOIN_VERSION: " + version,
		field("TARGET_IMAGES", targets),
		field("MATCHED_IMAGES", matchedImages),
		field("UNMATCHED_TARGET_IMAGES", unmatched),
		field("LEAD_FILES", leadFiles),
		field("LEAD_TYPE_COUNTS", counts),
	}, "\n")
}

// autoDiffJoinMacOSRow is the first clause of appleCVEHostActionableProduct, without its
// installed-bundle fallback.
func autoDiffJoinMacOSRow(row intelligence.AppleCVEMatrixRow) bool {
	product := strings.ToLower(strings.Join([]string{row.Product, row.ReleaseName}, " "))
	return strings.Contains(product, "macos") || strings.Contains(product, "safari")
}

func autoDiffJoinAppleCVEs(ctx context.Context, store *intelligence.AppleCVEStore, opts autoDiffJoinAppleCVEsOptions) (autoDiffJoinAppleCVEsResult, error) {
	result := autoDiffJoinAppleCVEsResult{
		Joined:   []autoDiffJoinAppleCVEsEntry{},
		Skipped:  []autoDiffJoinAppleCVEsEntry{},
		LeadsDir: autoDiffJoinLeadsDir(opts.LeadsDir),
	}
	index, err := loadAutoDiffJoinIndex(result.LeadsDir)
	if err != nil {
		return result, err
	}
	result.LeadFiles, result.LeadFilesSkipped, result.LeadsIndexed = index.files, index.skipped, len(index.leads)

	var rows []intelligence.AppleCVEMatrixRow
	if strings.TrimSpace(opts.LeadKey) != "" {
		row, err := appleCVEFindLeadRow(ctx, store, opts.LeadKey)
		if err != nil {
			return result, err
		}
		rows = []intelligence.AppleCVEMatrixRow{row}
	} else {
		// No row Limit here: -n caps JOINS, and a capped window that happens to hold no match
		// would report joined=0 for a matrix that has matches.
		rows, err = store.Matrix(ctx, intelligence.AppleCVEQuery{Product: opts.Product, Status: "needs-diff", NewestFirst: true})
		if err != nil {
			return result, err
		}
	}
	for _, row := range rows {
		if opts.Limit > 0 && len(result.Joined) >= opts.Limit {
			break
		}
		skip := func(reason string) {
			result.Skipped = append(result.Skipped, autoDiffJoinAppleCVEsEntry{CVEID: row.CVEID, LeadKey: row.LeadKey, Status: row.Status, Reason: reason})
		}
		if strings.ToLower(strings.TrimSpace(row.Status)) != "needs-diff" {
			skip(autoDiffJoinSkipNotNeedsDiff)
			continue
		}
		// The pair differ's leads are macOS artifacts and iOS/iPadOS version numbers coincide
		// with macOS ones, so a product-specific row is never certified from them.
		if intelligence.AppleCVERequiresProductSpecificTargetEvidence(row.Product) {
			skip(autoDiffJoinSkipProductSpecific)
			continue
		}
		// Same for any other non-macOS product (Xcode versions coincide numerically with macOS ones,
		// and /usr/bin/xcodebuild shares a basename with the toolchain binary). Unlike
		// appleCVEHostActionableProduct this ignores installed product bundles: the leads are macOS
		// dyld-cache pair diffs whatever happens to be installed on the host.
		if !autoDiffJoinMacOSRow(row) {
			skip(autoDiffJoinSkipNotMacOS)
			continue
		}
		// changed-leaf-required records that a TARGETED diff already ran and attributed no
		// CVE-specific leaf; a pair-level lead does not answer that question.
		if strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), intelligence.AppleCVESubstatusChangedLeafRequired) {
			skip(autoDiffJoinSkipChangedLeafRequired)
			continue
		}
		version := normalizeAppleCVEVariantVersion(row.Version)
		if version == "" {
			skip(autoDiffJoinSkipNoVersion)
			continue
		}
		targets := preferredAppleCVEConcreteTargetsForComponent(row.TargetImages, row.Component)
		if len(targets) == 0 {
			skip(autoDiffJoinSkipNoTarget)
			continue
		}
		// Kernel-target rows are not DSC pair-differ leads: join them to the kernel diff
		// artifact of the pair the shared kernel helper resolves.
		if appleCVERequiresKernelVariantInput(row) {
			kernel, reason := autoDiffJoinKernelRow(row, targets)
			if reason != "" {
				skip(reason)
				continue
			}
			evidence := autoDiffJoinKernelEvidence(version, targets, kernel)
			if err := validateAppleCVEMarkEvidenceTyped("diffed", evidence, row.LeadKey, row.Component, row.TargetImages, row.DiffBlockerCode); err != nil {
				skip("evidence validation: " + err.Error())
				continue
			}
			if !opts.DryRun {
				reason := fmt.Sprintf("variant diff joined from kernel diff artifact %s: %d target kexts with semantic changes", filepath.ToSlash(kernel.Artifact), len(kernel.Matched))
				if err := store.MarkLeadTargetsWithBlocker(ctx, row.LeadKey, "diffed", appleCVEAutoDiffJoinSubstatus, reason, evidence, row.DiffBlockerCode, row.TargetImages); err != nil {
					skip("mark failed: " + err.Error())
					continue
				}
			}
			result.Joined = append(result.Joined, autoDiffJoinAppleCVEsEntry{
				CVEID: row.CVEID, LeadKey: row.LeadKey, Status: "diffed",
				Targets: targets, LeadFiles: []string{filepath.ToSlash(kernel.Artifact)},
				ChangedFunctions: kernel.Functions, Evidence: evidence,
			})
			continue
		}
		matched := index.match(targets, version)
		if len(matched.selected) == 0 {
			if matched.ambiguous {
				skip(autoDiffJoinSkipAmbiguous)
			} else {
				skip(autoDiffJoinSkipNoLeadMatch)
			}
			continue
		}
		leadTypes := map[string]int{}
		var leadFiles, matchedImages []string
		concrete := 0
		for _, id := range matched.selected {
			lead := index.leads[id]
			if !lead.concrete {
				continue
			}
			concrete++
			leadTypes[lead.leadType]++
			leadFiles = append(leadFiles, lead.file)
			matchedImages = append(matchedImages, lead.binary)
		}
		if concrete == 0 {
			skip(autoDiffJoinSkipNoConcreteLead)
			continue
		}
		leadFiles, matchedImages = uniqueNonEmptyStrings(leadFiles), uniqueNonEmptyStrings(matchedImages)
		evidence := autoDiffJoinEvidence(version, targets, matchedImages, matched.unmatched, leadFiles, leadTypes)
		// Validated in dry-run too, so the listing is exactly what a real run would mark.
		if err := validateAppleCVEMarkEvidenceTyped("diffed", evidence, row.LeadKey, row.Component, row.TargetImages, row.DiffBlockerCode); err != nil {
			skip("evidence validation: " + err.Error())
			continue
		}
		if !opts.DryRun {
			reason := fmt.Sprintf("variant diff joined from deterministic pair-differ leads: %d concrete leads in %d files", concrete, len(leadFiles))
			// The row's own typed blocker code is written back unchanged: a join must not blank a
			// column it did not name (see markAppleCVELeadWithCacheAdmissionContextAndBlocker).
			if err := store.MarkLeadTargetsWithBlocker(ctx, row.LeadKey, "diffed", appleCVEAutoDiffJoinSubstatus, reason, evidence, row.DiffBlockerCode, row.TargetImages); err != nil {
				skip("mark failed: " + err.Error())
				continue
			}
		}
		result.Joined = append(result.Joined, autoDiffJoinAppleCVEsEntry{
			CVEID: row.CVEID, LeadKey: row.LeadKey, Status: "diffed",
			Targets: targets, LeadFiles: leadFiles, LeadTypes: leadTypes, Evidence: evidence,
		})
	}
	return result, nil
}

// printAutoDiffJoinSkipSummary groups skips by reason so a run that joined fewer rows than
// expected says why without dumping every skipped row. Detail after ": " (evidence
// validation / mark failed) is per-row noise and is dropped from the grouping key.
func printAutoDiffJoinSkipSummary(skipped []autoDiffJoinAppleCVEsEntry) {
	counts := map[string]int{}
	for _, entry := range skipped {
		reason, _, _ := strings.Cut(entry.Reason, ": ")
		counts[reason]++
	}
	reasons := make([]string, 0, len(counts))
	for reason := range counts {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	for _, reason := range reasons {
		fmt.Printf("  skipped: %s=%d\n", reason, counts[reason])
	}
}

func printAppleCVEMatrix(rows []intelligence.AppleCVEMatrixRow) {
	if len(rows) == 0 {
		fmt.Println("(no apple CVE matrix rows)")
		return
	}
	for _, r := range rows {
		fmt.Printf("%s %-10s %-18s %-24s %-12s %s %s\n",
			r.CVEID, r.Status, r.Product+" "+r.Version, truncate(r.Component, 24), r.Category, appleCVEQueuePriorityText(r), r.Impact)
	}
}

func printAppleCVELeads(rows []intelligence.AppleCVEMatrixRow) {
	if len(rows) == 0 {
		fmt.Println("(no apple CVE variant leads)")
		return
	}
	for _, r := range rows {
		location := appleCVELeadLocation(r)
		blocked := appleCVERowBlocksDiff(r) ||
			(strings.EqualFold(strings.TrimSpace(r.StatusSubstatus), "missing-version-cache") && !appleCVEVariantDiffCacheReady(r))
		fmt.Printf("lead=%s cve=%s %s component=%q release=%q\n", r.LeadKey, r.CVEID, appleCVEQueuePriorityText(r), r.Component, r.ReleaseName)
		if blocked {
			if location == "" {
				fmt.Printf("  location: MISSING_LOCATION target_images/diff_evidence does not name a target\n")
			} else {
				fmt.Printf("  location: %s\n", location)
			}
			fmt.Printf("  variant-input: BLOCKED_NEEDS_INPUT evidence names an input/cache blocker\n")
			fmt.Printf("  skip-lease: ./bin/appleworm-mem apple-cves mark -lead %s -status deferred -evidence %q\n",
				r.LeadKey, "input/cache blocker must be resolved before variant diff")
		} else if location == "" {
			fmt.Printf("  location: MISSING_LOCATION target_images/diff_evidence does not name a target\n")
			fmt.Printf("  skip-lease: ./bin/appleworm-mem apple-cves mark -lead %s -status deferred -evidence %q\n",
				r.LeadKey, "missing target image/location; needs mapping input before variant diff")
		} else {
			fmt.Printf("  lease: ./bin/appleworm-mem lease -key %s -surface %q -strategy apple-cve-variant -class %q -method disasm-diff -location %q\n",
				r.LeadKey, r.Component, r.Category, location)
		}
		images := nonEmptyStrings(r.TargetImages)
		if len(images) == 0 {
			images = appleCVEEvidenceLocationTokens(r.DiffEvidence)
		}
		images = preferredAppleCVEDiffImages(images)
		imageText := strings.Join(images, ",")
		if imageText == "" {
			imageText = "(none)"
		}
		fmt.Printf("  diff-images: %s\n", imageText)
		if text := appleCVEVulnLookupSignalText(r); text != "" {
			fmt.Printf("  vulnlookup: triage-only %s\n", text)
		}
		if text := appleCVEPublicResearchSignalText(r); text != "" {
			fmt.Printf("  public-research: triage-only %s\n", text)
		}
		if len(r.BugzillaIDs) > 0 {
			fmt.Printf("  bugzilla: %s\n", strings.Join(r.BugzillaIDs, ","))
		}
		fmt.Printf("  advisory: %s\n", r.AdvisoryURL)
	}
}

func printAppleCVEMissReviews(rows []intelligence.AppleCVEMatrixRow) {
	if len(rows) == 0 {
		fmt.Println("(no apple CVE miss reviews)")
		return
	}
	relatedByComponent := map[string][]appleCVERelatedHold{}
	for _, r := range rows {
		fmt.Printf("lead=%s cve=%s miss_review=%s %s component=%q release=%q\n",
			r.LeadKey, r.CVEID, emptyAppleCVEValue(r.MissReviewStatus, "required"), appleCVEQueuePriorityText(r), r.Component, r.ReleaseName)
		fmt.Printf("  question: why did APPLEWORM not find %s before publication, and what durable APPLEWORM change prevents the same miss?\n", r.CVEID)
		fmt.Printf("  current-variant-status: %s/%s\n", emptyAppleCVEValue(r.Status, "unknown"), emptyAppleCVEValue(r.StatusSubstatus, "none"))
		component := strings.ToLower(strings.TrimSpace(r.Component))
		related, ok := relatedByComponent[component]
		if !ok {
			related = appleCVEMissReviewRelatedHolds("data/learning/outcomes.jsonl", r.Component)
			relatedByComponent[component] = related
		}
		for _, hold := range related {
			fmt.Printf("  related-hold: lead=%s build=%s evidence=%s evidence_status=%s same_root_cause=unverified\n", hold.Lead, hold.Build, hold.Evidence, hold.EvidenceStatus)
			fmt.Printf("  coverage-requeue: ./bin/appleworm-mem workspace -lead %s -json\n", hold.Lead)
		}
		if r.MissReviewRootCause != "" || r.MissReviewAPPLEWORMChange != "" || r.MissReviewEvidence != "" {
			fmt.Printf("  review: root_cause=%s appleworm_change=%s evidence=%s\n",
				emptyAppleCVEValue(r.MissReviewRootCause, "unset"),
				emptyAppleCVEValue(r.MissReviewAPPLEWORMChange, "unset"),
				emptyAppleCVEValue(r.MissReviewEvidence, "unset"))
		}
		fmt.Printf("  close: ./bin/appleworm-mem apple-cves mark-miss-review -lead %s -status complete -root-cause <typed-root-cause> -appleworm-change <typed-change> -evidence <landed-commit-or-durable-artifact>\n",
			r.LeadKey)
		if len(r.TargetImages) > 0 {
			fmt.Printf("  targets: %s\n", strings.Join(r.TargetImages, ","))
		}
		fmt.Printf("  advisory: %s\n", r.AdvisoryURL)
	}
}

type appleCVEMissReviewGroup struct {
	Key  string
	Rows []intelligence.AppleCVEMatrixRow
}

type appleCVEMissReviewGroupSummary struct {
	GroupKey         string   `json:"group_key"`
	Rows             int      `json:"rows"`
	CVEID            string   `json:"cve_id"`
	AdvisoryURL      string   `json:"advisory_url"`
	Component        string   `json:"component"`
	Category         string   `json:"category"`
	VulnClass        string   `json:"vuln_class"`
	Status           string   `json:"status"`
	StatusSubstatus  string   `json:"status_substatus,omitempty"`
	MissReviewStatus string   `json:"miss_review_status"`
	Priority         float64  `json:"priority"`
	CVSSScore        float64  `json:"cvss_score,omitempty"`
	DiffBlockerCode  string   `json:"diff_blocker_code,omitempty"`
	Products         []string `json:"products"`
	LeadKeys         []string `json:"lead_keys"`
	TargetImages     []string `json:"target_images,omitempty"`
	CloseCommand     string   `json:"close_command"`
}

func buildAppleCVEMissReviewGroupSummaries(rows []intelligence.AppleCVEMatrixRow, limit int) []appleCVEMissReviewGroupSummary {
	groups := groupAppleCVEMissReviewRows(rows, limit)
	out := make([]appleCVEMissReviewGroupSummary, 0, len(groups))
	for _, group := range groups {
		if len(group.Rows) == 0 {
			continue
		}
		rep := group.Rows[0]
		priority := rep.Priority
		cvss := rep.CVSSScore
		for _, row := range group.Rows[1:] {
			if row.Priority > priority {
				priority = row.Priority
			}
			if row.CVSSScore > cvss {
				cvss = row.CVSSScore
			}
		}
		out = append(out, appleCVEMissReviewGroupSummary{
			GroupKey:         group.Key,
			Rows:             len(group.Rows),
			CVEID:            rep.CVEID,
			AdvisoryURL:      rep.AdvisoryURL,
			Component:        rep.Component,
			Category:         rep.Category,
			VulnClass:        rep.VulnClass,
			Status:           emptyAppleCVEValue(rep.Status, "unknown"),
			StatusSubstatus:  rep.StatusSubstatus,
			MissReviewStatus: emptyAppleCVEValue(rep.MissReviewStatus, "required"),
			Priority:         priority,
			CVSSScore:        cvss,
			DiffBlockerCode:  rep.DiffBlockerCode,
			Products:         appleCVEMissReviewGroupValues(group.Rows, func(r intelligence.AppleCVEMatrixRow) string { return strings.TrimSpace(r.Product + " " + r.Version) }),
			LeadKeys:         appleCVEMissReviewGroupValues(group.Rows, func(r intelligence.AppleCVEMatrixRow) string { return r.LeadKey }),
			TargetImages:     appleCVEMissReviewCanonicalTargets(rep),
			CloseCommand:     fmt.Sprintf("./bin/appleworm-mem apple-cves mark-miss-review -group-key %s -status complete -root-cause <typed-root-cause> -appleworm-change <typed-change> -evidence <landed-commit-or-durable-artifact>", group.Key),
		})
	}
	return out
}

func printAppleCVEMissReviewGroups(rows []intelligence.AppleCVEMatrixRow, limit int) {
	groups := groupAppleCVEMissReviewRows(rows, limit)
	if len(groups) == 0 {
		fmt.Println("(no apple CVE miss review groups)")
		return
	}
	for _, group := range groups {
		rep := group.Rows[0]
		fmt.Printf("group=%s rows=%d cve=%s miss_review=%s %s component=%q category=%q vuln_class=%q current=%s/%s\n",
			group.Key, len(group.Rows), rep.CVEID, emptyAppleCVEValue(rep.MissReviewStatus, "required"),
			appleCVEQueuePriorityText(rep), rep.Component, rep.Category, rep.VulnClass,
			emptyAppleCVEValue(rep.Status, "unknown"), emptyAppleCVEValue(rep.StatusSubstatus, "none"))
		fmt.Printf(" question: why did APPLEWORM not find %s before publication, durable APPLEWORM change prevents same miss?\n", rep.CVEID)
		fmt.Printf(" products: %s\n", strings.Join(appleCVEMissReviewGroupValues(group.Rows, func(r intelligence.AppleCVEMatrixRow) string { return r.Product + " " + r.Version }), ","))
		fmt.Printf(" leads: %s\n", strings.Join(appleCVEMissReviewGroupValues(group.Rows, func(r intelligence.AppleCVEMatrixRow) string { return r.LeadKey }), ","))
		if targets := appleCVEMissReviewCanonicalTargets(rep); len(targets) > 0 {
			fmt.Printf(" targets: %s\n", strings.Join(targets, ","))
		}
		fmt.Printf(" close-group: ./bin/appleworm-mem apple-cves mark-miss-review -group-key %s -status complete -root-cause <typed-root-cause> -appleworm-change <typed-change> -evidence <landed-commit-or-durable-artifact>\n", group.Key)
		fmt.Printf(" close-one: ./bin/appleworm-mem apple-cves mark-miss-review -lead %s -status complete -root-cause <typed-root-cause> -appleworm-change <typed-change> -evidence <landed-commit-or-durable-artifact>\n", rep.LeadKey)
		fmt.Printf(" advisory: %s\n", rep.AdvisoryURL)
	}
}

func groupAppleCVEMissReviewRows(rows []intelligence.AppleCVEMatrixRow, limit int) []appleCVEMissReviewGroup {
	groups := make([]appleCVEMissReviewGroup, 0, len(rows))
	index := map[string]int{}
	for _, row := range rows {
		key := appleCVEMissReviewGroupKey(row)
		if i, ok := index[key]; ok {
			groups[i].Rows = append(groups[i].Rows, row)
			continue
		}
		index[key] = len(groups)
		groups = append(groups, appleCVEMissReviewGroup{Key: key, Rows: []intelligence.AppleCVEMatrixRow{row}})
	}
	if limit > 0 && len(groups) > limit {
		return groups[:limit]
	}
	return groups
}

func dedupeAppleCVEMissReviewGroupRows(rows []intelligence.AppleCVEMatrixRow, limit int) []intelligence.AppleCVEMatrixRow {
	groups := groupAppleCVEMissReviewRows(rows, limit)
	out := make([]intelligence.AppleCVEMatrixRow, 0, len(groups))
	for _, group := range groups {
		if len(group.Rows) > 0 {
			out = append(out, group.Rows[0])
		}
	}
	return out
}

func appleCVEMissReviewGroupKey(row intelligence.AppleCVEMatrixRow) string {
	sum := sha256.Sum256([]byte(appleCVEMissReviewGroupFingerprint(row)))
	return fmt.Sprintf("missgrp-%x", sum[:8])
}

func appleCVEMissReviewGroupFingerprint(row intelligence.AppleCVEMatrixRow) string {
	return strings.Join([]string{
		strings.ToUpper(strings.TrimSpace(row.CVEID)),
		strings.ToLower(strings.TrimSpace(row.Component)),
		strings.ToLower(strings.TrimSpace(row.Category)),
		strings.ToLower(strings.TrimSpace(row.VulnClass)),
		strings.ToLower(strings.TrimSpace(row.Status)),
		strings.ToLower(strings.TrimSpace(row.StatusSubstatus)),
		strings.ToLower(strings.TrimSpace(row.DiffBlockerCode)),
		strings.Join(appleCVEMissReviewCanonicalTargets(row), "\x1e"),
	}, "\x1f")
}

func appleCVEMissReviewCanonicalTargets(row intelligence.AppleCVEMatrixRow) []string {
	targets := uniqueNonEmptyStrings(row.TargetImages)
	for i := range targets {
		targets[i] = strings.TrimSpace(targets[i])
	}
	sort.Strings(targets)
	return targets
}

func appleCVEMissReviewGroupValues(rows []intelligence.AppleCVEMatrixRow, value func(intelligence.AppleCVEMatrixRow) string) []string {
	values := make([]string, 0, len(rows))
	seen := map[string]bool{}
	for _, row := range rows {
		v := strings.TrimSpace(value(row))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		values = append(values, v)
	}
	sort.Strings(values)
	return values
}

func markAppleCVEMissReviewGroup(ctx context.Context, store *intelligence.AppleCVEStore, rows []intelligence.AppleCVEMatrixRow, groupKey, status, rootCause, applewormChange, evidence, prescribedLedgerPath, prescribedMatchKey string) (int64, error) {
	groupKey = strings.TrimSpace(groupKey)
	var matched []intelligence.AppleCVEMatrixRow
	for _, row := range rows {
		if appleCVEMissReviewGroupKey(row) == groupKey {
			matched = append(matched, row)
		}
	}
	if len(matched) == 0 {
		return 0, fmt.Errorf("no apple CVE miss-review group matched %q", groupKey)
	}
	var total int64
	for _, row := range matched {
		n, err := store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", status, rootCause, applewormChange, evidence, prescribedLedgerPath, prescribedMatchKey, appleCVERepoRoot())
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

type appleCVERelatedHold struct {
	Lead, Build, Evidence, EvidenceStatus string
}

// A component match is a revisit cue, never same-bug evidence. Keep the
// evidence status visible so a vanished artifact cannot silently prove a CVE.
func appleCVEMissReviewRelatedHolds(path, component string) []appleCVERelatedHold {
	component = strings.ToLower(strings.TrimSpace(component))
	if component == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []appleCVERelatedHold
	seen := map[string]bool{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var row struct{ Lead, Surface, Outcome, Build, Evidence string }
		if json.Unmarshal(scanner.Bytes(), &row) != nil {
			continue
		}
		surface := strings.ToLower(strings.TrimSpace(row.Surface))
		lead := strings.ToLower(strings.TrimSpace(row.Lead))
		if !strings.EqualFold(row.Outcome, "hold") || row.Lead == "" || strings.HasPrefix(surface, "submissions/") || strings.Contains(lead, "submissions/quarantine/") || !(strings.HasPrefix(surface, component) || strings.Contains(lead, component)) || seen[row.Lead] {
			continue
		}
		seen[row.Lead] = true
		status := "missing"
		if row.Evidence != "" {
			evidencePath := row.Evidence
			if !filepath.IsAbs(evidencePath) {
				evidencePath = filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(path))), evidencePath)
			}
			if info, err := os.Stat(evidencePath); err == nil && !info.IsDir() {
				status = "present"
			}
		}
		out = append(out, appleCVERelatedHold{row.Lead, row.Build, row.Evidence, status})
	}
	return out
}

// appleCVERepoRoot returns the repository root used to resolve relative ledger
// paths prescribed by miss reviews. Falls back to the current working directory
// when git is unavailable.
func appleCVERepoRoot() string {
	if out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output(); err == nil {
		return strings.TrimSpace(string(out))
	}
	if cwd, err := os.Getwd(); err == nil {
		return cwd
	}
	return "."
}

type appleCVEMissAnalysisFilter struct {
	Product          string `json:"product,omitempty"`
	AdvisoryURL      string `json:"advisory_url,omitempty"`
	ReleaseName      string `json:"release_name,omitempty"`
	Version          string `json:"version,omitempty"`
	Status           string `json:"status,omitempty"`
	MissReviewStatus string `json:"miss_review_status,omitempty"`
}

type appleCVEMissAnalysisReport struct {
	Filter             appleCVEMissAnalysisFilter `json:"filter"`
	Rows               int                        `json:"rows"`
	CVEs               int                        `json:"cves"`
	MatrixSeen         int                        `json:"matrix_seen"`
	Found              int                        `json:"found"`
	Seen               int                        `json:"seen"`
	Unseen             int                        `json:"unseen"`
	Blocked            int                        `json:"blocked"`
	MissReviewRequired int                        `json:"miss_review_required"`
	Statuses           map[string]int             `json:"statuses"`
	StatusSubstatuses  map[string]int             `json:"status_substatuses"`
	Categories         map[string]int             `json:"categories"`
	Components         map[string]int             `json:"components"`
	Details            []appleCVEMissAnalysisRow  `json:"details"`
}

type appleCVEMissAnalysisRow struct {
	CVEID            string   `json:"cve_id"`
	LeadKey          string   `json:"lead_key"`
	AdvisoryURL      string   `json:"advisory_url"`
	ReleaseName      string   `json:"release_name"`
	Product          string   `json:"product"`
	Version          string   `json:"version"`
	Component        string   `json:"component"`
	Category         string   `json:"category"`
	VulnClass        string   `json:"vuln_class"`
	Status           string   `json:"status"`
	StatusSubstatus  string   `json:"status_substatus,omitempty"`
	MissReviewStatus string   `json:"miss_review_status"`
	Priority         float64  `json:"priority"`
	CVSSScore        float64  `json:"cvss_score,omitempty"`
	TargetImages     []string `json:"target_images,omitempty"`
	Visibility       string   `json:"visibility"`
	WhyMissed        string   `json:"why_missed"`
	NextAction       string   `json:"next_action"`
}

func buildAppleCVEMissAnalysis(rows []intelligence.AppleCVEMatrixRow, filter appleCVEMissAnalysisFilter) appleCVEMissAnalysisReport {
	report := appleCVEMissAnalysisReport{
		Filter:            filter,
		Rows:              len(rows),
		MatrixSeen:        len(rows),
		Statuses:          map[string]int{},
		StatusSubstatuses: map[string]int{},
		Categories:        map[string]int{},
		Components:        map[string]int{},
		Details:           make([]appleCVEMissAnalysisRow, 0, len(rows)),
	}
	cves := map[string]bool{}
	for _, row := range rows {
		if strings.TrimSpace(row.CVEID) != "" {
			cves[row.CVEID] = true
		}
		report.Statuses[emptyAppleCVEValue(row.Status, "unknown")]++
		report.StatusSubstatuses[emptyAppleCVEValue(row.StatusSubstatus, "none")]++
		report.Categories[emptyAppleCVEValue(row.Category, "unknown")]++
		report.Components[emptyAppleCVEValue(row.Component, "unknown")]++
		if strings.EqualFold(strings.TrimSpace(row.MissReviewStatus), "required") {
			report.MissReviewRequired++
		}
		visibility, whyMissed, nextAction := classifyAppleCVEMissAnalysisVisibility(row)
		switch visibility {
		case "found":
			report.Found++
		case "seen":
			report.Seen++
		case "blocked":
			report.Blocked++
		default:
			report.Unseen++
		}
		report.Details = append(report.Details, appleCVEMissAnalysisRow{
			CVEID:            row.CVEID,
			LeadKey:          row.LeadKey,
			AdvisoryURL:      row.AdvisoryURL,
			ReleaseName:      row.ReleaseName,
			Product:          row.Product,
			Version:          row.Version,
			Component:        row.Component,
			Category:         row.Category,
			VulnClass:        row.VulnClass,
			Status:           row.Status,
			StatusSubstatus:  row.StatusSubstatus,
			MissReviewStatus: emptyAppleCVEValue(row.MissReviewStatus, "required"),
			Priority:         row.Priority,
			CVSSScore:        row.CVSSScore,
			TargetImages:     nonEmptyStrings(row.TargetImages),
			Visibility:       visibility,
			WhyMissed:        whyMissed,
			NextAction:       nextAction,
		})
	}
	report.CVEs = len(cves)
	return report
}

func classifyAppleCVEMissAnalysisVisibility(row intelligence.AppleCVEMatrixRow) (string, string, string) {
	status := strings.ToLower(strings.TrimSpace(row.Status))
	substatus := strings.ToLower(strings.TrimSpace(row.StatusSubstatus))
	category := strings.ToLower(strings.TrimSpace(row.Category))
	vulnClass := strings.ToLower(strings.TrimSpace(row.VulnClass))
	hasTargets := len(nonEmptyStrings(row.TargetImages)) > 0
	hasBlocker := strings.TrimSpace(row.DiffBlockerCode) != "" || strings.Contains(substatus, "blocked") ||
		substatus == "missing-version-cache" || substatus == "missing-version-input" ||
		substatus == "missing-pair" || substatus == "cache-miss"

	if status == "covered" {
		return "found", "APPLEWORM has a terminal covered row for this CVE/component; close miss review as already-found only after evidence provenance is current.", "audit covered evidence and mark miss review complete with root_cause=already-found"
	}
	if status == "dead" {
		return "seen", "APPLEWORM saw this CVE and recorded a dead verdict; Golden Gate publication requires stale-negative and methodology-gap review.", "replay or red-team the dead verdict on current 27.0 provenance"
	}
	if status == "diffed" {
		return "seen", "APPLEWORM saw the CVE and reached variant diff, but no submitted vulnerability resulted.", "inspect diff evidence, identify failed conversion step, and requeue a boundary-specific follow-up"
	}
	if status == "deferred" {
		return "blocked", "APPLEWORM saw the CVE metadata but parked the row before variant work.", "resolve the typed deferred reason or close miss review with a justified blocker"
	}
	if category == "other" || vulnClass == "unknown" || substatus == "unclassified-taxonomy" {
		return "unseen", "APPLEWORM ingested the advisory row but lacked structured taxonomy, so routing/scoring could not select the right hunt lane.", "add taxonomy vocabulary or a component-specific classifier test, then rerun apple-cves sync/backfill"
	}
	if status == "unmapped" || substatus == "needs-target-map" || !hasTargets {
		return "unseen", "APPLEWORM ingested the advisory row but lacked concrete target images, so the variant-diff lane could not lease it.", "add structured target mapping from component evidence or park with an explicit source-unavailable miss review"
	}
	if hasBlocker {
		return "blocked", "APPLEWORM saw the CVE and mapped it, but typed variant input/cache state blocks diff execution.", "stage the missing version/cache pair or keep the row deferred with typed blocker evidence"
	}
	if status == "needs-diff" {
		return "seen", "APPLEWORM saw and queued the CVE, but the queued diff/reach work had not found or closed it before publication.", "lease the row for diff/reach work and close miss review only after a source or coverage change lands"
	}
	return "seen", "APPLEWORM ingested and routed the CVE, but the lifecycle status is not terminal.", "inspect row status and either lease, block with typed evidence, or close the miss review"
}

func printAppleCVEMissAnalysis(report appleCVEMissAnalysisReport) {
	fmt.Printf("apple-cves miss-analysis rows=%d cves=%d matrix_seen=%d found=%d seen=%d unseen=%d blocked=%d miss_review_required=%d\n",
		report.Rows, report.CVEs, report.MatrixSeen, report.Found, report.Seen, report.Unseen, report.Blocked, report.MissReviewRequired)
	if report.Filter.AdvisoryURL != "" || report.Filter.ReleaseName != "" || report.Filter.Version != "" || report.Filter.Product != "" {
		fmt.Printf("filter: product=%s advisory=%s release=%s version=%s status=%s miss_review=%s\n",
			emptyAppleCVEValue(report.Filter.Product, "all"),
			emptyAppleCVEValue(report.Filter.AdvisoryURL, "all"),
			emptyAppleCVEValue(report.Filter.ReleaseName, "all"),
			emptyAppleCVEValue(report.Filter.Version, "all"),
			emptyAppleCVEValue(report.Filter.Status, "all"),
			emptyAppleCVEValue(report.Filter.MissReviewStatus, "all"))
	}
	printAppleCVECountMap("statuses", report.Statuses)
	printAppleCVECountMap("substatuses", report.StatusSubstatuses)
	printAppleCVECountMap("categories", report.Categories)
	if len(report.Details) == 0 {
		fmt.Println("(no matching apple CVE rows)")
		return
	}
	for _, row := range report.Details {
		fmt.Printf("%s cve=%s lead=%s component=%q release=%q status=%s/%s taxonomy=%s/%s miss_review=%s %s\n",
			strings.ToUpper(row.Visibility),
			row.CVEID,
			row.LeadKey,
			row.Component,
			row.ReleaseName,
			emptyAppleCVEValue(row.Status, "unknown"),
			emptyAppleCVEValue(row.StatusSubstatus, "none"),
			emptyAppleCVEValue(row.Category, "unknown"),
			emptyAppleCVEValue(row.VulnClass, "unknown"),
			emptyAppleCVEValue(row.MissReviewStatus, "required"),
			appleCVEQueuePriorityText(intelligence.AppleCVEMatrixRow{Priority: row.Priority, CVSSScore: row.CVSSScore}))
		fmt.Printf("  why-missed: %s\n", row.WhyMissed)
		fmt.Printf("  next: %s\n", row.NextAction)
		if len(row.TargetImages) > 0 {
			fmt.Printf("  targets: %s\n", strings.Join(row.TargetImages, ","))
		}
		if row.AdvisoryURL != "" {
			fmt.Printf("  advisory: %s\n", row.AdvisoryURL)
		}
	}
}

func printAppleCVECountMap(label string, counts map[string]int) {
	if len(counts) == 0 {
		return
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var parts []string
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, counts[key]))
	}
	fmt.Printf("%s: %s\n", label, strings.Join(parts, " "))
}

type appleCVEAuditResult struct {
	Rows                 int                  `json:"rows"`
	Issues               []appleCVEAuditIssue `json:"issues"`
	Unclassified         int                  `json:"unclassified"`
	MissingEvidenceRefs  int                  `json:"missing_evidence_refs"`
	EmptyLocations       int                  `json:"empty_locations"`
	BlockedNeedsDiff     int                  `json:"blocked_needs_diff"`
	UncertifiedDiffs     int                  `json:"uncertified_diffs"`
	StaleSubstatus       int                  `json:"stale_substatus"`
	MissReviewRequired   int                  `json:"miss_review_required"`
	MissReviewInProgress int                  `json:"miss_review_in_progress"`
	MissReviewInvalid    int                  `json:"miss_review_invalid"`
	// MissReviewObligationUnmet counts completed reviews whose lifecycle state
	// or prescribed durable obligation cannot support completion (the false-green
	// gate: obligation-missing, stale-provenance, source-change-unbound). It is
	// the field an actuator/exit gate keys on; MissReviewInvalid also folds in
	// generic unsupported-status errors, which are not false-green.
	MissReviewObligationUnmet int `json:"miss_review_obligation_unmet"`
	// MissReviewObligationBound counts rows that DO carry an exact prescribed
	// obligation. -strict only measures COMPLETED rows, so a dead producer read
	// green (0 of 4176 parked rows bound while the audit exited 0). Exposing the
	// bound count lets a health check see a dark producer instead of a false green.
	MissReviewObligationBound int `json:"miss_review_obligation_bound"`
	// MissReviewObligationUnresolved counts PARKED (non-complete) reviews that
	// require a prescribed obligation but for which none could be stored or
	// DERIVED. These park at in-progress/prescribed-fix-pending forever and are
	// invisible to the complete-only false-green gate, which is exactly the
	// silent-park that rotted the CVE-2026-86950 render lane. Default-OPEN: the
	// counter plus a typed issue keep them mechanically visible.
	MissReviewObligationUnresolved int `json:"miss_review_obligation_unresolved"`
	FixedDeferred                  int `json:"fixed_deferred,omitempty"`
	FixedMissing                   int `json:"fixed_missing,omitempty"`
	FixedSubstatus                 int `json:"fixed_substatus,omitempty"`
	FixedUncertified               int `json:"fixed_uncertified,omitempty"`
	FixedMissReview                int `json:"fixed_miss_review,omitempty"`
}

type appleCVEAuditIssue struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	LeadKey  string `json:"lead_key"`
	CVEID    string `json:"cve_id"`
	Status   string `json:"status"`
	Detail   string `json:"detail"`
}

type appleCVERepairCacheResult struct {
	LeadKey     string `json:"lead_key"`
	CVE         string `json:"cve"`
	Product     string `json:"product"`
	Version     string `json:"version"`
	Component   string `json:"component"`
	Status      string `json:"status"`
	Disposition string `json:"disposition"`
	Evidence    string `json:"evidence,omitempty"`
}

type appleCVERepairAllCachesResult struct {
	Scanned        int                         `json:"scanned"`
	Blocked        int                         `json:"blocked"`
	Deferred       int                         `json:"deferred"`
	CacheReady     int                         `json:"cache_ready"`
	Unchanged      int                         `json:"unchanged"`
	BlockedDetails []appleCVERepairCacheResult `json:"blocked_details,omitempty"`
}

type appleCVERepairRowBlocker struct {
	result appleCVERepairCacheResult
}

func (e *appleCVERepairRowBlocker) Error() string {
	return e.result.Evidence
}

func repairAllAppleCVENeedsDiffCaches(ctx context.Context, store *intelligence.AppleCVEStore) (appleCVERepairAllCachesResult, error) {
	rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", Limit: 10000, NewestFirst: true})
	if err != nil {
		return appleCVERepairAllCachesResult{}, err
	}
	deferred, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "deferred", Limit: 10000, NewestFirst: true})
	if err != nil {
		return appleCVERepairAllCachesResult{}, err
	}
	for _, row := range deferred {
		// All FOUR park shapes are re-scanned every sweep. Omitting one would
		// make it re-admittable only via an explicit -lead, i.e. it would rot in
		// exactly the path that runs -- which is what happened to the 758
		// evidence-ref parks. below-chain-floor is build-bounded: extending the
		// chain downward must re-admit its rows with no manual action.
		if appleCVEDeferredMissingCacheBlocker(row) || appleCVEDeferredNoSameLinePredecessor(row) ||
			appleCVEDeferredEvidenceRefMissing(row) || appleCVEDeferredBelowChainFloor(row) {
			rows = append(rows, row)
		}
	}
	result := appleCVERepairAllCachesResult{Scanned: len(rows)}
	for _, row := range rows {
		repaired, err := repairAppleCVENeedsDiffCacheRow(ctx, store, row)
		if err != nil {
			var blocker *appleCVERepairRowBlocker
			if errors.As(err, &blocker) {
				result.Blocked++
				result.BlockedDetails = append(result.BlockedDetails, blocker.result)
				continue
			}
			return result, fmt.Errorf("repair %s: %w", row.LeadKey, err)
		}
		switch repaired.Disposition {
		case "blocked-missing-cache":
			result.Blocked++
		case "cache-ready":
			result.CacheReady++
		case appleCVEDispositionNoSameLinePredecessor, appleCVEDispositionBelowChainFloor:
			result.Deferred++
		default:
			result.Unchanged++
		}
	}
	return result, nil
}

func repairAppleCVENeedsDiffCache(ctx context.Context, store *intelligence.AppleCVEStore, leadKey string) (appleCVERepairCacheResult, error) {
	leadKey = strings.TrimSpace(leadKey)
	if leadKey == "" {
		return appleCVERepairCacheResult{}, fmt.Errorf("repair-cache requires -lead")
	}
	row, err := appleCVEFindLeadRow(ctx, store, leadKey)
	if err != nil {
		return appleCVERepairCacheResult{}, err
	}
	return repairAppleCVENeedsDiffCacheRow(ctx, store, row)
}

// repairAppleCVENeedsDiffCacheRow applies cache disposition to a row already
// loaded by the caller. Bulk repair uses this path so it performs one matrix
// query instead of reloading the complete CVE matrix once per row.
func repairAppleCVENeedsDiffCacheRow(ctx context.Context, store *intelligence.AppleCVEStore, row intelligence.AppleCVEMatrixRow) (appleCVERepairCacheResult, error) {
	result := appleCVERepairCacheResult{
		LeadKey:   row.LeadKey,
		CVE:       row.CVEID,
		Product:   row.Product,
		Version:   row.Version,
		Component: row.Component,
		Status:    row.Status,
	}
	// Cache readiness cannot satisfy a CVE-specific attribution gap. Rewriting
	// this post-diff state to queued-diff merely re-runs the same already-ready
	// pair and loses the producer's typed stop condition. A later attribution
	// producer must explicitly mark a new state when its evidence changes.
	if strings.EqualFold(strings.TrimSpace(row.Status), "needs-diff") &&
		strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), intelligence.AppleCVESubstatusChangedLeafRequired) {
		result.Disposition = intelligence.AppleCVESubstatusChangedLeafRequired
		result.Evidence = row.DiffEvidence
		return result, nil
	}
	requeueDeferred := false
	// Captured BEFORE row.Status is rewritten below: the park predicate keys off
	// status=deferred, so reading it after the requeue would always say false.
	requeuedFromPredecessorPark := appleCVEDeferredNoSameLinePredecessor(row)
	// Same capture-before-rewrite reason: appleCVEDeferredMissingCacheBlocker keys
	// off status=deferred, so reading it after the requeue below always says false.
	//
	// The evidence-ref park takes PRECEDENCE. Since the input/cache park is now
	// recognised by the structured (deferred, blocked) pair, a legacy evidence-ref
	// park -- written before the typed substatus existed, so it also sits at
	// substatus=blocked and is identified by its own reason prefix -- would
	// otherwise match both shapes. That park names a more specific defect and has
	// its own repair; the mapping restore may only undo the one demotion it names.
	requeuedFromMissingCacheBlocker := appleCVEDeferredMissingCacheBlocker(row) &&
		!appleCVEDeferredEvidenceRefMissing(row)
	// Same capture-before-rewrite reason as the two parks above. A below-chain-floor
	// park is BUILD-BOUNDED: re-examine it every sweep so it returns the moment the
	// chain is extended down to cover its version.
	requeuedFromBelowChainFloorPark := appleCVEDeferredBelowChainFloor(row)
	if !strings.EqualFold(strings.TrimSpace(row.Status), "needs-diff") {
		// A no-same-line-predecessor park is BUILD-BOUNDED, never terminal:
		// re-examine it every sweep so it returns the moment the producer stages a
		// same-line predecessor. Without this the new disposition would be the
		// exact "deferred verdict rots" failure the rulebook forbids.
		if !appleCVEDeferredMissingCacheBlocker(row) && !requeuedFromPredecessorPark &&
			!appleCVEDeferredEvidenceRefMissing(row) && !requeuedFromBelowChainFloorPark {
			result.Disposition = "noop-status"
			return result, nil
		}
		row.Status = "needs-diff"
		requeueDeferred = true
	}
	legacyTargetsMigrated := false
	if len(nonEmptyStrings(row.TargetImages)) == 0 {
		if images, _, ok := appleCVEAutoMapTarget(row); ok {
			row.TargetImages = images
			legacyTargetsMigrated = true
		}
	}
	readinessRow := appleCVERepairCacheReadinessRow(row)
	cacheReady := appleCVEVariantDiffCacheReady(readinessRow)
	if requeueDeferred && !cacheReady {
		// A same-line predecessor now exists but its inputs are not staged yet:
		// that is the ordinary stageable blocker, not an absent-predecessor one.
		// Hand the row back to needs-diff/missing-version-cache for the producer.
		// The chain was extended down to cover this version but its inputs are not
		// staged yet: that is ordinary producer lag, not a floor problem. Hand the
		// row back to needs-diff/missing-version-cache so the producer services it,
		// instead of leaving it parked under a floor that no longer applies.
		if requeuedFromBelowChainFloorPark && !appleCVEVariantBelowChainFloor(row) {
			if err := store.MarkLeadTargetsWithContext(ctx, row.LeadKey, "needs-diff", "missing-version-cache", appleCVEVariantMissingCacheEvidence(row), row.DiffEvidence, row.TargetImages); err != nil {
				return result, err
			}
			result.Status = "needs-diff"
			result.Disposition = "blocked-missing-cache"
			result.Evidence = appleCVEVariantMissingCacheEvidence(row)
			return result, nil
		}
		if requeuedFromPredecessorPark && !appleCVEVariantNoSameLinePredecessor(row) {
			if err := store.MarkLeadTargetsWithContext(ctx, row.LeadKey, "needs-diff", "missing-version-cache", appleCVEVariantMissingCacheEvidence(row), row.DiffEvidence, row.TargetImages); err != nil {
				return result, err
			}
			result.Status = "needs-diff"
			result.Disposition = "blocked-missing-cache"
			result.Evidence = appleCVEVariantMissingCacheEvidence(row)
			return result, nil
		}
		// A legacy missing-cache blocker demoted a MAPPED row to deferred AND
		// overwrote diff_evidence with its own prose, keeping the real mapping
		// artifact only as the prose's prior_evidence= tail. The cache still being
		// unready is not a reason to keep that demotion: missing-version-cache is
		// the park this exact condition already has, and it lives UNDER needs-diff
		// where the needs-diff timeout enforcer and the diff queue can still see
		// the row. Falling through to noop-status instead made the demotion
		// terminal -- the "deferred verdict rots" failure the rulebook forbids --
		// and stranded the mapping work behind prose no consumer reads.
		//
		// Fails closed: restores only when the prior_evidence= pointer still names
		// a readable non-empty file AND the row still carries a concrete mapped
		// target. A blocker whose pointer is "none", truncated, or dangling is not
		// recoverable evidence, so that row keeps its current state.
		if requeuedFromMissingCacheBlocker && appleCVEVariantHasMappedTarget(row) {
			if restored := appleCVERestoredMappingEvidence(row); restored != "" {
				row.DiffEvidence = restored
				reason := appleCVEVariantMissingCacheEvidence(row)
				if err := store.MarkLeadTargetsWithContext(ctx, row.LeadKey, "needs-diff", "missing-version-cache", reason, restored, row.TargetImages); err != nil {
					return result, err
				}
				result.Status = "needs-diff"
				result.Disposition = appleCVEDispositionRestoredMappingEvidence
				result.Evidence = restored
				return result, nil
			}
		}
		result.Disposition = "noop-status"
		return result, nil
	}
	if cacheReady {
		evidence := row.DiffEvidence
		if requeueDeferred || appleCVERowBlocksDiff(row) {
			evidence = appleCVERequeuedCacheReadyEvidence(row)
		}
		if err := store.MarkLeadTargetsWithContext(ctx, row.LeadKey, "needs-diff", "queued-diff", "exact staged variant inputs are cache-ready", evidence, row.TargetImages); err != nil {
			return result, err
		}
		result.Status = "needs-diff"
		result.Disposition = "cache-ready"
		result.Evidence = evidence
		return result, nil
	}
	// The fix landed in the first release of its train, so no same-line N-1 exists
	// to diff against and no amount of staging changes that. Park it OUT of
	// needs-diff (the only status the yield queue admits) instead of re-serving it
	// and burning one lease per pass forever. Applies to high- and low-value rows
	// alike: an absent predecessor is absent regardless of priority.
	if appleCVEVariantNoSameLinePredecessor(row) {
		reason := appleCVEVariantNoSameLinePredecessorReason(row)
		// Park in status_reason ONLY. diff_evidence keeps the row's mapping
		// artifact: overwriting it with blocker prose both destroys the mapping and
		// makes the legacy phrase inference re-downgrade the row on re-admission.
		if err := store.MarkLeadTargetsWithContext(ctx, row.LeadKey, "deferred", appleCVESubstatusNoSameLinePredecessor, reason, row.DiffEvidence, row.TargetImages); err != nil {
			return result, err
		}
		result.Status = "deferred"
		result.Disposition = appleCVEDispositionNoSameLinePredecessor
		result.Evidence = reason
		return result, nil
	}
	// The row's version is older than every release the variant-target chain
	// covers, so the producer has no installer URL for it and no run can stage the
	// pair. Park it OUT of needs-diff -- the only status the variant-diff yield
	// queue admits -- instead of re-serving it and burning one lease per pass
	// forever. Checked AFTER the predecessor park because that park names the more
	// specific defect (an N-1 that cannot exist at all, not merely one Apple no
	// longer ships). Applies to high- and low-value rows alike: an unobtainable
	// installer is unobtainable regardless of priority.
	if appleCVEVariantBelowChainFloor(row) {
		reason := appleCVEVariantBelowChainFloorReason(row)
		// Park in status_reason ONLY, same as the predecessor park: diff_evidence
		// keeps the row's mapping artifact so re-admission does not have to redo it.
		if err := store.MarkLeadTargetsWithContext(ctx, row.LeadKey, "deferred", appleCVESubstatusBelowChainFloor, reason, row.DiffEvidence, row.TargetImages); err != nil {
			return result, err
		}
		result.Status = "deferred"
		result.Disposition = appleCVEDispositionBelowChainFloor
		result.Evidence = reason
		return result, nil
	}
	if !appleCVEVariantHighValue(row) {
		if legacyTargetsMigrated || strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), "queued-diff") {
			if err := store.MarkLeadTargetsWithContext(ctx, row.LeadKey, row.Status, "missing-version-cache", appleCVEVariantMissingCacheEvidence(row), row.DiffEvidence, row.TargetImages); err != nil {
				return result, err
			}
		}
		result.Disposition = "noop-low-value"
		return result, nil
	}
	evidence := ""
	switch {
	case !appleCVEVariantHasMappedTarget(row):
		evidence = appleCVEVariantMissingTargetEvidence(row)
	case appleCVERowBlocksDiff(row):
		evidence = appleCVEVariantExistingBlockerEvidence(row)
	default:
		evidence = appleCVEVariantMissingCacheEvidence(row)
	}
	if !appleCVEVariantHasMappedTarget(row) {
		result.Disposition = "blocked-missing-target"
		result.Evidence = fmt.Sprintf("needs-diff lead %s has no concrete mapped target", row.LeadKey)
		return result, &appleCVERepairRowBlocker{result: result}
	}
	if err := store.MarkLeadTargetsWithContext(ctx, row.LeadKey, row.Status, "missing-version-cache", evidence, row.DiffEvidence, row.TargetImages); err != nil {
		return result, err
	}
	result.Status = "needs-diff"
	result.Disposition = "blocked-missing-cache"
	result.Evidence = evidence
	return result, nil
}

const (
	// appleCVESubstatusNoSameLinePredecessor is the TYPED park state for a row
	// whose fix version is the first release of its train. Structured field, not
	// prose: every gate keys off this enum per CLAUDE.md "Structured signals, not
	// substring matching". Prior cycles reached the same verdict by hand in free
	// text on 133 rows; this replaces that with one derivable rule.
	appleCVESubstatusNoSameLinePredecessor = intelligence.AppleCVESubstatusNoSameLinePredecessor

	// appleCVESubstatusEvidenceRefMissing is the TYPED park state the evidence
	// audit writes. Before it existed the park was prose-only and repair-cache
	// (which re-admits deferred rows by matching prose) could never see it, so
	// 758 macOS rows -- 217 at priority >= 90, 43 at CVSS >= 9.0 -- were removed
	// from the variant-diff queue permanently while same-advisory siblings whose
	// park happened to carry the legacy phrase were re-admitted normally.
	appleCVESubstatusEvidenceRefMissing = intelligence.AppleCVESubstatusEvidenceRefMissing
	// appleCVEDispositionNoSameLinePredecessor is the repair-cache disposition that
	// finally makes the previously-dead `deferred=` counter a real oracle.
	appleCVEDispositionNoSameLinePredecessor = "deferred-chain-unresolved"

	// appleCVESubstatusBelowChainFloor is the TYPED park state for a macOS row
	// whose version is older than the oldest release the variant-target chain
	// covers, so the producer has no URL to stage and the row can never leave
	// needs-diff. Structured enum, never prose: same rule as the two parks above.
	appleCVESubstatusBelowChainFloor = intelligence.AppleCVESubstatusBelowChainFloor
	// appleCVEDispositionBelowChainFloor reports the park in the repair-cache
	// disposition so `deferred=` counts both park shapes.
	appleCVEDispositionBelowChainFloor = "deferred-below-chain-floor"
)

// appleCVEDeferredBelowChainFloor recognises a row a prior pass parked below the
// chain floor, keyed off the typed substatus enum rather than its prose reason.
func appleCVEDeferredBelowChainFloor(row intelligence.AppleCVEMatrixRow) bool {
	return strings.EqualFold(strings.TrimSpace(row.Status), "deferred") &&
		strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), appleCVESubstatusBelowChainFloor)
}

// appleCVEVariantBelowChainFloorReason states the park's own unlock condition
// instead of a bare "blocked": which version is below the floor, what the chain
// currently spans, and the exact producer action that re-admits the row.
func appleCVEVariantBelowChainFloorReason(row intelligence.AppleCVEMatrixRow) string {
	return fmt.Sprintf("blocker=below-chain-floor: version=%s is older than the oldest release in the variant-target chain, so `softwareupdate --list-full-installers` advertises no installer for it and no old/new pair can be staged; variant chain covers %s; unlock=add this version (or an older one) to data/intel/macos_variant_targets.json and repair-cache re-admits this row automatically",
		emptyAppleCVEValue(row.Version, "unknown"), appleCVEVariantChainCoverage())
}

// appleCVEDeferredNoSameLinePredecessor recognises a row a prior pass parked,
// keyed off the typed substatus enum rather than its prose reason.
func appleCVEDeferredNoSameLinePredecessor(row intelligence.AppleCVEMatrixRow) bool {
	return strings.EqualFold(strings.TrimSpace(row.Status), "deferred") &&
		strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), appleCVESubstatusNoSameLinePredecessor)
}

// appleCVEVariantNoSameLinePredecessorReason states the park's own unlock
// condition instead of a bare "blocked": which version has no same-line N-1,
// what the obtainable chain window currently is, and the exact producer action
// that re-admits the row.
func appleCVEVariantNoSameLinePredecessorReason(row intelligence.AppleCVEMatrixRow) string {
	return fmt.Sprintf("blocker=no-same-line-predecessor: version=%s is the first release of its train, so its same-line N-1 is an unpublished pre-release seed and no old/new pair can be staged; variant chain covers %s; unlock=stage a same-line predecessor build for this version into data/intel/macos_variant_targets.json and repair-cache re-admits this row automatically",
		emptyAppleCVEValue(row.Version, "unknown"), appleCVEVariantChainCoverage())
}

// appleCVEDeferredEvidenceRefMissing recognises an evidence-audit park off the
// TYPED substatus enum. The legacy disjunct below matches rows already on disk
// that were parked before the enum existed; those self-drain, because every row
// this admits is re-marked with a typed substatus by
// repairAppleCVENeedsDiffCacheRow. Do not extend the legacy branch: new
// producers must set StatusSubstatus.
func appleCVEDeferredEvidenceRefMissing(row intelligence.AppleCVEMatrixRow) bool {
	if !strings.EqualFold(strings.TrimSpace(row.Status), "deferred") {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), appleCVESubstatusEvidenceRefMissing) {
		return true
	}
	return appleCVELegacyEvidenceRefParkText(row.StatusReason) ||
		appleCVELegacyEvidenceRefParkText(row.DiffEvidence)
}

// appleCVELegacyEvidenceRefParkText matches the prose the evidence audit wrote
// before the typed substatus existed.
// legacy: pre-typed-substatus rows on disk only; do not extend.
func appleCVELegacyEvidenceRefParkText(text string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(text)), appleCVEEvidenceRefParkReasonPrefix)
}

// appleCVEEvidenceRefParkReasonPrefix is the single place the park's reason text
// is authored, so the producer and the legacy backfill predicate cannot drift.
const appleCVEEvidenceRefParkReasonPrefix = "missing evidence reference replaced by apple-cves audit"

// appleCVEDeferredMissingCacheBlocker recognises an input/cache park off the
// STRUCTURED (status, substatus) pair alone. `deferred`/`blocked` is the
// canonical "deferred pending input/cache" state appleCVEStatusContextForMark
// writes, and the mark validator admits only `blocked` or
// `historical-victim-required` under `deferred`; the two typed park enums carry
// their own substatus. So the pair IS the signal, and a park is by construction
// build-bounded: it names an absent input, never a terminal verdict.
//
// This predicate used to additionally require one of two legacy PROSE phrases in
// StatusReason/DiffEvidence. That violated CLAUDE.md "Structured signals, not
// substring matching" and made the park terminal for every producer that worded
// its own blocker: a row parked as `producer-absent: ...`, `requeued by
// miss-review: ...`, or with a bare evidence path was never re-scanned by
// repair-cache, so it could never return even once its inputs were staged --
// the exact "deferred verdict rots" failure the rulebook forbids. Measured on
// the live 3539-row matrix at the time of the fix: 2182 rows sat at
// deferred/blocked, the prose gate re-admitted 1649, and 533 were stranded
// permanently -- 465 of them carrying a concrete mapped target, including
// priority-145 / CVSS-9.8 Kernel and IOKit rows. 64 unfixed hunter source
// requests describe instances of this one class.
//
// Re-admission is not a verdict: repairAppleCVENeedsDiffCacheRow re-derives the
// disposition from staged inputs every sweep, and a row whose inputs are still
// absent falls back to a park rather than being promoted.
func appleCVEDeferredMissingCacheBlocker(row intelligence.AppleCVEMatrixRow) bool {
	return strings.EqualFold(strings.TrimSpace(row.Status), "deferred") &&
		strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), "blocked")
}

func appleCVERepairCacheReadinessRow(row intelligence.AppleCVEMatrixRow) intelligence.AppleCVEMatrixRow {
	if !appleCVERowBlocksDiff(row) {
		return row
	}
	probe := row
	probe.DiffEvidence = strings.Join(nonEmptyStrings(row.TargetImages), "\n")
	if strings.TrimSpace(probe.DiffEvidence) == "" {
		probe.DiffEvidence = strings.Join(appleCVEComponentImagesOnly(row), "\n")
	}
	return probe
}

func appleCVERequeuedCacheReadyEvidence(row intelligence.AppleCVEMatrixRow) string {
	prior := strings.TrimSpace(row.DiffEvidence)
	if prior == "" {
		prior = strings.TrimSpace(row.StatusReason)
	}
	sum := sha256.Sum256([]byte(prior))
	targets := strings.Join(nonEmptyStrings(row.TargetImages), ",")
	if targets == "" {
		targets = "NONE"
	}
	return fmt.Sprintf("auto-requeued stale cache-readiness row: exact staged variant inputs are cache-ready; version=%s target_images=%s prior_evidence_sha256=%x",
		emptyAppleCVEValue(row.Version, "unknown"), targets, sum)
}

func appleCVEFindLeadRow(ctx context.Context, store *intelligence.AppleCVEStore, leadKey string) (intelligence.AppleCVEMatrixRow, error) {
	rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "all", Status: "all", Limit: 10000, NewestFirst: true})
	if err != nil {
		return intelligence.AppleCVEMatrixRow{}, err
	}
	for _, row := range rows {
		if strings.EqualFold(strings.TrimSpace(row.LeadKey), strings.TrimSpace(leadKey)) {
			return row, nil
		}
	}
	return intelligence.AppleCVEMatrixRow{}, fmt.Errorf("no apple CVE matrix row matched lead %q", leadKey)
}

func queryAppleCVELeadRows(ctx context.Context, store *intelligence.AppleCVEStore, product, status string, limit int, leadKey string) ([]intelligence.AppleCVEMatrixRow, error) {
	return queryAppleCVELeadRowsWithBlocked(ctx, store, product, status, limit, leadKey, false)
}

func queryAppleCVELeadRowsWithBlocked(ctx context.Context, store *intelligence.AppleCVEStore, product, status string, limit int, leadKey string, includeBlocked bool) ([]intelligence.AppleCVEMatrixRow, error) {
	rows, _, err := queryAppleCVELeadRowsWithVisibility(ctx, store, product, status, limit, leadKey, includeBlocked)
	return rows, err
}

// queryAppleCVELeadRowsWithVisibility returns the actionable rows plus the count
// of rows that matched the requested status but were hidden by the actionability
// filter. A silent empty listing is indistinguishable from an unpersisted mark,
// which is what made repeated "apple-cves mark/query persistence defect"
// escalations (CVE-2025-24156 Xsan, CVE-2026-28827 NetFS, CVE-2024-23283 Notes,
// and siblings) file overseer source requests against a store that had in fact
// persisted every mark correctly. Callers must surface the suppressed count so a
// parked row is never mistaken for a missing row.
func queryAppleCVELeadRowsWithVisibility(ctx context.Context, store *intelligence.AppleCVEStore, product, status string, limit int, leadKey string, includeBlocked bool) ([]intelligence.AppleCVEMatrixRow, int, error) {
	if strings.TrimSpace(leadKey) != "" {
		row, err := appleCVEFindLeadRow(ctx, store, leadKey)
		if err != nil {
			return nil, 0, err
		}
		return []intelligence.AppleCVEMatrixRow{row}, 0, nil
	}
	fetchLimit := limit
	if fetchLimit > 0 {
		if includeBlocked {
			fetchLimit *= 4
		} else {
			fetchLimit = maxInt(fetchLimit*64, 1024)
		}
	}
	rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: product, Status: status, Limit: fetchLimit, NewestFirst: true})
	if err != nil {
		return nil, 0, err
	}
	suppressed := 0
	if !includeBlocked {
		actionable := filterActionableAppleCVELeadRows(rows, status)
		suppressed = len(rows) - len(actionable)
		rows = actionable
	}
	return dedupeAppleCVELeadRows(rows, limit), suppressed, nil
}

// appleCVELeadParkedNotice renders the typed visibility footer for a lead query.
// It returns "" when nothing was suppressed.
func appleCVELeadParkedNotice(status string, shown, suppressed int) string {
	if suppressed <= 0 {
		return ""
	}
	status = strings.TrimSpace(status)
	if status == "" {
		status = "needs-diff"
	}
	return fmt.Sprintf("parked=%d shown=%d status=%q — %d row(s) persisted at this status are hidden by the actionability filter, not missing from the store. Re-run with -include-blocked (or 'apple-cves leads -lead <exact-key>') to inspect them. A parked row is NOT an unpersisted mark; do not file a mark/query persistence defect for it.",
		suppressed, shown, status, suppressed)
}

// appleCVELeadReparkNotice renders the typed footer for an EXACT -lead query whose
// persisted row no longer holds the status the caller asked for.
//
// appleCVELeadParkedNotice only covers rows that still hold the requested status
// and are hidden by the actionability filter. It cannot fire for the OTHER, larger
// failure shape: the mark persisted at status X, a later typed policy re-parked the
// row to status Y (below-chain-floor, no-same-line-predecessor, blocked, closed),
// and the hunter's status-scoped listing at X now returns nothing. Twenty-plus
// overseer source requests were filed against a store that had persisted every one
// of those marks correctly. The row is reachable the whole time via an exact -lead
// query; nothing told the caller that, so "empty listing" read as "lost row".
//
// The notice keys off the structured status/status_substatus/status_reason columns,
// never off evidence prose. An UNEXPLAINED status change (both typed columns empty)
// is real drift and is reported as reportable, matching the overseer inbox oracle,
// which likewise refuses to treat an unexplained status as a resolution.
func appleCVELeadReparkNotice(leadKey, requestedStatus string, rows []intelligence.AppleCVEMatrixRow) string {
	if strings.TrimSpace(leadKey) == "" || len(rows) != 1 {
		return ""
	}
	requested := strings.ToLower(strings.TrimSpace(requestedStatus))
	if requested == "" || requested == "all" {
		return ""
	}
	row := rows[0]
	observed := strings.ToLower(strings.TrimSpace(row.Status))
	if observed == "" || observed == requested {
		return ""
	}
	substatus := strings.TrimSpace(row.StatusSubstatus)
	reason := strings.TrimSpace(row.StatusReason)
	verdict := "the mark PERSISTED and a later typed policy moved this row to a different status. A status-scoped listing cannot show it; that is a typed re-park, NOT an unpersisted mark. Do not file a mark/query persistence defect for it."
	if substatus == "" && reason == "" {
		verdict = "the mark PERSISTED but the status changed with NO typed status_substatus/status_reason. That is unexplained drift and IS reportable as a source-request defect."
	}
	return fmt.Sprintf("re-parked lead=%s requested-status=%q observed-status=%q status-substatus=%s status-reason=%s — %s",
		row.LeadKey, requested, observed,
		emptyAppleCVEValue(substatus, "unstated"), emptyAppleCVEValue(reason, "unstated"), verdict)
}

// appleCVELeadRecheckCommand renders the status-INDEPENDENT re-check command for a
// lead key. A mark verified with a status-scoped listing goes silent the moment a
// typed policy re-parks the row, which is what manufactured the persistence-defect
// request cluster. An exact -lead query short-circuits the status filter and the
// actionability filter, so it stays a valid oracle for the life of the row.
func appleCVELeadRecheckCommand(leadKey string) string {
	return fmt.Sprintf("./bin/appleworm-mem apple-cves leads -lead %q -include-blocked", strings.TrimSpace(leadKey))
}

// appleCVELeadQueryability reports whether a persisted row is visible to a plain
// status query or only via -include-blocked. It keys off the same structured
// actionability predicate the query filter uses, never off evidence prose.
func appleCVELeadQueryability(row intelligence.AppleCVEMatrixRow) string {
	feedback := yieldNextOptions{}.withLedgers().auditSpotcheckFeedback()
	if appleCVELeadRowActionable(row, row.Status, feedback) {
		return "actionable"
	}
	return "parked(requires -include-blocked)"
}

func filterActionableAppleCVELeadRows(rows []intelligence.AppleCVEMatrixRow, requestedStatus string) []intelligence.AppleCVEMatrixRow {
	feedback := yieldNextOptions{}.withLedgers().auditSpotcheckFeedback()
	out := make([]intelligence.AppleCVEMatrixRow, 0, len(rows))
	for _, row := range rows {
		if appleCVELeadRowActionable(row, requestedStatus, feedback) {
			out = append(out, row)
		}
	}
	return out
}

func appleCVELeadRowActionable(row intelligence.AppleCVEMatrixRow, requestedStatus string, feedback []learning.FeedbackRecord) bool {
	status := strings.ToLower(strings.TrimSpace(row.Status))
	if status == "" {
		status = strings.ToLower(strings.TrimSpace(requestedStatus))
	}
	switch status {
	case "needs-diff":
		return appleCVEVariantDiffCacheReady(row) &&
			appleCVERepeatedMethodAdmissible(yieldNextItem{Kind: "variant-diff", LeadKey: row.LeadKey}, feedback) &&
			!appleCVELeadAwaitingResourceDeltaForStage(row.LeadKey, "variant-diff", feedback)
	case "diffed":
		return appleCVEVariantTriageReady(row) &&
			appleCVERepeatedMethodAdmissible(yieldNextItem{Kind: "variant-triage", LeadKey: row.LeadKey}, feedback) &&
			!appleCVELeadAwaitingResourceDeltaForStage(row.LeadKey, "variant-triage", feedback)
	case "unmapped":
		return appleCVEHostActionableForStage(row, "variant-map") &&
			appleCVERepeatedMethodAdmissible(yieldNextItem{Kind: "variant-map", LeadKey: row.LeadKey}, feedback) &&
			!appleCVELeadAwaitingResourceDeltaForStage(row.LeadKey, "variant-map", feedback)
	default:
		return true
	}
}

// appleCVEDispositionRestoredMappingEvidence names the repair that puts a
// legacy-demoted mapped row back on the needs-diff stage and restores the
// mapping artifact its blocker prose had overwritten.
const appleCVEDispositionRestoredMappingEvidence = "restored-mapping-evidence"

// appleCVEPriorEvidencePath reads the mapping artifact path out of the
// prior_evidence= tail every generated blocker string carries. The tail is the
// LAST such marker so a blocker written over an earlier blocker still resolves
// to the innermost real artifact rather than to nested prose.
//
// It stops at the first whitespace: the generators always emit the path last and
// unquoted, so a value containing a space is not a path this can safely recover
// and truncating it yields a dangling path the caller rejects. Truncating to
// nothing is the safe direction -- a missed restore costs one re-read, a wrong
// restore writes a false evidence pointer into the CVE ledger.
func appleCVEPriorEvidencePath(text string) string {
	const marker = "prior_evidence="
	idx := strings.LastIndex(text, marker)
	if idx < 0 {
		return ""
	}
	value := strings.TrimSpace(text[idx+len(marker):])
	if cut := strings.IndexAny(value, " \t\r\n"); cut >= 0 {
		value = value[:cut]
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "none", "unknown":
		return ""
	}
	return value
}

// appleCVERestoredMappingEvidence returns the mapping artifact a generated
// blocker overwrote, and only when that artifact is still a readable non-empty
// regular file. An empty return means "nothing recoverable": the caller must
// keep the row as it is rather than persist an evidence path that does not
// resolve, which would trade a rotted verdict for a lying one.
func appleCVERestoredMappingEvidence(row intelligence.AppleCVEMatrixRow) string {
	for _, text := range []string{row.DiffEvidence, row.StatusReason} {
		if path := appleCVEReadableEvidenceFile(appleCVEPriorEvidencePath(text)); path != "" {
			return path
		}
	}
	// Not every park overwrote the mapping. A producer that parked the row with
	// its own reason often left DiffEvidence pointing straight at the mapping
	// artifact, so there is no prior_evidence= tail to unwrap and nothing to
	// recover -- the artifact is already in place. Without this branch such a row
	// resolves to "nothing recoverable" and falls through to noop-status, i.e. it
	// is re-scanned every sweep and re-stranded every sweep, which is why the
	// structured re-admission above would otherwise be a no-op for the 465
	// stranded rows that still carry their concrete mapping.
	//
	// Still fails closed: the path must resolve to a readable non-empty regular
	// file. Blocker prose, "none", and dangling pointers all return "" and the
	// caller keeps the row as it is rather than persisting a lying evidence path.
	return appleCVEReadableEvidenceFile(row.DiffEvidence)
}

// appleCVEReadableEvidenceFile returns path when it names a readable non-empty
// regular file, else "". Single place the "recoverable evidence" test lives so
// the prior_evidence= route and the already-in-place route cannot drift.
func appleCVEReadableEvidenceFile(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return ""
	}
	return path
}

func appleCVEVariantMissingCacheEvidence(row intelligence.AppleCVEMatrixRow) string {
	return fmt.Sprintf("blocker=missing input/cache: mapped needs-diff row target=%s version=%s release=%s lacks exact old/new staged dyld/kernelcache pair; stage vulnerable/fixed predecessor inputs for this release, then mark needs-diff with old/new work/variant-diff or work/variant-kernel paths; prior_evidence=%s",
		emptyAppleCVEValue(appleCVELeadLocation(row), "unknown-target"),
		emptyAppleCVEValue(row.Version, "unknown-version"),
		emptyAppleCVEValue(row.ReleaseName, "unknown-release"),
		emptyAppleCVEValue(row.DiffEvidence, "none"),
	)
}

func appleCVEVariantMissingTargetEvidence(row intelligence.AppleCVEMatrixRow) string {
	return fmt.Sprintf("blocker=missing target image/location: high-value needs-diff row version=%s component=%s has no concrete binary/framework/kext/kernelcache target; map target before variant diff; prior_evidence=%s",
		emptyAppleCVEValue(row.Version, "unknown-version"),
		emptyAppleCVEValue(row.Component, "unknown-component"),
		emptyAppleCVEValue(row.DiffEvidence, "none"),
	)
}

func appleCVEVariantExistingBlockerEvidence(row intelligence.AppleCVEMatrixRow) string {
	return fmt.Sprintf("blocker=existing input/cache blocker preserved by repair-cache; prior_evidence=%s", emptyAppleCVEValue(row.DiffEvidence, "none"))
}

func emptyAppleCVEValue(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func auditAppleCVERows(rows []intelligence.AppleCVEMatrixRow) appleCVEAuditResult {
	audit := appleCVEAuditResult{Rows: len(rows)}
	for _, row := range rows {
		status := strings.ToLower(strings.TrimSpace(row.Status))
		missReviewStatus := strings.ToLower(strings.TrimSpace(row.MissReviewStatus))
		if missReviewStatus == "" {
			missReviewStatus = "required"
		}
		switch missReviewStatus {
		case "required":
			audit.MissReviewRequired++
		case "in-progress":
			audit.MissReviewInProgress++
			if row.PrescribedDurableFix != nil &&
				strings.TrimSpace(row.PrescribedDurableFix.LedgerPath) != "" &&
				strings.TrimSpace(row.PrescribedDurableFix.MatchKey) != "" {
				audit.MissReviewObligationBound++
			}
			if intelligence.AppleCVEMissReviewObligationUnresolved(row, appleCVERepoRoot()) {
				audit.MissReviewObligationUnresolved++
				audit.Issues = append(audit.Issues, appleCVEAuditIssue{
					Kind:     intelligence.AppleCVEAppleObligationUnresolved,
					Severity: "warn",
					LeadKey:  row.LeadKey,
					CVEID:    row.CVEID,
					Status:   row.Status,
					Detail:   "parked miss review requires a prescribed durable obligation but none is stored and none can be derived from the row's structured component/lane onto an exact reachable_parsers.tsv coverage_key",
				})
			}
		case "complete", "not-applicable":
			if err := intelligence.ValidateAppleCVEMissReview(missReviewStatus, row.MissReviewRootCause, row.MissReviewAPPLEWORMChange, row.MissReviewEvidence); err != nil {
				audit.MissReviewInvalid++
				audit.Issues = append(audit.Issues, appleCVEAuditIssue{
					Kind:     "miss-review-invalid",
					Severity: "error",
					LeadKey:  row.LeadKey,
					CVEID:    row.CVEID,
					Status:   row.Status,
					Detail:   err.Error(),
				})
			}
			if kind, detail := intelligence.AppleCVEMissReviewObligationIssue(row, appleCVERepoRoot()); kind != "" {
				audit.MissReviewInvalid++
				audit.MissReviewObligationUnmet++
				audit.Issues = append(audit.Issues, appleCVEAuditIssue{
					Kind:     kind,
					Severity: "error",
					LeadKey:  row.LeadKey,
					CVEID:    row.CVEID,
					Status:   row.Status,
					Detail:   detail,
				})
			}
		default:
			audit.MissReviewInvalid++
			audit.Issues = append(audit.Issues, appleCVEAuditIssue{
				Kind:     "miss-review-invalid",
				Severity: "error",
				LeadKey:  row.LeadKey,
				CVEID:    row.CVEID,
				Status:   row.Status,
				Detail:   "unsupported miss_review_status=" + missReviewStatus,
			})
		}
		if appleCVERowUnclassified(row) {
			audit.Unclassified++
			audit.Issues = append(audit.Issues, appleCVEAuditIssue{
				Kind:     "unclassified-taxonomy",
				Severity: "warn",
				LeadKey:  row.LeadKey,
				CVEID:    row.CVEID,
				Status:   row.Status,
				Detail:   fmt.Sprintf("category=%q vuln_class=%q component=%q; overseer LLM must update structured Apple CVE taxonomy/target mapping before this row is trusted", row.Category, row.VulnClass, row.Component),
			})
		}
		if intelligence.AppleCVEStaleTaxonomySubstatus(row) {
			audit.StaleSubstatus++
			audit.Issues = append(audit.Issues, appleCVEAuditIssue{
				Kind:     "stale-taxonomy-substatus",
				Severity: "warn",
				LeadKey:  row.LeadKey,
				CVEID:    row.CVEID,
				Status:   row.Status,
				Detail:   fmt.Sprintf("category=%q vuln_class=%q are resolved but status_substatus is still unclassified-taxonomy; run apple-cves audit -fix-substatus to recompute the derived status context", row.Category, row.VulnClass),
			})
		}
		if (status == "needs-diff" || status == "diffed") && appleCVECompressedEvidencePlaceholder(row.DiffEvidence) {
			audit.EmptyLocations++
			audit.Issues = append(audit.Issues, appleCVEAuditIssue{
				Kind:     "compressed-evidence",
				Severity: "error",
				LeadKey:  row.LeadKey,
				CVEID:    row.CVEID,
				Status:   row.Status,
				Detail:   "apple CVE evidence is a compressed placeholder; use a durable evidence file path or explicit target/blocker text",
			})
			continue
		}
		if (status == "needs-diff" || status == "diffed") && appleCVEHollowAnalysisEvidence(row.DiffEvidence) {
			audit.EmptyLocations++
			audit.Issues = append(audit.Issues, appleCVEAuditIssue{
				Kind:     "hollow-evidence",
				Severity: "error",
				LeadKey:  row.LeadKey,
				CVEID:    row.CVEID,
				Status:   row.Status,
				Detail:   "evidence contains only provenance/no-trigger markers; write concrete target image/function/diff/blocker details",
			})
			continue
		}
		if status == "needs-diff" && appleCVERowBlocksDiff(row) {
			audit.BlockedNeedsDiff++
			audit.Issues = append(audit.Issues, appleCVEAuditIssue{
				Kind:     "blocked-needs-diff",
				Severity: "error",
				LeadKey:  row.LeadKey,
				CVEID:    row.CVEID,
				Status:   row.Status,
				Detail:   "needs-diff evidence contains an input/cache blocker",
			})
		}
		if (status == "needs-diff" || status == "diffed") && appleCVELeadLocation(row) == "" {
			audit.EmptyLocations++
			audit.Issues = append(audit.Issues, appleCVEAuditIssue{
				Kind:     "empty-location",
				Severity: "error",
				LeadKey:  row.LeadKey,
				CVEID:    row.CVEID,
				Status:   row.Status,
				Detail:   "no target_images entry and no parseable target/cache path in diff_evidence",
			})
		}
		// Read-time re-validation of the SAME predicate the mark path enforces. A
		// certification is a claim about an artifact, and the artifact can be regenerated,
		// deleted, or produced by a differ revision that could not see the patch class.
		// Without this, every guard added at write time is retroactively blind to the rows
		// already carrying `status=diffed`.
		if status == "diffed" {
			kind, detail := appleCVEDiffCertificationBlocker(row.DiffEvidence, row.TargetImages)
			if kind == "" {
				if widened, narrowed := appleCVENarrowedDiffScope(row); narrowed {
					kind = appleCVEDiffCertificationKindScopeNarrowed
					detail = fmt.Sprintf(
						"certified against %d image(s) while the component mapper now derives %d; the missing image(s) %s structurally cannot appear in that diff, so the empty/partial lead set is a scope artifact, not a clean negative",
						len(row.TargetImages), len(widened), strings.Join(appleCVEMissingScopeImages(row.TargetImages, widened), ", "))
				}
			}
			if kind == "" {
				// Read-time twin of the mark-path pair guard: a diffed row whose kernel
				// pair is post-fix was certified against an artifact that cannot hold the patch.
				if pairDetail := appleCVEKernelDiffPairNotBracketing(row.DiffEvidence, row.Version); pairDetail != "" {
					kind = "diff-pair-version-mismatch"
					detail = pairDetail
				}
			}
			if kind != "" {
				audit.UncertifiedDiffs++
				audit.Issues = append(audit.Issues, appleCVEAuditIssue{
					Kind:     "uncertified-diff",
					Severity: "error",
					LeadKey:  row.LeadKey,
					CVEID:    row.CVEID,
					Status:   row.Status,
					Detail:   kind + ": " + detail + "; run apple-cves audit -fix-uncertified to return the row to needs-diff",
				})
			}
		}
		if appleCVEDeferredEvidenceRefMissing(row) {
			continue
		}
		for _, ref := range appleCVEEvidenceFileRefs(row.DiffEvidence, row.LeadKey) {
			if appleCVEVariantInputDependencyPath(status, ref) {
				continue
			}
			if appleCVEFileRefExists(ref, row.LeadKey) {
				continue
			}
			audit.MissingEvidenceRefs++
			audit.Issues = append(audit.Issues, appleCVEAuditIssue{
				Kind:     "missing-evidence-ref",
				Severity: "error",
				LeadKey:  row.LeadKey,
				CVEID:    row.CVEID,
				Status:   row.Status,
				Detail:   ref,
			})
		}
	}
	return audit
}

func appleCVEVariantInputDependencyPath(status, ref string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "unmapped", "mapped", "needs-diff", "deferred":
	default:
		return false
	}
	ref = strings.Trim(strings.TrimSpace(ref), "/")
	if ref != "work/variant-kernel" && ref != "work/variant-diff" &&
		!strings.HasPrefix(ref, "work/variant-kernel/") &&
		!strings.HasPrefix(ref, "work/variant-diff/") {
		return false
	}
	switch strings.ToLower(filepath.Ext(filepath.Base(ref))) {
	case ".json", ".md", ".txt", ".log", ".trace", ".ips", ".crash", ".panic", ".zip":
		return false
	default:
		return true
	}
}

func validateAppleCVEMarkEvidence(status, evidence, leadKey string) error {
	return validateAppleCVEMarkEvidenceForComponent(status, evidence, leadKey, appleCVELeadCommandCarrierComponentHint(leadKey))
}

// validateAppleCVEMarkEvidenceWithBlocker skips the prose blocker checks when
// the caller states the blocker structurally. Every other evidence contract
// (placeholder, hollow analysis, concrete target, referenced files exist) still
// applies: the typed code answers "is this blocked", never "is this evidence".
func validateAppleCVEMarkEvidenceWithBlocker(status, evidence, leadKey, blockerCode string) error {
	if !intelligence.AppleCVEBlockerCodeStated(blockerCode) {
		return validateAppleCVEMarkEvidence(status, evidence, leadKey)
	}
	return validateAppleCVEMarkEvidenceTyped(status, evidence, leadKey,
		appleCVELeadCommandCarrierComponentHint(leadKey), nil, blockerCode)
}

func validateAppleCVEMarkEvidenceForComponent(status, evidence, leadKey, component string) error {
	return validateAppleCVEMarkEvidenceForComponentWithTargets(status, evidence, leadKey, component, nil)
}

func validateAppleCVEMarkEvidenceForComponentWithTargets(status, evidence, leadKey, component string, targets []string) error {
	return validateAppleCVEMarkEvidenceTyped(status, evidence, leadKey, component, targets, "")
}

func validateAppleCVEMarkEvidenceTyped(status, evidence, leadKey, component string, targets []string, blockerCode string) error {
	status = strings.ToLower(strings.TrimSpace(status))
	blockerStated := intelligence.AppleCVEBlockerCodeStated(blockerCode)
	proseBlocks := func() bool {
		if blockerStated {
			return intelligence.AppleCVEBlockerCodeBlocksDiff(blockerCode)
		}
		// A `diffed` mark certifies a COMPLETED diff, so only STRUCTURED
		// signals may refuse it: the typed diff_blocker_code above, or the
		// referenced artifact's own structured admission block. The legacy
		// prose vocabulary is free text matched against a technical document,
		// so ordinary analysis wording ("no cached-bytecode consumer", "no
		// exact sibling") false-fired and the only way through was to reword
		// correct prose — exactly what CLAUDE.md "Structured signals, not
		// substring matching" forbids.
		if status == "diffed" {
			return appleCVEEvidenceStructurallyBlocksDiff(evidence, leadKey)
		}
		return appleCVEEvidenceBlocksDiff(evidence, leadKey)
	}
	hasConcreteTarget := len(preferredAppleCVEDiffImagesForComponent(appleCVEEvidenceLocationTokens(evidence), component)) > 0 ||
		len(preferredAppleCVEDiffImagesForComponent(targets, component)) > 0
	if (status == "needs-diff" || status == "diffed") && appleCVECompressedEvidencePlaceholder(evidence) {
		return fmt.Errorf("%s evidence must be a durable evidence file path or explicit target/blocker text, not a compressed placeholder", status)
	}
	if (status == "needs-diff" || status == "diffed") && appleCVEHollowAnalysisEvidence(evidence) {
		return fmt.Errorf("%s evidence contains only provenance/no-trigger markers; add concrete target image/function/diff/blocker details", status)
	}
	if status == "diffed" && proseBlocks() {
		return fmt.Errorf("diffed evidence contains an input/cache blocker; use deferred until the blocker is resolved")
	}
	if status == "diffed" && !hasConcreteTarget {
		return fmt.Errorf("diffed evidence must name concrete target image, binary, framework, kext, staged cache path, or reference an evidence file that does")
	}
	if status == "diffed" {
		if _, detail := appleCVEDiffCertificationBlocker(evidence, targets); detail != "" {
			return errors.New(detail)
		}
	}
	if status == "needs-diff" && !proseBlocks() && !hasConcreteTarget {
		return fmt.Errorf("needs-diff evidence must name a concrete target image, binary, framework, kext, or staged cache path; use deferred for blockers")
	}
	for _, ref := range appleCVEEvidenceFileRefs(evidence, leadKey) {
		if appleCVEVariantInputDependencyPath(status, ref) {
			continue
		}
		clean := filepath.ToSlash(filepath.Clean(ref))
		if clean == "run_tmp" || strings.HasPrefix(clean, "run_tmp/") || clean == "tmp" || strings.HasPrefix(clean, "tmp/") ||
			clean == "/tmp" || strings.HasPrefix(clean, "/tmp/") || clean == "/private/tmp" || strings.HasPrefix(clean, "/private/tmp/") {
			return fmt.Errorf("evidence reference %q is temporary", ref)
		}
		info, err := os.Stat(appleCVEResolveEvidenceRef(ref, leadKey))
		if err != nil || info.IsDir() || info.Size() == 0 {
			return fmt.Errorf("evidence reference %q must be an existing nonempty file", ref)
		}
	}
	return nil
}

// appleCVEDiffCertificationKind* are the TYPED reasons a `status=diffed` certification is
// not backed by the artifact it points at. Gates key off these enums, never off the prose.
const (
	appleCVEDiffCertificationKindSidecarUnread = "diff-sidecar-unread-images"
	appleCVEDiffCertificationKindXNUCoreEmpty  = "xnu-core-section-missing"
	appleCVEDiffCertificationKindStaleDiffer   = "differ-identity-stale"
	appleCVEDiffCertificationKindScopeNarrowed = "diff-scope-narrowed"
)

// appleCVENarrowedDiffScope reports whether a stored certification was produced against a
// STRICT SUBSET of the image set the component mapper derives today, and returns the set the
// re-diff must use.
//
// This is the read-time twin of intelligence.appleCVENarrowedDerivedCarrier. The backfill
// widens a narrowed carrier only while the row is unexercised, because rewriting the scope of
// a completed run would destroy that run's provenance. But the completed run is exactly the
// problem: a row diffed against 3 WebKit-family images before the family was widened to 7
// reports a clean-looking lead set for a fix that lives in libANGLE-shared.dylib,
// libwebrtc.dylib, WebKitLegacy, or WebGPU -- images the diff never opened. Measured
// 2026-09-11: 32 `diffed` rows still carried the 3-image boilerplate. Without this the
// backfill fix only protects rows nobody has run yet, and every already-"clean" WebKit row
// stays a silent false negative forever.
//
// It is deliberately narrow: it fires only when EVERY certified image is still derived (so
// the widened set is a strict superset and no curated image is lost) and the derived set is
// strictly larger. A row carrying an image the mapper cannot produce is operator-curated
// evidence and is left alone.
func appleCVENarrowedDiffScope(row intelligence.AppleCVEMatrixRow) ([]string, bool) {
	if len(row.TargetImages) == 0 {
		return nil, false
	}
	derived := intelligence.TargetImagesForAppleComponent(row.Component, row.Impact+" "+row.Description)
	if len(derived) == 0 {
		return nil, false
	}
	supported := map[string]bool{}
	for _, img := range derived {
		supported[img] = true
	}
	stored := map[string]bool{}
	for _, img := range row.TargetImages {
		if !supported[img] {
			return nil, false
		}
		stored[img] = true
	}
	if len(stored) >= len(supported) {
		return nil, false
	}
	return derived, true
}

// appleCVEMissingScopeImages names the images a narrowed certification never opened, so the
// audit issue carries the concrete gap instead of only a count.
func appleCVEMissingScopeImages(stored, derived []string) []string {
	have := map[string]bool{}
	for _, img := range stored {
		have[img] = true
	}
	var missing []string
	for _, img := range derived {
		if !have[img] {
			missing = append(missing, img)
		}
	}
	return missing
}

// appleCVEDiffCertificationBlocker is the SINGLE admission predicate for `status=diffed`.
//
// It is deliberately callable with nothing but what a STORED row already carries
// (`diff_evidence` + `target_images`), because the defect it closes is that admission used
// to be evaluated only at write time. A row marked before a guard existed — or whose
// artifact was later regenerated by a newer differ — kept `status=diffed` forever, and the
// unified queue read it as covered-and-awaiting-triage. Twenty `com.apple.kernel` rows
// spanning ten mutually exclusive bug classes shared one artifact whose only kernel content
// was `SKIPPED com.apple.kernel`. Write-time-only gates cannot see that; `auditAppleCVERows`
// re-runs THIS function so every present and future diffed precondition is also a read-time
// invariant.
//
// The certified image is derived from the evidence's own structured `(image=<id>)`
// annotation as well as the caller-supplied targets. `scripts/variant-kernel-diff.py`
// marks rows with `-lead/-status/-evidence` and no `-target-images`, so keying the XNU-core
// requirement on the caller argument alone left the guard unreachable from the one producer
// that actually mints these rows.
func appleCVEDiffCertificationBlocker(evidence string, targets []string) (kind string, detail string) {
	if reason := appleCVEDiffSidecarAdmissionBlocker(evidence); reason != "" {
		return appleCVEDiffCertificationKindSidecarUnread, fmt.Sprintf(
			"diffed evidence references a diff artifact that never read every requested image (%s); the empty lead set is missing input, not a clean negative — stage the on-disk component and re-diff, or mark with -blocker missing-input", reason)
	}
	certified := append(append([]string{}, targets...), appleCVEEvidenceCertifiedImages(evidence)...)
	if appleCVETargetsXNUCore(certified) && !appleCVEEvidenceHasXNUCoreSection(evidence) {
		return appleCVEDiffCertificationKindXNUCoreEmpty,
			"diffed evidence for com.apple.kernel requires a structured XNU-core analysis section"
	}
	if detail := appleCVEStaleDifferIdentity(evidence); detail != "" {
		return appleCVEDiffCertificationKindStaleDiffer, detail
	}
	return "", ""
}

// appleCVEKernelDifferSources are the analyzer sources whose CONTENT decides what a
// kernel variant-diff artifact is able to report. Mirrors DIFFER_SOURCES in
// scripts/variant-kernel-diff.py; the two must stay byte-identical in name, order, and
// hash construction, which scripts/test_kernel_func_diff.py pins from the Python side.
var appleCVEKernelDifferSources = []string{
	"scripts/kernel-func-diff.py",
	"scripts/variant-kernel-diff.py",
}

// appleCVEKernelDifferIdentity mirrors variant-kernel-diff.py's differ_identity():
// sha256 over `<relpath>\n<sha256(file)>\n` per source, sorted by relpath.
//
// It returns "" when the sources are not readable from the current working directory.
// That is deliberately FAIL-OPEN: a binary invoked outside the repo root must not park
// the whole diffed backlog on an inability to read its own scripts.
func appleCVEKernelDifferIdentity() string {
	sources := append([]string{}, appleCVEKernelDifferSources...)
	sort.Strings(sources)
	h := sha256.New()
	for _, rel := range sources {
		data, err := os.ReadFile(rel)
		if err != nil {
			return ""
		}
		fmt.Fprintf(h, "%s\n%x\n", rel, sha256.Sum256(data))
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// appleCVEKernelArtifactMagic is the first line every variant-kernel-diff artifact carries.
// The staleness contract is scoped by this MAGIC, not by a path list, so evidence minted by
// any other producer is untouched.
const appleCVEKernelArtifactMagic = "# appleworm-kernel-variant-diff"

var appleCVEDifferIdentityRE = regexp.MustCompile(`differ_sha256=([0-9a-f]{64})`)

// appleCVEStaleDifferIdentity reports why a kernel variant-diff certification was produced
// by an analyzer that is no longer the current one.
//
// `source_rev` cannot answer this: it records repo HEAD, which advances on every unrelated
// commit. The stamped analyzer identity can. An artifact with NO stamp predates the
// contract entirely, so the analyzer that produced it is unknown and the certification is
// not re-checkable — that is the state 31 kernel rows were in, certified by a differ that
// could not size XNU-core bodies while the queue read them as covered.
func appleCVEStaleDifferIdentity(evidence string) string {
	data, ok := appleCVEReadEvidenceArtifact(evidence)
	if !ok || !strings.HasPrefix(strings.TrimSpace(data), appleCVEKernelArtifactMagic) {
		return ""
	}
	current := appleCVEKernelDifferIdentity()
	if current == "" {
		return ""
	}
	m := appleCVEDifferIdentityRE.FindStringSubmatch(data)
	if m == nil {
		return "kernel variant-diff artifact carries no differ_sha256 stamp, so the analyzer that produced it is unknown and its coverage cannot be re-checked; re-diff the pair at the current differ"
	}
	if m[1] == current {
		return ""
	}
	return fmt.Sprintf("kernel variant-diff artifact was produced by differ_sha256=%s but the current analyzer is %s; channels added since then were never asked of this pair — re-diff it", m[1][:12], current[:12])
}

// appleCVEEvidenceCertifiedImages returns the images an evidence string CLAIMS to certify.
// `scripts/variant-kernel-diff.py` appends exactly one `(image=<bundle id>)` annotation per
// row (`mark_pair_rows`), naming the image whose signal it matched. That annotation is the
// row-level fact; the artifact path alone is only a pair-level fact.
var appleCVEEvidenceImageAnnotationRE = regexp.MustCompile(`\(image=([^)\s]+)\)`)

func appleCVEEvidenceCertifiedImages(evidence string) []string {
	var out []string
	for _, m := range appleCVEEvidenceImageAnnotationRE.FindAllStringSubmatch(evidence, -1) {
		out = append(out, strings.TrimSpace(m[1]))
	}
	return uniqueNonEmptyStrings(out)
}

func appleCVETargetsXNUCore(targets []string) bool {
	for _, target := range targets {
		if strings.EqualFold(strings.TrimSpace(target), "com.apple.kernel") {
			return true
		}
	}
	return false
}

// appleCVEXNUCoreCounters are the structured channels that can carry an XNU-core body or
// call-graph delta. Each is a COUNT, so a zero is "compared and found nothing", which for a
// CVE row whose fix is known to live in com.apple.kernel means the differ missed the patch.
var appleCVEXNUCoreCounters = []string{
	"XNU_CORE_CALLSEQ_REGIONS_CHANGED=",
	"XNU_CORE_REGION_GREW_TIGHT=",
	"XNU_CORE_UNRESOLVED_DELTA_REGIONS=",
	"XNU_CORE_BOUNDS_CHECK_SPLITS=",
	"XNU_CORE_GUARD_CANDIDATES=",
	"XNU_CORE_GUARD_CALLSEQ_BLIND=",
	"XNU_CORE_GUARD_WRITE_CLASS=",
	"XNU_CORE_GUARD_READ_CLASS=",
	"XNU_CORE_GUARD_WRITE_SHAPED=",
	"XNU_CORE_GUARD_READ_SHAPED=",
	"XNU_CORE_GUARD_SHRANK_CANDIDATES=",
	"XNU_CORE_GUARD_SHRANK_CALLSEQ_BLIND=",
	"XNU_CORE_LIFETIME_CHANGE_REGIONS=",
	"XNU_CORE_LIFETIME_FREE_DELTA_REGIONS=",
}

// appleCVEEvidenceHasXNUCoreSection reports whether the referenced artifact carries at
// least one KERNEL-LEVEL row, not merely a structured XNU-core header.
//
// Presence of a counter line used to be sufficient. That admitted artifacts whose only
// kernel content was `SKIPPED com.apple.kernel` plus `XNU_CORE_CALLSEQ_REGIONS_CHANGED=0`,
// which is how `apple-cve-cve-2026-64700-macos-26-6-kernel` (Kernel UAF, CVSS 9.8) reached
// `status=diffed` while the fix -- an inline `casa`/`casl` lock that grew
// `_proc_getexecutablevnode` 76 -> 304 bytes -- was reported by no channel at all. A zero
// on every channel is a coverage gap that must stay `needs-diff`, not a clean negative.
func appleCVEEvidenceHasXNUCoreSection(evidence string) bool {
	// The producer appends `(image=<id>)` to the artifact path, so the evidence string is
	// not itself a readable path. Read every path-like token instead of only the whole
	// string; otherwise a genuinely covered kernel row is refused for a formatting reason.
	data, ok := appleCVEReadEvidenceArtifact(evidence)
	if !ok {
		return false
	}
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		for _, prefix := range appleCVEXNUCoreCounters {
			if !strings.HasPrefix(line, prefix) {
				continue
			}
			fields := strings.Fields(strings.TrimPrefix(line, prefix))
			if len(fields) == 0 {
				continue
			}
			if n, convErr := strconv.Atoi(fields[0]); convErr == nil && n > 0 {
				return true
			}
		}
		// A ranked kernel body row is itself kernel-level coverage:
		//   `+228     76->304   kernel           _proc_getexecutablevnode`
		if appleCVEKernelRankedRow(line) {
			return true
		}
		// `# XNU-CORE EXPORT DELTA com.apple.kernel: old=6873 new=6875 +2 -0`
		if appleCVEKernelExportDeltaRow(line) {
			return true
		}
		// `# KERNEL FILESET DELTA com.apple.kernel: old=1234 new=1250 delta=+16`
		// is the symbol-free iOS/iPadOS XNU-core coverage channel emitted when
		// stripped kernelcaches have no usable function symbols.
		if appleCVEKernelFilesetDeltaRow(line) {
			return true
		}
	}
	return false
}

// appleCVEReadEvidenceArtifact returns the concatenated contents of every readable
// path-like token in an evidence string. Evidence is `<path> (image=<id>)` on the
// variant-kernel path and a bare path elsewhere, so both must resolve.
func appleCVEReadEvidenceArtifact(evidence string) (string, bool) {
	var b strings.Builder
	found := false
	seen := map[string]bool{}
	for _, token := range strings.Fields(strings.TrimSpace(evidence)) {
		token = strings.Trim(token, "(),;\"'")
		if token == "" || seen[token] {
			continue
		}
		seen[token] = true
		data, err := os.ReadFile(token)
		if err != nil {
			continue
		}
		b.Write(data)
		b.WriteString("\n")
		found = true
	}
	return b.String(), found
}

// appleCVEKernelRankedRow matches a ranked growth row attributed to the kernel image.
// `?`-prefixed rows are LAYOUT-AMBIGUOUS extents that measure a gap rather than a body, so
// they are not kernel-level coverage on their own.
var appleCVEKernelRankedRowRE = regexp.MustCompile(`^\+\d+\s+\d+->\d+\s+kernel\s+\S`)

func appleCVEKernelRankedRow(line string) bool {
	return appleCVEKernelRankedRowRE.MatchString(line)
}

var appleCVEKernelExportDeltaRE = regexp.MustCompile(
	`^#\s*XNU-CORE EXPORT DELTA com\.apple\.kernel:.*\+(\d+)\s+-(\d+)`)

func appleCVEKernelExportDeltaRow(line string) bool {
	m := appleCVEKernelExportDeltaRE.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	added, _ := strconv.Atoi(m[1])
	removed, _ := strconv.Atoi(m[2])
	return added+removed > 0
}

var appleCVEKernelFilesetDeltaRE = regexp.MustCompile(
	`^#\s*KERNEL FILESET DELTA com\.apple\.kernel:.*\bdelta=([+-]\d+)`)

func appleCVEKernelFilesetDeltaRow(line string) bool {
	m := appleCVEKernelFilesetDeltaRE.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	delta, _ := strconv.Atoi(m[1])
	return delta != 0
}

// appleCVEDiffSidecarAdmissionBlocker reports why a referenced variant-diff
// artifact must not advance a row to `diffed`.
//
// It reads the STRUCTURED sidecar written beside the leads JSON, never prose: a
// run whose completion_status is not "complete" and which produced zero leads
// compared no bytes for at least one requested image. Before the sidecar carried
// per-image admission, that state was indistinguishable from a genuine "no
// semantic change" verdict — exit 0, lead_count 0, `[]` — so a CVE row whose only
// carrier is an on-disk (non dyld-shared-cache) Mach-O could be marked diffed on
// an empty result and then never re-queued.
func appleCVEDiffSidecarAdmissionBlocker(evidence string) string {
	for _, path := range appleCVEDiffSidecarCandidates(evidence) {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var sidecar diffCacheSidecar
		if json.Unmarshal(data, &sidecar) != nil {
			continue
		}
		if mismatch := diffCacheBuildIdentityMismatch(path, sidecar); mismatch != "" {
			return mismatch
		}
		status := strings.TrimSpace(sidecar.CompletionStatus)
		if sidecar.ImagesExplicitlyScoped && sidecar.LeadCount == 0 && !sidecar.FingerprintEvidenceRecorded {
			return path + " missing fingerprint comparison evidence for scoped zero-lead diff"
		}
		if status == "" || status == variantdiff.CompletionStatusComplete {
			continue
		}
		if sidecar.LeadCount != 0 {
			continue
		}
		detail := path + " completion_status=" + status
		if len(sidecar.ImagesUnresolved) > 0 {
			detail += " images_unresolved=" + strings.Join(sidecar.ImagesUnresolved, ",")
		}
		return detail
	}
	return ""
}

// appleCVEDiffSidecarCandidates derives the sidecar paths an evidence string
// points at: a directly named `.sidecar`, or the `.sidecar` written beside a
// named leads `.json`. Paths are derived from the evidence tokens, never from a
// hardcoded work-dir layout.
func appleCVEDiffSidecarCandidates(evidence string) []string {
	var out []string
	tokens := append([]string{strings.TrimSpace(evidence)}, appleCVEEvidenceTokens(evidence)...)
	for _, token := range tokens {
		token = strings.TrimSpace(token)
		if token == "" || strings.ContainsAny(token, "*?[]") {
			continue
		}
		low := strings.ToLower(token)
		switch {
		case strings.HasSuffix(low, ".sidecar"):
			out = append(out, token)
		case strings.HasSuffix(low, ".json"):
			out = append(out, token+".sidecar")
		}
	}
	return uniqueNonEmptyStrings(out)
}

func appleCVECompressedEvidencePlaceholder(evidence string) bool {
	return strings.Contains(strings.ToLower(evidence), "<<ccr:")
}

func appleCVEHollowAnalysisEvidence(evidence string) bool {
	if appleCVEHollowAnalysisText(evidence) {
		return true
	}
	for _, ref := range appleCVEEvidenceBlockerFileRefs(evidence) {
		data, err := os.ReadFile(ref)
		if err == nil && appleCVEHollowAnalysisText(string(data)) {
			return true
		}
	}
	return false
}

func appleCVEHollowAnalysisText(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || !strings.Contains(trimmed, "APPLEWORM_PASS_PROVENANCE") {
		return false
	}
	low := strings.ToLower(trimmed)
	if !strings.Contains(low, "artifact_sha256: pending") &&
		!strings.Contains(low, "target_trigger_sent=0") &&
		!strings.Contains(low, "no vm run") &&
		!strings.Contains(low, "payload_sent=0") {
		return false
	}
	significant := 0
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case lower == "appleworm_pass_provenance":
			continue
		case strings.HasPrefix(lower, "lead:"),
			strings.HasPrefix(lower, "source_root:"),
			strings.HasPrefix(lower, "source_rev:"),
			strings.HasPrefix(lower, "target_build:"),
			strings.HasPrefix(lower, "boundary:"),
			strings.HasPrefix(lower, "victim:"),
			strings.HasPrefix(lower, "input_sha256:"),
			strings.HasPrefix(lower, "artifact_sha256:"),
			strings.HasPrefix(lower, "mode:"):
			continue
		case strings.Contains(lower, "target_trigger_sent=0"),
			strings.Contains(lower, "payload_sent=0"),
			strings.Contains(lower, "observer_armed=0"),
			strings.Contains(lower, "baseline_complete=0"),
			strings.Contains(lower, "gate0_artifact=none"),
			strings.Contains(lower, "no vm run"):
			continue
		}
		significant++
		if significant >= 3 {
			return false
		}
	}
	return true
}

func normalizeAppleCVEMarkStatusForCLI(status, evidence string) string {
	return normalizeAppleCVEMarkStatusForCLIWithBlocker(status, "", evidence)
}

// normalizeAppleCVEMarkStatusForCLIWithBlocker resolves the needs-diff
// downgrade from the TYPED blocker code when the caller states one. Only an
// unstated blocker falls back to prose, and that fallback now names the exact
// matched phrase on stderr: a silent needs-diff -> deferred rewrite is what made
// completed mappings disappear from the queue with no diagnostic.
func normalizeAppleCVEMarkStatusForCLIWithBlocker(status, blockerCode, evidence string) string {
	status = strings.ToLower(strings.TrimSpace(status))
	if intelligence.AppleCVEBlockerCodeStated(blockerCode) {
		normalized, _, err := intelligence.NormalizeAppleCVEMarkStatusWithBlocker(status, blockerCode, evidence)
		if err != nil {
			return status
		}
		return normalized
	}
	if status == "needs-diff" && appleCVEEvidenceBlocksDiff(evidence, "") {
		fmt.Fprintf(os.Stderr, "apple-cves mark: downgraded needs-diff -> deferred because evidence matched blocker phrase %q; pass -blocker none to assert structurally that no input/cache blocker exists, or -blocker <missing-input|missing-pair|extraction|cache-miss> to state one\n",
			appleCVEEvidenceBlockerPhraseForCLI(evidence))
		return "deferred"
	}
	return status
}

// appleCVEEvidenceBlockerPhraseForCLI names the matched phrase for the loud
// legacy downgrade, scanning the referenced evidence file the same way the gate
// does so the diagnostic points at the real text.
func appleCVEEvidenceBlockerPhraseForCLI(evidence string) string {
	if phrase, ok := intelligence.AppleCVEEvidenceBlockerPhrase(evidence); ok {
		return phrase
	}
	for _, ref := range appleCVEEvidenceBlockerFileRefs(evidence) {
		data, err := os.ReadFile(appleCVEResolveEvidenceRef(ref, ""))
		if err != nil {
			continue
		}
		if phrase, ok := intelligence.AppleCVEEvidenceBlockerPhrase(string(data)); ok {
			return phrase
		}
	}
	return "blocker=<referenced evidence file>"
}

func deferAppleCVEAuditFindings(ctx context.Context, store *intelligence.AppleCVEStore, rows []intelligence.AppleCVEMatrixRow, audit appleCVEAuditResult) (int, error) {
	reasons := map[string]string{}
	priorEvidence := map[string]string{}
	for _, row := range rows {
		if row.LeadKey != "" {
			priorEvidence[row.LeadKey] = strings.TrimSpace(row.DiffEvidence)
		}
	}
	for _, issue := range audit.Issues {
		if strings.ToLower(strings.TrimSpace(issue.Status)) != "needs-diff" {
			continue
		}
		switch issue.Kind {
		case "blocked-needs-diff", "empty-location", "missing-evidence-ref", "compressed-evidence":
			if _, ok := reasons[issue.LeadKey]; !ok {
				detail := issue.Detail
				if issue.Kind == "missing-evidence-ref" {
					detail = "missing evidence reference"
				}
				reasons[issue.LeadKey] = issue.Kind + ": " + detail
			}
		}
	}
	fixed := 0
	for leadKey, reason := range reasons {
		evidence := "auto-deferred by apple-cves audit: " + reason
		if prior := priorEvidence[leadKey]; prior != "" {
			evidence += "; prior_evidence=" + prior
		}
		if err := store.MarkLead(ctx, leadKey, "deferred", evidence); err != nil {
			return fixed, err
		}
		fixed++
	}
	return fixed, nil
}

func writeAppleCVEAuditReport(audit appleCVEAuditResult) (string, error) {
	if err := os.MkdirAll("work", 0o750); err != nil {
		return "", err
	}
	path := filepath.Join("work", "apple-cves-audit-missing-"+time.Now().UTC().Format("20060102T150405Z")+".txt")
	var b strings.Builder
	fmt.Fprintf(&b, "apple-cves audit rows=%d issues=%d unclassified=%d missing_refs=%d empty_locations=%d blocked_needs_diff=%d uncertified_diffs=%d miss_review_required=%d miss_review_in_progress=%d miss_review_invalid=%d miss_review_obligation_unmet=%d miss_review_obligation_unresolved=%d miss_review_obligation_bound=%d\n",
		audit.Rows, len(audit.Issues), audit.Unclassified, audit.MissingEvidenceRefs, audit.EmptyLocations, audit.BlockedNeedsDiff, audit.UncertifiedDiffs, audit.MissReviewRequired, audit.MissReviewInProgress, audit.MissReviewInvalid, audit.MissReviewObligationUnmet, audit.MissReviewObligationUnresolved, audit.MissReviewObligationBound)
	for _, issue := range audit.Issues {
		fmt.Fprintf(&b, "%s\t%s\tlead=%s\tcve=%s\tstatus=%s\tdetail=%s\n",
			issue.Severity, issue.Kind, issue.LeadKey, issue.CVEID, issue.Status, issue.Detail)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o640); err != nil {
		return "", err
	}
	return path, nil
}

func fixAppleCVEMissingEvidence(ctx context.Context, store *intelligence.AppleCVEStore, rows []intelligence.AppleCVEMatrixRow, audit appleCVEAuditResult, _ string) (int, error) {
	rowByLead := map[string]intelligence.AppleCVEMatrixRow{}
	for _, row := range rows {
		rowByLead[row.LeadKey] = row
	}
	missingRefsByLead := map[string][]string{}
	for _, issue := range audit.Issues {
		if issue.Kind == "missing-evidence-ref" {
			missingRefsByLead[issue.LeadKey] = append(missingRefsByLead[issue.LeadKey], issue.Detail)
		}
	}
	fixed := 0
	for leadKey, missingRefs := range missingRefsByLead {
		row := rowByLead[leadKey]
		status := strings.ToLower(strings.TrimSpace(row.Status))
		if status == "diffed" || status == "needs-diff" {
			status = "deferred"
		}
		if status == "" {
			status = "deferred"
		}
		missingRefs = uniqueNonEmptyStrings(missingRefs)
		sort.Strings(missingRefs)
		sum := sha256.Sum256([]byte(strings.Join(missingRefs, "\n")))
		reason := fmt.Sprintf("%s; missing_ref_count=%d; missing_ref_sha256=%x", appleCVEEvidenceRefParkReasonPrefix, len(missingRefs), sum)
		// The park state is the TYPED substatus; the counts/sha stay in the reason as
		// human-readable context that nothing gates on. Writing prose ALONE is what made
		// these rows invisible to repair-cache (758 orphans).
		//
		diffEvidence := row.DiffEvidence
		if appleCVEDiffEvidenceOnlyMissingRefs(row, missingRefs) {
			diffEvidence = reason
		}
		// diff_evidence is replaced only when it is the dangling reference that
		// raised missing-evidence-ref. Mapping prose must survive the typed park;
		// otherwise repair-cache loses the target and the row is orphaned again.
		// A rowByLead miss leaves a zero row whose empty TargetImages would erase that
		// mapping, so fall back to the untyped write in that case only.
		if strings.EqualFold(status, "deferred") && strings.TrimSpace(row.LeadKey) != "" {
			if err := store.MarkLeadTargetsWithContext(ctx, leadKey, status, appleCVESubstatusEvidenceRefMissing, reason, diffEvidence, row.TargetImages); err != nil {
				return fixed, err
			}
		} else if err := store.MarkLead(ctx, leadKey, status, reason); err != nil {
			return fixed, err
		}
		fixed++
	}
	return fixed, nil
}

// fixAppleCVEUncertifiedDiffs returns every row whose `diffed` certification the audit
// could not re-validate to `needs-diff`/`queued-diff`, preserving diff_evidence and
// target_images so the re-diff keeps its mapping. The row becomes a visible coverage gap
// again instead of a silent one.
func fixAppleCVEUncertifiedDiffs(ctx context.Context, store *intelligence.AppleCVEStore, rows []intelligence.AppleCVEMatrixRow, audit appleCVEAuditResult) (int, error) {
	rowByLead := map[string]intelligence.AppleCVEMatrixRow{}
	for _, row := range rows {
		rowByLead[row.LeadKey] = row
	}
	fixed := 0
	for _, issue := range audit.Issues {
		if issue.Kind != "uncertified-diff" {
			continue
		}
		row, ok := rowByLead[issue.LeadKey]
		if !ok || strings.TrimSpace(row.LeadKey) == "" {
			continue
		}
		reason := "diffed certification not backed by its artifact at read time: " + issue.Detail
		// Re-derive the corrected scope from the ROW, never by parsing issue.Detail prose.
		// A narrowed certification must not be re-queued against the same too-small image
		// set that made it a false negative; every other blocker keeps its mapping.
		targets := row.TargetImages
		if widened, narrowed := appleCVENarrowedDiffScope(row); narrowed {
			targets = widened
		}
		if err := store.MarkLeadTargetsWithContext(ctx, row.LeadKey, "needs-diff", "queued-diff", reason, row.DiffEvidence, targets); err != nil {
			return fixed, err
		}
		// STDERR, not stdout: see the -json contract note on the fix-substatus printer.
		fmt.Fprintf(os.Stderr, "fixed uncertified-diff cve=%s lead=%s status=needs-diff substatus=queued-diff\n", row.CVEID, row.LeadKey)
		fixed++
	}
	return fixed, nil
}

// fixAppleCVEMissReviews closes retrospective miss-review groups whose current
// status already answers the question "why did APPLEWORM not find this CVE first?".
// It is intentionally conservative: only homogeneous groups with structured
// state that already names the miss class and durable follow-up are closed. The
// CVE row status is left unchanged, so queued diff/map work still runs. The
// function groups by the same key the CLI uses
// for `mark-miss-review -group-key`, so results are reproducible.
func fixAppleCVEMissReviews(ctx context.Context, store *intelligence.AppleCVEStore, rows []intelligence.AppleCVEMatrixRow) (int, error) {
	required := make([]intelligence.AppleCVEMatrixRow, 0, len(rows))
	for _, row := range rows {
		missStatus := strings.ToLower(strings.TrimSpace(row.MissReviewStatus))
		missSubstatus := strings.ToLower(strings.TrimSpace(row.MissReviewSubstatus))
		obligationIssue, _ := intelligence.AppleCVEMissReviewObligationIssue(row, appleCVERepoRoot())
		if missStatus == "required" ||
			(missStatus == "in-progress" && missSubstatus == intelligence.AppleCVEMissReviewSubstatusPrescribedFixPending) ||
			(missStatus == "complete" && obligationIssue != "") {
			required = append(required, row)
		}
	}
	groups := groupAppleCVEMissReviewRows(required, 0)
	fixed := 0
	for _, group := range groups {
		n, err := fixAppleCVEMissReviewGroup(ctx, store, group.Rows)
		if err != nil {
			return fixed, err
		}
		fixed += n
	}
	return fixed, nil
}

// fixAppleCVEMissReviewGroup examines one homogeneous miss-review group and,
// if its status deterministically answers the retrospective question, closes
// every row with a typed root-cause, APPLEWORM change, and evidence string.
func fixAppleCVEMissReviewGroup(ctx context.Context, store *intelligence.AppleCVEStore, rows []intelligence.AppleCVEMatrixRow) (int, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	rep := rows[0]
	status := strings.ToLower(strings.TrimSpace(rep.Status))
	substatus := strings.ToLower(strings.TrimSpace(rep.StatusSubstatus))
	blocker := strings.ToLower(strings.TrimSpace(rep.DiffBlockerCode))

	var closeStatus, rootCause, evidence string
	applewormChange := "no-change-justified"
	switch {
	case status == "covered":
		closeStatus, rootCause = "complete", "already-found"
		evidence = appleCVEMissReviewStateEvidence(rep, "row status=covered; variant diff or reach work covered this CVE")
	case status == "dead":
		closeStatus, rootCause = "complete", "stale-negative"
		evidence = strings.TrimSpace(rep.StatusReason)
		if evidence == "" {
			evidence = rep.DiffEvidence
		}
		if evidence == "" {
			evidence = "row status=dead; investigation concluded negative"
		}
	case status == "diffed":
		closeStatus, rootCause = "in-progress", "coverage-gap"
		applewormChange = "coverage-requeue"
		evidence = appleCVEMissReviewStateEvidence(rep, "variant diff completed but exact reach/coverage obligation is still nonterminal")
	case status == "needs-diff" && (substatus == "queued-diff" || substatus == "changed-leaf-required"):
		closeStatus, rootCause = "in-progress", "coverage-gap"
		applewormChange = "coverage-requeue"
		evidence = appleCVEMissReviewStateEvidence(rep, "variant diff/reach work queued from structured CVE row")
	case status == "needs-diff" && substatus == "missing-version-cache":
		closeStatus, rootCause = "in-progress", "cache-gap"
		applewormChange = "lab-resource-escalation"
		evidence = appleCVEMissReviewStateEvidence(rep, "variant diff blocked on missing version cache")
	case status == "unmapped" && substatus == "needs-target-map":
		closeStatus, rootCause = "in-progress", "target-map-gap"
		applewormChange = "intel-update"
		evidence = appleCVEMissReviewStateEvidence(rep, "target image mapping work queued from structured CVE row")
	case status == "deferred" && substatus == "evidence-ref-missing":
		closeStatus, rootCause = "in-progress", "stale-negative"
		applewormChange = "coverage-requeue"
		evidence = appleCVEMissReviewStateEvidence(rep, "prior evidence reference missing; row remains deferred for replacement evidence")
	case status == "deferred" && substatus == "blocked":
		// Environmental or infra blockers: the diff could not run because of an
		// external constraint, not because APPLEWORM methodology failed. Close with the
		// typed blocker as evidence. Empty blocker codes are classified from the
		// evidence text when the text is machine-generated and unambiguous.
		// appleworm-change=no-change-justified is used because the durable change is
		// "wait for upstream constraint to lift"; there is no source patch to land.
		classifiedBlocker := blocker
		if classifiedBlocker == "" || classifiedBlocker == "none" {
			classifiedBlocker = appleCVEClassifyDeferredBlockedBlocker(rep)
		}
		switch classifiedBlocker {
		case "catalog-miss":
			closeStatus, rootCause, evidence = "complete", "external-upstream", "variant diff blocked: build unavailable (catalog-miss)"
		case "cache-miss":
			closeStatus, rootCause, evidence = "complete", "external-upstream", "variant diff blocked: cache miss"
		case "missing-input":
			closeStatus, rootCause, evidence = "complete", "external-upstream", "variant diff blocked: missing staged input"
		case "missing-pair":
			closeStatus, rootCause, evidence = "complete", "external-upstream", "variant diff blocked: missing adjacent build pair"
		case "extraction":
			closeStatus, rootCause, evidence = "complete", "external-upstream", "variant diff blocked: extraction failure"
		case "upstream-embargoed":
			closeStatus, rootCause, evidence = "complete", "external-upstream", "variant diff blocked: upstream embargo"
		case "arch-unsupported":
			closeStatus, rootCause, evidence = "complete", "external-upstream", "variant diff blocked: fix restricted to an architecture the arm64 variant pipeline cannot diff"
		case "hardware-absent", "device-absent", "consumer-absent", "prerequisite-missing":
			closeStatus, rootCause, evidence = "complete", "external-upstream", fmt.Sprintf("variant diff complete; conversion blocked: %s", classifiedBlocker)
		default:
			// Cannot classify deterministically; leave required.
			return 0, nil
		}

	default:
		// Unknown states still require human review.
		return 0, nil
	}

	fixed := 0
	repoRoot := appleCVERepoRoot()
	for _, row := range rows {
		rowStatus, rowRootCause, rowAPPLEWORMChange, rowEvidence := closeStatus, rootCause, applewormChange, evidence
		prescribedLedgerPath, prescribedMatchKey := "", ""
		if row.PrescribedDurableFix != nil {
			prescribedLedgerPath = strings.TrimSpace(row.PrescribedDurableFix.LedgerPath)
			prescribedMatchKey = strings.TrimSpace(row.PrescribedDurableFix.MatchKey)
		}
		// Derive the exact durable obligation when the row carries none. This is
		// the missing PRODUCER: the Phase-1 gate (exact-field TSV match + lifecycle
		// gating) was correct but nothing computed prescribed_ledger_path, so every
		// parked row stayed obligation-less forever and an operator had to hand-add
		// the key. A stored obligation is authoritative and is never overwritten.
		// Derivation failure SURFACES via the obligation reason (default-OPEN), it
		// does not silently leave the row obligation-less.
		if prescribedLedgerPath == "" || prescribedMatchKey == "" {
			derived, reason := intelligence.DeriveAppleCVEPrescribedFix(row, repoRoot)
			if derived.MatchKey != "" {
				prescribedLedgerPath, prescribedMatchKey = derived.LedgerPath, derived.MatchKey
			}
			if reason != "" {
				// SURFACE the derivation reason even when the row already carries
				// evidence: appleCVEMissReviewStateEvidence only uses its 2nd arg as a
				// last-resort FALLBACK, and every live row has prior status_reason/
				// diff_evidence, so passing it there silently dropped the marker and an
				// operator could not see which rows failed to derive an obligation.
				// Append it as a real fragment so it survives and stays deduped.
				rowEvidence = appleCVEMissReviewEvidenceAppend(rowEvidence, "prescribed obligation "+reason)
			}
		}
		if status == "covered" && (prescribedLedgerPath == "" || prescribedMatchKey == "") {
			rowStatus, rowRootCause, rowAPPLEWORMChange = "in-progress", "coverage-gap", "coverage-requeue"
			rowEvidence = appleCVEMissReviewStateEvidence(row, "covered lifecycle lacks an exact prescribed obligation")
		}
		// Idempotence: a row whose stored review already equals the deterministic
		// result is not rewritten. Without this every pass re-marked thousands of
		// parked in-progress rows (7+ min), overran the self-audit actuator timeout,
		// and paged CRIT although nothing was left to fix.
		if appleCVEMissReviewAlreadyApplied(row, rowStatus, rowRootCause, rowAPPLEWORMChange, rowEvidence, prescribedLedgerPath, prescribedMatchKey) {
			continue
		}
		_, err := store.MarkMissReview(ctx, row.LeadKey, "", "", "", "", rowStatus, rowRootCause, rowAPPLEWORMChange, rowEvidence, prescribedLedgerPath, prescribedMatchKey, repoRoot)
		if err != nil {
			return fixed, err
		}
		fmt.Fprintf(os.Stderr, "fixed miss-review cve=%s lead=%s status=%s root-cause=%s\n", row.CVEID, row.LeadKey, rowStatus, rowRootCause)
		fixed++
	}
	return fixed, nil
}

// appleCVEMissReviewStateEvidence builds a review evidence string from the row's
// current structured state while preserving any prior evidence. Dedupe is done at
// the '; '-fragment level, not on whole strings: once a prior string has been
// append-joined the prior never equals a fresh fragment, so a whole-string compare
// would re-append the same diff_evidence/status_reason block on every pass and grow
// the field without bound. Fragment dedupe makes repeated -fix-miss-review runs
// idempotent (the second run reproduces the exact fragments the first emitted).
func appleCVEMissReviewStateEvidence(row intelligence.AppleCVEMatrixRow, fallback string) string {
	seen := map[string]bool{}
	parts := []string{}
	add := func(value string) {
		for _, fragment := range strings.Split(value, "; ") {
			fragment = strings.TrimSpace(fragment)
			if fragment == "" {
				continue
			}
			key := strings.ToLower(fragment)
			if seen[key] {
				continue
			}
			seen[key] = true
			parts = append(parts, fragment)
		}
	}
	add(row.MissReviewEvidence)
	add(row.DiffEvidence)
	add(row.StatusReason)
	if len(parts) == 0 {
		parts = append(parts, fallback)
	}
	return strings.Join(parts, "; ")
}

// appleCVEMissReviewEvidenceAppend adds one fragment to an existing evidence
// string using the same '; '-fragment dedupe as appleCVEMissReviewStateEvidence,
// so a repeated -fix-miss-review pass is idempotent. Used to SURFACE a derived
// reason that must not be swallowed by the fallback-only path.
func appleCVEMissReviewEvidenceAppend(evidence, fragment string) string {
	fragment = strings.TrimSpace(fragment)
	if fragment == "" {
		return evidence
	}
	return appleCVEMissReviewStateEvidence(
		intelligence.AppleCVEMatrixRow{MissReviewEvidence: evidence + "; " + fragment}, "")
}

// appleCVEClassifyDeferredBlockedBlocker reads machine-generated evidence text
// from a deferred/blocked row that never received a typed diff_blocker_code and
// returns the matching blocker. It returns "" when the text is ambiguous or
// empty, which keeps the row required for human review.
func appleCVEClassifyDeferredBlockedBlocker(row intelligence.AppleCVEMatrixRow) string {
	ev := strings.ToLower(strings.TrimSpace(row.DiffEvidence))
	reason := strings.ToLower(strings.TrimSpace(row.StatusReason))
	text := strings.TrimSpace(ev + " " + reason)
	if strings.Contains(reason, "input/cache") || strings.Contains(reason, "missing staged input") {
		return "missing-input"
	}
	if strings.Contains(ev, "missing evidence reference") {
		return ""
	}
	if strings.Contains(text, "catalog-miss") || strings.Contains(text, "unavailable") && strings.Contains(text, "catalog") {
		return "catalog-miss"
	}
	if strings.Contains(text, "blocker=missing input/cache") || strings.Contains(text, "lacks exact old/new staged dyld/kernelcache pair") {
		return "missing-input"
	}
	if strings.Contains(text, "cache-miss") {
		return "cache-miss"
	}
	if strings.Contains(text, "missing-pair") || strings.Contains(text, "no adjacent") {
		return "missing-pair"
	}
	if strings.Contains(text, "extraction") {
		return "extraction"
	}
	if strings.Contains(text, "hardware") {
		return "hardware-absent"
	}
	if strings.Contains(text, "empty-location") {
		return "missing-input"
	}
	return ""
}

func appleCVEDiffEvidenceOnlyMissingRefs(row intelligence.AppleCVEMatrixRow, missingRefs []string) bool {
	refs := appleCVEEvidenceFileRefs(row.DiffEvidence, row.LeadKey)
	if len(refs) == 0 {
		return false
	}
	missing := map[string]bool{}
	for _, ref := range missingRefs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		missing[ref] = true
		missing[appleCVEResolveEvidenceRef(ref, row.LeadKey)] = true
	}
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		if !missing[ref] && !missing[appleCVEResolveEvidenceRef(ref, row.LeadKey)] {
			return false
		}
	}
	return true
}

func printAppleCVEAudit(audit appleCVEAuditResult) {
	fmt.Printf("apple-cves audit: rows=%d issues=%d unclassified=%d stale_substatus=%d missing_refs=%d empty_locations=%d blocked_needs_diff=%d uncertified_diffs=%d miss_review_required=%d miss_review_in_progress=%d miss_review_invalid=%d miss_review_obligation_unmet=%d miss_review_obligation_unresolved=%d miss_review_obligation_bound=%d fixed_deferred=%d fixed_missing=%d fixed_substatus=%d fixed_uncertified=%d fixed_miss_review=%d\n",
		audit.Rows, len(audit.Issues), audit.Unclassified, audit.StaleSubstatus, audit.MissingEvidenceRefs, audit.EmptyLocations, audit.BlockedNeedsDiff, audit.UncertifiedDiffs, audit.MissReviewRequired, audit.MissReviewInProgress, audit.MissReviewInvalid, audit.MissReviewObligationUnmet, audit.MissReviewObligationUnresolved, audit.MissReviewObligationBound, audit.FixedDeferred, audit.FixedMissing, audit.FixedSubstatus, audit.FixedUncertified, audit.FixedMissReview)
	for _, issue := range audit.Issues {
		fmt.Printf("- %s %s lead=%s cve=%s status=%s detail=%s\n",
			issue.Severity, issue.Kind, issue.LeadKey, issue.CVEID, issue.Status, issue.Detail)
	}
}

// appleCVERowUnclassified defers to the single structured-taxonomy predicate.
// Do not re-add a status_substatus disjunct here: the substatus is derived from
// this predicate, so keying back off it makes repaired rows permanently
// unclassified. Stale substatus drift is reported as its own audit issue.
func appleCVERowUnclassified(row intelligence.AppleCVEMatrixRow) bool {
	return intelligence.AppleCVERowUnclassified(row)
}

func appleCVELeadLocation(row intelligence.AppleCVEMatrixRow) string {
	images := nonEmptyStrings(row.TargetImages)
	if len(images) > 0 {
		return preferredAppleCVELocationForComponent(images, row.Component)
	}
	return preferredAppleCVELocationForComponent(appleCVEEvidenceLocationTokens(row.DiffEvidence), row.Component)
}

func preferredAppleCVELocation(tokens []string) string {
	return preferredAppleCVELocationForComponent(tokens, "")
}

func preferredAppleCVELocationForComponent(tokens []string, component string) string {
	tokens = preferredAppleCVEDiffImagesForComponent(tokens, component)
	if len(tokens) > 0 {
		return tokens[0]
	}
	return ""
}

func preferredAppleCVEDiffImages(tokens []string) []string {
	return preferredAppleCVEDiffImagesForComponent(tokens, "")
}

func preferredAppleCVEDiffImagesForComponent(tokens []string, component string) []string {
	tokens = uniqueNonEmptyStrings(tokens)
	var variants []string
	var targets []string
	for _, token := range tokens {
		if appleCVEVariantExecutablePathToken(token) {
			variants = append(variants, token)
			continue
		}
		if appleCVEConcreteTargetTokenForComponent(token, component) {
			targets = append(targets, token)
		}
	}
	if len(variants) > 0 {
		return variants
	}
	if len(targets) > 0 {
		return targets
	}
	return nil
}

func preferredAppleCVEConcreteTargets(tokens []string) []string {
	return preferredAppleCVEConcreteTargetsForComponent(tokens, "")
}

func preferredAppleCVEConcreteTargetsForComponent(tokens []string, component string) []string {
	var targets []string
	for _, token := range uniqueNonEmptyStrings(tokens) {
		if appleCVEVariantExecutablePathToken(token) {
			continue
		}
		if appleCVEConcreteTargetTokenForComponent(token, component) {
			targets = append(targets, token)
		}
	}
	return targets
}

func appleCVETargetImagesContainProducerOrSupport(tokens []string) bool {
	for _, token := range uniqueNonEmptyStrings(tokens) {
		low := strings.ToLower(strings.TrimSpace(token))
		if appleCVEVariantPathToken(token) || strings.Contains(low, "dyld_shared_cache") || strings.HasSuffix(low, ".plist") || strings.HasSuffix(low, ".sb") {
			return true
		}
	}
	return false
}

func appleCVEEvidenceLocationTokens(evidence string) []string {
	memoKey := appleCVEEvidenceLocationTokensMemoKey(evidence)
	dependency := appleCVEEvidenceLocationTokensDependencyKey(evidence)
	appleCVEEvidenceLocationTokensMemoMu.Lock()
	if entry, ok := appleCVEEvidenceLocationTokensMemo[memoKey]; ok && entry.dependency == dependency {
		tokens := append([]string(nil), entry.tokens...)
		appleCVEEvidenceLocationTokensMemoMu.Unlock()
		return tokens
	}
	appleCVEEvidenceLocationTokensMemoMu.Unlock()

	out := appleCVEEvidenceLocationTokensUncached(evidence)
	appleCVEEvidenceLocationTokensMemoMu.Lock()
	appleCVEEvidenceLocationTokensMemo[memoKey] = appleCVEEvidenceLocationTokensMemoEntry{
		dependency: dependency,
		tokens:     append([]string(nil), out...),
	}
	appleCVEEvidenceLocationTokensMemoMu.Unlock()
	return out
}

func appleCVEEvidenceLocationTokensMemoKey(evidence string) string {
	if wd, err := os.Getwd(); err == nil {
		return wd + "\x00" + evidence
	}
	return evidence
}

func appleCVEEvidenceLocationTokensDependencyKey(evidence string) string {
	refs := appleCVEEvidenceBlockerFileRefs(evidence)
	if len(refs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(refs))
	for _, ref := range refs {
		path := appleCVEExpandHomePath(ref)
		info, err := os.Stat(path)
		if err != nil {
			parts = append(parts, path+":missing")
			continue
		}
		parts = append(parts, fmt.Sprintf("%s:%d:%d", path, info.Size(), info.ModTime().UnixNano()))
	}
	sort.Strings(parts)
	return strings.Join(parts, "\x00")
}

func appleCVEExpandHomePath(path string) string {
	path = strings.TrimSpace(path)
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(path, "~/"))
		}
	}
	return path
}

func appleCVEEvidenceLocationTokensUncached(evidence string) []string {
	var out []string
	var decoded any
	if json.Unmarshal([]byte(strings.TrimSpace(evidence)), &decoded) == nil {
		collectAppleCVEJSONLocationTokens(decoded, &out)
	}
	out = append(out, appleCVEConcretePathTokens(evidence)...)
	for _, token := range appleCVEEvidenceTokens(evidence) {
		// Absolute paths are owned by the path-aware extractor above. Feeding
		// whitespace fields back into the result both loses quoting boundaries
		// and bypasses line-level negative-polarity handling.
		if strings.HasPrefix(token, "/") {
			continue
		}
		if appleCVEVariantPathToken(token) {
			continue
		}
		if appleCVEUsableLocation(token) {
			out = append(out, token)
		}
	}
	for _, ref := range appleCVEEvidenceBlockerFileRefs(evidence) {
		out = append(out, appleCVEEvidenceFileLocationTokens(ref)...)
	}
	return uniqueNonEmptyStrings(out)
}

func appleCVEEvidenceFileLocationTokens(ref string) []string {
	path := strings.TrimSpace(ref)
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, strings.TrimPrefix(path, "~/"))
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > 1<<20 {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	text := string(b)
	var out []string
	var decoded any
	if json.Unmarshal([]byte(strings.TrimSpace(text)), &decoded) == nil {
		collectAppleCVEJSONLocationTokens(decoded, &out)
	}
	out = append(out, appleCVEConcretePathTokens(text)...)
	for _, token := range appleCVEEvidenceTokens(text) {
		if strings.HasPrefix(token, "/") {
			continue
		}
		if appleCVEVariantPathToken(token) {
			continue
		}
		if appleCVEUsableLocation(token) {
			out = append(out, token)
		}
	}
	return uniqueNonEmptyStrings(out)
}

func appleCVEVariantPathToken(token string) bool {
	return strings.HasPrefix(token, "work/variant-kernel/") || strings.HasPrefix(token, "work/variant-diff/")
}

func appleCVEVariantExecutablePathToken(token string) bool {
	token = strings.TrimSpace(token)
	low := strings.ToLower(token)
	if appleCVEVariantSupportPathToken(token) {
		return false
	}
	if strings.HasPrefix(token, "work/variant-kernel/") {
		return strings.Contains(low, "kernelcache")
	}
	if strings.HasPrefix(token, "work/variant-diff/") {
		return strings.Contains(low, "dyld_shared_cache")
	}
	return false
}

func appleCVEVariantSupportPathToken(token string) bool {
	token = strings.TrimSpace(token)
	low := strings.ToLower(token)
	if strings.HasSuffix(low, ".map") || strings.Contains(low, ".map:") {
		return true
	}
	if !strings.HasPrefix(token, "work/variant-diff/") {
		return false
	}
	return strings.HasSuffix(low, ".json")
}

func appleCVEConcreteTargetToken(token string) bool {
	token = strings.TrimSpace(token)
	// A dyld shared cache is producer input containing target images, never the
	// image to diff. This must cover both staged work/variant-diff paths and the
	// live Preboot cache: otherwise evidence that names an admitted live input
	// poisons target_images and the queue leases the container instead of the
	// mapped framework/daemon inside it.
	if token == "" || strings.Contains(strings.ToLower(token), "dyld_shared_cache") || appleCVEVariantSupportPathToken(token) || appleCVEInspectionToolPathToken(token) {
		return false
	}
	// Applied here as well as at the ForComponent choke point so a future direct
	// caller cannot reintroduce an untransportable image token.
	if !appleCVETransportableTargetToken(token) {
		return false
	}
	// Applied here (not only at the CLI) so every re-mark also repairs legacy
	// target_images already polluted by an earlier scrape.
	if appleCVEDeniedVariantTargetToken(token) || appleCVELocalDirectoryToken(token) {
		return false
	}
	if appleCVEVariantExecutablePathToken(token) {
		return true
	}
	if appleCVENativeFilesetIdentity(token) {
		return true
	}
	if appleCVEXcodeProductBundleTargetToken(token) {
		return true
	}
	return strings.HasPrefix(token, "/System/") ||
		strings.HasPrefix(token, "/usr/") ||
		strings.HasPrefix(token, "/bin/") ||
		strings.HasPrefix(token, "/sbin/")
}

func appleCVEXcodeProductBundleTargetToken(token string) bool {
	token = strings.TrimSpace(token)
	if !appleCVEXcodeProductPathToken(token) {
		return false
	}
	if strings.Contains(token, "/Contents/MacOS/") {
		return true
	}
	low := strings.ToLower(token)
	return strings.Contains(token, ".framework/Versions/") ||
		strings.HasSuffix(low, ".dylib")
}

func appleCVEXcodeProductPathToken(token string) bool {
	return strings.HasPrefix(strings.TrimSpace(token), "/Applications/Xcode.app/Contents/")
}

// appleCVETransportableTargetToken reports whether a target-image token can
// survive the transport every downstream consumer carries it in. Target images
// travel as a single comma-joined `-images` value: the queue builds the list,
// joins it, and `appleworm-mem diff` splits it back apart. A token holding a comma is
// therefore UNREPRESENTABLE - it is silently re-split into different entries on
// the far side, so the image set the diff engine runs is not the set the
// generator hashed, and the content-derived artifact filename the generated
// `test -s`/`apple-cves mark -evidence` chain names is never materialized.
//
// Observed 2026-08-30 on apple-cve-cve-2026-28893-macos-26-4-cups: an
// `apple-cves mark -evidence` scrape persisted a 300-char prose paragraph
// beginning "/usr/sbin/cupsd is present on both sides but ..." as a second
// target image because the admission test only checked the "/usr/" prefix. The
// queue predicted work/variant-diff/leads/25D2140__25E246__arm64e__61aaf0f5.json
// while the run wrote ...__41bd870f.json (4 re-split images), so the lead was
// re-queued as invalid-command with TARGET_TRIGGER_SENT=0.
// Request: work/overseer-source-requests/2026-08-30-yield-next-derived-variant-artifact-path.md
//
// No Apple-shipped Mach-O image path contains a comma, a newline, or a tab, so
// this rejects prose and round-trip-unsafe scrapes without rejecting any real
// image - including the paths with interior spaces ("Screen Sharing.app") that
// the whole-line extractor deliberately preserves.
func appleCVETransportableTargetToken(token string) bool {
	return !strings.ContainsAny(token, ",\n\r\t")
}

func appleCVEConcreteTargetTokenForComponent(token, component string) bool {
	// Checked ahead of the command-carrier fast paths: those admit a token on its
	// directory prefix alone and would otherwise let an untransportable scrape in
	// behind appleCVEConcreteTargetToken's back.
	if !appleCVETransportableTargetToken(token) {
		return false
	}
	if appleCVEComponentCommandCarrierPathToken(token, component) {
		return true
	}
	if appleCVEXcodeCommandCarrierPathToken(token, component) {
		return true
	}
	return appleCVEConcreteTargetToken(token)
}

// appleCVECommandCarrierBinDirs are the Apple-shipped system directories whose
// one-component paths are ambiguous: they hold both genuine CVE carriers (vim,
// curl, perl) and the inspection tools scraped out of evidence command
// transcripts. /opt/homebrew and /usr/local are deliberately absent - a
// non-Apple binary is never an Apple CVE carrier.
var appleCVECommandCarrierBinDirs = []string{"/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"}

// appleCVECommandCarrierBasename returns the program name when token is a
// one-component path inside an Apple system bin directory, else "".
func appleCVECommandCarrierBasename(token string) string {
	token = strings.TrimSpace(token)
	for _, dir := range appleCVECommandCarrierBinDirs {
		if !strings.HasPrefix(token, dir) {
			continue
		}
		name := strings.TrimPrefix(token, dir)
		if name == "" || strings.Contains(name, "/") {
			return ""
		}
		return name
	}
	return ""
}

// appleCVEComponentCommandCarrierPathToken admits a command-line CVE carrier by
// DERIVING the relation "advisory component name == binary basename" instead of
// consulting a hand-maintained allowlist. The allowlist form cost one stalled
// hunt cycle plus one overseer source commit per carrier (file, then sqlite,
// then sips in e9591892, then vim in a8708d2d) while every other Apple CLI
// component - curl (30 apple_cve_matrix rows), perl, ruby, git, python, tar,
// xar - stayed blocked behind the identical wall. Derivation keeps the
// transcript-poisoning defence intact because scraped tooling (codesign,
// shasum, otool, strings, grep, ls) never carries the advisory component name
// of the row being marked.
func appleCVEComponentCommandCarrierPathToken(token, component string) bool {
	name := appleCVECommandCarrierBasename(token)
	if name == "" {
		return false
	}
	want := appleCVENormalizedCommandCarrierComponent(component)
	if want == "" {
		return false
	}
	return appleCVENormalizedCommandCarrierComponent(name) == want
}

func appleCVEXcodeCommandCarrierPathToken(token, component string) bool {
	token = strings.TrimSpace(token)
	const prefix = "/Applications/Xcode"
	const suffix = ".app/Contents/Developer/usr/bin/"
	if !strings.HasPrefix(token, prefix) {
		return false
	}
	rest := strings.TrimPrefix(token, prefix)
	idx := strings.Index(rest, suffix)
	if idx < 0 || strings.Contains(rest[:idx], "/") {
		return false
	}
	name := rest[idx+len(suffix):]
	if name == "" || strings.Contains(name, "/") {
		return false
	}
	want := appleCVENormalizedCommandCarrierComponent(component)
	if want == "" {
		return false
	}
	if appleCVENormalizedCommandCarrierComponent(name) != want {
		return false
	}
	info, err := os.Stat(token)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if file, err := macho.Open(token); err == nil {
		_ = file.Close()
		return true
	}
	file, err := macho.OpenFat(token)
	if err != nil {
		return false
	}
	_ = file.Close()
	return true
}

// appleCVELeadCommandCarrierComponentHint derives the advisory component from
// the lead key, which is built as apple-cve-<cve>-<product>-<version>-<component>,
// so the trailing dash segment is the component. A purely numeric tail is a
// version fragment, not a component, and yields no hint.
func appleCVELeadCommandCarrierComponentHint(leadKey string) string {
	leadKey = strings.ToLower(strings.TrimSpace(leadKey))
	idx := strings.LastIndex(leadKey, "-")
	if idx < 0 || idx+1 >= len(leadKey) {
		return ""
	}
	tail := leadKey[idx+1:]
	if tail == "" || strings.Trim(tail, "0123456789") == "" {
		return ""
	}
	return tail
}

// appleCVECommandCarrierAliases folds the few advisory component names that do
// not spell their shipping binary. This stays small on purpose: it is an alias
// table, not the admission list.
var appleCVECommandCarrierAliases = map[string]string{
	"sqlite":     "sqlite3",
	"libsqlite3": "sqlite3",
	"openssh":    "ssh",
	"libcurl":    "curl",
	"python":     "python3",
}

// appleCVENormalizedCommandCarrierComponent folds an advisory component name or
// a candidate binary basename to one canonical token so the two can be compared.
func appleCVENormalizedCommandCarrierComponent(component string) string {
	component = strings.ToLower(strings.TrimSpace(component))
	component = strings.NewReplacer(" ", "", "-", "", "_", "").Replace(component)
	if component == "" {
		return ""
	}
	if alias, ok := appleCVECommandCarrierAliases[component]; ok {
		return alias
	}
	return component
}

// Evidence artifacts often include the commands used to inspect a mapped
// carrier. Those executables are provenance/oracle tooling, not CVE targets.
// Reject the stable Apple tool paths here so re-marking also repairs legacy
// target_images polluted by command transcripts.
func appleCVEInspectionToolPathToken(token string) bool {
	token = strings.TrimSpace(token)
	if appleCVEKnownCommandCarrierPathToken(token) {
		return false
	}
	switch token {
	case "/usr/bin/codesign", "/usr/bin/file", "/usr/bin/otool", "/usr/bin/shasum":
		return true
	}
	// Any interactive shell utility used to gather evidence is tooling, never a
	// CVE carrier. Observed poison: /bin/ls, /usr/bin/grep, /usr/bin/strings,
	// /usr/bin/nm scraped from the command transcript of a variant-map file.
	for _, dir := range []string{"/bin/", "/usr/bin/", "/opt/homebrew/bin/", "/usr/local/bin/"} {
		if strings.HasPrefix(token, dir) && !strings.Contains(strings.TrimPrefix(token, dir), "/") {
			return true
		}
	}
	return false
}

// Some Apple CVEs are carried by command-line programs in directories that
// also contain the inspection tools commonly scraped from evidence command
// transcripts. Keep this list deliberately narrow: these paths are known CVE
// products, while unlisted one-component /bin and /usr/bin paths remain denied
// as tooling unless a dedicated component mapping adds them here.
func appleCVEKnownCommandCarrierPathToken(token string) bool {
	switch strings.TrimSpace(token) {
	case "/bin/bash", "/bin/zsh", "/usr/bin/ssh", "/usr/bin/sudo", "/usr/bin/mddiagnose":
		return true
	default:
		return false
	}
}

// appleCVEDeniedVariantTargetToken hard-denies inputs that can never be a valid
// macOS arm64e variant target regardless of how they were harvested. The live
// /System/Library/KernelCollections/*.kc and /System/Library/Kernels/kernel are
// x86_64 artifacts on Apple Silicon hosts (see feedback-loop-optimizer skill:
// "Variant kernelcache inputs must be architecture-validated"); the supported
// kernel inputs are work/variant-kernel/<build>/** and IPSW-extracted caches.
func appleCVEDeniedVariantTargetToken(token string) bool {
	token = strings.TrimSpace(token)
	if strings.HasPrefix(token, "/System/Library/KernelCollections/") && strings.HasSuffix(strings.ToLower(token), ".kc") {
		return true
	}
	return token == "/System/Library/Kernels/kernel"
}

// appleCVELocalDirectoryToken rejects sweep-scope roots such as
// /System/Library/LaunchDaemons and space-truncated paths that happen to
// resolve to a directory. A directory is never a diffable image.
func appleCVELocalDirectoryToken(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" || !strings.HasPrefix(token, "/") {
		return false
	}
	info, err := os.Stat(token)
	if err != nil {
		return false
	}
	if !info.IsDir() {
		return false
	}
	// Bundles are legitimate carriers even though they are directories on disk.
	for _, suffix := range []string{".app", ".framework", ".bundle", ".xpc", ".dext", ".kext", ".appex", ".plugin"} {
		if strings.HasSuffix(token, suffix) {
			return false
		}
	}
	return true
}

// parseAppleCVETargetImagesFlag accepts the structured -target-images value as
// comma or newline separated entries so a hunter can paste a curated list.
func parseAppleCVETargetImagesFlag(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
	var out []string
	for _, field := range fields {
		if trimmed := strings.Trim(strings.TrimSpace(field), "\"'`"); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return uniqueNonEmptyStrings(out)
}

// validateAppleCVETargetImageOverride refuses a structured mapping that names a
// non-target. The override is authoritative, so a bad entry must be an explicit
// error the caller sees, never a silent drop that looks like it was accepted.
func validateAppleCVETargetImageOverride(tokens []string) error {
	return validateAppleCVETargetImageOverrideForComponent(tokens, "")
}

func validateAppleCVETargetImageOverrideForComponent(tokens []string, component string) error {
	var rejected []string
	for _, token := range tokens {
		switch {
		case appleCVEComponentCommandCarrierPathToken(token, component):
			continue
		case appleCVEDeniedVariantTargetToken(token):
			rejected = append(rejected, token+" (x86_64 live kernel artifact; use work/variant-kernel/<build>/** or an IPSW-extracted kernelcache)")
		case appleCVEInspectionToolPathToken(token):
			rejected = append(rejected, token+" (inspection tooling, not a CVE carrier)")
		case appleCVELocalDirectoryToken(token):
			rejected = append(rejected, token+" (directory, not a diffable image)")
		case !appleCVEConcreteTargetTokenForComponent(token, component):
			rejected = append(rejected, token+" (not a concrete Apple image or fileset identity)")
		}
	}
	if len(rejected) > 0 {
		return fmt.Errorf("-target-images rejected %d entr(y/ies): %s", len(rejected), strings.Join(rejected, "; "))
	}
	return nil
}

func appleCVENativeFilesetIdentity(token string) bool {
	token = strings.ToLower(strings.TrimSpace(token))
	if token == "com.apple.kernel" ||
		strings.HasPrefix(token, "com.apple.driver.") ||
		strings.HasPrefix(token, "com.apple.iokit.") ||
		strings.HasPrefix(token, "com.apple.filesystems.") {
		return true
	}
	if !strings.HasPrefix(token, "com.apple.") || len(token) == len("com.apple.") {
		return false
	}
	return !strings.ContainsAny(token, "/\\ ,\n\r\t")
}

func collectAppleCVEJSONLocationTokens(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for _, child := range x {
			collectAppleCVEJSONLocationTokens(child, out)
		}
	case []any:
		for _, child := range x {
			collectAppleCVEJSONLocationTokens(child, out)
		}
	case string:
		if appleCVEUsableLocation(x) {
			*out = append(*out, x)
		}
	}
}

func appleCVEConcretePathTokens(evidence string) []string {
	var out []string
	for _, line := range strings.Split(evidence, "\n") {
		// Polarity matters. A path quoted only to prove it is ABSENT is not a
		// target; harvesting it hands a downstream diff worker a nonexistent
		// image. Observed: dlopen failure transcripts naming
		// /usr/lib/libnetcore.dylib in a file whose thesis is that it does not
		// exist.
		if appleCVENegativePolarityLine(line) {
			continue
		}
		// Markdown evidence commonly labels a path before wrapping it in
		// backticks or quotes (for example, "Path: `/System/Applications/Image
		// Capture.app/...`"). Treat the delimiter as the path boundary so an
		// interior space cannot be mistaken for the end of the image name. Once
		// a delimited path is present, do not run the whitespace fallback on the
		// same line: that would persist both the complete path and a poisoned
		// truncated alias.
		if tokens := appleCVEDelimitedPathTokens(line); len(tokens) > 0 {
			out = append(out, tokens...)
			continue
		}
		// Whole-line extraction first so macOS paths containing spaces
		// ("QuickTime Player.app", "Setup Assistant.app") survive. Whitespace
		// tokenisation truncated them to non-existent paths.
		if token := appleCVEWholeLinePathToken(line); token != "" {
			out = append(out, token)
			continue
		}
		for _, match := range appleCVEConcretePathTokenPattern.FindAllStringSubmatch(line, -1) {
			if len(match) < 2 {
				continue
			}
			token := strings.Trim(match[1], " \t\r\n\"'`.,;:()[]{}<>")
			if appleCVEUsableLocation(token) {
				out = append(out, token)
			}
		}
	}
	return out
}

func appleCVEDelimitedPathTokens(line string) []string {
	var out []string
	for _, re := range appleCVEDelimitedPathTokenPatterns {
		for _, match := range re.FindAllStringSubmatch(line, -1) {
			if len(match) == 2 && appleCVEUsableLocation(match[1]) {
				out = append(out, match[1])
			}
		}
	}
	return uniqueNonEmptyStrings(out)
}

// appleCVENegativePolarityLine reports whether an evidence line asserts that the
// paths it names are absent, ruled out, or failed to load.
func appleCVENegativePolarityLine(line string) bool {
	low := strings.ToLower(line)
	for _, marker := range []string{
		"no such file",
		"does not exist",
		"doesn't exist",
		"not in dyld cache",
		"not in the dyld cache",
		"not present",
		"not_present",
		"absent",
		"ruled out",
		"dlopen(",
		"tried:",
		"image not found",
		"x86_64",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

// appleCVEWholeLinePathToken returns the full path when an evidence line is
// nothing but a path (optionally wrapped in markdown punctuation or a list
// bullet). This preserves interior spaces that whitespace tokenisation loses.
func appleCVEWholeLinePathToken(line string) string {
	token := strings.TrimSpace(line)
	token = strings.TrimLeft(token, "-*|> \t")
	token = strings.Trim(token, "`\"' \t|")
	token = strings.TrimRight(token, ".,;:")
	if !strings.HasPrefix(token, "/") {
		return ""
	}
	if strings.ContainsAny(token, "`\"'()[]{}<>") {
		return ""
	}
	if !appleCVEUsableLocation(token) {
		return ""
	}
	if _, err := os.Stat(token); err != nil {
		return ""
	}
	return token
}

func appleCVEEvidenceFileRefs(evidence, leadKey string) []string {
	var out []string
	var currentLeadRoot string
	for _, token := range appleCVEEvidenceTokens(evidence) {
		if root := appleCVELeadRootFromEvidenceToken(token); root != "" {
			currentLeadRoot = root
		}
		if appleCVEAbbreviatedEvidenceRefToken(token) {
			continue
		}
		if !appleCVELocalEvidenceRef(token) {
			continue
		}
		ref := token
		if appleCVEBareEvidenceFilenameToken(ref) {
			if currentLeadRoot == "" {
				if _, err := os.Stat(ref); err == nil {
					out = append(out, ref)
				}
				continue
			}
			resolved := ""
			for _, sub := range []string{"", "evidence", "notes", "disasm"} {
				candidate := filepath.Join(currentLeadRoot, sub, ref)
				if _, err := os.Stat(candidate); err == nil {
					resolved = candidate
					break
				}
			}
			if resolved != "" {
				out = append(out, resolved)
			}
			continue
		}
		if !filepath.IsAbs(ref) && !strings.HasPrefix(ref, "~/") && !strings.HasPrefix(ref, "work/") && currentLeadRoot != "" {
			for _, sub := range []string{"", "evidence", "notes", "disasm"} {
				candidate := filepath.Join(currentLeadRoot, sub, ref)
				if _, err := os.Stat(candidate); err == nil {
					ref = candidate
					break
				}
			}
		}
		out = append(out, ref)
	}
	out = uniqueNonEmptyStrings(out)
	return out
}

func appleCVEAbbreviatedEvidenceRefToken(token string) bool {
	token = strings.TrimSpace(token)
	return strings.HasPrefix(token, "/evidence/") ||
		strings.HasPrefix(token, "/notes/") ||
		strings.HasPrefix(token, "/disasm/")
}

func appleCVEBareEvidenceFilenameToken(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, `/\`) {
		return false
	}
	low := strings.ToLower(token)
	for _, suffix := range []string{".json", ".log", ".txt", ".ips", ".crash", ".trace", ".plist", ".md", ".zip"} {
		if strings.HasSuffix(low, suffix) {
			return true
		}
	}
	return false
}

// appleCVELeadRootFromEvidenceToken recognizes repo-root relative lead workspace
// paths like "work/leads/yield_foo/evidence/artifact.txt" and returns the lead
// workspace root. This lets subsequent bare filenames or "evidence/..." paths in
// the same evidence prose resolve against that workspace instead of the current
// working directory.
func appleCVELeadRootFromEvidenceToken(token string) string {
	token = strings.TrimSpace(token)
	const prefix = "work/leads/"
	if !strings.HasPrefix(token, prefix) {
		return ""
	}
	rest := token[len(prefix):]
	idx := strings.Index(rest, "/")
	if idx < 0 {
		return ""
	}
	dir := rest[:idx]
	if dir == "" {
		return ""
	}
	root := filepath.Join(prefix, dir)
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return ""
	}
	return root
}

// appleCVERowBlocksDiff is the row-level variant-diff blocker gate. The TYPED
// diff_blocker_code decides when the producer stated one; only unstated rows
// fall back to scanning evidence prose. Before this split, a completed mapping
// whose evidence merely MENTIONED a downstream gap ("blocker=", "no exact",
// "missing input", ...) was demoted needs-diff -> deferred by the audit pass and
// vanished from `apple-cves leads -status needs-diff`, which is what generated
// the recurring "apple-cves mark/query persistence defect" source requests.
func appleCVERowBlocksDiff(row intelligence.AppleCVEMatrixRow) bool {
	if intelligence.AppleCVEBlockerCodeStated(row.DiffBlockerCode) {
		return intelligence.AppleCVEBlockerCodeBlocksDiff(row.DiffBlockerCode)
	}
	// Scope the PROSE fallback to rows that are NOT yet certified. A row whose
	// status is `diffed` already carries the completed analysis, and that
	// analysis is a technical document: matching the blocker vocabulary against
	// it demoted finished diffs out of appleCVEVariantTriageReady, so the
	// exploitability-triage lane never saw them. Structured signals still
	// decide: the typed diff_blocker_code above, then the artifact's own
	// structured admission block.
	if strings.EqualFold(strings.TrimSpace(row.Status), "diffed") {
		return appleCVEEvidenceStructurallyBlocksDiff(row.DiffEvidence, row.LeadKey)
	}
	return appleCVEEvidenceBlocksDiff(row.DiffEvidence, row.LeadKey)
}

// appleCVEEvidenceStructurallyBlocksDiff answers the blocker question from
// STRUCTURED artifact admission alone: a referenced diff artifact whose own
// `appleCVEStructuredDiffAdmission` block is complete and declares a blocker.
// It never consults the free-text vocabulary, so it is the predicate a
// certified `diffed` row/mark is allowed to be judged by.
func appleCVEEvidenceStructurallyBlocksDiff(evidence, leadKey string) bool {
	for _, ref := range appleCVEEvidenceBlockerFileRefs(evidence) {
		path := appleCVEResolveEvidenceRef(ref, leadKey)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if complete, blocked := appleCVEStructuredDiffAdmission(path, data); complete {
			return blocked
		}
	}
	return false
}

func appleCVEEvidenceBlocksDiff(evidence, leadKey string) bool {
	if intelligence.AppleCVEEvidenceBlocksDiff(evidence) {
		return true
	}
	for _, ref := range appleCVEEvidenceBlockerFileRefs(evidence) {
		path := appleCVEResolveEvidenceRef(ref, leadKey)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if complete, blocked := appleCVEStructuredDiffAdmission(path, data); complete {
			return blocked
		}
		if appleCVETextEvidenceAdmitsReadyVariantInputs(string(data)) {
			continue
		}
		if intelligence.AppleCVEEvidenceBlocksDiff(string(data)) {
			return true
		}
	}
	return false
}

func appleCVETextEvidenceAdmitsReadyVariantInputs(text string) bool {
	low := strings.ToLower(text)
	if !strings.Contains(low, "exact admitted variant inputs") &&
		!strings.Contains(low, "diff_inputs_ready") &&
		!strings.Contains(low, "exact staged variant inputs are cache-ready") {
		return false
	}
	for _, explicitBlocker := range []string{"blocker=", "diff blocked", "cannot diff", "can't diff"} {
		if strings.Contains(low, explicitBlocker) {
			return false
		}
	}
	return len(appleCVEReadyVariantInputBuilds(text)) >= 2
}

func appleCVEReadyVariantInputBuilds(text string) []string {
	builds := map[string]bool{}
	for _, token := range appleCVEConcretePathTokens(text) {
		if build, ok := appleCVEReadyVariantInputBuild(token); ok {
			builds[build] = true
		}
	}
	out := make([]string, 0, len(builds))
	for build := range builds {
		out = append(out, build)
	}
	sort.Strings(out)
	return out
}

func appleCVEReadyVariantInputBuild(token string) (string, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	if strings.Contains(strings.ToLower(token), "dyld_shared_cache") {
		if !appleCVEMacOSDyldCacheComplete(token) {
			return "", false
		}
		return appleCVEVariantInputBuildFromPath(token), true
	}
	if strings.HasPrefix(token, "work/variant-kernel/") {
		info, err := os.Stat(token)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return "", false
		}
		return appleCVEVariantInputBuildFromPath(token), true
	}
	return "", false
}

func appleCVEVariantInputBuildFromPath(path string) string {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if build, _, ok := strings.Cut(part, "__"); ok && build != "" {
			return build
		}
	}
	return ""
}

// appleCVEStructuredDiffAdmission gives a complete machine-readable diff
// artifact authority over incidental prose. Legacy text evidence still uses the
// conservative blocker matcher, while structured artifacts must declare a
// current blocker explicitly instead of being rejected for phrases such as
// "exact vulnerable-to-fixed pair".
func appleCVEStructuredDiffAdmission(path string, data []byte) (complete, blocked bool) {
	if strings.ToLower(filepath.Ext(path)) != ".json" {
		return false, false
	}
	var artifact struct {
		MappedBinary     string          `json:"mapped_binary"`
		ChangedLeaf      string          `json:"changed_leaf"`
		BuildPair        json.RawMessage `json:"build_pair"`
		SemanticDiff     json.RawMessage `json:"semantic_diff"`
		TrustedFields    []string        `json:"trusted_fields"`
		RuntimeReachPlan json.RawMessage `json:"runtime_reach_plan"`
		Blocker          json.RawMessage `json:"blocker"`
	}
	if err := json.Unmarshal(data, &artifact); err != nil {
		return false, false
	}
	complete = strings.TrimSpace(artifact.MappedBinary) != "" &&
		strings.TrimSpace(artifact.ChangedLeaf) != "" &&
		len(artifact.BuildPair) > 0 && string(artifact.BuildPair) != "null" &&
		len(artifact.SemanticDiff) > 0 && string(artifact.SemanticDiff) != "null" &&
		len(artifact.TrustedFields) > 0 &&
		len(artifact.RuntimeReachPlan) > 0 && string(artifact.RuntimeReachPlan) != "null"
	if !complete {
		return false, false
	}
	blocked = len(artifact.Blocker) > 0 && string(artifact.Blocker) != "null" && string(artifact.Blocker) != "{}"
	return complete, blocked
}

func appleCVEEvidenceBlockerFileRefs(evidence string) []string {
	var out []string
	for _, token := range appleCVEEvidenceTokens(evidence) {
		if appleCVETextEvidenceRefToken(token) {
			out = append(out, token)
		}
	}
	return uniqueNonEmptyStrings(out)
}

func appleCVETextEvidenceRefToken(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, "*?[]") || !appleCVELocalEvidenceRefToken(token) {
		return false
	}
	low := strings.ToLower(token)
	textSuffixes := []string{".json", ".log", ".txt", ".trace", ".plist", ".md"}
	hasTextSuffix := false
	for _, suffix := range textSuffixes {
		if strings.HasSuffix(low, suffix) {
			hasTextSuffix = true
			break
		}
	}
	if !hasTextSuffix {
		return false
	}
	path := token
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, strings.TrimPrefix(path, "~/"))
		}
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() <= 1<<20
}

func appleCVEEvidenceTokens(evidence string) []string {
	fields := strings.FieldsFunc(evidence, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', '"', '\'', '`', ',', ';', '(', ')', '[', ']', '{', '}', '<', '>', '|', '=', ':':
			return true
		default:
			return false
		}
	})
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		field = strings.Trim(field, " \t\r\n\"'`.,;()[]{}<>")
		if field != "" {
			out = append(out, field)
		}
	}
	return out
}

func appleCVEUsableLocation(token string) bool {
	token = strings.TrimSpace(token)
	low := strings.ToLower(token)
	if token == "" || strings.ContainsAny(token, "*?[]") || appleCVEEvidenceBlocksDiff(token, "") {
		return false
	}
	if strings.HasPrefix(token, "work/variant-kernel/") {
		return strings.Contains(low, "kernelcache")
	}
	if strings.HasPrefix(token, "work/variant-diff/") {
		return strings.Contains(low, "dyld_shared_cache") || strings.Contains(low, ".json")
	}
	if appleCVENativeFilesetIdentity(token) {
		return true
	}
	if appleCVEXcodeProductPathToken(token) {
		return true
	}
	return strings.HasPrefix(token, "/System/") ||
		strings.HasPrefix(token, "/usr/") ||
		strings.HasPrefix(token, "/bin/") ||
		strings.HasPrefix(token, "/sbin/")
}

func appleCVELocalEvidenceRef(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" || appleCVEUsableLocation(token) && !strings.HasPrefix(token, "/Users/") {
		return false
	}
	return appleCVELocalEvidenceRefToken(token)
}

func appleCVELocalEvidenceRefToken(token string) bool {
	token = strings.TrimSpace(token)
	low := strings.ToLower(token)
	if token == "" {
		return false
	}
	prefixes := []string{"~/", "./", "../", "/Users/", "/tmp/", "/private/tmp/", "/var/", "work/", "data/", "evidence/", "reports/", "submissions/", "logs/"}
	for _, prefix := range prefixes {
		if strings.HasPrefix(token, prefix) {
			return true
		}
	}
	suffixes := []string{".json", ".log", ".txt", ".ips", ".crash", ".trace", ".plist", ".md", ".zip"}
	for _, suffix := range suffixes {
		if strings.HasSuffix(low, suffix) {
			return true
		}
	}
	return false
}

func appleCVEFileRefExists(ref, leadKey string) bool {
	_, err := os.Stat(appleCVEResolveEvidenceRef(ref, leadKey))
	return err == nil
}

// appleCVEResolveEvidenceRef resolves an evidence path for validation/audit.
// Absolute paths and ~/ expansions are used as-is. Relative paths are first
// tried from the current working directory; if absent and a lead key is known,
// they are resolved against that lead's workspace root. This fixes the common
// case where an apple-cve row stores an evidence file as "evidence/artifact.txt"
// relative to the lead workspace (e.g.
// work/leads/yield_apple-cve-.../evidence/artifact.txt) instead of a repo-root
// path, which previously caused false "missing-evidence-ref" audit errors.
//
// The apple-cve ledger often strips the producer prefix from the lead key (e.g.
// "apple-cve-cve-2026-..."), while the actual workspace was created by the
// yield queue with a "yield:" prefix ("yield:apple-cve-cve-2026-..."). We
// therefore try both keys when resolving a relative ref.
func appleCVEResolveEvidenceRef(ref, leadKey string) string {
	ref = strings.TrimSpace(ref)
	if strings.HasPrefix(ref, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			ref = filepath.Join(home, strings.TrimPrefix(ref, "~/"))
		}
		return appleCVEResolveExistingOrRetiredSourceRequestRef(ref)
	}
	if filepath.IsAbs(ref) {
		return appleCVEResolveExistingOrRetiredSourceRequestRef(ref)
	}
	if _, err := os.Stat(ref); err == nil {
		return ref
	}
	if resolved := appleCVERetiredSourceRequestEvidenceRef(ref); resolved != "" {
		if _, err := os.Stat(resolved); err == nil {
			return resolved
		}
	}
	if leadKey == "" {
		return ref
	}
	for _, key := range appleCVECandidateLeadKeys(leadKey) {
		root := appleCVELeadEvidenceRoot(key)
		if root == "" {
			continue
		}
		candidate := filepath.Join(root, ref)
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return ref
}

func appleCVEResolveExistingOrRetiredSourceRequestRef(ref string) string {
	if _, err := os.Stat(ref); err == nil {
		return ref
	}
	if resolved := appleCVERetiredSourceRequestEvidenceRef(ref); resolved != "" {
		if _, err := os.Stat(resolved); err == nil {
			return resolved
		}
	}
	return ref
}

func appleCVERetiredSourceRequestEvidenceRef(ref string) string {
	clean := filepath.Clean(strings.TrimSpace(ref))
	if clean == "." {
		return ""
	}
	slash := filepath.ToSlash(clean)
	const relPrefix = "work/overseer-source-requests/"
	if strings.HasPrefix(slash, relPrefix) {
		suffix := strings.TrimPrefix(slash, relPrefix)
		if suffix == "" || strings.HasPrefix(suffix, "resolved/") || strings.Contains(suffix, "/") {
			return ""
		}
		return filepath.FromSlash(relPrefix + "resolved/" + suffix)
	}
	const absMarker = "/work/overseer-source-requests/"
	if idx := strings.LastIndex(slash, absMarker); idx >= 0 {
		suffix := slash[idx+len(absMarker):]
		if suffix == "" || strings.HasPrefix(suffix, "resolved/") || strings.Contains(suffix, "/") {
			return ""
		}
		return filepath.FromSlash(slash[:idx+len(absMarker)] + "resolved/" + suffix)
	}
	return ""
}

func appleCVECandidateLeadKeys(leadKey string) []string {
	leadKey = strings.TrimSpace(leadKey)
	candidates := []string{leadKey}
	if !strings.HasPrefix(leadKey, "yield:") {
		candidates = append(candidates, "yield:"+leadKey)
	}
	return candidates
}

func appleCVELeadEvidenceRoot(leadKey string) string {
	info, err := learning.LeadWorkspaceForKey(leadKey)
	if err != nil {
		return ""
	}
	return info.Root
}

func nonEmptyStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func uniqueNonEmptyStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func uniqueLowerStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func appleCVERecallBlock(limit int) string {
	store, err := intelligence.NewAppleCVEStore(intelDBPath())
	if err != nil {
		return ""
	}
	defer store.Close()
	ctx := context.Background()
	summary, err := store.Summary(ctx)
	if err != nil || summary.Rows == 0 {
		return ""
	}
	fetchLimit := limit
	if fetchLimit > 0 {
		fetchLimit *= 4
	}
	rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{Product: "macOS", Status: "needs-diff", Limit: fetchLimit})
	if err != nil {
		return ""
	}
	rows = dedupeAppleCVELeadRows(rows, limit)
	var b strings.Builder
	fmt.Fprintf(&b, "\nAPPLE CVE VARIANT MATRIX — rows=%d statuses=%v products=%v\n", summary.Rows, summary.Statuses, summary.Products)
	if len(rows) == 0 {
		b.WriteString("(no macOS Apple CVE rows currently need diff)\n")
		return b.String()
	}
	b.WriteString("Top macOS Apple CVE rows needing variant diff:\n")
	for _, r := range rows {
		bugs := strings.Join(r.BugzillaIDs, ",")
		fmt.Fprintf(&b, "- %s %s %s %q priority=%.0f lead=%s bugs=%s images=%s\n",
			r.CVEID, r.ReleaseName, r.Component, r.Impact, r.Priority, r.LeadKey, bugs, strings.Join(r.TargetImages, ","))
	}
	b.WriteString("Run: ./bin/appleworm-mem apple-cves leads -status needs-diff -n 20\n")
	return b.String()
}

func dedupeAppleCVELeadRows(rows []intelligence.AppleCVEMatrixRow, limit int) []intelligence.AppleCVEMatrixRow {
	seen := map[string]bool{}
	out := make([]intelligence.AppleCVEMatrixRow, 0, len(rows))
	for _, row := range rows {
		key := strings.ToLower(row.CVEID + "|" + row.Product + "|" + row.Version + "|" + row.Component)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, row)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func emitJSON(v any) {
	out, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(out))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "..."
}

// validateAppleCVERequiredPairFlags enforces that a typed variant pair is
// stated completely and against a specific row. A half-stated pair, or one
// attached to a bulk (-cve/-product) mark, cannot be turned into a staging
// action, so it is rejected at the CLI rather than written as unusable demand.
//
// It ALSO enforces the converse, which is the defect that kept the typed
// staging queue empty: `-blocker missing-pair` is the producer stating "this
// row cannot be diffed until a pair is staged", but the pair flags were
// optional, so a row could park on that blocker without ever naming the two
// builds. Measured on the live ledger: `apple-cves variant-demand -json`
// reported demand_rows=0 while 30 matrix rows sat deferred/blocked and 26
// markdown files under work/overseer-source-requests/ asked a human to stage
// pairs by prose. Those markdown asks name a tracked path, so they classify
// `unfixed` forever and no git oracle can ever retire them. Requiring the pair
// at the point the blocker is declared is what turns that prose backlog into
// the deduplicated, priority-ranked queue the stager already knows how to read.
//
// The guard fails CLOSED and only on the one code that means "waiting for a
// pair": missing-input, extraction, cache-miss and none are untouched, because
// no pair identity would make them stageable.
func validateAppleCVERequiredPairFlags(lead, oldSide, newSide, blockerCode string) error {
	oldSide = strings.TrimSpace(oldSide)
	newSide = strings.TrimSpace(newSide)
	if strings.TrimSpace(blockerCode) == intelligence.AppleCVEBlockerMissingPair {
		if strings.TrimSpace(lead) == "" {
			return fmt.Errorf("-blocker %s requires -lead: variant demand is recorded per row", intelligence.AppleCVEBlockerMissingPair)
		}
		if oldSide == "" || newSide == "" {
			return fmt.Errorf("-blocker %s requires -required-pair-old and -required-pair-new as <version>/<build> (e.g. -required-pair-old 15.6.1/24G90 -required-pair-new 15.7/24G222): the row's fix version has no derivable same-line pair in the variant chain, and an unnamed pair cannot be staged and is invisible to 'apple-cves variant-demand'", intelligence.AppleCVEBlockerMissingPair)
		}
	}
	if oldSide == "" && newSide == "" {
		return nil
	}
	if oldSide == "" || newSide == "" {
		return fmt.Errorf("-required-pair-old and -required-pair-new must be given together")
	}
	if strings.TrimSpace(lead) == "" {
		return fmt.Errorf("-required-pair-old/-required-pair-new require -lead: demand is recorded per row")
	}
	if _, _, err := intelligence.ParseAppleCVEVariantPairSide(oldSide); err != nil {
		return fmt.Errorf("-required-pair-old: %w", err)
	}
	if _, _, err := intelligence.ParseAppleCVEVariantPairSide(newSide); err != nil {
		return fmt.Errorf("-required-pair-new: %w", err)
	}
	return nil
}

// appleCVEMissReviewAlreadyApplied reports whether the row's stored miss review
// already carries exactly the status, root cause, APPLEWORM change, evidence and
// prescribed obligation the actuator would write.
func appleCVEMissReviewAlreadyApplied(row intelligence.AppleCVEMatrixRow, status, rootCause, applewormChange, evidence, ledgerPath, matchKey string) bool {
	if !strings.EqualFold(strings.TrimSpace(row.MissReviewStatus), strings.TrimSpace(status)) ||
		strings.TrimSpace(row.MissReviewRootCause) != strings.TrimSpace(rootCause) ||
		strings.TrimSpace(row.MissReviewAPPLEWORMChange) != strings.TrimSpace(applewormChange) ||
		strings.TrimSpace(row.MissReviewEvidence) != strings.TrimSpace(evidence) {
		return false
	}
	storedPath, storedKey := "", ""
	if row.PrescribedDurableFix != nil {
		storedPath = strings.TrimSpace(row.PrescribedDurableFix.LedgerPath)
		storedKey = strings.TrimSpace(row.PrescribedDurableFix.MatchKey)
	}
	return storedPath == strings.TrimSpace(ledgerPath) && storedKey == strings.TrimSpace(matchKey)
}
