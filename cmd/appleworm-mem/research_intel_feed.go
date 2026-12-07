package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// cmdResearchIntelFeed fetches configured RSS/Atom feeds or single HTML pages
// and turns them into pending ResearchIntelCue candidates.
func cmdResearchIntelFeed(args []string, manifest *intelligence.ResearchIntelManifest) {
	fs := flag.NewFlagSet("research-intel feed", flag.ExitOnError)
	sourceKind := fs.String("source", "external", "feed source: external|apple-cves")
	configPath := fs.String("config", intelligence.DefaultAppleResearchFeedsPath, "feed config JSON path")
	outPath := fs.String("out", "", "write pending cue manifest to this path")
	ledgerPath := fs.String("ledger", "", "write refresh ledger to this path")
	product := fs.String("product", "all", "product filter for -source apple-cves")
	status := fs.String("status", "all", "matrix status filter for -source apple-cves")
	limit := fs.Int("n", 0, "maximum rows for -source apple-cves (0 = all)")
	minScore := fs.Float64("min-score", 20, "minimum feed score to keep a cue")
	dryRun := fs.Bool("dry-run", false, "print cues but do not write files")
	merge := fs.Bool("merge", false, "append new cues/sources to the research-intel manifest and record the fetch in the refresh ledger (scheduled discovery path)")
	jsonOut := fs.Bool("json", false, "emit JSON to stdout")
	_ = fs.Parse(args)

	if strings.EqualFold(strings.TrimSpace(*sourceKind), "apple-cves") {
		store, err := intelligence.NewAppleCVEStore(intelDBPath())
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel feed apple-cves:", err)
			os.Exit(1)
		}
		defer store.Close()
		if *dryRun {
			rows, err := store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: *product, Status: *status, Limit: *limit, NewestFirst: true})
			if err != nil {
				fmt.Fprintln(os.Stderr, "research-intel feed apple-cves:", err)
				os.Exit(1)
			}
			result := intelligence.AppleCVEResearchIntelFromRows(rows, intelligence.AppleCVEResearchIntelOptions{Product: *product})
			pending := intelligence.ResearchIntelManifest{
				Version:   "1",
				UpdatedAt: time.Now().UTC().Format(time.RFC3339),
				Sources:   result.Sources,
				Cues:      result.NewCues,
			}
			if *jsonOut {
				emitJSON(pending)
				return
			}
			printResearchIntelFeedResult(result, pending)
			return
		}
		result, err := syncAppleCVEResearchIntelFeed(context.Background(), store, appleCVEResearchFeedSyncOptions{
			Product: *product,
			Status:  *status,
			Limit:   *limit,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel feed apple-cves:", err)
			os.Exit(1)
		}
		if *jsonOut {
			emitJSON(result)
			return
		}
		fmt.Printf("research-intel feed apple-cves: rows_seen=%d emitted=%d cues_added=%d cues_updated=%d cues_retired=%d unclassified=%d -> %s\n",
			result.RowsSeen, len(result.NewCues), result.CuesAdded, result.CuesUpdated, result.CuesRetired, result.Unclassified, researchIntelManifestPath())
		return
	}

	cfg, err := intelligence.LoadResearchIntelFeedConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "research-intel feed:", err)
		os.Exit(1)
	}

	if *merge {
		merged, err := mergeResearchIntelFeed(context.Background(), cfg, *minScore, researchIntelManifestPath(), researchIntelRefreshLedgerPath(), researchIntelLockTimeout())
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel feed:", err)
			os.Exit(1)
		}
		for _, e := range merged.Errors {
			fmt.Fprintln(os.Stderr, "research-intel feed warning:", e)
		}
		if *jsonOut {
			emitJSON(merged)
		} else {
			fmt.Printf("research-intel feed merge: fetched=%d items=%d sources_added=%d cues_added=%d errors=%d\n",
				merged.SourcesFetched, merged.ItemsSeen, merged.SourcesAdded, merged.CuesAdded, len(merged.Errors))
		}
		// Every configured source failing is a broken discovery lane, not an empty pass.
		if merged.SourcesFetched == 0 && len(merged.Errors) > 0 {
			os.Exit(1)
		}
		return
	}

	ingester := intelligence.NewResearchIntelFeedIngester()
	ingester.MinScore = *minScore
	ingester.ExistingCueURLs = researchIntelExistingCueURLs(manifest)

	result, err := ingester.Ingest(context.Background(), cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "research-intel feed:", err)
		os.Exit(1)
	}

	pending := intelligence.ResearchIntelManifest{
		Version:   "1",
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Sources:   feedSourcesToManifestSources(cfg.Sources),
		Cues:      result.NewCues,
	}

	if len(result.Errors) > 0 {
		for _, e := range result.Errors {
			fmt.Fprintln(os.Stderr, "research-intel feed warning:", e)
		}
	}

	switch {
	case *dryRun:
		if *jsonOut {
			emitJSON(pending)
			return
		}
		printResearchIntelFeedResult(result, pending)
	case *outPath != "":
		raw, err := json.MarshalIndent(pending, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "research-intel feed:", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outPath, append(raw, '\n'), 0o640); err != nil {
			fmt.Fprintln(os.Stderr, "research-intel feed:", err)
			os.Exit(1)
		}
		if *ledgerPath != "" {
			lraw, err := json.MarshalIndent(result.Ledger, "", "  ")
			if err != nil {
				fmt.Fprintln(os.Stderr, "research-intel feed:", err)
				os.Exit(1)
			}
			if err := os.WriteFile(*ledgerPath, append(lraw, '\n'), 0o640); err != nil {
				fmt.Fprintln(os.Stderr, "research-intel feed:", err)
				os.Exit(1)
			}
		}
		fmt.Printf("research-intel feed: %d cues from %d sources -> %s\n", len(result.NewCues), result.SourcesFetched, *outPath)
	default:
		if *jsonOut {
			emitJSON(pending)
			return
		}
		printResearchIntelFeedResult(result, pending)
	}
}

type researchIntelFeedMergeResult struct {
	SourcesFetched int      `json:"sources_fetched"`
	ItemsSeen      int      `json:"items_seen"`
	SourcesAdded   int      `json:"sources_added"`
	CuesAdded      int      `json:"cues_added"`
	CueIDs         []string `json:"cue_ids,omitempty"`
	Errors         []string `json:"errors,omitempty"`
}

// mergeResearchIntelFeed is the scheduled discovery path. Network fetches run OUTSIDE the
// research-intel store lock (a slow source must not block hunters marking cues); the lock is
// held only to reload the manifest, re-dedupe against it, append, and save. Only sources that
// were actually fetched gain a manifest entry or ledger row.
func mergeResearchIntelFeed(ctx context.Context, cfg *intelligence.ResearchIntelFeedConfig, minScore float64, manifestPath, ledgerPath string, lockTimeout time.Duration) (researchIntelFeedMergeResult, error) {
	var out researchIntelFeedMergeResult
	snapshot, err := loadResearchIntelManifestForUpdate(manifestPath)
	if err != nil {
		return out, err
	}
	ingester := intelligence.NewResearchIntelFeedIngester()
	ingester.MinScore = minScore
	ingester.ExistingCueURLs = researchIntelExistingCueURLs(snapshot)
	result, err := ingester.Ingest(ctx, cfg)
	if err != nil {
		return out, err
	}
	out.SourcesFetched, out.ItemsSeen, out.Errors = result.SourcesFetched, result.ItemsSeen, result.Errors

	fetched := map[string]bool{}
	for _, row := range result.Ledger.Entries {
		fetched[strings.TrimSpace(row.SourceID)] = true
	}
	var sources []intelligence.ResearchIntelFeedSource
	for _, source := range cfg.Sources {
		if fetched[strings.TrimSpace(source.ID)] {
			sources = append(sources, source)
		}
	}
	err = intelligence.WithResearchIntelStoreLock(manifestPath, lockTimeout, func() error {
		manifest, err := loadResearchIntelManifestForUpdate(manifestPath)
		if err != nil {
			return err
		}
		ledger, err := loadResearchIntelRefreshLedgerForUpdate(ledgerPath)
		if err != nil {
			return err
		}
		seen := researchIntelExistingCueURLs(manifest)
		cues := make([]intelligence.ResearchIntelCue, 0, len(result.NewCues))
		for _, cue := range result.NewCues {
			if len(cue.URLs) > 0 && seen[strings.TrimSpace(cue.URLs[0])] {
				continue
			}
			cues = append(cues, cue)
		}
		sourcesAdded, cuesAdded, err := manifest.AppendFeedCues(feedSourcesToManifestSources(sources), cues)
		if err != nil {
			return err
		}
		if err := ledger.MergeFeedRows(result.Ledger.Entries); err != nil {
			return err
		}
		if err := intelligence.SaveResearchIntel(manifestPath, manifest); err != nil {
			return err
		}
		if err := intelligence.SaveResearchIntelRefreshLedger(ledgerPath, ledger); err != nil {
			return err
		}
		out.SourcesAdded, out.CuesAdded = sourcesAdded, cuesAdded
		for _, cue := range cues {
			out.CueIDs = append(out.CueIDs, cue.ID)
		}
		return nil
	})
	return out, err
}

func researchIntelExistingCueURLs(manifest *intelligence.ResearchIntelManifest) map[string]bool {
	seen := map[string]bool{}
	if manifest == nil {
		return seen
	}
	for _, cue := range manifest.Cues {
		for _, u := range cue.URLs {
			u = strings.TrimSpace(u)
			if u != "" {
				seen[u] = true
			}
		}
	}
	return seen
}

func feedSourcesToManifestSources(sources []intelligence.ResearchIntelFeedSource) []intelligence.ResearchIntelSource {
	out := make([]intelligence.ResearchIntelSource, 0, len(sources))
	for _, s := range sources {
		typ := strings.TrimSpace(s.ManifestType)
		if typ == "" {
			typ = s.Type
		}
		out = append(out, intelligence.ResearchIntelSource{
			ID:      s.ID,
			Name:    s.Name,
			URL:     s.URL,
			Type:    typ,
			Trust:   s.Trust,
			Refresh: s.Refresh,
			Tags:    s.Tags,
			Notes:   s.Notes,
		})
	}
	return out
}

func printResearchIntelFeedResult(result *intelligence.ResearchIntelFeedIngestResult, pending intelligence.ResearchIntelManifest) {
	fmt.Printf("research-intel feed: fetched %d source(s), saw %d item(s), produced %d new cue(s)\n",
		result.SourcesFetched, result.ItemsSeen, len(result.NewCues))
	for _, cue := range pending.Cues {
		yield := researchIntelBountyYield(cue)
		fmt.Printf("- %s (tier=%s score=%.0f) %s\n", cue.ID, yield.Tier, cue.Priority, cue.Title)
		fmt.Printf("  component=%q class=%q boundary=%q\n", cue.Component, cue.BugClass, cue.Boundary)
		if len(cue.URLs) > 0 {
			fmt.Printf("  url: %s\n", strings.Join(cue.URLs, " "))
		}
	}
}
