package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

type appleCVEResearchFeedSyncOptions struct {
	Product      string
	Status       string
	Limit        int
	ManifestPath string
	LedgerPath   string
	SourceURL    string
	LockTimeout  time.Duration
}

func syncAppleCVEResearchIntelFeed(ctx context.Context, store *intelligence.AppleCVEStore, opts appleCVEResearchFeedSyncOptions) (*intelligence.ResearchIntelFeedIngestResult, error) {
	if store == nil {
		return nil, fmt.Errorf("apple CVE store is nil")
	}
	if strings.TrimSpace(opts.Product) == "" {
		opts.Product = "all"
	}
	if strings.TrimSpace(opts.Status) == "" {
		opts.Status = "all"
	}
	if strings.TrimSpace(opts.ManifestPath) == "" {
		opts.ManifestPath = researchIntelManifestPath()
	}
	if strings.TrimSpace(opts.LedgerPath) == "" {
		opts.LedgerPath = researchIntelRefreshLedgerPath()
	}
	if opts.LockTimeout <= 0 {
		opts.LockTimeout = researchIntelLockTimeout()
	}
	var result *intelligence.ResearchIntelFeedIngestResult
	err := intelligence.WithResearchIntelStoreLock(opts.ManifestPath, opts.LockTimeout, func() error {
		manifest, err := loadResearchIntelManifestForUpdate(opts.ManifestPath)
		if err != nil {
			return err
		}
		ledger, err := loadResearchIntelRefreshLedgerForUpdate(opts.LedgerPath)
		if err != nil {
			return err
		}
		rows, err := store.Matrix(ctx, intelligence.AppleCVEQuery{
			Product:     opts.Product,
			Status:      opts.Status,
			Limit:       opts.Limit,
			NewestFirst: true,
		})
		if err != nil {
			return err
		}
		result = intelligence.AppleCVEResearchIntelFromRows(rows, intelligence.AppleCVEResearchIntelOptions{
			SourceURL: opts.SourceURL,
			Product:   opts.Product,
		})
		if len(result.Sources) != 1 || len(result.Ledger.Entries) != 1 {
			return fmt.Errorf("apple CVE research feed produced invalid source/ledger shape")
		}
		// MERGE, not replace: this generator emits a WINDOW over the CVE store, so a
		// windowed or partially-populated sync must never delete cues derived from rows
		// outside that window.
		// Rows examined this pass that no longer qualify (e.g. miss_review_status closed)
		// retire their untouched cues; rows outside the window are never retired.
		// Capture the churn instead of discarding it. The merge counts what it actually
		// rewrote; throwing them away made every pass look identical to a no-op pass, so a
		// projection that had stopped being scheduled produced no visible signal.
		updated, added, retired, err := manifest.MergeGeneratedSourceRetiring(result.Sources[0], result.NewCues, result.RetiredCueIDs)
		if err != nil {
			return err
		}
		result.CuesUpdated = updated
		result.CuesAdded = added
		result.CuesRetired = retired
		if err := ledger.UpsertRow(result.Ledger.Entries[0]); err != nil {
			return err
		}
		if err := intelligence.SaveResearchIntel(opts.ManifestPath, manifest); err != nil {
			return err
		}
		return intelligence.SaveResearchIntelRefreshLedger(opts.LedgerPath, ledger)
	})
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("apple CVE research feed did not run")
	}
	return result, nil
}

func loadResearchIntelManifestForUpdate(path string) (*intelligence.ResearchIntelManifest, error) {
	manifest, err := intelligence.LoadResearchIntel(path)
	if err == nil {
		return manifest, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return intelligence.EmptyResearchIntelManifest(), nil
	}
	return nil, err
}

func loadResearchIntelRefreshLedgerForUpdate(path string) (*intelligence.ResearchIntelRefreshLedger, error) {
	ledger, err := intelligence.LoadResearchIntelRefreshLedger(path)
	if err == nil {
		return ledger, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return intelligence.EmptyResearchIntelRefreshLedger(), nil
	}
	return nil, err
}

func researchIntelLockTimeout() time.Duration {
	value := strings.TrimSpace(os.Getenv("APPLEWORM_RESEARCH_INTEL_LOCK_TIMEOUT_SEC"))
	if value == "" {
		return 20 * time.Second
	}
	if d, err := time.ParseDuration(value); err == nil {
		return d
	}
	if n, err := strconv.Atoi(value); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return 20 * time.Second
}
