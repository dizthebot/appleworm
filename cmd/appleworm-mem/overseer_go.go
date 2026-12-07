package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
)

type goOverseerStepResult struct {
	Scanned  int                  `json:"scanned"`
	Executed int                  `json:"executed"`
	Skipped  int                  `json:"skipped"`
	Results  []yieldExecuteResult `json:"results,omitempty"`
	Errors   []string             `json:"errors,omitempty"`
}

type yieldNextExecutor func(context.Context, yieldNextItem, bool, io.Writer, io.Writer) (yieldExecuteResult, error)

func cmdOverseer(args []string) {
	sub := "run"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	switch sub {
	case "run":
		fs := flag.NewFlagSet("overseer run", flag.ExitOnError)
		limit := fs.Int("n", 8, "queue rows to scan")
		workers := fs.Int("workers", 2, "typed intent worker goroutines")
		once := fs.Bool("once", false, "run one queue scan and exit")
		dryRun := fs.Bool("dry-run", false, "derive and validate typed intents without executing")
		jsonOut := fs.Bool("json", false, "emit JSON")
		interval := fs.Duration("interval", 5*time.Minute, "sleep between scans when not -once")
		_ = fs.Parse(args)
		for {
			items := yieldNextItems(yieldNextOptions{
				Limit:       *limit,
				MinReward:   100000,
				StaleDays:   3,
				PackageRoot: "submissions",
				Autonomous:  true,
			})
			result := goOverseerRunItems(context.Background(), items, *workers, *dryRun, executeYieldNextItem, os.Stdout, os.Stderr)
			if *jsonOut {
				emitJSON(result)
			} else {
				fmt.Printf("overseer scanned=%d executed=%d skipped=%d errors=%d\n", result.Scanned, result.Executed, result.Skipped, len(result.Errors))
				for _, r := range result.Results {
					fmt.Printf("executed kind=%s lead=%s artifact=%s leads=%d marked=%v status=%s\n", r.Kind, r.LeadKey, r.Artifact, r.LeadCount, r.Marked, r.Status)
				}
				for _, err := range result.Errors {
					fmt.Fprintln(os.Stderr, "overseer:", err)
				}
			}
			if *once {
				if len(result.Errors) > 0 {
					os.Exit(1)
				}
				return
			}
			time.Sleep(*interval)
		}
	default:
		fmt.Fprintln(os.Stderr, "overseer: expected run")
		os.Exit(2)
	}
}

func goOverseerRunItems(ctx context.Context, items []yieldNextItem, workers int, dryRun bool, execute yieldNextExecutor, stdout, stderr io.Writer) goOverseerStepResult {
	if workers <= 0 {
		workers = 1
	}
	result := goOverseerStepResult{Scanned: len(items)}
	jobs := make(chan yieldNextItem)
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				execResult, err := execute(ctx, item, dryRun, stdout, stderr)
				mu.Lock()
				if err != nil {
					result.Errors = append(result.Errors, fmt.Sprintf("%s %s: %v", item.Kind, item.LeadKey, err))
				} else {
					result.Executed++
					result.Results = append(result.Results, execResult)
				}
				mu.Unlock()
			}
		}()
	}
	for _, item := range items {
		if item.ExecutionIntent == nil {
			result.Skipped++
			continue
		}
		jobs <- item
	}
	close(jobs)
	wg.Wait()
	return result
}

func executeYieldNextItem(ctx context.Context, item yieldNextItem, dryRun bool, stdout, stderr io.Writer) (yieldExecuteResult, error) {
	if item.ExecutionIntent == nil {
		return yieldExecuteResult{}, fmt.Errorf("row has no typed execution_intent")
	}
	switch item.ExecutionIntent.Kind {
	case "apple-cve-variant-diff":
		if item.ExecutionIntent.AppleCVEVariantDiff == nil {
			return executeYieldIntentForLead(ctx, item.ExecutionIntent.Kind, item.ExecutionIntent.LeadKey, dryRun, stdout, stderr)
		}
		if dryRun {
			return executeAppleCVEVariantDiffIntent(ctx, nil, item.ExecutionIntent.AppleCVEVariantDiff, true, stdout, stderr)
		}
		store, err := intelligence.NewAppleCVEStore(intelDBPath())
		if err != nil {
			return yieldExecuteResult{}, err
		}
		defer store.Close()
		return executeAppleCVEVariantDiffIntent(ctx, store, item.ExecutionIntent.AppleCVEVariantDiff, false, stdout, stderr)
	case "apple-cve-variant-triage":
		if item.ExecutionIntent.AppleCVEVariantTriage == nil {
			return executeYieldIntentForLead(ctx, item.ExecutionIntent.Kind, item.ExecutionIntent.LeadKey, dryRun, stdout, stderr)
		}
		if dryRun {
			return executeAppleCVEVariantTriageIntent(ctx, nil, item.ExecutionIntent.AppleCVEVariantTriage, true, stdout, stderr)
		}
		store, err := intelligence.NewAppleCVEStore(intelDBPath())
		if err != nil {
			return yieldExecuteResult{}, err
		}
		defer store.Close()
		return executeAppleCVEVariantTriageIntent(ctx, store, item.ExecutionIntent.AppleCVEVariantTriage, false, stdout, stderr)
	case "apple-cve-variant-mutation":
		if item.ExecutionIntent.AppleCVEVariantMutation == nil {
			return executeYieldIntentForLead(ctx, item.ExecutionIntent.Kind, item.ExecutionIntent.LeadKey, dryRun, stdout, stderr)
		}
		if dryRun {
			return executeAppleCVEVariantMutationIntent(ctx, nil, item.ExecutionIntent.AppleCVEVariantMutation, true, stdout, stderr)
		}
		store, err := intelligence.NewAppleCVEStore(intelDBPath())
		if err != nil {
			return yieldExecuteResult{}, err
		}
		defer store.Close()
		return executeAppleCVEVariantMutationIntent(ctx, store, item.ExecutionIntent.AppleCVEVariantMutation, false, stdout, stderr)
	default:
		return yieldExecuteResult{}, fmt.Errorf("unsupported typed intent kind %q", item.ExecutionIntent.Kind)
	}
}
