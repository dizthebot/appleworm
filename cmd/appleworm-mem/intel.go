package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/intelligence"
	"github.com/hazcod/appleworm/internal/intelligence/sources"
)

// cmdIntel re-homes the daemon's CVE/market-intelligence capability into the runner
// spine. `intel sync` pulls recent CVEs from NVD into a local SQLite store, and
// `intel stats` / `intel search` query it. This is the lower-value re-home (APPLEWORM
// hunting is diff-driven, not CVE-DB-driven), but it keeps the capability available:
// the cycle can consult recent CVE categories/severities to bias surface choice.
func cmdIntel(args []string) {
	sub := "stats"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	dbPath := intelDBPath()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		fmt.Fprintln(os.Stderr, "intel:", err)
		os.Exit(1)
	}
	db, err := intelligence.NewDatabase("sqlite://" + dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "intel:", err)
		os.Exit(1)
	}
	defer db.Close()
	ctx := context.Background()

	switch sub {
	case "sync":
		fs := flag.NewFlagSet("intel sync", flag.ExitOnError)
		sinceDays := fs.Int("since-days", 30, "fetch CVEs modified in the last N days")
		apiKey := fs.String("api-key", os.Getenv("NVD_API_KEY"), "NVD API key (optional; raises the rate limit)")
		baseURL := fs.String("base-url", "https://services.nvd.nist.gov/rest/json", "NVD API base URL (the connector appends cves/2.0)")
		maxSeconds := fs.Int("max-seconds", 0, "stop starting new NVD windows after N seconds (0 = no limit); progress persists, the next run resumes")
		windowHours := fs.Int("window-hours", 12, "NVD lastModified window per request set (about 1,900 CVEs per 12 h at 2026 volume, one 2,000-row page)")
		_ = fs.Parse(args)
		nc := sources.NewNVDConnector(*baseURL, *apiKey)
		started := time.Now()
		var cursor time.Time
		if st, err := db.GetSyncStatus(ctx, nvdSyncSource); err == nil && st != nil {
			cursor = st.LastSuccessfulSync
		}
		since := nvdSyncStart(started.UTC(), *sinceDays, cursor)
		windows := nvdSyncWindows(since, started.UTC(), time.Duration(*windowHours)*time.Hour)
		fetched, stored, done := 0, 0, 0
		var syncErr error
		for _, w := range windows {
			if *maxSeconds > 0 && time.Since(started) > time.Duration(*maxSeconds)*time.Second {
				break
			}
			cves, err := nc.FetchCVEsRange(ctx, w[0], w[1])
			fetched += len(cves)
			for _, c := range cves {
				if err := db.UpsertCVE(ctx, c); err == nil {
					stored++
				}
			}
			if err != nil {
				syncErr = err
				break
			}
			done++
			cursor = w[1]
			_ = db.UpdateSyncStatus(ctx, &intelligence.SyncStatus{
				DataSource: nvdSyncSource, LastSyncTime: time.Now().UTC(), SyncStatus: "in_progress",
				RecordsSynced: stored, IsHealthy: true, LastSuccessfulSync: cursor, SyncDuration: time.Since(started),
			})
		}
		state := "success"
		if done < len(windows) {
			state = "partial"
		}
		if syncErr != nil && done == 0 && stored == 0 {
			state = "failure"
		}
		status := &intelligence.SyncStatus{
			DataSource: nvdSyncSource, LastSyncTime: time.Now().UTC(), SyncStatus: state, RecordsSynced: stored,
			IsHealthy: syncErr == nil, LastSuccessfulSync: cursor, SyncDuration: time.Since(started),
		}
		if syncErr != nil {
			status.ErrorMessage = syncErr.Error()
		}
		_ = db.UpdateSyncStatus(ctx, status)
		if state == "failure" {
			fmt.Fprintln(os.Stderr, "intel sync:", syncErr)
			os.Exit(1)
		}
		cursorText := "none"
		if !cursor.IsZero() {
			cursorText = cursor.Format(time.RFC3339)
		}
		fmt.Printf("synced %d/%d CVEs (%s, windows %d/%d, cursor %s, modified since %s) -> %s\n", stored, fetched, state, done, len(windows), cursorText, since.Format("2006-01-02T15:04"), dbPath)
	case "stats":
		st, err := db.GetStats(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "intel stats:", err)
			os.Exit(1)
		}
		out, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(out))
	case "search":
		fs := flag.NewFlagSet("intel search", flag.ExitOnError)
		category := fs.String("category", "", "category filter (empty = all)")
		limit := fs.Int("limit", 20, "max results")
		_ = fs.Parse(args)
		cves, err := db.GetCVEsByCategory(ctx, *category, *limit)
		if err != nil {
			fmt.Fprintln(os.Stderr, "intel search:", err)
			os.Exit(1)
		}
		out, _ := json.MarshalIndent(cves, "", "  ")
		fmt.Println(string(out))
	default:
		fmt.Fprintln(os.Stderr, "intel: unknown subcommand", sub, "(sync|stats|search)")
		os.Exit(2)
	}
}

func intelDBPath() string {
	if d := strings.TrimSpace(os.Getenv("APPLEWORM_INTEL_DB")); d != "" {
		return d
	}
	return filepath.Join("data", "intel", "cve.db")
}

// nvdSyncSource is the sync_statuses key that persists the NVD cursor across runs.
const nvdSyncSource = "NVD"

// nvdSyncOverlap re-reads a little before the cursor so CVEs modified around a window edge are not missed.
const nvdSyncOverlap = 15 * time.Minute

// nvdSyncStart resumes from the persisted cursor (minus the overlap), never earlier than the -since-days floor.
func nvdSyncStart(now time.Time, sinceDays int, cursor time.Time) time.Time {
	floor := now.AddDate(0, 0, -sinceDays)
	if cursor.IsZero() {
		return floor
	}
	start := cursor.Add(-nvdSyncOverlap)
	if start.Before(floor) {
		return floor
	}
	return start
}

// nvdSyncWindows splits [start, end) into contiguous windows of at most size.
func nvdSyncWindows(start, end time.Time, size time.Duration) [][2]time.Time {
	if size <= 0 || !start.Before(end) {
		return nil
	}
	var out [][2]time.Time
	for cur := start; cur.Before(end); cur = cur.Add(size) {
		next := cur.Add(size)
		if next.After(end) {
			next = end
		}
		out = append(out, [2]time.Time{cur, next})
	}
	return out
}
