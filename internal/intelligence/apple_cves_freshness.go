package intelligence

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Apple advisory ingest freshness.
//
// CVE-2026-65346 (ImageIO CGImageCreateByScaling 32-bit stride overflow, fixed in macOS
// Tahoe 26.6.2) was missed because `apple-cves sync` is a manual CLI command that nothing
// schedules. The store's newest advisory was 26.6 (27 Jul 2026) while Apple had already
// shipped 26.6.1 and 26.6.2; every downstream lane (CVE-variant diff, research-intel cues,
// miss-review) was therefore structurally blind to those releases. self_audit checked
// whether EXISTING rows rot, but never whether the FEED ITSELF had stopped.
//
// AdvisoryIngestLag closes that gap: it compares Apple's live security-releases index
// against the local store and reports advisories present upstream but absent locally. It
// is a single HTTP fetch of the index page -- it never fetches individual advisories --
// so it is cheap enough to run from an hourly audit.

// AppleAdvisoryLagEntry is one advisory present in Apple's index but missing from the store.
type AppleAdvisoryLagEntry struct {
	URL         string  `json:"url"`
	Title       string  `json:"title"`
	ReleaseDate string  `json:"release_date"`
	AgeDays     float64 `json:"age_days"`
}

// AppleAdvisoryLagResult is the structured freshness verdict. Gates key off these typed
// fields, never off the human summary line.
type AppleAdvisoryLagResult struct {
	IndexURL       string                  `json:"index_url"`
	Product        string                  `json:"product"`
	CheckedAt      string                  `json:"checked_at"`
	IndexReleases  int                     `json:"index_releases"`
	StoredReleases int                     `json:"stored_releases"`
	Missing        []AppleAdvisoryLagEntry `json:"missing"`
	MissingCount   int                     `json:"missing_count"`
	// SinceDays bounds what counts as a gap. The gate must measure "did we ingest what
	// Apple shipped RECENTLY", not "have we backfilled all of Apple's history" -- an
	// unbounded diff is permanently red against a store that was deliberately synced with
	// a window, and a permanently-red gate is an ignored gate.
	SinceDays            int    `json:"since_days"`
	MissingOutsideWindow int    `json:"missing_outside_window"`
	NewestIndex          string `json:"newest_index_release_date,omitempty"`
	NewestStored         string `json:"newest_stored_release_date,omitempty"`
	// StoreLagDays is how far the newest STORED advisory trails the newest INDEXED one.
	// Zero when the store is current; it is not the age of the newest release.
	StoreLagDays float64 `json:"store_lag_days"`
	// NewestStoredAgeDays is how old the newest stored advisory is. It stays meaningful
	// when the index fetch succeeds but Apple has simply not shipped anything recently.
	NewestStoredAgeDays float64 `json:"newest_stored_age_days"`
	// URL PRESENCE IS NOT INGEST FRESHNESS. Apple appends entries to advisories it has
	// already published ("Entry added August 25, 2026"), so an advisory can be stored,
	// in-window, and STILL be missing CVE rows. Missing/MissingCount only ever answered
	// "is this URL absent", which is why 73 amended CVE rows -- CVE-2026-43667 (macOS
	// 26.5, AirDrop) among them -- never reached apple_cve_matrix. Stale/StaleCount is
	// the second axis: stored advisories whose body was last read before the refresh
	// TTL, i.e. the set that must be re-fetched to pick up retro-added entries.
	Stale                 []AppleAdvisoryLagEntry `json:"stale,omitempty"`
	StaleCount            int                     `json:"stale_count"`
	RefetchStaleAfterDays int                     `json:"refetch_stale_after_days"`
}

// Summary renders a one-line human description. Never parse it; read the typed fields.
func (r *AppleAdvisoryLagResult) Summary() string {
	if r == nil {
		return "advisory lag unavailable"
	}
	if r.MissingCount == 0 && r.StaleCount > 0 {
		return fmt.Sprintf("advisory bodies stale: %d stored advisory(ies) unread for >%dd and may carry retro-added entries (index=%d stored=%d newest=%s)",
			r.StaleCount, r.RefetchStaleAfterDays, r.IndexReleases, r.StoredReleases, r.NewestStored)
	}
	if r.MissingCount == 0 {
		return fmt.Sprintf("advisory ingest current: index=%d stored=%d newest=%s (age %.0fd, window %dd, %d older advisories not backfilled, %d stale bodies)",
			r.IndexReleases, r.StoredReleases, r.NewestStored, r.NewestStoredAgeDays, r.SinceDays, r.MissingOutsideWindow, r.StaleCount)
	}
	top := r.Missing[0]
	return fmt.Sprintf("advisory ingest stale: %d indexed advisory(ies) never ingested, store trails by %.0fd (oldest missing: %s %s)",
		r.MissingCount, r.StoreLagDays, top.Title, top.ReleaseDate)
}

// AdvisoryIngestLag fetches Apple's security-releases index and diffs it against the
// advisories already in the store. Only opts.IndexURL and opts.Product are consulted.
func (s *AppleCVEStore) AdvisoryIngestLag(ctx context.Context, opts AppleCVESyncOptions) (*AppleAdvisoryLagResult, error) {
	if opts.IndexURL == "" {
		opts.IndexURL = DefaultAppleSecurityReleasesURL
	}
	if opts.Product == "" {
		opts.Product = "macOS"
	}
	now := time.Now()
	result := &AppleAdvisoryLagResult{
		IndexURL:  opts.IndexURL,
		Product:   opts.Product,
		CheckedAt: now.Format(time.RFC3339),
		SinceDays: opts.SinceDays,
	}
	cutoff := time.Time{}
	if opts.SinceDays > 0 {
		cutoff = now.AddDate(0, 0, -opts.SinceDays)
	}

	body, err := s.fetch(ctx, opts.IndexURL)
	if err != nil {
		return nil, err
	}
	releases, err := ParseAppleSecurityIndex(strings.NewReader(string(body)), opts.IndexURL)
	if err != nil {
		return nil, err
	}

	stored, newestStored, err := s.storedAdvisoryURLs(ctx)
	if err != nil {
		return nil, err
	}
	fetchState, err := s.storedAdvisoryFetchState(ctx)
	if err != nil {
		return nil, err
	}
	staleBefore, staleEnabled := appleAdvisoryStaleCutoff(opts.RefetchStaleAfterDays, now)
	result.RefetchStaleAfterDays = opts.RefetchStaleAfterDays
	if result.RefetchStaleAfterDays == 0 {
		result.RefetchStaleAfterDays = DefaultAppleAdvisoryRefetchDays
	}
	result.StoredReleases = len(stored)
	if !newestStored.IsZero() {
		result.NewestStored = newestStored.Format("02 Jan 2006")
		result.NewestStoredAgeDays = now.Sub(newestStored).Hours() / 24
	}

	var newestIndex time.Time
	for _, rel := range releases {
		if !appleReleaseMatchesProduct(rel, opts.Product) || !rel.HasAdvisory || rel.NoPublishedCVE {
			continue
		}
		result.IndexReleases++
		released, dated := parseAppleDate(rel.ReleaseDate)
		if dated && released.After(newestIndex) {
			newestIndex = released
		}
		if _, ok := stored[rel.URL]; ok {
			// Stored, so not MISSING -- but its body may predate an amendment. Only
			// in-window advisories are checked: re-reading Apple's whole back catalogue
			// is not what this oracle is for.
			if staleEnabled && !(!cutoff.IsZero() && dated && released.Before(cutoff)) {
				if state, known := fetchState[rel.URL]; known && state.IsStale(staleBefore) {
					entry := AppleAdvisoryLagEntry{URL: rel.URL, Title: rel.Title, ReleaseDate: rel.ReleaseDate}
					if state.HasFetch {
						entry.AgeDays = now.Sub(state.FetchedAt).Hours() / 24
					}
					result.Stale = append(result.Stale, entry)
				}
			}
			continue
		}
		if !cutoff.IsZero() && dated && released.Before(cutoff) {
			result.MissingOutsideWindow++
			continue
		}
		entry := AppleAdvisoryLagEntry{URL: rel.URL, Title: rel.Title, ReleaseDate: rel.ReleaseDate}
		if dated {
			entry.AgeDays = now.Sub(released).Hours() / 24
		}
		result.Missing = append(result.Missing, entry)
	}
	result.MissingCount = len(result.Missing)
	result.StaleCount = len(result.Stale)
	if !newestIndex.IsZero() {
		result.NewestIndex = newestIndex.Format("02 Jan 2006")
		if !newestStored.IsZero() && newestIndex.After(newestStored) {
			result.StoreLagDays = newestIndex.Sub(newestStored).Hours() / 24
		}
	}
	// Oldest missing advisory first: the one that has been invisible longest is the one
	// whose variant window is closest to expiring.
	for i := 0; i < len(result.Missing); i++ {
		for j := i + 1; j < len(result.Missing); j++ {
			if result.Missing[j].AgeDays > result.Missing[i].AgeDays {
				result.Missing[i], result.Missing[j] = result.Missing[j], result.Missing[i]
			}
		}
	}
	return result, nil
}

func (s *AppleCVEStore) storedAdvisoryURLs(ctx context.Context) (map[string]string, time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT url, release_date FROM apple_advisories`)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	out := make(map[string]string)
	var newest time.Time
	for rows.Next() {
		var url, date string
		if err := rows.Scan(&url, &date); err != nil {
			return nil, time.Time{}, err
		}
		out[url] = date
		// release_date is stored as Apple's display text ("17 Aug 2026"), so it must be
		// parsed rather than sorted lexicographically -- ORDER BY release_date puts
		// "27 Jul" above "17 Aug".
		if parsed, ok := parseAppleDate(date); ok && parsed.After(newest) {
			newest = parsed
		}
	}
	return out, newest, rows.Err()
}
