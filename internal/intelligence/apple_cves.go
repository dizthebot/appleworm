package intelligence

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"time"

	sqlite3 "github.com/mattn/go-sqlite3"
	"golang.org/x/net/html"

	"github.com/hazcod/appleworm/internal/variantdiff"
)

const DefaultAppleSecurityReleasesURL = "https://support.apple.com/en-us/100100"
const DefaultCVEServicesURL = "https://cveawg.mitre.org/api/cve"

// AppleCVESubstatusChangedLeafRequired records that a variant diff ran but did
// not yet attribute the advisory to a CVE-specific binary:function leaf.
const AppleCVESubstatusChangedLeafRequired = "changed-leaf-required"

// AppleCVESubstatusNeedsReach records that a variant diff attributed a likely
// binary:function leaf, but no current-build runtime path to that leaf has
// been proven yet.
const AppleCVESubstatusNeedsReach = "needs-reach"

type AppleCVEStore struct {
	db     *sql.DB
	client *http.Client
}

type AppleSecurityRelease struct {
	Title          string `json:"title"`
	URL            string `json:"url"`
	AvailableFor   string `json:"available_for"`
	ReleaseDate    string `json:"release_date"`
	HasAdvisory    bool   `json:"has_advisory"`
	NoPublishedCVE bool   `json:"no_published_cve"`
}

type AppleAdvisoryEntry struct {
	AdvisoryURL  string              `json:"advisory_url"`
	ReleaseName  string              `json:"release_name"`
	ReleaseDate  string              `json:"release_date"`
	AvailableFor string              `json:"available_for"`
	Component    string              `json:"component"`
	Impact       string              `json:"impact"`
	Description  string              `json:"description"`
	CVEs         []string            `json:"cves"`
	BugzillaIDs  []string            `json:"bugzilla_ids,omitempty"`
	CVEBugzilla  map[string][]string `json:"cve_bugzilla,omitempty"`
}

// AppleCVEPrescribedDurableFix records a concrete ledger edit a miss review
// prescribed (e.g. adding a row to data/reachable_parsers.tsv). It is checked
// at complete-time and re-checked by self_audit so the edit cannot silently rot.
type AppleCVEPrescribedDurableFix struct {
	LedgerPath string `json:"ledger_path"`
	MatchKey   string `json:"match_key"`
}

// AppleCVEMissReviewSubstatusPrescribedFixPending is the park state for a miss
// review whose prescribed durable ledger edit has not yet landed.
const AppleCVEMissReviewSubstatusPrescribedFixPending = "prescribed-fix-pending"

type AppleCVEMatrixRow struct {
	CVEID        string `json:"cve_id"`
	AdvisoryURL  string `json:"advisory_url"`
	ReleaseName  string `json:"release_name"`
	ReleaseDate  string `json:"release_date"`
	Product      string `json:"product"`
	Version      string `json:"version"`
	Component    string `json:"component"`
	Impact       string `json:"impact"`
	Description  string `json:"description"`
	AvailableFor string `json:"available_for"`
	// AffectedArch is the typed CPU-architecture restriction parsed once at
	// advisory ingest (all|intel|apple-silicon) so routing never re-reads prose.
	AffectedArch string `json:"affected_arch,omitempty"`
	Category     string `json:"category"`
	VulnClass    string `json:"vuln_class"`
	// RewardCeiling and Skill are the STRUCTURED routing/scoring fields. Both used to be
	// derived by keyword-matching Category, VulnClass, Component, Impact and Description
	// joined into one lowercase blob, so an incidental word in an advisory description
	// changed a CVE's payout ceiling or sent it to the wrong skill.
	RewardCeiling        int                           `json:"reward_ceiling,omitempty"`
	Skill                string                        `json:"skill,omitempty"`
	TargetImages         []string                      `json:"target_images"`
	BugzillaIDs          []string                      `json:"bugzilla_ids,omitempty"`
	UpstreamFixFiles     []string                      `json:"upstream_fix_files,omitempty"`
	Status               string                        `json:"status"`
	StatusSubstatus      string                        `json:"status_substatus,omitempty"`
	StatusReason         string                        `json:"status_reason,omitempty"`
	MissReviewStatus     string                        `json:"miss_review_status,omitempty"`
	MissReviewSubstatus  string                        `json:"miss_review_substatus,omitempty"`
	MissReviewRootCause  string                        `json:"miss_review_root_cause,omitempty"`
	MissReviewAPPLEWORMChange string                        `json:"miss_review_appleworm_change,omitempty"`
	MissReviewEvidence   string                        `json:"miss_review_evidence,omitempty"`
	MissReviewUpdatedAt  string                        `json:"miss_review_updated_at,omitempty"`
	PrescribedDurableFix *AppleCVEPrescribedDurableFix `json:"prescribed_durable_fix,omitempty"`
	Priority             float64                       `json:"priority"`
	CVSSScore            float64                       `json:"cvss_score,omitempty"`
	LastDiffed           string                        `json:"last_diffed,omitempty"`
	DiffEvidence         string                        `json:"diff_evidence,omitempty"`
	DiffBlockerCode      string                        `json:"diff_blocker_code,omitempty"`
	LeadKey              string                        `json:"lead_key"`
	UpdatedAt            time.Time                     `json:"updated_at"`
	VulnLookup           *VulnLookupEnrichment         `json:"vulnlookup,omitempty"`
	PublicResearch       *AppleCVEPublicResearch       `json:"public_research,omitempty"`
}

type AppleCVESyncOptions struct {
	IndexURL      string
	Product       string
	LimitReleases int
	SinceDays     int
	// RefetchStaleAfterDays is the SECOND admission axis. SinceDays alone keys admission
	// off the release DATE, but Apple AMENDS already-published advisories: macOS Tahoe
	// 26.5 (support.apple.com/en-us/127115, released 11 May 2026) gained its AirDrop
	// CVE-2026-43667 entry with the marker "Entry added August 25, 2026", four weeks
	// after APPLEWORM last fetched that page. A date-only cutoff can NEVER see such an entry,
	// so 73 amended CVE rows were structurally invisible. This axis re-fetches a stored
	// advisory whose body was last read longer ago than the TTL, whatever its release
	// date. 0 selects DefaultAppleAdvisoryRefetchDays; a negative value disables it.
	RefetchStaleAfterDays int
	CVSSBaseURL           string
	CVSSLookupLimit       int
}

// DefaultAppleAdvisoryRefetchDays is how stale a stored advisory body may get before the
// sync re-reads it. Apple's retro-added entries have appeared weeks after publication, so
// this must be well under a variant window, not a yearly backfill.
const DefaultAppleAdvisoryRefetchDays = 14

type AppleCVESyncResult struct {
	IndexURL        string `json:"index_url"`
	ReleasesSeen    int    `json:"releases_seen"`
	Fetched         int    `json:"fetched"`
	Entries         int    `json:"entries"`
	Rows            int    `json:"rows"`
	CVSSLookups     int    `json:"cvss_lookups,omitempty"`
	CVSSEnriched    int    `json:"cvss_enriched,omitempty"`
	CVSSUnavailable int    `json:"cvss_unavailable,omitempty"`
	CVSSSkipped     int    `json:"cvss_skipped,omitempty"`
	// Refetched counts advisories admitted ONLY by the staleness axis, i.e. outside the
	// release-date window. AdvisoriesChanged counts fetched bodies whose sha256 differs
	// from the stored raw_sha256 -- an amended advisory. raw_sha256 was stored but never
	// compared, so content drift was silently absorbed; these two counters are what make
	// a retro-added entry visible instead of invisible.
	Refetched         int                            `json:"refetched,omitempty"`
	AdvisoriesChanged int                            `json:"advisories_changed,omitempty"`
	Feed              *ResearchIntelFeedIngestResult `json:"feed,omitempty"`
}

type AppleCVEQuery struct {
	Product          string
	AdvisoryURL      string
	ReleaseName      string
	Version          string
	Status           string
	MissReviewStatus string
	Limit            int
	NewestFirst      bool
	OldestFirst      bool
}

type AppleCVESummary struct {
	Rows               int            `json:"rows"`
	Statuses           map[string]int `json:"statuses"`
	MissReviewStatuses map[string]int `json:"miss_review_statuses,omitempty"`
	Products           map[string]int `json:"products"`
}

func NewAppleCVEStore(path string) (*AppleCVEStore, error) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &AppleCVEStore{
		db:     db,
		client: &http.Client{Timeout: 30 * time.Second},
	}
	if _, err := db.Exec(`PRAGMA busy_timeout = 30000`); err != nil {
		_ = db.Close()
		return nil, err
	}
	// WAL is persistent: readers stop blocking the long miss-review writer.
	// Best effort; a busy DB keeps its current journal mode.
	_, _ = db.Exec(`PRAGMA journal_mode = WAL`)
	if err := s.ensureSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// IsAppleCVEStoreBusy reports a typed SQLITE_BUSY/SQLITE_LOCKED error.
func IsAppleCVEStoreBusy(err error) bool {
	var se sqlite3.Error
	if errors.As(err, &se) {
		return se.Code == sqlite3.ErrBusy || se.Code == sqlite3.ErrLocked
	}
	return false
}

func (s *AppleCVEStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *AppleCVEStore) SetHTTPClient(client *http.Client) {
	if client != nil {
		s.client = client
	}
}

func (s *AppleCVEStore) ensureSchema() error {
	schema := `
CREATE TABLE IF NOT EXISTS apple_advisories (
	url TEXT PRIMARY KEY,
	title TEXT NOT NULL,
	product TEXT NOT NULL,
	version TEXT NOT NULL,
	available_for TEXT NOT NULL,
	release_date TEXT NOT NULL,
	has_advisory INTEGER NOT NULL DEFAULT 0,
	no_published_cve INTEGER NOT NULL DEFAULT 0,
	raw_sha256 TEXT NOT NULL DEFAULT '',
	fetched_at TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS apple_cve_matrix (
	cve_id TEXT NOT NULL,
	advisory_url TEXT NOT NULL,
	release_name TEXT NOT NULL,
	release_date TEXT NOT NULL,
	product TEXT NOT NULL,
	version TEXT NOT NULL,
	component TEXT NOT NULL,
	impact TEXT NOT NULL,
	description TEXT NOT NULL,
	available_for TEXT NOT NULL,
	category TEXT NOT NULL,
	vuln_class TEXT NOT NULL,
target_images TEXT NOT NULL DEFAULT '[]',
bugzilla_ids TEXT NOT NULL DEFAULT '[]',
upstream_fix_files TEXT NOT NULL DEFAULT '[]',
status TEXT NOT NULL,
status_substatus TEXT NOT NULL DEFAULT '',
status_reason TEXT NOT NULL DEFAULT '',
miss_review_status TEXT NOT NULL DEFAULT 'required',
miss_review_substatus TEXT NOT NULL DEFAULT '',
miss_review_root_cause TEXT NOT NULL DEFAULT '',
miss_review_appleworm_change TEXT NOT NULL DEFAULT '',
miss_review_evidence TEXT NOT NULL DEFAULT '',
miss_review_updated_at TEXT NOT NULL DEFAULT '',
prescribed_ledger_path TEXT NOT NULL DEFAULT '',
prescribed_match_key TEXT NOT NULL DEFAULT '',
	priority REAL NOT NULL DEFAULT 0,
	cvss_score REAL NOT NULL DEFAULT 0,
	last_diffed TEXT NOT NULL DEFAULT '',
	diff_evidence TEXT NOT NULL DEFAULT '',
	diff_blocker_code TEXT NOT NULL DEFAULT '',
	lead_key TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL,
	PRIMARY KEY(cve_id, advisory_url, component)
);
CREATE INDEX IF NOT EXISTS idx_apple_cve_matrix_status ON apple_cve_matrix(status);
CREATE INDEX IF NOT EXISTS idx_apple_cve_matrix_product ON apple_cve_matrix(product);
CREATE INDEX IF NOT EXISTS idx_apple_cve_matrix_priority ON apple_cve_matrix(priority);
CREATE INDEX IF NOT EXISTS idx_apple_cve_matrix_component ON apple_cve_matrix(component);
CREATE TABLE IF NOT EXISTS apple_cve_cvss_cache (
	cve_id TEXT PRIMARY KEY,
	cvss_score REAL NOT NULL DEFAULT 0,
	source TEXT NOT NULL DEFAULT '',
	fetched_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_apple_cve_cvss_cache_score ON apple_cve_cvss_cache(cvss_score);
CREATE TABLE IF NOT EXISTS apple_cve_vulnlookup (
	cve_id TEXT PRIMARY KEY,
	source_url TEXT NOT NULL DEFAULT '',
	fetched_at TEXT NOT NULL DEFAULT '',
	raw_sha256 TEXT NOT NULL DEFAULT '',
	title TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	affected_products TEXT NOT NULL DEFAULT '[]',
	published_at TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL DEFAULT '',
	external_cvss_score REAL NOT NULL DEFAULT 0,
	external_cwes TEXT NOT NULL DEFAULT '[]',
	external_references TEXT NOT NULL DEFAULT '[]',
	kev_count INTEGER NOT NULL DEFAULT 0,
	sighting_count INTEGER NOT NULL DEFAULT 0,
	comment_count INTEGER NOT NULL DEFAULT 0,
	bundle_count INTEGER NOT NULL DEFAULT 0,
	epss_score REAL NOT NULL DEFAULT 0,
	epss_percentile REAL NOT NULL DEFAULT 0,
	epss_date TEXT NOT NULL DEFAULT ''
);
`
	_, err := s.db.Exec(schema)
	if err != nil {
		return err
	}
	return s.ensureMatrixColumns()
}

func (s *AppleCVEStore) ensureMatrixColumns() error {
	_, err := s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN bugzilla_ids TEXT NOT NULL DEFAULT '[]'`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN upstream_fix_files TEXT NOT NULL DEFAULT '[]'`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN cvss_score REAL NOT NULL DEFAULT 0`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN status_substatus TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN status_reason TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN miss_review_status TEXT NOT NULL DEFAULT 'required'`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN miss_review_root_cause TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN miss_review_appleworm_change TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN miss_review_evidence TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN miss_review_updated_at TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN miss_review_substatus TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN prescribed_ledger_path TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN prescribed_match_key TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	// diff_blocker_code is the TYPED replacement for inferring "this row is
	// blocked on inputs" from evidence prose. CLAUDE.md "Structured signals, not
	// substring matching (HARD RULE)" forbids the phrase scan as a gate; the
	// column lets a producer state the blocker (or its absence) once, durably,
	// so no later audit pass can re-derive a different verdict from wording.
	_, err = s.db.Exec(`ALTER TABLE apple_cve_matrix ADD COLUMN diff_blocker_code TEXT NOT NULL DEFAULT ''`)
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return err
	}
	_, err = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_apple_cve_matrix_cvss_score ON apple_cve_matrix(cvss_score)`)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_apple_cve_matrix_miss_review ON apple_cve_matrix(miss_review_status)`)
	if err != nil {
		return err
	}
	if err := s.ensureVariantDemandTable(); err != nil {
		return err
	}
	if err := s.ensurePublicResearchTable(); err != nil {
		return err
	}
	if err := s.backfillAppleCVEMissReviews(); err != nil {
		return err
	}
	if err := s.backfillAppleCVSSScores(); err != nil {
		return err
	}
	return s.backfillAppleCVERoutes()
}

func (s *AppleCVEStore) backfillAppleCVEMissReviews() error {
	_, err := s.db.Exec(`UPDATE apple_cve_matrix SET miss_review_status='required' WHERE trim(coalesce(miss_review_status, ''))=''`)
	return err
}

func (s *AppleCVEStore) backfillAppleCVSSScores() error {
	if err := s.backfillAppleCVSSScoresFrom("apple_cve_cvss_cache", "cve_id"); err != nil {
		return err
	}
	return s.backfillAppleCVSSScoresFrom("cves", "id")
}

func (s *AppleCVEStore) backfillAppleCVSSScoresFrom(table, idColumn string) error {
	scoreExpr := fmt.Sprintf("(SELECT cvss_score FROM %s WHERE %s = apple_cve_matrix.cve_id)", table, idColumn)
	existsExpr := fmt.Sprintf("(SELECT 1 FROM %s WHERE %s = apple_cve_matrix.cve_id AND cvss_score > 0)", table, idColumn)
	_, err := s.db.Exec(`
UPDATE apple_cve_matrix
SET
	cvss_score = `+scoreExpr+`,
	priority = priority + CASE
		WHEN `+scoreExpr+` >= 9.8 THEN ?
		WHEN `+scoreExpr+` >= 9.0 THEN ?
		WHEN `+scoreExpr+` >= 8.0 THEN ?
		WHEN `+scoreExpr+` >= 7.0 THEN ?
		ELSE 0
	END
WHERE cvss_score = 0
	AND EXISTS `+existsExpr,
		appleCVSSPriorityBoost(9.8),
		appleCVSSPriorityBoost(9.0),
		appleCVSSPriorityBoost(8.0),
		appleCVSSPriorityBoost(7.0),
	)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "no such table") {
		return nil
	}
	return err
}

func (s *AppleCVEStore) backfillAppleCVERoutes() error {
	rows, err := s.db.Query(`
SELECT cve_id, advisory_url, release_name, release_date, product, version, component, impact, description, available_for, category, vuln_class, target_images, bugzilla_ids, status, status_substatus, status_reason, miss_review_status, miss_review_substatus, miss_review_root_cause, miss_review_appleworm_change, miss_review_evidence, miss_review_updated_at, prescribed_ledger_path, prescribed_match_key, priority, cvss_score, last_diffed, diff_evidence, diff_blocker_code, lead_key, updated_at
FROM apple_cve_matrix`)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return nil
		}
		return err
	}
	defer rows.Close()

	var updates []AppleCVEMatrixRow
	for rows.Next() {
		row, err := scanAppleCVEMatrixRow(rows)
		if err != nil {
			return err
		}
		updated := row
		category, vulnClass := classifyAppleCVE(row.Component, row.Impact, row.Description)
		if shouldReplaceAppleCVETaxonomyWithContext(updated.Category, updated.VulnClass, category, vulnClass, row.Component, row.Impact+" "+row.Description) {
			updated.Category = category
			updated.VulnClass = vulnClass
		}
		crossProductDerived := appleCVECrossProductDerivedCarrier(updated)
		if crossProductDerived || appleCVELegacyAggregateCarrier(row.Component, updated.TargetImages) || appleCVEUnsupportedDerivedCarrier(updated) || appleCVEStaleDerivedCarrier(updated) || appleCVENarrowedDerivedCarrier(updated) {
			updated.TargetImages = nil
			if strings.EqualFold(strings.TrimSpace(updated.Status), "needs-diff") {
				updated.Status = ""
				if crossProductDerived {
					updated.Status = "unmapped"
				}
			}
		}
		if len(updated.TargetImages) == 0 {
			if targets := TargetImagesForAppleComponentProduct(row.Product, row.Component, row.Impact+" "+row.Description); len(targets) > 0 {
				updated.TargetImages = targets
				status := normalizeAppleCVEMarkStatusForContext(updated.Status)
				substatus := strings.ToLower(strings.TrimSpace(updated.StatusSubstatus))
				if status == "" || (status == "unmapped" && (substatus == "needs-target-map" || substatus == "needs-map")) {
					updated.Status = "needs-diff"
					updated.StatusSubstatus = ""
					updated.StatusReason = ""
				}
			}
		}
		if len(updated.TargetImages) > 0 {
			status := normalizeAppleCVEMarkStatusForContext(updated.Status)
			substatus := strings.ToLower(strings.TrimSpace(updated.StatusSubstatus))
			if status == "unmapped" && (substatus == "needs-target-map" || substatus == "needs-map") {
				updated.Status = "needs-diff"
				updated.StatusSubstatus = ""
				updated.StatusReason = ""
			}
		}
		if strings.TrimSpace(updated.Status) == "" {
			updated.Status = appleCVEInitialStatusForRow(updated)
		}
		if updated.LeadKey == "" {
			updated.LeadKey = AppleCVELeadKey(updated)
		}
		basePriority := appleCVEPriority(updated.Category, updated.VulnClass, updated.Component, updated.Impact)
		if updated.Priority < basePriority {
			updated.Priority = basePriority
		}
		withCVSS := appleCVEApplyCVSSPriority(basePriority, updated.CVSSScore)
		if updated.Priority < withCVSS {
			updated.Priority = withCVSS
		}
		substatus, reason := appleCVEStatusContext(updated)
		preserveStatusContext := preserveAppleCVEStatusContextOnBackfill(updated)
		if !preserveStatusContext && (strings.TrimSpace(updated.StatusSubstatus) == "" || !appleCVETerminalStatus(updated.Status)) {
			updated.StatusSubstatus = substatus
		}
		if !preserveStatusContext && (strings.TrimSpace(updated.StatusReason) == "" || !appleCVETerminalStatus(updated.Status)) {
			updated.StatusReason = reason
		}
		if !appleCVEMatrixRouteEqual(row, updated) {
			updates = append(updates, updated)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, row := range updates {
		targets, err := marshalAppleStringSlice(row.TargetImages)
		if err != nil {
			return err
		}
		_, err = s.db.Exec(`
UPDATE apple_cve_matrix
SET category=?, vuln_class=?, target_images=?, status=?, status_substatus=?, status_reason=?, priority=?, lead_key=?, updated_at=?
WHERE cve_id=? AND advisory_url=? AND component=?`,
			row.Category, row.VulnClass, string(targets), row.Status, row.StatusSubstatus, row.StatusReason,
			row.Priority, row.LeadKey, time.Now().Format(time.RFC3339Nano), row.CVEID, row.AdvisoryURL, row.Component)
		if err != nil {
			return err
		}
	}
	return nil
}

// Component defaults are mapped from macOS images. A different product needs
// product-specific image evidence; a shared component name is not that evidence.
func appleCVECrossProductDerivedCarrier(row AppleCVEMatrixRow) bool {
	if !AppleCVERequiresProductSpecificTargetEvidence(row.Product) || len(row.TargetImages) == 0 ||
		strings.EqualFold(row.Status, "diffed") || appleCVETerminalStatus(row.Status) ||
		(strings.TrimSpace(row.LastDiffed) != "" && strings.TrimSpace(row.LastDiffed) != "0") {
		return false
	}
	// A readable evidence artifact may contain an operator's product-specific
	// mapping. Preserve it; admission of new mappings validates its typed fields.
	if info, err := os.Stat(strings.TrimSpace(row.DiffEvidence)); err == nil && !info.IsDir() {
		return false
	}
	derived := TargetImagesForAppleComponent(row.Component, row.Impact+" "+row.Description)
	return len(derived) > 0 && reflectAppleStringSlicesEqual(row.TargetImages, derived)
}

// appleCVEStaleDerivedCarrier reports whether a row's persisted target images were
// produced by the legacy needle table matching advisory PROSE rather than the component
// field, and are no longer supported by the component evidence the current mapper
// requires. Without this the mapper fix only stops NEW false carriers: rows written
// before it (component `MediaLibrary` carrying AudioToolbox, `dyld` carrying
// libarchive.2.dylib) keep sending the variant-diff lane at a binary the CVE never
// touched.
//
// The predicate is deliberately conservative in three ways, so it repairs machine-
// derived guesses and never a curated carrier:
//   - a row in diffed state or with a nonzero last-diffed timestamp is skipped: that
//     carrier has been exercised against a real image pair, so it is evidence, not a
//     guess. A diff_evidence path alone is insufficient because needs-diff/deferred rows
//     also use that field for mapping notes and producer-absent blocker artifacts;
//   - a terminal row is skipped, since its route is part of a closed verdict;
//   - a single stored image that the needle table can NOT produce (a hunter-derived
//     carrier such as /usr/libexec/timed or /usr/bin/sips) aborts the repair for the
//     whole row.
func appleCVEStaleDerivedCarrier(row AppleCVEMatrixRow) bool {
	if len(row.TargetImages) == 0 {
		return false
	}
	lastDiffed := strings.TrimSpace(row.LastDiffed)
	if strings.EqualFold(strings.TrimSpace(row.Status), "diffed") || (lastDiffed != "" && lastDiffed != "0") {
		return false
	}
	if appleCVETerminalStatus(row.Status) {
		return false
	}
	supported := map[string]bool{}
	for _, img := range TargetImagesForAppleComponent(row.Component, row.Impact+" "+row.Description) {
		supported[img] = true
	}
	stale := false
	for _, img := range row.TargetImages {
		if supported[img] {
			continue
		}
		if !appleCVELegacyNeedleImages[img] {
			return false
		}
		stale = true
	}
	return stale
}

// A component candidate is not a verified carrier for a different impact path.
// Clear only the exact old derived set before any diff evidence exists, preserving
// narrower operator mappings and rows already investigated against that carrier.
func appleCVEUnsupportedDerivedCarrier(row AppleCVEMatrixRow) bool {
	if len(row.TargetImages) == 0 || strings.TrimSpace(row.DiffEvidence) != "" || strings.TrimSpace(row.LastDiffed) != "" || appleCVETerminalStatus(row.Status) || strings.EqualFold(row.Status, "diffed") {
		return false
	}
	if len(TargetImagesForAppleComponent(row.Component, row.Impact+" "+row.Description)) != 0 {
		return false
	}
	oldCandidates := appleCVEExactComponentTargets(row.Component)
	return len(oldCandidates) > 0 && reflectAppleStringSlicesEqual(row.TargetImages, oldCandidates)
}

// appleCVENarrowedDerivedCarrier reports whether a row's persisted target images are a
// strict SUBSET of the set the component mapper derives today. That is the opposite drift
// from appleCVEStaleDerivedCarrier: every stored image is still supported, so the legacy
// needle predicate returns false and the backfill's `len(TargetImages) == 0` guard never
// re-derives -- the row keeps its pre-widening scope forever.
//
// Why this is a whole-class defect and not a WebKit patch: the backfill only ever FILLED an
// empty carrier, so widening ANY component's derived image set (variantdiff.WebKitFamilyImages
// gaining libANGLE-shared/libwebrtc/WebKitLegacy/WebGPU, a kext family gaining a sibling
// bundle, an umbrella gaining a sub-framework) silently applied to new rows only. Measured on
// 2026-09-11: 15 of 20 WebKit-family leads still carried the original 3-image boilerplate, so
// every one of them was diffed against images that structurally cannot contain its fix and
// reported a clean-looking lead_count. CVE-2026-28979's fix sits in libwebrtc.dylib, a
// standalone DSC image that does not link into WebCore, and two complete WebCore-scoped runs
// found zero WebRTC symbols.
//
// Re-deriving is lossless here precisely BECAUSE the stored set is a subset: the replacement
// is a superset of what the row already had, so no curated image can be dropped. The repair
// reuses the same three conservative guards as the stale-carrier repair -- a diffed row, a row
// with a nonzero last-diffed timestamp, and a terminal row are all exercised evidence and are
// left alone -- and it refuses any row carrying an image the mapper cannot produce, which is
// what keeps a hand-curated carrier (an operator `apple-cves mark -target-images` narrowing)
// from being widened out from under the operator.
// appleCVEImageCanonicalKey folds the path spellings that address the SAME dyld-shared-cache
// image into one key, so carrier comparisons do not depend on which spelling a mapper happened
// to emit. A framework main binary is addressable as either the bare framework-main path
// (/X.framework/X, what every legacy mapper wrote) or its versioned spelling
// (/X.framework/Versions/A/X); variantdiff.expandDyldImageCandidates already treats both as one
// image. A widen predicate that compared raw strings therefore refused every pre-widening row:
// the six CVE-2026-86942 rows kept a Heimdal-only carrier and the diff lane kept returning a
// false no-function-delta because the fix leaf lives in the DISTINCT GSS image.
func appleCVEImageCanonicalKey(image string) string {
	image = strings.Trim(strings.TrimSpace(image), "\"'`")
	if !strings.Contains(image, ".framework") {
		return image
	}
	// Rewrite "/X.framework/Versions/<v>/Y" -> "/X.framework/Y" and drop a trailing
	// "/Versions" or "/Versions/A" that resolves to the framework main itself.
	image = regexp.MustCompile(`\.framework/Versions/[^/]+/`).ReplaceAllString(image, ".framework/")
	image = strings.TrimSuffix(image, "/Versions/A")
	image = strings.TrimSuffix(image, "/Versions")
	return image
}

func appleCVENarrowedDerivedCarrier(row AppleCVEMatrixRow) bool {
	if len(row.TargetImages) == 0 {
		return false
	}
	lastDiffed := strings.TrimSpace(row.LastDiffed)
	if strings.EqualFold(strings.TrimSpace(row.Status), "diffed") || (lastDiffed != "" && lastDiffed != "0") {
		return false
	}
	if appleCVETerminalStatus(row.Status) {
		return false
	}
	supported := map[string]bool{}
	for _, img := range TargetImagesForAppleComponent(row.Component, row.Impact+" "+row.Description) {
		supported[appleCVEImageCanonicalKey(img)] = true
	}
	if len(supported) == 0 {
		return false
	}
	stored := map[string]bool{}
	for _, img := range row.TargetImages {
		key := appleCVEImageCanonicalKey(img)
		if !supported[key] {
			return false
		}
		stored[key] = true
	}
	return len(stored) < len(supported)
}

func appleCVELegacyAggregateCarrier(component string, targets []string) bool {
	return normalizeAppleCVEComponentName(component) == "coreservices" &&
		len(targets) == 1 &&
		targets[0] == "/System/Library/Frameworks/CoreServices.framework/CoreServices"
}

// AppleCVESubstatusNoSameLinePredecessor is the typed park state for a row whose
// fix version is the FIRST release of its train, so its same-line N-1 would have
// to be an unpublished pre-release seed and no staging action can produce a
// diffable pair. Exported so the repair-cache producer and this backfill guard
// cannot drift to two spellings of the enum.
const AppleCVESubstatusNoSameLinePredecessor = "no-same-line-predecessor"

// AppleCVESubstatusEvidenceRefMissing is the typed park state the apple-cves evidence audit
// writes when a row's evidence reference no longer resolves. It is BUILD-BOUNDED, not terminal:
// the row's diff inputs may be perfectly cache-ready, only its evidence pointer was stale.
//
// Why it exists (2026-08-31): the evidence-audit park previously wrote its state as PROSE only
// ("missing evidence reference replaced by apple-cves audit; missing_ref_count=..."). repair-cache
// re-admits a deferred row by matching prose, so a park whose wording matched neither legacy
// phrase became invisible to the sweep forever and returned Disposition="noop-status" on every
// pass. That silently removed 758 macOS rows (217 at priority >= 90, 43 at CVSS >= 9.0, incl.
// CVE-2026-43773 HFS CVSS 9.8) from the variant-diff queue, while their same-advisory siblings
// carrying the legacy phrase were re-admitted normally. Direct violation of the CLAUDE.md
// "Structured signals, not substring matching" hard rule: gate on this enum, never on the reason.
const AppleCVESubstatusEvidenceRefMissing = "evidence-ref-missing"

// AppleCVESubstatusBelowChainFloor is the typed park state for a macOS row whose
// fix version is OLDER than the oldest entry in the variant-target chain
// (data/intel/macos_variant_targets.json). The chain is generated from
// `softwareupdate --list-full-installers`, which only advertises the handful of
// releases Apple currently offers, so no amount of producer running can stage an
// old/new pair for a version below that floor.
//
// BUILD-BOUNDED, never terminal: extend the chain downward and repair-cache
// re-admits the row automatically on the next sweep.
//
// Why it exists (2026-09-01): a below-floor row stayed at
// needs-diff/missing-version-cache forever. needs-diff is the only status the
// variant-diff yield queue admits, so those rows re-ranked every pass, burned one
// lease apiece, and each hunt cycle filed a fresh overseer source request naming
// the same producer gap. Measured on the live matrix at fix time: 1134 of 1315
// macOS needs-diff rows (86%) sat below the 26.3.2/25D2140 floor, and 42 of the
// 139 unfixed hunter source requests describe instances of this one class.
const AppleCVESubstatusBelowChainFloor = "below-chain-floor"

func preserveAppleCVEStatusContextOnBackfill(row AppleCVEMatrixRow) bool {
	status := strings.ToLower(strings.TrimSpace(row.Status))
	substatus := strings.ToLower(strings.TrimSpace(row.StatusSubstatus))
	switch {
	case status == "needs-diff" && substatus == "missing-version-cache":
		return true
	case status == "needs-diff" && substatus == AppleCVESubstatusChangedLeafRequired:
		return true
	case status == "diffed" && substatus == AppleCVESubstatusNeedsReach:
		return true
	case status == "deferred" && substatus == "historical-victim-required":
		return true
	// A no-same-line-predecessor park is derived state that a sync/backfill must
	// not silently reset to needs-diff, or the row resumes re-serving every pass.
	case status == "deferred" && substatus == AppleCVESubstatusNoSameLinePredecessor:
		return true
	// Same reasoning: an evidence-ref park is derived state a sync/backfill must not reset, or the
	// row loses the typed field repair-cache re-admits it by and rots back into prose-only limbo.
	case status == "deferred" && substatus == AppleCVESubstatusEvidenceRefMissing:
		return true
	// Same reasoning: a below-chain-floor park is derived state. A sync/backfill
	// that reset it to needs-diff would put the row straight back into the queue
	// it can never leave, which is the defect the park exists to stop.
	case status == "deferred" && substatus == AppleCVESubstatusBelowChainFloor:
		return true
	default:
		return appleCVETerminalStatus(status) && strings.TrimSpace(row.StatusSubstatus) != ""
	}
}

func shouldReplaceAppleCVETaxonomy(currentCategory, currentClass, nextCategory, nextClass string) bool {
	return shouldReplaceAppleCVETaxonomyWithContext(currentCategory, currentClass, nextCategory, nextClass, "", "")
}

// shouldReplaceAppleCVETaxonomyWithContext decides whether a backfill may replace a
// persisted CVE taxonomy. The anti-churn guard normally refuses to overwrite a real
// category with the fallback "other"/"unknown", but it makes an exception for rows
// that were parked as third_party_upstream by the removed hardcoded-component rule
// (apache, curl, libarchive, openssh, perl, ruby with "multiple issues in") and that
// do NOT carry the explicit "assigned by a third party" scope gate. Those rows are
// Apple-delivered software and must be reclaimed so the hunter sees them.
func shouldReplaceAppleCVETaxonomyWithContext(currentCategory, currentClass, nextCategory, nextClass, component, description string) bool {
	currentCategory = strings.TrimSpace(currentCategory)
	currentClass = strings.TrimSpace(currentClass)
	nextCategory = strings.TrimSpace(nextCategory)
	nextClass = strings.TrimSpace(nextClass)
	if nextCategory == "" || nextClass == "" {
		return false
	}
	if currentCategory == "third_party_upstream" &&
		!strings.Contains(strings.ToLower(description), "assigned by a third party") &&
		appleCVEWasThirdPartyUpstreamHardcodedPark(component, description) {
		return true
	}
	if nextCategory == "other" || nextClass == "unknown" {
		return false
	}
	return currentCategory == "" || currentClass == "" || currentCategory == "other" || currentClass == "unknown" ||
		(currentCategory == "sandbox_escape" && currentClass == "sandbox escape" &&
			nextCategory == "web_policy_bypass" && nextClass == "iframe sandbox policy bypass") ||
		(currentCategory == "privilege_escalation" && currentClass == "kernel" &&
			(nextCategory == "information_disclosure" || nextCategory == "memory_corruption" || nextCategory == "denial_of_service"))
}

// appleCVEWasThirdPartyUpstreamHardcodedPark returns true for rows that matched the
// old hardcoded component-name downgrade removed in the Apple-delivered scope fix.
// It is used only by the backfill reclaim path; new rows never pass through this gate.
func appleCVEWasThirdPartyUpstreamHardcodedPark(component, text string) bool {
	t := strings.ToLower(component + " " + text)
	switch normalizeAppleCVEComponentName(component) {
	case "apache", "curl", "libarchive", "openssh", "perl", "ruby":
		return strings.Contains(t, "multiple issues in")
	default:
		return false
	}
}

func appleCVEMatrixRouteEqual(a, b AppleCVEMatrixRow) bool {
	return a.Category == b.Category &&
		a.VulnClass == b.VulnClass &&
		reflectAppleStringSlicesEqual(a.TargetImages, b.TargetImages) &&
		a.Status == b.Status &&
		a.StatusSubstatus == b.StatusSubstatus &&
		a.StatusReason == b.StatusReason &&
		a.Priority == b.Priority &&
		a.LeadKey == b.LeadKey
}

func reflectAppleStringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *AppleCVEStore) Sync(ctx context.Context, opts AppleCVESyncOptions) (*AppleCVESyncResult, error) {
	if opts.IndexURL == "" {
		opts.IndexURL = DefaultAppleSecurityReleasesURL
	}
	if opts.Product == "" {
		opts.Product = "macOS"
	}
	result := &AppleCVESyncResult{IndexURL: opts.IndexURL}
	cvss := newAppleCVSSEnricher(opts.CVSSBaseURL, opts.CVSSLookupLimit)
	body, err := s.fetch(ctx, opts.IndexURL)
	if err != nil {
		return nil, err
	}
	releases, err := ParseAppleSecurityIndex(strings.NewReader(string(body)), opts.IndexURL)
	if err != nil {
		return nil, err
	}
	cutoff := time.Time{}
	if opts.SinceDays > 0 {
		cutoff = time.Now().AddDate(0, 0, -opts.SinceDays)
	}
	staleBefore, staleEnabled := appleAdvisoryStaleCutoff(opts.RefetchStaleAfterDays, time.Now())
	stored, err := s.storedAdvisoryFetchState(ctx)
	if err != nil {
		return nil, err
	}
	for _, rel := range releases {
		if !appleReleaseMatchesProduct(rel, opts.Product) || !rel.HasAdvisory || rel.NoPublishedCVE {
			continue
		}
		state, known := stored[rel.URL]
		staleRefetch := false
		if !cutoff.IsZero() {
			if parsed, ok := parseAppleDate(rel.ReleaseDate); ok && parsed.Before(cutoff) {
				// Outside the release-date window. Admit it anyway when its stored body
				// is older than the refresh TTL: that is the only way an entry Apple
				// appended after publication can ever reach the matrix.
				if !(staleEnabled && known && state.IsStale(staleBefore)) {
					continue
				}
				staleRefetch = true
			}
		}
		result.ReleasesSeen++
		if opts.LimitReleases > 0 && result.Fetched >= opts.LimitReleases {
			continue
		}
		advisoryBody, err := s.fetch(ctx, rel.URL)
		if err != nil {
			return result, fmt.Errorf("fetch %s: %w", rel.URL, err)
		}
		if staleRefetch {
			result.Refetched++
		}
		if known && state.SHA256 != "" && state.SHA256 != appleAdvisorySHA256(advisoryBody) {
			result.AdvisoriesChanged++
		}
		if err := s.upsertRelease(ctx, rel, advisoryBody); err != nil {
			return result, err
		}
		entries, err := ParseAppleAdvisory(strings.NewReader(string(advisoryBody)), rel)
		if err != nil {
			return result, fmt.Errorf("parse %s: %w", rel.URL, err)
		}
		result.Fetched++
		result.Entries += len(entries)
		for _, entry := range entries {
			rows := MatrixRowsFromAppleEntry(entry)
			for _, row := range rows {
				s.enrichAppleCVSS(ctx, &row, cvss, result)
				if err := s.UpsertMatrixRow(ctx, row); err != nil {
					return result, err
				}
				result.Rows++
			}
		}
	}
	return result, nil
}

func (s *AppleCVEStore) fetch(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "APPLEWORM-Autonomous/1.0 Apple-CVE-Matrix")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return io.ReadAll(resp.Body)
}

// appleAdvisoryFetchState is the stored ingest identity of one advisory: when its body
// was last read and what it hashed to. raw_sha256 existed in the schema but nothing ever
// compared it, so an amended advisory produced no signal at all.
type appleAdvisoryFetchState struct {
	SHA256    string
	FetchedAt time.Time
	HasFetch  bool
}

// IsStale reports whether the stored body predates the refresh cutoff. An advisory with
// no recorded fetched_at is treated as stale: unknown freshness must not read as fresh.
func (a appleAdvisoryFetchState) IsStale(before time.Time) bool {
	if !a.HasFetch {
		return true
	}
	return a.FetchedAt.Before(before)
}

// appleAdvisoryStaleCutoff resolves the TTL. 0 means "use the default"; a negative value
// disables the staleness axis entirely.
func appleAdvisoryStaleCutoff(refetchAfterDays int, now time.Time) (time.Time, bool) {
	if refetchAfterDays < 0 {
		return time.Time{}, false
	}
	if refetchAfterDays == 0 {
		refetchAfterDays = DefaultAppleAdvisoryRefetchDays
	}
	return now.AddDate(0, 0, -refetchAfterDays), true
}

func appleAdvisorySHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *AppleCVEStore) storedAdvisoryFetchState(ctx context.Context) (map[string]appleAdvisoryFetchState, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT url, raw_sha256, fetched_at FROM apple_advisories`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]appleAdvisoryFetchState)
	for rows.Next() {
		var url, sha, fetchedAt string
		if err := rows.Scan(&url, &sha, &fetchedAt); err != nil {
			return nil, err
		}
		state := appleAdvisoryFetchState{SHA256: strings.TrimSpace(sha)}
		if parsed, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(fetchedAt)); err == nil {
			state.FetchedAt, state.HasFetch = parsed, true
		}
		out[url] = state
	}
	return out, rows.Err()
}

func (s *AppleCVEStore) upsertRelease(ctx context.Context, rel AppleSecurityRelease, raw []byte) error {
	product, version := productVersionFromRelease(rel.Title, rel.AvailableFor)
	sum := sha256.Sum256(raw)
	now := time.Now().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO apple_advisories
(url, title, product, version, available_for, release_date, has_advisory, no_published_cve, raw_sha256, fetched_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(url) DO UPDATE SET
	title=excluded.title,
	product=excluded.product,
	version=excluded.version,
	available_for=excluded.available_for,
	release_date=excluded.release_date,
	has_advisory=excluded.has_advisory,
	no_published_cve=excluded.no_published_cve,
	raw_sha256=excluded.raw_sha256,
	fetched_at=excluded.fetched_at,
	updated_at=excluded.updated_at`,
		rel.URL, rel.Title, product, version, rel.AvailableFor, rel.ReleaseDate,
		boolInt(rel.HasAdvisory), boolInt(rel.NoPublishedCVE), hex.EncodeToString(sum[:]), now, now)
	return err
}

type appleCVSSEnricher struct {
	baseURL string
	limit   int
	cache   map[string]float64
}

func newAppleCVSSEnricher(baseURL string, limit int) *appleCVSSEnricher {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		baseURL = DefaultCVEServicesURL
	}
	return &appleCVSSEnricher{
		baseURL: baseURL,
		limit:   limit,
		cache:   map[string]float64{},
	}
}

func (s *AppleCVEStore) enrichAppleCVSS(ctx context.Context, row *AppleCVEMatrixRow, cvss *appleCVSSEnricher, result *AppleCVESyncResult) {
	if row == nil || cvss == nil || result == nil || row.CVSSScore > 0 {
		return
	}
	cveID := strings.TrimSpace(row.CVEID)
	if cveID == "" {
		return
	}
	if score := s.lookupAppleCVSSScore(ctx, cveID); score > 0 {
		row.CVSSScore = score
		return
	}
	if score, ok := cvss.cache[cveID]; ok {
		row.CVSSScore = score
		return
	}
	if cvss.limit <= 0 {
		result.CVSSSkipped++
		return
	}
	if result.CVSSLookups >= cvss.limit {
		result.CVSSSkipped++
		return
	}
	result.CVSSLookups++
	score, source, err := s.fetchAppleCVSSScore(ctx, cvss.baseURL, cveID)
	if err != nil {
		result.CVSSUnavailable++
		cvss.cache[cveID] = 0
		return
	}
	cvss.cache[cveID] = score
	if score <= 0 {
		result.CVSSUnavailable++
		return
	}
	row.CVSSScore = score
	result.CVSSEnriched++
	_ = s.storeAppleCVSSScore(ctx, cveID, score, source)
}

func (s *AppleCVEStore) fetchAppleCVSSScore(ctx context.Context, baseURL, cveID string) (float64, string, error) {
	rawURL, source, err := appleCVSSLookupURL(baseURL, cveID)
	if err != nil {
		return 0, source, err
	}
	body, err := s.fetch(ctx, rawURL)
	if err != nil {
		return 0, source, err
	}
	score := appleCVSSScoreFromJSON(body)
	return score, source, nil
}

func appleCVSSLookupURL(baseURL, cveID string) (string, string, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	cveID = strings.TrimSpace(cveID)
	if baseURL == "" {
		baseURL = DefaultCVEServicesURL
	}
	if cveID == "" {
		return "", "cvss-api", fmt.Errorf("empty CVE id")
	}
	if strings.Contains(baseURL, "services.nvd.nist.gov") || strings.Contains(baseURL, "/rest/json") {
		u, err := url.Parse(baseURL)
		if err != nil {
			return "", "nvd", err
		}
		path := strings.TrimRight(u.Path, "/")
		switch {
		case strings.HasSuffix(path, "/cves/2.0"):
		case strings.HasSuffix(path, "/cves"):
			path += "/2.0"
		default:
			path += "/cves/2.0"
		}
		u.Path = path
		q := u.Query()
		q.Set("cveId", cveID)
		u.RawQuery = q.Encode()
		return u.String(), "nvd", nil
	}
	return baseURL + "/" + url.PathEscape(cveID), "cve-services", nil
}

type appleCVSSData struct {
	BaseScore float64 `json:"baseScore"`
}

type appleCVSSMetric struct {
	CVSSV40 *appleCVSSData `json:"cvssV4_0"`
	CVSSV31 *appleCVSSData `json:"cvssV3_1"`
	CVSSV30 *appleCVSSData `json:"cvssV3_0"`
	CVSSV2  *appleCVSSData `json:"cvssV2_0"`
	CVSS    *appleCVSSData `json:"cvssData"`
}

type cveServicesCVSSResponse struct {
	Containers struct {
		CNA struct {
			Metrics []appleCVSSMetric `json:"metrics"`
		} `json:"cna"`
		ADP []struct {
			Metrics []appleCVSSMetric `json:"metrics"`
		} `json:"adp"`
	} `json:"containers"`
}

type nvdCVSSResponse struct {
	Vulnerabilities []struct {
		CVE struct {
			Metrics struct {
				CVSSMetricV40 []appleCVSSMetric `json:"cvssMetricV40"`
				CVSSMetricV31 []appleCVSSMetric `json:"cvssMetricV31"`
				CVSSMetricV30 []appleCVSSMetric `json:"cvssMetricV30"`
				CVSSMetricV2  []appleCVSSMetric `json:"cvssMetricV2"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func appleCVSSScoreFromJSON(body []byte) float64 {
	var best float64
	var services cveServicesCVSSResponse
	if err := json.Unmarshal(body, &services); err == nil {
		best = maxAppleCVSSScore(best, bestAppleCVSSMetricScore(services.Containers.CNA.Metrics))
		for _, adp := range services.Containers.ADP {
			best = maxAppleCVSSScore(best, bestAppleCVSSMetricScore(adp.Metrics))
		}
	}
	var nvd nvdCVSSResponse
	if err := json.Unmarshal(body, &nvd); err == nil {
		for _, vuln := range nvd.Vulnerabilities {
			best = maxAppleCVSSScore(best, bestAppleCVSSMetricScore(vuln.CVE.Metrics.CVSSMetricV40))
			best = maxAppleCVSSScore(best, bestAppleCVSSMetricScore(vuln.CVE.Metrics.CVSSMetricV31))
			best = maxAppleCVSSScore(best, bestAppleCVSSMetricScore(vuln.CVE.Metrics.CVSSMetricV30))
			best = maxAppleCVSSScore(best, bestAppleCVSSMetricScore(vuln.CVE.Metrics.CVSSMetricV2))
		}
	}
	return best
}

func bestAppleCVSSMetricScore(metrics []appleCVSSMetric) float64 {
	var best float64
	for _, metric := range metrics {
		for _, data := range []*appleCVSSData{metric.CVSSV40, metric.CVSSV31, metric.CVSSV30, metric.CVSSV2, metric.CVSS} {
			if data == nil {
				continue
			}
			best = maxAppleCVSSScore(best, data.BaseScore)
		}
	}
	return best
}

func maxAppleCVSSScore(a, b float64) float64 {
	if b > a {
		return b
	}
	return a
}

func (s *AppleCVEStore) UpsertMatrixRow(ctx context.Context, row AppleCVEMatrixRow) error {
	if row.CVEID == "" || row.AdvisoryURL == "" || row.Component == "" {
		return fmt.Errorf("apple CVE matrix row requires cve/advisory/component")
	}
	if row.LeadKey == "" {
		row.LeadKey = AppleCVELeadKey(row)
	}
	// A terminal verdict is family-scoped (see MarkLead), so a backport row
	// discovered by a later advisory sync must not reopen the same
	// CVE/product/component as fresh work. The ON CONFLICT clause preserves a
	// terminal verdict only for an existing release row; inherit the newest
	// family verdict here to cover genuinely new release siblings as well.
	var familyStatus, familySubstatus, familyReason, familyEvidence, familyLastDiffed string
	if err := s.db.QueryRowContext(ctx, `
SELECT status, status_substatus, status_reason, diff_evidence, last_diffed
FROM apple_cve_matrix
WHERE cve_id=? AND product=? AND component=?
  AND status IN ('covered','dead')
ORDER BY updated_at DESC
LIMIT 1`, row.CVEID, row.Product, row.Component).Scan(&familyStatus, &familySubstatus, &familyReason, &familyEvidence, &familyLastDiffed); err == nil {
		row.Status = familyStatus
		row.StatusSubstatus = familySubstatus
		row.StatusReason = familyReason
		row.DiffEvidence = familyEvidence
		row.LastDiffed = familyLastDiffed
		row.DiffBlockerCode = ""
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if row.Status == "" {
		row.Status = appleCVEInitialStatusForRow(row)
	}
	if row.CVSSScore <= 0 {
		row.CVSSScore = s.lookupAppleCVSSScore(ctx, row.CVEID)
	}
	row.Priority = appleCVEApplyCVSSPriority(row.Priority, row.CVSSScore)
	normalizedStatus, err := NormalizeAppleCVEMarkStatus(row.Status, row.DiffEvidence)
	if err != nil {
		return err
	}
	row.Status = normalizedStatus
	substatus, reason := appleCVEStatusContext(row)
	if appleCVETerminalStatus(row.Status) && strings.TrimSpace(row.StatusSubstatus) != "" {
		// Family inheritance above already supplied the typed terminal context.
	} else if preserveAppleCVEStatusContextOnBackfill(row) {
		row.StatusSubstatus = strings.TrimSpace(row.StatusSubstatus)
		row.StatusReason = strings.TrimSpace(row.StatusReason)
		if row.StatusReason == "" {
			row.StatusReason = reason
		}
	} else {
		row.StatusSubstatus, row.StatusReason = substatus, reason
	}
	row.MissReviewStatus = normalizeAppleCVEMissReviewStatusOrDefault(row.MissReviewStatus)
	row.UpdatedAt = time.Now()
	targets, err := marshalAppleStringSlice(row.TargetImages)
	if err != nil {
		return err
	}
	bugzilla, err := marshalAppleStringSlice(row.BugzillaIDs)
	if err != nil {
		return err
	}
	prescribedLedgerPath, prescribedMatchKey := "", ""
	if row.PrescribedDurableFix != nil {
		prescribedLedgerPath = strings.TrimSpace(row.PrescribedDurableFix.LedgerPath)
		prescribedMatchKey = strings.TrimSpace(row.PrescribedDurableFix.MatchKey)
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO apple_cve_matrix
(cve_id, advisory_url, release_name, release_date, product, version, component, impact, description, available_for, category, vuln_class, target_images, bugzilla_ids, status, status_substatus, status_reason, miss_review_status, miss_review_substatus, miss_review_root_cause, miss_review_appleworm_change, miss_review_evidence, miss_review_updated_at, prescribed_ledger_path, prescribed_match_key, priority, cvss_score, last_diffed, diff_evidence, diff_blocker_code, lead_key, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cve_id, advisory_url, component) DO UPDATE SET
	release_name=excluded.release_name,
	release_date=excluded.release_date,
	product=excluded.product,
	version=excluded.version,
	impact=excluded.impact,
	description=excluded.description,
	available_for=excluded.available_for,
	category=excluded.category,
	vuln_class=excluded.vuln_class,
	target_images=excluded.target_images,
	bugzilla_ids=excluded.bugzilla_ids,
	status=CASE
		WHEN apple_cve_matrix.status IN ('diffed','covered','dead','deferred') THEN apple_cve_matrix.status
		ELSE excluded.status
	END,
	status_substatus=CASE
		WHEN apple_cve_matrix.status IN ('diffed','covered','dead','deferred') AND apple_cve_matrix.status_substatus <> '' THEN apple_cve_matrix.status_substatus
		WHEN apple_cve_matrix.status = 'needs-diff' AND apple_cve_matrix.status_substatus IN ('missing-version-cache','changed-leaf-required') THEN apple_cve_matrix.status_substatus
		ELSE excluded.status_substatus
	END,
	status_reason=CASE
		WHEN apple_cve_matrix.status IN ('diffed','covered','dead','deferred') AND apple_cve_matrix.status_reason <> '' THEN apple_cve_matrix.status_reason
		WHEN apple_cve_matrix.status = 'needs-diff' AND apple_cve_matrix.status_substatus IN ('missing-version-cache','changed-leaf-required') THEN apple_cve_matrix.status_reason
		ELSE excluded.status_reason
	END,
	miss_review_status=CASE
		WHEN trim(apple_cve_matrix.miss_review_status) <> '' THEN apple_cve_matrix.miss_review_status
		ELSE excluded.miss_review_status
	END,
	miss_review_substatus=apple_cve_matrix.miss_review_substatus,
	miss_review_root_cause=apple_cve_matrix.miss_review_root_cause,
	miss_review_appleworm_change=apple_cve_matrix.miss_review_appleworm_change,
	miss_review_evidence=apple_cve_matrix.miss_review_evidence,
	miss_review_updated_at=apple_cve_matrix.miss_review_updated_at,
	prescribed_ledger_path=apple_cve_matrix.prescribed_ledger_path,
	prescribed_match_key=apple_cve_matrix.prescribed_match_key,
	priority=excluded.priority,
	cvss_score=excluded.cvss_score,
	lead_key=excluded.lead_key,
	updated_at=excluded.updated_at`,
		row.CVEID, row.AdvisoryURL, row.ReleaseName, row.ReleaseDate, row.Product, row.Version,
		row.Component, row.Impact, row.Description, row.AvailableFor, row.Category, row.VulnClass,
		string(targets), string(bugzilla), row.Status, row.StatusSubstatus, row.StatusReason,
		row.MissReviewStatus, row.MissReviewSubstatus, row.MissReviewRootCause, row.MissReviewAPPLEWORMChange, row.MissReviewEvidence, row.MissReviewUpdatedAt,
		prescribedLedgerPath, prescribedMatchKey,
		row.Priority, row.CVSSScore, row.LastDiffed, row.DiffEvidence, row.DiffBlockerCode, row.LeadKey, row.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

func (s *AppleCVEStore) lookupAppleCVSSScore(ctx context.Context, cveID string) float64 {
	cveID = strings.TrimSpace(cveID)
	if cveID == "" {
		return 0
	}
	var score float64
	err := s.db.QueryRowContext(ctx, `SELECT cvss_score FROM apple_cve_cvss_cache WHERE cve_id = ? AND cvss_score > 0`, cveID).Scan(&score)
	if err == nil {
		return score
	}
	err = s.db.QueryRowContext(ctx, `SELECT cvss_score FROM cves WHERE id = ? AND cvss_score > 0`, cveID).Scan(&score)
	if err != nil {
		return 0
	}
	return score
}

func (s *AppleCVEStore) storeAppleCVSSScore(ctx context.Context, cveID string, score float64, source string) error {
	cveID = strings.TrimSpace(cveID)
	if cveID == "" || score <= 0 {
		return nil
	}
	if strings.TrimSpace(source) == "" {
		source = "cvss-api"
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO apple_cve_cvss_cache (cve_id, cvss_score, source, fetched_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(cve_id) DO UPDATE SET
	cvss_score=excluded.cvss_score,
	source=excluded.source,
	fetched_at=excluded.fetched_at`,
		cveID, score, source, time.Now().Format(time.RFC3339Nano))
	return err
}

func (s *AppleCVEStore) Matrix(ctx context.Context, q AppleCVEQuery) ([]AppleCVEMatrixRow, error) {
	query := `SELECT m.cve_id, m.advisory_url, m.release_name, m.release_date, m.product, m.version, m.component, m.impact, m.description, m.available_for, m.category, m.vuln_class, m.target_images, m.bugzilla_ids, m.status, m.status_substatus, m.status_reason, m.miss_review_status, m.miss_review_substatus, m.miss_review_root_cause, m.miss_review_appleworm_change, m.miss_review_evidence, m.miss_review_updated_at, m.prescribed_ledger_path, m.prescribed_match_key, m.priority, m.cvss_score, m.last_diffed, m.diff_evidence, m.diff_blocker_code, m.lead_key, m.updated_at, COALESCE(vl.cve_id, ''), COALESCE(vl.source_url, ''), COALESCE(vl.fetched_at, ''), COALESCE(vl.raw_sha256, ''), COALESCE(vl.title, ''), COALESCE(vl.description, ''), COALESCE(vl.affected_products, '[]'), COALESCE(vl.published_at, ''), COALESCE(vl.updated_at, ''), COALESCE(vl.external_cvss_score, 0), COALESCE(vl.external_cwes, '[]'), COALESCE(vl.external_references, '[]'), COALESCE(vl.kev_count, 0), COALESCE(vl.sighting_count, 0), COALESCE(vl.comment_count, 0), COALESCE(vl.bundle_count, 0), COALESCE(vl.epss_score, 0), COALESCE(vl.epss_percentile, 0), COALESCE(vl.epss_date, '') FROM apple_cve_matrix m LEFT JOIN apple_cve_vulnlookup vl ON vl.cve_id = upper(m.cve_id) WHERE 1=1`
	var args []any
	if strings.TrimSpace(q.Product) != "" && strings.ToLower(strings.TrimSpace(q.Product)) != "all" {
		query += " AND (lower(m.product) = lower(?) OR lower(m.available_for) LIKE ?)"
		p := strings.TrimSpace(q.Product)
		args = append(args, p, "%"+strings.ToLower(p)+"%")
	}
	if strings.TrimSpace(q.AdvisoryURL) != "" {
		query += " AND m.advisory_url = ?"
		args = append(args, strings.TrimSpace(q.AdvisoryURL))
	}
	if strings.TrimSpace(q.ReleaseName) != "" {
		cond, condArgs := appleCVEReleaseNameFilterSQL("m", q.ReleaseName)
		query += " AND " + cond
		args = append(args, condArgs...)
	}
	if strings.TrimSpace(q.Version) != "" {
		cond, condArgs := appleCVEVersionFilterSQL("m.version", q.Version)
		query += " AND " + cond
		args = append(args, condArgs...)
	}
	if strings.TrimSpace(q.Status) != "" && strings.ToLower(strings.TrimSpace(q.Status)) != "all" {
		query += " AND m.status = ?"
		args = append(args, strings.TrimSpace(q.Status))
	}
	if strings.TrimSpace(q.MissReviewStatus) != "" && strings.ToLower(strings.TrimSpace(q.MissReviewStatus)) != "all" {
		query += " AND m.miss_review_status = ?"
		args = append(args, strings.TrimSpace(q.MissReviewStatus))
	}
	if q.OldestFirst {
		query += " ORDER BY " + appleCVEVersionOrderSQL("m.version") + " ASC, m.release_date ASC, " + appleCVEVulnLookupPriorityOrderSQL() + " DESC, m.cve_id ASC"
	} else if q.NewestFirst {
		query += " ORDER BY " + appleCVEVersionOrderSQL("m.version") + " DESC, " + appleCVEVulnLookupPriorityOrderSQL() + " DESC, m.release_date DESC, m.cve_id ASC"
	} else {
		query += " ORDER BY " + appleCVEVulnLookupPriorityOrderSQL() + " DESC, m.release_date DESC, m.cve_id ASC"
	}
	if q.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, q.Limit)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AppleCVEMatrixRow, 0)
	for rows.Next() {
		row, err := scanAppleCVEMatrixRowWithVulnLookup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachPublicResearch(ctx, out); err != nil {
		return nil, err
	}
	if err := s.attachUpstreamFixFiles(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetUpstreamFixFiles records the upstream fix commit's changed file paths for
// a matrix row (populated from ResolveUpstreamFixCommit results). The upsert
// path never touches this column, so re-ingesting an advisory keeps it.
func (s *AppleCVEStore) SetUpstreamFixFiles(ctx context.Context, cveID, component string, files []string) error {
	enc, err := marshalAppleStringSlice(uniqueStrings(files))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE apple_cve_matrix SET upstream_fix_files=? WHERE cve_id=? AND component=?`, string(enc), cveID, component)
	return err
}

func (s *AppleCVEStore) attachUpstreamFixFiles(ctx context.Context, rows []AppleCVEMatrixRow) error {
	if len(rows) == 0 {
		return nil
	}
	r, err := s.db.QueryContext(ctx, `SELECT cve_id, component, upstream_fix_files FROM apple_cve_matrix WHERE upstream_fix_files <> '[]' AND upstream_fix_files <> ''`)
	if err != nil {
		return err
	}
	defer r.Close()
	byKey := map[string][]string{}
	for r.Next() {
		var id, comp, raw string
		if err := r.Scan(&id, &comp, &raw); err != nil {
			return err
		}
		byKey[id+"\x00"+comp] = unmarshalAppleStringSlice(raw)
	}
	if err := r.Err(); err != nil {
		return err
	}
	for i := range rows {
		if f, ok := byKey[rows[i].CVEID+"\x00"+rows[i].Component]; ok {
			rows[i].UpstreamFixFiles = f
		}
	}
	return nil
}

// MatrixStatusIndex returns the COMPLETE status index of the matrix -- cve id,
// product, version, component, status and lead key for every row -- in the same
// newest-first order Matrix uses.
//
// Lifecycle gates that GROUP rows (terminal-sibling drift, stage backlogs) must
// see every row. A paged window silently hides a group whose terminal row sorts
// inside the page while its active siblings sort outside it, which turns a real
// drift into a green "0": the lifecycle admission read a 1000-row newest-first
// page of a 3.5k-row matrix and reported terminal-sibling-drift=0 for
// CVE-2026-43750 macOS Wi-Fi (covered 26.6 + needs-diff 15.7.8/14.8.8) while
// pipeline-metrics, which reads the full macOS matrix, alerted on that same
// group every pass.
//
// This query therefore takes NO limit by construction -- there is no Limit knob
// a caller can shrink -- and selects only the grouping columns so a full-table
// scan stays cheap.
func (s *AppleCVEStore) MatrixStatusIndex(ctx context.Context) ([]AppleCVEMatrixRow, error) {
	query := `SELECT m.cve_id, m.product, m.version, m.component, m.status, m.lead_key FROM apple_cve_matrix m LEFT JOIN apple_cve_vulnlookup vl ON vl.cve_id = upper(m.cve_id) ORDER BY ` +
		appleCVEVersionOrderSQL("m.version") + " DESC, " + appleCVEVulnLookupPriorityOrderSQL() + " DESC, m.release_date DESC, m.cve_id ASC"
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AppleCVEMatrixRow, 0)
	for rows.Next() {
		var row AppleCVEMatrixRow
		if err := rows.Scan(&row.CVEID, &row.Product, &row.Version, &row.Component, &row.Status, &row.LeadKey); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func appleCVEVersionOrderSQL(column string) string {
	if strings.TrimSpace(column) == "" {
		column = "version"
	}
	major := "CAST(substr(" + column + ", 1, instr(" + column + " || '.', '.') - 1) AS INTEGER)"
	rest := "substr(" + column + " || '.0.0', instr(" + column + " || '.0.0', '.') + 1)"
	minor := "CAST(substr(" + rest + ", 1, instr(" + rest + ", '.') - 1) AS INTEGER)"
	patchRest := "substr(" + rest + ", instr(" + rest + ", '.') + 1)"
	patch := "CAST(substr(" + patchRest + ", 1, instr(" + patchRest + ", '.') - 1) AS INTEGER)"
	return "(" + major + " * 1000000 + " + minor + " * 1000 + " + patch + ")"
}

func appleCVEVersionFilterSQL(column, version string) (string, []any) {
	aliases := appleCVEVersionQueryAliases(version)
	if len(aliases) == 0 {
		return "lower(" + column + ") = lower(?)", []any{strings.TrimSpace(version)}
	}
	placeholders := make([]string, 0, len(aliases))
	args := make([]any, 0, len(aliases))
	for _, alias := range aliases {
		placeholders = append(placeholders, "?")
		args = append(args, strings.ToLower(alias))
	}
	return "lower(" + column + ") IN (" + strings.Join(placeholders, ",") + ")", args
}

func appleCVEVersionQueryAliases(version string) []string {
	return AppleOSVersionAliases(version)
}

func appleCVEReleaseNameFilterSQL(alias, releaseName string) (string, []any) {
	trimmed := strings.TrimSpace(releaseName)
	conds := []string{"lower(" + alias + ".release_name) = lower(?)"}
	args := []any{trimmed}
	if product, version, ok := appleCVEReleaseQueryProductVersion(trimmed); ok {
		versionCond, versionArgs := appleCVEVersionFilterSQL(alias+".version", version)
		conds = append(conds, "(lower("+alias+".product) = ? AND "+versionCond+")")
		args = append(args, strings.ToLower(product))
		args = append(args, versionArgs...)
	}
	return "(" + strings.Join(conds, " OR ") + ")", args
}

func appleCVEReleaseQueryProductVersion(releaseName string) (string, string, bool) {
	fields := strings.Fields(strings.TrimSpace(releaseName))
	if len(fields) < 2 {
		return "", "", false
	}
	product := strings.ToLower(fields[0])
	switch product {
	case "macos", "ios", "ipados", "safari":
	default:
		return "", "", false
	}
	for i := len(fields) - 1; i >= 1; i-- {
		token := appleCVENormalizeReleaseVersionToken(fields[i])
		if appleCVENumericVersionToken(token) {
			return product, token, true
		}
	}
	return "", "", false
}

func appleCVENormalizeReleaseVersionToken(version string) string {
	return AppleOSVersionToken(version)
}

func appleCVENumericVersionToken(version string) bool {
	if version == "" {
		return false
	}
	parts := strings.Split(version, ".")
	if len(parts) > 3 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

// AppleOSVersionToken extracts the comparable release token from Apple product
// prose such as "macOS 27.0" or "Safari 18". It does not choose a "latest"
// version and it does not cross major/minor train boundaries.
func AppleOSVersionToken(version string) string {
	version = strings.ToLower(strings.TrimSpace(version))
	version = strings.Trim(version, "(),;:")
	for _, prefix := range []string{"macos ", "ios ", "ipados ", "safari "} {
		version = strings.TrimPrefix(version, prefix)
	}
	if fields := strings.Fields(version); len(fields) > 0 {
		version = fields[0]
	}
	return strings.Trim(version, "(),;:")
}

// AppleOSVersionAliases returns zero-component aliases for one Apple release
// line: 27 -> 27,27.0,27.0.0 and 26.6.0 -> 26.6,26.6.0. It deliberately does
// not include neighbouring maintained trains such as 26.6, 26.7, or 27.1.
func AppleOSVersionAliases(version string) []string {
	token := AppleOSVersionToken(version)
	if token == "" {
		return nil
	}
	if !appleCVENumericVersionToken(token) {
		return []string{token}
	}
	parts := strings.Split(token, ".")
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	canon := strings.Join(parts, ".")
	var aliases []string
	for candidate := canon; ; candidate += ".0" {
		aliases = append(aliases, candidate)
		if len(strings.Split(candidate, ".")) >= 3 {
			break
		}
	}
	return aliases
}

// AppleOSVersionOrder parses a dotted Apple OS release version into comparable
// numeric components. Non-numeric labels fail closed for ordering decisions.
func AppleOSVersionOrder(version string) ([]int, bool) {
	token := AppleOSVersionToken(version)
	if token == "" || !appleCVENumericVersionToken(token) {
		return nil, false
	}
	parts := strings.Split(token, ".")
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 0 {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// AppleOSVersionSameLine reports whether two version strings name the same
// Apple release line modulo omitted zero components. It preserves Apple's
// parallel trains: 27 == 27.0, but 27 != 27.1 and 26.6 != 27.0.
func AppleOSVersionSameLine(a, b string) bool {
	left, okLeft := AppleOSVersionOrder(a)
	right, okRight := AppleOSVersionOrder(b)
	if !okLeft || !okRight {
		ta := AppleOSVersionToken(a)
		return ta != "" && ta == AppleOSVersionToken(b)
	}
	for len(left) > 0 && left[len(left)-1] == 0 {
		left = left[:len(left)-1]
	}
	for len(right) > 0 && right[len(right)-1] == 0 {
		right = right[:len(right)-1]
	}
	if len(left) != len(right) || len(left) == 0 {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// AppleOSVersionOlder reports a < b for Apple dotted numeric release versions.
// Missing trailing zero components compare equal; unparseable input is not older.
func AppleOSVersionOlder(a, b string) bool {
	left, okLeft := AppleOSVersionOrder(a)
	right, okRight := AppleOSVersionOrder(b)
	if !okLeft || !okRight {
		return false
	}
	for i := 0; i < len(left) || i < len(right); i++ {
		l, r := 0, 0
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		if l != r {
			return l < r
		}
	}
	return false
}

func appleCVEVulnLookupPriorityOrderSQL() string {
	return `(m.priority + min(32, CASE WHEN vl.kev_count > 0 THEN 15 ELSE 0 END + CASE WHEN vl.sighting_count > 0 THEN 5 ELSE 0 END + CASE WHEN vl.bundle_count > 0 THEN 2 ELSE 0 END + CASE WHEN vl.epss_percentile >= 0.95 THEN 8 WHEN vl.epss_percentile >= 0.80 THEN 5 WHEN vl.epss_score >= 0.01 THEN 3 ELSE 0 END + CASE WHEN m.cvss_score <= 0 AND vl.external_cvss_score >= 9.8 THEN 24 WHEN m.cvss_score <= 0 AND vl.external_cvss_score >= 9.0 THEN 18 WHEN m.cvss_score <= 0 AND vl.external_cvss_score >= 8.0 THEN 10 WHEN m.cvss_score <= 0 AND vl.external_cvss_score >= 7.0 THEN 5 ELSE 0 END))`
}

// MacOSCarrierRows returns every product=macOS matrix row, carrying only the
// columns needed to resolve which macOS release CARRIES a given CVE: cve id,
// release name, product, version and release date.
//
// A non-macOS row numbers its own product, and Safari's numbers COLLIDE with
// macOS release numbers (measured 2026-09-05: Safari 26.6.1 and macOS 26.6.1 are
// unrelated releases; CVE-2026-64715 ships in Safari 26.6.1 but its macOS
// carrier is 26.6.2/25G83). Resolving a Safari row's diff pair therefore needs
// the macOS SIBLING row for the same cve id, not the Safari version string.
//
// Takes NO limit by construction, for the same reason MatrixStatusIndex does: a
// paged window would silently drop the carrier sibling of any row that sorts
// outside the page, and a missing carrier is indistinguishable from "this CVE
// has no macOS row". Only the grouping columns are selected so the scan is cheap.
//
// The release NAME is returned so the caller can apply the macOS release-line
// test; the advisory ingest labels per-app rows (Compressor, Keynote) with
// product=macOS while the release name carries the real line.
func (s *AppleCVEStore) MacOSCarrierRows(ctx context.Context) ([]AppleCVEMatrixRow, error) {
	query := `SELECT m.cve_id, m.release_name, m.product, m.version, m.release_date FROM apple_cve_matrix m WHERE lower(m.product) = 'macos' ORDER BY ` +
		appleCVEVersionOrderSQL("m.version") + " DESC, m.release_date DESC, m.cve_id ASC"
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AppleCVEMatrixRow, 0)
	for rows.Next() {
		var row AppleCVEMatrixRow
		if err := rows.Scan(&row.CVEID, &row.ReleaseName, &row.Product, &row.Version, &row.ReleaseDate); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *AppleCVEStore) Summary(ctx context.Context) (*AppleCVESummary, error) {
	summary := &AppleCVESummary{
		Statuses:           map[string]int{},
		MissReviewStatuses: map[string]int{},
		Products:           map[string]int{},
	}
	rows, err := s.db.QueryContext(ctx, `SELECT status, miss_review_status, product, count(*) FROM apple_cve_matrix GROUP BY status, miss_review_status, product`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var status, missReviewStatus, product string
		var n int
		if err := rows.Scan(&status, &missReviewStatus, &product, &n); err != nil {
			return nil, err
		}
		summary.Rows += n
		summary.Statuses[status] += n
		summary.MissReviewStatuses[missReviewStatus] += n
		summary.Products[product] += n
	}
	return summary, rows.Err()
}

func (s *AppleCVEStore) Mark(ctx context.Context, cveID, advisoryURL, product, component, status, evidence string) error {
	if cveID == "" || status == "" {
		return fmt.Errorf("mark requires cve id and status")
	}
	status, err := NormalizeAppleCVEMarkStatus(status, evidence)
	if err != nil {
		return err
	}
	now := time.Now().Format(time.RFC3339Nano)
	substatus, reason := appleCVEStatusContextForMark(status, evidence)
	query := `UPDATE apple_cve_matrix SET status=?, status_substatus=?, status_reason=?, diff_evidence=?, last_diffed=?, updated_at=? WHERE cve_id=?`
	args := []any{status, substatus, reason, evidence, now, now, cveID}
	if advisoryURL != "" {
		query += " AND advisory_url=?"
		args = append(args, advisoryURL)
	}
	if product != "" {
		query += " AND product=?"
		args = append(args, product)
	}
	if component != "" {
		query += " AND component=?"
		args = append(args, component)
	}
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("no apple CVE matrix row matched")
	}
	return nil
}

func (s *AppleCVEStore) MarkLead(ctx context.Context, leadKey, status, evidence string) error {
	if leadKey == "" || status == "" {
		return fmt.Errorf("mark lead requires lead key and status")
	}
	status, err := NormalizeAppleCVEMarkStatus(status, evidence)
	if err != nil {
		return err
	}
	// A terminal verdict belongs to the CVE/product/component family, not to
	// one advisory-release alias.  Keeping this propagation in the store makes
	// the lead-key CLI path obey the same lifecycle contract as Mark and stops
	// later refreshes from leasing an older release sibling as fresh work.
	if appleCVETerminalStatus(status) {
		var cveID, product, component string
		if err := s.db.QueryRowContext(ctx,
			`SELECT cve_id, product, component FROM apple_cve_matrix WHERE lead_key=?`,
			leadKey).Scan(&cveID, &product, &component); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("no apple CVE matrix row matched")
			}
			return err
		}
		return s.Mark(ctx, cveID, "", product, component, status, evidence)
	}
	now := time.Now().Format(time.RFC3339Nano)
	substatus, reason := appleCVEStatusContextForMark(status, evidence)
	res, err := s.db.ExecContext(ctx, `UPDATE apple_cve_matrix SET status=?, status_substatus=?, status_reason=?, diff_evidence=?, last_diffed=?, updated_at=? WHERE lead_key=?`,
		status, substatus, reason, evidence, now, now, leadKey)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("no apple CVE matrix row matched")
	}
	return nil
}

// MarkLeadTargets atomically persists a mapped lead's lifecycle state and the
// concrete images that downstream cache admission must inspect.
func (s *AppleCVEStore) MarkLeadTargets(ctx context.Context, leadKey, status, evidence string, targetImages []string) error {
	substatus, reason := appleCVEStatusContextForMark(status, evidence)
	return s.MarkLeadTargetsWithContext(ctx, leadKey, status, substatus, reason, evidence, targetImages)
}

// MarkLeadTargetsWithContext atomically persists lifecycle, operational
// readiness, evidence, and mapped targets. Callers use this when a mapped
// needs-diff row is blocked on producer/cache readiness without demoting or
// erasing its mapping lifecycle.
func (s *AppleCVEStore) MarkLeadTargetsWithContext(ctx context.Context, leadKey, status, substatus, reason, evidence string, targetImages []string) error {
	return s.MarkLeadTargetsWithBlocker(ctx, leadKey, status, substatus, reason, evidence, "", targetImages)
}

// MarkLeadTargetsWithBlocker is MarkLeadTargetsWithContext plus the TYPED
// variant-diff blocker code. A stated code is authoritative: it decides the
// needs-diff downgrade and is persisted so later audit passes read structure
// instead of re-deriving a verdict from evidence wording. An empty code keeps
// the legacy prose inference and leaves the column empty.
func (s *AppleCVEStore) MarkLeadTargetsWithBlocker(ctx context.Context, leadKey, status, substatus, reason, evidence, blockerCode string, targetImages []string) error {
	leadKey = strings.TrimSpace(leadKey)
	status = strings.TrimSpace(status)
	if leadKey == "" || status == "" {
		return fmt.Errorf("lead key and status are required")
	}
	normalizedBlocker, err := NormalizeAppleCVEBlockerCode(blockerCode)
	if err != nil {
		return err
	}
	normalizedStatus, _, err := NormalizeAppleCVEMarkStatusWithBlocker(status, normalizedBlocker, evidence)
	if err != nil {
		return err
	}
	status = normalizedStatus
	targets, err := marshalAppleStringSlice(targetImages)
	if err != nil {
		return err
	}
	now := time.Now()
	updatedAt := appleCVETimestamp(now)
	lastDiffed := int64(0)
	if status == "diffed" || status == "covered" || status == "dead" {
		lastDiffed = now.Unix()
	}
	substatus = strings.TrimSpace(substatus)
	reason = strings.TrimSpace(reason)
	if status == "needs-diff" && substatus != "queued-diff" && substatus != "missing-version-cache" && substatus != AppleCVESubstatusChangedLeafRequired {
		return fmt.Errorf("needs-diff readiness must be queued-diff, missing-version-cache, or %s", AppleCVESubstatusChangedLeafRequired)
	}
	preserveLastDiffed := status == "needs-diff" && substatus == AppleCVESubstatusChangedLeafRequired
	res, err := s.db.ExecContext(ctx, `UPDATE apple_cve_matrix SET status=?, status_substatus=?, status_reason=?, diff_evidence=?, diff_blocker_code=?, target_images=?, last_diffed=CASE WHEN ? THEN last_diffed ELSE ? END, updated_at=? WHERE lead_key=?`,
		status, substatus, reason, strings.TrimSpace(evidence), normalizedBlocker, targets, preserveLastDiffed, lastDiffed, updatedAt, leadKey)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no apple CVE matrix row matched lead %q", leadKey)
	}
	return nil
}

// MarkLeadCatalogMiss parks a row whose required variant build is absent from
// every Apple source (AppleDB restore IPSW and public full-installer catalog).
// It preserves the existing target_images and last_diffed columns so the row
// returns exactly where it left off if the build reappears.
func (s *AppleCVEStore) MarkLeadCatalogMiss(ctx context.Context, leadKey, evidence string) error {
	leadKey = strings.TrimSpace(leadKey)
	if leadKey == "" {
		return fmt.Errorf("lead key is required")
	}
	now := time.Now()
	res, err := s.db.ExecContext(ctx, `
		UPDATE apple_cve_matrix
		SET status='deferred',
		    status_substatus='blocked',
		    status_reason='deferred pending input/cache; Apple catalog miss',
		    diff_evidence=?,
		    diff_blocker_code=?,
		    updated_at=?
		WHERE lead_key=?`,
		strings.TrimSpace(evidence), AppleCVEBlockerCatalogMiss, appleCVETimestamp(now), leadKey)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no apple CVE matrix row matched lead %q", leadKey)
	}
	return nil
}

// ClearLeadCatalogMiss reactivates a row previously parked by MarkLeadCatalogMiss
// when its required build has been admitted. The row moves to needs-diff/missing-version-cache
// so repair-cache can re-evaluate cache readiness without clobbering target images or last_diffed.
func (s *AppleCVEStore) ClearLeadCatalogMiss(ctx context.Context, leadKey, evidence string) error {
	leadKey = strings.TrimSpace(leadKey)
	if leadKey == "" {
		return fmt.Errorf("lead key is required")
	}
	now := time.Now()
	res, err := s.db.ExecContext(ctx, `
		UPDATE apple_cve_matrix
		SET status='needs-diff',
		    status_substatus='missing-version-cache',
		    status_reason='build admitted; awaiting cache-ready audit',
		    diff_evidence=?,
		    diff_blocker_code=?,
		    updated_at=?
		WHERE lead_key=? AND status='deferred' AND status_substatus='blocked' AND diff_blocker_code=?`,
		strings.TrimSpace(evidence), AppleCVEBlockerNone, appleCVETimestamp(now), leadKey, AppleCVEBlockerCatalogMiss)
	if err != nil {
		return err
	}
	_, err = res.RowsAffected()
	return err
}

// SetLeadTargetImages persists ONLY the concrete images a lead maps to. It is
// the status-independent mapping correction: target image scope is a factual
// property of the CVE, not of its triage state, and the terminal mark path
// (MarkLead -> Mark) carries no target-images column, so a covered/dead row had
// no route at all to a corrected mapping. No lifecycle, evidence, blocker, or
// readiness column is touched, so this can never blank a field it does not name.
func (s *AppleCVEStore) SetLeadTargetImages(ctx context.Context, leadKey string, targetImages []string) error {
	leadKey = strings.TrimSpace(leadKey)
	if leadKey == "" {
		return fmt.Errorf("lead key is required")
	}
	targets, err := marshalAppleStringSlice(targetImages)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE apple_cve_matrix SET target_images=?, updated_at=? WHERE lead_key=?`,
		targets, appleCVETimestamp(time.Now()), leadKey)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("no apple CVE matrix row matched lead %q", leadKey)
	}
	return nil
}

// MarkMissReview records the retrospective lifecycle that answers, for a
// published CVE, why APPLEWORM did not find it first and what durable change prevents
// the same miss. The lifecycle is intentionally orthogonal to variant diff
// status: a row may be deferred for missing cache inputs while still requiring
// miss review. A lead key identifies one release row; CVE filters can select a
// broader review when the caller intentionally omits the lead key.
func (s *AppleCVEStore) MarkMissReview(ctx context.Context, leadKey, cveID, advisoryURL, product, component, status, rootCause, applewormChange, evidence string, prescribedLedgerPath, prescribedMatchKey, repoRoot string) (int64, error) {
	status, rootCause, applewormChange, evidence, err := normalizeAppleCVEMissReviewUpdate(status, rootCause, applewormChange, evidence)
	if err != nil {
		return 0, err
	}
	prescribedLedgerPath = strings.TrimSpace(prescribedLedgerPath)
	prescribedMatchKey = strings.TrimSpace(prescribedMatchKey)
	requiresPrescribedFix := appleCVEMissReviewRequiresPrescribedFix(rootCause, applewormChange)
	hasExplicitPrescribedFix := prescribedLedgerPath != "" || prescribedMatchKey != ""
	if status == "complete" && hasExplicitPrescribedFix && (prescribedLedgerPath == "" || prescribedMatchKey == "") {
		return 0, fmt.Errorf("complete miss review with %s requires -prescribed-ledger-path and -prescribed-match-key so the durable change is mechanically checked", applewormChange)
	}
	leadKey = strings.TrimSpace(leadKey)
	cveID = strings.TrimSpace(cveID)
	advisoryURL = strings.TrimSpace(advisoryURL)
	product = strings.TrimSpace(product)
	component = strings.TrimSpace(component)
	if leadKey != "" {
		if err := s.db.QueryRowContext(ctx,
			`SELECT cve_id FROM apple_cve_matrix WHERE lead_key=?`,
			leadKey).Scan(&cveID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, fmt.Errorf("no apple CVE matrix row matched")
			}
			return 0, err
		}
	}
	if cveID == "" {
		return 0, fmt.Errorf("miss review requires -lead or -cve")
	}

	where := ` WHERE cve_id=?`
	whereArgs := []any{cveID}
	if leadKey != "" {
		where += " AND lead_key=?"
		whereArgs = append(whereArgs, leadKey)
	}
	if advisoryURL != "" {
		where += " AND advisory_url=?"
		whereArgs = append(whereArgs, advisoryURL)
	}
	if product != "" {
		where += " AND product=?"
		whereArgs = append(whereArgs, product)
	}
	if component != "" {
		where += " AND component=?"
		whereArgs = append(whereArgs, component)
	}

	type missReviewTarget struct {
		cveID       string
		advisoryURL string
		component   string
		ledgerPath  string
		matchKey    string
		status      string
		substatus   string
		leadKey     string
		lifecycle   string
		lifeSub     string
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	selected, err := tx.QueryContext(ctx, `SELECT cve_id, advisory_url, component, prescribed_ledger_path, prescribed_match_key, lead_key, status, status_substatus FROM apple_cve_matrix`+where, whereArgs...)
	if err != nil {
		return 0, err
	}
	var targets []missReviewTarget
	for selected.Next() {
		var target missReviewTarget
		if err := selected.Scan(&target.cveID, &target.advisoryURL, &target.component, &target.ledgerPath, &target.matchKey, &target.leadKey, &target.lifecycle, &target.lifeSub); err != nil {
			_ = selected.Close()
			return 0, err
		}
		target.ledgerPath = strings.TrimSpace(target.ledgerPath)
		target.matchKey = strings.TrimSpace(target.matchKey)
		if hasExplicitPrescribedFix {
			target.ledgerPath = prescribedLedgerPath
			target.matchKey = prescribedMatchKey
		}
		enforcesPrescribedFix := requiresPrescribedFix || target.ledgerPath != "" || target.matchKey != ""
		if status == "complete" && enforcesPrescribedFix && (target.ledgerPath == "" || target.matchKey == "") {
			_ = selected.Close()
			return 0, fmt.Errorf("complete miss review with %s requires -prescribed-ledger-path and -prescribed-match-key so the durable change is mechanically checked", applewormChange)
		}
		if status == "complete" {
			probe := AppleCVEMatrixRow{Status: target.lifecycle, StatusSubstatus: target.lifeSub, MissReviewStatus: "complete"}
			if code, _ := AppleCVEMissReviewObligationIssue(probe, repoRoot); code == "source-change-unbound" {
				_ = selected.Close()
				return 0, fmt.Errorf("refusing complete miss review for %s: lifecycle %s/%s is nonterminal (%s); mark the row terminal or deferred with a typed -blocker first", target.leadKey, target.lifecycle, target.lifeSub, code)
			}
		}
		target.status = status
		if status == "in-progress" && enforcesPrescribedFix {
			target.substatus = AppleCVEMissReviewSubstatusPrescribedFixPending
		}
		if status == "complete" && enforcesPrescribedFix && !appleCVELedgerContainsKey(filepath.Join(repoRoot, target.ledgerPath), target.matchKey) {
			target.status = "in-progress"
			target.substatus = AppleCVEMissReviewSubstatusPrescribedFixPending
		}
		targets = append(targets, target)
	}
	if err := selected.Close(); err != nil {
		return 0, err
	}
	if err := selected.Err(); err != nil {
		return 0, err
	}
	if len(targets) == 0 {
		return 0, fmt.Errorf("no apple CVE matrix row matched")
	}

	now := appleCVETimestamp(time.Now())
	const update = `UPDATE apple_cve_matrix SET miss_review_status=?, miss_review_substatus=?, miss_review_root_cause=?, miss_review_appleworm_change=?, miss_review_evidence=?, miss_review_updated_at=?, prescribed_ledger_path=?, prescribed_match_key=?, updated_at=? WHERE cve_id=? AND advisory_url=? AND component=?`
	var updated int64
	for _, target := range targets {
		res, err := tx.ExecContext(ctx, update, target.status, target.substatus, rootCause, applewormChange, evidence, now, target.ledgerPath, target.matchKey, now, target.cveID, target.advisoryURL, target.component)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		updated += n
	}
	if updated == 0 {
		return 0, fmt.Errorf("no apple CVE matrix row matched")
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return updated, nil
}

// appleCVELedgerContainsKey matches a top-level key in JSON object ledgers, or
// a non-comment line in text ledgers such as data/reachable_parsers.tsv.
func appleCVELedgerContainsKey(path, matchKey string) bool {
	if path == "" || matchKey == "" {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if strings.EqualFold(filepath.Ext(path), ".json") {
		var entries map[string]json.RawMessage
		if err := json.NewDecoder(f).Decode(&entries); err != nil {
			return false
		}
		_, ok := entries[matchKey]
		return ok
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1<<20), 64<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.EqualFold(filepath.Ext(path), ".tsv") {
			for _, field := range strings.Split(line, "\t") {
				if strings.TrimSpace(field) == matchKey {
					return true
				}
			}
			continue
		}
		if line == matchKey {
			return true
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "apple-cves: scan prescribed ledger %s: %v\n", path, err)
	}
	return false
}

// RepairStaleTaxonomySubstatus recomputes the derived status context for rows
// whose derived annotation drifted from their structured state: a stale
// unclassified-taxonomy substatus after the taxonomy was resolved, or a
// status_reason that merely echoes diff_evidence (the duplicate the mark
// writers used to persist). Only the derived annotation columns are rewritten:
// status, diff_evidence, target_images, and last_diffed are left untouched so
// the repair cannot disturb lifecycle or variant-diff state. Returns the rows
// it repaired (or would repair when dryRun is set).
func (s *AppleCVEStore) RepairStaleTaxonomySubstatus(ctx context.Context, dryRun bool) ([]AppleCVEMatrixRow, error) {
	rows, err := s.Matrix(ctx, AppleCVEQuery{Product: "all", Status: "all", Limit: 0, NewestFirst: true})
	if err != nil {
		return nil, err
	}
	repaired := make([]AppleCVEMatrixRow, 0, 8)
	for _, row := range rows {
		staleTaxonomy := AppleCVEStaleTaxonomySubstatus(row)
		if !staleTaxonomy && !AppleCVEStatusReasonEchoesEvidence(row) {
			continue
		}
		substatus, reason := appleCVEStatusContext(row)
		if staleTaxonomy && strings.EqualFold(strings.TrimSpace(substatus), "unclassified-taxonomy") {
			// Defensive: the structured predicate says resolved, so the
			// context must not re-stamp the taxonomy substatus.
			return repaired, fmt.Errorf("stale taxonomy repair for %s recomputed unclassified-taxonomy", row.CVEID)
		}
		if AppleCVEStatusReasonEchoesEvidence(AppleCVEMatrixRow{StatusReason: reason, DiffEvidence: row.DiffEvidence}) {
			// Defensive: the recomputed reason must never reintroduce the
			// evidence echo this repair exists to drain.
			return repaired, fmt.Errorf("derived status context for %s recomputed a status_reason that echoes diff_evidence", row.CVEID)
		}
		row.StatusSubstatus = substatus
		row.StatusReason = reason
		repaired = append(repaired, row)
		if dryRun {
			continue
		}
		if _, err := s.db.ExecContext(ctx,
			`UPDATE apple_cve_matrix SET status_substatus=?, status_reason=?, updated_at=? WHERE cve_id=? AND advisory_url=? AND component=?`,
			substatus, reason, appleCVETimestamp(time.Now()), row.CVEID, row.AdvisoryURL, row.Component); err != nil {
			return repaired, err
		}
	}
	return repaired, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanAppleCVEMatrixRow(scanner rowScanner) (AppleCVEMatrixRow, error) {
	var row AppleCVEMatrixRow
	var targets string
	var bugzilla string
	var updated string
	var prescribedLedgerPath string
	var prescribedMatchKey string
	err := scanner.Scan(&row.CVEID, &row.AdvisoryURL, &row.ReleaseName, &row.ReleaseDate,
		&row.Product, &row.Version, &row.Component, &row.Impact, &row.Description,
		&row.AvailableFor, &row.Category, &row.VulnClass, &targets, &bugzilla, &row.Status,
		&row.StatusSubstatus, &row.StatusReason, &row.MissReviewStatus, &row.MissReviewSubstatus, &row.MissReviewRootCause,
		&row.MissReviewAPPLEWORMChange, &row.MissReviewEvidence, &row.MissReviewUpdatedAt,
		&prescribedLedgerPath, &prescribedMatchKey,
		&row.Priority, &row.CVSSScore, &row.LastDiffed,
		&row.DiffEvidence, &row.DiffBlockerCode, &row.LeadKey, &updated)
	if err != nil {
		return row, err
	}
	finishScanAppleCVEMatrixRow(&row, targets, bugzilla, updated, prescribedLedgerPath, prescribedMatchKey)
	return row, nil
}

func scanAppleCVEMatrixRowWithVulnLookup(scanner rowScanner) (AppleCVEMatrixRow, error) {
	var row AppleCVEMatrixRow
	var targets string
	var bugzilla string
	var updated string
	var prescribedLedgerPath string
	var prescribedMatchKey string
	var vl VulnLookupEnrichment
	var vlAffected string
	var vlCWEs string
	var vlRefs string
	err := scanner.Scan(&row.CVEID, &row.AdvisoryURL, &row.ReleaseName, &row.ReleaseDate,
		&row.Product, &row.Version, &row.Component, &row.Impact, &row.Description,
		&row.AvailableFor, &row.Category, &row.VulnClass, &targets, &bugzilla, &row.Status,
		&row.StatusSubstatus, &row.StatusReason, &row.MissReviewStatus, &row.MissReviewSubstatus, &row.MissReviewRootCause,
		&row.MissReviewAPPLEWORMChange, &row.MissReviewEvidence, &row.MissReviewUpdatedAt,
		&prescribedLedgerPath, &prescribedMatchKey,
		&row.Priority, &row.CVSSScore, &row.LastDiffed,
		&row.DiffEvidence, &row.DiffBlockerCode, &row.LeadKey, &updated,
		&vl.CVEID, &vl.SourceURL, &vl.FetchedAt, &vl.RawSHA256, &vl.Title, &vl.Description,
		&vlAffected, &vl.PublishedAt, &vl.UpdatedAt, &vl.ExternalCVSSScore, &vlCWEs, &vlRefs,
		&vl.KEVCount, &vl.SightingCount, &vl.CommentCount, &vl.BundleCount,
		&vl.EPSSScore, &vl.EPSSPercentile, &vl.EPSSDate)
	if err != nil {
		return row, err
	}
	finishScanAppleCVEMatrixRow(&row, targets, bugzilla, updated, prescribedLedgerPath, prescribedMatchKey)
	if strings.TrimSpace(vl.CVEID) != "" {
		vl.AffectedProducts = unmarshalAppleStringSlice(vlAffected)
		vl.ExternalCWEs = unmarshalAppleStringSlice(vlCWEs)
		vl.ExternalRefs = unmarshalAppleStringSlice(vlRefs)
		row.VulnLookup = &vl
	}
	return row, nil
}

func finishScanAppleCVEMatrixRow(row *AppleCVEMatrixRow, targets, bugzilla, updated, prescribedLedgerPath, prescribedMatchKey string) {
	if row == nil {
		return
	}
	row.TargetImages = unmarshalAppleStringSlice(targets)
	row.BugzillaIDs = unmarshalAppleStringSlice(bugzilla)
	row.MissReviewStatus = normalizeAppleCVEMissReviewStatusOrDefault(row.MissReviewStatus)
	row.UpdatedAt = parseAppleCVETimestamp(updated)
	if strings.TrimSpace(prescribedLedgerPath) != "" || strings.TrimSpace(prescribedMatchKey) != "" {
		row.PrescribedDurableFix = &AppleCVEPrescribedDurableFix{
			LedgerPath: strings.TrimSpace(prescribedLedgerPath),
			MatchKey:   strings.TrimSpace(prescribedMatchKey),
		}
	}
}

func appleCVETimestamp(t time.Time) string {
	return t.Format(time.RFC3339Nano)
}

func parseAppleCVETimestamp(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t
	}
	if unix, err := strconv.ParseInt(raw, 10, 64); err == nil && unix > 0 {
		return time.Unix(unix, 0).UTC()
	}
	return time.Time{}
}

func marshalAppleStringSlice(in []string) ([]byte, error) {
	if in == nil {
		in = []string{}
	}
	return json.Marshal(in)
}

func unmarshalAppleStringSlice(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func ParseAppleSecurityIndex(r io.Reader, baseURL string) ([]AppleSecurityRelease, error) {
	doc, err := html.Parse(r)
	if err != nil {
		return nil, err
	}
	var releases []AppleSecurityRelease
	for _, tr := range findHTMLNodes(doc, "tr") {
		cells := htmlChildCells(tr)
		if len(cells) < 3 {
			continue
		}
		title := cleanAppleText(htmlText(cells[0]))
		available := cleanAppleText(htmlText(cells[1]))
		date := cleanAppleText(htmlText(cells[2]))
		if title == "" || available == "" || date == "" {
			continue
		}
		if strings.EqualFold(title, "Name and information link") || strings.EqualFold(available, "Available for") {
			continue
		}
		href := firstHTMLHref(cells[0])
		noCVE := strings.Contains(strings.ToLower(title), "no published cve entries")
		title = strings.TrimSpace(strings.ReplaceAll(title, "This update has no published CVE entries.", ""))
		releases = append(releases, AppleSecurityRelease{
			Title:          title,
			URL:            resolveAppleURL(baseURL, href),
			AvailableFor:   available,
			ReleaseDate:    date,
			HasAdvisory:    href != "",
			NoPublishedCVE: noCVE || href == "",
		})
	}
	return releases, nil
}

func ParseAppleAdvisory(r io.Reader, rel AppleSecurityRelease) ([]AppleAdvisoryEntry, error) {
	doc, err := html.Parse(r)
	if err != nil {
		return nil, err
	}
	blocks := htmlBlocks(doc)
	releaseName := rel.Title
	releaseDate := rel.ReleaseDate
	var entries []AppleAdvisoryEntry
	var cur *AppleAdvisoryEntry
	var pendingBugzilla []string
	flush := func() {
		if cur == nil {
			return
		}
		cur.CVEs = uniqueStrings(cur.CVEs)
		cur.BugzillaIDs = uniqueStrings(cur.BugzillaIDs)
		for cve, ids := range cur.CVEBugzilla {
			cur.CVEBugzilla[cve] = uniqueStrings(ids)
		}
		if cur.Component != "" && len(cur.CVEs) > 0 {
			entries = append(entries, *cur)
		}
		cur = nil
		pendingBugzilla = nil
	}
	for _, b := range blocks {
		txt := cleanAppleText(b.Text)
		if txt == "" {
			continue
		}
		switch b.Tag {
		case "h1":
			if releaseName == "" {
				releaseName = txt
			}
		case "h2":
			if strings.Contains(strings.ToLower(txt), "macos") || looksLikeAppleReleaseName(txt) {
				releaseName = txt
			}
		case "h3":
			flush()
			cur = &AppleAdvisoryEntry{
				AdvisoryURL:  rel.URL,
				ReleaseName:  releaseName,
				ReleaseDate:  releaseDate,
				AvailableFor: rel.AvailableFor,
				Component:    txt,
				CVEBugzilla:  map[string][]string{},
			}
			pendingBugzilla = nil
		case "p", "li":
			if strings.HasPrefix(txt, "Released ") && releaseDate == "" {
				releaseDate = strings.TrimPrefix(txt, "Released ")
				if cur != nil {
					cur.ReleaseDate = releaseDate
				}
				continue
			}
			if cur == nil {
				continue
			}
			switch {
			case strings.HasPrefix(txt, "Available for:"):
				cur.AvailableFor = strings.TrimSpace(strings.TrimPrefix(txt, "Available for:"))
			case strings.HasPrefix(txt, "Impact:"):
				cur.Impact = strings.TrimSpace(strings.TrimPrefix(txt, "Impact:"))
			case strings.HasPrefix(txt, "Description:"):
				cur.Description = strings.TrimSpace(strings.TrimPrefix(txt, "Description:"))
			}
			bugzillaIDs := extractWebKitBugzillaIDs(txt)
			if len(bugzillaIDs) > 0 {
				pendingBugzilla = bugzillaIDs
				cur.BugzillaIDs = append(cur.BugzillaIDs, bugzillaIDs...)
			}
			cves := extractCVEIDs(txt)
			cur.CVEs = append(cur.CVEs, cves...)
			if len(cves) > 0 && len(pendingBugzilla) > 0 {
				if cur.CVEBugzilla == nil {
					cur.CVEBugzilla = map[string][]string{}
				}
				for _, cve := range cves {
					cur.CVEBugzilla[cve] = append(cur.CVEBugzilla[cve], pendingBugzilla...)
				}
				pendingBugzilla = nil
			}
		}
	}
	flush()
	for i := range entries {
		if entries[i].ReleaseName == "" {
			entries[i].ReleaseName = rel.Title
		}
		if entries[i].ReleaseDate == "" {
			entries[i].ReleaseDate = releaseDate
		}
	}
	return entries, nil
}

func MatrixRowsFromAppleEntry(entry AppleAdvisoryEntry) []AppleCVEMatrixRow {
	product, version := productVersionFromRelease(entry.ReleaseName, entry.AvailableFor)
	category, vulnClass := classifyAppleCVE(entry.Component, entry.Impact, entry.Description)
	targets := targetImagesForAppleCVEProduct(product, entry.Component, category, vulnClass, entry.Impact+" "+entry.Description)
	priority := appleCVEPriority(category, vulnClass, entry.Component, entry.Impact)
	rows := make([]AppleCVEMatrixRow, 0, len(entry.CVEs))
	for _, cve := range uniqueStrings(entry.CVEs) {
		bugzillaIDs := entry.BugzillaIDs
		if len(entry.CVEBugzilla[cve]) > 0 {
			bugzillaIDs = entry.CVEBugzilla[cve]
		}
		row := AppleCVEMatrixRow{
			CVEID:        cve,
			AdvisoryURL:  entry.AdvisoryURL,
			ReleaseName:  entry.ReleaseName,
			ReleaseDate:  entry.ReleaseDate,
			Product:      product,
			Version:      version,
			Component:    entry.Component,
			Impact:       entry.Impact,
			Description:  entry.Description,
			AvailableFor: entry.AvailableFor,
			AffectedArch: AppleCVEAffectedArch(entry.Impact, entry.Description),
			Category:     category,
			VulnClass:    vulnClass,
			TargetImages: targets,
			BugzillaIDs:  bugzillaIDs,
			Priority:     priority,
		}
		row.Status = appleCVEInitialStatusForRow(row)
		row.StatusSubstatus, row.StatusReason = appleCVEStatusContext(row)
		row.LeadKey = AppleCVELeadKey(row)
		rows = append(rows, row)
	}
	return rows
}

func AppleCVELeadKey(row AppleCVEMatrixRow) string {
	parts := []string{"apple-cve", strings.ToLower(row.CVEID), row.Product, row.Version, row.Component}
	return sanitizeAppleLeadKey(strings.Join(parts, "-"))
}

func TargetImagesForAppleComponent(component, text string) []string {
	category, vulnClass := classifyAppleCVE(component, text, "")
	return targetImagesForAppleCVE(component, category, vulnClass, text)
}

func TargetImagesForAppleComponentProduct(product, component, text string) []string {
	category, vulnClass := classifyAppleCVE(component, text, "")
	return targetImagesForAppleCVEProduct(product, component, category, vulnClass, text)
}

func AppleCVERequiresProductSpecificTargetEvidence(product string) bool {
	switch strings.ToLower(strings.TrimSpace(product)) {
	case "ios", "ipados", "tvos", "watchos", "visionos":
		return true
	}
	return false
}

func targetImagesForAppleCVEProduct(product, component, category, vulnClass, text string) []string {
	if AppleCVERequiresProductSpecificTargetEvidence(product) {
		return nil
	}
	return targetImagesForAppleCVE(component, category, vulnClass, text)
}

// appleCVELegacyComponentNeedleRow maps component-name needles to the carrier images
// they justify. Hoisted to package scope so the mapper and the stale-carrier repair in
// backfillAppleCVERoutes read ONE table; two copies of this data would drift and the
// repair would start wiping carriers the mapper still produces.
type appleCVELegacyComponentNeedleRow struct {
	needles []string
	images  []string
}

var appleCVELegacyComponentNeedles = []appleCVELegacyComponentNeedleRow{
	{[]string{"imageio", "raw", "png", "tiff", "gif"}, []string{"/System/Library/Frameworks/ImageIO.framework/ImageIO"}},
	{[]string{"applejpeg", "jpeg", "jpg"}, []string{"/System/Library/PrivateFrameworks/AppleJPEG.framework/AppleJPEG", "/System/Library/Frameworks/ImageIO.framework/ImageIO"}},
	{[]string{"exr"}, []string{"/usr/lib/libAppleEXR.dylib", "/System/Library/Frameworks/ImageIO.framework/ImageIO"}},
	{[]string{"pdf", "corepdf"}, []string{"/System/Library/Frameworks/PDFKit.framework/PDFKit", "/System/Library/PrivateFrameworks/CorePDF.framework/CorePDF", "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"}},
	{[]string{"coregraphics", "windowserver", "display"}, []string{"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"}},
	{[]string{"coretext", "font", "ats"}, []string{"/System/Library/Frameworks/CoreText.framework/CoreText"}},
	{[]string{"audio", "audiotoolbox", "coreaudio"}, []string{"/System/Library/PrivateFrameworks/AudioToolboxCore.framework/Versions/A/AudioToolboxCore", "/System/Library/Frameworks/AudioToolbox.framework/Versions/A/AudioToolbox"}},
	{[]string{"modelio", "usd", "usdz", "scene"}, []string{"/System/Library/Frameworks/ModelIO.framework/Versions/A/ModelIO", "/usr/lib/usd/libusd_ms.dylib", "/System/Library/PrivateFrameworks/USDKit.framework/Versions/A/USDKit"}},
	{[]string{"webkit", "webcore", "javascriptcore"}, appleCVEWebKitTargets()},
	{[]string{"safari"}, appleCVESafariTargets()},
	{[]string{"imcore", "messages", "blastdoor", "imessage"}, []string{"/System/Library/PrivateFrameworks/IMCore.framework/IMCore"}},
	{[]string{"libarchive", "archive", "zip", "tar"}, []string{"/usr/lib/libarchive.2.dylib"}},
	{[]string{"libxslt", "xslt"}, []string{"/usr/lib/libxslt.1.dylib"}},
	{[]string{"libxml", "xml"}, []string{"/usr/lib/libxml2.2.dylib"}},
	{[]string{"xpc", "ipc"}, []string{"/usr/lib/system/libxpc.dylib"}},
	{[]string{"corecrypto", "crypto", "certificate", "trust", "security"}, []string{"/usr/lib/system/libcorecrypto.dylib", "/System/Library/Frameworks/Security.framework/Security"}},
	// Kernel IOKit drivers and frameworks that frequently host information-
	// disclosure or privilege-escalation primitives.
	{[]string{"iohidfamily"}, []string{"com.apple.iokit.IOHIDFamily"}},
	// Usersystem daemons and frameworks that have been sources of sandbox
	// escapes, TCC bypasses, and confused deputies.
	{[]string{"nehelper"}, []string{"/usr/libexec/nehelper"}},
	{[]string{"packagekit"}, []string{"/System/Library/PrivateFrameworks/PackageKit.framework/PackageKit"}},
	// Legacy filesystem kexts (cd9660, hfs, msdos, udf, webdav, afpfs, smb) and
	// FSKit on-disk modules. Mount-time parser bugs in these reach the kernel.
	{[]string{"cd9660", "iso 9660"}, []string{"com.apple.filesystems.cd9660"}},
	{[]string{"udf"}, []string{"com.apple.filesystems.udf"}},
	{[]string{"hfs"}, []string{"com.apple.filesystems.hfs.kext"}},
	{[]string{"msdos", "fat12", "fat16", "fat32"}, []string{"com.apple.filesystems.msdosfs", "/System/Library/ExtensionKit/Extensions/com.apple.fskit.msdos.appex/Contents/MacOS/com.apple.fskit.msdos"}},
	{[]string{"exfat"}, []string{"com.apple.filesystems.exfat", "/System/Library/ExtensionKit/Extensions/com.apple.fskit.exfat.appex/Contents/MacOS/com.apple.fskit.exfat"}},
	{[]string{"webdav"}, []string{"com.apple.filesystems.webdav"}},
	{[]string{"afpfs", "afp"}, []string{"com.apple.filesystems.afpfs"}},
	{[]string{"smb"}, []string{"/System/Library/Filesystems/NetFSPlugins/smb.bundle/Contents/MacOS/smb"}},
	// Apple app bundles / frameworks that have been sources of sandbox escapes.
	{[]string{"maps", "mapkit", "geoservices"}, []string{"/System/Applications/Maps.app/Contents/MacOS/Maps", "/System/Library/Frameworks/MapKit.framework/MapKit", "/System/Library/PrivateFrameworks/GeoServices.framework/GeoServices"}},
}

// appleCVELegacyNeedleImages is the set of every image the legacy needle table can
// produce. A persisted carrier drawn entirely from this set is machine-derived, so the
// repair may re-derive it; anything outside the set was curated from real evidence and
// is never touched.
var appleCVELegacyNeedleImages = func() map[string]bool {
	out := map[string]bool{}
	for _, row := range appleCVELegacyComponentNeedles {
		for _, img := range row.images {
			out[img] = true
		}
	}
	// Keep retired machine-derived carriers recognizable after a mapping is
	// corrected. Otherwise backfill mistakes the no-longer-emitted value for a
	// curated target and cannot migrate rows persisted by older binaries.
	for _, img := range []string{
		"/System/Library/Filesystems/NetFSPlugins/afp.bundle/Contents/MacOS/afp",
		"/System/Library/Filesystems/autofs.fs/Contents/MacOS/autofs",
	} {
		out[img] = true
	}
	return out
}()

func targetImagesForAppleCVE(component, category, vulnClass, text string) []string {
	if appleCVESafariComponent(component) {
		if appleCVESafariWebEngineOnly(category, vulnClass, text) {
			return appleCVEWebKitTargets()
		}
		return appleCVESafariTargets()
	}
	// iWork's component name identifies its document-preview candidate, but a
	// malicious-app sandbox escape does not identify the permission consumer.
	// Keep that route unresolved until exact-build evidence supplies a carrier.
	if normalizeAppleCVEComponentName(component) == "iwork" && category == "sandbox_escape" {
		return nil
	}
	if targets := appleCVEExactComponentTargets(component); len(targets) > 0 {
		return targets
	}
	// Legacy needle table. The subject is the STRUCTURED component field only, never
	// advisory prose. Matching `component + impact + description` made every generic
	// needle a prose trap: component `MediaLibrary` mapped to AudioToolbox through the
	// bare needle "media", `dyld` mapped to libarchive because its description said
	// "archive", `Photos Storage` mapped to IMCore because its description said
	// "message", and 175 of 3539 live matrix rows carried a target-image family that no
	// component evidence supports (measured on data/intel/cve.db at 26A5421a). A false
	// carrier is worse than no carrier: it sends the variant-diff lane at a binary the
	// CVE never touched, and CLAUDE.md forbids gating on substring matches of free text.
	// Two subjects are matched so multi-word component names still resolve by name:
	// the punctuation-normalized form ("model i o") and its compacted form ("modelio").
	subjects := appleCVEComponentNeedleSubjects(component)
	var out []string
	for _, c := range appleCVELegacyComponentNeedles {
		if appleCVENeedleMatchesComponent(subjects, c.needles) {
			out = append(out, c.images...)
		}
	}
	return uniqueStrings(out)
}

// appleCVEComponentNeedleSubjects derives the match subjects for the legacy needle table
// from the component field alone. Apple writes components as "Model I/O", "Archive
// Utility", or "WebKit Web Inspector", so both the punctuation-normalized form and its
// compacted form are returned; a needle matching either is component evidence.
func appleCVEComponentNeedleSubjects(component string) []string {
	spaced := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		}
		return ' '
	}, component)
	spaced = strings.Join(strings.Fields(spaced), " ")
	if spaced == "" {
		return nil
	}
	compact := strings.ReplaceAll(spaced, " ", "")
	if compact == spaced {
		return []string{spaced}
	}
	return []string{spaced, compact}
}

func appleCVENeedleMatchesComponent(subjects, needles []string) bool {
	for _, subject := range subjects {
		for _, needle := range needles {
			if strings.Contains(subject, needle) {
				return true
			}
		}
	}
	return false
}

// appleCVEWebKitTargets reads the single canonical WebKit-family image set. It
// used to carry a private copy that omitted WebCore, which made every WebKit
// DOM/security-policy CVE (e.g. CVE-2026-64728 iframe sandbox policy) undiffable
// because the scoped images structurally cannot hold the fix.
func appleCVEWebKitTargets() []string {
	return variantdiff.WebKitFamilyImages()
}

func appleCVESafariAppPrivacyTargets() []string {
	return []string{
		"/Applications/Safari.app/Contents/MacOS/Safari",
		"/System/Library/PrivateFrameworks/SafariCore.framework/SafariCore",
		"/System/Library/PrivateFrameworks/SafariFoundation.framework/SafariFoundation",
		"/System/Library/PrivateFrameworks/SafariShared.framework/SafariShared",
		"/System/Library/PrivateFrameworks/SafariServices.framework/SafariServices",
		"/System/Cryptexes/App/usr/libexec/AuthenticationServicesAgent",
		"/System/Library/PrivateFrameworks/AuthenticationServicesCore.framework/AuthenticationServicesCore",
	}
}

func appleCVESafariTargets() []string {
	return uniqueStrings(append(appleCVESafariAppPrivacyTargets(), appleCVEWebKitTargets()...))
}

func appleCVESafariComponent(component string) bool {
	name := normalizeAppleCVEComponentName(component)
	return name == "safari" || strings.HasPrefix(name, "safari ")
}

func appleCVESafariWebEngineOnly(category, vulnClass, text string) bool {
	low := strings.ToLower(category + " " + vulnClass + " " + text)
	return strings.Contains(low, " xss") ||
		strings.Contains(low, "cross-site scripting") ||
		strings.Contains(low, "cross site scripting") ||
		strings.Contains(low, "maliciously crafted web content")
}

func appleCVEExactComponentTargets(component string) []string {
	switch normalizeAppleCVEComponentName(component) {
	case "kernel":
		return []string{"com.apple.kernel"}
	case "apfs":
		return []string{"com.apple.filesystems.apfs"}
	case "hfs":
		return []string{"com.apple.filesystems.hfs.kext"}
	case "smb":
		return []string{"com.apple.filesystems.smbfs"}
	case "webdav":
		return []string{"com.apple.filesystems.webdav"}
	case "afpfs":
		return []string{"com.apple.filesystems.afpfs"}
	case "cd9660":
		return []string{"com.apple.filesystems.cd9660"}
	case "udf":
		return []string{"com.apple.filesystems.udf"}
	case "ppp":
		return []string{"com.apple.nke.ppp"}
	case "quarantine":
		return []string{"com.apple.security.quarantine"}
	case "openssh":
		return []string{"/usr/bin/ssh", "/usr/sbin/sshd"}
	case "802.1x", "eap", "eapol":
		return []string{
			"/System/Library/SystemConfiguration/EAPOLController.bundle/Contents/Resources/eapolclient",
			"/System/Library/PrivateFrameworks/EAP8021X.framework/Versions/A/EAP8021X",
			"/System/Library/SystemConfiguration/EAPOLController.bundle/Contents/MacOS/EAPOLController",
		}
	// CVE-2026-28920 is in Apple's zlib fork inflate_fast; libz.1.dylib is
	// cache-only and resolved by `ipsw dyld image`.
	case "zlib":
		return []string{"/usr/lib/libz.1.dylib"}
	// CVE-2026-111497 named the vendored library "brotli". These images embed
	// the brotli dictionary (kBrotliDictionaryData) in the 27.2/26B118 dyld
	// cache; evidence: brotli_dictionary_owner_images_26B118.txt.
	case "brotli":
		return []string{
			"/usr/lib/libcompression.dylib",
			"/System/Library/PrivateFrameworks/AppleJPEGXL.framework/Versions/A/AppleJPEGXL",
			"/System/Library/PrivateFrameworks/JetEngine.framework/Versions/A/JetEngine",
			"/System/Library/PrivateFrameworks/Bootability.framework/Versions/A/Frameworks/BootabilityBrain.framework/Versions/A/BootabilityBrain",
			"/System/Library/PrivateFrameworks/HybridDatabase.framework/Versions/A/HybridDatabase",
			"/usr/lib/libramrod.dylib",
		}
	// CVE-2026-84623 used the component-level name "Power Management".
	// The staged iOS/iPadOS power stack is a bounded set of powerlog and
	// power-experience services, not a free-text "power" prose match.
	// Verified present in the 25G83 staged inventory under
	// work/variant-diff/new/25G83__Mac14,5/components/.
	case "power management":
		return []string{
			"/usr/libexec/PerfPowerServices",
			"/usr/libexec/PerfPowerServicesExtended",
			"/usr/libexec/powerexperienced",
			"/usr/libexec/powerdatad",
			"/usr/libexec/powerlogHelperd",
			"/usr/libexec/peakpowermanagerd",
			"/System/Library/PrivateFrameworks/PowerLog.framework/Versions/A/XPCServices/PerfPowerTelemetryClientRegistrationService.xpc/Contents/MacOS/PerfPowerTelemetryClientRegistrationService",
			"/System/Library/PrivateFrameworks/PowerlogCore.framework/Versions/A/XPCServices/PerfPowerServicesSignpostReader.xpc/Contents/MacOS/PerfPowerServicesSignpostReader",
			"/System/Library/PrivateFrameworks/PerfPowerServicesReader.framework/Versions/A/XPCServices/PerfPowerTelemetryReaderService.xpc/Contents/MacOS/PerfPowerTelemetryReaderService",
		}
	// Sandbox previously shared a coarse `return nil` arm with kernel and AMFI
	// (f0e95fbc). Those two were given exact targets; Sandbox was left behind, so
	// every Sandbox-component advisory row was forced to unmapped/needs-target-map
	// and could never enter the variant-diff lane. Images verified on the runtime
	// host 27.0/26A5421a: both .sb profiles present on the rootfs,
	// com.apple.security.sandbox loaded (300.0), libsandbox.1.dylib resolves in the
	// dyld shared cache.
	case "sandbox":
		return []string{
			"/System/Library/Sandbox/Profiles/application.sb",
			"/System/Library/Sandbox/Profiles/container.sb",
			"com.apple.security.sandbox",
			"/usr/lib/libsandbox.1.dylib",
		}
	case "avevideoencoder":
		return []string{"com.apple.driver.AppleAVE2"}
	case "iosurfaceaccelerator":
		return []string{"com.apple.driver.AppleM2ScalerCSCDriver"}
	case "apple neural engine":
		return []string{"com.apple.driver.AppleH11ANEInterface"}
	case "gpu drivers", "iogpufamily":
		return []string{"/System/Library/Extensions/IOGPUFamily.kext/Contents/MacOS/IOGPUFamily"}
	case "iokit":
		// IOKit advisories are frequently fixed in fileset kexts outside the
		// core IOKit image (CVE-2026-112478: IOgPTPPlugin/IOTimeSyncFamily), so
		// the kernel image must stay in the target set for per-kext text-symbol diffs.
		return []string{"com.apple.iokit.IOKit", "com.apple.kernel"}
	case "ioskywalkfamily":
		return []string{"com.apple.iokit.IOSkywalkFamily"}
	case "pro res":
		return []string{"com.apple.driver.AppleProResHW"}
	case "apple raid":
		return []string{"com.apple.driver.AppleRAID"}
	case "driverkit":
		return []string{"/System/Library/Frameworks/DriverKit.framework/DriverKit"}
	case "wi-fi":
		return []string{"com.apple.iokit.IO80211Family", "com.apple.driver.AppleBCMWLANCore"}
	case "accelerate framework":
		return []string{"/System/Library/Frameworks/Accelerate.framework/Accelerate"}
	case "accessibility":
		return []string{"/System/Library/PrivateFrameworks/Accessibility.framework/Accessibility"}
	case "ats":
		return []string{"/System/Library/Frameworks/CoreText.framework/CoreText"}
	case "accounts", "accounts framework":
		return []string{"/System/Library/Frameworks/Accounts.framework/Accounts", "/System/Library/PrivateFrameworks/AccountsDaemon.framework/AccountsDaemon"}
	case "app store":
		return []string{"/System/Applications/App Store.app/Contents/MacOS/App Store", "/System/Library/PrivateFrameworks/AppStoreDaemon.framework/AppStoreDaemon"}
	case "appkit", "nsdocument":
		return []string{"/System/Library/Frameworks/AppKit.framework/AppKit"}
	case "apple account":
		return []string{"/System/Library/PrivateFrameworks/AppleAccount.framework/AppleAccount"}
	case "apple intelligence":
		return []string{
			"/System/Library/ExtensionKit/Extensions/IntelligenceFlowAppIntentsExtension.appex/Contents/MacOS/IntelligenceFlowAppIntentsExtension",
			"/System/Library/ExtensionKit/Extensions/IntelligencePlatformDataActionsAppIntentsExtension.appex/Contents/MacOS/IntelligencePlatformDataActionsAppIntentsExtension",
			"/System/Library/PrivateFrameworks/IntelligenceFlowRuntime.framework/Versions/A/intelligenceflowd",
			"/System/Library/PrivateFrameworks/IntelligenceFlowContextRuntime.framework/Versions/A/intelligencecontextd",
			"/System/Library/PrivateFrameworks/IntelligencePlatformCore.framework/Versions/A/intelligenceplatformd",
			"/System/Library/PrivateFrameworks/IntelligencePlatformCore.framework/Versions/A/knowledgeconstructiond",
			"/System/Library/PrivateFrameworks/IntelligenceTasksEngine.framework/Support/intelligencetasksd",
			"/System/Library/PrivateFrameworks/CallIntelligence.framework/callintelligenced",
			"/System/Library/PrivateFrameworks/VisualIntelligenceServices.framework/visualintelligenced",
			"/System/Library/PrivateFrameworks/IntelligencePlatformCompute.framework/Versions/A/XPCServices/IntelligencePlatformComputeService.xpc/Contents/MacOS/IntelligencePlatformComputeService",
		}
	case "find my":
		return []string{
			"/System/Applications/FindMy.app/Contents/MacOS/FindMy",
			"/System/Library/PrivateFrameworks/FindMyDevice.framework/FindMyDevice",
		}
	case "appleavd":
		return []string{"com.apple.driver.AppleAVD"}
	case "applefdekeystore":
		return []string{"com.apple.driver.AppleFDEKeyStore"}
	case "applemobilefileintegrity":
		return []string{"com.apple.driver.AppleMobileFileIntegrity", "/usr/libexec/amfid", "/System/Library/PrivateFrameworks/MobileFileIntegrity.framework/MobileFileIntegrity"}
	case "assets":
		return []string{"/System/Library/PrivateFrameworks/AssetsLibraryServices.framework/AssetsLibraryServices"}
	case "audio":
		return []string{"/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox", "/System/Library/Frameworks/CoreAudio.framework/CoreAudio"}
	case "authkit":
		return []string{"/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit"}
	case "authentication services":
		return []string{"/System/Library/Frameworks/AuthenticationServices.framework/AuthenticationServices", "/System/Library/PrivateFrameworks/AuthenticationServicesCore.framework/AuthenticationServicesCore", "/System/Cryptexes/App/usr/libexec/AuthenticationServicesAgent"}
	case "automator":
		return []string{"/System/Applications/Automator.app/Contents/MacOS/Automator", "/System/Library/Frameworks/Automator.framework/Automator"}
	case "autofs":
		// autofs ships as /usr/sbin/automount + /usr/libexec/automountd and the
		// com.apple.filesystems.autofs kext. There is no autofs.fs bundle on any
		// staged macOS build; naming one made every autofs row demand an
		// unsatisfiable component and pinned its builds as "missing" forever.
		return []string{"/usr/sbin/automount", "/usr/libexec/automountd", "com.apple.filesystems.autofs"}
	case "backgroundassets":
		return []string{"/System/Library/PrivateFrameworks/BackgroundAssets.framework/BackgroundAssets", "/System/Library/PrivateFrameworks/BackgroundAssetsDaemon.framework/BackgroundAssetsDaemon"}
	case "bluetooth":
		return []string{"/usr/sbin/bluetoothd", "/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth", "/System/Library/Frameworks/IOBluetooth.framework/IOBluetooth", "com.apple.iokit.IOBluetoothFamily"}
	case "bom":
		return []string{"/System/Library/PrivateFrameworks/Bom.framework/Bom", "/usr/bin/bom"}
	case "copyfile":
		return []string{"/usr/lib/system/libcopyfile.dylib"}
	case "cups", "printing":
		return []string{"/usr/sbin/cupsd"}
	case "contacts":
		return []string{"/System/Library/Frameworks/Contacts.framework/Contacts", "/System/Library/PrivateFrameworks/AddressBookLegacy.framework/AddressBookLegacy"}
	case "control center":
		return []string{"/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter"}
	case "core bluetooth":
		return []string{"/usr/sbin/bluetoothd", "/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth"}
	case "core services", "coreservices":
		// CoreServices is an umbrella: the umbrella binary is not a diffable leaf
		// (appleCVELegacyAggregateCarrier), so map the concrete child frameworks
		// the umbrella re-exports. Child set verified in the 25F71 dyld cache map;
		// evidence: work/leads/yield_apple-cve-cve-2026-28936-macos-14-8-7-coreservices/evidence/coreservices_children_25F71.txt.
		// iOS-family rows never reach here (AppleCVERequiresProductSpecificTargetEvidence).
		const csChild = "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/"
		children := []string{"AE", "CarbonCore", "DictionaryServices", "FSEvents", "LaunchServices", "Metadata", "OSServices", "SearchKit", "SharedFileList"}
		out := make([]string, 0, len(children))
		for _, c := range children {
			out = append(out, csChild+c+".framework/Versions/A/"+c)
		}
		return out
	case "coreservicesuiagent", "core services ui agent":
		return []string{"/System/Library/CoreServices/CoreServicesUIAgent.app/Contents/MacOS/CoreServicesUIAgent"}
	case "coredrag":
		return []string{"/System/Library/PrivateFrameworks/CoreDrag.framework/CoreDrag"}
	case "coreml":
		return []string{"/System/Library/Frameworks/CoreML.framework/CoreML"}
	case "coremotion":
		return []string{"/System/Library/Frameworks/CoreMotion.framework/CoreMotion"}
	case "coreaudio":
		return []string{"/System/Library/Frameworks/CoreAudio.framework/CoreAudio", "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox"}
	case "coremedia":
		return []string{"/System/Library/Frameworks/CoreMedia.framework/CoreMedia"}
	case "coreui":
		return []string{"/System/Library/PrivateFrameworks/CoreUI.framework/CoreUI"}
	case "corevideo":
		return []string{"/System/Library/Frameworks/CoreVideo.framework/CoreVideo"}
	case "crash reporter":
		return []string{"/System/Library/CoreServices/ReportCrash"}
	case "data detectors ui":
		return []string{"/System/Library/PrivateFrameworks/DataDetectorsUI.framework/DataDetectorsUI"}
	case "devicecheck":
		return []string{"/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck", "/System/Library/PrivateFrameworks/DeviceCheckInternal.framework/DeviceCheckInternal"}
	case "desktopservices":
		return []string{"/System/Library/PrivateFrameworks/DesktopServicesPriv.framework/DesktopServicesPriv"}
	case "directory utility":
		return []string{"/System/Applications/Utilities/Directory Utility.app/Contents/MacOS/Directory Utility", "/usr/libexec/opendirectoryd", "/usr/libexec/odproxyd"}
	case "disk images":
		return []string{"/System/Library/PrivateFrameworks/DiskImages.framework/DiskImages", "/System/Library/PrivateFrameworks/DiskImages2.framework/DiskImages2"}
	case "file bookmark":
		return []string{"/System/Library/Frameworks/Foundation.framework/Foundation", "/System/Library/Frameworks/CoreServices.framework/CoreServices"}
	case "file_cmds":
		return []string{"/bin/cp", "/bin/ln", "/bin/mkdir", "/bin/mv", "/bin/rm"}
	case "filters":
		return []string{"/System/Library/Frameworks/CoreImage.framework/CoreImage", "/System/Library/Frameworks/Quartz.framework/Quartz"}
	case "foundation":
		return []string{"/System/Library/Frameworks/Foundation.framework/Foundation"}
	case "frontboard":
		return []string{"/System/Library/PrivateFrameworks/FrontBoard.framework/FrontBoard"}
	case "game center":
		return []string{"/usr/libexec/gamed"}
	case "graphics":
		return []string{"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", "/System/Library/Frameworks/QuartzCore.framework/QuartzCore"}
	case "heimdal":
		// The advisory names the GSS-API/Kerberos stack "Heimdal", but the
		// shipped leaf lives in TWO distinct images and neither is where a naive
		// read of the component name points. Verified on the runtime host
		// 27.2/26B118: /System/Library/PrivateFrameworks/Heimdal.framework/Heimdal
		// and /System/Library/Frameworks/GSS.framework/GSS are BOTH dangling
		// symlinks with no on-disk Mach-O (Versions/A/ holds only Resources/ and
		// _CodeSignature/), i.e. both resolve from the shared cache. The
		// component root also reports the framework WITHOUT the Versions/A leg,
		// which is why the bare framework-main path never stat'd.
		//
		// The unadorned Heimdal carrier is not sufficient even when staged: the
		// entry point for the CFX unwrap OOB (CVE-2026-86942) is
		// ___ApplePrivate_gss_unwrap_iov, an EXPORT OF GSS.framework, which
		// itself links Heimdal for _krb5_decrypt_iov_ivec /
		// _krb5_verify_checksum. A diff scoped to Heimdal alone returns a false
		// no-function-delta for a fix that lives in GSS. Both carriers are
		// emitted in deterministic order, GSS first (the boundary the attacker
		// reaches), then Heimdal (the crypto leaf).
		return []string{
			"/System/Library/Frameworks/GSS.framework/Versions/A/GSS",
			"/System/Library/PrivateFrameworks/Heimdal.framework/Versions/A/Heimdal",
		}
	case "icons":
		return []string{"/System/Library/PrivateFrameworks/IconServices.framework/IconServices"}
	case "imageio":
		return []string{"/System/Library/Frameworks/ImageIO.framework/ImageIO"}
	case "icloud":
		return []string{"/System/Library/PrivateFrameworks/CloudDocs.framework/CloudDocs", "/System/Library/PrivateFrameworks/iCloudDriveCore.framework/iCloudDriveCore"}
	case "image capture":
		return []string{"/System/Applications/Image Capture.app/Contents/MacOS/Image Capture", "/System/Library/Frameworks/ImageCaptureCore.framework/ImageCaptureCore"}
	case "iomobileframebuffer":
		return []string{"com.apple.iokit.IOMobileFramebuffer", "com.apple.iokit.IOMobileGraphicsFamily"}
	case "iwork":
		return []string{"/System/Library/QuickLook/iWork.qlgenerator/Contents/MacOS/iWork", "/System/Library/Frameworks/QuickLook.framework/QuickLook"}
	case "kext management":
		return []string{"/usr/libexec/kextd", "/System/Library/PrivateFrameworks/KernelManagement.framework/KernelManagement"}
	case "keychain access":
		return []string{"/System/Applications/Utilities/Keychain Access.app/Contents/MacOS/Keychain Access", "/System/Library/Frameworks/Security.framework/Security"}
	case "launchservices":
		return []string{"/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices"}
	case "libnotify":
		return []string{"/usr/lib/system/libsystem_notify.dylib"}
	case "loginwindow":
		return []string{"/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow"}
	case "mail":
		return []string{"/System/Applications/Mail.app/Contents/MacOS/Mail", "/System/Library/PrivateFrameworks/Message.framework/Message"}
	case "sharedfilelist":
		return []string{"/System/Library/CoreServices/sharedfilelistd"}
	case "managed configuration":
		return []string{"/System/Library/PrivateFrameworks/ManagedConfiguration.framework/ManagedConfiguration"}
	case "maps":
		return []string{"/System/Applications/Maps.app/Contents/MacOS/Maps", "/System/Library/Frameworks/MapKit.framework/MapKit", "/System/Library/PrivateFrameworks/GeoServices.framework/GeoServices"}
	case "medialibrary":
		// Component MediaLibrary previously fell through to the legacy needle table
		// and matched the bare needle "media" in the AudioToolbox row, so every
		// MediaLibrary advisory was routed at AudioToolbox with no component
		// evidence. Both carriers verified on runtime host 27.0/26A5421a: the
		// framework resolves from the shared cache (dlopen handle non-NULL) and the
		// XPC service binary is present on the rootfs.
		return []string{
			"/System/Library/Frameworks/MediaLibrary.framework/Versions/A/MediaLibrary",
			"/System/Library/Frameworks/MediaLibrary.framework/Versions/A/XPCServices/com.apple.MediaLibraryService.xpc/Contents/MacOS/com.apple.MediaLibraryService",
		}
	case "mediaremote":
		return []string{"/System/Library/PrivateFrameworks/MediaRemote.framework/MediaRemote"}
	case "metal":
		return []string{"/System/Library/Frameworks/Metal.framework/Metal"}
	case "mobileaccessoryupdater":
		return []string{"/usr/libexec/mobileassetd", "/System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/MobileAccessoryUpdater"}
	case "model i/o", "modelio":
		return []string{"/System/Library/Frameworks/ModelIO.framework/ModelIO"}
	case "nscolorpanel":
		return []string{"/System/Library/Frameworks/AppKit.framework/AppKit"}
	case "net-snmp":
		return []string{"/usr/sbin/snmpd", "/usr/lib/libnetsnmp.dylib"}
	case "netfsframework":
		return []string{"/System/Library/PrivateFrameworks/NetFS.framework/NetFS"}
	case "networkextension", "network extensions":
		return []string{"/System/Library/Frameworks/NetworkExtension.framework/NetworkExtension"}
	case "odproxyd":
		return []string{"/usr/libexec/odproxyd"}
	case "packagekit":
		return []string{"/System/Library/PrivateFrameworks/PackageKit.framework/PackageKit"}
	case "photos storage":
		return []string{"/System/Applications/Photos.app/Contents/MacOS/Photos", "/System/Library/PrivateFrameworks/PhotoLibraryServices.framework/PhotoLibraryServices"}
	case "quartzcore":
		return []string{"/System/Library/Frameworks/QuartzCore.framework/QuartzCore"}
	case "quick look":
		return []string{"/usr/bin/qlmanage", "/System/Library/Frameworks/QuickLook.framework/QuickLook", "/System/Library/Frameworks/QuickLookThumbnailing.framework/QuickLookThumbnailing", "/System/Library/PrivateFrameworks/QuickLookSupport.framework/QuickLookSupport"}
	case "realitykit":
		return []string{"/System/Library/Frameworks/RealityKit.framework/RealityKit"}
	case "remote management":
		return []string{"/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent"}
	case "reminders":
		return []string{"/System/Applications/Reminders.app/Contents/MacOS/Reminders", "/System/Library/PrivateFrameworks/ReminderKit.framework/ReminderKit"}
	case "safe browsing":
		return []string{"/System/Library/PrivateFrameworks/SafariSafeBrowsing.framework/SafariSafeBrowsing"}
	case "sandbox profiles":
		return []string{"/System/Library/Sandbox/Profiles/application.sb", "/System/Library/Sandbox/Profiles/container.sb", "com.apple.security.sandbox", "/usr/lib/libsandbox.1.dylib"}
	case "webkit", "webkit canvas", "webkit storage", "webrtc":
		return appleCVEWebKitTargets()
	case "web extensions":
		return []string{"/System/Library/Frameworks/WebKit.framework/WebKit", "/System/Library/PrivateFrameworks/SafariServices.framework/SafariServices", "/Applications/Safari.app/Contents/MacOS/Safari"}
	case "scenekit":
		return []string{"/System/Library/Frameworks/SceneKit.framework/SceneKit"}
	case "screen sharing server":
		return []string{"/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"}
	case "security":
		return []string{"/System/Library/Frameworks/Security.framework/Security"}
	case "securityagent":
		return []string{"/System/Library/Frameworks/Security.framework/Versions/A/XPCServices/SecurityAgent.xpc/Contents/MacOS/SecurityAgent"}
	case "shortcuts":
		return []string{"/System/Applications/Shortcuts.app/Contents/MacOS/Shortcuts", "/System/Library/PrivateFrameworks/WorkflowKit.framework/WorkflowKit"}
	case "siri":
		return []string{
			"/System/Library/PrivateFrameworks/AssistantServices.framework/AssistantServices",
			"/System/Library/PrivateFrameworks/AssistantServices.framework/Versions/A/Support/assistantd",
			"/System/Library/PrivateFrameworks/AssistantServices.framework/Versions/A/Support/assistant_service",
		}
	case "software update", "softwareupdate":
		return []string{"/System/Library/CoreServices/Software Update.app/Contents/MacOS/Software Update", "/System/Library/PrivateFrameworks/SoftwareUpdate.framework/SoftwareUpdate", "/System/Library/PrivateFrameworks/SoftwareUpdateCore.framework/SoftwareUpdateCore", "/usr/libexec/softwareupdated"}
	case "spotlight":
		return []string{"/System/Library/Frameworks/CoreSpotlight.framework/CoreSpotlight", "/System/Library/Frameworks/Metadata.framework/Metadata"}
	case "storage":
		return []string{"/System/Library/PrivateFrameworks/StorageManagement.framework/StorageManagement", "/System/Library/PrivateFrameworks/StorageKit.framework/StorageKit"}
	case "storagekit":
		return []string{"/System/Library/PrivateFrameworks/StorageKit.framework/StorageKit"}
	case "symptom framework":
		return []string{"/System/Library/PrivateFrameworks/Symptoms.framework/Symptoms", "/System/Library/PrivateFrameworks/SymptomDiagnosticReporter.framework/SymptomDiagnosticReporter"}
	case "system settings":
		return []string{"/System/Applications/System Settings.app/Contents/MacOS/System Settings"}
	case "tcc":
		return []string{"/System/Library/PrivateFrameworks/TCC.framework/TCC", "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd"}
	case "terminal":
		return []string{"/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"}
	case "touch bar":
		return []string{"/System/Library/CoreServices/TouchBarServer.app/Contents/MacOS/TouchBarServer", "/System/Library/CoreServices/ControlStrip.app/Contents/MacOS/ControlStrip", "/System/Library/CoreServices/FaceTimeTouchBarSupport.app/Contents/MacOS/FaceTimeTouchBarSupport"}
	case "xcode ide":
		return []string{"/Applications/Xcode.app/Contents/MacOS/Xcode", "/Applications/Xcode.app/Contents/SharedFrameworks/DVTFoundation.framework/DVTFoundation"}
	case "xar":
		return []string{"/usr/lib/libxar.1.dylib"}
	case "appledouble", "libarchive", "zip":
		return []string{"/usr/lib/libarchive.2.dylib"}
	case "libc":
		return []string{"/usr/lib/system/libsystem_c.dylib"}
	case "libxslt":
		return []string{"/usr/lib/libxslt.1.dylib"}
	case "mdnsresponder":
		return []string{"/usr/sbin/mDNSResponder"}
	case "curl":
		return []string{"/usr/lib/libcurl.4.dylib", "/usr/bin/curl"}
	case "apache":
		return []string{"/usr/sbin/httpd"}
	}
	return nil
}

func normalizeAppleCVEComponentName(component string) string {
	component = strings.ReplaceAll(component, "\u2011", "-")
	component = strings.ReplaceAll(component, "\u2010", "-")
	component = strings.ReplaceAll(component, "\u2013", "-")
	component = strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(component))), " ")
	return component
}

// appleCVESandboxBoundaryClass classifies any Apple advisory impact whose subject is the App
// Sandbox / Seatbelt confinement boundary -- APPLEWORM's highest-payout target class (CLAUDE.md Gate 1).
//
// Observed defect this closes: the prior rules matched only ("break out" | "outside of" |
// "escape") + "sandbox" and "read files outside" + "sandbox". Apple's live advisory vocabulary for
// the same boundary is much wider, so five distinct shipping phrasings covering 15 apple_cve_matrix
// rows fell through to ("other", "unknown") and parked as status_substatus=unclassified-taxonomy:
//
//	"process restricted web content outside the sandbox"        (WebKit, 6 rows)  -- "outside THE", not "outside of"
//	"may not receive the correct sandbox restrictions"          (Security, 3 rows)
//	"a shortcut may be able to bypass sandbox restrictions"     (Shortcuts, 3 rows)
//	"may be able to circumvent sandbox restrictions"            (CoreMedia, 2 rows)
//	"appear to use App Sandbox may be able to launch without restrictions" (dyld, 1 row)
//
// The verdict is derived from a violation-verb vocabulary crossed with the sandbox boundary noun
// rather than from whole enumerated sentences, so a reworded-but-equivalent Apple impact stays
// classified instead of re-opening this class on the next advisory drop.
//
// The HTML iframe `sandbox` attribute is a DIFFERENT boundary and is owned by the earlier
// web_policy_bypass rules; this predicate declines it explicitly so that ordering cannot be broken
// by a later edit.
func appleCVESandboxBoundaryClass(t string) (string, string, bool) {
	if !strings.Contains(t, "sandbox") || strings.Contains(t, "iframe") {
		return "", "", false
	}
	switch {
	// Precedence is deliberately identical to the switch this predicate replaced: the escape-verb
	// arm is evaluated BEFORE the file-read arm. Live matrix rows use "read files outside OF its
	// sandbox" and are already stored as ("sandbox_escape","sandbox escape"); shouldReplaceApple-
	// CVETaxonomy will not rewrite an already-resolved taxonomy, so promoting file-read to a more
	// specific class here would leave old and new rows disagreeing on a structured field that the
	// scorers key off. Keep this order until those rows are migrated deliberately.
	case containsAny(t, "break out", "escape", "outside of", "outside the sandbox", "outside its sandbox", "outside their sandbox"):
		return "sandbox_escape", "sandbox escape", true
	case strings.Contains(t, "read files outside"):
		return "sandbox_escape", "sandbox file read", true
	case containsAny(t,
		"bypass sandbox", "bypass the sandbox", "bypass app sandbox", "bypass its sandbox",
		"circumvent sandbox", "circumvent the sandbox", "circumvent its sandbox",
		"evade sandbox", "evade the sandbox", "violate sandbox", "violate the sandbox"):
		return "sandbox_escape", "sandbox restriction bypass", true
	case containsAny(t,
		"correct sandbox restriction", "sandbox restrictions may not", "sandbox restriction may not",
		"not be sandboxed", "without sandbox restrictions"),
		strings.Contains(t, "app sandbox") && strings.Contains(t, "without restrictions"):
		return "sandbox_escape", "sandbox restriction not applied", true
	// Apple also writes this boundary WITHOUT any violation verb: it names the confined
	// subject and the capability that subject should not have. "A sandboxed app may be able
	// to observe system-wide network connections" describes exactly the same confinement
	// failure as "circumvent sandbox restrictions", but no verb vocabulary can ever reach it.
	// Cross the confined-subject noun with the outside-the-container capability instead of
	// enumerating sentences, so a reworded Apple impact stays classified.
	case appleCVEConfinedSubject(t) && containsAny(t,
		"access the internet", "access the network", "system-wide network",
		"network connections", "observe system-wide"):
		return "sandbox_escape", "sandbox network confinement bypass", true
	case appleCVEConfinedSubject(t) && containsAny(t,
		"launch any installed app", "launch any app", "launch arbitrary app",
		"launch other apps", "launch any application"):
		return "sandbox_escape", "sandbox launch confinement bypass", true
	}
	return "", "", false
}

// appleCVEConfinedSubject reports whether the advisory text names a subject that is supposed to be
// confined by the App Sandbox. It is the noun half of the verb-less confinement crossings above:
// the component field is part of the classifier's haystack, so an "AppSandbox"/"Sandbox" component
// row qualifies even when the impact sentence never repeats the word.
func appleCVEConfinedSubject(t string) bool {
	return containsAny(t,
		"sandboxed app", "sandboxed process", "sandboxed application", "sandboxed extension",
		"sandboxed binary", "appsandbox", "app sandbox")
}

// containsWordAny reports whether text contains any of words as a WHOLE word. The kernel
// disclosure/corruption crossings below must not fire on "read" inside "thread"/"spread" or on
// "write" inside "rewrite", so substring containment is not a safe verb test.
func containsWordAny(text string, words ...string) bool {
	low := strings.ToLower(text)
	isWordByte := func(b byte) bool {
		return b == '-' || b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z')
	}
	for _, w := range words {
		w = strings.ToLower(w)
		if w == "" {
			continue
		}
		for i := 0; ; {
			idx := strings.Index(low[i:], w)
			if idx < 0 {
				break
			}
			start := i + idx
			end := start + len(w)
			beforeOK := start == 0 || !isWordByte(low[start-1])
			afterOK := end == len(low) || !isWordByte(low[end])
			if beforeOK && afterOK {
				return true
			}
			i = start + 1
			if i >= len(low) {
				break
			}
		}
	}
	return false
}

// appleCVEKernelMemoryDisclosure crosses the kernel-memory NOUN with a DISCLOSURE VERB instead of
// enumerating literal contiguous phrases. Apple rewords this one class constantly -- "read kernel
// memory", "disclose kernel memory", "determine kernel memory layout", "leak sensitive kernel
// state", "kernel memory disclosure" -- and the old arm needed SIX literals to cover it, which is
// the drift signature CLAUDE.md's "Structured signals, not substring matching" rule names.
//
// Measured miss: CVE-2026-84622 reads "An app with root privileges may be able to read
// UNINITIALIZED kernel memory". The interposed adjective breaks the literal "read kernel memory",
// so the row fell through ~225 arms to the generic "root privileges" arm and was stored as
// privilege_escalation. That cost 15 priority points (110 -> 95) and routed it to kernel-groom-matrix instead of the class-correct
// info-leak-aslr skill, so the uninitialized-read methodology never loaded.
//
// The negative guards keep every write/corruption row in its existing class: a capability that
// writes or corrupts outranks disclosure even when the same sentence also says "read"
// ("arbitrary kernel read and write capability", "out-of-bounds read in kernel memory").
// It takes the IMPACT sentence alone, never the component+impact+description haystack the rest of
// the switch matches on: impact states the attacker CAPABILITY, while description states Apple's
// FIX ("A memory corruption issue was addressed..."). Crossing verbs against the joined blob let a
// fix-description noun veto a disclosure capability and silently reclassified 31 stored
// kernel-disclosure rows as memory_corruption in the whole-ledger differential.
func appleCVEKernelMemoryDisclosure(impact string) bool {
	if !containsAny(impact, "kernel memory", "kernel state") {
		return false
	}
	if containsAny(impact, "corrupt", "out-of-bounds read", "overwrite") || containsWordAny(impact, "write", "writes", "writing") {
		return false
	}
	return containsAny(impact, "disclos", "leak", "layout", "uninitialized", "uninitialised") ||
		containsWordAny(impact, "read", "reads", "reading")
}

// appleCVEFixNamesWriteClassPrimitive reads Apple's FIX sentence (the `description` column) and
// reports whether it names an explicit WRITE-class primitive. Impact and description answer
// different questions: impact is the attacker CAPABILITY ("may cause unexpected system termination
// or kernel memory disclosure"), description is the PRIMITIVE Apple fixed ("An out-of-bounds write
// issue was addressed with improved bounds checking"). When the two disagree, the primitive decides
// the methodology the hunter loads, so the fix sentence wins for the write class only.
//
// Measured miss: CVE-2026-86900 and CVE-2026-86901 (exFAT) share their impact sentence verbatim.
// 86900 is an out-of-bounds READ and is correctly information_disclosure; 86901 is an out-of-bounds
// WRITE and was stored information_disclosure too, the only one of 168 out-of-bounds-write rows in
// the ledger typed that way. That fed the hunter "kernel memory disclosure" as the primitive and an
// information-disclosure boundary, so the exFAT surface got a single info-leak/aslr coverage cell
// and the write primitive was never hunted.
//
// The token set is derived from the ledger's own fix vocabulary: every distinct description naming
// a write says "out-of-bounds write". Word-boundary matching is mandatory here, because a generic
// "A buffer overflow was addressed" fix sentence covers READ overflows too (CVE-2026-43681
// AppleRAID and CVE-2026-28897 Kernel both carry a buffer-overflow fix with a read-kernel-memory
// impact and are correctly disclosure rows), so buffer/integer/corruption nouns are deliberately
// NOT write evidence.
func appleCVEFixNamesWriteClassPrimitive(description string) bool {
	return containsWordAny(description, "write", "writes", "overwrite", "overwrites")
}

func classifyAppleCVE(component, impact, description string) (string, string) {
	t := strings.ToLower(component + " " + impact + " " + description)
	componentName := normalizeAppleCVEComponentName(component)
	sandboxBoundaryCategory, sandboxBoundaryClass, sandboxBoundaryOK := appleCVESandboxBoundaryClass(t)
	fixDescriptionNoun, fixDescriptionOK := appleCVEFixDescriptionNoun(impact)
	switch {
	case strings.Contains(t, "assigned by a third party"):
		return "third_party_upstream", "external dependency"
	case componentName == "openssh" && strings.Contains(t, "multiple issues in openssh"):
		return "variant_analysis", "bundled openssh update"
	case componentName == "messages" &&
		strings.Contains(t, "maliciously crafted photo or video") &&
		strings.Contains(t, "shared via an icloud link"):
		return "variant_analysis", "malicious media processing"
	case componentName == "system" && strings.TrimSpace(strings.ToLower(impact)) == "an input validation issue was addressed":
		return "variant_analysis", "input validation"
	case appleCVEKernelMemoryDisclosure(impact):
		return "information_disclosure", AppleCVEVulnClassKernelMemoryDisclosure
	case strings.Contains(t, "corrupt kernel memory") || strings.Contains(t, "write kernel memory"):
		return "memory_corruption", AppleCVEVulnClassKernelMemoryCorruption
	case strings.Contains(t, "corrupt coprocessor memory") || strings.Contains(t, "corrupt process memory") ||
		strings.Contains(t, "corrupt memory of a system process"):
		return "memory_corruption", "memory safety"
	case strings.Contains(t, "disclosure of process memory") || strings.Contains(t, "disclose process memory") || strings.Contains(t, "leak sensitive data") ||
		strings.Contains(t, "leak sensitive user information") || strings.Contains(t, "read restricted memory"):
		return "information_disclosure", "process memory disclosure"
	case strings.Contains(t, "view sensitive user information"):
		return "information_disclosure", "sensitive user information disclosure"
	// User-data observation ("observe unprotected user data", CVE-2026-39871 TV App): no path or
	// file noun, only the fix text said "path handling" -- it must not route to file-read.
	case strings.Contains(t, "observe unprotected user data") || strings.Contains(t, "observe sensitive user data"):
		return "privacy_bypass", "privacy bypass"
	case strings.Contains(t, "exfiltrate") && strings.Contains(t, "cross-origin"):
		return "information_disclosure", "cross-origin data disclosure"
	case strings.Contains(t, "cookies belonging to one origin") && strings.Contains(t, "sent to another origin"):
		return "information_disclosure", "cross-origin cookie disclosure"
	case strings.Contains(t, "download") && strings.Contains(t, "origin") && strings.Contains(t, "incorrectly associated"):
		return "web_policy_bypass", "origin policy confusion"
	case strings.Contains(t, "track users") && strings.Contains(t, "private browsing"):
		return "privacy_bypass", "tracking protection bypass"
	case strings.Contains(t, "track users") && strings.Contains(t, "safari web extensions"):
		return "privacy_bypass", "tracking protection bypass"
	case strings.Contains(t, "private browsing") && strings.Contains(t, "browsing history") && strings.Contains(t, "leak"):
		return "privacy_bypass", "tracking protection bypass"
	case strings.Contains(t, "disclose internal states of the app"):
		return "information_disclosure", "application state disclosure"
	case (strings.Contains(t, "load remote content") || strings.Contains(t, "load remote images") || strings.Contains(t, "block all remote content")) &&
		(strings.Contains(t, "may not apply") || strings.Contains(t, "setting is turned off") || strings.Contains(t, "may be loaded")):
		return "privacy_bypass", "privacy setting bypass"
	case (strings.Contains(t, "maliciously crafted image") || strings.Contains(t, "parsing an image")) &&
		strings.Contains(t, "disclosure of user information"):
		return "information_disclosure", "sensitive user information disclosure"
	case strings.Contains(t, "locked macos device") &&
		(strings.Contains(t, "appear") || strings.Contains(t, "accepted")):
		return "privacy_bypass", "lock screen policy bypass"
	case strings.Contains(t, "physical access") && strings.Contains(t, "view deleted notes"):
		return "privacy_bypass", "lock screen data access"
	case strings.Contains(t, "track users through their ip address"):
		return "privacy_bypass", "tracking protection bypass"
	case strings.Contains(t, "persistent account identifier"):
		return "privacy_bypass", "privacy bypass"
	case strings.Contains(t, "identify a user across reinstalls"):
		return "privacy_bypass", "tracking protection bypass"
	case strings.Contains(t, "determine what apps") && strings.Contains(t, "installed"):
		return "privacy_bypass", "tracking protection bypass"
	// Private Relay is a named privacy transport. Cross the feature noun with the
	// disclosure/non-enforcement vocabulary instead of enumerating each shipped sentence; the
	// prior two arms missed "view leaked DNS queries with Private Relay turned on".
	case strings.Contains(t, "private relay") &&
		containsAny(t, "originating ip address", "determine a user's ip address", "may not activate", "leak", "leaked",
			"view", "disclose", "reveal", "may not be applied", "not be applied"):
		return "privacy_bypass", "tracking protection bypass"
	case componentName == "find my" && strings.Contains(t, "physical access") &&
		strings.Contains(t, "persist") && strings.Contains(t, "apple account") &&
		strings.Contains(t, "erased device"):
		return "privacy_bypass", "authorization bypass"
	case strings.Contains(t, "remote images") && strings.Contains(t, "lockdown mode"):
		return "privacy_bypass", "lockdown mode policy bypass"
	case strings.Contains(t, "physical access") && strings.Contains(t, "share items") && strings.Contains(t, "lock screen"):
		return "privacy_bypass", "lock screen policy bypass"
	case strings.Contains(t, "transcribe another user's activity") || strings.Contains(t, "transcribe another user’s activity"):
		return "privacy_bypass", "cross-user data access"
	case strings.Contains(t, "decrypt legacy rsa") && strings.Contains(t, "without having the private key"):
		return "information_disclosure", "cryptographic plaintext recovery"
	case strings.Contains(t, "usb restricted mode") && strings.Contains(t, "may not be applied"):
		return "privacy_bypass", "authorization bypass"
	case strings.Contains(t, "privacy indicator") && strings.Contains(t, "attributed incorrectly"):
		return "privacy_bypass", "privacy indicator bypass"
	case strings.Contains(t, "standard user's credentials") && strings.Contains(t, "unlock another standard user's locked screen"):
		return "privacy_bypass", "cross-user authorization bypass"
	case strings.Contains(t, "observe user data in log entries"):
		return "information_disclosure", "sensitive user information disclosure"
	case strings.Contains(t, "attacker may be able to access user data"):
		return "privacy_bypass", "protected data access"
	case strings.Contains(t, "physical access") && strings.Contains(t, "gain root code execution"):
		return "privilege_escalation", "root code execution"
	case strings.Contains(t, "physical access") && strings.Contains(t, "bypass the lock screen"):
		return "privacy_bypass", "lock screen policy bypass"
	case strings.Contains(t, "physical access") && strings.Contains(t, "view protected content from the login window"):
		return "privacy_bypass", "lock screen data access"
	case strings.Contains(t, "inherit xcode permissions") && strings.Contains(t, "access user data"):
		return "privacy_bypass", "authorization bypass"
	case strings.Contains(t, "physical access") && strings.Contains(t, "bypass login window"):
		return "privacy_bypass", "lock screen policy bypass"
	case strings.Contains(t, "misuse a trust relationship") && strings.Contains(t, "download malicious content"):
		return "web_policy_bypass", "trust policy bypass"
	case strings.Contains(t, "physical access") && strings.Contains(t, "notification content from the lock screen"):
		return "privacy_bypass", "lock screen data access"
	case strings.Contains(t, "enumerate devices") && strings.Contains(t, "signed into the user's apple account"):
		return "privacy_bypass", "account device enumeration"
	case strings.Contains(t, "bypass apple intelligence security prompts"):
		return "privacy_bypass", "authorization bypass"
	case strings.Contains(t, "observe the hostnames of new network connections"):
		return "information_disclosure", "network metadata disclosure"
	case strings.Contains(t, "hot corner") && strings.Contains(t, "reveal") && strings.Contains(t, "deleted notes"):
		return "privacy_bypass", "protected data access"
	case strings.Contains(t, "user enrollment") && strings.Contains(t, "lockdown mode") && strings.Contains(t, "still be possible"):
		return "privacy_bypass", "lockdown mode policy bypass"
	case strings.Contains(t, "change network settings"):
		return "network_policy_bypass", "network settings modification"
	case strings.Contains(t, "force a device to disconnect from a secure network"):
		return "network_policy_bypass", "secure network disruption"
	case strings.Contains(t, "access sensitive payment tokens"):
		return "privacy_bypass", "protected data access"
	case strings.Contains(t, "edit nvram variables"):
		return "privilege_escalation", "protected system state mutation"
	case strings.Contains(t, "spoof") && strings.Contains(t, "caller id"):
		return "ui_spoofing", "caller identity spoofing"
	case strings.Contains(t, "read information belonging to another user"):
		return "privacy_bypass", "cross-user data access"
	case (strings.Contains(t, "view") || strings.Contains(t, "access")) &&
		(strings.Contains(t, "another user's") || strings.Contains(t, "another user’s")):
		return "privacy_bypass", "cross-user data access"
	case strings.Contains(t, "intercept network connections intended for another process"):
		return "network_policy_bypass", "cross-process traffic interception"
	case strings.Contains(t, "crash a system process"):
		return "denial_of_service", "availability"
	case strings.Contains(t, "lock screen") && strings.Contains(t, "capture keyboard events"):
		return "privacy_bypass", "lock screen data access"
	case strings.Contains(t, "locked device") && strings.Contains(t, "input") &&
		(strings.Contains(t, "keyboard events") || strings.Contains(t, "game controller events")):
		return "privacy_bypass", "lock screen policy bypass"
	case strings.Contains(t, "record the screen without an indicator") ||
		(strings.Contains(t, "dismiss") && strings.Contains(t, "recording") && strings.Contains(t, "notification")):
		return "privacy_bypass", "privacy indicator bypass"
	case strings.Contains(t, "access to user's keychain items") || strings.Contains(t, "access to a user's keychain items"):
		return "privacy_bypass", "protected data access"
	case strings.Contains(t, "modify the state of the keychain"):
		return "privacy_bypass", "authorization bypass"
	case strings.Contains(t, "bypass some web content restrictions"):
		return "web_policy_bypass", "content restriction bypass"
	case strings.Contains(t, "another website") && strings.Contains(t, "download settings"):
		return "web_policy_bypass", "cross-origin settings bypass"
	case strings.Contains(t, "iframe") && strings.Contains(t, "sandbox") && strings.Contains(t, "policy") &&
		(strings.Contains(t, "violate") || strings.Contains(t, "bypass")):
		return "web_policy_bypass", "iframe sandbox policy bypass"
	case strings.Contains(t, "permission dialog") && strings.Contains(t, "persist after navigation"):
		return "ui_spoofing", "stale permission dialog"
	case strings.Contains(t, "spoof the domain name") && strings.Contains(t, "pop-up window"):
		return "ui_spoofing", "domain name spoofing"
	case strings.Contains(t, "disclose sensitive user information") ||
		(strings.Contains(t, "expose user contact information") && strings.Contains(t, "system logging")):
		return "information_disclosure", "sensitive user information disclosure"
	case strings.Contains(t, "contact info") && strings.Contains(t, "notification"):
		return "information_disclosure", "sensitive user information disclosure"
	// CSP is a named web policy; cross the policy noun with the violation-verb vocabulary rather
	// than one enumerated sentence. The prior arm required "prevent"+"enforced" together, so the
	// live "...may bypass Content Security Policy" rows fell through to ("other","unknown").
	case strings.Contains(t, "content security policy") &&
		(containsAny(t, "bypass", "circumvent", "evade", "violate", "not be enforced", "may not apply") ||
			(strings.Contains(t, "prevent") && strings.Contains(t, "enforced"))):
		return "web_policy_bypass", "content security policy bypass"
	// Navigation-policy failure: the loaded document decides where the user lands.
	case containsAny(t, "url redirection", "unexpected redirection", "open redirect", "redirected to an arbitrary"):
		return "web_policy_bypass", "url redirection"
	// History sniffing. The subject is the site, the leaked state is the user's visit history, and
	// Apple writes it without any of the "access/read/view" verbs the protected-data arm needs.
	case containsAny(t, "visited a given link", "has visited a link", "visited links") ||
		(strings.Contains(t, "browsing history") && containsAny(t, "websites may", "infer", "determine whether")):
		return "privacy_bypass", "browsing history disclosure"
	case strings.Contains(t, "same origin policy") && strings.Contains(t, "bypass"):
		return "web_policy_bypass", "origin policy bypass"
	case strings.Contains(t, "intended for other origins") && strings.Contains(t, "access"):
		return "web_policy_bypass", "origin policy bypass"
	case strings.Contains(t, "address bar spoofing"):
		return "ui_spoofing", "address bar spoofing"
	case strings.Contains(t, "user interface spoofing") || strings.Contains(t, "ui spoofing"):
		return "ui_spoofing", "user interface spoofing"
	case strings.Contains(t, "clickjacking") && strings.Contains(t, "secure prompts"):
		return "ui_spoofing", "secure prompt clickjacking"
	case strings.Contains(t, "certificate validation") && strings.Contains(t, "extended key usages"):
		return "security_policy_bypass", "certificate validation bypass"
	case strings.Contains(t, "certificate authority") && strings.Contains(t, "extended key usages"):
		return "security_policy_bypass", "certificate validation bypass"
	case strings.Contains(t, "system log") &&
		(strings.Contains(t, "contact") || strings.Contains(t, "phone number")):
		return "information_disclosure", "sensitive user information disclosure"
	case strings.Contains(t, "lock screen") &&
		(strings.Contains(t, "private") || strings.Contains(t, "restricted content") || strings.Contains(t, "contact numbers")):
		return "privacy_bypass", "lock screen data access"
	case strings.Contains(t, "physical access") && strings.Contains(t, "private calendar information"):
		return "privacy_bypass", "lock screen data access"
	case strings.Contains(t, "leak") && strings.Contains(t, "credentials"):
		return "information_disclosure", "credential disclosure"
	case strings.Contains(t, "password") &&
		(strings.Contains(t, "unintentionally revealed") || strings.Contains(t, "determine the legacy vnc password")):
		return "information_disclosure", "credential disclosure"
	case strings.Contains(t, "screenshot") &&
		(strings.Contains(t, "take a screenshot") || strings.Contains(t, "capture a screenshot")):
		return "privacy_bypass", "screen capture authorization bypass"
	case strings.Contains(t, "bypass aslr"):
		return "information_disclosure", "aslr bypass"
	case strings.Contains(t, "create symlinks to protected regions"):
		return "privilege_escalation", "protected path symlink"
	case (strings.Contains(t, "delete") || strings.Contains(t, "modify")) && strings.Contains(t, "protected user data"):
		return "privilege_escalation", "protected data mutation"
	case strings.Contains(t, "modify other apps") && strings.Contains(t, "app management permission"):
		return "privilege_escalation", "authorization bypass"
	case strings.Contains(t, "cross-site scripting") || strings.Contains(t, "cross site scripting") || strings.Contains(t, " xss"):
		return "remote_code_execution", "xss"
	case strings.Contains(t, "shortcut") && strings.Contains(t, "bypass") &&
		(strings.Contains(t, "permission requirements") || strings.Contains(t, "app settings")):
		return "privacy_bypass", "authorization bypass"
	case strings.Contains(t, "sensor information") && strings.Contains(t, "without user consent"):
		return "privacy_bypass", "authorization bypass"
	case strings.Contains(t, "without user consent") || strings.Contains(t, "unauthorized access") ||
		(strings.Contains(t, "unauthenticated") && strings.Contains(t, "without pairing")):
		return "privacy_bypass", "authorization bypass"
	case strings.Contains(t, "without user permission") &&
		(strings.Contains(t, "access") || strings.Contains(t, "monitor") || strings.Contains(t, "record")):
		return "privacy_bypass", "authorization bypass"
	case strings.Contains(t, "identify what other apps") && strings.Contains(t, "installed"):
		return "privacy_bypass", "privacy bypass"
	// Bare app-inventory enumeration. The possessive siblings ("enumerate a user's installed
	// apps", "identify what other apps a user has installed") are already owned above; this arm
	// catches the ungated "enumerate installed apps" phrasing (CVE-2026-43657 LaunchServices)
	// without the possessive, routing it to the same class so a reworded advisory stays mapped.
	case strings.Contains(t, "enumerate installed app") || strings.Contains(t, "enumerate installed application"):
		return "privacy_bypass", "privacy bypass"
	// Cross-app / cross-site user tracking. The prior "track users" arms demanded private
	// browsing / Safari web extensions / IP address; this crosses the tracking verb with the
	// across-apps-and-websites scope noun (CVE-2026-86904 Watch App).
	case strings.Contains(t, "track users") && containsAny(t, "across apps", "across websites", "across apps and websites"):
		return "privacy_bypass", "tracking protection bypass"
	// Device-name read: a stable device identifier disclosed to an app without permission
	// (CVE-2026-86893 CloudKit). Cross the identifier noun with a read/obtain verb.
	case strings.Contains(t, "device name") && containsAny(t, "read", "access", "obtain", "retrieve", "determine"):
		return "privacy_bypass", "privacy bypass"
	// Screen capture without consent/indicator. The screenshot arm demands the "screenshot"
	// noun; this catches "capture a user's screen" (CVE-2026-28957 Status Bar).
	case containsAny(t, "capture a user's screen", "capture a user’s screen", "capture the user's screen", "capture the user’s screen"):
		return "privacy_bypass", "screen capture authorization bypass"
	// App Privacy Report is a named privacy-telemetry surface; circumventing/evading its logging
	// is a privacy-report integrity bypass regardless of verb (CVE-2026-28873 Privacy).
	case strings.Contains(t, "app privacy report") && containsAny(t, "circumvent", "bypass", "evade", "disable", "suppress"):
		return "privacy_bypass", "privacy bypass"
	// Deletion/retention integrity: data the user marked for deletion is retained on-device
	// (CVE-2026-28950 Notification Services). Cross the deletion noun with the retention verb.
	case strings.Contains(t, "marked for deletion") && containsAny(t, "retained", "retain", "not deleted"):
		return "privacy_bypass", "privacy bypass"
	case (strings.Contains(t, "access") || strings.Contains(t, "read") || strings.Contains(t, "retrieve") ||
		strings.Contains(t, "view") || strings.Contains(t, "hijack")) &&
		(strings.Contains(t, "safari bookmarks") || strings.Contains(t, "browsing history") ||
			strings.Contains(t, "safari history") ||
			strings.Contains(t, "photos library") || strings.Contains(t, "find my data") ||
			strings.Contains(t, "mail data") || strings.Contains(t, "icloud keychain") ||
			strings.Contains(t, "clipboard data")):
		return "privacy_bypass", "protected data access"
	// Pointer Authentication bypass is a mitigation (PAC) bypass, not an authorization bypass; it must
	// sit before the generic authentication arms below (CVE-2026-113926, 86958, 132361).
	case strings.Contains(t, "pointer authentication"):
		return "memory_corruption", "pointer authentication bypass"
	case strings.Contains(t, "arbitrary code with kernel privileges"):
		return "privilege_escalation", AppleCVEVulnClassKernelCodeExecution
	case strings.Contains(t, "bypass gatekeeper") || strings.Contains(t, "quarantine bypass") || strings.Contains(t, "bypass code signing"):
		return "gatekeeper_bypass", "policy bypass"
	case (strings.Contains(t, "authorization") || strings.Contains(t, "authentication")) &&
		(strings.Contains(t, "root privileges") || strings.Contains(t, "elevated privileges") || strings.Contains(t, "privilege")):
		return "privilege_escalation", "auth bypass"
	case strings.Contains(t, "root privileges") || strings.Contains(t, "kernel privileges") || strings.Contains(t, "elevated privileges") || strings.Contains(t, "privilege"):
		return "privilege_escalation", "privilege escalation"
	case strings.Contains(t, "bypass network filters") || strings.Contains(t, "bypass network restrictions"):
		return "network_policy_bypass", "policy bypass"
	case strings.Contains(t, "authorization") || strings.Contains(t, "authentication") || strings.Contains(t, "without user authorization"):
		return "privacy_bypass", "authorization bypass"
	case sandboxBoundaryOK:
		return sandboxBoundaryCategory, sandboxBoundaryClass
	case strings.Contains(t, "arbitrary code execution") || strings.Contains(t, "execute arbitrary code") ||
		strings.Contains(t, "lead to code execution") || strings.Contains(t, "result in remote code execution"):
		if strings.Contains(t, "arbitrary") {
			return "remote_code_execution", "memory corruption"
		}
		return "remote_code_execution", "code execution"
	case strings.Contains(t, "heap corruption"):
		return "memory_corruption", "memory safety"
	case strings.Contains(t, "out-of-bounds") || strings.Contains(t, "out-of-bounds access") || strings.Contains(t, "out-of-bounds write") ||
		strings.Contains(t, "memory corruption") || strings.Contains(t, "use after free") || strings.Contains(t, "use-after-free") ||
		strings.Contains(t, "buffer overflow") || strings.Contains(t, "integer overflow") || strings.Contains(t, "double free") ||
		strings.Contains(t, "type confusion") || strings.Contains(t, "stack overflow"):
		return "memory_corruption", "memory safety"
	case strings.Contains(t, "user's current location") || strings.Contains(t, "user’s current location"):
		return "privacy_bypass", "location privacy bypass"
	case strings.Contains(t, "data protection") &&
		(strings.Contains(t, "sensitive user data") || strings.Contains(t, "user-sensitive data") ||
			strings.Contains(t, "protected user data") || strings.Contains(t, "sensitive data")):
		return "privacy_bypass", "protected data access"
	case strings.Contains(t, "access protected") || strings.Contains(t, "sensitive user data") || strings.Contains(t, "user-sensitive data") ||
		strings.Contains(t, "sensitive data") || strings.Contains(t, "sensitive location information") ||
		strings.Contains(t, "private information") || strings.Contains(t, "privacy preferences") || strings.Contains(t, "fingerprint the user") ||
		strings.Contains(t, "persistent device identifier") || strings.Contains(t, "enumerate a user's installed apps") ||
		strings.Contains(t, "contacts") || strings.Contains(t, "tcc"):
		if strings.Contains(t, "sensitive location information") {
			return "privacy_bypass", "location privacy bypass"
		}
		return "privacy_bypass", "privacy bypass"
	case strings.Contains(t, "race condition"):
		return "race_condition", "race condition"
	case strings.Contains(t, "denial-of-service") || strings.Contains(t, "denial of service") ||
		strings.Contains(t, "unexpected process crash") || strings.Contains(t, "unexpected safari crash") ||
		strings.Contains(t, "unexpected process termination") ||
		strings.Contains(t, "unexpected app termination") || strings.Contains(t, "unexpected system termination") ||
		strings.Contains(t, "unexpected system shutdown") || strings.Contains(t, "system termination") ||
		strings.Contains(t, "terminate the process") || strings.Contains(t, "terminate an app") ||
		strings.Contains(t, "terminate the app") || strings.Contains(t, "terminate a process"):
		return "denial_of_service", "availability"
	case strings.Contains(strings.ToLower(component), "kernel"):
		return "privilege_escalation", AppleCVEVulnClassKernel
	// File/path verbs crossed with a filesystem noun. A bare "file"/"path" never classifies a row:
	// CVE-2026-39869 ("crafted media file may terminate the process") parked at file-read/traversal
	// off the noun alone. An impact that names neither a path verb nor a filesystem noun falls
	// through to the unclassified alert instead of an invented file-read class.
	case (containsAny(t,
			"read", "write", "modify", "create", "delete", "overwrite", "open", "access",
			"copy", "move", "rename", "symlink", "unlink", "mount", "steal",
			"leak", "dump", "view", "inspect", "search", "list", "browse", "fetch",
			"traverse", "follow", "extract", "download", "scan")) &&
		containsAny(t,
			"file", "folder", "directory", "symlink", "volume", "disk",
			"drive", "bundle", "mount", "share", "archive", "pdf", "document"):
		return "file-read/traversal", "path handling"
	// LAST resort, immediately before the default: some advisory rows carry Apple's FIX
	// description in the impact column instead of an impact sentence. No impact vocabulary can
	// ever reach them, so they parked at ("other","unknown") for every component except the one
	// hardcoded "system" row above. Placed here so it can never steal a row that carries a real
	// impact sentence.
	case fixDescriptionOK:
		return "variant_analysis", fixDescriptionNoun
	default:
		return "other", "unknown"
	}
}

// appleCVEFixDescriptionNoun recognises an advisory whose impact field actually carries Apple's
// fix description ("An input validation issue was addressed") rather than an impact, and derives
// the class from the noun phrase Apple names instead of enumerating the shipped sentences: strip
// the fixed "<noun phrase> issue was addressed" frame plus the leading article. A bare "An issue
// was addressed" carries no noun phrase and is deliberately NOT claimed, so genuinely
// uninformative rows keep firing the unclassified-taxonomy alert instead of being papered over.
func appleCVEFixDescriptionNoun(impact string) (string, bool) {
	s := strings.TrimSpace(strings.ToLower(impact))
	s = strings.TrimSuffix(s, ".")
	const frame = " issue was addressed"
	if !strings.HasSuffix(s, frame) {
		return "", false
	}
	noun := strings.TrimSpace(strings.TrimSuffix(s, frame))
	for _, article := range []string{"a ", "an ", "the "} {
		if strings.HasPrefix(noun, article) {
			noun = strings.TrimSpace(strings.TrimPrefix(noun, article))
			break
		}
	}
	switch noun {
	case "", "a", "an", "the":
		return "", false
	}
	return noun, true
}

func appleCVEPriority(category, vulnClass, component, impact string) float64 {
	t := strings.ToLower(category + " " + vulnClass + " " + component + " " + impact)
	score := 10.0
	switch {
	case strings.Contains(t, "remote_code_execution") || strings.Contains(t, "kernel code execution"):
		score = 100
	case strings.Contains(t, "privilege_escalation") || strings.Contains(t, "sandbox_escape"):
		score = 85
	case strings.Contains(t, "information_disclosure") && strings.Contains(t, "kernel"):
		score = 100
	case strings.Contains(t, "kernel"):
		score = 80
	case strings.Contains(t, "privacy_bypass") &&
		(strings.Contains(t, "protected data access") || strings.Contains(t, "authorization bypass")):
		score = 90
	case strings.Contains(t, "security_policy_bypass"):
		score = 80
	case strings.Contains(t, "privacy_bypass") || strings.Contains(t, "gatekeeper_bypass") || strings.Contains(t, "network_policy_bypass") ||
		strings.Contains(t, "ui_spoofing"):
		score = 70
	case strings.Contains(t, "memory_corruption"):
		score = 65
	case strings.Contains(t, "information_disclosure"):
		score = 60
	case strings.Contains(t, "file-read"):
		score = 50
	case strings.Contains(t, "race_condition"):
		// skills/race-toctou is a first-class strategy; admit race rows to the
		// diff channel rather than silently folding them at the floor.
		score = 55
	case strings.Contains(t, "web_policy_bypass"):
		score = 45
	case strings.Contains(t, "denial_of_service"):
		// Modest admission floor, not a bounty-tier claim: CLAUDE.md TL;DR #7
		// keeps recoverable DoS at NEG. Scoring above the silent 10.0 floor only
		// admits the row to variant-diff so the DoS label becomes falsifiable
		// (a controlled OOB read mislabeled DoS, e.g. CVE-2026-43777, can only be
		// distinguished by reading Apple's fix).
		score = 40
	case strings.Contains(t, "variant_analysis"):
		score = 30
	}
	if strings.Contains(t, "webkit") || strings.Contains(t, "blastdoor") || strings.Contains(t, "messages") {
		score += 15
	}
	if strings.Contains(t, "kernel") || strings.Contains(t, "applemobilefileintegrity") {
		score += 10
	}
	if strings.Contains(t, "privacy_bypass") &&
		(strings.Contains(t, "safari") || strings.Contains(t, "game center") || strings.Contains(t, "authservices") ||
			strings.Contains(t, "authenticationservices") || strings.Contains(t, "keychain") || strings.Contains(t, "tcc")) {
		score += 5
	}
	return score
}

func appleCVEApplyCVSSPriority(base, cvss float64) float64 {
	if cvss <= 0 {
		return base
	}
	return base + appleCVSSPriorityBoost(cvss)
}

func appleCVSSPriorityBoost(score float64) float64 {
	switch {
	case score >= 9.8:
		return 35
	case score >= 9.0:
		return 28
	case score >= 8.0:
		return 20
	case score >= 7.0:
		return 12
	default:
		return 0
	}
}

func AppleCVEVulnLookupPriorityBoost(row AppleCVEMatrixRow) int {
	e := row.VulnLookup
	if e == nil {
		return 0
	}
	boost := 0
	if e.KEVCount > 0 {
		boost += 15
	}
	if e.SightingCount > 0 {
		boost += 5
	}
	if e.BundleCount > 0 {
		boost += 2
	}
	switch {
	case e.EPSSPercentile >= 0.95:
		boost += 8
	case e.EPSSPercentile >= 0.80:
		boost += 5
	case e.EPSSScore >= 0.01:
		boost += 3
	}
	if row.CVSSScore <= 0 {
		switch {
		case e.ExternalCVSSScore >= 9.8:
			boost += 24
		case e.ExternalCVSSScore >= 9.0:
			boost += 18
		case e.ExternalCVSSScore >= 8.0:
			boost += 10
		case e.ExternalCVSSScore >= 7.0:
			boost += 5
		}
	}
	if boost > 32 {
		return 32
	}
	return boost
}

func appleCVEInitialStatus(targets []string) string {
	if len(targets) == 0 {
		return "unmapped"
	}
	return "needs-diff"
}

func appleCVEInitialStatusForRow(row AppleCVEMatrixRow) string {
	return appleCVEInitialStatus(row.TargetImages)
}

// AppleCVERowUnclassified is the single structured-taxonomy predicate for the
// Apple CVE matrix. A row is unclassified if and only if its typed taxonomy
// fields are unresolved. Callers must never add a status_substatus disjunct:
// the substatus is a derived annotation stamped FROM this predicate, so keying
// the predicate back off it makes the classification self-referential and
// non-monotone. Terminal statuses (covered/dead/submitted/...) never recompute
// their status context, so a row repaired after being stamped would otherwise
// stay in the taxonomy-repair queue forever. Use AppleCVEStaleTaxonomySubstatus
// to detect that drift instead.
func AppleCVERowUnclassified(row AppleCVEMatrixRow) bool {
	category := strings.ToLower(strings.TrimSpace(row.Category))
	vulnClass := strings.ToLower(strings.TrimSpace(row.VulnClass))
	return category == "" || vulnClass == "" || category == "other" || vulnClass == "unknown"
}

// AppleCVEStaleTaxonomySubstatus reports a row still carrying the
// unclassified-taxonomy substatus after its structured taxonomy was resolved.
func AppleCVEStaleTaxonomySubstatus(row AppleCVEMatrixRow) bool {
	return strings.EqualFold(strings.TrimSpace(row.StatusSubstatus), "unclassified-taxonomy") &&
		!AppleCVERowUnclassified(row)
}

func appleCVEUnclassified(row AppleCVEMatrixRow) bool {
	return AppleCVERowUnclassified(row)
}

func normalizeAppleCVEMissReviewStatusOrDefault(status string) string {
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		return "required"
	}
	if normalized, err := NormalizeAppleCVEMissReviewStatus(status); err == nil {
		return normalized
	}
	return "required"
}

func NormalizeAppleCVEMissReviewStatus(status string) (string, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "required", "in-progress", "complete", "not-applicable":
		return status, nil
	default:
		return "", fmt.Errorf("unsupported apple CVE miss review status %q", status)
	}
}

func ValidateAppleCVEMissReview(status, rootCause, applewormChange, evidence string) error {
	_, _, _, _, err := normalizeAppleCVEMissReviewUpdate(status, rootCause, applewormChange, evidence)
	return err
}

func normalizeAppleCVEMissReviewUpdate(status, rootCause, applewormChange, evidence string) (string, string, string, string, error) {
	normalizedStatus, err := NormalizeAppleCVEMissReviewStatus(status)
	if err != nil {
		return "", "", "", "", err
	}
	rootCause = strings.ToLower(strings.TrimSpace(rootCause))
	applewormChange = strings.ToLower(strings.TrimSpace(applewormChange))
	evidence = strings.TrimSpace(evidence)
	switch normalizedStatus {
	case "required":
		return normalizedStatus, rootCause, applewormChange, evidence, nil
	case "in-progress":
		if evidence == "" {
			return "", "", "", "", fmt.Errorf("in-progress miss review requires -evidence naming the active review artifact")
		}
		if applewormChange == "source-request" && !appleCVEMissReviewEvidenceHasSourceRequest(evidence) {
			return "", "", "", "", fmt.Errorf("source-request miss review requires -evidence naming an existing work/overseer-source-requests/*.md file")
		}
		return normalizedStatus, rootCause, applewormChange, evidence, nil
	case "complete", "not-applicable":
		if rootCause == "" || applewormChange == "" || evidence == "" {
			return "", "", "", "", fmt.Errorf("%s miss review requires -root-cause, -appleworm-change, and -evidence", normalizedStatus)
		}
		if !appleCVEMissReviewRootCauseAllowed(rootCause) {
			return "", "", "", "", fmt.Errorf("unsupported apple CVE miss review root cause %q", rootCause)
		}
		if !appleCVEMissReviewAPPLEWORMChangeAllowed(applewormChange) {
			return "", "", "", "", fmt.Errorf("unsupported apple CVE miss review APPLEWORM change %q", applewormChange)
		}
		if applewormChange == "source-request" {
			return "", "", "", "", fmt.Errorf("%s miss review cannot close with unresolved source-request; use in-progress until a source-patch commit lands", normalizedStatus)
		}
		if applewormChange == "source-patch" && !appleCVEMissReviewEvidenceHasCommit(evidence) {
			return "", "", "", "", fmt.Errorf("source-patch miss review requires -evidence naming a resolvable git commit")
		}
		if (applewormChange == "skill-update" || applewormChange == "rulebook-update") && !appleCVEMissReviewEvidenceHasCommit(evidence) && !appleCVEMissReviewEvidenceHasDurablePath(evidence) {
			return "", "", "", "", fmt.Errorf("%s miss review requires -evidence naming a resolvable git commit or existing skill/rulebook path", applewormChange)
		}
		if normalizedStatus == "not-applicable" && !appleCVEMissReviewRootCauseNotApplicable(rootCause) {
			return "", "", "", "", fmt.Errorf("not-applicable miss review root cause must be external-upstream, not-apple-delivered, or not-bounty-scope")
		}
		if normalizedStatus == "complete" && applewormChange == "no-change-justified" && !appleCVEMissReviewRootCauseNoChangeAllowed(rootCause) {
			return "", "", "", "", fmt.Errorf("complete miss review with no-change-justified requires already-found, external-upstream, not-apple-delivered, not-bounty-scope, source-unavailable, or stale-negative root cause")
		}
		return normalizedStatus, rootCause, applewormChange, evidence, nil
	default:
		return "", "", "", "", fmt.Errorf("unsupported apple CVE miss review status %q", normalizedStatus)
	}
}

func appleCVEMissReviewRootCauseAllowed(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "no-prior-coverage", "coverage-gap", "methodology-gap", "target-map-gap",
		"cache-gap", "infra-gap", "triage-fold", "duplicate-suppression",
		"stale-negative", "already-found", "external-upstream", "not-apple-delivered",
		"not-bounty-scope", "source-unavailable":
		return true
	default:
		return false
	}
}

func appleCVEMissReviewAPPLEWORMChangeAllowed(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "source-patch", "source-request", "skill-update", "rulebook-update", "intel-update",
		"coverage-requeue", "queue-repair", "lab-resource-escalation",
		"submission-ledger-update", "no-change-justified":
		return true
	default:
		return false
	}
}

func appleCVEMissReviewAPPLEWORMChangeRequiresPrescribedLedger(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "intel-update", "coverage-requeue", "queue-repair", "lab-resource-escalation", "submission-ledger-update":
		return true
	default:
		return false
	}
}

func appleCVEMissReviewRequiresPrescribedFix(rootCause, applewormChange string) bool {
	return strings.EqualFold(strings.TrimSpace(rootCause), "already-found") ||
		appleCVEMissReviewAPPLEWORMChangeRequiresPrescribedLedger(applewormChange)
}

// AppleCVEMissReviewObligationIssue returns the stable audit reason for a
// completed review whose lifecycle or prescribed durable fix cannot support
// completion. Empty strings mean the review clears this structural gate.
func AppleCVEMissReviewObligationIssue(row AppleCVEMatrixRow, repoRoot string) (string, string) {
	if !strings.EqualFold(strings.TrimSpace(row.MissReviewStatus), "complete") {
		return "", ""
	}
	status := strings.ToLower(strings.TrimSpace(row.Status))
	substatus := strings.ToLower(strings.TrimSpace(row.StatusSubstatus))
	if status == "needs-diff" || status == "diffed" || status == "unmapped" ||
		(status == "deferred" && substatus == "evidence-ref-missing") {
		return "source-change-unbound", fmt.Sprintf("completed miss review is bound only to nonterminal lifecycle state %s/%s", status, substatus)
	}
	if !appleCVEMissReviewRequiresPrescribedFix(row.MissReviewRootCause, row.MissReviewAPPLEWORMChange) && row.PrescribedDurableFix == nil {
		return "", ""
	}
	if row.PrescribedDurableFix == nil {
		return "obligation-missing", "completed miss review does not name a prescribed ledger path and exact match key"
	}
	ledgerPath := strings.TrimSpace(row.PrescribedDurableFix.LedgerPath)
	matchKey := strings.TrimSpace(row.PrescribedDurableFix.MatchKey)
	if ledgerPath == "" || matchKey == "" {
		return "obligation-missing", "completed miss review does not name a prescribed ledger path and exact match key"
	}
	cleanPath := filepath.Clean(ledgerPath)
	if repoRoot == "" || filepath.IsAbs(cleanPath) || cleanPath == ".." || strings.HasPrefix(cleanPath, ".."+string(filepath.Separator)) {
		return "stale-provenance", fmt.Sprintf("prescribed ledger path %q is not repository-relative", ledgerPath)
	}
	if !appleCVELedgerContainsKey(filepath.Join(repoRoot, cleanPath), matchKey) {
		return "stale-provenance", fmt.Sprintf("prescribed obligation %q is absent from %s", matchKey, cleanPath)
	}
	return "", ""
}

var appleCVEMissReviewCommitRE = regexp.MustCompile(`(?i)(?:^|[^0-9a-f])([0-9a-f]{7,40})(?:$|[^0-9a-f])`)
var appleCVEMissReviewSourceRequestRE = regexp.MustCompile(`work/overseer-source-requests/[A-Za-z0-9._/-]+\.md`)
var appleCVEMissReviewDurablePathRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9._/-])((?:skills(?:\.local)?/[A-Za-z0-9._/-]+/SKILL\.md|AGENTS\.md|CLAUDE\.md|docs/agent-notes/[A-Za-z0-9._/-]+\.md))(?:$|[^A-Za-z0-9._/-])`)

func appleCVEMissReviewEvidenceHasCommit(evidence string) bool {
	for _, match := range appleCVEMissReviewCommitRE.FindAllStringSubmatch(evidence, -1) {
		if len(match) < 2 {
			continue
		}
		if err := exec.Command("git", "cat-file", "-e", match[1]+"^{commit}").Run(); err == nil {
			return true
		}
	}
	return false
}

// AppleCVEMissReviewParkedOnSourceRequest reports whether a miss-review row is
// in-progress and parked on a still-open overseer source request. Such a row
// cannot be completed by a hunter, so lease gates and validation share this
// single definition.
func AppleCVEMissReviewParkedOnSourceRequest(row AppleCVEMatrixRow) bool {
	return row.MissReviewStatus == "in-progress" && row.MissReviewAPPLEWORMChange == "source-request" && appleCVEMissReviewEvidenceHasSourceRequest(row.MissReviewEvidence)
}

func appleCVEMissReviewEvidenceHasSourceRequest(evidence string) bool {
	rootBytes, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return false
	}
	root := strings.TrimSpace(string(rootBytes))
	for _, candidate := range appleCVEMissReviewSourceRequestRE.FindAllString(evidence, -1) {
		clean := filepath.Clean(candidate)
		if !strings.HasPrefix(clean, "work/overseer-source-requests/") || strings.HasPrefix(clean, "work/overseer-source-requests/resolved/") {
			continue
		}
		info, err := os.Stat(filepath.Join(root, clean))
		if err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func appleCVEMissReviewEvidenceHasDurablePath(evidence string) bool {
	rootBytes, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return false
	}
	root := strings.TrimSpace(string(rootBytes))
	for _, match := range appleCVEMissReviewDurablePathRE.FindAllStringSubmatch(evidence, -1) {
		if len(match) < 2 {
			continue
		}
		clean := filepath.Clean(match[1])
		if strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			continue
		}
		info, err := os.Stat(filepath.Join(root, clean))
		if err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func appleCVEMissReviewRootCauseNotApplicable(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "external-upstream", "not-apple-delivered", "not-bounty-scope":
		return true
	default:
		return false
	}
}

func appleCVEMissReviewRootCauseNoChangeAllowed(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "already-found", "external-upstream", "not-apple-delivered", "not-bounty-scope", "source-unavailable", "stale-negative":
		return true
	default:
		return false
	}
}

// NormalizeAppleCVEMarkStatus keeps scheduler-ready states from carrying known
// input/cache blockers. Those rows are useful, but they must not be leased as
// actionable variant-diff work until the missing input is supplied.
func NormalizeAppleCVEMarkStatus(status, evidence string) (string, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "diffed", "covered", "dead", "deferred", "needs-diff", "unmapped":
	default:
		return "", fmt.Errorf("unsupported apple CVE status %q", status)
	}
	if status == "needs-diff" && AppleCVEEvidenceBlocksDiff(evidence) {
		return "deferred", nil
	}
	return status, nil
}

// AppleCVEBlockerCode* are the TYPED variant-diff blocker codes. They replace
// deciding "this row is blocked on inputs" by substring-scanning evidence prose,
// which CLAUDE.md "Structured signals, not substring matching (HARD RULE)"
// forbids and which silently misfiled completed mappings as deferred (observed:
// 166 rows auto-deferred by the prose audit, and the recurring "apple-cves
// mark/query persistence defect" source requests those rows generated).
const (
	AppleCVEBlockerNone         = "none"
	AppleCVEBlockerMissingInput = "missing-input"
	AppleCVEBlockerMissingPair  = "missing-pair"
	AppleCVEBlockerExtraction   = "extraction"
	AppleCVEBlockerCacheMiss    = "cache-miss"
	// CatalogMiss means Apple no longer serves the exact version/build pair
	// required by the row via AppleDB restore IPSW or the public full-installer
	// catalog. It is a retryable diff-lane blocker: if the build reappears in
	// either source, repair-cache requeues the row.
	AppleCVEBlockerCatalogMiss = "catalog-miss"
	// UpstreamEmbargoed means the staged diff completed, but authoritative
	// source attribution cannot finish until the vendor makes the referenced
	// upstream issue/commit public. It remains a retryable diff-lane blocker,
	// never a dead or negative verdict.
	AppleCVEBlockerUpstreamEmbargoed = "upstream-embargoed"
	// ArchUnsupported means the fix is restricted to an architecture the
	// variant-kernel pipeline cannot diff (Intel-only fixes; the pipeline is
	// arm64-only by design). Terminal for the diff lane, never a negative verdict.
	AppleCVEBlockerArchUnsupported = "arch-unsupported"

	// POST-DIFF blocker codes. Every code above describes a variant-diff INPUT
	// gap: the diff cannot run. These describe the opposite state -- the diff and
	// the triage are COMPLETE and only the runtime conversion is blocked on an
	// absent prerequisite. The taxonomy had no way to say that, so a row whose
	// fix was fully decoded but whose victim hardware is absent could only be
	// marked `-blocker none`, which asserts "nothing is blocking" (false), and
	// the mark then forced status_substatus=queued-diff, which asserts "this row
	// still needs a diff" (also false). Observed on
	// research-intel-apple-cve-variant-cve-2026-43775-macos-26-6-coremedia.
	//
	// The names MIRROR the feedback-observation `failure_subtype` enum so one
	// vocabulary spans both ledgers; appleCVEPostDiffBlockerCodesMirrorFeedbackSubtypes
	// pins that. A post-diff code does NOT block the diff, so a `diffed` mark
	// carrying one stays legal.
	AppleCVEBlockerHardwareAbsent      = "hardware-absent"
	AppleCVEBlockerDeviceAbsent        = "device-absent"
	AppleCVEBlockerConsumerAbsent      = "consumer-absent"
	AppleCVEBlockerPrerequisiteMissing = "prerequisite-missing"
)

// AppleCVEPostDiffBlockerCodes are the codes that block CONVERSION, not the diff.
var AppleCVEPostDiffBlockerCodes = []string{
	AppleCVEBlockerHardwareAbsent,
	AppleCVEBlockerDeviceAbsent,
	AppleCVEBlockerConsumerAbsent,
	AppleCVEBlockerPrerequisiteMissing,
}

// AppleCVEBlockerCodePostDiff reports whether a stated code means "the diff is
// finished; conversion is blocked on an absent runtime prerequisite".
func AppleCVEBlockerCodePostDiff(code string) bool {
	code = strings.ToLower(strings.TrimSpace(code))
	for _, c := range AppleCVEPostDiffBlockerCodes {
		if code == c {
			return true
		}
	}
	return false
}

// NormalizeAppleCVEBlockerCode validates a caller-supplied blocker code. An
// empty code means "not stated"; callers fall back to the legacy prose
// inference for those rows and must say so out loud.
func NormalizeAppleCVEBlockerCode(code string) (string, error) {
	code = strings.ToLower(strings.TrimSpace(code))
	switch code {
	case "", AppleCVEBlockerNone, AppleCVEBlockerMissingInput, AppleCVEBlockerMissingPair,
		AppleCVEBlockerExtraction, AppleCVEBlockerCacheMiss, AppleCVEBlockerCatalogMiss, AppleCVEBlockerUpstreamEmbargoed, AppleCVEBlockerArchUnsupported:
		return code, nil
	}
	if AppleCVEBlockerCodePostDiff(code) {
		return code, nil
	}
	return "", fmt.Errorf("unsupported apple CVE blocker code %q: use none|missing-input|missing-pair|extraction|cache-miss|catalog-miss|upstream-embargoed|arch-unsupported|%s",
		code, strings.Join(AppleCVEPostDiffBlockerCodes, "|"))
}

// AppleCVEBlockerCodeStated reports whether the typed field carries a verdict.
func AppleCVEBlockerCodeStated(code string) bool {
	normalized, err := NormalizeAppleCVEBlockerCode(code)
	return err == nil && normalized != ""
}

// AppleCVEBlockerCodeBlocksDiff answers the gate question from the typed field
// alone. It is only meaningful when AppleCVEBlockerCodeStated is true.
func AppleCVEBlockerCodeBlocksDiff(code string) bool {
	normalized, err := NormalizeAppleCVEBlockerCode(code)
	if err != nil {
		return false
	}
	// Post-diff codes are STATED blockers that do not block the diff. Folding
	// them into this predicate would refuse the very `diffed` mark they exist to
	// make expressible.
	if AppleCVEBlockerCodePostDiff(normalized) {
		return false
	}
	return normalized != "" && normalized != AppleCVEBlockerNone
}

// NormalizeAppleCVEMarkStatusWithBlocker is the typed-first status normalizer.
// When the producer states a blocker code, that code alone decides whether a
// needs-diff mark is downgraded; the evidence text is never scanned. When no
// code is supplied the legacy prose inference still runs so unmigrated callers
// keep their behaviour, and the matched phrase is returned so the caller can
// report the downgrade instead of applying it silently.
func NormalizeAppleCVEMarkStatusWithBlocker(status, blocker, evidence string) (string, string, error) {
	normalizedBlocker, err := NormalizeAppleCVEBlockerCode(blocker)
	if err != nil {
		return "", "", err
	}
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "diffed", "covered", "dead", "deferred", "needs-diff", "unmapped":
	default:
		return "", "", fmt.Errorf("unsupported apple CVE status %q", status)
	}
	if normalizedBlocker != "" {
		if status == "needs-diff" && AppleCVEBlockerCodeBlocksDiff(normalizedBlocker) {
			return "deferred", "", nil
		}
		return status, "", nil
	}
	if status == "needs-diff" {
		if phrase, blocked := AppleCVEEvidenceBlockerPhrase(evidence); blocked {
			return "deferred", phrase, nil
		}
	}
	return status, "", nil
}

// AppleCVEEvidenceBlockerPhrase is the legacy prose inference. It returns the
// exact matched phrase so every caller can name the reason for a downgrade.
// Deprecated as a gate: prefer the typed diff_blocker_code.
func AppleCVEEvidenceBlockerPhrase(evidence string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(evidence))
	if low == "" {
		return "", false
	}
	blockers := []string{
		"old/new dirs absent",
		"dirs absent",
		"single-file extraction blocked",
		"extraction blocked",
		"diff blocked",
		"cannot diff",
		"can't diff",
		"blocked on",
		"blocker=",
		"missing input",
		"missing inputs",
		"needs input",
		"need input",
		"absent locally",
		"inputs absent",
		"pair absent",
		"old pair absent",
		"new pair absent",
		"old/new pair absent",
		"missing vulnerable",
		"missing vulnerable predecessor",
		"no vulnerable predecessor",
		"missing fixed",
		"missing predecessor",
		"needs fresh",
		"need fresh",
		"fresh self-contained old/new",
		"self-contained old/new diff",
		"need exact",
		"needs exact",
		"no exact",
		"exact vulnerable",
		"same-arch dyld cache roots",
		"same-arch kernelcache roots",
		"no cached predecessor",
		"no cached",
		"no cached pre-",
		"no cached pre ",
		"no cached kernelcache",
		"referenced file missing",
		"file missing:",
		"cache miss",
	}
	for _, blocker := range blockers {
		if strings.Contains(low, blocker) {
			return blocker, true
		}
	}
	return "", false
}

func AppleCVEEvidenceBlocksDiff(evidence string) bool {
	_, blocked := AppleCVEEvidenceBlockerPhrase(evidence)
	return blocked
}

func appleReleaseMatchesProduct(rel AppleSecurityRelease, product string) bool {
	product = strings.ToLower(strings.TrimSpace(product))
	if product == "" || product == "all" {
		return true
	}
	hay := strings.ToLower(rel.Title + " " + rel.AvailableFor)
	return strings.Contains(hay, product)
}

func productVersionFromRelease(name, available string) (string, string) {
	product := "Other"
	for _, p := range []string{"macOS", "Safari", "iOS", "iPadOS", "watchOS", "tvOS", "visionOS", "Xcode"} {
		if strings.Contains(strings.ToLower(name), strings.ToLower(p)) {
			product = p
			break
		}
	}
	if product == "Other" {
		for _, p := range []string{"macOS", "Safari", "iOS", "iPadOS", "watchOS", "tvOS", "visionOS", "Xcode"} {
			if strings.Contains(strings.ToLower(available), strings.ToLower(p)) {
				product = p
				break
			}
		}
	}
	re := regexp.MustCompile(`\b\d+(?:\.\d+){0,3}\b`)
	version := re.FindString(name)
	if version == "" {
		version = re.FindString(available)
	}
	return product, version
}

func parseAppleDate(s string) (time.Time, bool) {
	for _, layout := range []string{"02 Jan 2006", "2 Jan 2006", "January 2, 2006", "Jan 2, 2006"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func extractCVEIDs(text string) []string {
	re := regexp.MustCompile(`CVE-\d{4}-\d{4,8}`)
	return uniqueStrings(re.FindAllString(text, -1))
}

func extractWebKitBugzillaIDs(text string) []string {
	re := regexp.MustCompile(`(?i)WebKit Bugzilla:\s*([0-9]+)`)
	matches := re.FindAllStringSubmatch(text, -1)
	out := make([]string, 0, len(matches))
	for _, match := range matches {
		if len(match) > 1 {
			out = append(out, match[1])
		}
	}
	return uniqueStrings(out)
}

func looksLikeAppleReleaseName(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "macos") || strings.Contains(lower, "ios") || strings.Contains(lower, "safari") || strings.Contains(lower, "xcode") || strings.Contains(lower, "watchos") || strings.Contains(lower, "tvos") || strings.Contains(lower, "visionos")
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func sanitizeAppleLeadKey(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func resolveAppleURL(baseURL, href string) string {
	href = strings.TrimSpace(href)
	if href == "" {
		return ""
	}
	u, err := url.Parse(href)
	if err != nil {
		return href
	}
	if u.IsAbs() {
		return u.String()
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return href
	}
	return base.ResolveReference(u).String()
}

type htmlBlock struct {
	Tag  string
	Text string
}

func htmlBlocks(root *html.Node) []htmlBlock {
	var out []htmlBlock
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "h1", "h2", "h3", "p", "li":
				out = append(out, htmlBlock{Tag: n.Data, Text: htmlText(n)})
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return out
}

func findHTMLNodes(root *html.Node, tag string) []*html.Node {
	var out []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == tag {
			out = append(out, n)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return out
}

func htmlChildCells(tr *html.Node) []*html.Node {
	var cells []*html.Node
	for c := tr.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode && (c.Data == "td" || c.Data == "th") {
			cells = append(cells, c)
		}
	}
	return cells
}

func firstHTMLHref(n *html.Node) string {
	if n.Type == html.ElementNode && n.Data == "a" {
		for _, attr := range n.Attr {
			if attr.Key == "href" {
				return attr.Val
			}
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if href := firstHTMLHref(c); href != "" {
			return href
		}
	}
	return ""
}

func htmlText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.ElementNode && (cur.Data == "script" || cur.Data == "style") {
			return
		}
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
			b.WriteByte(' ')
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return cleanAppleText(b.String())
}

func cleanAppleText(s string) string {
	s = strings.ReplaceAll(s, "\u00a0", " ")
	fields := strings.Fields(s)
	return strings.Join(fields, " ")
}

func CVEYear(cve string) int {
	parts := strings.Split(cve, "-")
	if len(parts) < 3 {
		return 0
	}
	y, _ := strconv.Atoi(parts[1])
	return y
}

// appleCVETerminalStatus reports whether a CVE lifecycle status is terminal
// and should not have its substatus/reason overwritten by context inference.
func appleCVETerminalStatus(status string) bool {
	switch normalizeAppleCVEMarkStatusForContext(status) {
	case "covered", "dead", "submitted", "suppressed", "rejected", "neg":
		return true
	default:
		return false
	}
}

// AppleCVETerminalStatus exposes the matrix lifecycle predicate to CLI
// adapters so terminal marks keep using the store's sibling propagation path.
func AppleCVETerminalStatus(status string) bool {
	return appleCVETerminalStatus(status)
}

func normalizeAppleCVEMarkStatusForContext(status string) string {
	return strings.ToLower(strings.TrimSpace(status))
}

// appleCVEStatusContext returns a typed substatus and reason for a CVE row
// based on its current lifecycle state and stored evidence.
func appleCVEStatusContext(row AppleCVEMatrixRow) (string, string) {
	if appleCVEUnclassified(row) {
		return "unclassified-taxonomy", "LLM taxonomy feed required: category/vuln_class unresolved from Apple advisory"
	}
	if strings.ToLower(strings.TrimSpace(row.Status)) == "unmapped" && len(row.TargetImages) == 0 {
		return "needs-target-map", "LLM target-mapping feed required: component has no concrete target image"
	}
	return appleCVEStatusContextForMark(row.Status, row.DiffEvidence)
}

// appleCVEStatusReasonEvidenceRecordedSuffix is appended to a derived reason when
// the mark carried an evidence reference. The reference itself stays in
// diff_evidence; status_reason states WHY the row is in its state.
const appleCVEStatusReasonEvidenceRecordedSuffix = "; evidence recorded in diff_evidence"

// appleCVEStatusContextForMark produces a deterministic (substatus, reason)
// pair when a row is created or marked.
//
// The reason is ALWAYS typed prose derived from the lifecycle status. It never
// echoes the evidence argument. Copying the evidence path into status_reason
// made the two columns duplicates (measured: 1799 of 4157 live matrix rows had
// status_reason == diff_evidence) and answered "why is this row deferred?" with
// a file path, which is precisely the coupling CLAUDE.md "Structured signals,
// not substring matching" forbids and which every StatusReason consumer here
// (appleCVELegacyEvidenceRefParkText, appleCVERequeuedCacheReadyEvidence,
// appleCVELeadRepark notices) then had to read prose out of. No information is
// lost: every writer that calls this helper persists the same evidence string
// into diff_evidence in the same UPDATE.
func appleCVEStatusContextForMark(status, evidence string) (string, string) {
	status = normalizeAppleCVEMarkStatusForContext(status)
	recorded := ""
	if strings.TrimSpace(evidence) != "" {
		recorded = appleCVEStatusReasonEvidenceRecordedSuffix
	}
	switch status {
	case "needs-diff":
		if recorded == "" {
			return "queued-diff", "awaiting variant diff inputs"
		}
		return "queued-diff", "variant diff inputs supplied" + recorded
	case "diffed":
		return "needs-triage", "variant diff complete; awaiting exploitability triage"
	case "covered":
		return "closed", "marked covered"
	case "dead":
		return "closed", "marked dead"
	case "deferred":
		return "blocked", "deferred pending input/cache" + recorded
	case "unmapped":
		return "needs-map", "component has no concrete target image"
	case "submitted":
		return "pending", "submitted to Apple"
	case "suppressed":
		return "closed", "suppressed from queue"
	default:
		return "open", "marked " + status + recorded
	}
}

// AppleCVEStatusReasonEchoesEvidence recognises the corruption the helper above
// used to produce: a status_reason that is a verbatim copy of diff_evidence.
// Both columns must be non-empty for the match, so the repair can only ever
// drop a DUPLICATE -- the evidence reference itself survives in diff_evidence
// and stays recoverable by appleCVERestoredMappingEvidence.
func AppleCVEStatusReasonEchoesEvidence(row AppleCVEMatrixRow) bool {
	reason := strings.TrimSpace(row.StatusReason)
	evidence := strings.TrimSpace(row.DiffEvidence)
	return reason != "" && evidence != "" && reason == evidence
}

// appleCVEKernelVulnClasses is the typed kernel-side vuln_class taxonomy that classifyAppleCVE and
// the research-intel feed emit. A row in one of these classes targets a kext, never a userspace image.
var appleCVEKernelVulnClasses = map[string]bool{
	AppleCVEVulnClassKernel:                 true,
	AppleCVEVulnClassKernelCodeExecution:    true,
	AppleCVEVulnClassKernelMemoryCorruption: true,
	AppleCVEVulnClassKernelMemoryDisclosure: true,
}

// Kernel-side vuln_class values; the single definition every producer and consumer shares.
const (
	AppleCVEVulnClassKernel                 = "kernel"
	AppleCVEVulnClassKernelCodeExecution    = "kernel code execution"
	AppleCVEVulnClassKernelMemoryCorruption = "kernel memory corruption"
	AppleCVEVulnClassKernelMemoryDisclosure = "kernel memory disclosure"
)

// AppleCVEKernelVulnClass reports whether the structured vuln_class names a kernel-side bug.
func AppleCVEKernelVulnClass(vulnClass string) bool {
	return appleCVEKernelVulnClasses[strings.ToLower(strings.TrimSpace(vulnClass))]
}

// AppleCVEAffectedArch derives the typed architecture restriction from Apple's
// structured impact/description phrasing at the single ingest point.
func AppleCVEAffectedArch(impact, description string) string {
	t := strings.ToLower(impact + " " + description)
	intel := strings.Contains(t, "intel-based mac")
	silicon := strings.Contains(t, "apple silicon")
	switch {
	case intel && !silicon:
		return "intel"
	case silicon && !intel:
		return "apple-silicon"
	}
	return "all"
}
