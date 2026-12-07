package intelligence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// ErrCVENotFound is returned when a CVE is not found in the database
var ErrCVENotFound = errors.New("CVE not found")

// Database defines the interface for CVE intelligence persistence
type Database interface {
	// UpsertCVE inserts or updates a CVE in the database
	UpsertCVE(ctx context.Context, cve *CVE) error

	// GetCVE retrieves a CVE by ID
	GetCVE(ctx context.Context, id string) (*CVE, error)

	// SearchCVEs searches for CVEs matching the given criteria
	SearchCVEs(ctx context.Context, criteria TargetCriteria) ([]CVETarget, error)

	// GetCVEsByCategory retrieves CVEs in a category with a limit
	GetCVEsByCategory(ctx context.Context, category string, limit int) ([]CVE, error)

	// UpdateSyncStatus updates or inserts sync status for a data source
	UpdateSyncStatus(ctx context.Context, status *SyncStatus) error

	// GetSyncStatus retrieves sync status for a data source
	GetSyncStatus(ctx context.Context, source string) (*SyncStatus, error)

	// GetStats returns aggregated CVE statistics
	GetStats(ctx context.Context) (*CVEStats, error)

	// Close closes the database connection
	Close() error
}

// SQLiteDatabase implements the Database interface using SQLite
type SQLiteDatabase struct {
	db *sql.DB
}

// NewDatabase creates a new database instance from a connection string
func NewDatabase(connString string) (Database, error) {
	// Parse connection string (expected format: sqlite://path/to/db.db)
	if !strings.HasPrefix(connString, "sqlite://") {
		return nil, fmt.Errorf("invalid connection string: must start with sqlite://")
	}

	dbPath := strings.TrimPrefix(connString, "sqlite://")

	// Open SQLite database
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Test connection
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	sqldb := &SQLiteDatabase{db: db}

	// Initialize schema
	if err := sqldb.initSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}

	return sqldb, nil
}

// initSchema creates the necessary tables and indexes
func (s *SQLiteDatabase) initSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS cves (
		id TEXT PRIMARY KEY,
		published TEXT NOT NULL,
		modified TEXT NOT NULL,
		description TEXT NOT NULL,
		severity TEXT NOT NULL,
		cvss_score REAL NOT NULL,
		cwe TEXT NOT NULL DEFAULT '[]',
		category TEXT NOT NULL,
		estimated_payout REAL NOT NULL,
		affected_components TEXT NOT NULL DEFAULT '[]',
		vuln_class TEXT NOT NULL,
		affected_platforms TEXT NOT NULL DEFAULT '[]',
		variant_indicators TEXT NOT NULL DEFAULT '[]',
		related_cves TEXT NOT NULL DEFAULT '[]',
		references_list TEXT NOT NULL DEFAULT '[]',
		exploit_refs TEXT NOT NULL DEFAULT '[]',
		research_refs TEXT NOT NULL DEFAULT '[]',
		patch_status TEXT NOT NULL DEFAULT 'unknown',
		vendor_advisory TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		source_api TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS sync_statuses (
		data_source TEXT PRIMARY KEY,
		last_sync_time TEXT NOT NULL,
		next_scheduled_sync TEXT NOT NULL DEFAULT '',
		sync_status TEXT NOT NULL,
		records_synced INTEGER NOT NULL DEFAULT 0,
		records_added INTEGER NOT NULL DEFAULT 0,
		records_updated INTEGER NOT NULL DEFAULT 0,
		error_message TEXT NOT NULL DEFAULT '',
		sync_duration INTEGER NOT NULL DEFAULT 0,
		is_healthy INTEGER NOT NULL DEFAULT 0,
		last_successful_sync TEXT NOT NULL DEFAULT ''
	);

	CREATE TABLE IF NOT EXISTS cve_targets (
		cve_id TEXT PRIMARY KEY,
		hunting_priority REAL NOT NULL,
		last_hunted TEXT,
		FOREIGN KEY(cve_id) REFERENCES cves(id) ON DELETE CASCADE
	);

	CREATE INDEX IF NOT EXISTS idx_cves_category ON cves(category);
	CREATE INDEX IF NOT EXISTS idx_cves_severity ON cves(severity);
	CREATE INDEX IF NOT EXISTS idx_cves_payout ON cves(estimated_payout);
	CREATE INDEX IF NOT EXISTS idx_cves_cvss_score ON cves(cvss_score);
	CREATE INDEX IF NOT EXISTS idx_cves_published ON cves(published);
	CREATE INDEX IF NOT EXISTS idx_cves_source ON cves(source_api);
	CREATE INDEX IF NOT EXISTS idx_cve_targets_priority ON cve_targets(hunting_priority);
	`

	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("failed to execute schema: %w", err)
	}

	return nil
}

// UpsertCVE inserts or updates a CVE
func (s *SQLiteDatabase) UpsertCVE(ctx context.Context, cve *CVE) error {
	if cve.ID == "" {
		return fmt.Errorf("CVE ID is required")
	}

	now := time.Now()
	if cve.CreatedAt.IsZero() {
		cve.CreatedAt = now
	}
	cve.UpdatedAt = now

	// Serialize slice fields to JSON
	cweJSON, err := json.Marshal(cve.CWE)
	if err != nil {
		return fmt.Errorf("failed to marshal CWE: %w", err)
	}
	compJSON, err := json.Marshal(cve.AffectedComponents)
	if err != nil {
		return fmt.Errorf("failed to marshal AffectedComponents: %w", err)
	}
	platformsJSON, err := json.Marshal(cve.AffectedPlatforms)
	if err != nil {
		return fmt.Errorf("failed to marshal AffectedPlatforms: %w", err)
	}
	variantsJSON, err := json.Marshal(cve.VariantIndicators)
	if err != nil {
		return fmt.Errorf("failed to marshal VariantIndicators: %w", err)
	}
	relatedJSON, err := json.Marshal(cve.RelatedCVEs)
	if err != nil {
		return fmt.Errorf("failed to marshal RelatedCVEs: %w", err)
	}
	refsJSON, err := json.Marshal(cve.References)
	if err != nil {
		return fmt.Errorf("failed to marshal References: %w", err)
	}
	exploitJSON, err := json.Marshal(cve.ExploitRefs)
	if err != nil {
		return fmt.Errorf("failed to marshal ExploitRefs: %w", err)
	}
	researchJSON, err := json.Marshal(cve.ResearchRefs)
	if err != nil {
		return fmt.Errorf("failed to marshal ResearchRefs: %w", err)
	}

	query := `
	INSERT INTO cves (
		id, published, modified, description, severity, cvss_score, cwe,
		category, estimated_payout, affected_components, vuln_class,
		affected_platforms, variant_indicators, related_cves, references_list,
		exploit_refs, research_refs, patch_status, vendor_advisory,
		created_at, updated_at, source_api
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
		published=excluded.published,
		modified=excluded.modified,
		description=excluded.description,
		severity=excluded.severity,
		cvss_score=excluded.cvss_score,
		cwe=excluded.cwe,
		category=excluded.category,
		estimated_payout=excluded.estimated_payout,
		affected_components=excluded.affected_components,
		vuln_class=excluded.vuln_class,
		affected_platforms=excluded.affected_platforms,
		variant_indicators=excluded.variant_indicators,
		related_cves=excluded.related_cves,
		references_list=excluded.references_list,
		exploit_refs=excluded.exploit_refs,
		research_refs=excluded.research_refs,
		patch_status=excluded.patch_status,
		vendor_advisory=excluded.vendor_advisory,
		updated_at=excluded.updated_at,
		source_api=excluded.source_api
	`

	_, execErr := s.db.ExecContext(ctx, query,
		cve.ID, cve.Published.Format(time.RFC3339Nano), cve.Modified.Format(time.RFC3339Nano), cve.Description, cve.Severity,
		cve.CVSSScore, string(cweJSON), cve.Category, cve.EstimatedPayout,
		string(compJSON), cve.VulnClass, string(platformsJSON),
		string(variantsJSON), string(relatedJSON), string(refsJSON),
		string(exploitJSON), string(researchJSON), cve.PatchStatus,
		cve.VendorAdvisory, cve.CreatedAt.Format(time.RFC3339Nano), cve.UpdatedAt.Format(time.RFC3339Nano), cve.SourceAPI,
	)

	if execErr != nil {
		return fmt.Errorf("failed to upsert CVE: %w", execErr)
	}

	return nil
}

// GetCVE retrieves a CVE by ID
func (s *SQLiteDatabase) GetCVE(ctx context.Context, id string) (*CVE, error) {
	query := `
	SELECT
		id, published, modified, description, severity, cvss_score, cwe,
		category, estimated_payout, affected_components, vuln_class,
		affected_platforms, variant_indicators, related_cves, references_list,
		exploit_refs, research_refs, patch_status, vendor_advisory,
		created_at, updated_at, source_api
	FROM cves
	WHERE id = ?
	`

	row := s.db.QueryRowContext(ctx, query, id)
	return s.scanCVE(row)
}

// SearchCVEs searches for CVEs matching the given criteria
func (s *SQLiteDatabase) SearchCVEs(ctx context.Context, criteria TargetCriteria) ([]CVETarget, error) {
	query := `
	SELECT
		c.id, c.published, c.modified, c.description, c.severity, c.cvss_score, c.cwe,
		c.category, c.estimated_payout, c.affected_components, c.vuln_class,
		c.affected_platforms, c.variant_indicators, c.related_cves, c.references_list,
		c.exploit_refs, c.research_refs, c.patch_status, c.vendor_advisory,
		c.created_at, c.updated_at, c.source_api,
		COALESCE(t.hunting_priority, 0.0), COALESCE(t.last_hunted, '')
	FROM cves c
	LEFT JOIN cve_targets t ON c.id = t.cve_id
	WHERE 1=1
	`

	var args []interface{}

	// Add category filter
	if len(criteria.Categories) > 0 {
		placeholders := make([]string, len(criteria.Categories))
		for i, cat := range criteria.Categories {
			placeholders[i] = "?"
			args = append(args, cat)
		}
		query += " AND c.category IN (" + strings.Join(placeholders, ",") + ")"
	}

	// Add minimum payout filter
	if criteria.MinPayout > 0 {
		query += " AND c.estimated_payout >= ?"
		args = append(args, criteria.MinPayout)
	}

	// Add CVSS score filter
	if criteria.MinCVSSScore > 0 {
		query += " AND c.cvss_score >= ?"
		args = append(args, criteria.MinCVSSScore)
	}

	// Add age filter (max_age in days)
	if criteria.MaxAge > 0 {
		cutoffDate := time.Now().AddDate(0, 0, -criteria.MaxAge)
		query += " AND c.published >= ?"
		args = append(args, cutoffDate.Format(time.RFC3339Nano))
	}

	// Add ordering and reasonable limit to prevent memory exhaustion
	query += " ORDER BY t.hunting_priority DESC, c.cvss_score DESC, c.estimated_payout DESC LIMIT 1000"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to search CVEs: %w", err)
	}
	defer rows.Close()

	var results []CVETarget
	for rows.Next() {
		target, err := s.scanCVETarget(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, *target)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}

	return results, nil
}

// GetCVEsByCategory retrieves CVEs in a category with a limit
func (s *SQLiteDatabase) GetCVEsByCategory(ctx context.Context, category string, limit int) ([]CVE, error) {
	query := `
	SELECT
		id, published, modified, description, severity, cvss_score, cwe,
		category, estimated_payout, affected_components, vuln_class,
		affected_platforms, variant_indicators, related_cves, references_list,
		exploit_refs, research_refs, patch_status, vendor_advisory,
		created_at, updated_at, source_api
	FROM cves
	WHERE category = ?
	ORDER BY estimated_payout DESC
	LIMIT ?
	`

	rows, err := s.db.QueryContext(ctx, query, category, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query CVEs by category: %w", err)
	}
	defer rows.Close()

	var results []CVE
	for rows.Next() {
		cve, err := s.scanCVE(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, *cve)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating rows: %w", err)
	}

	return results, nil
}

// UpdateSyncStatus updates or inserts sync status
func (s *SQLiteDatabase) UpdateSyncStatus(ctx context.Context, status *SyncStatus) error {
	query := `
	INSERT INTO sync_statuses (
		data_source, last_sync_time, next_scheduled_sync, sync_status,
		records_synced, records_added, records_updated, error_message,
		sync_duration, is_healthy, last_successful_sync
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(data_source) DO UPDATE SET
		last_sync_time=excluded.last_sync_time,
		next_scheduled_sync=excluded.next_scheduled_sync,
		sync_status=excluded.sync_status,
		records_synced=excluded.records_synced,
		records_added=excluded.records_added,
		records_updated=excluded.records_updated,
		error_message=excluded.error_message,
		sync_duration=excluded.sync_duration,
		is_healthy=excluded.is_healthy,
		last_successful_sync=excluded.last_successful_sync
	`

	isHealthy := 0
	if status.IsHealthy {
		isHealthy = 1
	}

	_, err := s.db.ExecContext(ctx, query,
		status.DataSource, status.LastSyncTime.Format(time.RFC3339Nano), status.NextScheduledSync.Format(time.RFC3339Nano),
		status.SyncStatus, status.RecordsSynced, status.RecordsAdded,
		status.RecordsUpdated, status.ErrorMessage, status.SyncDuration.Milliseconds(),
		isHealthy, status.LastSuccessfulSync.Format(time.RFC3339Nano),
	)

	if err != nil {
		return fmt.Errorf("failed to update sync status: %w", err)
	}

	return nil
}

// GetSyncStatus retrieves sync status for a data source
func (s *SQLiteDatabase) GetSyncStatus(ctx context.Context, source string) (*SyncStatus, error) {
	query := `
	SELECT
		data_source, last_sync_time, next_scheduled_sync, sync_status,
		records_synced, records_added, records_updated, error_message,
		sync_duration, is_healthy, last_successful_sync
	FROM sync_statuses
	WHERE data_source = ?
	`

	row := s.db.QueryRowContext(ctx, query, source)

	var status SyncStatus
	var isHealthy int
	var syncDurationMs int64
	var lastSyncTimeStr, nextScheduledSyncStr, lastSuccessfulSyncStr string

	err := row.Scan(
		&status.DataSource, &lastSyncTimeStr, &nextScheduledSyncStr,
		&status.SyncStatus, &status.RecordsSynced, &status.RecordsAdded,
		&status.RecordsUpdated, &status.ErrorMessage, &syncDurationMs,
		&isHealthy, &lastSuccessfulSyncStr,
	)

	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("sync status not found for source: %s", source)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get sync status: %w", err)
	}

	// Parse datetime strings
	if t, err := time.Parse(time.RFC3339Nano, lastSyncTimeStr); err == nil {
		status.LastSyncTime = t
	}
	if t, err := time.Parse(time.RFC3339Nano, nextScheduledSyncStr); err == nil {
		status.NextScheduledSync = t
	}
	if t, err := time.Parse(time.RFC3339Nano, lastSuccessfulSyncStr); err == nil {
		status.LastSuccessfulSync = t
	}

	status.IsHealthy = isHealthy != 0
	status.SyncDuration = time.Duration(syncDurationMs) * time.Millisecond

	return &status, nil
}

// GetStats returns aggregated CVE statistics
func (s *SQLiteDatabase) GetStats(ctx context.Context) (*CVEStats, error) {
	stats := &CVEStats{
		ByCategory: make(map[string]int),
		BySeverity: make(map[string]int),
		ByPlatform: make(map[string]int),
	}

	// Get total count
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM cves").Scan(&stats.TotalCVEs)
	if err == nil {
		// Apple-specific = a structured "apple:<product>" platform written by the NVD connector (CPE vendor or
		// Apple CNA), never description prose.
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cves WHERE EXISTS (
			SELECT 1 FROM json_each(CASE WHEN json_valid(cves.affected_platforms) THEN cves.affected_platforms ELSE '[]' END)
			WHERE json_each.value LIKE 'apple:%')`).Scan(&stats.AppleSpecific)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get total CVE count: %w", err)
	}

	// Get category breakdown
	categoryRows, err := s.db.QueryContext(ctx, "SELECT category, COUNT(*) FROM cves GROUP BY category")
	if err != nil {
		return nil, fmt.Errorf("failed to get category stats: %w", err)
	}
	defer categoryRows.Close()

	for categoryRows.Next() {
		var category string
		var count int
		if err := categoryRows.Scan(&category, &count); err != nil {
			return nil, err
		}
		stats.ByCategory[category] = count
	}

	// Get severity breakdown
	severityRows, err := s.db.QueryContext(ctx, "SELECT severity, COUNT(*) FROM cves GROUP BY severity")
	if err != nil {
		return nil, fmt.Errorf("failed to get severity stats: %w", err)
	}
	defer severityRows.Close()

	for severityRows.Next() {
		var severity string
		var count int
		if err := severityRows.Scan(&severity, &count); err != nil {
			return nil, err
		}
		stats.BySeverity[severity] = count
	}

	// Get average payout (handle NULL for empty tables)
	var avgPayout sql.NullFloat64
	err = s.db.QueryRowContext(ctx, "SELECT AVG(estimated_payout) FROM cves").Scan(&avgPayout)
	if err != nil {
		return nil, fmt.Errorf("failed to get average payout: %w", err)
	}
	if avgPayout.Valid {
		stats.AverageEstimatedBounty = avgPayout.Float64
	}

	// Get hunting targets count
	err = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM cve_targets").Scan(&stats.HuntingTargets)
	if err != nil {
		return nil, fmt.Errorf("failed to get hunting targets count: %w", err)
	}

	// Get last updated time (handle NULL for empty tables)
	var lastUpdatedStr sql.NullString
	err = s.db.QueryRowContext(ctx, "SELECT MAX(updated_at) FROM cves").Scan(&lastUpdatedStr)
	if err != nil {
		return nil, fmt.Errorf("failed to get last updated time: %w", err)
	}
	if lastUpdatedStr.Valid && lastUpdatedStr.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastUpdatedStr.String); err == nil {
			stats.LastUpdated = t
		}
	}

	return stats, nil
}

// Close closes the database connection
func (s *SQLiteDatabase) Close() error {
	if s.db == nil {
		return fmt.Errorf("database already closed")
	}
	return s.db.Close()
}

// Helper functions

// scanCVE scans a row into a CVE struct
func (s *SQLiteDatabase) scanCVE(row interface {
	Scan(...interface{}) error
}) (*CVE, error) {
	var cve CVE
	var cweJSON, compJSON, platformsJSON, variantsJSON, relatedJSON string
	var refsJSON, exploitJSON, researchJSON string
	var publishedStr, modifiedStr, createdAtStr, updatedAtStr string

	err := row.Scan(
		&cve.ID, &publishedStr, &modifiedStr, &cve.Description, &cve.Severity,
		&cve.CVSSScore, &cweJSON, &cve.Category, &cve.EstimatedPayout,
		&compJSON, &cve.VulnClass, &platformsJSON, &variantsJSON,
		&relatedJSON, &refsJSON, &exploitJSON, &researchJSON,
		&cve.PatchStatus, &cve.VendorAdvisory, &createdAtStr,
		&updatedAtStr, &cve.SourceAPI,
	)

	if err == sql.ErrNoRows {
		return nil, ErrCVENotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to scan CVE: %w", err)
	}

	// Parse datetime strings
	if t, err := time.Parse(time.RFC3339Nano, publishedStr); err == nil {
		cve.Published = t
	}
	if t, err := time.Parse(time.RFC3339Nano, modifiedStr); err == nil {
		cve.Modified = t
	}
	if t, err := time.Parse(time.RFC3339Nano, createdAtStr); err == nil {
		cve.CreatedAt = t
	}
	if t, err := time.Parse(time.RFC3339Nano, updatedAtStr); err == nil {
		cve.UpdatedAt = t
	}

	// Deserialize JSON fields
	if err := json.Unmarshal([]byte(cweJSON), &cve.CWE); err != nil {
		return nil, fmt.Errorf("failed to unmarshal CWE: %w", err)
	}
	if err := json.Unmarshal([]byte(compJSON), &cve.AffectedComponents); err != nil {
		return nil, fmt.Errorf("failed to unmarshal AffectedComponents: %w", err)
	}
	if err := json.Unmarshal([]byte(platformsJSON), &cve.AffectedPlatforms); err != nil {
		return nil, fmt.Errorf("failed to unmarshal AffectedPlatforms: %w", err)
	}
	if err := json.Unmarshal([]byte(variantsJSON), &cve.VariantIndicators); err != nil {
		return nil, fmt.Errorf("failed to unmarshal VariantIndicators: %w", err)
	}
	if err := json.Unmarshal([]byte(relatedJSON), &cve.RelatedCVEs); err != nil {
		return nil, fmt.Errorf("failed to unmarshal RelatedCVEs: %w", err)
	}
	if err := json.Unmarshal([]byte(refsJSON), &cve.References); err != nil {
		return nil, fmt.Errorf("failed to unmarshal References: %w", err)
	}
	if err := json.Unmarshal([]byte(exploitJSON), &cve.ExploitRefs); err != nil {
		return nil, fmt.Errorf("failed to unmarshal ExploitRefs: %w", err)
	}
	if err := json.Unmarshal([]byte(researchJSON), &cve.ResearchRefs); err != nil {
		return nil, fmt.Errorf("failed to unmarshal ResearchRefs: %w", err)
	}

	return &cve, nil
}

// scanCVETarget scans a row into a CVETarget struct
func (s *SQLiteDatabase) scanCVETarget(row interface {
	Scan(...interface{}) error
}) (*CVETarget, error) {
	var target CVETarget
	var cweJSON, compJSON, platformsJSON, variantsJSON, relatedJSON string
	var refsJSON, exploitJSON, researchJSON string
	var lastHuntedStr string
	var publishedStr, modifiedStr, createdAtStr, updatedAtStr string

	err := row.Scan(
		&target.ID, &publishedStr, &modifiedStr, &target.Description, &target.Severity,
		&target.CVSSScore, &cweJSON, &target.Category, &target.EstimatedPayout,
		&compJSON, &target.VulnClass, &platformsJSON, &variantsJSON,
		&relatedJSON, &refsJSON, &exploitJSON, &researchJSON,
		&target.PatchStatus, &target.VendorAdvisory, &createdAtStr,
		&updatedAtStr, &target.SourceAPI,
		&target.HuntingPriority, &lastHuntedStr,
	)

	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("CVE target not found")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to scan CVE target: %w", err)
	}

	// Parse datetime strings
	if t, err := time.Parse(time.RFC3339Nano, publishedStr); err == nil {
		target.Published = t
	}
	if t, err := time.Parse(time.RFC3339Nano, modifiedStr); err == nil {
		target.Modified = t
	}
	if t, err := time.Parse(time.RFC3339Nano, createdAtStr); err == nil {
		target.CreatedAt = t
	}
	if t, err := time.Parse(time.RFC3339Nano, updatedAtStr); err == nil {
		target.UpdatedAt = t
	}

	// Parse last_hunted if present
	if lastHuntedStr != "" {
		lastHunted, err := time.Parse(time.RFC3339Nano, lastHuntedStr)
		if err == nil {
			target.LastHunted = &lastHunted
		}
	}

	// Deserialize JSON fields
	if err := json.Unmarshal([]byte(cweJSON), &target.CWE); err != nil {
		return nil, fmt.Errorf("failed to unmarshal CWE: %w", err)
	}
	if err := json.Unmarshal([]byte(compJSON), &target.AffectedComponents); err != nil {
		return nil, fmt.Errorf("failed to unmarshal AffectedComponents: %w", err)
	}
	if err := json.Unmarshal([]byte(platformsJSON), &target.AffectedPlatforms); err != nil {
		return nil, fmt.Errorf("failed to unmarshal AffectedPlatforms: %w", err)
	}
	if err := json.Unmarshal([]byte(variantsJSON), &target.VariantIndicators); err != nil {
		return nil, fmt.Errorf("failed to unmarshal VariantIndicators: %w", err)
	}
	if err := json.Unmarshal([]byte(relatedJSON), &target.RelatedCVEs); err != nil {
		return nil, fmt.Errorf("failed to unmarshal RelatedCVEs: %w", err)
	}
	if err := json.Unmarshal([]byte(refsJSON), &target.References); err != nil {
		return nil, fmt.Errorf("failed to unmarshal References: %w", err)
	}
	if err := json.Unmarshal([]byte(exploitJSON), &target.ExploitRefs); err != nil {
		return nil, fmt.Errorf("failed to unmarshal ExploitRefs: %w", err)
	}
	if err := json.Unmarshal([]byte(researchJSON), &target.ResearchRefs); err != nil {
		return nil, fmt.Errorf("failed to unmarshal ResearchRefs: %w", err)
	}

	return &target, nil
}
