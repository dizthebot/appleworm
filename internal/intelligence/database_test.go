package intelligence

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDatabase_CreateAndQuery(t *testing.T) {
	// Create temporary test database
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := NewDatabase("sqlite://" + dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Test CVE insertion
	cve := &CVE{
		ID:              "CVE-2024-12345",
		Published:       time.Now(),
		Description:     "Test vulnerability for privilege escalation",
		Severity:        "high",
		CVSSScore:       7.8,
		Category:        "privilege_escalation",
		EstimatedPayout: 100000,
		SourceAPI:       "nvd",
	}

	err = db.UpsertCVE(context.Background(), cve)
	assert.NoError(t, err)

	// Test CVE retrieval
	retrieved, err := db.GetCVE(context.Background(), "CVE-2024-12345")
	assert.NoError(t, err)
	assert.Equal(t, cve.ID, retrieved.ID)
	assert.Equal(t, cve.Category, retrieved.Category)
}

func TestDatabase_SearchCVEs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := NewDatabase("sqlite://" + dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Insert multiple CVEs
	cves := []*CVE{
		{
			ID:                "CVE-2024-00001",
			Published:         time.Now().AddDate(0, 0, -10),
			Description:       "Privilege escalation vulnerability",
			Severity:          "high",
			CVSSScore:         8.5,
			Category:          "privilege_escalation",
			EstimatedPayout:   150000,
			AffectedPlatforms: []string{"macOS", "iOS"},
			SourceAPI:         "nvd",
		},
		{
			ID:                "CVE-2024-00002",
			Published:         time.Now().AddDate(0, 0, -5),
			Description:       "Sandbox escape vulnerability",
			Severity:          "critical",
			CVSSScore:         9.2,
			Category:          "sandbox_escape",
			EstimatedPayout:   250000,
			AffectedPlatforms: []string{"macOS"},
			SourceAPI:         "apple",
		},
		{
			ID:                "CVE-2024-00003",
			Published:         time.Now().AddDate(0, 0, -20),
			Description:       "Information disclosure",
			Severity:          "medium",
			CVSSScore:         5.5,
			Category:          "information_disclosure",
			EstimatedPayout:   5000,
			AffectedPlatforms: []string{"iOS"},
			SourceAPI:         "nvd",
		},
	}

	for _, cve := range cves {
		err := db.UpsertCVE(context.Background(), cve)
		require.NoError(t, err)
	}

	// Test search by category
	criteria := TargetCriteria{
		Categories: []string{"privilege_escalation", "sandbox_escape"},
		MinPayout:  10000,
	}

	results, err := db.SearchCVEs(context.Background(), criteria)
	assert.NoError(t, err)
	assert.GreaterOrEqual(t, len(results), 2)

	// Verify results contain expected CVEs
	foundCVEIDs := make(map[string]bool)
	for _, result := range results {
		foundCVEIDs[result.ID] = true
	}
	assert.True(t, foundCVEIDs["CVE-2024-00001"])
	assert.True(t, foundCVEIDs["CVE-2024-00002"])
}

func TestDatabase_GetCVEsByCategory(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := NewDatabase("sqlite://" + dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Insert multiple CVEs in same category
	for i := 1; i <= 5; i++ {
		cve := &CVE{
			ID:              fmt.Sprintf("CVE-2024-%05d", i),
			Published:       time.Now(),
			Description:     "Test privilege escalation",
			Severity:        "high",
			CVSSScore:       7.5 + float64(i)*0.1,
			Category:        "privilege_escalation",
			EstimatedPayout: 100000 + float64(i*10000),
			SourceAPI:       "nvd",
		}
		err := db.UpsertCVE(context.Background(), cve)
		require.NoError(t, err)
	}

	// Get CVEs by category with limit
	results, err := db.GetCVEsByCategory(context.Background(), "privilege_escalation", 3)
	assert.NoError(t, err)
	assert.Equal(t, 3, len(results))
}

func TestDatabase_SyncStatus(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := NewDatabase("sqlite://" + dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Update sync status
	status := &SyncStatus{
		DataSource:    "nvd",
		LastSyncTime:  time.Now(),
		SyncStatus:    "success",
		RecordsSynced: 100,
		RecordsAdded:  50,
		IsHealthy:     true,
	}

	err = db.UpdateSyncStatus(context.Background(), status)
	assert.NoError(t, err)

	// Retrieve sync status
	retrieved, err := db.GetSyncStatus(context.Background(), "nvd")
	assert.NoError(t, err)
	assert.Equal(t, status.DataSource, retrieved.DataSource)
	assert.Equal(t, status.SyncStatus, retrieved.SyncStatus)
	assert.Equal(t, status.RecordsSynced, retrieved.RecordsSynced)
}

func TestDatabase_Stats(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := NewDatabase("sqlite://" + dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Insert test CVEs
	cves := []*CVE{
		{
			ID:              "CVE-2024-00001",
			Published:       time.Now(),
			Description:     "Test",
			Severity:        "high",
			CVSSScore:       8.0,
			Category:        "privilege_escalation",
			EstimatedPayout: 100000,
			SourceAPI:       "nvd",
		},
		{
			ID:              "CVE-2024-00002",
			Published:       time.Now(),
			Description:     "Test",
			Severity:        "critical",
			CVSSScore:       9.0,
			Category:        "sandbox_escape",
			EstimatedPayout: 200000,
			SourceAPI:       "apple",
		},
	}

	for _, cve := range cves {
		err := db.UpsertCVE(context.Background(), cve)
		require.NoError(t, err)
	}

	// Get stats
	stats, err := db.GetStats(context.Background())
	assert.NoError(t, err)
	assert.Equal(t, 2, stats.TotalCVEs)
	assert.GreaterOrEqual(t, stats.ByCategory["privilege_escalation"], 1)
	assert.GreaterOrEqual(t, stats.ByCategory["sandbox_escape"], 1)
	assert.GreaterOrEqual(t, stats.BySeverity["high"], 1)
	assert.GreaterOrEqual(t, stats.BySeverity["critical"], 1)
}

func TestDatabase_UpsertUpdate(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := NewDatabase("sqlite://" + dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Insert initial CVE
	cve := &CVE{
		ID:          "CVE-2024-99999",
		Published:   time.Now(),
		Description: "Original description",
		Severity:    "high",
		CVSSScore:   7.0,
		Category:    "privilege_escalation",
		SourceAPI:   "nvd",
	}

	err = db.UpsertCVE(context.Background(), cve)
	require.NoError(t, err)

	// Update the same CVE
	cve.Description = "Updated description"
	cve.CVSSScore = 8.5

	err = db.UpsertCVE(context.Background(), cve)
	require.NoError(t, err)

	// Verify update
	retrieved, err := db.GetCVE(context.Background(), "CVE-2024-99999")
	assert.NoError(t, err)
	assert.Equal(t, "Updated description", retrieved.Description)
	assert.Equal(t, 8.5, retrieved.CVSSScore)
}

func TestDatabase_Close(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")

	db, err := NewDatabase("sqlite://" + dbPath)
	require.NoError(t, err)

	// Should close without error
	err = db.Close()
	assert.NoError(t, err)

	// Operations should fail after close
	err = db.UpsertCVE(context.Background(), &CVE{ID: "test"})
	assert.Error(t, err)
}
