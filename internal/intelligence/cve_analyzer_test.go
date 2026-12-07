package intelligence

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/appleworm/internal/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCVEAnalyzer_FindVariants(t *testing.T) {
	// Create test database
	db := setupTestDatabase(t)
	defer db.Close()

	// Insert test CVE for privacy_bypass category
	testCVE := &CVE{
		ID:              "CVE-2024-99001",
		Category:        "privacy_bypass",
		EstimatedPayout: 100000,
		Severity:        "high",
		CVSSScore:       8.0,
		Description:     "TCC privacy control bypass in system framework",
		SourceAPI:       "nvd",
		Published:       time.Now(),
		Modified:        time.Now(),
	}
	err := db.UpsertCVE(context.Background(), testCVE)
	require.NoError(t, err)

	analyzer := NewCVEAnalyzer(db)

	cell := types.MatrixCell{
		ID: "test-cell-001",
		AttackVector: types.AttackVector{
			Name:             "TCC Database Bypass",
			Category:         "privacy_bypass",
			EstimatedPayload: 100000,
			Confidence:       0.8,
		},
	}

	variants, err := analyzer.FindCVEVariants(context.Background(), cell)

	assert.NoError(t, err)
	assert.NotEmpty(t, variants, "Should find CVE variants")
	assert.Greater(t, len(variants), 0, "Should return at least one variant")

	// Check that variants have necessary fields
	for _, v := range variants {
		assert.NotEmpty(t, v.Name, "Variant should have a name")
		assert.NotEmpty(t, v.Category, "Variant should have a category")
		assert.Greater(t, v.EstimatedPayload, 0.0, "Variant should have estimated payload")
		assert.Greater(t, v.Confidence, 0.0, "Variant should have confidence")
	}

	// Should reference actual CVEs
	assert.Contains(t, variants[0].Description, "CVE", "Should reference actual CVEs")
}

func setupTestDatabase(t *testing.T) Database {
	dbPath := t.TempDir() + "/test.db"
	db, err := NewDatabase("sqlite://" + dbPath)
	require.NoError(t, err)
	return db
}

func TestCVEAnalyzer_PrivilegeEscalationCategory(t *testing.T) {
	// Create test database
	db := setupTestDatabase(t)
	defer db.Close()

	// Insert privilege escalation CVE
	testCVE := &CVE{
		ID:              "CVE-2024-99002",
		Category:        "privilege_escalation",
		EstimatedPayout: 250000,
		Severity:        "critical",
		CVSSScore:       9.5,
		Description:     "Kernel privilege escalation via IOKit vulnerability",
		SourceAPI:       "nvd",
		Published:       time.Now(),
		Modified:        time.Now(),
	}
	err := db.UpsertCVE(context.Background(), testCVE)
	require.NoError(t, err)

	analyzer := NewCVEAnalyzer(db)

	cell := types.MatrixCell{
		ID: "test-cell-002",
		AttackVector: types.AttackVector{
			Name:             "Kernel Privilege Escalation",
			Category:         "privilege_escalation",
			EstimatedPayload: 250000,
			Confidence:       0.9,
		},
	}

	variants, err := analyzer.FindCVEVariants(context.Background(), cell)

	assert.NoError(t, err)
	assert.NotEmpty(t, variants, "Should find privilege escalation variants")

	// At least one should be marked as privilege_escalation
	found := false
	for _, v := range variants {
		if v.Category == "privilege_escalation" {
			found = true
			break
		}
	}
	assert.True(t, found, "Should include privilege_escalation category variants")
}

func TestCVEAnalyzer_SandboxEscapeCategory(t *testing.T) {
	// Create test database
	db := setupTestDatabase(t)
	defer db.Close()

	// Insert sandbox escape CVE
	testCVE := &CVE{
		ID:              "CVE-2024-99003",
		Category:        "sandbox_escape",
		EstimatedPayout: 150000,
		Severity:        "high",
		CVSSScore:       8.2,
		Description:     "Sandbox escape vulnerability in App Sandbox via IPC",
		SourceAPI:       "nvd",
		Published:       time.Now(),
		Modified:        time.Now(),
	}
	err := db.UpsertCVE(context.Background(), testCVE)
	require.NoError(t, err)

	analyzer := NewCVEAnalyzer(db)

	cell := types.MatrixCell{
		ID: "test-cell-003",
		AttackVector: types.AttackVector{
			Name:             "Sandbox Escape via IPC",
			Category:         "sandbox_escape",
			EstimatedPayload: 150000,
			Confidence:       0.7,
		},
	}

	variants, err := analyzer.FindCVEVariants(context.Background(), cell)

	assert.NoError(t, err)
	assert.NotEmpty(t, variants, "Should find sandbox escape variants")
}

func TestCVEAnalyzer_BuildSearchTerms(t *testing.T) {
	// Create test database (needed for analyzer)
	db := setupTestDatabase(t)
	defer db.Close()

	analyzer := NewCVEAnalyzer(db)

	tests := []struct {
		name              string
		vector            types.AttackVector
		shouldContainTerm string
	}{
		{
			name: "privilege_escalation",
			vector: types.AttackVector{
				Name:     "Kernel Exploit",
				Category: "privilege_escalation",
			},
			shouldContainTerm: "privilege",
		},
		{
			name: "privacy_bypass",
			vector: types.AttackVector{
				Name:     "TCC Bypass Attack",
				Category: "privacy_bypass",
			},
			shouldContainTerm: "privacy",
		},
		{
			name: "sandbox_escape",
			vector: types.AttackVector{
				Name:     "Container Breakout",
				Category: "sandbox_escape",
			},
			shouldContainTerm: "sandbox",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			terms := analyzer.buildSearchTerms(tt.vector)
			assert.NotEmpty(t, terms, "Should build search terms")

			// At least one term should contain category-specific keyword
			found := false
			for _, term := range terms {
				if term == tt.shouldContainTerm {
					found = true
					break
				}
			}
			assert.True(t, found, "Should include category-specific search term: %s", tt.shouldContainTerm)
		})
	}
}

func TestCVEAnalyzer_RelatedVectorsGeneration(t *testing.T) {
	// Create test database
	db := setupTestDatabase(t)
	defer db.Close()

	analyzer := NewCVEAnalyzer(db)

	vector := types.AttackVector{
		Name:             "Original Vector",
		Category:         "privilege_escalation",
		EstimatedPayload: 100000,
		Confidence:       0.8,
	}

	related := analyzer.generateCategoryRelatedVectors(vector)

	assert.NotEmpty(t, related, "Should generate related vectors")
	for _, v := range related {
		assert.NotEmpty(t, v.Name, "Related vector should have name")
		assert.Greater(t, v.Confidence, 0.0, "Related vector confidence should be > 0")
		// Related vectors should have lower confidence/payout than original
		assert.Less(t, v.Confidence, vector.Confidence*1.0, "Related vector confidence should be reasonable")
	}
}

func TestCVEAnalyzer_RealImplementation(t *testing.T) {
	// Create a test database
	dbPath := t.TempDir() + "/test_cve.db"
	db, err := NewDatabase("sqlite://" + dbPath)
	require.NoError(t, err, "Should create database without error")
	defer db.Close()

	// Insert test CVE data
	testCVE := &CVE{
		ID:              "CVE-2024-12345",
		Category:        "privilege_escalation",
		EstimatedPayout: 150000,
		Severity:        "high",
		CVSSScore:       8.5,
		Description:     "Privilege escalation in macOS kernel via IOKit vulnerability",
		SourceAPI:       "nvd",
		Published:       time.Now(),
		Modified:        time.Now(),
	}

	err = db.UpsertCVE(context.Background(), testCVE)
	require.NoError(t, err, "Should insert CVE into database")

	// Create analyzer with real database
	analyzer := NewCVEAnalyzer(db)
	require.NotNil(t, analyzer, "Analyzer should be created with database")

	// Find CVE variants for a matching attack vector
	cell := types.MatrixCell{
		AttackVector: types.AttackVector{
			Category: "privilege_escalation",
		},
	}

	variants, err := analyzer.FindCVEVariants(context.Background(), cell)
	require.NoError(t, err, "Should find variants without error")
	assert.NotEmpty(t, variants, "Should find CVE variants from database")

	// Verify we found the test CVE
	found := false
	for _, variant := range variants {
		if strings.Contains(variant.Name, "CVE-2024-12345") {
			found = true
			assert.Equal(t, float64(150000), variant.EstimatedPayload, "Should preserve estimated payout")
			assert.Equal(t, "privilege_escalation", variant.Category, "Should preserve category")
			break
		}
	}
	assert.True(t, found, "Should find the test CVE in variants")
}

func TestCVEAnalyzer_DatabaseBackedMultipleCVEs(t *testing.T) {
	// Create test database
	dbPath := t.TempDir() + "/test_multi_cve.db"
	db, err := NewDatabase("sqlite://" + dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Insert multiple CVEs with different categories
	cves := []*CVE{
		{
			ID:              "CVE-2024-11111",
			Category:        "privilege_escalation",
			EstimatedPayout: 200000,
			Severity:        "critical",
			CVSSScore:       9.5,
			Description:     "Critical kernel privilege escalation",
			SourceAPI:       "nvd",
			Published:       time.Now(),
			Modified:        time.Now(),
		},
		{
			ID:              "CVE-2024-22222",
			Category:        "sandbox_escape",
			EstimatedPayout: 150000,
			Severity:        "high",
			CVSSScore:       8.2,
			Description:     "App Sandbox escape vulnerability",
			SourceAPI:       "nvd",
			Published:       time.Now(),
			Modified:        time.Now(),
		},
		{
			ID:              "CVE-2024-33333",
			Category:        "privacy_bypass",
			EstimatedPayout: 100000,
			Severity:        "high",
			CVSSScore:       7.8,
			Description:     "TCC privacy control bypass",
			SourceAPI:       "nvd",
			Published:       time.Now(),
			Modified:        time.Now(),
		},
	}

	for _, cve := range cves {
		err := db.UpsertCVE(context.Background(), cve)
		require.NoError(t, err)
	}

	// Create analyzer
	analyzer := NewCVEAnalyzer(db)

	// Test finding privilege escalation variants
	cell := types.MatrixCell{
		AttackVector: types.AttackVector{
			Category: "privilege_escalation",
		},
	}

	variants, err := analyzer.FindCVEVariants(context.Background(), cell)
	require.NoError(t, err)

	// Should find privilege escalation CVEs
	foundPrivEsc := false
	for _, v := range variants {
		if strings.Contains(v.Name, "CVE-2024-11111") {
			foundPrivEsc = true
			assert.Equal(t, float64(200000), v.EstimatedPayload)
			break
		}
	}
	assert.True(t, foundPrivEsc, "Should find privilege escalation CVEs")
}
