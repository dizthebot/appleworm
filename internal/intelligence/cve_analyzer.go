package intelligence

import (
	"context"
	"fmt"
	"strings"

	"github.com/hazcod/appleworm/internal/types"
)

// CVEAnalyzer performs CVE research and variant analysis using real database-backed intelligence
type CVEAnalyzer struct {
	db Database
}

// NewCVEAnalyzer creates a new CVE analyzer instance with database backend
func NewCVEAnalyzer(db Database) *CVEAnalyzer {
	return &CVEAnalyzer{
		db: db,
	}
}

// FindCVEVariants analyzes an attack vector and finds related CVE variants from the database
// This implements the "CVE Variant Analysis" hunting strategy from CLAUDE.md
// that looks for the SAME bug class in sibling code paths using real CVE intelligence
func (c *CVEAnalyzer) FindCVEVariants(ctx context.Context, cell types.MatrixCell) ([]types.AttackVector, error) {
	// Build search criteria from the attack vector
	criteria := TargetCriteria{
		Categories:    []string{cell.AttackVector.Category},
		MinPayout:     25000, // Minimum viable bounty threshold
		MaxAge:        365,   // Last year of CVEs
		AppleSpecific: true,  // Focus on Apple-relevant vulnerabilities
	}

	// Search database for matching CVEs
	targets, err := c.db.SearchCVEs(ctx, criteria)
	if err != nil {
		return nil, fmt.Errorf("failed to search CVE database: %w", err)
	}

	// Convert CVE targets to attack vectors for hunting
	var variants []types.AttackVector
	for _, target := range targets {
		variant := types.AttackVector{
			Name:             fmt.Sprintf("%s Variant Hunt", target.ID),
			Category:         target.Category,
			EstimatedPayload: target.EstimatedPayout,
			Confidence:       calculateVariantConfidence(target),
			Description:      fmt.Sprintf("Hunt for variants of %s: %s", target.ID, target.Description),
		}
		variants = append(variants, variant)
	}

	// If no database results, generate category-based variants as fallback
	if len(variants) == 0 {
		variants = c.generateCategoryRelatedVectors(cell.AttackVector)
	}

	return variants, nil
}

// calculateVariantConfidence calculates variant confidence from CVE characteristics
func calculateVariantConfidence(target CVETarget) float64 {
	// Base confidence on CVSS score (higher CVSS = higher confidence in finding variants)
	baseConfidence := target.CVSSScore / 10.0

	// Boost confidence for high-payout vulnerabilities
	if target.EstimatedPayout >= 100000 {
		baseConfidence = baseConfidence * 1.2
	}

	// Cap at 1.0
	if baseConfidence > 1.0 {
		baseConfidence = 1.0
	}

	// Minimum confidence of 0.5 for database-backed findings
	if baseConfidence < 0.5 {
		baseConfidence = 0.5
	}

	return baseConfidence
}

// buildSearchTerms generates search keywords from an attack vector
// Used to query CVE databases for related vulnerabilities
func (c *CVEAnalyzer) buildSearchTerms(vector types.AttackVector) []string {
	terms := []string{}

	// Map categories to CVE search terms based on vulnerability classes
	categoryTerms := map[string][]string{
		"privilege_escalation": {"privilege", "escalation", "root", "kernel", "suid"},
		"privacy_bypass":       {"TCC", "privacy", "sandbox", "permission", "camera", "microphone"},
		"sandbox_escape":       {"sandbox", "escape", "container", "jail", "breakout"},
		"memory_corruption":    {"buffer", "overflow", "heap", "stack", "use-after-free", "corruption"},
		"ipc_bypass":           {"XPC", "MIG", "IPC", "mach", "ipc_port"},
		"race_condition":       {"race", "TOCTOU", "race_condition", "concurrent"},
	}

	// Add category-specific terms
	if catTerms, exists := categoryTerms[vector.Category]; exists {
		terms = append(terms, catTerms...)
	}

	// Extract meaningful words from attack vector name
	nameWords := strings.Fields(strings.ToLower(vector.Name))
	for _, word := range nameWords {
		// Skip short words and common terms
		if len(word) > 3 && !isCommonWord(word) {
			terms = append(terms, word)
		}
	}

	// Add Apple-specific search terms for high-value vulnerabilities
	if vector.EstimatedPayload >= 100000 {
		terms = append(terms, "Apple", "macOS", "iOS", "kernel", "security")
	}

	return deduplicateTerms(terms)
}

// generateCategoryRelatedVectors creates related attack vectors based on category patterns
// This implements finding the "same bug class in sibling code paths"
func (c *CVEAnalyzer) generateCategoryRelatedVectors(vector types.AttackVector) []types.AttackVector {
	related := []types.AttackVector{}

	// Generate related vectors based on category-specific patterns
	categoryRelatedPatterns := map[string][]string{
		"privilege_escalation": {
			"Privilege Escalation via Setuid Binary",
			"Privilege Escalation via IOKit",
			"Privilege Escalation via System Service",
		},
		"privacy_bypass": {
			"TCC Bypass via Entitlement Confusion",
			"Privacy Control Bypass via XPC",
			"Privacy Control Bypass via Symbolic Links",
		},
		"sandbox_escape": {
			"Sandbox Escape via IPC Flaw",
			"Sandbox Escape via File System Race",
			"Sandbox Escape via Memory Corruption",
		},
		"memory_corruption": {
			"Buffer Overflow in Network Stack",
			"Heap Corruption in Audio Framework",
			"Use-After-Free in Media Processing",
		},
		"ipc_bypass": {
			"XPC Authentication Bypass",
			"MIG Interface Exploitation",
			"Mach Port Privilege Escalation",
		},
		"race_condition": {
			"TOCTOU in File Operations",
			"Race Condition in Package Installation",
			"Concurrent Access Race in Daemon",
		},
	}

	patterns := categoryRelatedPatterns[vector.Category]
	if patterns == nil {
		return related
	}

	// Create 2-3 related vectors from patterns
	for i := 0; i < len(patterns) && i < 3; i++ {
		relatedVector := types.AttackVector{
			Name:             patterns[i],
			Category:         vector.Category,
			EstimatedPayload: vector.EstimatedPayload * (0.7 + float64(i)*0.05), // Slightly lower payouts
			Confidence:       vector.Confidence * 0.65,
			Description:      fmt.Sprintf("Related to %s - same vulnerability class", vector.Name),
		}
		related = append(related, relatedVector)
	}

	return related
}

// Helper functions

func isCommonWord(word string) bool {
	commonWords := map[string]bool{
		"the": true, "and": true, "or": true, "a": true, "an": true,
		"in": true, "on": true, "at": true, "to": true, "via": true,
		"by": true, "for": true, "is": true, "as": true, "of": true,
		"with": true, "from": true, "be": true, "are": true, "was": true,
		"were": true, "has": true, "have": true, "do": true, "does": true,
	}
	return commonWords[word]
}

func deduplicateTerms(terms []string) []string {
	seen := make(map[string]bool)
	result := []string{}
	for _, term := range terms {
		if !seen[term] {
			seen[term] = true
			result = append(result, term)
		}
	}
	return result
}
