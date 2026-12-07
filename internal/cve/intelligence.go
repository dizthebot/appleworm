// appleworm-autonomous/internal/cve/intelligence.go
package cve

import (
	"sort"
	"strings"
)

// FilterExternalCVEs filters CVEs for external attack surfaces
func FilterExternalCVEs(cves []CVEEntry, filter ExternalSurfaceFilter) []CVEEntry {
	var filtered []CVEEntry

	for _, cve := range cves {
		if cve.PatchDate.Before(filter.SinceDate) {
			continue
		}

		// Check if CVE matches external surface keywords
		for _, keyword := range filter.Keywords {
			for _, cveKeyword := range cve.Keywords {
				if strings.Contains(strings.ToLower(cveKeyword), strings.ToLower(keyword)) {
					filtered = append(filtered, cve)
					goto nextCVE
				}
			}
		}
		nextCVE:
	}

	return filtered
}

// RankTargetsByPayout ranks vulnerability targets by estimated bounty payout
func RankTargetsByPayout(targets []VulnTarget, patterns []VulnPattern) []TargetRanking {
	var rankings []TargetRanking

	for _, target := range targets {
		score := calculatePayoutScore(target, patterns)
		tier := determinePayoutTier(score, target)

		rankings = append(rankings, TargetRanking{
			Target:     target,
			Score:      score,
			PayoutTier: tier,
			TimeEst:    estimateTimeToExploit(target),
		})
	}

	// Sort by score (highest first)
	sort.Slice(rankings, func(i, j int) bool {
		return rankings[i].Score > rankings[j].Score
	})

	return rankings
}

func calculatePayoutScore(target VulnTarget, patterns []VulnPattern) float64 {
	score := 0.0

	// External reachability bonus
	if target.Reachable {
		score += 50.0
	}

	// Protocol complexity bonus
	switch strings.ToLower(target.Protocol) {
	case "usb", "thunderbolt", "wireless":
		score += 30.0
	case "bluetooth", "airplay", "airdrop":
		score += 40.0
	}

	// Pattern confidence
	for _, pattern := range patterns {
		if strings.Contains(target.Binary, pattern.Component) {
			score += pattern.Confidence * 20.0
		}
	}

	return score
}

func determinePayoutTier(score float64, target VulnTarget) string {
	if score >= 80.0 && target.Reachable {
		return "$100K+"
	} else if score >= 60.0 && target.Reachable {
		return "$50-100K"
	} else if score >= 40.0 {
		return "$25-50K"
	}
	return "$5-25K"
}

func estimateTimeToExploit(target VulnTarget) string {
	if target.Reachable && strings.Contains(target.Protocol, "USB") {
		return "1-2 weeks"
	}
	return "2-3 weeks"
}