// appleworm-autonomous/internal/cve/types.go
package cve

import "time"

type CVEEntry struct {
	ID          string    `json:"id"`
	Description string    `json:"description"`
	Keywords    []string  `json:"keywords"`
	Severity    string    `json:"severity"`
	PatchDate   time.Time `json:"patch_date"`
	Component   string    `json:"component"`
	ExternalSurface bool  `json:"external_surface"`
}

type ExternalSurfaceFilter struct {
	Keywords  []string  `json:"keywords"`
	SinceDate time.Time `json:"since_date"`
	MinSeverity string  `json:"min_severity"`
}

type VulnPattern struct {
	ID          string            `json:"id"`
	CVESource   string           `json:"cve_source"`
	Pattern     string           `json:"pattern"`
	Confidence  float64          `json:"confidence"`
	Component   string           `json:"component"`
	BinaryPath  string           `json:"binary_path"`
	FunctionSig string           `json:"function_sig"`
	Metadata    map[string]string `json:"metadata"`
}

type TargetRanking struct {
	Target      VulnTarget `json:"target"`
	Score       float64    `json:"score"`
	Reasoning   []string   `json:"reasoning"`
	PayoutTier  string     `json:"payout_tier"`
	TimeEst     string     `json:"time_estimate"`
}

type VulnTarget struct {
	Binary      string `json:"binary"`
	Function    string `json:"function"`
	Protocol    string `json:"protocol"`
	Interface   string `json:"interface"`
	Reachable   bool   `json:"externally_reachable"`
}