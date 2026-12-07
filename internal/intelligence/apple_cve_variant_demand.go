package intelligence

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// AppleCVEVariantDemand is the TYPED record of the exact old->new build pair a
// blocked apple-CVE row needs staged before its variant diff can run.
//
// Why this is a first-class relation instead of prose: a row that cannot be
// diffed today parks with status=deferred/blocked, and until now the identity
// of the pair it is waiting on existed ONLY inside the free-text status_reason
// ("required pair 15.6.1/24G90 -> 15.7/24G222"). Nothing machine-readable
// carried that demand, so scripts/variant-stage.sh kept staging a hand-curated
// manifest window while hunt cycles filed one markdown request per row asking a
// human to widen it. CLAUDE.md "Structured signals, not substring matching
// (HARD RULE)" forbids re-deriving the pair by scanning that prose, so the
// producer states it once, durably, here.
//
// The relation is keyed by lead_key so a re-mark of the same row corrects its
// demand instead of accumulating duplicates.
type AppleCVEVariantDemand struct {
	LeadKey    string `json:"lead_key"`
	OldVersion string `json:"old_version"`
	OldBuild   string `json:"old_build"`
	NewVersion string `json:"new_version"`
	NewBuild   string `json:"new_build"`
	UpdatedAt  string `json:"updated_at"`
}

// appleCVEBuildTokenPattern matches an Apple build token (24G90, 25F84,
// 26A5421a, 23H124). Derived from the token shape, not from any build list, so
// a future train needs no code change.
var appleCVEBuildTokenPattern = regexp.MustCompile(`^[0-9]{2}[A-Z][0-9]+[a-z]?$`)

// appleCVEVersionTokenPattern matches a marketing version (26, 26.6, 15.6.1).
var appleCVEVersionTokenPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)

// ParseAppleCVEVariantPairSide parses one side of a required variant pair given
// as "<version>/<build>", e.g. "15.6.1/24G90". Both halves are validated by
// token SHAPE; an unparseable side is an error so a malformed demand can never
// enter the ledger and silently mis-rank the stager.
func ParseAppleCVEVariantPairSide(side string) (string, string, error) {
	raw := strings.TrimSpace(side)
	if raw == "" {
		return "", "", fmt.Errorf("empty variant pair side: want <version>/<build> such as 15.6.1/24G90")
	}
	parts := strings.Split(raw, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("variant pair side %q must be exactly <version>/<build> such as 15.6.1/24G90", raw)
	}
	version := strings.TrimSpace(parts[0])
	build := strings.TrimSpace(parts[1])
	if !appleCVEVersionTokenPattern.MatchString(version) {
		return "", "", fmt.Errorf("variant pair side %q has an unparseable version %q", raw, version)
	}
	if !appleCVEBuildTokenPattern.MatchString(build) {
		return "", "", fmt.Errorf("variant pair side %q has an unparseable build %q", raw, build)
	}
	return version, build, nil
}

func (s *AppleCVEStore) ensureVariantDemandTable() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS apple_cve_variant_demand (
	lead_key TEXT PRIMARY KEY,
	old_version TEXT NOT NULL DEFAULT '',
	old_build TEXT NOT NULL DEFAULT '',
	new_version TEXT NOT NULL DEFAULT '',
	new_build TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL DEFAULT ''
);
`)
	return err
}

// RecordAppleCVEVariantDemand stores (or corrects) the typed pair a row waits
// on. Both sides are mandatory: a half-stated pair cannot be staged and would
// rank a build the loop has no complete use for.
func (s *AppleCVEStore) RecordAppleCVEVariantDemand(ctx context.Context, leadKey, oldSide, newSide string) (AppleCVEVariantDemand, error) {
	lead := strings.TrimSpace(leadKey)
	if lead == "" {
		return AppleCVEVariantDemand{}, fmt.Errorf("variant demand requires a lead key")
	}
	oldVersion, oldBuild, err := ParseAppleCVEVariantPairSide(oldSide)
	if err != nil {
		return AppleCVEVariantDemand{}, fmt.Errorf("old side: %w", err)
	}
	newVersion, newBuild, err := ParseAppleCVEVariantPairSide(newSide)
	if err != nil {
		return AppleCVEVariantDemand{}, fmt.Errorf("new side: %w", err)
	}
	if oldBuild == newBuild {
		return AppleCVEVariantDemand{}, fmt.Errorf("variant demand old and new build are both %q: a pair needs two distinct builds", oldBuild)
	}
	if err := s.ensureVariantDemandTable(); err != nil {
		return AppleCVEVariantDemand{}, err
	}
	demand := AppleCVEVariantDemand{
		LeadKey:    lead,
		OldVersion: oldVersion,
		OldBuild:   oldBuild,
		NewVersion: newVersion,
		NewBuild:   newBuild,
		UpdatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO apple_cve_variant_demand (lead_key, old_version, old_build, new_version, new_build, updated_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(lead_key) DO UPDATE SET
	old_version=excluded.old_version,
	old_build=excluded.old_build,
	new_version=excluded.new_version,
	new_build=excluded.new_build,
	updated_at=excluded.updated_at`,
		demand.LeadKey, demand.OldVersion, demand.OldBuild, demand.NewVersion, demand.NewBuild, demand.UpdatedAt)
	if err != nil {
		return AppleCVEVariantDemand{}, err
	}
	return demand, nil
}

// AppleCVEVariantDemands returns every typed demand row, newest first.
func (s *AppleCVEStore) AppleCVEVariantDemands(ctx context.Context) ([]AppleCVEVariantDemand, error) {
	if err := s.ensureVariantDemandTable(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT lead_key, old_version, old_build, new_version, new_build, updated_at FROM apple_cve_variant_demand ORDER BY updated_at DESC, lead_key ASC`)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []AppleCVEVariantDemand
	for rows.Next() {
		var d AppleCVEVariantDemand
		if err := rows.Scan(&d.LeadKey, &d.OldVersion, &d.OldBuild, &d.NewVersion, &d.NewBuild, &d.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
