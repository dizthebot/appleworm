package intelligence

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDatabase_GetStatsCountsAppleSpecificFromPlatforms(t *testing.T) {
	db, err := NewDatabase("sqlite://" + filepath.Join(t.TempDir(), "apple.db"))
	require.NoError(t, err)
	defer db.Close()
	ctx := context.Background()
	for _, c := range []*CVE{
		{ID: "CVE-2026-2000", Published: time.Now(), AffectedPlatforms: []string{"apple:macos"}},
		{ID: "CVE-2026-2001", Published: time.Now(), AffectedPlatforms: []string{"apple:cna"}},
		{ID: "CVE-2026-2002", Published: time.Now(), AffectedPlatforms: []string{"google:chrome"}},
		{ID: "CVE-2026-2003", Published: time.Now(), Description: "Apple macOS iOS"},
	} {
		require.NoError(t, db.UpsertCVE(ctx, c))
	}
	stats, err := db.GetStats(ctx)
	require.NoError(t, err)
	require.Equal(t, 4, stats.TotalCVEs)
	require.Equal(t, 2, stats.AppleSpecific, "only rows with a structured apple:* platform count")
}
