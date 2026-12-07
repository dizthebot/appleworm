package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// cmdNeedsAudit gives a finding-audit cycle the ONE terminal action a blank-Path
// needs_audit row can accept. runner/notify.mjs blanks `path` by design for a
// package directory that was never materialized, so "write PACKAGE_STATUS.json
// for the reviewed path" — the only clearing action the finding-audit yield row
// used to name — is unreachable for those rows. Without a typed disposition
// writer they are permanent audit debt that re-ranks the finding-audit row at
// priority 180-235 every cycle and no hunt cycle can ever clear.
func cmdNeedsAudit(args []string) {
	if len(args) == 0 {
		needsAuditUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "list":
		cmdNeedsAuditList(args[1:])
	case "disposition":
		cmdNeedsAuditDisposition(args[1:])
	default:
		needsAuditUsage()
		os.Exit(2)
	}
}

func needsAuditUsage() {
	fmt.Fprintf(os.Stderr, "usage:\n  appleworm-mem needs-audit list [-unresolved] [-n N]\n  appleworm-mem needs-audit disposition -unix N -surface S -strategy T -disposition <%s>\n",
		strings.Join(learning.NeedsAuditTerminalDispositions(), "|"))
}

func cmdNeedsAuditList(args []string) {
	fs := flag.NewFlagSet("needs-audit list", flag.ExitOnError)
	limit := fs.Int("n", 0, "limit to the newest N rows (0 = all)")
	unresolvedOnly := fs.Bool("unresolved", false, "only rows the resolver still counts as audit debt")
	_ = fs.Parse(args)

	findings := learning.ConfirmedFindings()
	stats := learning.NeedsAuditStatsForFindings(findings)
	unresolved := map[string]bool{}
	for _, tuple := range stats.LatestUnresolvedFindingTuples {
		unresolved[tuple] = true
	}
	rows := learning.ListNeedsAuditFindings(*limit)
	printed := 0
	for _, row := range rows {
		key := fmt.Sprintf("%d\x00%s\x00%s", row.Unix, strings.TrimSpace(row.Surface), strings.TrimSpace(row.Strategy))
		if *unresolvedOnly && !unresolved[key] {
			continue
		}
		fmt.Printf("unix=%d surface=%q strategy=%q disposition=%s path=%s\n",
			row.Unix, row.Surface, row.Strategy, emptyOr(row.Disposition, "(none)"), emptyOr(row.Path, "(blank)"))
		printed++
	}
	fmt.Printf("total=%d unresolved=%d resolved=%d printed=%d status=%s\n",
		stats.Total, stats.UnresolvedRows, stats.ResolvedRows, printed, stats.StatusSummary(8))
}

func cmdNeedsAuditDisposition(args []string) {
	fs := flag.NewFlagSet("needs-audit disposition", flag.ExitOnError)
	unix := fs.Int64("unix", 0, "needs_audit row unix key")
	surface := fs.String("surface", "", "needs_audit row surface key")
	strategy := fs.String("strategy", "", "needs_audit row strategy key")
	disposition := fs.String("disposition", "", "terminal verdict: "+strings.Join(learning.NeedsAuditTerminalDispositions(), "|"))
	_ = fs.Parse(args)

	if *unix == 0 || strings.TrimSpace(*surface) == "" || strings.TrimSpace(*strategy) == "" {
		fmt.Fprintln(os.Stderr, "needs-audit disposition: -unix, -surface and -strategy are all required")
		os.Exit(2)
	}
	updated, err := learning.SetNeedsAuditDisposition(*unix, *surface, *strategy, *disposition)
	if err != nil {
		fmt.Fprintf(os.Stderr, "needs-audit disposition: %v\n", err)
		os.Exit(1)
	}
	stats := learning.NeedsAuditStatsForFindings(learning.ConfirmedFindings())
	fmt.Printf("dispositioned rows=%d unix=%d disposition=%s; needs_audit unresolved=%d resolved=%d\n",
		updated, *unix, strings.ToLower(strings.TrimSpace(*disposition)), stats.UnresolvedRows, stats.ResolvedRows)
}

func emptyOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
