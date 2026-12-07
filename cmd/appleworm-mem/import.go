package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// cmdImport merges the portable hunt knowledge of ANOTHER machine's appleworm-mem store into
// this one — the way knowledge moves from a dev/manual-hunt host (e.g. rhyno) to the live
// APPLEWORM on the M2. Merges heuristics + crasher corpus + suppress list (dedup, idempotent);
// deliberately skips host-specific bandit state (outcomes/strategy) so it never skews the
// live arm statistics. Flow: rsync the other store's data/learning dir over, then
// `appleworm-mem import -from <that-dir>`.
func cmdImport(args []string) {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	from := fs.String("from", "", "another appleworm-mem data/learning dir to merge knowledge + corpus + suppress FROM")
	_ = fs.Parse(args)
	if strings.TrimSpace(*from) == "" {
		fmt.Fprintln(os.Stderr, "import: -from <dir> required")
		os.Exit(2)
	}
	if _, err := os.Stat(*from); err != nil {
		fmt.Fprintln(os.Stderr, "import:", err)
		os.Exit(1)
	}
	st, err := learning.ImportFrom(*from)
	if err != nil {
		fmt.Fprintln(os.Stderr, "import:", err)
		os.Exit(1)
	}
	fmt.Printf("imported from %s: %d new heuristics, %d new crashers, %d suppress lines (host-specific bandit state not merged)\n",
		*from, st.NewHeuristics, st.NewCrashers, st.SuppressAdded)
}
