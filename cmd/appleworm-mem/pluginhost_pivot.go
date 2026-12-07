package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy"
	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// cmdPluginHostPivot is the re-runnable form of the "TCC-entitled plug-in
// host" Target-Flag conversion route recorded in apple-target-flags SKILL.md
// §7 and known-walls SKILL.md -- it replaces a one-off manual enumeration
// that had no backing tool, so "re-run on a build bump" had nothing to
// invoke.
func cmdPluginHostPivot(args []string) {
	fs := flag.NewFlagSet("pluginhost-pivot", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "emit full census as JSON")
	list := fs.Bool("list", false, "emit text summary (default)")
	importStatic := fs.Bool("import-static", false, "import each pivot candidate as a static lead")
	build := fs.String("build", "", "target build (defaults to sw_vers -buildVersion)")
	_ = fs.Parse(args)

	if !*asJSON && !*list && !*importStatic {
		*list = true
	}

	opts := huntstrategy.DefaultPluginHostPivotOptions()
	if strings.TrimSpace(*build) != "" {
		opts.Build = *build
	}

	census, err := huntstrategy.EnumeratePluginHostPivotCandidates(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pluginhost-pivot: %v\n", err)
		os.Exit(1)
	}

	var imported []string
	if *importStatic {
		for _, lead := range census.StaticLeads() {
			row, err := learning.ImportStaticLead(lead)
			if err != nil {
				fmt.Fprintf(os.Stderr, "pluginhost-pivot: import %s: %v\n", lead.ID, err)
				os.Exit(1)
			}
			imported = append(imported, row.ID)
		}
	}

	if *asJSON {
		emitJSON(census)
		return
	}

	fmt.Printf("pluginhost-pivot: build=%s roots=%s scanned=%d disable-library-validation=%d pivot-candidates=%d\n",
		census.Build, strings.Join(census.Roots, ","), census.TotalScanned, census.DisableLibValidation, len(census.PivotCandidates))
	for _, c := range census.PivotCandidates {
		fmt.Printf("  %s | entitlements=%s\n", c.Path, strings.Join(c.Entitlements, ","))
	}
	if len(census.PivotCandidates) == 0 {
		fmt.Println("  no pivot candidate: disable-library-validation never coincides with a tcc.allow* entitlement on this build")
	}
	if len(imported) > 0 {
		fmt.Printf("imported %d static lead(s): %s\n", len(imported), strings.Join(imported, ", "))
	}
}
