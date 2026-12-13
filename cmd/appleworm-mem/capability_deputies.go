package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy"
	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

const capabilityDeputiesKind = "capability-deputies"

func cmdCapabilityDeputies(args []string) {
	fs := flag.NewFlagSet("capability-deputies", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "emit full census as JSON")
	list := fs.Bool("list", false, "emit text list of deputies (default)")
	importStatic := fs.Bool("import-static", false, "import each deputy as a static lead")
	outPath := fs.String("out", huntstrategy.DefaultCapabilityDeputyArtifactPath(), "JSON artifact path")
	build := fs.String("build", "", "target build (defaults to sw_vers -buildVersion)")
	_ = fs.Parse(args)

	if !*asJSON && !*list && !*importStatic {
		*list = true
	}

	opts := huntstrategy.DefaultCapabilityDeputyOptions()
	if strings.TrimSpace(*build) != "" {
		opts.Build = *build
	}

	census, err := huntstrategy.EnumerateCapabilityDeputies(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability-deputies: %v\n", err)
		os.Exit(1)
	}
	census.Artifact = *outPath

	if strings.TrimSpace(*outPath) != "" {
		if err := huntstrategy.WriteCapabilityDeputyCensus(*outPath, census); err != nil {
			fmt.Fprintf(os.Stderr, "capability-deputies: write artifact: %v\n", err)
			os.Exit(1)
		}
	}

	var imported []string
	if *importStatic {
		for _, lead := range census.StaticLeads() {
			row, err := learning.ImportStaticLead(lead)
			if err != nil {
				fmt.Fprintf(os.Stderr, "capability-deputies: import %s: %v\n", lead.ID, err)
				os.Exit(1)
			}
			imported = append(imported, row.ID)
		}
		superseded, serr := learning.SupersedeStalePriorBuildLeads("capability-deputy.intersection", census.Build)
		if serr != nil {
			fmt.Fprintln(os.Stderr, "capability-deputies: supersede stale leads:", serr)
			os.Exit(1)
		}
		if superseded > 0 {
			fmt.Println("capability-deputies: superseded", superseded, "stale prior-build lead(s) for build="+census.Build)
		}
	}

	if *asJSON {
		emitJSON(census)
		return
	}

	fmt.Printf("capability-deputies: build=%s total=%d system-keychain=%d reachable=%d reachable-system-keychain=%d artifact=%s\n",
		census.Build, census.Total, census.SystemKeychainHolders, census.Reachable, census.ReachableSystemKeychain, *outPath)
	for _, d := range census.Deputies {
		flag := ""
		if d.SystemKeychain {
			flag = " [system-keychain]"
		}
		fmt.Printf("  %s | %s | reachable=%s | caps=%s%s\n",
			d.Label, d.ProgramBase, strings.Join(d.ReachableNames, ","),
			strings.Join(d.Capabilities, ","), flag)
	}
	if len(imported) > 0 {
		fmt.Printf("imported %d static lead(s): %s\n", len(imported), strings.Join(imported, ", "))
	}
}
