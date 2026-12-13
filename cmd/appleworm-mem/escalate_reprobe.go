package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// cmdEscalateReprobe breaks the resource-park deadlock: a pre-target-blocked
// App-Sandbox-producer escalation is never leased, so it never records the
// lead-scoped resource delta that would unpark it. When the measured
// adhoc_app_sandbox_producer_launch capability is positive, re-admit a bounded
// batch of the oldest parks for ONE honest retest each (see
// learning.ReprobeAppSandboxResourceParks).
func cmdEscalateReprobe(args []string) {
	fs := flag.NewFlagSet("escalate-reprobe", flag.ExitOnError)
	maxN := fs.Int("max", 10, "maximum leads re-admitted per run")
	rotDays := fs.Float64("rot-days", 7, "only parks older than this many days (and not re-probed within it)")
	dryRun := fs.Bool("dry-run", false, "print the selection without mutating the escalation ledger")
	asJSON := fs.Bool("json", false, "emit JSON")
	printSubtypes := fs.Bool("print-subtypes", false, "print the reprobe-eligible subtype -> capability-metric map and exit (read-only)")
	_ = fs.Parse(args)
	if *printSubtypes {
		m := learning.ResourceReprobeSubtypes()
		if *asJSON {
			b, _ := json.MarshalIndent(map[string]any{"subtypes": m}, "", "  ")
			fmt.Println(string(b))
			return
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("%s\t%s\n", k, m[k])
		}
		return
	}
	res := learning.ReprobeAppSandboxResourceParks(*maxN, *rotDays, *dryRun)
	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		return
	}
	if res.Gated {
		fmt.Printf("escalate-reprobe: no-op, %s=%d (parks are correct while the producer does not launch)\n", res.Capability, res.CapabilityVal)
		return
	}
	verb := "re-admitted"
	if res.DryRun {
		verb = "would re-admit"
	}
	for _, r := range res.Reprobed {
		fmt.Printf("%s %s subtype=%s age_days=%d\n", verb, r.LeadKey, r.Subtype, r.AgeDays)
	}
	fmt.Printf("escalate-reprobe: %s=%d eligible=%d %s=%d excluded_build_pair=%d excluded_young=%d max=%d\n",
		res.Capability, res.CapabilityVal, res.Eligible, verb, len(res.Reprobed), res.BuildPair, res.Young, res.MaxN)
	if !res.DryRun && len(res.Reprobed) > 0 {
		fmt.Fprintf(os.Stderr, "audit: %s\n", learning.ResourceReprobeLedgerFile())
	}
}
