package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// `pivot record|list` and `chain pivots`: the pivot catalog's verification ledger and the ranked
// verification work. The catalog (learning/pivot.go) is UNVERIFIED by construction; only a build-matched
// `pivot record` promotes an entry.

func chainContextNow() (string, learning.ChainContext) {
	build := learning.CurrentHostBuild()
	return build, learning.NewChainContext(build)
}

func cmdPivot(args []string) {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "record":
		fs := flag.NewFlagSet("pivot record", flag.ExitOnError)
		id := fs.String("id", "", "catalog pivot id (see `pivot list`)")
		build := fs.String("build", "", "REQUIRED: the exact build the verification ran on; a pivot counts as proven only on a matching build")
		verdict := fs.String("verdict", "", "proven|refuted|blocked")
		artifact := fs.String("artifact", "", "reference to the log/IPS/capture the verdict rests on")
		_ = fs.Parse(args)
		if err := learning.RecordPivotVerification(learning.PivotVerification{ID: *id, Build: *build, Verdict: *verdict, Artifact: *artifact}); err != nil {
			fmt.Fprintln(os.Stderr, "pivot record:", err)
			os.Exit(2)
		}
		fmt.Printf("pivot record: %s %s on build %s\n", *id, strings.ToLower(strings.TrimSpace(*verdict)), strings.TrimSpace(*build))
	case "list":
		fs := flag.NewFlagSet("pivot list", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "emit the catalog with per-build status as JSON")
		_ = fs.Parse(args)
		build, ctx := chainContextNow()
		type row struct {
			learning.Pivot
			StatusOnBuild learning.PivotStatus `json:"status_on_build"`
		}
		var rows []row
		for _, p := range learning.PivotCatalog() {
			st := learning.PivotUnverified
			if s, ok := ctx.Pivots[p.ID]; ok {
				st = s
			}
			rows = append(rows, row{Pivot: p, StatusOnBuild: st})
		}
		if *jsonOut {
			emitJSON(map[string]any{"target_build": build, "pivots": rows, "verifications": learning.ReadPivotVerifications()})
			return
		}
		fmt.Printf("pivot catalog on build %q (every entry is UNVERIFIED until a build-matched record says otherwise): %d\n", build, len(rows))
		for _, r := range rows {
			fmt.Printf("  %-46s %-11s %-10s %s\n", r.ID, r.Kind, r.StatusOnBuild, r.Mechanism)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: pivot record -id ID -build BUILD -verdict proven|refuted|blocked -artifact REF | pivot list [-json]")
		os.Exit(2)
	}
}

func cmdChainPivots(args []string) {
	fs := flag.NewFlagSet("chain pivots", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit the ranked pivot points and verification work items as JSON")
	top := fs.Int("n", 10, "points to print")
	_ = fs.Parse(args)
	build, ctx := chainContextNow()
	rep := learning.LiveChainPivotPoints(learning.DefaultChainExcluder(build), ctx)
	if *jsonOut {
		emitJSON(rep)
		return
	}
	fmt.Printf("chain pivot points on build %q: baseline EV %.3f over %d candidates\n", build, rep.BaselineEV, rep.Candidates)
	for i, p := range rep.Points {
		if i >= *top {
			break
		}
		fmt.Printf("%2d. +%.3f EV  %-5s %s (%d chains)\n    %s\n", i+1, p.Gain, p.Kind, p.ID, p.Chains, p.Action)
	}
	fmt.Printf("verification work items (unverified pivots, by marginal EV): %d\n", len(rep.WorkItems))
	for i, w := range rep.WorkItems {
		if i >= *top {
			break
		}
		fmt.Printf("  - %s +%.3f EV (%d chains)\n    check:  %s\n    record: %s\n", w.ID, w.Gain, w.Chains, w.Verify, w.Record)
	}
}
