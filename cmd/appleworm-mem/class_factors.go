package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// focusClassesForFactors returns the win-class focus list from the single source
// config/win_classes.json, falling back to the Go coverage taxonomy if the file is unavailable.
func focusClassesForFactors() []string {
	return focusClassesFromFile("config/win_classes.json")
}

func focusClassesFromFile(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return learning.CoverageClassNames()
	}
	var cfg struct {
		FocusClasses []string `json:"focus_classes"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || len(cfg.FocusClasses) == 0 {
		return learning.CoverageClassNames()
	}
	return cfg.FocusClasses
}

// classFactorsMap maps each class to its realized-payout hunt-allocation multiplier
// (learning.VerdictRealizedFactor, bounded ~[0.5, 1.6]; 1.0 when the class has no verdicts yet).
func classFactorsMap(classes []string) map[string]float64 {
	m := make(map[string]float64, len(classes))
	for _, c := range classes {
		m[c] = learning.VerdictRealizedFactor(c)
	}
	return m
}

// cmdClassFactors emits the per-class realized-payout factor the JS worker round-robin uses to
// weight class allocation toward the classes Apple actually pays for (runner/win-class-weight.mjs).
// `-json` prints an object the orchestrator parses; the default is a human-readable table.
func cmdClassFactors(args []string) {
	asJSON := false
	for _, a := range args {
		if a == "-json" || a == "--json" {
			asJSON = true
		}
	}
	classes := focusClassesForFactors()
	factors := classFactorsMap(classes)
	if asJSON {
		b, err := json.MarshalIndent(factors, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "class-factors:", err)
			os.Exit(1)
		}
		fmt.Println(string(b))
		return
	}
	sorted := append([]string(nil), classes...)
	sort.Strings(sorted)
	for _, c := range sorted {
		fmt.Printf("%-32s %.3f\n", c, factors[c])
	}
}
