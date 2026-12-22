package main

import (
	"os"
	"path/filepath"
	"testing"
)

func capPair(o, n string) appleCVEVariantDemandPair {
	return appleCVEVariantDemandPair{appleCVEVariantPair: appleCVEVariantPair{OldBuild: o, NewBuild: n}}
}

func TestAppleCVEVariantDemandCapKeptBuilds(t *testing.T) {
	derived := []appleCVEVariantDemandPair{
		capPair("E", "F"), // value 10 (lowest) — deliberately first to prove ranking, not input order
		capPair("A", "B"), // value 100 (highest)
		capPair("C", "D"), // value 90
	}
	priority := map[string]float64{"A": 100, "B": 100, "C": 90, "D": 90, "E": 10, "F": 10}

	// capN=4: the two highest-value pairs (A,B,C,D) fit exactly; E,F shed.
	kept := appleCVEVariantDemandCapKeptBuilds(derived, priority, 4)
	for _, b := range []string{"A", "B", "C", "D"} {
		if !kept[b] {
			t.Errorf("capN=4: want %s kept, got %v", b, kept)
		}
	}
	for _, b := range []string{"E", "F"} {
		if kept[b] {
			t.Errorf("capN=4: want %s shed, got %v", b, kept)
		}
	}

	// capN=2: only the single highest-value pair (A,B).
	kept = appleCVEVariantDemandCapKeptBuilds(derived, priority, 2)
	if len(kept) != 2 || !kept["A"] || !kept["B"] {
		t.Errorf("capN=2: want {A,B}, got %v", kept)
	}

	// capN=3: A,B fit (2); C,D would make 4 > 3 so skip; E,F same. Only A,B.
	kept = appleCVEVariantDemandCapKeptBuilds(derived, priority, 3)
	if len(kept) != 2 || !kept["A"] || !kept["B"] {
		t.Errorf("capN=3: want {A,B} (whole-pair budget), got %v", kept)
	}

	// capN=1 degenerates to the one highest-value pair, never zero diffs.
	kept = appleCVEVariantDemandCapKeptBuilds(derived, priority, 1)
	if len(kept) != 2 || !kept["A"] || !kept["B"] {
		t.Errorf("capN=1: want the top pair {A,B}, got %v", kept)
	}

	// Shared endpoint: pairs (A,B) and (B,C) share B.
	shared := []appleCVEVariantDemandPair{capPair("A", "B"), capPair("B", "C")}
	sp := map[string]float64{"A": 100, "B": 100, "C": 50}
	// capN=2: admit (A,B)=2; (B,C) needs C → 3 > 2, skip.
	kept = appleCVEVariantDemandCapKeptBuilds(shared, sp, 2)
	if len(kept) != 2 || !kept["A"] || !kept["B"] {
		t.Errorf("shared capN=2: want {A,B}, got %v", kept)
	}
	// capN=3: (A,B)=2, then (B,C) needs only C → 3 <= 3, admit. All three.
	kept = appleCVEVariantDemandCapKeptBuilds(shared, sp, 3)
	if len(kept) != 3 {
		t.Errorf("shared capN=3: want {A,B,C}, got %v", kept)
	}
}

func TestAppleCVEVariantDemandOpenCapN(t *testing.T) {
	cases := map[string]int{"": 0, "0": 0, "-5": 0, "notanumber": 0, "6": 6, " 12 ": 12}
	for raw, want := range cases {
		t.Setenv("APPLEWORM_VARIANT_DEMAND_OPEN_CAP_N", raw)
		if raw == "" {
			// t.Setenv cannot unset; exercise empty via explicit set to "".
		}
		if got := appleCVEVariantDemandOpenCapN(); got != want {
			t.Errorf("env %q: want %d, got %d", raw, want, got)
		}
	}
}

func TestAppleCVEVariantDemandOpenCapNFile(t *testing.T) {
	orig, _ := os.Getwd()
	defer os.Chdir(orig)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "variant_open_cap_n"), []byte("35\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	os.Unsetenv("APPLEWORM_VARIANT_DEMAND_OPEN_CAP_N")
	if got := appleCVEVariantDemandOpenCapN(); got != 35 {
		t.Errorf("config-file fallback: want 35, got %d", got)
	}
	// env takes precedence over the file.
	t.Setenv("APPLEWORM_VARIANT_DEMAND_OPEN_CAP_N", "7")
	if got := appleCVEVariantDemandOpenCapN(); got != 7 {
		t.Errorf("env should override file: want 7, got %d", got)
	}
}
