package main

import "testing"

func TestFocusClassesFromFileReadsConfig(t *testing.T) {
	classes := focusClassesFromFile("../../config/win_classes.json")
	if len(classes) == 0 {
		t.Fatal("no focus classes read from config/win_classes.json")
	}
	want := map[string]bool{
		"sandbox-escape": false, "browser-sandbox-escape": false,
		"wireless-proximity-0click": false, "tcc/sandbox-data": false,
	}
	for _, c := range classes {
		if _, ok := want[c]; ok {
			want[c] = true
		}
	}
	for c, seen := range want {
		if !seen {
			t.Errorf("focus class %q missing from config", c)
		}
	}
}

func TestFocusClassesFromFileFallsBackOnMissing(t *testing.T) {
	if classes := focusClassesFromFile("does/not/exist.json"); len(classes) == 0 {
		t.Fatal("fallback to Go coverage classes returned empty")
	}
}

func TestClassFactorsMapCoversEveryClass(t *testing.T) {
	classes := []string{"tcc/sandbox-data", "sandbox-escape", "integer-overflow"}
	m := classFactorsMap(classes)
	if len(m) != len(classes) {
		t.Fatalf("got %d factors, want %d", len(m), len(classes))
	}
	for _, c := range classes {
		if f, ok := m[c]; !ok {
			t.Errorf("no factor emitted for %q", c)
		} else if f <= 0 {
			t.Errorf("factor for %q = %v, want > 0", c, f)
		}
	}
}
