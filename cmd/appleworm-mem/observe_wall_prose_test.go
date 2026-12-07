package main

import (
	"strings"
	"testing"
)

func TestObserveHardWallProseWarning(t *testing.T) {
	note := "ARM 5: hard_wall:primitive=x; flag=not_applicable; failed=y; alternate=z; root_cause=w. Lead stays open."
	// Exact failure repro: prose wall vocabulary without the typed flag must warn AND name the
	// real wall route, so a producer that meant to wall is not silently dropped.
	w := observeHardWallProseWarning(note, false)
	if w == "" {
		t.Fatal("hard_wall prose without -wall-lead must warn")
	}
	for _, want := range []string{"escalate-close", "-wall-lead", "NOT walled"} {
		if !strings.Contains(w, want) {
			t.Fatalf("warning must name %q, got %q", want, w)
		}
	}
	// Opposite edge 1: the typed opt-in is the intended route, so it must NOT nag.
	if got := observeHardWallProseWarning(note, true); got != "" {
		t.Fatalf("typed -wall-lead must not warn, got %q", got)
	}
	// Opposite edge 2: an ordinary note must stay silent (no warning spam on every observe).
	if got := observeHardWallProseWarning("parsed clean, no wall here", false); got != "" {
		t.Fatalf("ordinary note must not warn, got %q", got)
	}
}
