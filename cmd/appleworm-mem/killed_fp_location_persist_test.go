package main

import (
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// A codegen-phantom killed-fp written through the observe CLI must persist the
// -location anchor into the ledger row. Without it the row is unanchored in
// data/learning/false_positives.jsonl, suppresses nothing, and re-fires every
// build (the fp-suppression-health WARN: anchored=1%). The observe guard
// required -location; this proves the writer stops dropping it.
func TestObserveKilledFPPersistsLocationAnchor(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())

	const loc = "WebKit:IPC::Decoder::decode"
	cmdObserve([]string{
		"-surface", "WebKit",
		"-strategy", "variant-diff",
		"-lead", "ipsw-cross-version-diff:test-anchor",
		"-outcome", "killed-fp",
		"-artifact", "removed_function thunk inlined, no primitive",
		"-disproof", "inlined into caller, not deleted",
		"-disproof-class", "compiler-codegen-phantom",
		"-location", loc,
		"-class", "parser-memory-safety",
		"-method", "disasm-diff",
		"-build", "26A434",
	})

	rows := learning.FalsePositives()
	if len(rows) != 1 {
		t.Fatalf("want 1 killed-fp row, got %d", len(rows))
	}
	got := rows[0]
	if got.Location != loc {
		t.Fatalf("location anchor dropped on write: got %q want %q (fp-suppression-health counts this unanchored)", got.Location, loc)
	}
	if got.Class != "parser-memory-safety" || got.Method != "disasm-diff" {
		t.Fatalf("class/method dropped on write: class=%q method=%q", got.Class, got.Method)
	}
	if got.DisproofClass != "compiler-codegen-phantom" {
		t.Fatalf("disproof_class=%q", got.DisproofClass)
	}
}
