package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVariantDiffArtifactHandedOffSuppressesSiblingsUntilArtifactExists(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	art := filepath.Join("work", "variant-diff", "leads", "25E253__25F71__arm64e__ecf7f5d4.json")
	other := filepath.Join("work", "variant-diff", "leads", "other.json")
	if err := os.MkdirAll(filepath.Dir(art), 0o755); err != nil {
		t.Fatal(err)
	}
	if variantDiffArtifactHandedOff(art) {
		t.Fatal("no intents file must not suppress")
	}
	intents := filepath.Join("work", "variant-diff", "over-cap-intents.jsonl")
	if err := os.WriteFile(intents, []byte("not-json\n{\"artifact\":\""+art+"\",\"lead\":\"a\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !variantDiffArtifactHandedOff(art) {
		t.Fatal("absent artifact queued for producer must suppress sibling rows")
	}
	if variantDiffArtifactHandedOff(other) {
		t.Fatal("a different artifact must still be served")
	}
	if err := os.WriteFile(art, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if variantDiffArtifactHandedOff(art) {
		t.Fatal("once the producer writes the artifact, rows must be served again")
	}
	if variantDiffArtifactHandedOff("") {
		t.Fatal("empty artifact must not suppress")
	}
}
