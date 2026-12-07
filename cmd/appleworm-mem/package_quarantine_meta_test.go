package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackageQuarantineMetaBackfillWritesConservativeLegacyMetadata(t *testing.T) {
	root := filepath.Join(t.TempDir(), "submissions", "quarantine")
	legacy := filepath.Join(root, "1784000001-legacy")
	if err := os.MkdirAll(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(legacy, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "QUARANTINE_REASON.txt"), []byte("old prose reason\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dry, err := packageQuarantineMetaBackfill(root, false, "other")
	if err != nil {
		t.Fatal(err)
	}
	if dry.Scanned != 1 || dry.MissingMeta != 1 || dry.WouldWrite != 1 || dry.Written != 0 {
		t.Fatalf("dry-run result = %+v", dry)
	}
	if _, err := os.Stat(filepath.Join(legacy, packageQuarantineMetaFilename)); !os.IsNotExist(err) {
		t.Fatalf("dry-run wrote metadata unexpectedly: %v", err)
	}

	written, err := packageQuarantineMetaBackfill(root, true, "other")
	if err != nil {
		t.Fatal(err)
	}
	if written.Written != 1 {
		t.Fatalf("written result = %+v", written)
	}
	body, err := os.ReadFile(filepath.Join(legacy, packageQuarantineMetaFilename))
	if err != nil {
		t.Fatal(err)
	}
	var meta packageQuarantineMeta
	if err := json.Unmarshal(body, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Cause != "other" || meta.TriggerRule != "legacy-backfill" || meta.Package != "submissions/1784000001-legacy" {
		t.Fatalf("metadata shape = %+v", meta)
	}
	if len(meta.Evidence) != 1 || meta.Evidence[0] != "submissions/quarantine/1784000001-legacy/QUARANTINE_REASON.txt" {
		t.Fatalf("metadata evidence = %+v", meta.Evidence)
	}
	if !packageQuarantineMetaFileValid(filepath.Join(legacy, packageQuarantineMetaFilename)) {
		t.Fatal("backfilled metadata should validate")
	}
}

func TestPackageQuarantineMetaBackfillRepairsInvalidMeta(t *testing.T) {
	root := filepath.Join(t.TempDir(), "submissions", "quarantine")
	missingReason := filepath.Join(root, "1784000002-missing-reason")
	invalidMeta := filepath.Join(root, "1784000003-invalid-meta")
	if err := os.MkdirAll(missingReason, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(missingReason, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(invalidMeta, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(invalidMeta, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(invalidMeta, packageQuarantineMetaFilename), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := packageQuarantineMetaBackfill(root, true, "other")
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 2 || result.MissingReason != 2 || result.InvalidMeta != 1 || result.Written != 2 || result.WrittenReason != 2 {
		t.Fatalf("backfill result = %+v", result)
	}
	if strings.TrimSpace(packageOptionalText(filepath.Join(missingReason, "QUARANTINE_REASON.txt"))) == "" {
		t.Fatal("missing legacy reason was not backfilled")
	}
	if !packageQuarantineMetaFileValid(filepath.Join(missingReason, packageQuarantineMetaFilename)) {
		t.Fatal("missing-reason quarantine metadata should validate after backfill")
	}
	if !packageQuarantineMetaFileValid(filepath.Join(invalidMeta, packageQuarantineMetaFilename)) {
		t.Fatal("invalid quarantine metadata should be repaired")
	}
}

func TestPackageQuarantineMetaBackfillDerivesCauseFromReason(t *testing.T) {
	root := filepath.Join(t.TempDir(), "submissions", "quarantine")
	duplicate := filepath.Join(root, "1784000004-duplicate")
	if err := os.MkdirAll(filepath.Join(duplicate, "evidence"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(duplicate, "QUARANTINE_REASON.txt"), []byte("duplicate of submissions/1784000000-canonical\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := packageQuarantineMetaBackfill(root, true, "other")
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 1 {
		t.Fatalf("expected 1 written, got %+v", result)
	}
	body, err := os.ReadFile(filepath.Join(duplicate, packageQuarantineMetaFilename))
	if err != nil {
		t.Fatal(err)
	}
	var meta packageQuarantineMeta
	if err := json.Unmarshal(body, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Cause != "submitted-duplicate" {
		t.Fatalf("expected cause submitted-duplicate, got %q", meta.Cause)
	}
}

func TestPackageQuarantineMetaBackfillSkipsNonPackageStorage(t *testing.T) {
	root := filepath.Join(t.TempDir(), "submissions", "quarantine")
	for _, name := range []string{"_scratch_tests", "feedback-ledger-backups", "1784000004-offsurface-evidence-debris"} {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "QUARANTINE_REASON.txt"), []byte("storage reason\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	result, err := packageQuarantineMetaBackfill(root, true, "other")
	if err != nil {
		t.Fatal(err)
	}
	if result.Scanned != 0 || result.Written != 0 || result.MissingMeta != 0 {
		t.Fatalf("non-package storage entered package backfill: %+v", result)
	}
}
