package learning

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRecordSkillUsageTracksCountsAndHash(t *testing.T) {
	SetDataRoot(t.TempDir())
	skillPath := writeTestSkill(t, "alpha", "first")

	use, err := RecordSkillUsage(SkillUsageRecord{
		Name:       "alpha",
		Path:       skillPath,
		Action:     SkillUsageUse,
		CreatedBy:  "test",
		Provenance: "source_rev=abc;target_build=none",
		Unix:       10,
	})
	if err != nil {
		t.Fatalf("RecordSkillUsage(use): %v", err)
	}
	if use.UseCount != 1 || use.ViewCount != 0 || use.State != "active" {
		t.Fatalf("unexpected use entry: %+v", use)
	}

	view, err := RecordSkillUsage(SkillUsageRecord{Name: "alpha", Path: skillPath, Action: SkillUsageView, Unix: 11})
	if err != nil {
		t.Fatalf("RecordSkillUsage(view): %v", err)
	}
	if view.UseCount != 1 || view.ViewCount != 1 {
		t.Fatalf("unexpected view entry: %+v", view)
	}

	before := view.SHA256
	if err := os.WriteFile(skillPath, []byte("---\nname: alpha\ndescription: changed\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	patch, err := RecordSkillUsage(SkillUsageRecord{Name: "alpha", Path: skillPath, Action: SkillUsagePatch, Unix: 12})
	if err != nil {
		t.Fatalf("RecordSkillUsage(patch): %v", err)
	}
	if patch.PatchCount != 1 || patch.SHA256 == before {
		t.Fatalf("patch did not update count/hash: before=%s entry=%+v", before, patch)
	}
}

func TestRecordSkillUsageArchiveDoesNotRemoveSkill(t *testing.T) {
	SetDataRoot(t.TempDir())
	skillPath := writeTestSkill(t, "archive-me", "body")
	entry, err := RecordSkillUsage(SkillUsageRecord{Name: "archive-me", Path: skillPath, Action: SkillUsageArchive, Unix: 20})
	if err != nil {
		t.Fatalf("RecordSkillUsage(archive): %v", err)
	}
	if entry.State != "archived" {
		t.Fatalf("state=%q want archived", entry.State)
	}
	if _, err := os.Stat(skillPath); err != nil {
		t.Fatalf("archive must not remove canonical skill file: %v", err)
	}
	doc := ReadSkillUsageDoc()
	if len(doc.Entries) != 1 || doc.Entries[0].State != "archived" {
		t.Fatalf("unexpected sidecar doc: %+v", doc)
	}
}

func writeTestSkill(t *testing.T, name, body string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "skills", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "SKILL.md")
	raw := []byte("---\nname: " + name + "\ndescription: test skill\n---\n" + body + "\n")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
