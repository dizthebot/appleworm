package learning

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const skillUsageSchemaVersion = 1

type SkillUsageAction string

const (
	SkillUsageView    SkillUsageAction = "view"
	SkillUsageUse     SkillUsageAction = "use"
	SkillUsagePatch   SkillUsageAction = "patch"
	SkillUsageArchive SkillUsageAction = "archive"
	SkillUsagePin     SkillUsageAction = "pin"
	SkillUsageUnpin   SkillUsageAction = "unpin"
)

type SkillUsageRecord struct {
	Name       string           `json:"name"`
	Path       string           `json:"path"`
	Action     SkillUsageAction `json:"action"`
	CreatedBy  string           `json:"created_by,omitempty"`
	Provenance string           `json:"provenance,omitempty"`
	Unix       int64            `json:"unix,omitempty"`
}

type SkillUsageDoc struct {
	SchemaVersion int               `json:"schema_version"`
	UpdatedUnix   int64             `json:"updated_unix"`
	Entries       []SkillUsageEntry `json:"entries"`
}

type SkillUsageEntry struct {
	Name             string `json:"name"`
	Path             string `json:"path"`
	SHA256           string `json:"sha256"`
	CreatedBy        string `json:"created_by,omitempty"`
	UseCount         int    `json:"use_count,omitempty"`
	ViewCount        int    `json:"view_count,omitempty"`
	PatchCount       int    `json:"patch_count,omitempty"`
	LastAction       string `json:"last_action,omitempty"`
	LastActivityUnix int64  `json:"last_activity_unix"`
	State            string `json:"state"` // active | archived
	Pinned           bool   `json:"pinned,omitempty"`
	Provenance       string `json:"provenance,omitempty"`
}

func skillUsagePath() string {
	return dataPath("skill_usage.json")
}

func RecordSkillUsage(rec SkillUsageRecord) (SkillUsageEntry, error) {
	rec.Name = strings.TrimSpace(rec.Name)
	rec.Path = strings.TrimSpace(rec.Path)
	if rec.Path == "" {
		return SkillUsageEntry{}, fmt.Errorf("skill usage: path required")
	}
	if rec.Name == "" {
		rec.Name = filepath.Base(filepath.Dir(rec.Path))
	}
	rec.Action = SkillUsageAction(strings.ToLower(strings.TrimSpace(string(rec.Action))))
	if !knownSkillUsageAction(rec.Action) {
		return SkillUsageEntry{}, fmt.Errorf("skill usage: unknown action %q", rec.Action)
	}
	if rec.Unix <= 0 {
		rec.Unix = time.Now().Unix()
	}
	if strings.TrimSpace(rec.CreatedBy) == "" {
		rec.CreatedBy = strings.TrimSpace(os.Getenv("APPLEWORM_WORKER"))
	}
	sum, err := fileSHA256(rec.Path)
	if err != nil {
		return SkillUsageEntry{}, fmt.Errorf("skill usage: hash %s: %w", rec.Path, err)
	}
	var updated SkillUsageEntry
	err = withStoreLock("skill_usage", func() error {
		doc := readSkillUsageDoc()
		doc.SchemaVersion = skillUsageSchemaVersion
		doc.UpdatedUnix = rec.Unix
		key := skillUsageKey(rec.Name, rec.Path)
		idx := -1
		for i, entry := range doc.Entries {
			if skillUsageKey(entry.Name, entry.Path) == key {
				idx = i
				break
			}
		}
		if idx < 0 {
			doc.Entries = append(doc.Entries, SkillUsageEntry{
				Name:      rec.Name,
				Path:      filepath.ToSlash(rec.Path),
				CreatedBy: rec.CreatedBy,
				State:     "active",
			})
			idx = len(doc.Entries) - 1
		}
		entry := doc.Entries[idx]
		entry.Name = rec.Name
		entry.Path = filepath.ToSlash(rec.Path)
		entry.SHA256 = sum
		if entry.CreatedBy == "" {
			entry.CreatedBy = rec.CreatedBy
		}
		entry.LastAction = string(rec.Action)
		entry.LastActivityUnix = rec.Unix
		if strings.TrimSpace(rec.Provenance) != "" {
			entry.Provenance = rec.Provenance
		}
		if entry.State == "" {
			entry.State = "active"
		}
		switch rec.Action {
		case SkillUsageView:
			entry.ViewCount++
		case SkillUsageUse:
			entry.UseCount++
		case SkillUsagePatch:
			entry.PatchCount++
		case SkillUsageArchive:
			entry.State = "archived"
		case SkillUsagePin:
			entry.Pinned = true
		case SkillUsageUnpin:
			entry.Pinned = false
		}
		doc.Entries[idx] = entry
		sort.Slice(doc.Entries, func(i, j int) bool {
			if doc.Entries[i].Name == doc.Entries[j].Name {
				return doc.Entries[i].Path < doc.Entries[j].Path
			}
			return doc.Entries[i].Name < doc.Entries[j].Name
		})
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		if err := atomicWriteFile(skillUsagePath(), raw, 0o644); err != nil {
			return err
		}
		updated = entry
		return nil
	})
	return updated, err
}

func ReadSkillUsageDoc() SkillUsageDoc {
	return readSkillUsageDoc()
}

func readSkillUsageDoc() SkillUsageDoc {
	raw, err := os.ReadFile(skillUsagePath())
	if err != nil {
		return SkillUsageDoc{SchemaVersion: skillUsageSchemaVersion}
	}
	var doc SkillUsageDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return SkillUsageDoc{SchemaVersion: skillUsageSchemaVersion}
	}
	if doc.SchemaVersion == 0 {
		doc.SchemaVersion = skillUsageSchemaVersion
	}
	return doc
}

func knownSkillUsageAction(action SkillUsageAction) bool {
	switch action {
	case SkillUsageView, SkillUsageUse, SkillUsagePatch, SkillUsageArchive, SkillUsagePin, SkillUsageUnpin:
		return true
	default:
		return false
	}
}

func skillUsageKey(name, path string) string {
	return strings.TrimSpace(name) + "\x00" + filepath.ToSlash(strings.TrimSpace(path))
}

func fileSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
