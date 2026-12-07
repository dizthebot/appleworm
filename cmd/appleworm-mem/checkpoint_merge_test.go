package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustRawRows(t *testing.T, body string) map[string]json.RawMessage {
	t.Helper()
	var rows map[string]json.RawMessage
	if err := decodeCheckpointJSON([]byte(body), &rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestCheckpointMergeMapsKeepsNewestRowsAndUniqueKeys(t *testing.T) {
	ours := mustRawRows(t, `{
		"base":{"last_unix":1,"value":"same"},
		"local":{"last_unix":3,"value":"local"},
		"conflict":{"last_unix":4,"value":"old"}
	}`)
	theirs := mustRawRows(t, `{
		"base":{"last_unix":1,"value":"same"},
		"remote":{"last_unix":2,"value":"remote"},
		"conflict":{"last_unix":5,"value":"new"}
	}`)
	merged, err := checkpointMergeMaps("data/learning/strategy.json", ours, theirs)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"base", "local", "remote", "conflict"} {
		if _, ok := merged[key]; !ok {
			t.Fatalf("merged checkpoint missing %s: %+v", key, merged)
		}
	}
	if !strings.Contains(string(merged["conflict"]), `"new"`) {
		t.Fatalf("newer conflicting row not selected: %s", merged["conflict"])
	}
}

func TestCheckpointMergeMapsRejectsConflictsWithoutOrderingEvidence(t *testing.T) {
	ours := mustRawRows(t, `{"row":{"value":"old"}}`)
	theirs := mustRawRows(t, `{"row":{"value":"new"}}`)
	_, err := checkpointMergeMaps("data/learning/coverage.json", ours, theirs)
	if err == nil || !strings.Contains(err.Error(), "last_unix") {
		t.Fatalf("expected last_unix ordering error, got %v", err)
	}
}
