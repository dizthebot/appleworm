package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func writeStandingProtectionLedgerForTest(t *testing.T, path, kind string, tokens ...string) {
	t.Helper()
	ledger := learning.StandingProtectionLedger{Version: 1, Kind: kind}
	for _, token := range tokens {
		ledger.Entries = append(ledger.Entries, learning.StandingProtectionEntry{Token: token})
	}
	raw, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeSelfAuditSummaryForTest(t *testing.T, path, summaryText string) {
	t.Helper()
	head := ""
	for _, line := range strings.Split(summaryText, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			head = line
			break
		}
	}
	payload := struct {
		Version     int    `json:"version"`
		Health      string `json:"health"`
		Head        string `json:"head"`
		SummaryText string `json:"summary_text"`
	}{
		Version:     1,
		Health:      "OK",
		Head:        head,
		SummaryText: strings.TrimSpace(summaryText),
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
