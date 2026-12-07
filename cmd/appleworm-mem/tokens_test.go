package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestK3CostReportLocalTimeParsing(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "headroom-proxy-k3.jsonl")

	now := time.Now().UTC()
	recent := now.Add(-1 * time.Hour).Format("2006-01-02T15:04:05.999999")
	old := now.Add(-25 * time.Hour).Format("2006-01-02T15:04:05.999999")

	rows := []map[string]interface{}{
		{
			"request_id":             "hr_1",
			"timestamp":              recent,
			"provider":               "openai",
			"model":                  "kimi-k3",
			"input_tokens_original":  1000000,
			"input_tokens_optimized": 900000,
			"output_tokens":          100000,
			"tokens_saved":           50000,
		},
		{
			"request_id":             "hr_2",
			"timestamp":              old,
			"provider":               "openai",
			"model":                  "kimi-k3",
			"input_tokens_original":  2000000,
			"input_tokens_optimized": 1900000,
			"output_tokens":          200000,
			"tokens_saved":           100000,
		},
		{
			"request_id": "hr_3",
			"timestamp":  recent,
			"provider":   "openai",
			"model":      "kimi-k3",
			// zero input tokens -> skipped
			"input_tokens_original": 0,
		},
	}

	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(f)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()

	// 24h window should include only hr_1.
	report, err := k3CostReport(logPath, 24, 2.0, 15.0)
	if err != nil {
		t.Fatal(err)
	}
	if report["requests"].(int) != 1 {
		t.Fatalf("requests=%d, want 1", report["requests"])
	}
	if report["input_tokens"].(int) != 1000000 {
		t.Fatalf("input_tokens=%d, want 1000000", report["input_tokens"])
	}
	if report["output_tokens"].(int) != 100000 {
		t.Fatalf("output_tokens=%d, want 100000", report["output_tokens"])
	}
	if report["tokens_saved"].(int) != 50000 {
		t.Fatalf("tokens_saved=%d, want 50000", report["tokens_saved"])
	}
	// 1M input @ $2/M + 100k output @ $15/M = $2 + $1.5 = $3.5
	if report["estimated_usd"].(string) != "3.50" {
		t.Fatalf("estimated_usd=%s, want 3.50", report["estimated_usd"])
	}

	// all-time window should include hr_1 + hr_2.
	report, err = k3CostReport(logPath, 0, 2.0, 15.0)
	if err != nil {
		t.Fatal(err)
	}
	if report["requests"].(int) != 2 {
		t.Fatalf("all-time requests=%d, want 2", report["requests"])
	}
	if report["input_tokens"].(int) != 3000000 {
		t.Fatalf("all-time input_tokens=%d, want 3000000", report["input_tokens"])
	}
}
