package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/token"
)

// cmdTokens re-homes the daemon's token-usage tracking into the runner spine. The
// runner runs on a Max subscription (not per-token billed), so cost is moot, but
// usage volume + RTK savings reporting are still useful. The runner records a usage
// event per cycle with `appleworm-mem tokens track`, and `appleworm-mem tokens report` prints
// the optimization/savings summary.
func cmdTokens(args []string) {
	sub := "report"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	store := tokensStorePath()
	if err := os.MkdirAll(filepath.Dir(store), 0o750); err != nil {
		fmt.Fprintln(os.Stderr, "tokens:", err)
		os.Exit(1)
	}
	tr, err := token.NewTokenTracker(tokensConfig(), store)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tokens:", err)
		os.Exit(1)
	}

	switch sub {
	case "track":
		fs := flag.NewFlagSet("tokens track", flag.ExitOnError)
		tokens := fs.Int("tokens", 0, "total tokens used in this event")
		workflow := fs.String("workflow", "hunt", "source/workflow label")
		activity := fs.String("activity", "cycle", "activity label")
		op := fs.String("op", "claude_code", "operation: claude_code|analysis|generation")
		effort := fs.String("effort", "", "effort level label")
		rtk := fs.Bool("rtk", false, "RTK was used for this event")
		rtkSavings := fs.Int("rtk-savings", 0, "tokens saved by RTK")
		optimization := fs.String("optimization", "", "optimization strategy applied")
		_ = fs.Parse(args)
		ev := token.TokenUsageEvent{
			Timestamp:    time.Now(),
			Tokens:       *tokens,
			WorkflowType: *workflow,
			ActivityType: *activity,
			Operation:    *op,
			EffortLevel:  *effort,
			RTKUsed:      *rtk,
			RTKSavings:   *rtkSavings,
			Optimization: *optimization,
		}
		if err := tr.TrackUsage(context.Background(), ev); err != nil {
			fmt.Fprintln(os.Stderr, "tokens track:", err)
			os.Exit(1)
		}
		fmt.Printf("tracked %d tokens (rtk_savings=%d) -> %s\n", *tokens, *rtkSavings, store)
	case "report":
		out, _ := json.MarshalIndent(tr.GenerateOptimizationReport(), "", "  ")
		fmt.Println(string(out))
	case "total":
		out, _ := json.MarshalIndent(tr.GetTotalUsage(), "", "  ")
		fmt.Println(string(out))
	case "daily":
		fs := flag.NewFlagSet("tokens daily", flag.ExitOnError)
		date := fs.String("date", time.Now().Format("2006-01-02"), "date YYYY-MM-DD")
		_ = fs.Parse(args)
		usage := tr.GetDailyUsage(*date)
		if usage == nil {
			usage = &token.DailyUsage{
				Date:             *date,
				ByWorkflow:       make(map[string]*token.WorkflowUsage),
				ByActivity:       make(map[string]*token.ActivityUsage),
				OptimizationWins: make(map[string]int),
			}
		}
		out, _ := json.MarshalIndent(usage, "", "  ")
		fmt.Println(string(out))
	case "k3-cost":
		fs := flag.NewFlagSet("tokens k3-cost", flag.ExitOnError)
		hours := fs.Int("hours", 24, "lookback window in hours (0 = all-time)")
		inRate := fs.Float64("in-rate", 2.0, "K3 input-token rate per 1M tokens (USD)")
		outRate := fs.Float64("out-rate", 15.0, "K3 output-token rate per 1M tokens (USD)")
		logPath := fs.String("log", "", "headroom K3 proxy JSONL path (default logs/headroom-proxy-k3.jsonl)")
		_ = fs.Parse(args)
		report, err := k3CostReport(*logPath, *hours, *inRate, *outRate)
		if err != nil {
			fmt.Fprintln(os.Stderr, "tokens k3-cost:", err)
			os.Exit(1)
		}
		out, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(out))
	default:
		fmt.Fprintln(os.Stderr, "tokens: unknown subcommand", sub, "(track|report|total|daily|k3-cost)")
		os.Exit(2)
	}
}

// k3CostReport reads the headroom K3 proxy JSONL and estimates pay-as-you-go spend.
// Headroom logs local time without an offset; treat them as wall-clock timestamps.
func k3CostReport(logPath string, hours int, inRate, outRate float64) (map[string]interface{}, error) {
	if logPath == "" {
		logPath = "logs/headroom-proxy-k3.jsonl"
	}
	f, err := os.Open(logPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cutoff time.Time
	if hours > 0 {
		cutoff = time.Now().Add(-time.Duration(hours) * time.Hour)
	}

	type row struct {
		Timestamp           string  `json:"timestamp"`
		InputTokensOriginal int     `json:"input_tokens_original"`
		OutputTokens        int     `json:"output_tokens"`
		TokensSaved         int     `json:"tokens_saved"`
		Model               string  `json:"model"`
		Error               *string `json:"error"`
	}

	var requests, errors int
	var input, output, saved int
	models := make(map[string]int)

	dec := json.NewDecoder(f)
	for dec.More() {
		var r row
		if err := dec.Decode(&r); err != nil {
			continue
		}
		if r.InputTokensOriginal == 0 {
			continue
		}
		ts, err := time.Parse("2006-01-02T15:04:05.999999", r.Timestamp)
		if err != nil {
			ts, err = time.Parse(time.RFC3339Nano, r.Timestamp)
			if err != nil {
				continue
			}
		}
		if !cutoff.IsZero() && ts.Before(cutoff) {
			continue
		}
		requests++
		input += r.InputTokensOriginal
		output += r.OutputTokens
		saved += r.TokensSaved
		models[r.Model]++
		if r.Error != nil && *r.Error != "" {
			errors++
		}
	}

	inCost := float64(input) * inRate / 1e6
	outCost := float64(output) * outRate / 1e6
	window := "all-time"
	if hours > 0 {
		window = fmt.Sprintf("last-%dh", hours)
	}
	return map[string]interface{}{
		"window":                 window,
		"requests":               requests,
		"input_tokens":           input,
		"output_tokens":          output,
		"tokens_saved":           saved,
		"error_requests":         errors,
		"models":                 models,
		"input_rate_usd_per_1m":  inRate,
		"output_rate_usd_per_1m": outRate,
		"estimated_usd":          fmt.Sprintf("%.2f", inCost+outCost),
		"estimated_usd_input":    fmt.Sprintf("%.2f", inCost),
		"estimated_usd_output":   fmt.Sprintf("%.2f", outCost),
		"log_path":               logPath,
	}, nil
}

func tokensStorePath() string {
	if d := strings.TrimSpace(os.Getenv("APPLEWORM_TOKENS_STORE")); d != "" {
		return d
	}
	return filepath.Join("data", "tokens", "usage.json")
}

func tokensConfig() *token.Config {
	cfg := &token.Config{
		RTKEnabled:     true,
		RTKAvailable:   rtkBinaryAvailable(),
		MaxDailyTokens: 1 << 62, // effectively no daily cap by default (Max subscription)
		SlackWebhook:   strings.TrimSpace(os.Getenv("APPLEWORM_SLACK_WEBHOOK")),
	}
	if v := strings.TrimSpace(os.Getenv("APPLEWORM_TOKENS_DAILY_MAX")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.MaxDailyTokens = n
		}
	}
	return cfg
}

func rtkBinaryAvailable() bool {
	name := strings.TrimSpace(os.Getenv("APPLEWORM_RTK_BIN"))
	if name == "" {
		name = "rtk"
	}
	_, err := exec.LookPath(name)
	return err == nil
}
