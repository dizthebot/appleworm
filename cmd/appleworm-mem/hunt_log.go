package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/runners/huntlog"
)

func cmdHuntLog(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "hunt-log: append|project required")
		os.Exit(2)
	}
	switch args[0] {
	case "append":
		cmdHuntLogAppend(args[1:])
	case "project":
		cmdHuntLogProject(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "hunt-log: append|project required")
		os.Exit(2)
	}
}

type huntLogAppendResult struct {
	Schema    string   `json:"schema"`
	Appended  bool     `json:"appended"`
	Type      string   `json:"type"`
	Projected []string `json:"projected,omitempty"`
}

func cmdHuntLogAppend(args []string) {
	fs := flag.NewFlagSet("hunt-log append", flag.ExitOnError)
	eventType := fs.String("type", "", "event type")
	payloadText := fs.String("payload", "{}", "event payload as JSON")
	payloadFile := fs.String("payload-file", "", "read event payload JSON from file")
	logPath := fs.String("log", "data/hunt_events.jsonl", "hunt_events.jsonl path")
	project := fs.String("project", "", "comma-separated projections to regenerate after append")
	_ = fs.Parse(args)
	if strings.TrimSpace(*eventType) == "" {
		fmt.Fprintln(os.Stderr, "hunt-log append: -type required")
		os.Exit(2)
	}
	payload, err := huntLogPayloadBytes(*payloadText, *payloadFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hunt-log append:", err)
		os.Exit(2)
	}
	hl, err := huntlog.Open(*logPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hunt-log append:", err)
		os.Exit(1)
	}
	if err := hl.Append(context.Background(), huntlog.HuntEvent{Type: strings.TrimSpace(*eventType), Payload: payload}); err != nil {
		fmt.Fprintln(os.Stderr, "hunt-log append:", err)
		os.Exit(1)
	}
	projected, err := huntLogProjectNames(hl, *logPath, *project)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hunt-log append:", err)
		os.Exit(1)
	}
	huntLogPrintJSON(huntLogAppendResult{
		Schema:    "appleworm.hunt_log.append/v1",
		Appended:  true,
		Type:      strings.TrimSpace(*eventType),
		Projected: projected,
	})
}

func cmdHuntLogProject(args []string) {
	fs := flag.NewFlagSet("hunt-log project", flag.ExitOnError)
	name := fs.String("name", "", "projection name: self_audit_state|submitted_surfaces|focus|primitive_graph|review_manifest|agent_status")
	logPath := fs.String("log", "data/hunt_events.jsonl", "hunt_events.jsonl path")
	outPath := fs.String("out", "", "target JSON path; default is next to log")
	lockTimeout := fs.Duration("lock-timeout", 0, "override hunt log lock timeout for this projection")
	reuseExistingMaxAge := fs.Duration("reuse-existing-max-age", 0, "reuse valid existing output if projection lock is busy and file is fresh")
	_ = fs.Parse(args)
	if strings.TrimSpace(*name) == "" {
		fmt.Fprintln(os.Stderr, "hunt-log project: -name required")
		os.Exit(2)
	}
	target := strings.TrimSpace(*outPath)
	if target == "" {
		var ok bool
		target, ok = defaultHuntLogProjectionTarget(*logPath, *name)
		if !ok {
			fmt.Fprintf(os.Stderr, "hunt-log project: unknown projection %q\n", *name)
			os.Exit(2)
		}
	}
	ctx := context.Background()
	if *lockTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *lockTimeout)
		defer cancel()
	}
	hl, err := huntlog.OpenWithContext(ctx, *logPath)
	if err != nil {
		if huntLogReuseExistingProjection(target, *reuseExistingMaxAge, err) {
			return
		}
		fmt.Fprintln(os.Stderr, "hunt-log project:", err)
		os.Exit(1)
	}
	if projector, ok := hl.(interface {
		ProjectContext(context.Context, string, string) error
	}); ok {
		err = projector.ProjectContext(ctx, *name, target)
	} else {
		err = hl.Project(*name, target)
	}
	if err != nil {
		if huntLogReuseExistingProjection(target, *reuseExistingMaxAge, err) {
			return
		}
		fmt.Fprintln(os.Stderr, "hunt-log project:", err)
		os.Exit(1)
	}
	fmt.Printf("projected %s -> %s\n", *name, target)
}

func huntLogReuseExistingProjection(target string, maxAge time.Duration, cause error) bool {
	if maxAge <= 0 || strings.TrimSpace(target) == "" {
		return false
	}
	causeText := ""
	if cause != nil {
		causeText = cause.Error()
	}
	if !strings.Contains(causeText, "huntlog: lock ") || !strings.Contains(causeText, "context deadline exceeded") {
		return false
	}
	info, err := os.Stat(target)
	if err != nil || info.IsDir() || time.Since(info.ModTime()) > maxAge {
		return false
	}
	raw, err := os.ReadFile(target)
	if err != nil || !json.Valid(raw) {
		return false
	}
	fmt.Fprintf(os.Stderr, "hunt-log project: reused fresh existing projection %s after lock contention: %v\n", target, cause)
	return true
}

func huntLogPayloadBytes(payloadText, payloadFile string) (json.RawMessage, error) {
	var raw []byte
	var err error
	if strings.TrimSpace(payloadFile) != "" {
		raw, err = os.ReadFile(payloadFile)
		if err != nil {
			return nil, err
		}
	} else {
		raw = []byte(payloadText)
	}
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if !json.Valid(raw) {
		return nil, fmt.Errorf("payload is not valid JSON")
	}
	return json.RawMessage(raw), nil
}

func huntLogProjectNames(hl huntlog.Log, logPath, names string) ([]string, error) {
	var projected []string
	for _, rawName := range strings.Split(names, ",") {
		name := strings.TrimSpace(rawName)
		if name == "" {
			continue
		}
		target, ok := defaultHuntLogProjectionTarget(logPath, name)
		if !ok {
			return projected, fmt.Errorf("unknown projection %q", name)
		}
		if err := hl.Project(name, target); err != nil {
			return projected, fmt.Errorf("project %s: %w", name, err)
		}
		projected = append(projected, name)
	}
	return projected, nil
}

func huntLogPrintJSON(value any) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "hunt-log: marshal:", err)
		os.Exit(1)
	}
	fmt.Println(string(raw))
}

func defaultHuntLogProjectionTarget(logPath, name string) (string, bool) {
	file := map[string]string{
		"self_audit_state":   "self_audit_state.json",
		"submitted_surfaces": "submitted_surfaces.json",
		"focus":              "focus.json",
		"primitive_graph":    "primitive_graph.json",
		"review_manifest":    "review_manifest.json",
		"agent_status":       "agent_status.json",
		"provider_calls":     "provider_calls.json",
		"agent_tasks":        "agent_tasks.json",
		"model_bench_runs":   "model_bench_runs.json",
	}[name]
	if file == "" {
		return "", false
	}
	return filepath.Join(filepath.Dir(logPath), file), true
}
