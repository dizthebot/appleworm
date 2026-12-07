package learning

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type LogFeedbackIngestOptions struct {
	Paths    []string
	MaxLines int
	DryRun   bool
}

func IngestLogFeedback(opts LogFeedbackIngestOptions) ([]FeedbackRecord, error) {
	if opts.MaxLines <= 0 {
		opts.MaxLines = 4000
	}
	if len(opts.Paths) == 0 {
		opts.Paths = []string{"hunt.log", filepath.Join("logs", "hunt.log"), filepath.Join("logs", "overseer.out")}
	}
	existing := map[string]bool{}
	for _, r := range FeedbackRecords(0) {
		if strings.HasPrefix(r.ID, "log-ingest-") {
			existing[r.ID] = true
		}
	}
	seen := map[string]bool{}
	var recorded []FeedbackRecord
	for _, p := range opts.Paths {
		for _, line := range tailLines(p, opts.MaxLines) {
			class, ok := classifyLogFeedback(line)
			if !ok {
				continue
			}
			id := logFeedbackID(class)
			if existing[id] || seen[id] {
				continue
			}
			seen[id] = true
			action := FeedbackRecord{
				ID:               id,
				Kind:             "action",
				Lead:             "appleworm-log-health:" + class.Signature,
				ActionType:       "meta-evolve",
				Boundary:         "APPLEWORM loop/log health",
				Target:           p,
				Input:            clipFeedbackLine(line),
				CheapFilter:      "recent log line matches known loop blocker signature",
				Oracle:           "feedback ingest-logs classifier",
				ExpectedArtifact: "typed feedback observation routes loop repair or retry-later instead of negative bounty learning",
				StopRule:         "record once per signature; fix tooling or keep retry-later classification",
			}
			observation := FeedbackRecord{
				ID:           id,
				Kind:         "observation",
				Lead:         action.Lead,
				Outcome:      class.Outcome,
				OracleResult: fmt.Sprintf("%s: %s", class.Signature, clipFeedbackLine(line)),
				Artifact:     p,
				FailureClass: class.FailureClass,
				NextAction:   class.NextAction,
				MemoryWrite:  "auto-ingested from APPLEWORM log; inspect signature and fix tooling/infra or keep retry-later",
			}
			observation.FailureSubtype = normalizeFeedbackFailureSubtype(observation)
			if opts.DryRun {
				recorded = append(recorded, action, observation)
				continue
			}
			a, err := RecordFeedback(action)
			if err != nil {
				return recorded, err
			}
			o, err := RecordFeedback(observation)
			if err != nil {
				return recorded, err
			}
			recorded = append(recorded, a, o)
		}
	}
	return recorded, nil
}

type logFeedbackClass struct {
	Signature    string
	Outcome      string
	FailureClass string
	NextAction   string
}

func logFeedbackID(class logFeedbackClass) string {
	id := "log-ingest-" + safeName(class.Signature)
	if class.Signature == "quicklook-managed-host-victim-launch-blocked" &&
		class.Outcome == "hold" &&
		class.FailureClass == "transient-infra" &&
		class.NextAction == "retry-later" {
		id += "-retry-later"
	}
	return id
}

func classifyLogFeedback(line string) (logFeedbackClass, bool) {
	low := strings.ToLower(line)
	switch {
	case strings.Contains(low, "dyld_shared_cache_arm64e.01") || strings.Contains(low, "missing old cache") || strings.Contains(low, "old dyld"):
		return logFeedbackClass{"missing-dyld-cache-arm64e01", "hold", "transient-infra", "retry-later"}, true
	case strings.Contains(low, "mesu.apple.com") || strings.Contains(low, "dns unavailable") || strings.Contains(low, "network is unavailable"):
		return logFeedbackClass{"network-dns-unavailable", "hold", "transient-infra", "retry-later"}, true
	case strings.Contains(low, "wkwebview exited 134") || strings.Contains(low, "webcontent_terminated"):
		return logFeedbackClass{"wkwebview-webcontent-terminated", "rejected", "reachability-wall", "modify"}, true
	case strings.Contains(low, "appleworm_quicklook_managed_host_blocked"):
		return logFeedbackClass{"quicklook-managed-host-victim-launch-blocked", "hold", "transient-infra", "retry-later"}, true
	case strings.Contains(low, "sandbox initialization failed"):
		return logFeedbackClass{"sandbox-initialization-failed", "rejected", "reachability-wall", "modify"}, true
	case strings.Contains(low, "enospc") || strings.Contains(low, "no space left on device"):
		return logFeedbackClass{"disk-pressure", "hold", "transient-infra", "modify"}, true
	case strings.Contains(low, "eaddrinuse") || strings.Contains(low, "address already in use"):
		return logFeedbackClass{"port-in-use", "hold", "transient-infra", "modify"}, true
	case strings.Contains(low, "wedged") || strings.Contains(low, "stall"):
		return logFeedbackClass{"runner-wedge-or-stall", "hold", "transient-infra", "modify"}, true
	case strings.Contains(low, "unhandled") || strings.Contains(low, "fatal") || strings.Contains(low, "exception"):
		return logFeedbackClass{"runner-error", "hold", "transient-infra", "modify"}, true
	default:
		return logFeedbackClass{}, false
	}
}

func tailLines(path string, maxLines int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	ring := make([]string, 0, maxLines)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if len(ring) == maxLines {
			copy(ring, ring[1:])
			ring[maxLines-1] = sc.Text()
			continue
		}
		ring = append(ring, sc.Text())
	}
	return ring
}

func clipFeedbackLine(line string) string {
	line = strings.Join(strings.Fields(line), " ")
	if len(line) > 500 {
		return line[:500]
	}
	return line
}
