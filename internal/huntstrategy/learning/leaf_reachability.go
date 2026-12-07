package learning

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// leaf_reachability.go is the opt-in, read-only kernel-fbt reachability oracle:
// "does kernel leaf X execute under workload Y?". It is the lane that turned the
// IOGPU DropMDSID lead from "can't trigger" into a provable dead-code NEG
// (getHWDSID/deprioritizeHWDSID/cleanupResources = 0 over 65k GPU commands).
//
// SAFETY POSTURE (autonomous sudo dtrace on the bare-metal SIP-off host):
//   - DEFAULT OFF. Requires APPLEWORM_FBT_REACH_ENABLED=1 (mirrors the MLX hunt gate).
//     The operator turns this privilege surface on deliberately.
//   - READ-ONLY. The D script is CONSTRUCTED from typed, charset-validated tokens
//     into an fbt:MODULE:LEAF:entry entry-COUNT probe — never arbitrary D, no
//     destructive actions, no kernel writes.
//   - BOUNDED. The workload runs under a wall-clock timeout.
// The typed LeafReachabilityRecord feeds "static reach != runtime reach"
// (apple-verify-gates §11): executed=false under a representative workload is
// runtime evidence of non-reachability, the missing half of a dead-code verdict.

const leafReachabilityFileName = "leaf_reachability.jsonl"

// LeafReachabilityRecord is one fbt entry-count observation.
type LeafReachabilityRecord struct {
	Unix     int64  `json:"unix"`
	Module   string `json:"module"`
	LeafGlob string `json:"leaf_glob"`
	Workload string `json:"workload"`
	Build    string `json:"build"`
	Executed bool   `json:"executed"`
	Count    int64  `json:"count"`
	Lead     string `json:"lead,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

func leafReachabilityPath() string { return dataPath(leafReachabilityFileName) }

// FBTReachEnabled reports whether the opt-in kernel-fbt reachability lane is on.
func FBTReachEnabled() bool {
	return strings.TrimSpace(os.Getenv("APPLEWORM_FBT_REACH_ENABLED")) == "1"
}

// fbtProbeTokenRe constrains module/leaf tokens to a safe charset so the probe is
// constructed, never injected: mangled C++ symbols, globs, dotted module names.
var fbtProbeTokenRe = regexp.MustCompile(`^[A-Za-z0-9_.:*$]+$`)

// BuildFBTReachProbe returns the read-only D script that counts entries to a leaf,
// or an error if a token is unsafe. BEGIN seeds the aggregation to 0 so END always
// prints a count even when the leaf never fires (the dead-code signal).
func BuildFBTReachProbe(module, leafGlob string) (string, error) {
	module = strings.TrimSpace(module)
	leafGlob = strings.TrimSpace(leafGlob)
	if leafGlob == "" {
		return "", fmt.Errorf("reach-probe: -leaf required")
	}
	if module != "" && !fbtProbeTokenRe.MatchString(module) {
		return "", fmt.Errorf("reach-probe: unsafe module token %q (constructed probe only)", module)
	}
	if !fbtProbeTokenRe.MatchString(leafGlob) {
		return "", fmt.Errorf("reach-probe: unsafe leaf token %q (constructed probe only)", leafGlob)
	}
	return fmt.Sprintf("BEGIN { @c = sum(0); } fbt:%s:%s:entry { @c = sum(1); } END { printa(\"REACH_COUNT=%%@u\\n\", @c); }", module, leafGlob), nil
}

var reachCountRe = regexp.MustCompile(`REACH_COUNT=(\d+)`)

// RunLeafReachProbe executes the read-only fbt count probe under a workload, in the
// opt-in lane only. It records and returns a typed row. The returned error is a
// setup/infra failure (lane off, bad token, dtrace/sudo unavailable, timeout) — it
// is never a statement about exploitability.
func RunLeafReachProbe(module, leafGlob, workload, build, lead string, timeout time.Duration) (LeafReachabilityRecord, error) {
	if !FBTReachEnabled() {
		return LeafReachabilityRecord{}, fmt.Errorf("reach-probe: lane disabled; set APPLEWORM_FBT_REACH_ENABLED=1 to enable the read-only kernel-fbt reachability oracle")
	}
	probe, err := BuildFBTReachProbe(module, leafGlob)
	if err != nil {
		return LeafReachabilityRecord{}, err
	}
	if strings.TrimSpace(workload) == "" {
		return LeafReachabilityRecord{}, fmt.Errorf("reach-probe: -workload required (a vetted harness the leaf should run under)")
	}
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+30*time.Second)
	defer cancel()
	// Read-only: fbt entry-count aggregation only; the workload is the caller's
	// vetted harness, run by dtrace -c under the wall-clock deadline.
	cmd := exec.CommandContext(ctx, "/usr/bin/sudo", "dtrace", "-q", "-n", probe, "-c", workload)
	out, runErr := cmd.CombinedOutput()
	rec := LeafReachabilityRecord{
		Module: strings.TrimSpace(module), LeafGlob: strings.TrimSpace(leafGlob),
		Workload: strings.TrimSpace(workload), Build: strings.TrimSpace(build), Lead: strings.TrimSpace(lead),
	}
	m := reachCountRe.FindSubmatch(out)
	if m == nil {
		// No count line => dtrace itself failed to instrument (no fbt, SIP on, no
		// sudo). Infra error, not a reachability verdict.
		if runErr != nil {
			return rec, fmt.Errorf("reach-probe: dtrace did not report a count (%v); output: %s", runErr, truncateReach(string(out)))
		}
		return rec, fmt.Errorf("reach-probe: dtrace produced no REACH_COUNT; output: %s", truncateReach(string(out)))
	}
	n, _ := strconv.ParseInt(string(m[1]), 10, 64)
	rec.Count = n
	rec.Executed = n > 0
	if _, err := recordLeafReachability(rec); err != nil {
		return rec, err
	}
	return rec, nil
}

func recordLeafReachability(rec LeafReachabilityRecord) (LeafReachabilityRecord, error) {
	if rec.Unix <= 0 {
		rec.Unix = time.Now().Unix()
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return LeafReachabilityRecord{}, err
	}
	line = append(line, '\n')
	if err := appendLineLocked(leafReachabilityPath(), line); err != nil {
		return LeafReachabilityRecord{}, err
	}
	return rec, nil
}

// ReadLeafReachability returns all recorded rows (oldest first).
func ReadLeafReachability() []LeafReachabilityRecord {
	f, err := os.Open(leafReachabilityPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []LeafReachabilityRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r LeafReachabilityRecord
		if json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

func truncateReach(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		return s[:400] + "…"
	}
	return s
}
