package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// defaultTartUpstreamImage is the published cirruslabs base the runtime host tracks. Overridable via
// APPLEWORM_TART_UPSTREAM_IMAGE so a host on a different macOS line can point at its own base.
const defaultTartUpstreamImage = "ghcr.io/cirruslabs/macos-tahoe-base:latest"

// cmdTartBaseResolve is the Go-owned tart base resolver the overseer runs to keep the base current:
// "just pull the newest published image." It pulls the newest upstream base and detects (best-effort,
// by resolved OCI digest) whether upstream ADVANCED since last check. It deliberately does NOT chase
// an in-guest softwareupdate to the exact host build — that path is unreliable and was failing; when
// the newest published base is still behind the host it is upstream lag, which doctor now reports as
// a soft WARN and which needs no action. The mechanical SIP-on/off adoption of a genuinely-new base
// (clone + recoveryOS SIP config + guest-agent + protected-base register) stays in the proven
// scripts/tart-base-refresh.sh; this resolver decides WHEN adoption is warranted and reports it.
func cmdTartBaseResolve(args []string) {
	image := strings.TrimSpace(os.Getenv("APPLEWORM_TART_UPSTREAM_IMAGE"))
	if image == "" {
		image = defaultTartUpstreamImage
	}
	root := strings.TrimSpace(os.Getenv("APPLEWORM_ROOT"))
	if root == "" {
		root = "."
	}

	if _, err := exec.LookPath("tart"); err != nil {
		emitTartResolve(map[string]any{"image": image, "error": "tart binary unavailable: " + err.Error()})
		return
	}

	// Pull the newest upstream base (idempotent: a no-op "already cached" when current).
	pullOut, pullErr := exec.Command("tart", "pull", image).CombinedOutput()

	digest := resolveTartOCIDigest(image)
	markerPath := filepath.Join(root, "data", "tart_upstream_digest.txt")
	prev := ""
	if b, err := os.ReadFile(markerPath); err == nil {
		prev = strings.TrimSpace(string(b))
	}
	advanced := digest != "" && prev != "" && digest != prev
	if digest != "" && digest != prev {
		_ = os.WriteFile(markerPath, []byte(digest+"\n"), 0o644)
	}

	result := map[string]any{
		"image":             image,
		"resolved_digest":   digest,
		"previous_digest":   prev,
		"upstream_advanced": advanced,
		"pull_ok":           pullErr == nil,
		"ts":                time.Now().UTC().Format(time.RFC3339),
	}
	switch {
	case advanced:
		result["action"] = "upstream base ADVANCED since last resolve; adopt the new build via scripts/tart-base-refresh.sh (clone + SIP config + protected-base register), then update config/lab-resources.yaml base names"
	case prev == "" && digest != "":
		result["action"] = "recorded upstream digest baseline; no prior marker to compare against"
	case digest == "":
		result["action"] = "could not resolve upstream OCI digest from tart list; pull attempted, adoption decision deferred"
	default:
		result["action"] = "upstream base unchanged; if the host build is ahead of it that is upstream lag -> doctor soft WARN, no adoption needed"
	}
	if pullErr != nil {
		result["pull_note"] = strings.TrimSpace(tailString(string(pullOut), 300))
	}
	emitTartResolve(result)
}

func emitTartResolve(result map[string]any) {
	b, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(b))
}

// resolveTartOCIDigest returns the @sha256 digest the given OCI image ref currently resolves to in
// the local tart store (best-effort; empty when it cannot be determined). Advisory only — the pull
// itself is the load-bearing action.
func resolveTartOCIDigest(image string) string {
	repo := image
	if i := strings.LastIndex(image, ":"); i >= 0 && !strings.Contains(image[i:], "/") {
		repo = image[:i]
	}
	out, err := exec.Command("tart", "list", "--format", "json").CombinedOutput()
	if err != nil {
		return ""
	}
	var rows []map[string]any
	if json.Unmarshal(out, &rows) != nil {
		return ""
	}
	for _, r := range rows {
		name, _ := r["Name"].(string)
		if name == "" {
			name, _ = r["name"].(string)
		}
		if strings.HasPrefix(name, repo+"@sha256:") {
			return strings.TrimSpace(name[strings.Index(name, "@")+1:])
		}
	}
	return ""
}

func tailString(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
