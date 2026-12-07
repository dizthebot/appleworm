package variant

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RefreshPlan fetches the configured Apple security updates page, extracts the
// current release-note links, enriches them with CVEs from each release note,
// and atomically writes latest-plan.json in outputDir.
//
// Even if upstream fetches fail, a placeholder plan is still written so the
// dashboard can distinguish "not generated yet" from "generated but empty".
func RefreshPlan(ctx context.Context, outputDir, sourceURL string, platforms []string, maxReleases, maxCVEs int) (Plan, error) {
	plan := BuildPlan(sourceURL, nil, maxCVEs)
	if strings.TrimSpace(outputDir) == "" {
		return plan, fmt.Errorf("output_dir is required")
	}

	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		if writeErr := writePlan(outputDir, plan); writeErr != nil {
			return plan, writeErr
		}
		return plan, err
	}

	resp, err := client.Do(req)
	if err != nil {
		if writeErr := writePlan(outputDir, plan); writeErr != nil {
			return plan, writeErr
		}
		return plan, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		if writeErr := writePlan(outputDir, plan); writeErr != nil {
			return plan, writeErr
		}
		return plan, fmt.Errorf("unexpected status fetching %s: %s", sourceURL, resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		if writeErr := writePlan(outputDir, plan); writeErr != nil {
			return plan, writeErr
		}
		return plan, err
	}

	releases := ExtractReleaseLinks(sourceURL, body, maxReleases, platforms)
	for i := range releases {
		if ctx.Err() != nil {
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, releases[i].URL, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		releases[i].CVEs = ExtractCVEs(releases[i], body)
	}

	plan = BuildPlan(sourceURL, releases, maxCVEs)
	if err := writePlan(outputDir, plan); err != nil {
		return plan, err
	}
	return plan, nil
}

// TouchPlan writes an empty placeholder plan immediately. It is useful during
// startup so the dashboard can distinguish "not generated yet" from "empty".
func TouchPlan(outputDir, sourceURL string) error {
	return writePlan(outputDir, BuildPlan(sourceURL, nil, 0))
}

func writePlan(outputDir string, plan Plan) error {
	if strings.TrimSpace(outputDir) == "" {
		return fmt.Errorf("output_dir is required")
	}
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(outputDir, "latest-plan.json.tmp")
	final := filepath.Join(outputDir, "latest-plan.json")
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, final)
}
