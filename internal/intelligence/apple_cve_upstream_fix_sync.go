package intelligence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// DefaultUpstreamFixAPIBase is the GitHub REST API root used to look up WebKit
// fix commits by Bugzilla id.
const DefaultUpstreamFixAPIBase = "https://api.github.com"

const upstreamFixRepo = "WebKit/WebKit"

// UpstreamFixSyncOptions bounds one populator run.
type UpstreamFixSyncOptions struct {
	APIBase string
	Limit   int // max matrix rows to look up (0 = 25)
	DryRun  bool
	Client  *http.Client
	// Throttle spaces rows apart (unauthenticated GitHub search allows ~10/min).
	Throttle time.Duration
}

// ErrUpstreamFixRateLimited aborts a run: further lookups would only burn the
// quota and record identical errors per row.
var ErrUpstreamFixRateLimited = errors.New("github rate limited")

// UpstreamFixThrottleFor returns the inter-row delay: none with a token, ~6.5s without.
func UpstreamFixThrottleFor() time.Duration {
	if upstreamFixToken() != "" {
		return 0
	}
	return 6500 * time.Millisecond
}

func upstreamFixToken() string {
	for _, k := range []string{"APPLEWORM_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// UpstreamFixSyncResult reports a populator run.
type UpstreamFixSyncResult struct {
	Considered int      `json:"considered"`
	Resolved   int      `json:"resolved"`
	Unresolved int      `json:"unresolved"`
	Errors     []string `json:"errors,omitempty"`
}

func upstreamFixGet(ctx context.Context, client *http.Client, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "APPLEWORM-Autonomous/1.0 upstream-fix-intake")
	if tok := upstreamFixToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusForbidden &&
		(resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "" || strings.Contains(strings.ToLower(string(body)), "rate limit"))) {
		return fmt.Errorf("%w: HTTP %d for %s", ErrUpstreamFixRateLimited, resp.StatusCode, rawURL)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d for %s", resp.StatusCode, rawURL)
	}
	return json.Unmarshal(body, out)
}

// FetchUpstreamFixCommits searches WebKit commits mentioning the Bugzilla id
// and loads each candidate's changed files. Exact-id filtering is left to
// ResolveUpstreamFixCommit.
func FetchUpstreamFixCommits(ctx context.Context, client *http.Client, apiBase, bugzillaID string) ([]UpstreamFixCommit, error) {
	if apiBase == "" {
		apiBase = DefaultUpstreamFixAPIBase
	}
	q := url.QueryEscape("repo:" + upstreamFixRepo + " " + bugzillaID)
	var search struct {
		Items []struct {
			SHA    string `json:"sha"`
			Commit struct {
				Message string `json:"message"`
			} `json:"commit"`
		} `json:"items"`
	}
	if err := upstreamFixGet(ctx, client, apiBase+"/search/commits?per_page=10&q="+q, &search); err != nil {
		return nil, err
	}
	var out []UpstreamFixCommit
	for _, it := range search.Items {
		// Only fetch file lists for commits that exactly cite the id.
		c := UpstreamFixCommit{SHA: it.SHA, Message: it.Commit.Message}
		if _, ok := ResolveUpstreamFixCommit(bugzillaID, []UpstreamFixCommit{c}); !ok {
			out = append(out, c)
			continue
		}
		var detail struct {
			Files []struct {
				Filename string `json:"filename"`
			} `json:"files"`
		}
		if err := upstreamFixGet(ctx, client, apiBase+"/repos/"+upstreamFixRepo+"/commits/"+url.PathEscape(it.SHA), &detail); err != nil {
			return out, err
		}
		for _, f := range detail.Files {
			c.Files = append(c.Files, f.Filename)
		}
		out = append(out, c)
	}
	return out, nil
}

// SyncUpstreamFixFiles fills upstream_fix_files for WebKit matrix rows that
// carry Bugzilla ids and no recorded fix files yet. A lookup error on one row
// is recorded and does not stop the run (rate limits must not poison state).
func (s *AppleCVEStore) SyncUpstreamFixFiles(ctx context.Context, opts UpstreamFixSyncOptions) (*UpstreamFixSyncResult, error) {
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 25
	}
	rows, err := s.Matrix(ctx, AppleCVEQuery{NewestFirst: true})
	if err != nil {
		return nil, err
	}
	res := &UpstreamFixSyncResult{}
	for _, row := range rows {
		if res.Considered >= limit {
			break
		}
		if !strings.EqualFold(row.Component, "WebKit") || len(row.BugzillaIDs) == 0 || len(row.UpstreamFixFiles) > 0 {
			continue
		}
		if res.Considered > 0 && opts.Throttle > 0 {
			select {
			case <-ctx.Done():
				return res, nil
			case <-time.After(opts.Throttle):
			}
		}
		res.Considered++
		var files []string
		for _, id := range row.BugzillaIDs {
			commits, err := FetchUpstreamFixCommits(ctx, client, opts.APIBase, strings.TrimSpace(id))
			if err != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("%s/%s: %v", row.CVEID, id, err))
				if errors.Is(err, ErrUpstreamFixRateLimited) {
					return res, nil
				}
				continue
			}
			if c, ok := ResolveUpstreamFixCommit(id, commits); ok {
				files = append(files, c.Files...)
			}
		}
		if len(files) == 0 {
			res.Unresolved++
			continue
		}
		res.Resolved++
		if !opts.DryRun {
			if err := s.SetUpstreamFixFiles(ctx, row.CVEID, row.Component, files); err != nil {
				return res, err
			}
		}
	}
	return res, nil
}
