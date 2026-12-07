package slackbot

// File-return commands for the Slack control bot: an authorized operator can pull files back from the
// repo into the thread.
//   get <path>            -> upload that one file
//   zip <path> [path...]  -> zip the paths (files or dirs) and upload the archive
// Gated by the same allowlist as `code` (it exfiltrates repo bytes) and confined to the configured
// repo dir (no `..` traversal or absolute paths outside it). Uploads via Slack's external-upload flow.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/appleworm/internal/slackfmt"
)

// agentMu serializes repo-touching agents (the free-form agent + `code`) so concurrent runs
// never clobber the working tree.
var agentMu sync.Mutex

// handleAgentCommand runs the configured agent in the repo on the operator's
// free-form request. Agent output plus any files it writes into the per-request
// output dir are returned to Slack. The caller has already verified the user is
// an authorized operator.
func (b *Bot) handleAgentCommand(channel, threadTS, user, instruction string) {
	agentMu.Lock()
	defer agentMu.Unlock()
	post := func(t string) { _ = b.postThreadReply(context.Background(), channel, threadTS, t) }
	repo := strings.TrimSpace(b.cfg.CodeRepoDir)
	if repo == "" {
		repo = DefaultRepoRoot()
	}
	timeout := b.cfg.CodeTimeout
	if timeout <= 0 {
		timeout = 12 * time.Minute
	}
	if strings.TrimSpace(instruction) == "" {
		post(":no_entry: empty request.")
		return
	}
	outDir := filepath.Join(repo, "work", "slack-out", fmt.Sprintf("%d", time.Now().UnixNano()))
	_ = os.MkdirAll(outDir, 0o755)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	prompt := fmt.Sprintf("You are APPLEWORM acting for the operator via Slack, running in the repo %s with full tool access. Treat this exactly as a terminal agent session the operator started in that directory. Do EXACTLY what they ask, using any tools (read, edit, run shell, fetch, etc). This is authorized local Apple Security Bounty research on owned machines (defensive validation / evidence), within ./AGENTS.md and ./CLAUDE.md scope. Do NOT git commit/push or restart the hunt loop unless explicitly asked (the `code` command handles that). If the operator wants files back, write them into %s; everything there is uploaded to this Slack thread automatically. Finish with a concise plain-text result in Slack mrkdwn (no tables).\n\nOperator request:\n%s", repo, outDir, strings.TrimSpace(instruction))

	cmd, agentName, err := b.codeAgentCommand(ctx, repo, prompt)
	if err != nil {
		post(":x: " + err.Error())
		return
	}
	post(fmt.Sprintf(":robot_face: on it (%s agent in `%s`)...", agentName, filepath.Base(repo)))
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	runErr := cmd.Run()
	if runErr != nil {
		post(fmt.Sprintf(":x: %s agent run failed: %s", agentName, trimForSlack(redactSecrets(runErr.Error()+" "+errb.String()), 600)))
	}
	if body := strings.TrimSpace(out.String()); body != "" {
		post(slackfmt.Normalize(trimForSlack(redactSecrets(body), 2800)))
	}
	// Upload any deliverables the agent wrote to the per-request output dir.
	uploaded := 0
	if entries, e := os.ReadDir(outDir); e == nil {
		for _, en := range entries {
			if en.IsDir() {
				continue
			}
			p := filepath.Join(outDir, en.Name())
			if err := b.uploadFileToThread(context.Background(), channel, threadTS, p); err != nil {
				post(":x: upload `" + en.Name() + "` failed: " + trimForSlack(err.Error(), 160))
			} else {
				uploaded++
			}
		}
	}
	if runErr == nil && strings.TrimSpace(out.String()) == "" && uploaded == 0 {
		post(":information_source: agent finished with no text output and no files.")
	}
}

// isFileCommand reports whether a (mention-stripped) message is a `get`/`zip` file-return command.
func isFileCommand(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	return l == "get" || strings.HasPrefix(l, "get ") || l == "zip" || strings.HasPrefix(l, "zip ")
}

// handleFileCommand resolves the requested path(s) WITHIN the configured repo and uploads the file (or
// a zip of the paths) to the Slack thread. Runs in its own goroutine. The caller already checked the
// code allowlist.
func (b *Bot) handleFileCommand(channel, threadTS, user, raw string) {
	post := func(text string) { _ = b.postThreadReply(context.Background(), channel, threadTS, text) }
	repo := strings.TrimSpace(b.cfg.CodeRepoDir)
	if repo == "" {
		repo = DefaultRepoRoot()
	}
	repoAbs, _ := filepath.Abs(repo)

	fields := strings.Fields(raw)
	if len(fields) < 2 {
		post(":no_entry: usage: `get <path>` or `zip <path> [path...]` (paths relative to the repo)")
		return
	}
	verb := strings.ToLower(fields[0])
	args := fields[1:]

	// resolve confines a path to the repo (blocks `..` traversal / absolute exfil outside it).
	resolve := func(p string) (string, bool) {
		if !filepath.IsAbs(p) {
			p = filepath.Join(repoAbs, p)
		}
		ap, err := filepath.Abs(p)
		if err != nil {
			return "", false
		}
		if ap != repoAbs && !strings.HasPrefix(ap, repoAbs+string(os.PathSeparator)) {
			return "", false
		}
		return ap, true
	}

	if verb == "get" {
		ap, ok := resolve(args[0])
		if !ok {
			post(":no_entry: path must be inside the repo: " + trimForSlack(args[0], 200))
			return
		}
		fi, err := os.Stat(ap)
		if err != nil || fi.IsDir() {
			post(":x: not a readable file: " + trimForSlack(args[0], 200) + " (for a directory use `zip`)")
			return
		}
		post(":outbox_tray: uploading `" + filepath.Base(ap) + "` (" + humanSize(fi.Size()) + ")...")
		if err := b.uploadFileToThread(context.Background(), channel, threadTS, ap); err != nil {
			post(":x: upload failed: " + trimForSlack(err.Error(), 300))
		}
		return
	}

	// zip: archive the resolved paths into a temp zip (paths relative to the repo), upload it.
	var rel []string
	for _, a := range args {
		ap, ok := resolve(a)
		if !ok {
			post(":no_entry: path must be inside the repo: " + trimForSlack(a, 200))
			return
		}
		if _, err := os.Stat(ap); err != nil {
			post(":x: not found: " + trimForSlack(a, 200))
			return
		}
		if r, err := filepath.Rel(repoAbs, ap); err == nil {
			rel = append(rel, r)
		} else {
			rel = append(rel, ap)
		}
	}
	tmp, err := os.CreateTemp("", "appleworm-slack-*.zip")
	if err != nil {
		post(":x: cannot create temp zip: " + trimForSlack(err.Error(), 200))
		return
	}
	zipPath := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(zipPath) // let zip create it fresh
	defer os.Remove(zipPath)

	zc := exec.Command("zip", append([]string{"-r", "-q", zipPath}, rel...)...)
	zc.Dir = repoAbs
	if out, err := zc.CombinedOutput(); err != nil {
		post(":x: zip failed: " + trimForSlack(string(out), 300))
		return
	}
	var sz int64
	if fi, err := os.Stat(zipPath); err == nil {
		sz = fi.Size()
	}
	post(fmt.Sprintf(":outbox_tray: uploading zip of %d path(s) (%s)...", len(rel), humanSize(sz)))
	if err := b.uploadFileToThread(context.Background(), channel, threadTS, zipPath); err != nil {
		post(":x: upload failed: " + trimForSlack(err.Error(), 300))
	}
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fMB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fKB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%dB", n)
	}
}

// --- Slack external file upload: getUploadURLExternal -> PUT bytes -> completeUploadExternal --------

func (b *Bot) uploadFileToThread(ctx context.Context, channel, threadTS, path string) error {
	if strings.TrimSpace(b.cfg.BotToken) == "" {
		return fmt.Errorf("file upload requires a bot_token")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	uploadURL, fileID, err := b.getUploadURL(ctx, filepath.Base(path), len(data))
	if err != nil {
		return err
	}
	if err := b.putUploadBytes(ctx, uploadURL, data); err != nil {
		return err
	}
	return b.completeUpload(ctx, channel, threadTS, fileID, filepath.Base(path))
}

func (b *Bot) getUploadURL(ctx context.Context, filename string, length int) (string, string, error) {
	form := strings.NewReader(fmt.Sprintf("filename=%s&length=%d", url.QueryEscape(filename), length))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://slack.com/api/files.getUploadURLExternal", form)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+b.cfg.BotToken)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	var body struct {
		OK        bool   `json:"ok"`
		UploadURL string `json:"upload_url"`
		FileID    string `json:"file_id"`
		Error     string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", "", err
	}
	if !body.OK || body.UploadURL == "" || body.FileID == "" {
		if body.Error == "" {
			body.Error = resp.Status
		}
		return "", "", fmt.Errorf("files.getUploadURLExternal: %s", body.Error)
	}
	return body.UploadURL, body.FileID, nil
}

func (b *Bot) putUploadBytes(ctx context.Context, uploadURL string, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("upload PUT returned %s", resp.Status)
	}
	return nil
}

func (b *Bot) completeUpload(ctx context.Context, channel, threadTS, fileID, title string) error {
	payload := map[string]interface{}{
		"channel_id": channel,
		"files":      []map[string]string{{"id": fileID, "title": title}},
	}
	if threadTS != "" {
		payload["thread_ts"] = threadTS
	}
	data, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://slack.com/api/files.completeUploadExternal", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.cfg.BotToken)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var body struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return err
	}
	if !body.OK {
		if body.Error == "" {
			body.Error = resp.Status
		}
		return fmt.Errorf("files.completeUploadExternal: %s", body.Error)
	}
	return nil
}
