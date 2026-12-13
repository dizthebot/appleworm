package slackbot

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// DefaultClaudeBin resolves the claude CLI without a hardcoded home: PATH first, then
// ~/.local/bin/claude under the current user's home directory.
func DefaultClaudeBin() string {
	if p, err := exec.LookPath("claude"); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "bin", "claude")
	}
	return "claude"
}

// isCodeCommand reports whether a (mention-stripped) message is a code-edit command.
func isCodeCommand(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	return l == "code" || strings.HasPrefix(l, "code ")
}

// codeAuthorized reports whether a Slack user ID is allowed to run code commands.
// Code commands are remote code execution + auto-commit, so this is a strict allowlist.
func (b *Bot) codeAuthorized(user string) bool {
	if strings.TrimSpace(user) == "" {
		return false
	}
	for _, u := range b.cfg.CodeUserIDs {
		if strings.TrimSpace(u) == user {
			return true
		}
	}
	return false
}

// codeAgentCommand builds the configured repo-touching Slack agent command.
func (b *Bot) codeAgentCommand(ctx context.Context, repo, prompt string) (*exec.Cmd, string, error) {
	provider := strings.ToLower(strings.TrimSpace(b.cfg.CodeProvider))
	if provider == "" {
		provider = "codex"
	}
	model := strings.TrimSpace(b.cfg.CodeModel)

	switch provider {
	case "codex", "openai":
		bin := strings.TrimSpace(b.cfg.CodeCodexBin)
		if bin == "" {
			bin = "codex"
		}
		args := []string{
			"--ask-for-approval", "never",
			"--cd", repo,
			"--sandbox", "workspace-write",
		}
		if model != "" {
			args = append(args, "--model", model)
		}
		args = append(args,
			"exec",
			"--skip-git-repo-check",
			"--color", "never",
			"--ephemeral",
		)
		args = append(args, "-")
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = repo
		cmd.Stdin = strings.NewReader(prompt)
		return cmd, "codex", nil
	case "claude":
		bin := strings.TrimSpace(b.cfg.CodeClaudeBin)
		if bin == "" {
			bin = DefaultClaudeBin()
		}
		args := []string{"--print", "--dangerously-skip-permissions", "--no-session-persistence"}
		if model != "" {
			args = append(args, "--model", model)
		}
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = repo
		cmd.Stdin = strings.NewReader(prompt)
		return cmd, "claude", nil
	default:
		return nil, provider, fmt.Errorf("unsupported APPLEWORM_SLACK_CODE_PROVIDER %q (expected codex or claude)", provider)
	}
}

func codeAgentCoauthor(agentName string) string {
	if strings.EqualFold(strings.TrimSpace(agentName), "claude") {
		return "Claude Fable 5 <noreply@anthropic.com>"
	}
	return "OpenAI Codex <noreply@openai.com>"
}

// handleCodeCommand runs the configured agent in the repo, then stages + commits
// and pushes if a remote exists. It runs in its own goroutine so the socket read
// loop is never blocked by a multi-minute edit.
func (b *Bot) handleCodeCommand(channel, threadTS, user, instruction string) {
	post := func(text string) {
		_ = b.postThreadReply(context.Background(), channel, threadTS, text)
	}
	repo := strings.TrimSpace(b.cfg.CodeRepoDir)
	if repo == "" {
		repo = DefaultRepoRoot()
	}
	if strings.TrimSpace(instruction) == "" {
		post(":no_entry: empty code instruction. Usage: `code <what to change>`")
		return
	}
	timeout := b.cfg.CodeTimeout
	if timeout <= 0 {
		timeout = 12 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	prompt := "You are editing the appleworm repository (the live APPLEWORM hunt loop) on this machine. " +
		"Make the following change surgically and correctly, then stop. Do NOT run git commit or git push, and do " +
		"NOT rebuild binaries or restart the hunt loop yourself; the wrapper handles git AND deploys via a canary " +
		"(it rebuilds appleworm-mem, restarts the loop, verifies it is healthy, and rolls back if it breaks). " +
		"Change requested: " + instruction

	cmd, agentName, err := b.codeAgentCommand(ctx, repo, prompt)
	if err != nil {
		post(":x: " + err.Error())
		return
	}
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		post(fmt.Sprintf(":x: %s run failed: %v\n%s", agentName, err, trimForSlack(errb.String(), 500)))
		return
	}
	summary := trimForSlack(strings.TrimSpace(out.String()), 1200)

	git := func(args ...string) (string, error) {
		full := append([]string{"-C", repo}, args...)
		o, e := exec.Command("git", full...).CombinedOutput()
		return strings.TrimSpace(string(o)), e
	}
	if _, err := git("add", "-A"); err != nil {
		post(":x: git add failed.\n" + summary)
		return
	}
	st, _ := git("status", "--porcelain")
	if st == "" {
		post(fmt.Sprintf(":information_source: %s reported done but made no file changes.\n%s", agentName, summary))
		return
	}
	msg := fmt.Sprintf("slack-agent: %s\n\nRequested by Slack user %s via the code channel.\n\nCo-Authored-By: %s",
		trimForSlack(instruction, 72), user, codeAgentCoauthor(agentName))
	if co, err := git("commit", "-m", msg); err != nil {
		post(":x: git commit failed:\n" + trimForSlack(co, 500))
		return
	}
	hash, _ := git("rev-parse", "--short", "HEAD")
	stat, _ := git("show", "--stat", "--format=", "HEAD")
	push := "(no remote; committed on the M2 working copy)"
	if rem, _ := git("remote"); rem != "" {
		if po, err := git("push"); err != nil {
			push = ":warning: push failed:\n" + trimForSlack(po, 300)
		} else {
			push = "pushed"
		}
	}

	// Canary-deploy when the change touches deploy-relevant files (Go binary deps or the .mjs loop):
	// rebuild appleworm-mem + restart the loop and verify it comes up healthy. The script rolls the live
	// binaries back on failure; we then revert the commit so the source matches the rolled-back state.
	files, _ := git("show", "--format=", "--name-only", "HEAD")
	if strings.Contains(files, ".go") || strings.Contains(files, ".mjs") {
		post(":hourglass_flowing_sand: canary-deploying (rebuild appleworm-mem + restart loop, verify healthy)...")
		cv := exec.CommandContext(context.Background(), "/bin/zsh", repo+"/scripts/canary-restart.sh", "--build")
		cv.Dir = repo
		var cout bytes.Buffer
		cv.Stdout, cv.Stderr = &cout, &cout
		if err := cv.Run(); err != nil {
			rv, _ := git("revert", "--no-edit", "HEAD")
			post(fmt.Sprintf(":rotating_light: committed `%s` but the CANARY FAILED; rolled the loop back AND reverted the commit.\n```\n%s\n```\n%s",
				hash, trimForSlack(cout.String(), 600), trimForSlack(rv, 200)))
			return
		}
		push += " + canary OK (loop healthy)"
	} else {
		push += " (no deploy needed: no .go/.mjs change)"
	}
	post(fmt.Sprintf(":white_check_mark: committed `%s` (%s)\n```\n%s\n```\n%s",
		hash, push, trimForSlack(stat, 700), summary))
}
