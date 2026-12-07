// Command appleworm-slackbot runs the APPLEWORM Slack socket-mode bot standalone. The old Go
// daemon that used to host the bot was retired, so this is the replacement host. It
// answers @-mentions (status/lead/steer/etc.) and, for allowlisted users, runs
// `code <instruction>` to edit + commit (+ push) appleworm via the configured agent.
//
// Build: go build -o bin/appleworm-slackbot ./cmd/slackbot
// Env: SLACK_APP_TOKEN (xapp, socket mode), SLACK_BOT_TOKEN (xoxb, optional — falls back
//
//	to APPLEWORM_SLACK_WEBHOOK for replies), APPLEWORM_SLACK_WEBHOOK, SLACK_ALLOWED_CHANNELS (csv),
//	APPLEWORM_SLACK_CODE_USERS (csv of Slack member IDs allowed to run code), APPLEWORM_SLACK_CODE_REPO,
//	APPLEWORM_SLACK_CODE_PROVIDER=codex|claude, APPLEWORM_CODEX_BIN, APPLEWORM_CLAUDE_BIN.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hazcod/appleworm/internal/slackbot"
)

func env(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func csv(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	repo := env("APPLEWORM_SLACK_CODE_REPO", slackbot.DefaultRepoRoot())
	cfg := slackbot.Config{
		Enabled:             true,
		AppToken:            env("SLACK_APP_TOKEN", ""),
		BotToken:            env("SLACK_BOT_TOKEN", ""),
		WebhookURL:          env("APPLEWORM_SLACK_WEBHOOK", ""),
		AllowedChannelIDs:   csv(env("SLACK_ALLOWED_CHANNELS", "")),
		CodeEnabled:         env("APPLEWORM_SLACK_CODE", "1") == "1",
		CodeUserIDs:         csv(env("APPLEWORM_SLACK_CODE_USERS", "")),
		CodeRepoDir:         repo,
		CodeProvider:        env("APPLEWORM_SLACK_CODE_PROVIDER", "codex"),
		CodeModel:           env("APPLEWORM_SLACK_CODE_MODEL", ""),
		CodeClaudeBin:       env("APPLEWORM_CLAUDE_BIN", "/Users/example/.local/bin/claude"),
		CodeCodexBin:        env("APPLEWORM_CODEX_BIN", "codex"),
		CodeTimeout:         12 * time.Minute,
		LLMAnswersEnabled:   env("APPLEWORM_SLACK_LLM", "0") == "1",
		LLMProvider:         env("APPLEWORM_SLACK_LLM_PROVIDER", "codex"),
		LLMModel:            env("APPLEWORM_SLACK_LLM_MODEL", ""),
		LLMTimeout:          45 * time.Second,
		LLMClaudeBinaryPath: env("APPLEWORM_CLAUDE_BIN", "/Users/example/.local/bin/claude"),
		LLMCodexBinaryPath:  env("APPLEWORM_CODEX_BIN", "codex"),
		// Dashboard data sources: point at the RUNNER repo (where data/learning/findings.jsonl +
		// submissions/ actually live), not the retired daemon tree. Without these the status / lead /
		// submission summaries read empty paths and report "0 submissions / no lead index" even though
		// the runner has real findings (the bug behind the "current submissions? -> 0" answer).
		WorktreeDir:       env("APPLEWORM_SLACK_WORKTREE", repo),
		ResearchRoot:      env("APPLEWORM_SLACK_RESEARCH_ROOT", repo),
		ResearchOutputDir: env("APPLEWORM_SLACK_RESEARCH_OUTPUT", repo),
	}
	// One-shot dashboard probe (no socket, no token needed) — verify what the bot would post.
	if env("APPLEWORM_SLACK_STATUS_ONCE", "") == "1" {
		fmt.Println(slackbot.New(cfg).StatusSummary())
		return
	}
	if cfg.AppToken == "" {
		log.Fatal("appleworm-slackbot: SLACK_APP_TOKEN (xapp-...) required for socket mode")
	}
	log.Printf("appleworm-slackbot: starting; code_enabled=%v authorized_users=%d repo=%s",
		cfg.CodeEnabled, len(cfg.CodeUserIDs), cfg.CodeRepoDir)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	slackbot.New(cfg).Start(ctx)
	<-ctx.Done()
	log.Printf("appleworm-slackbot: shutting down")
}
