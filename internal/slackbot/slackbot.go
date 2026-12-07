package slackbot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/websocket"

	"github.com/hazcod/appleworm/internal/slackfmt"
)

type Config struct {
	Enabled              bool
	AppToken             string
	BotToken             string
	WebhookURL           string
	AllowedChannelIDs    []string
	DaemonName           string
	WorkerCount          int
	MaxParallelHunts     int
	WorktreeDir          string
	ResearchRoot         string
	ResearchOutputDir    string
	SubmissionStagingDir string
	LLMAnswersEnabled    bool
	LLMProvider          string
	LLMModel             string
	LLMTimeout           time.Duration
	LLMMaxBudgetUSD      string
	LLMClaudeBinaryPath  string
	LLMClaudeUseRTK      bool
	LLMCodexBinaryPath   string
	LLMAnswerer          LLMAnswerer

	CodeEnabled   bool
	CodeUserIDs   []string
	CodeRepoDir   string
	CodeProvider  string
	CodeModel     string
	CodeClaudeBin string
	CodeCodexBin  string
	CodeTimeout   time.Duration
}

// DefaultRepoRoot resolves the repo root for slackbot fallbacks.
// It prefers APPLEWORM_ROOT, then the binary's parent repo layout, then cwd.
func DefaultRepoRoot() string {
	if root := strings.TrimSpace(os.Getenv("APPLEWORM_ROOT")); root != "" {
		return root
	}
	if exe, err := os.Executable(); err == nil {
		if root := filepath.Clean(filepath.Join(filepath.Dir(exe), "..")); root != "" {
			return root
		}
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return "."
}

type Bot struct {
	cfg     Config
	allowed map[string]bool
	client  *http.Client
}

type LLMAnswerer func(ctx context.Context, question string, snapshot map[string]string) (string, error)

func New(cfg Config) *Bot {
	allowed := map[string]bool{}
	for _, channel := range cfg.AllowedChannelIDs {
		channel = strings.TrimSpace(channel)
		if channel != "" {
			allowed[channel] = true
		}
	}
	return &Bot{
		cfg:     cfg,
		allowed: allowed,
		client:  &http.Client{Timeout: 15 * time.Second},
	}
}

func (b *Bot) Start(ctx context.Context) {
	if !b.cfg.Enabled {
		return
	}
	if strings.TrimSpace(b.cfg.AppToken) == "" {
		log.Printf("Slack bot enabled but app_token is missing; app mentions disabled")
		return
	}
	if strings.TrimSpace(b.cfg.BotToken) == "" && strings.TrimSpace(b.cfg.WebhookURL) == "" {
		log.Printf("Slack bot enabled but no bot_token or webhook is configured; app mentions disabled")
		return
	}
	go b.run(ctx)
}

func (b *Bot) run(ctx context.Context) {
	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		if err := b.connect(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Slack Socket Mode disconnected: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

func (b *Bot) connect(ctx context.Context) error {
	socketURL, err := b.openSocketURL(ctx)
	if err != nil {
		return err
	}
	ws, err := websocket.Dial(socketURL, "", "https://api.slack.com/")
	if err != nil {
		return err
	}
	defer ws.Close()
	log.Printf("Slack Socket Mode connected for app mentions")

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		var envelope socketEnvelope
		if err := websocket.JSON.Receive(ws, &envelope); err != nil {
			return err
		}
		if envelope.EnvelopeID != "" {
			_ = websocket.JSON.Send(ws, map[string]string{"envelope_id": envelope.EnvelopeID})
		}
		b.handleEnvelope(ctx, envelope)
	}
}

func (b *Bot) openSocketURL(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://slack.com/api/apps.connections.open", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+b.cfg.AppToken)
	resp, err := b.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body struct {
		OK    bool   `json:"ok"`
		URL   string `json:"url"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", err
	}
	if !body.OK || body.URL == "" {
		if body.Error == "" {
			body.Error = resp.Status
		}
		return "", fmt.Errorf("apps.connections.open failed: %s", body.Error)
	}
	return body.URL, nil
}

func (b *Bot) handleEnvelope(ctx context.Context, envelope socketEnvelope) {
	if envelope.Type != "events_api" || envelope.Payload.Event.Type != "app_mention" {
		return
	}
	event := envelope.Payload.Event
	if len(b.allowed) > 0 && !b.allowed[event.Channel] {
		log.Printf("Slack app mention ignored: channel %s not allowed", event.Channel)
		return
	}
	log.Printf("Slack app mention received: channel=%s user=%s thread=%s text=%q", event.Channel, event.User, event.threadTS(), trimForSlack(stripSlackMentions(event.Text), 140))
	stripped := strings.TrimSpace(stripSlackMentions(event.Text))
	if strings.EqualFold(stripped, "whoami") {
		_ = b.postThreadReply(ctx, event.Channel, event.threadTS(), "Your Slack user ID: "+event.User)
		return
	}
	if b.cfg.CodeEnabled && isCodeCommand(stripped) {
		if !b.codeAuthorized(event.User) {
			_ = b.postThreadReply(ctx, event.Channel, event.threadTS(), ":no_entry: not authorized for code commands. Your Slack user ID is "+event.User+". Ask the operator to allow it.")
			return
		}
		_ = b.postThreadReply(ctx, event.Channel, event.threadTS(), ":hammer_and_wrench: on it. Editing appleworm; will post the commit and diff when done.")
		go b.handleCodeCommand(event.Channel, event.threadTS(), event.User, strings.TrimSpace(stripped[4:]))
		return
	}
	if b.cfg.CodeEnabled && isFileCommand(stripped) {
		if !b.codeAuthorized(event.User) {
			_ = b.postThreadReply(ctx, event.Channel, event.threadTS(), ":no_entry: not authorized for file commands. Your Slack user ID is "+event.User+".")
			return
		}
		go b.handleFileCommand(event.Channel, event.threadTS(), event.User, stripped)
		return
	}
	// Authorized operator, free-form (non-shortcut) request → run a FULL Claude agent in the repo, as if
	// the operator ran `claude` in that directory (do anything). Dashboard shortcuts (status / leads /
	// resources / variants / clusters / improvements / help / steer) still short-circuit below for
	// instant structured replies. Non-operators fall through to the read-only answerer.
	lowerStripped := strings.ToLower(stripped)
	if b.cfg.CodeEnabled && b.codeAuthorized(event.User) && stripped != "" &&
		!shouldUseStructuredReply(lowerStripped) &&
		!isExplicitSlackCommand(lowerStripped) && !strings.HasPrefix(lowerStripped, "steer") {
		log.Printf("Slack agent request: user=%s task=%q", event.User, trimForSlack(stripped, 140))
		go b.handleAgentCommand(event.Channel, event.threadTS(), event.User, stripped)
		return
	}
	reply := b.answerMentionWithContext(ctx, event.Text, event.User)
	if err := b.postThreadReply(ctx, event.Channel, event.threadTS(), reply); err != nil {
		log.Printf("Slack app mention reply failed: %v", err)
	} else {
		log.Printf("Slack app mention reply posted: channel=%s thread=%s", event.Channel, event.threadTS())
	}
}

func (b *Bot) answerMention(text, user string) string {
	return b.answerMentionWithContext(context.Background(), text, user)
}

func (b *Bot) answerMentionWithContext(ctx context.Context, text, user string) string {
	raw := stripSlackMentions(text)
	lower := strings.ToLower(raw)
	if reply, ok := b.handleSteering(raw, lower, user); ok {
		return reply
	}
	if reply, ok := b.handlePriorityIntel(raw, lower, user); ok {
		return reply
	}
	if strings.Contains(lower, "help") {
		return b.helpSummary()
	}
	if b.shouldUseLLMAnswer(raw, lower) {
		if reply, ok := b.answerWithLLM(ctx, raw); ok {
			return reply
		}
	}
	switch {
	case strings.Contains(lower, "improvement"), strings.Contains(lower, "policy"):
		return b.improvementSummary()
	case isResourceQuestion(lower):
		return b.resourceSummary()
	case isClusterQuestion(lower):
		return b.clusterSummary()
	case isLeadQuestion(lower):
		return b.leadSummary(lower)
	case strings.Contains(lower, "variant") || strings.Contains(lower, "cve"):
		return b.variantSummary()
	case strings.Contains(lower, "health"), strings.Contains(lower, "status"), lower == "":
		return b.statusSummary()
	default:
		return b.statusSummary() + "\n\nUse `steer <directive>` to change next-cycle LLM focus within ASB/local scope."
	}
}

func (b *Bot) helpSummary() string {
	return "*APPLEWORM Slack* — for authorized operators I run the configured agent in the repo: just ask in plain language and I'll do it (analyze, edit, run commands, fetch, zip).\n*Shortcuts:* `status` · `leads` · `submissions` · `resources` · `improvements` · `get <path>` · `zip <path...>` · `code <change>` (edit+commit+canary) · `whoami` · `steer <directive>` · `help`."
}

func (b *Bot) shouldUseLLMAnswer(raw, lower string) bool {
	if !b.cfg.LLMAnswersEnabled {
		return false
	}
	text := strings.TrimSpace(lower)
	if text == "" || isExplicitSlackCommand(text) {
		return false
	}
	if strings.Contains(raw, "?") {
		return true
	}
	return startsWithAnyLocal(text, []string{
		"what ", "whats ", "what's ", "why ", "how ", "where ", "which ",
		"can ", "could ", "should ", "is ", "are ", "do ", "does ",
		"tell me ", "show me ", "explain ", "latest ", "best ",
	})
}

func isExplicitSlackCommand(lower string) bool {
	fields := strings.Fields(strings.TrimSpace(lower))
	if len(fields) == 0 {
		return false
	}
	command := strings.Trim(fields[0], " :.,!?")
	switch command {
	case "status", "health", "resource", "resources", "variants", "variant", "cve", "improvement", "improvements", "policy", "lead", "leads", "cluster", "clusters", "chain", "chains", "help":
		return true
	default:
		return false
	}
}

func shouldUseStructuredReply(lower string) bool {
	return isResourceQuestion(lower) ||
		isClusterQuestion(lower) ||
		isLeadQuestion(lower) ||
		strings.Contains(lower, "variant") ||
		strings.Contains(lower, "cve") ||
		strings.Contains(lower, "improvement") ||
		strings.Contains(lower, "policy") ||
		strings.Contains(lower, "health") ||
		strings.Contains(lower, "status")
}

func startsWithAnyLocal(s string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func (b *Bot) answerWithLLM(ctx context.Context, question string) (string, bool) {
	snapshot := b.llmSnapshot()
	if snapshot["status"] == "" {
		return "", false
	}
	answerer := b.cfg.LLMAnswerer
	if answerer == nil {
		answerer = b.runConfiguredLLMAnswerer
	}
	answer, err := answerer(ctx, question, snapshot)
	if err != nil {
		log.Printf("Slack LLM answer failed: %v", err)
		return "", false
	}
	answer = normalizeLLMAnswer(answer)
	if answer == "" {
		return "", false
	}
	return slackfmt.Normalize(answer), true
}

func (b *Bot) llmSnapshot() map[string]string {
	return map[string]string{
		"generated_at": time.Now().Format(time.RFC3339),
		"status":       b.statusSummary(),
		"resources":    b.resourceSummary(),
		"lead_latest":  b.leadSummary("latest"),
		"lead_best":    b.leadSummary("best"),
		"clusters":     b.clusterSummary(),
		"variants":     b.variantSummary(),
		"improvements": b.improvementSummary(),
		"steering":     b.currentSteeringLine(),
	}
}

func (b *Bot) runConfiguredLLMAnswerer(ctx context.Context, question string, snapshot map[string]string) (string, error) {
	timeout := b.cfg.LLMTimeout
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	llmCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	provider := strings.ToLower(strings.TrimSpace(b.cfg.LLMProvider))
	if provider == "" {
		provider = "codex"
	}
	prompt := slackLLMPrompt(question, snapshot)
	switch provider {
	case "claude":
		return b.runClaudeLLMAnswer(llmCtx, prompt)
	case "codex":
		return b.runCodexLLMAnswer(llmCtx, prompt)
	default:
		return "", fmt.Errorf("unsupported Slack LLM provider %q", provider)
	}
}

func (b *Bot) runClaudeLLMAnswer(ctx context.Context, prompt string) (string, error) {
	baseArgs := []string{
		"--print",
		"--bare",
		"--no-session-persistence",
		"--permission-mode", "dontAsk",
		"--output-format", "text",
		"--max-budget-usd", emptyDefault(b.cfg.LLMMaxBudgetUSD, "0.03"),
		"--disallowedTools", "Bash,Read,Grep,Glob,Edit,Write,NotebookEdit,WebFetch,WebSearch,TodoWrite,Task",
	}
	if model := strings.TrimSpace(b.cfg.LLMModel); model != "" {
		baseArgs = append(baseArgs, "--model", model)
	}

	binary := strings.TrimSpace(b.cfg.LLMClaudeBinaryPath)
	args := baseArgs
	if b.cfg.LLMClaudeUseRTK {
		binary = "rtk"
		args = append([]string{"proxy", "claude"}, baseArgs...)
	}
	if binary == "" {
		binary = "claude"
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdin = strings.NewReader(prompt)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s failed: %w: %s", binary, err, trimForSlack(stderr.String(), 300))
	}
	return string(output), nil
}

func (b *Bot) runCodexLLMAnswer(ctx context.Context, prompt string) (string, error) {
	binary := strings.TrimSpace(b.cfg.LLMCodexBinaryPath)
	if binary == "" {
		binary = "/Applications/Codex.app/Contents/Resources/codex"
	}
	workDir, err := os.MkdirTemp("", "appleworm-slack-llm-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(workDir)
	last, err := os.CreateTemp("", "appleworm-slack-llm-last-*.txt")
	if err != nil {
		return "", err
	}
	lastPath := last.Name()
	_ = last.Close()
	defer os.Remove(lastPath)

	args := []string{
		"exec",
		"--ignore-user-config",
		"--ignore-rules",
		"--skip-git-repo-check",
		"--ephemeral",
		"--cd", workDir,
		"--sandbox", "read-only",
		"--output-last-message", lastPath,
		"--color", "never",
	}
	if model := strings.TrimSpace(b.cfg.LLMModel); model != "" {
		args = append(args, "--model", model)
	}
	args = append(args, "-")

	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdin = strings.NewReader(prompt)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err != nil {
		return "", fmt.Errorf("%s failed: %w: %s", binary, err, trimForSlack(stderr.String(), 300))
	}
	if data, readErr := os.ReadFile(lastPath); readErr == nil && strings.TrimSpace(string(data)) != "" {
		return string(data), nil
	}
	return stdout.String(), nil
}

func slackLLMPrompt(question string, snapshot map[string]string) string {
	data, _ := json.MarshalIndent(snapshot, "", "  ")
	return fmt.Sprintf(`You answer Slack questions about the local APPLEWORM Apple Security Bounty research daemon.

Rules:
- Answer only from the APPLEWORM snapshot below.
- Do not use tools, commands, files, web, memory, or repository context.
- If the snapshot lacks the requested fact, say "Unknown from current APPLEWORM snapshot" and name the closest available command.
- Never reveal tokens, Slack webhooks, API keys, or unrelated file contents.
- Keep the answer under 8 short Slack lines.
- Use Slack mrkdwn: *bold* and backticks; no markdown tables.
- Stay within authorized local Apple Security Bounty research scope.

Question:
%s

APPLEWORM snapshot JSON:
%s
`, redactSecrets(strings.TrimSpace(question)), redactSecrets(string(data)))
}

func normalizeLLMAnswer(answer string) string {
	answer = strings.TrimSpace(redactSecrets(answer))
	answer = strings.TrimPrefix(answer, "```text")
	answer = strings.TrimPrefix(answer, "```")
	answer = strings.TrimSuffix(answer, "```")
	answer = strings.TrimSpace(answer)
	return trimForSlack(answer, 2400)
}

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`xapp-[A-Za-z0-9-]+`),
	regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]+`),
	regexp.MustCompile(`https://hooks\.slack\.com/services/\S+`),
}

func redactSecrets(value string) string {
	for _, pattern := range secretPatterns {
		value = pattern.ReplaceAllString(value, "[redacted]")
	}
	return value
}

// fileAge returns how long ago a file was last modified, ok=false if it does not exist.
func fileAge(p string) (time.Duration, bool) {
	fi, err := os.Stat(p)
	if err != nil {
		return 0, false
	}
	return time.Since(fi.ModTime()), true
}

// humanDur formats a duration compactly (12s / 4m / 2.1h).
func humanDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%.1fh", d.Hours())
	}
}

// summarizeRunnerHunt reports the mjs runner's live activity from the learning-ledger recency (the
// runner appends an outcome every cycle), replacing the stale daemon Temporal-coverage log line.
func summarizeRunnerHunt(repo string) string {
	learn := filepath.Join(repo, "data", "learning")
	findN, _ := ledgerSummary(filepath.Join(learn, "findings.jsonl"))
	cursorN, hasCursor := readIntFile(filepath.Join(learn, "findings.jsonl.slack_cursor"))
	if !hasCursor {
		cursorN = 0
	}
	pending := findN - cursorN
	if pending < 0 {
		pending = 0
	}
	findingLine := fmt.Sprintf("to-triage findings `%d`", pending)
	if age, ok := fileAge(filepath.Join(learn, "outcomes.jsonl")); ok {
		state := "active"
		if age > 30*time.Minute {
			state = "quiet"
		}
		return fmt.Sprintf("%s · last attempt %s ago · %s", state, humanDur(age), findingLine)
	}
	if findN > 0 {
		return fmt.Sprintf("%s (no recent attempt ledger)", findingLine)
	}
	return "no hunt activity recorded yet"
}

// runnerResourceLine reports runner frontier agent processes from live ps plus
// MLX's separate local-advisory status. Claude/Codex zero means no frontier
// child process is in-flight at this sample, not that the hunter is dead.
func runnerResourceLine(worktree string) string {
	a := countAgentProcesses()
	return fmt.Sprintf("frontier in-flight: claude `%d` · codex `%d`; MLX advisory: %s", a.ClaudeRTK, a.Codex, mlxResourceLine(worktree))
}

// StatusSummary renders the dashboard once. Exported for the standalone APPLEWORM_SLACK_STATUS_ONCE probe.
func (b *Bot) StatusSummary() string { return b.statusSummary() }

func (b *Bot) statusSummary() string {
	proc := liveHunterProcess()
	processLine := "not running"
	if proc.PID != "" {
		processLine = fmt.Sprintf("running, PID `%s`, uptime `%s`", proc.PID, strings.TrimSpace(proc.Elapsed))
	}

	// Every line is sourced from the RUNNER's live state (ledger recency, live ps, on-disk artifacts),
	// NOT the stale daemon.log. Dropped as daemon-only/misleading: Temporal, Last-improvement, Issues.
	// Resources is live agent-process counts; Variants shows only when a real plan exists.
	hunt := summarizeRunnerHunt(b.cfg.WorktreeDir)
	leads := b.dashboardLeadSummary()
	submissions := summarizeSubmissions(filepath.Join(b.cfg.ResearchRoot, "submissions"), b.cfg.SubmissionStagingDir)
	variants := summarizeLiveVariantSummary(b.cfg.WorktreeDir, false)
	steering := b.currentSteeringLine()

	lines := []string{
		"*APPLEWORM dashboard*",
		fmt.Sprintf("🟢 *Hunter:* %s · Disk %s", processLine, summarizeDisk(b.cfg.WorktreeDir)),
		fmt.Sprintf("🎯 *Hunt:* %s", hunt),
		fmt.Sprintf("🧮 *Resources:* %s", runnerResourceLine(b.cfg.WorktreeDir)),
		fmt.Sprintf("🧭 *Leads:* %s", leads),
	}
	if variants != "" && !strings.Contains(strings.ToLower(variants), "no variant plan") {
		lines = append(lines, fmt.Sprintf("🧬 *Variants:* %s", variants))
	}
	lines = append(lines,
		fmt.Sprintf("📦 *Submissions:* %s", submissions),
		fmt.Sprintf("🎛 *Steering:* %s", steering),
		"💬 *Commands:* `status` · `leads` · `submissions` · `get <path>` · `zip <path…>` · `code <change>` (operator) · `help`",
	)
	return slackfmt.Normalize(strings.Join(lines, "\n"))
}

func (b *Bot) currentDaemonLogLines() []string {
	logPath := filepath.Join(b.cfg.WorktreeDir, "logs", "daemon.log")
	lines := readLogLines(logPath)
	startIndex := lastIndexContaining(lines, "APPLEWORM Autonomous Daemon started successfully")
	if startIndex >= 0 {
		return lines[startIndex:]
	}
	return lines
}

func isResourceQuestion(lower string) bool {
	return containsAnyLocal(lower, []string{
		"resource", "usage", "concurrent", "parallel", "workers", "worker",
		"memory", "ram", "cpu", "disk", "how many leads", "how many hunts",
	})
}

func isLeadQuestion(lower string) bool {
	return containsAnyLocal(lower, []string{
		"lead", "finding", "findings", "what are we working on", "working on",
	})
}

func isClusterQuestion(lower string) bool {
	return containsAnyLocal(lower, []string{
		"cluster", "clusters", "chain", "chains", "combine", "combined", "correlate", "correlation",
		"huge payout", "large payout", "big payout", "payout path", "payout paths",
	})
}

func (b *Bot) leadSummary(lower string) string {
	mode := "latest"
	if containsAnyLocal(lower, []string{"best", "top", "highest", "promising", "priority"}) {
		mode = "best"
	}
	if summary, ok := b.liveLeadSummary(mode); ok {
		return summary
	}
	if finding, ok := selectFindingLead(latestFindingsPath(b.cfg.ResearchOutputDir), mode); ok {
		return slackfmt.Normalize(formatFindingLead(finding, mode))
	}
	if lead, ok := selectIndexedLead(filepath.Join(b.cfg.ResearchOutputDir, "state", "lead_index.json"), mode); ok {
		return slackfmt.Normalize(formatIndexedLead(lead, mode))
	}
	return "*APPLEWORM lead*\nNo actionable lead found yet."
}

type liveYieldLead struct {
	Kind             string  `json:"kind"`
	Priority         int     `json:"priority"`
	LeadKey          string  `json:"lead_key"`
	CueID            string  `json:"cue_id"`
	PackageDir       string  `json:"package_dir"`
	RewardCeilingUSD int     `json:"reward_ceiling_usd"`
	ExpectedValue    float64 `json:"expected_value"`
	Skill            string  `json:"skill"`
	Why              string  `json:"why"`
	RequiredArtifact string  `json:"required_artifact"`
}

type liveHotTarget struct {
	Key    string `json:"key"`
	Score  int    `json:"score"`
	Budget string `json:"budget"`
	Target struct {
		Boundary string `json:"boundary"`
		Parser   string `json:"parser"`
		Format   string `json:"format"`
		Class    string `json:"class"`
		Method   string `json:"method"`
	} `json:"target"`
}

func (b *Bot) liveLeadQueues(limit string) ([]liveYieldLead, []liveHotTarget, bool) {
	root := strings.TrimSpace(b.cfg.WorktreeDir)
	if root == "" {
		return nil, nil, false
	}
	mem := filepath.Join(root, "bin", "appleworm-mem")
	if _, err := os.Stat(mem); err != nil {
		return nil, nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	var yields []liveYieldLead
	if out, err := runAPPLEWORMMemJSON(ctx, root, mem, "yield-plan", "next", "-json", "-n", limit, "-package-root", "submissions", "-autonomous"); err == nil {
		_ = json.Unmarshal(out, &yields)
	}
	var hot []liveHotTarget
	if out, err := runAPPLEWORMMemJSON(ctx, root, mem, "hot-targets", "-json", "-n", limit); err == nil {
		_ = json.Unmarshal(out, &hot)
	}
	return yields, hot, len(yields) > 0 || len(hot) > 0
}

func (b *Bot) dashboardLeadSummary() string {
	yields, hot, ok := b.liveLeadQueues("5")
	if ok {
		if len(yields) > 0 {
			names := make([]string, 0, 3)
			for _, row := range limitLiveYieldLeads(yields, 3) {
				name := firstNonEmptySlack(row.LeadKey, row.CueID, row.PackageDir, row.Kind)
				if name == "" {
					continue
				}
				names = append(names, fmt.Sprintf("`%s` %s", row.Kind, trimForSlack(name, 58)))
			}
			if len(names) == 0 {
				names = append(names, "none selected yet")
			}
			return fmt.Sprintf("to-triage now `%d` shown; top %s", len(yields), strings.Join(names, ", "))
		}
		names := make([]string, 0, 3)
		for _, row := range limitLiveHotTargets(hot, 3) {
			target := strings.TrimSpace(strings.Join(nonEmptyStrings(row.Target.Boundary, row.Target.Parser, row.Target.Format), " / "))
			names = append(names, fmt.Sprintf("hot `%d` %s", row.Score, trimForSlack(firstNonEmptySlack(target, row.Key), 58)))
		}
		if len(names) == 0 {
			names = append(names, "none selected yet")
		}
		return fmt.Sprintf("to-triage parser targets `%d`; top %s", len(hot), strings.Join(names, ", "))
	}
	return summarizeLeads(filepath.Join(b.cfg.ResearchOutputDir, "state", "lead_index.json"))
}

func (b *Bot) liveLeadSummary(mode string) (string, bool) {
	yields, hot, ok := b.liveLeadQueues("5")
	if !ok {
		return "", false
	}

	title := "*APPLEWORM current leads*"
	if mode == "best" {
		title = "*APPLEWORM best current leads*"
	}
	lines := []string{title}
	if len(yields) > 0 {
		lines = append(lines, "*Yield queue:*")
		for _, row := range limitLiveYieldLeads(yields, 3) {
			name := firstNonEmptySlack(row.LeadKey, row.CueID, row.PackageDir, row.Kind)
			reward := ""
			if row.RewardCeilingUSD > 0 {
				reward = fmt.Sprintf(" · reward `$%d`", row.RewardCeilingUSD)
			}
			lines = append(lines, fmt.Sprintf("- `%s` %s%s · skill `%s`", row.Kind, trimForSlack(name, 76), reward, firstNonEmptySlack(row.Skill, "n/a")))
			if row.RequiredArtifact != "" {
				lines = append(lines, fmt.Sprintf("  Need: %s", trimForSlack(row.RequiredArtifact, 140)))
			}
		}
	}
	if len(hot) > 0 {
		lines = append(lines, "*Hot parser queue:*")
		for _, row := range limitLiveHotTargets(hot, 3) {
			target := strings.TrimSpace(strings.Join(nonEmptyStrings(row.Target.Boundary, row.Target.Parser, row.Target.Format), " / "))
			lines = append(lines, fmt.Sprintf("- `%d` %s · %s · `%s`", row.Score, trimForSlack(firstNonEmptySlack(target, row.Key), 96), firstNonEmptySlack(row.Budget, "open"), trimForSlack(row.Key, 64)))
		}
	}
	return slackfmt.Normalize(strings.Join(lines, "\n")), true
}

func runAPPLEWORMMemJSON(ctx context.Context, dir, mem string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, mem, args...)
	cmd.Dir = dir
	return cmd.Output()
}

func firstNonEmptySlack(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func nonEmptyStrings(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			out = append(out, strings.TrimSpace(value))
		}
	}
	return out
}

func limitLiveYieldLeads(values []liveYieldLead, max int) []liveYieldLead {
	if len(values) <= max {
		return values
	}
	return values[:max]
}

func limitLiveHotTargets(values []liveHotTarget, max int) []liveHotTarget {
	if len(values) <= max {
		return values
	}
	return values[:max]
}

func (b *Bot) clusterSummary() string {
	path := filepath.Join(b.cfg.ResearchOutputDir, "state", "lead_index.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return "*APPLEWORM lead clusters*\nNo lead clusters (a daemon-only artifact the runner does not generate). Use `leads` for live to-triage work."
	}
	var idx leadIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return "*APPLEWORM lead clusters*\nLead index is unparseable."
	}
	clusters := append([]leadCluster{}, idx.Clusters...)
	if len(clusters) == 0 {
		return "*APPLEWORM lead clusters*\nNo clusters built yet. Next coverage snapshot will rebuild the lead index."
	}
	sort.SliceStable(clusters, func(i, j int) bool {
		if clusters[i].PriorityScore != clusters[j].PriorityScore {
			return clusters[i].PriorityScore > clusters[j].PriorityScore
		}
		return clusters[i].LeadCount > clusters[j].LeadCount
	})
	lines := []string{"*APPLEWORM lead clusters*"}
	for _, cluster := range limitClusters(clusters, 4) {
		topLead := "none selected"
		if len(cluster.LeadTitles) > 0 {
			topLead = trimForSlack(cluster.LeadTitles[0], 72)
		}
		blocked := ""
		if cluster.BlockedCount > 0 {
			blocked = fmt.Sprintf(" · blocked `%d` user/hw `%d`", cluster.BlockedCount, cluster.UserBlockedCount)
		}
		lines = append(lines,
			fmt.Sprintf("🧬 *%s* · payout `%s` · score `%d` · leads `%d` · `%s`%s",
				trimForSlack(cluster.Topic, 64), emptyDefault(cluster.PayoutTier, "unknown"), cluster.PriorityScore, cluster.LeadCount, emptyDefault(cluster.Status, "unknown"), blocked),
			fmt.Sprintf("   Top: `%s`", topLead),
			fmt.Sprintf("   Why: %s", emptyJoin(limitStrings(cluster.Reasons, 3))))
	}
	return slackfmt.Normalize(strings.Join(lines, "\n"))
}

func (b *Bot) resourceSummary() string {
	// Runner-native: the live system is the hunter loop, not a daemon. Report HOST CPU/memory
	// plus the runner's hunt stats (active/started/limit/workers) and live agent counts.
	agents := countAgentProcesses()
	return slackfmt.Normalize(strings.Join([]string{
		"*APPLEWORM resource usage*",
		fmt.Sprintf("🧠 *CPU:* %s", hostLoadLine()),
		fmt.Sprintf("💾 *Memory:* %s", hostMemoryLine()),
		"🎯 *Hunt:* " + b.resourceSummaryLine(b.currentDaemonLogLines()),
		fmt.Sprintf("🤖 *Frontier in-flight:* claude `%d` · codex `%d` (live hunt cycles)", agents.ClaudeRTK, agents.Codex),
		fmt.Sprintf("🧠 *MLX advisory:* %s", mlxResourceLine(b.cfg.WorktreeDir)),
		fmt.Sprintf("💽 *Disk:* %s", summarizeDisk(b.cfg.WorktreeDir)),
	}, "\n"))
}

// hostLoadLine reports the host 1-minute load average (the live system is the runner, not a daemon).
func hostLoadLine() string {
	out, err := exec.Command("sysctl", "-n", "vm.loadavg").Output()
	if err != nil {
		return "load unknown"
	}
	fields := strings.Fields(strings.Trim(strings.TrimSpace(string(out)), "{} "))
	if len(fields) >= 1 {
		return fmt.Sprintf("load `%s`", fields[0])
	}
	return "load unknown"
}

// hostMemoryLine reports approximate host free memory from vm_stat.
func hostMemoryLine() string {
	out, err := exec.Command("vm_stat").Output()
	if err != nil {
		return "unknown"
	}
	var pageSize int64 = 4096
	var freePages, inactivePages int64
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "page size of") {
			if n := extractInt(line); n > 0 {
				pageSize = n
			}
		} else if strings.HasPrefix(line, "Pages free:") {
			freePages = extractInt(line)
		} else if strings.HasPrefix(line, "Pages inactive:") {
			inactivePages = extractInt(line)
		}
	}
	if freePages == 0 && inactivePages == 0 {
		return "unknown"
	}
	freeGB := float64((freePages+inactivePages)*pageSize) / (1024 * 1024 * 1024)
	return fmt.Sprintf("free `%.1fGB`", freeGB)
}

func extractInt(s string) int64 {
	var digits strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		} else if digits.Len() > 0 {
			break
		}
	}
	n, _ := strconv.ParseInt(digits.String(), 10, 64)
	return n
}

// liveHunterProcess detects the live runner (node runner/hunt-orchestrator.mjs) for the dashboard,
// replacing the retired daemon-process check.
func liveHunterProcess() daemonProcess {
	out, err := exec.Command("ps", "ax", "-o", "pid=,etime=,pcpu=,pmem=,rss=,command=").Output()
	if err != nil {
		return daemonProcess{}
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if (!strings.Contains(line, "hunt-orchestrator.mjs") && !strings.Contains(line, "hunt-claude.mjs")) || strings.Contains(line, "grep") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		rssKB, _ := strconv.ParseInt(fields[4], 10, 64)
		return daemonProcess{PID: fields[0], Elapsed: fields[1], CPU: fields[2], Mem: fields[3], RSSKB: rssKB, Command: strings.Join(fields[5:], " ")}
	}
	return daemonProcess{}
}

func (b *Bot) resourceSummaryLine(lines []string) string {
	stats := summarizeRuntimeHunts(lines, summarizeCoverageFile(b.cfg.ResearchOutputDir))
	agents := countAgentProcesses()
	resource := readResourceStatus(filepath.Join(b.cfg.ResearchOutputDir, "state", "resource_status.json"))
	return fmt.Sprintf("active `%d` · started `%d/%d` · limit `%s` · workers `%s` · frontier codex `%d` claude `%d` · MLX `%s` · pressure `%s`",
		stats.ActiveCells,
		stats.StartedCells,
		stats.PlannedCells,
		numberOrUnknown(b.cfg.MaxParallelHunts),
		numberOrUnknown(b.cfg.WorkerCount),
		agents.Codex,
		agents.ClaudeRTK,
		mlxResourceState(b.cfg.WorktreeDir),
		emptyDefault(resource.Pressure, "unknown"))
}

func (b *Bot) variantSummary() string {
	return slackfmt.Normalize("*APPLEWORM variants*\n" + summarizeLiveVariantSummary(b.cfg.WorktreeDir, true))
}

type appleCVESummary struct {
	Rows     int            `json:"rows"`
	Statuses map[string]int `json:"statuses"`
	Products map[string]int `json:"products"`
}

type appleCVERow struct {
	CVEID     string `json:"cve_id"`
	Product   string `json:"product"`
	Version   string `json:"version"`
	Component string `json:"component"`
	Status    string `json:"status"`
	Priority  int    `json:"priority"`
	LeadKey   string `json:"lead_key"`
	Impact    string `json:"impact"`
}

func summarizeLiveVariantSummary(worktree string, verbose bool) string {
	mem := filepath.Join(worktree, "bin", "appleworm-mem")
	if _, err := os.Stat(mem); err != nil {
		return summarizeVariantPlan(filepath.Join(worktree, "data", "variant-hunting", "latest-plan.json"))
	}

	var summary appleCVESummary
	if err := runAPPLEWORMMemJSONInto(worktree, mem, []string{"apple-cves", "summary", "-json"}, &summary); err != nil || summary.Rows == 0 {
		return summarizeVariantPlan(filepath.Join(worktree, "data", "variant-hunting", "latest-plan.json"))
	}

	var top []appleCVERow
	_ = runAPPLEWORMMemJSONInto(worktree, mem, []string{"apple-cves", "matrix", "-json", "-status", "all", "-n", "6"}, &top)
	var needsDiff []appleCVERow
	_ = runAPPLEWORMMemJSONInto(worktree, mem, []string{"apple-cves", "leads", "-json", "-product", "all", "-status", "needs-diff", "-n", "6", "-include-blocked"}, &needsDiff)

	statusLine := fmt.Sprintf("rows `%d` · unmapped `%d` · needs-diff `%d` · diffed `%d` · covered `%d` · deferred `%d`",
		summary.Rows,
		summary.Statuses["unmapped"],
		summary.Statuses["needs-diff"],
		summary.Statuses["diffed"],
		summary.Statuses["covered"],
		summary.Statuses["deferred"],
	)
	refresh := lastVariantRefreshLine(worktree)
	if refresh != "" {
		statusLine += " · refresh `" + trimForSlack(refresh, 90) + "`"
	}
	if summary.Statuses["needs-diff"] > 0 && len(needsDiff) == 0 {
		statusLine += " · WARN needs-diff count emits no leads"
	}
	if !verbose {
		return statusLine
	}

	rows := make([]string, 0, len(top))
	if len(needsDiff) > 0 {
		rows = append(rows, "*Top needs-diff leads:*")
		for i, r := range needsDiff {
			if i == 3 {
				break
			}
			label := strings.TrimSpace(strings.Join([]string{r.CVEID, r.Product, r.Version, r.Component}, " "))
			if label == "" {
				label = r.LeadKey
			}
			rows = append(rows, fmt.Sprintf("%d. `%s` p%d — %s", i+1, trimForSlack(label, 70), r.Priority, trimForSlack(r.Impact, 90)))
		}
	}
	rows = append(rows, "*Top overall backlog:*")
	for i, r := range top {
		label := strings.TrimSpace(strings.Join([]string{r.CVEID, r.Product, r.Version, r.Component}, " "))
		if label == "" {
			label = r.LeadKey
		}
		rows = append(rows, fmt.Sprintf("%d. `%s` status `%s` p%d — %s", i+1, trimForSlack(label, 70), r.Status, r.Priority, trimForSlack(r.Impact, 90)))
	}
	if len(rows) == 0 {
		rows = append(rows, "none")
	}
	return statusLine + "\nTop CVE/variant backlog:\n" + strings.Join(rows, "\n")
}

func runAPPLEWORMMemJSONInto(worktree, mem string, args []string, out any) error {
	cmd := exec.Command(mem, args...)
	cmd.Dir = worktree
	data, err := cmd.Output()
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(data)) == "null" || strings.TrimSpace(string(data)) == "" {
		return nil
	}
	return json.Unmarshal(data, out)
}

type daemonProcess struct {
	PID     string
	Elapsed string
	CPU     string
	Mem     string
	RSSKB   int64
	Command string
}

type runtimeHuntStats struct {
	PlannedCells   int
	StartedCells   int
	CompletedCells int
	ActiveCells    int
}

type agentProcessCounts struct {
	Codex     int
	ClaudeRTK int
}

type resourceStatus struct {
	CheckedAt       string `json:"checked_at"`
	FreeGB          int64  `json:"free_gb"`
	TotalGB         int64  `json:"total_gb"`
	Pressure        string `json:"pressure"`
	ShouldStartJobs bool   `json:"should_start_jobs"`
	CleanupRequired bool   `json:"cleanup_required"`
}

func summarizeRuntimeHunts(lines []string, cov coverageSnapshot) runtimeHuntStats {
	started := map[string]bool{}
	completed := map[string]bool{}
	activeProviders := map[string]string{}
	for _, line := range lines {
		cellID := logValueAfter(line, "cell_id")
		if cellID == "" {
			continue
		}
		if strings.Contains(line, "Executing real vulnerability hunt") || strings.Contains(line, "agent provider execution starting") {
			started[cellID] = true
		}
		if strings.Contains(line, "agent provider execution starting") {
			if provider := logValueAfter(line, "provider"); provider != "" {
				activeProviders[cellID] = provider
			}
		}
		if strings.Contains(line, "agent provider output received") || strings.Contains(line, "agent provider execution failed") {
			delete(activeProviders, cellID)
		}
		if strings.Contains(line, "Hunt completed successfully") {
			completed[cellID] = true
			delete(activeProviders, cellID)
		}
	}
	planned := cov.PlannedCells
	if planned == 0 {
		planned = len(started)
	}
	completedCount := cov.CompletedCells
	if completedCount == 0 {
		completedCount = len(completed)
	}
	return runtimeHuntStats{
		PlannedCells:   planned,
		StartedCells:   len(started),
		CompletedCells: completedCount,
		ActiveCells:    len(activeProviders),
	}
}

func summarizeCoverageFile(outputDir string) coverageSnapshot {
	path := latestCoveragePath(outputDir)
	if path == "" {
		return coverageSnapshot{}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return coverageSnapshot{}
	}
	var cov coverageSnapshot
	_ = json.Unmarshal(data, &cov)
	return cov
}

func logValueAfter(line, key string) string {
	fields := strings.Fields(line)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == key {
			return strings.Trim(fields[i+1], ",")
		}
	}
	return ""
}

func countAgentProcesses() agentProcessCounts {
	out, err := exec.Command("ps", "ax", "-o", "command=").Output()
	if err != nil {
		return agentProcessCounts{}
	}
	var counts agentProcessCounts
	for _, line := range strings.Split(string(out), "\n") {
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "codex exec"):
			counts.Codex++
		case strings.Contains(lower, "rtk proxy claude"), strings.Contains(lower, "claude --print"),
			strings.Contains(lower, "claude -p"), strings.Contains(lower, "dangerously-skip-permissions"):
			// the mjs runner spawns `claude -p … --dangerously-skip-permissions`, not `claude --print`.
			counts.ClaudeRTK++
		}
	}
	return counts
}

func readResourceStatus(path string) resourceStatus {
	data, err := os.ReadFile(path)
	if err != nil {
		return resourceStatus{}
	}
	var status resourceStatus
	_ = json.Unmarshal(data, &status)
	return status
}

func formatResourceStatus(status resourceStatus, fallbackPath string) string {
	if status.FreeGB > 0 || status.TotalGB > 0 {
		cleanup := "no"
		if status.CleanupRequired {
			cleanup = "yes"
		}
		start := "yes"
		if !status.ShouldStartJobs {
			start = "no"
		}
		return fmt.Sprintf("`%dGB/%dGB` free · pressure `%s` · start jobs `%s` · cleanup `%s`",
			status.FreeGB, status.TotalGB, emptyDefault(status.Pressure, "unknown"), start, cleanup)
	}
	return summarizeDisk(fallbackPath)
}

func numberOrUnknown(value int) string {
	if value <= 0 {
		return "unknown"
	}
	return strconv.Itoa(value)
}

func containsAnyLocal(s string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func tcpReachable(addr string, timeout time.Duration) bool {
	conn, err := netDialTimeout(addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

var netDialTimeout = func(addr string, timeout time.Duration) (interface{ Close() error }, error) {
	return (&net.Dialer{Timeout: timeout}).Dial("tcp", addr)
}

type coverageSnapshot struct {
	SessionID      string         `json:"session_id"`
	Event          string         `json:"event"`
	UpdatedAt      string         `json:"updated_at"`
	PlannedCells   int            `json:"planned_cells"`
	CompletedCells int            `json:"completed_cells"`
	FailedCells    int            `json:"failed_cells"`
	StalledCells   int            `json:"stalled_cells"`
	FindingCount   int            `json:"finding_count"`
	StatusCounts   map[string]int `json:"status_counts"`
	Cells          []coverageCell `json:"cells"`
}

type coverageCell struct {
	Vector       string `json:"vector"`
	Status       string `json:"status"`
	FindingCount int    `json:"finding_count"`
}

func summarizeCoverage(outputDir string) string {
	path := latestCoveragePath(outputDir)
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var cov coverageSnapshot
	if err := json.Unmarshal(data, &cov); err != nil {
		return ""
	}
	vectors := activeCoverageVectors(cov.Cells)
	session := emptyDefault(cov.SessionID, "unknown-session")
	age := ageFromRFC3339(cov.UpdatedAt)
	parts := []string{
		fmt.Sprintf("`%s`", session),
		fmt.Sprintf("event `%s`", emptyDefault(cov.Event, "unknown")),
		fmt.Sprintf("cells `%d/%d` done", cov.CompletedCells, cov.PlannedCells),
		fmt.Sprintf("findings `%d`", cov.FindingCount),
	}
	if cov.FailedCells > 0 || cov.StalledCells > 0 {
		parts = append(parts, fmt.Sprintf("blocked `%d` failed / `%d` stalled", cov.FailedCells, cov.StalledCells))
	}
	if age != "" {
		parts = append(parts, "updated "+age+" ago")
	}
	if vectors != "" {
		parts = append(parts, "working "+vectors)
	}
	return strings.Join(parts, " · ")
}

func latestCoveragePath(outputDir string) string {
	if outputDir == "" {
		return ""
	}
	state := filepath.Join(outputDir, "state", "current_coverage.json")
	if _, err := os.Stat(state); err == nil {
		return state
	}
	matches, _ := filepath.Glob(filepath.Join(outputDir, "appleworm-session-*", "coverage.json"))
	var newest string
	var newestTime time.Time
	for _, path := range matches {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if newest == "" || info.ModTime().After(newestTime) {
			newest = path
			newestTime = info.ModTime()
		}
	}
	return newest
}

func activeCoverageVectors(cells []coverageCell) string {
	if len(cells) == 0 {
		return ""
	}
	active := make([]coverageCell, 0, len(cells))
	for _, cell := range cells {
		status := strings.ToLower(cell.Status)
		if status == "" || status == "pending" || status == "investigating" || status == "running" || status == "promising" {
			active = append(active, cell)
		}
	}
	if len(active) == 0 {
		active = append(active, cells...)
		sort.SliceStable(active, func(i, j int) bool {
			return active[i].FindingCount > active[j].FindingCount
		})
	}
	names := make([]string, 0, 3)
	for _, cell := range active {
		name := trimForSlack(cell.Vector, 46)
		if name == "" {
			continue
		}
		names = append(names, fmt.Sprintf("`%s`", name))
		if len(names) == 3 {
			break
		}
	}
	return strings.Join(names, ", ")
}

type leadIndex struct {
	UpdatedAt        string        `json:"updated_at"`
	LeadCount        int           `json:"lead_count"`
	ReactivatedCount int           `json:"reactivated_count"`
	Leads            []leadEntry   `json:"leads"`
	Clusters         []leadCluster `json:"clusters"`
}

type leadEntry struct {
	ID              string   `json:"id"`
	Path            string   `json:"path"`
	Title           string   `json:"title"`
	Status          string   `json:"status"`
	PriorityScore   int      `json:"priority_score"`
	PriorityTier    string   `json:"priority_tier"`
	PriorityReasons []string `json:"priority_reasons"`
	ModifiedAt      string   `json:"modified_at"`
	Tags            []string `json:"tags"`
	Targets         []string `json:"targets"`
}

type leadCluster struct {
	ID               string   `json:"id"`
	Topic            string   `json:"topic"`
	PayoutTier       string   `json:"payout_tier"`
	Status           string   `json:"status"`
	PriorityScore    int      `json:"priority_score"`
	LeadCount        int      `json:"lead_count"`
	BlockedCount     int      `json:"blocked_count"`
	UserBlockedCount int      `json:"user_blocked_count"`
	LeadTitles       []string `json:"lead_titles"`
	Tags             []string `json:"tags"`
	Targets          []string `json:"targets"`
	Reasons          []string `json:"reasons"`
}

type findingStore struct {
	FindingCount int             `json:"finding_count"`
	Results      []findingResult `json:"results"`
}

type findingResult struct {
	CellID    string         `json:"cell_id"`
	Provider  string         `json:"provider"`
	Model     string         `json:"model"`
	Status    string         `json:"status"`
	EndTime   string         `json:"end_time"`
	Findings  []findingEntry `json:"findings"`
	StartTime string         `json:"start_time"`
}

type findingEntry struct {
	ID          string   `json:"id"`
	CellID      string   `json:"cell_id"`
	Timestamp   string   `json:"timestamp"`
	Type        string   `json:"type"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	Evidence    string   `json:"evidence"`
	IsPromising bool     `json:"is_promising"`
	Tags        []string `json:"tags"`
	Provider    string   `json:"-"`
	Model       string   `json:"-"`
	ResultTime  string   `json:"-"`
}

// ledgerSummary reads the finding ledger (findings.jsonl) -> (count, latest label). Fallback
// for summarizeLeads when there is no daemon lead_index.json (the mjs runner generates none).
func ledgerSummary(p string) (int, string) {
	data, err := os.ReadFile(p)
	if err != nil {
		return 0, ""
	}
	n, latest := 0, ""
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		n++
		var e struct {
			Surface string `json:"surface"`
			Kind    string `json:"kind"`
		}
		if json.Unmarshal([]byte(line), &e) == nil && (e.Kind != "" || e.Surface != "") {
			latest = strings.TrimSpace(e.Kind + " " + e.Surface)
		}
	}
	return n, trimForSlack(latest, 60)
}

func readIntFile(p string) (int, bool) {
	data, err := os.ReadFile(p)
	if err != nil {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, false
	}
	return n, true
}

func summarizeLeads(path string) string {
	// Fallback source only. The dashboard prefers the live yield queue; do not
	// turn historical finding-ledger rows into current leads.
	data, err := os.ReadFile(path)
	if err != nil {
		return "to-triage now `0` shown"
	}
	var idx leadIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return "to-triage now `0` shown; lead index unparseable"
	}
	blocked := 0
	userBlocked := 0
	active := make([]leadEntry, 0, len(idx.Leads))
	for _, lead := range idx.Leads {
		if isBlockedLead(lead) {
			blocked++
			if requiresUserInteraction(lead) {
				userBlocked++
			}
			continue
		}
		if isActionableLead(lead) {
			active = append(active, lead)
		}
	}
	sort.SliceStable(active, func(i, j int) bool {
		if indexedLeadScore(active[i]) != indexedLeadScore(active[j]) {
			return indexedLeadScore(active[i]) > indexedLeadScore(active[j])
		}
		return parseAnyTime(active[i].ModifiedAt).After(parseAnyTime(active[j].ModifiedAt))
	})
	titles := make([]string, 0, 3)
	for _, lead := range active {
		title := trimForSlack(displayLeadTitle(lead), 52)
		if title != "" {
			titles = append(titles, fmt.Sprintf("`%s`", title))
		}
		if len(titles) == 3 {
			break
		}
	}
	if len(titles) == 0 {
		titles = append(titles, "none selected yet")
	}
	age := ageFromRFC3339(idx.UpdatedAt)
	agePart := ""
	if age != "" {
		agePart = " · updated " + age + " ago"
	}
	clusterPart := summarizeTopClusters(idx.Clusters, 2)
	if clusterPart != "" {
		clusterPart = " · clusters " + clusterPart
	}
	return fmt.Sprintf("indexed to-triage `%d` · blocked `%d` · user/hardware blocked `%d` · top %s%s%s",
		len(active), blocked, userBlocked, strings.Join(titles, ", "), clusterPart, agePart)
}

func summarizeTopClusters(clusters []leadCluster, limit int) string {
	if len(clusters) == 0 || limit <= 0 {
		return ""
	}
	clusters = append([]leadCluster{}, clusters...)
	sort.SliceStable(clusters, func(i, j int) bool {
		if clusters[i].PriorityScore != clusters[j].PriorityScore {
			return clusters[i].PriorityScore > clusters[j].PriorityScore
		}
		return clusters[i].LeadCount > clusters[j].LeadCount
	})
	parts := make([]string, 0, limit)
	for _, cluster := range clusters {
		if strings.TrimSpace(cluster.Topic) == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("`%s` %s/%d", trimForSlack(cluster.Topic, 34), emptyDefault(cluster.PayoutTier, "?"), cluster.LeadCount))
		if len(parts) == limit {
			break
		}
	}
	return strings.Join(parts, ", ")
}

func latestFindingsPath(outputDir string) string {
	cov := summarizeCoverageFile(outputDir)
	if cov.SessionID != "" {
		path := filepath.Join(outputDir, cov.SessionID, "findings.json")
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	matches, _ := filepath.Glob(filepath.Join(outputDir, "appleworm-session-*", "findings.json"))
	var newest string
	var newestTime time.Time
	for _, path := range matches {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if newest == "" || info.ModTime().After(newestTime) {
			newest = path
			newestTime = info.ModTime()
		}
	}
	return newest
}

func selectFindingLead(path, mode string) (findingEntry, bool) {
	if path == "" {
		return findingEntry{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return findingEntry{}, false
	}
	var store findingStore
	if err := json.Unmarshal(data, &store); err != nil {
		return findingEntry{}, false
	}
	var candidates []findingEntry
	for _, result := range store.Results {
		for _, finding := range result.Findings {
			if !isActionableFindingLead(finding) {
				continue
			}
			if finding.CellID == "" {
				finding.CellID = result.CellID
			}
			finding.Provider = result.Provider
			finding.Model = result.Model
			finding.ResultTime = result.EndTime
			candidates = append(candidates, finding)
		}
	}
	if len(candidates) == 0 {
		return findingEntry{}, false
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if mode == "best" {
			if findingLeadScore(candidates[i]) != findingLeadScore(candidates[j]) {
				return findingLeadScore(candidates[i]) > findingLeadScore(candidates[j])
			}
		}
		return findingTime(candidates[i]).After(findingTime(candidates[j]))
	})
	return candidates[0], true
}

func selectIndexedLead(path, mode string) (leadEntry, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return leadEntry{}, false
	}
	var idx leadIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return leadEntry{}, false
	}
	var candidates []leadEntry
	for _, lead := range idx.Leads {
		if isBlockedLead(lead) || !isActionableLead(lead) {
			continue
		}
		candidates = append(candidates, lead)
	}
	if len(candidates) == 0 {
		return leadEntry{}, false
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if mode == "best" {
			if indexedLeadScore(candidates[i]) != indexedLeadScore(candidates[j]) {
				return indexedLeadScore(candidates[i]) > indexedLeadScore(candidates[j])
			}
		}
		return parseAnyTime(candidates[i].ModifiedAt).After(parseAnyTime(candidates[j].ModifiedAt))
	})
	return candidates[0], true
}

func formatFindingLead(f findingEntry, mode string) string {
	target := firstEvidencePath(f.Evidence)
	if target == "" {
		target = "target not parsed"
	}
	cmd := firstEvidenceCommand(f.Evidence)
	if cmd == "" {
		cmd = "command not parsed"
	}
	seen := ageFromRFC3339(f.Timestamp)
	if seen == "" {
		seen = ageFromRFC3339(f.ResultTime)
	}
	if seen != "" {
		seen += " ago"
	} else {
		seen = "unknown"
	}
	return strings.Join([]string{
		fmt.Sprintf("*APPLEWORM %s lead*", mode),
		fmt.Sprintf("🎯 *Lead:* %s", trimForSlack(f.Description, 220)),
		fmt.Sprintf("🔥 *Signal:* `%s` · `%s` · promising `%v` · score `%d`", emptyDefault(f.Type, "unknown"), emptyDefault(f.Severity, "unknown"), f.IsPromising, findingLeadScore(f)),
		fmt.Sprintf("📁 *Target:* `%s`", trimForSlack(target, 140)),
		fmt.Sprintf("🧪 *Evidence:* `%s`", trimForSlack(cmd, 180)),
		fmt.Sprintf("🏷 *Tags:* %s", emptyJoin(f.Tags)),
		fmt.Sprintf("⏱ *Seen:* %s · cell `%s` · provider `%s`", seen, emptyDefault(f.CellID, "unknown"), emptyDefault(f.Provider, "unknown")),
		fmt.Sprintf("➡️ *Next:* %s", nextStepForFinding(f)),
	}, "\n")
}

func formatIndexedLead(lead leadEntry, mode string) string {
	title := displayLeadTitle(lead)
	age := ageFromRFC3339(lead.ModifiedAt)
	if age != "" {
		age += " ago"
	} else {
		age = "unknown"
	}
	targets := "none parsed"
	if len(lead.Targets) > 0 {
		targets = strings.Join(wrapSlackCode(limitStrings(lead.Targets, 3), 90), ", ")
	}
	return strings.Join([]string{
		fmt.Sprintf("*APPLEWORM %s indexed lead*", mode),
		fmt.Sprintf("🎯 *Lead:* %s", trimForSlack(title, 180)),
		fmt.Sprintf("📁 *File:* `%s`", trimForSlack(lead.Path, 180)),
		fmt.Sprintf("📌 *Status:* `%s` · priority `%s` · score `%d` · updated %s", emptyDefault(lead.Status, "unknown"), emptyDefault(lead.PriorityTier, "unknown"), indexedLeadScore(lead), age),
		fmt.Sprintf("🧠 *Why:* %s", emptyJoin(lead.PriorityReasons)),
		fmt.Sprintf("🏷 *Tags:* %s", emptyJoin(lead.Tags)),
		fmt.Sprintf("🔗 *Targets:* %s", targets),
		"➡️ *Next:* open lead artifact, verify SIP-on evidence, stage reproduction if impact crosses ASB threshold",
	}, "\n")
}

func displayLeadTitle(lead leadEntry) string {
	title := strings.TrimSpace(lead.Title)
	lowerTitle := strings.ToLower(title)
	if title != "" &&
		title != "findings" &&
		title != "lead_index" &&
		title != "coverage" &&
		title != "results" &&
		!strings.HasPrefix(lowerTitle, "!/bin/") {
		return title
	}
	if len(lead.Targets) > 0 {
		return "Lead: " + filepath.Base(lead.Targets[0])
	}
	if len(lead.Tags) > 0 {
		return "Lead: " + strings.Join(limitStrings(lead.Tags, 5), "/")
	}
	base := strings.TrimSuffix(filepath.Base(lead.Path), filepath.Ext(lead.Path))
	if base != "" {
		return base
	}
	return lead.Path
}

var blockedLeadPattern = regexp.MustCompile(`(?i)\b(blocked|defer|deferred|hold|nogo|no-go|waiting|manual|review|needs)\b`)
var userLeadPattern = regexp.MustCompile(`(?i)\b(user|manual|review|approve|approval|hardware|dfu|tadfu|cynthion|iphone|device|display|portal|passkey)\b`)

func isBlockedLead(lead leadEntry) bool {
	status := strings.ToLower(lead.Status)
	if strings.Contains(status, "blocked") || strings.Contains(status, "defer") || strings.Contains(status, "hold") || strings.Contains(status, "manual") || strings.Contains(status, "waiting") {
		return true
	}
	return blockedLeadPattern.MatchString(lead.Title + " " + lead.Path + " " + strings.Join(lead.Tags, " "))
}

func requiresUserInteraction(lead leadEntry) bool {
	return userLeadPattern.MatchString(lead.Title + " " + lead.Path + " " + strings.Join(lead.Tags, " ") + " " + strings.Join(lead.Targets, " "))
}

func isActionableLead(lead leadEntry) bool {
	return isInterestingLead(lead) && !isLowSignalLeadFile(lead)
}

func isInterestingLead(lead leadEntry) bool {
	hay := strings.ToLower(lead.Path + " " + lead.Title + " " + strings.Join(lead.Tags, " "))
	base := strings.ToLower(filepath.Base(lead.Path))
	if strings.Contains(hay, "/.venv/") ||
		strings.Contains(hay, "/node_modules/") ||
		strings.Contains(hay, "/appleworm-autonomous/bin/") ||
		strings.Contains(hay, "/appleworm-autonomous/config/") ||
		strings.Contains(hay, "/appleworm-autonomous/docs/") ||
		base == "claude.md" ||
		base == "readme.md" {
		return false
	}
	return strings.Contains(hay, "/hunts/") ||
		strings.Contains(hay, "/submissions/") ||
		strings.Contains(hay, "chain") ||
		strings.Contains(hay, "poc") ||
		strings.Contains(hay, "sip") ||
		strings.Contains(hay, "system integrity") ||
		strings.Contains(hay, "tcc") ||
		strings.Contains(hay, "sandbox") ||
		strings.Contains(hay, "tadfu") ||
		strings.Contains(hay, "xpc")
}

func isLowSignalLeadFile(lead leadEntry) bool {
	path := strings.ToLower(lead.Path)
	title := strings.ToLower(strings.TrimSpace(lead.Title))
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(path))
	if strings.Contains(path, "/appleworm-autonomous/") ||
		strings.Contains(path, "/.build/") ||
		strings.Contains(path, "/deriveddata/") ||
		strings.Contains(path, "/contents/info.plist") ||
		base == "info.plist" ||
		strings.HasSuffix(base, ".entitlements") ||
		strings.HasSuffix(base, ".yaml") ||
		strings.HasSuffix(base, ".yml") && !strings.Contains(path, "/hunts/") {
		return true
	}
	if title == "info" ||
		title == "description" ||
		title == "release" ||
		title == "main" ||
		title == "probe" ||
		strings.HasPrefix(title, "!/bin/") ||
		strings.HasPrefix(title, "import <") ||
		strings.Contains(title, "configuration") ||
		strings.Contains(title, "rules of engagement") {
		return true
	}
	if ext == ".plist" || ext == ".entitlements" {
		return true
	}
	return false
}

func isActionableFindingLead(f findingEntry) bool {
	if strings.TrimSpace(f.Description) == "" || strings.TrimSpace(f.Evidence) == "" {
		return false
	}
	if !f.IsPromising && severityRank(f.Severity) < severityRank("medium") {
		return false
	}
	if strings.Contains(strings.ToLower(f.Description), " is absent ") {
		return false
	}
	return severityRank(f.Severity) >= severityRank("low")
}

func findingLeadScore(f findingEntry) int {
	score := severityRank(f.Severity) * 20
	if f.IsPromising {
		score += 20
	}
	hay := strings.ToLower(f.Description + " " + f.Type + " " + strings.Join(f.Tags, " "))
	for _, term := range []string{"kernel", "iokit", "sip", "system integrity", "tcc", "sandbox", "xpc", "tadfu", "dfu", "dockchannel", "usb", "webkit", "quicklook", "mdimporter"} {
		if strings.Contains(hay, term) {
			score += 8
		}
	}
	if firstEvidencePath(f.Evidence) != "" {
		score += 8
	}
	return score
}

func indexedLeadScore(lead leadEntry) int {
	if lead.PriorityScore != 0 {
		return lead.PriorityScore
	}
	score := 0
	switch strings.ToLower(lead.Status) {
	case "verified":
		score += 40
	case "open":
		score += 25
	case "submitted":
		score += 15
	case "unknown":
		score += 8
	}
	score += len(lead.Targets) * 5
	hay := strings.ToLower(lead.Title + " " + lead.Path + " " + strings.Join(lead.Tags, " "))
	for _, term := range []string{"kernel", "apfs", "sip", "system integrity", "csrutil", "tcc", "sandbox", "xpc", "poc", "submission", "crash", "panic", "chain", "variant", "iokit", "webkit"} {
		if strings.Contains(hay, term) {
			score += 7
		}
	}
	if strings.HasSuffix(strings.ToLower(lead.Path), ".md") {
		score += 8
	}
	return score
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func findingTime(f findingEntry) time.Time {
	if t := parseAnyTime(f.Timestamp); !t.IsZero() {
		return t
	}
	return parseAnyTime(f.ResultTime)
}

func firstEvidencePath(evidence string) string {
	for _, line := range strings.Split(evidence, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PATH:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "PATH:"))
		}
	}
	return ""
}

func firstEvidenceCommand(evidence string) string {
	for _, line := range strings.Split(evidence, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "CMD:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "CMD:"))
		}
	}
	return ""
}

func nextStepForFinding(f findingEntry) string {
	hay := strings.ToLower(f.Description + " " + strings.Join(f.Tags, " ") + " " + f.Type)
	switch {
	case strings.Contains(hay, "tadfu") || strings.Contains(hay, "dfu") || strings.Contains(hay, "usb") || strings.Contains(hay, "dockchannel"):
		return "queue hardware-gated deep analysis; keep exploitation deferred until matching hardware is present"
	case strings.Contains(hay, "tcc") || strings.Contains(hay, "sandbox") || strings.Contains(hay, "xpc"):
		return "map caller entitlement checks and build SIP-on permission-boundary probe"
	case strings.Contains(hay, "sip") || strings.Contains(hay, "system integrity"):
		return "prove the bypass on stock SIP-on macOS and capture before/after protection-boundary evidence"
	case strings.Contains(hay, "quicklook") || strings.Contains(hay, "mdimporter") || strings.Contains(hay, "webkit"):
		return "collect parser inputs and triage reachable file-format crash path"
	default:
		return "promote to deep analysis only if reproducible command evidence survives local verification"
	}
}

func limitStrings(values []string, max int) []string {
	if len(values) <= max {
		return values
	}
	return values[:max]
}

func limitClusters(values []leadCluster, max int) []leadCluster {
	if len(values) <= max {
		return values
	}
	return values[:max]
}

func wrapSlackCode(values []string, maxLen int) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, "`"+trimForSlack(value, maxLen)+"`")
	}
	return out
}

func summarizeSubmissions(root, staging string) string {
	ready := countFiles(staging)
	latestPath, latestTime, recent := latestSubmissionArtifact(root)
	if latestPath == "" {
		return fmt.Sprintf("ready/staged `%d` · no submission artifacts found", ready)
	}
	rel := latestPath
	if root != "" {
		if r, err := filepath.Rel(root, latestPath); err == nil {
			rel = r
		}
	}
	return fmt.Sprintf("ready/staged `%d` · recent artifacts `%d`/14d · last artifact `%s` ago: `%s`",
		ready, recent, humanDuration(time.Since(latestTime)), trimForSlack(rel, 80))
}

func countFiles(root string) int {
	if root == "" {
		return 0
	}
	count := 0
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		count++
		return nil
	})
	return count
}

func latestSubmissionArtifact(root string) (string, time.Time, int) {
	if root == "" {
		return "", time.Time{}, 0
	}
	var latestPath string
	var latestTime time.Time
	recent := 0
	cutoff := time.Now().Add(-14 * 24 * time.Hour)
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		name := strings.ToLower(d.Name())
		if strings.HasPrefix(name, ".") {
			return nil
		}
		if !isSubmissionArtifact(name) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.ModTime().After(cutoff) {
			recent++
		}
		if latestPath == "" || info.ModTime().After(latestTime) {
			latestPath = path
			latestTime = info.ModTime()
		}
		return nil
	})
	return latestPath, latestTime, recent
}

func isSubmissionArtifact(name string) bool {
	return strings.HasSuffix(name, ".zip") ||
		strings.HasSuffix(name, ".md") ||
		strings.HasSuffix(name, ".txt") ||
		strings.Contains(name, "submission") ||
		strings.Contains(name, "finding") ||
		strings.Contains(name, "evidence")
}

func summarizeHunt(lines []string) string {
	start := lastMatchingLineFromLines(lines, []string{"Starting autonomous hunting workflow"})
	complete := lastMatchingLineFromLines(lines, []string{"Hunt cycle complete"})
	parseFailures := countMatchingLines(lines, "failed to parse agent provider output")
	if complete != "" {
		return trimForSlack(cleanLogLine(complete), 220)
	}
	if start != "" {
		result := trimForSlack(cleanLogLine(start), 180)
		if parseFailures > 0 {
			result += fmt.Sprintf("; `%d` provider JSON parse failures this run", parseFailures)
		}
		return result
	}
	return "no hunt cycle found in current daemon log window"
}

func summarizeSelfImprovement(lines []string) string {
	noChange := lastMatchingLineFromLines(lines, []string{"No effective self-update changes detected"})
	if noChange != "" {
		return "last cycle: no effective code/policy change; Slack notification skipped"
	}
	applied := lastMatchingLineFromLines(lines, []string{"Applied validated improvements"})
	if applied != "" {
		return trimForSlack(cleanLogLine(applied), 220)
	}
	return "no self-improvement cycle found in current daemon log window"
}

func summarizeRuntimePolicy(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "not found"
	}
	var policy struct {
		PolicyHash        string   `json:"policy_hash"`
		GeneratedAt       string   `json:"generated_at"`
		FocusVectors      []string `json:"focus_vectors"`
		OptimizationTypes []string `json:"optimization_types"`
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		return "unparseable"
	}
	return fmt.Sprintf("`%s`, focus %s, optimizations %s",
		shortHash(policy.PolicyHash),
		emptyJoin(policy.FocusVectors),
		emptyJoin(policy.OptimizationTypes))
}

func summarizeVariantPlan(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "no variant plan yet"
	}
	var plan struct {
		GeneratedAt       string `json:"generated_at"`
		SourceURL         string `json:"source_url"`
		ReleaseCount      int    `json:"release_count"`
		CVECount          int    `json:"cve_count"`
		ComparableTargets []struct {
			CVEID      string   `json:"cve_id"`
			Product    string   `json:"product"`
			Component  string   `json:"component"`
			VulnClass  string   `json:"vuln_class"`
			Platforms  []string `json:"platforms"`
			PayoutHint string   `json:"payout_hint"`
		} `json:"comparable_targets"`
	}
	if err := json.Unmarshal(data, &plan); err != nil {
		return "variant plan unparseable"
	}
	top := make([]string, 0, 3)
	for _, target := range plan.ComparableTargets {
		label := strings.TrimSpace(target.CVEID + " " + target.Component + " " + target.VulnClass)
		if label == "" {
			label = target.Product
		}
		if target.PayoutHint != "" {
			label += " " + target.PayoutHint
		}
		top = append(top, "`"+trimForSlack(label, 56)+"`")
		if len(top) == 3 {
			break
		}
	}
	if len(top) == 0 {
		top = append(top, "none selected yet")
	}
	age := ageFromRFC3339(plan.GeneratedAt)
	agePart := ""
	if age != "" {
		agePart = " · updated " + age + " ago"
	}
	return fmt.Sprintf("releases `%d` · CVEs `%d` · targets `%d` · top %s%s",
		plan.ReleaseCount, plan.CVECount, len(plan.ComparableTargets), strings.Join(top, ", "), agePart)
}

func summarizeSlack(lines []string) string {
	connected := lastMatchingLineFromLines(lines, []string{"Slack Socket Mode connected"})
	if connected != "" {
		return "Socket Mode connected; commands `status`, `resources`, `variants`, `improvements`, `help`"
	}
	return "Socket Mode not seen in current daemon log window"
}

func summarizeRecentErrors(lines []string) string {
	warnCount := 0
	errCount := 0
	for _, line := range lines {
		if isBenignRestartCancellation(line) {
			continue
		}
		if strings.Contains(line, " WARN ") {
			warnCount++
		}
		if strings.Contains(line, " ERROR ") {
			errCount++
		}
	}
	last := lastProblemLine(lines)
	if last == "" {
		return "none in current daemon run"
	}
	parseFailures := countMatchingLines(lines, "failed to parse agent provider output")
	suffix := ""
	if parseFailures > 0 {
		suffix = fmt.Sprintf("; includes `%d` provider JSON parse failures", parseFailures)
	}
	return fmt.Sprintf("`%d` errors, `%d` warnings%s; latest `%s`",
		errCount, warnCount, suffix, trimForSlack(cleanLogLine(last), 220))
}

func lastProblemLine(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || isBenignRestartCancellation(line) {
			continue
		}
		if strings.Contains(line, " ERROR ") || strings.Contains(line, " WARN ") {
			return line
		}
	}
	return ""
}

func isBenignRestartCancellation(line string) bool {
	lower := strings.ToLower(line)
	return strings.Contains(lower, " error canceled") ||
		strings.Contains(lower, "context canceled") ||
		strings.Contains(lower, "some hunting operations failed") ||
		strings.Contains(lower, "recordactivityheartbeat with error") ||
		strings.Contains(lower, "invalid activityid or activity already timed out")
}

func summarizeDisk(path string) string {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return "unknown"
	}
	freeGB := uint64(stat.Bavail) * uint64(stat.Bsize) / (1024 * 1024 * 1024)
	return fmt.Sprintf("`%dGB` free", freeGB)
}

// learnedImprovements surfaces the RUNNER's real self-improvement — the learned heuristics + highest-
// payoff arms in the experiential ledger — via `appleworm-mem suggest`, for when there is no daemon
// runtime-policy.json (the mjs runner generates none).
func (b *Bot) learnedImprovements() string {
	repo := strings.TrimSpace(b.cfg.CodeRepoDir)
	if repo == "" {
		repo = b.cfg.WorktreeDir
	}
	mem := filepath.Join(repo, "bin", "appleworm-mem")
	if _, err := os.Stat(mem); err != nil {
		return "*APPLEWORM improvements*\nNo learned heuristics yet (appleworm-mem not built)."
	}
	cmd := exec.Command(mem, "suggest", "-n", "8")
	cmd.Dir = repo // so appleworm-mem reads <repo>/data/learning
	out, _ := cmd.Output()
	body := strings.TrimSpace(string(out))
	if body == "" {
		return "*APPLEWORM improvements*\nNo learned heuristics recorded yet."
	}
	return slackfmt.Normalize("*APPLEWORM improvements* — learned heuristics + top-payoff arms (experiential ledger):\n" + trimForSlack(body, 2400))
}

func (b *Bot) improvementSummary() string {
	path := filepath.Join(b.cfg.WorktreeDir, "data", "self-improvement", "runtime-policy.json")
	data, err := os.ReadFile(path)
	if err != nil {
		// No daemon runtime-policy.json (the mjs runner generates none) — show the runner's learnings.
		return b.learnedImprovements()
	}
	var policy struct {
		PolicyHash        string   `json:"policy_hash"`
		GeneratedAt       string   `json:"generated_at"`
		FocusVectors      []string `json:"focus_vectors"`
		OptimizationTypes []string `json:"optimization_types"`
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		return fmt.Sprintf("*APPLEWORM improvements*\nRuntime policy exists but could not parse: `%v`.", err)
	}
	return slackfmt.Normalize(fmt.Sprintf("*APPLEWORM improvements*\n*Policy:* `%s`\n*Generated:* `%s`\n*Focus:* %s\n*Optimizations:* %s",
		shortHash(policy.PolicyHash),
		policy.GeneratedAt,
		emptyJoin(policy.FocusVectors),
		emptyJoin(policy.OptimizationTypes)))
}

func (b *Bot) postThreadReply(ctx context.Context, channel, threadTS, text string) error {
	if strings.TrimSpace(b.cfg.BotToken) == "" {
		return b.postWebhookReply(ctx, threadTS, text)
	}

	payload := map[string]string{
		"channel":   channel,
		"text":      slackfmt.Normalize(text),
		"thread_ts": threadTS,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://slack.com/api/chat.postMessage", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.cfg.BotToken)
	req.Header.Set("Content-Type", "application/json")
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
		return fmt.Errorf("chat.postMessage failed: %s", body.Error)
	}
	return nil
}

func (b *Bot) postWebhookReply(ctx context.Context, threadTS, text string) error {
	payload := map[string]string{
		"text": slackfmt.Normalize(text),
	}
	if threadTS != "" {
		payload["thread_ts"] = threadTS
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.cfg.WebhookURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("incoming webhook returned %s", resp.Status)
	}
	return nil
}

type socketEnvelope struct {
	Type       string `json:"type"`
	EnvelopeID string `json:"envelope_id"`
	Payload    struct {
		Event socketEvent `json:"event"`
	} `json:"payload"`
}

type socketEvent struct {
	Type     string `json:"type"`
	User     string `json:"user"`
	Text     string `json:"text"`
	Channel  string `json:"channel"`
	TS       string `json:"ts"`
	ThreadTS string `json:"thread_ts"`
}

func (event socketEvent) threadTS() string {
	if event.ThreadTS != "" {
		return event.ThreadTS
	}
	return event.TS
}

func stripSlackMentions(value string) string {
	fields := strings.Fields(value)
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		if strings.HasPrefix(field, "<@") && strings.HasSuffix(field, ">") {
			continue
		}
		out = append(out, field)
	}
	return strings.TrimSpace(strings.Join(out, " "))
}

func readFileTrim(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func readLogLines(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > 5000 {
		lines = lines[len(lines)-5000:]
	}
	return lines
}

func lastIndexContaining(lines []string, needle string) int {
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.Contains(lines[i], needle) {
			return i
		}
	}
	return -1
}

func lastMatchingLogLine(path string, needles []string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		for _, needle := range needles {
			if strings.Contains(line, needle) {
				return line
			}
		}
	}
	return ""
}

func lastVariantRefreshLine(worktree string) string {
	needles := []string{"DONE:", "STALLED", "IDLE", "ERROR", "Killed", "ABORT", "DEFER"}
	paths := []string{
		filepath.Join(worktree, "logs", "variant-refresh.log"),
		filepath.Join(worktree, "logs", "variant-refresh.launchd.out"),
	}
	var bestLine string
	var bestTime time.Time
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || !lineHasAny(line, needles) {
				continue
			}
			ts := logLineTime(line)
			if bestLine == "" || ts.After(bestTime) {
				bestLine = line
				bestTime = ts
			}
		}
	}
	return currentVariantRefreshLine(worktree, bestLine)
}

func currentVariantRefreshLine(worktree, line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	if isVariantRefreshMLXRestartFailure(line) {
		detail := liveMLXStatusDetail(worktree)
		if mlxStatusDetailIsUp(detail) {
			return "MLX recovered after variant-refresh; " + trimForSlack(strings.ReplaceAll(detail, "mlx-community/", ""), 180)
		}
	}
	return line
}

func isVariantRefreshMLXRestartFailure(line string) bool {
	return regexp.MustCompile(`(?i)MLX restart.*failed after variant-refresh`).MatchString(line)
}

func mlxResourceLine(worktree string) string {
	detail := liveMLXStatusDetail(worktree)
	state := mlxResourceStateFromDetail(detail)
	if strings.TrimSpace(detail) == "" {
		return fmt.Sprintf("`%s`", state)
	}
	summary := strings.TrimSpace(strings.ReplaceAll(detail, "mlx-community/", ""))
	if strings.HasPrefix(strings.ToLower(summary), state) {
		summary = strings.TrimSpace(summary[len(state):])
	}
	if summary == "" {
		return fmt.Sprintf("`%s`", state)
	}
	return fmt.Sprintf("`%s` %s", state, trimForSlack(summary, 140))
}

func mlxResourceState(worktree string) string {
	return mlxResourceStateFromDetail(liveMLXStatusDetail(worktree))
}

func mlxResourceStateFromDetail(detail string) string {
	low := strings.ToLower(strings.TrimSpace(detail))
	switch {
	case low == "":
		return "unknown"
	case strings.HasPrefix(low, "up") || strings.Contains(low, "status=up"):
		return "up"
	case strings.HasPrefix(low, "paused") || strings.Contains(low, "paused=1") || strings.Contains(low, "paused by"):
		return "paused"
	case strings.HasPrefix(low, "down") || strings.Contains(low, "status=down"):
		return "down"
	default:
		return "unknown"
	}
}

func liveMLXStatusDetail(worktree string) string {
	if _, err := os.Stat(filepath.Join(worktree, "scripts", "mlx-server.sh")); err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "scripts/mlx-server.sh", "status-detail")
	cmd.Dir = worktree
	data, err := cmd.CombinedOutput()
	if err != nil && strings.TrimSpace(string(data)) == "" {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func mlxStatusDetailIsUp(detail string) bool {
	detail = strings.TrimSpace(detail)
	return strings.HasPrefix(strings.ToLower(detail), "up") || strings.Contains(strings.ToLower(detail), "status=up")
}

func lineHasAny(line string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(line, needle) {
			return true
		}
	}
	return false
}

func logLineTime(line string) time.Time {
	m := regexp.MustCompile(`^\[([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})\]`).FindStringSubmatch(line)
	if len(m) != 2 {
		return time.Time{}
	}
	t, err := time.ParseInLocation("2006-01-02T15:04:05", m[1], time.Local)
	if err != nil {
		return time.Time{}
	}
	return t
}

func lastMatchingLineFromLines(lines []string, needles []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		for _, needle := range needles {
			if strings.Contains(line, needle) {
				return line
			}
		}
	}
	return ""
}

func countMatchingLines(lines []string, needle string) int {
	count := 0
	for _, line := range lines {
		if strings.Contains(line, needle) {
			count++
		}
	}
	return count
}

var temporalFieldsPattern = regexp.MustCompile(`\s+Namespace\s+.*$`)

func cleanLogLine(line string) string {
	line = strings.TrimSpace(line)
	line = temporalFieldsPattern.ReplaceAllString(line, "")
	return strings.Join(strings.Fields(line), " ")
}

func trimForSlack(value string, maxLen int) string {
	value = strings.Join(strings.Fields(value), " ")
	if maxLen <= 0 || len(value) <= maxLen {
		return value
	}
	if maxLen <= 3 {
		return value[:maxLen]
	}
	return value[:maxLen-3] + "..."
}

func shortHash(value string) string {
	if len(value) <= 12 {
		return value
	}
	return value[:12]
}

func emptyJoin(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ", ")
}

func emptyDefault(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}

func parseAnyTime(value string) time.Time {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}
	}
	formats := []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05 -0700 MST", "2006-01-02 15:04:05"}
	for _, format := range formats {
		if parsed, err := time.Parse(format, value); err == nil {
			return parsed
		}
	}
	return time.Time{}
}

func ageFromRFC3339(value string) string {
	t := parseAnyTime(value)
	if t.IsZero() {
		return ""
	}
	return humanDuration(time.Since(t))
}

func humanDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd%02dh", int(d.Hours())/24, int(d.Hours())%24)
}

type steeringDirective struct {
	UpdatedAt string `json:"updated_at"`
	User      string `json:"user,omitempty"`
	Directive string `json:"directive"`
}

func (b *Bot) handleSteering(raw, lower, user string) (string, bool) {
	raw = strings.TrimSpace(raw)
	lower = strings.TrimSpace(lower)
	if strings.HasPrefix(lower, "steer clear") || strings.HasPrefix(lower, "clear steering") || strings.HasPrefix(lower, "steering clear") {
		if err := b.clearSteering(user); err != nil {
			return fmt.Sprintf("*Steering clear failed:* `%v`", err), true
		}
		return "*Steering cleared.* Next agent prompts use CLAUDE.md, memory, lead index, and runtime policy only.", true
	}
	if strings.HasPrefix(lower, "steer status") || strings.HasPrefix(lower, "steering status") {
		return "*Current steering:* " + b.currentSteeringLine(), true
	}
	var directive string
	switch {
	case strings.HasPrefix(lower, "steer "):
		directive = strings.TrimSpace(raw[len("steer "):])
	case strings.HasPrefix(lower, "directive "):
		directive = strings.TrimSpace(raw[len("directive "):])
	case strings.HasPrefix(lower, "steering "):
		directive = strings.TrimSpace(raw[len("steering "):])
	default:
		return "", false
	}
	if directive == "" {
		return "*Steering usage:* `steer focus on TCC bypass chains with SIP-on evidence only`", true
	}
	if len(directive) > 1200 {
		directive = trimForSlack(directive, 1200)
	}
	if err := b.writeSteering(directive, user); err != nil {
		return fmt.Sprintf("*Steering update failed:* `%v`", err), true
	}
	return fmt.Sprintf("*Steering updated.* Next agent prompts include: `%s`\nScope guard remains ASB/local-only; unsafe or out-of-scope asks still return zero findings.",
		trimForSlack(directive, 240)), true
}

func (b *Bot) handlePriorityIntel(raw, lower, user string) (string, bool) {
	directive, ok := inferPriorityDirective(raw, lower)
	if !ok {
		return "", false
	}
	if err := b.writeSteering(directive, user); err != nil {
		return fmt.Sprintf("*Priority steering failed:* `%v`", err), true
	}
	return fmt.Sprintf("*Priority captured.* Steering next hunts toward: `%s`\nUse `steer clear` to remove it.",
		trimForSlack(directive, 240)), true
}

func inferPriorityDirective(raw, lower string) (string, bool) {
	raw = strings.TrimSpace(raw)
	lower = strings.TrimSpace(lower)
	if raw == "" || strings.Contains(raw, "?") || isExplicitSlackCommand(lower) {
		return "", false
	}
	if !containsAnyLocal(lower, []string{
		"pay", "payout", "bounty", "worth", "roi", "valuable", "priority",
		"prioritize", "focus", "interesting", "lot", "lots",
	}) {
		return "", false
	}
	switch {
	case containsAnyLocal(lower, []string{"sip", "system integrity", "csrutil", "rootless"}):
		return "Prioritize SIP bypass chains with stock SIP-on proof. Focus on system integrity protection boundaries, protected filesystem or boot-policy mutation, rootless bypass impact, and submission-ready before/after evidence.", true
	case containsAnyLocal(lower, []string{"tcc", "privacy", "fda", "full disk", "camera", "microphone"}):
		return "Prioritize high-impact TCC/privacy bypass chains with stock SIP-on evidence and concrete protected-data access.", true
	case containsAnyLocal(lower, []string{"0-click", "zero-click", "zeroclick", "imessage", "rcs", "airdrop"}):
		return "Prioritize 0-click/background remote surfaces and variant chains with high ASB payout potential.", true
	case containsAnyLocal(lower, []string{"hardware", "usb", "thunderbolt", "dockchannel", "dfu", "tadfu", "cynthion"}):
		return "Prioritize high-payout hardware interface leads, while deferring exploitation until matching hardware is available.", true
	}
	return "", false
}

func (b *Bot) steeringDir() string {
	return filepath.Join(b.cfg.WorktreeDir, "data", "slack-steering")
}

func (b *Bot) steeringCurrentPath() string {
	return filepath.Join(b.steeringDir(), "current.json")
}

func (b *Bot) writeSteering(directive, user string) error {
	if err := os.MkdirAll(b.steeringDir(), 0755); err != nil {
		return err
	}
	entry := steeringDirective{
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		User:      user,
		Directive: directive,
	}
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(b.steeringCurrentPath(), data, 0644); err != nil {
		return err
	}
	eventData, _ := json.Marshal(entry)
	f, err := os.OpenFile(filepath.Join(b.steeringDir(), "events.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(eventData, '\n')); err != nil {
		return err
	}
	return nil
}

func (b *Bot) clearSteering(user string) error {
	if err := os.MkdirAll(b.steeringDir(), 0755); err != nil {
		return err
	}
	_ = os.Remove(b.steeringCurrentPath())
	entry := steeringDirective{
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		User:      user,
		Directive: "",
	}
	eventData, _ := json.Marshal(entry)
	f, err := os.OpenFile(filepath.Join(b.steeringDir(), "events.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(eventData, '\n'))
	return err
}

func (b *Bot) currentSteeringLine() string {
	data, err := os.ReadFile(b.steeringCurrentPath())
	if err != nil {
		return "none active; use `steer <directive>`"
	}
	var entry steeringDirective
	if err := json.Unmarshal(data, &entry); err != nil || strings.TrimSpace(entry.Directive) == "" {
		return "none active; use `steer <directive>`"
	}
	age := ageFromRFC3339(entry.UpdatedAt)
	if age != "" {
		return fmt.Sprintf("active `%s` · updated %s ago", trimForSlack(entry.Directive, 120), age)
	}
	return fmt.Sprintf("active `%s`", trimForSlack(entry.Directive, 120))
}
