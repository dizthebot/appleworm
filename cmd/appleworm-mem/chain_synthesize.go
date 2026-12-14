package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

type chainBridge struct {
	BridgeKey        string   `json:"bridge_key"`
	SourceLeadKey    string   `json:"source_lead_key"`
	SinkLeadKey      string   `json:"sink_lead_key"`
	RelatedLeadKeys  []string `json:"related_lead_keys,omitempty"`
	Hypothesis       string   `json:"hypothesis"`
	Target           string   `json:"target"`
	Boundary         string   `json:"boundary"`
	Probe            string   `json:"probe"`
	RequiredArtifact string   `json:"required_artifact"`
	RejectIf         string   `json:"reject_if"`
	Skill            string   `json:"skill,omitempty"`
	RewardCeiling    int      `json:"reward_ceiling_usd,omitempty"`
	Confidence       int      `json:"confidence,omitempty"`
	Status           string   `json:"status"`
	Source           string   `json:"source"`
	Model            string   `json:"model,omitempty"`
	CreatedAt        string   `json:"created_at,omitempty"`
	UpdatedAt        string   `json:"updated_at"`
}

type chainBridgeCandidate struct {
	Source chainNode `json:"source"`
	Sink   chainNode `json:"sink"`
	Score  int       `json:"score"`
	Reason string    `json:"reason"`
}

type chainSynthesisModelResult struct {
	Provider string
	Model    string
	Text     string
	Err      error
}

func cmdChainSynthesize(args []string) {
	fs := flag.NewFlagSet("chain synthesize", flag.ExitOnError)
	limit := fs.Int("n", 6, "maximum bridge rows")
	status := fs.String("status", "open", "chain node status filter")
	search := fs.String("search", "", "filter source/sink nodes by search terms")
	sourceLead := fs.String("source", "", "require exact source lead key")
	sinkLead := fs.String("sink", "", "require exact sink lead key")
	jsonOut := fs.Bool("json", false, "emit JSON")
	dryRun := fs.Bool("dry-run", false, "do not persist synthesized bridge rows")
	_ = fs.Parse(args)

	graph := loadChainGraph()
	if !*dryRun {
		graph, _ = mutateChainGraphCount(func(graph *chainGraph) int {
			return backfillChainGraph(graph)
		})
	} else {
		backfillChainGraph(&graph)
	}
	nodes := filterChainNodes(graph.Nodes, *status, 0)
	nodes = filterChainNodesBySearch(nodes, *search)
	candidateLimit := 18
	if strings.TrimSpace(*search) != "" || strings.TrimSpace(*sourceLead) != "" || strings.TrimSpace(*sinkLead) != "" {
		candidateLimit = 0
	}
	candidates := chainBridgeCandidates(nodes, candidateLimit)
	candidates = filterChainBridgeCandidatesByEndpoint(candidates, *sourceLead, *sinkLead)
	candidates = filterChainBridgeCandidatesBySearch(candidates, *search)
	if len(candidates) == 0 {
		if *jsonOut {
			emitJSON([]chainBridge{})
			return
		}
		fmt.Println("(no chain bridge candidates)")
		return
	}

	bridges, provider, model := synthesizeChainBridges(candidates, *limit)
	if len(bridges) == 0 {
		bridges = deterministicChainBridges(candidates, *limit)
		provider = "deterministic-fallback"
	}
	bridges = validateChainBridges(bridges, candidates, provider, model)
	if *limit > 0 && len(bridges) > *limit {
		bridges = bridges[:*limit]
	}
	if !*dryRun && len(bridges) > 0 {
		now := time.Now().UTC().Format(time.RFC3339)
		mutateChainGraph(func(graph *chainGraph) bool {
			changed := false
			for i := range bridges {
				if bridges[i].CreatedAt == "" {
					bridges[i].CreatedAt = now
				}
				bridges[i].UpdatedAt = now
				if upsertChainBridge(graph, bridges[i]) {
					changed = true
				}
			}
			return changed
		})
	}
	if *jsonOut {
		emitJSON(bridges)
		return
	}
	printChainBridges(bridges)
}

func synthesizeChainBridges(candidates []chainBridgeCandidate, limit int) ([]chainBridge, string, string) {
	prompt := chainSynthesisPrompt(candidates, limit)
	venicePrompt, veniceAliases := veniceChainSynthesisPrompt(candidates, limit)
	result := callChainSynthesisLLM(prompt, venicePrompt)
	if result.Err != nil || strings.TrimSpace(result.Text) == "" {
		return nil, result.Provider, result.Model
	}
	bridges, err := parseChainBridgeLLMOutput(result.Text)
	if err != nil {
		return nil, result.Provider, result.Model
	}
	if result.Provider == "venice" {
		remapChainBridgeLeadAliases(bridges, veniceAliases)
	}
	return bridges, result.Provider, result.Model
}

func callChainSynthesisLLM(prompt, venicePrompt string) chainSynthesisModelResult {
	if text := strings.TrimSpace(os.Getenv("APPLEWORM_CHAIN_SYNTHESIS_RESPONSE")); text != "" {
		return chainSynthesisModelResult{Provider: "llm-fixture", Model: "fixture", Text: text}
	}
	if cmd := strings.TrimSpace(os.Getenv("APPLEWORM_CHAIN_SYNTHESIS_COMMAND")); cmd != "" {
		text, err := runShellModelCommand(cmd, prompt, 90*time.Second)
		return chainSynthesisModelResult{Provider: "command", Model: cmd, Text: text, Err: err}
	}
	if text, model, err := callVeniceChainSynthesis(venicePrompt); err == nil && strings.TrimSpace(text) != "" {
		return chainSynthesisModelResult{Provider: "venice", Model: model, Text: text}
	}
	if text, model, err := callClaudeChainSynthesis(prompt); err == nil && strings.TrimSpace(text) != "" {
		return chainSynthesisModelResult{Provider: "claude", Model: model, Text: text}
	}
	if text, model, err := callCodexChainSynthesis(prompt); err == nil && strings.TrimSpace(text) != "" {
		return chainSynthesisModelResult{Provider: "codex", Model: model, Text: text}
	}
	if text, model, err := callMLXChainSynthesis(prompt); err == nil && strings.TrimSpace(text) != "" {
		return chainSynthesisModelResult{Provider: "mlx", Model: model, Text: text}
	}
	return chainSynthesisModelResult{Err: errors.New("all chain synthesis LLM backends failed")}
}

func callVeniceChainSynthesis(prompt string) (string, string, error) {
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("APPLEWORM_VENICE_SCRUBBED_CHAIN")), "1") &&
		!strings.EqualFold(strings.TrimSpace(os.Getenv("APPLEWORM_VENICE_SCRUBBED_CHAIN")), "true") {
		return "", "", errors.New("venice chain synthesis disabled by scrubbed-cloud policy")
	}
	baseURL, model, err := veniceChainProviderConfig()
	if err != nil {
		return "", "", err
	}
	if state, active := veniceQuotaCircuit(time.Now()); active {
		return "", model, fmt.Errorf("venice quota cooldown active until %s: %s", time.Unix(state.RetryAfterUnix, 0).UTC().Format(time.RFC3339), state.Reason)
	}
	apiKey := strings.TrimSpace(os.Getenv("APPLEWORM_VENICE_API_KEY"))
	if apiKey == "" {
		home, _ := os.UserHomeDir()
		if raw, err := os.ReadFile(filepath.Join(home, ".appleworm_venice_key")); err == nil {
			apiKey = strings.TrimSpace(string(raw))
		}
	}
	if apiKey == "" {
		return "", model, errors.New("venice API key not configured")
	}
	text, err := callVeniceOpenAICompatible(baseURL, model, apiKey, prompt, chainSynthesisTimeout(180*time.Second))
	if err != nil && veniceQuotaFailure(err) {
		_ = writeVeniceQuotaCircuit(err.Error(), time.Now())
	}
	if err == nil {
		_ = os.Remove(veniceProviderStateFile())
	}
	return text, model, err
}

var callVeniceOpenAICompatible = callOpenAICompatibleChainSynthesis

type openAICompatibleStatusError struct {
	Status int
	Body   string
}

func (e *openAICompatibleStatusError) Error() string {
	return fmt.Sprintf("OpenAI-compatible status %d: %s", e.Status, strings.TrimSpace(e.Body))
}

type veniceProviderState struct {
	FailureKind    string `json:"failure_kind"`
	RetryAfterUnix int64  `json:"retry_after_unix"`
	Reason         string `json:"reason"`
}

func veniceProviderStateFile() string {
	if path := strings.TrimSpace(os.Getenv("APPLEWORM_VENICE_PROVIDER_STATE_FILE")); path != "" {
		return path
	}
	return filepath.Join("data", "learning", "venice_provider_state.json")
}

func veniceQuotaCircuit(now time.Time) (veniceProviderState, bool) {
	var state veniceProviderState
	raw, err := os.ReadFile(veniceProviderStateFile())
	if err != nil || json.Unmarshal(raw, &state) != nil {
		return veniceProviderState{}, false
	}
	return state, state.FailureKind == "quota-exhausted" && now.Unix() < state.RetryAfterUnix
}

func veniceQuotaFailure(err error) bool {
	var statusErr *openAICompatibleStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	if statusErr.Status == http.StatusPaymentRequired || statusErr.Status == http.StatusTooManyRequests {
		return true
	}
	var body struct {
		Error struct {
			Type string `json:"type"`
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(statusErr.Body), &body) != nil {
		return false
	}
	code := strings.ToLower(strings.TrimSpace(firstNonEmptyString(body.Error.Code, body.Error.Type)))
	switch code {
	case "quota_exhausted", "quota_exceeded", "insufficient_quota", "insufficient_balance", "billing_error", "spend_limit":
		return true
	default:
		return false
	}
}

func writeVeniceQuotaCircuit(reason string, now time.Time) error {
	seconds, err := strconv.Atoi(strings.TrimSpace(os.Getenv("APPLEWORM_VENICE_QUOTA_COOLDOWN_SEC")))
	if err != nil || seconds <= 0 {
		seconds = 3600
	}
	state := veniceProviderState{
		FailureKind:    "quota-exhausted",
		RetryAfterUnix: now.Add(time.Duration(seconds) * time.Second).Unix(),
		Reason:         reason,
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	path := veniceProviderStateFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".venice-provider-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func veniceChainProviderConfig() (string, string, error) {
	const officialVeniceBaseURL = "https://api.venice.ai/api/v1"
	type catalog struct {
		Venice struct {
			BaseURL string            `json:"base_url"`
			Models  map[string]string `json:"models"`
		} `json:"venice"`
	}
	paths := []string{
		strings.TrimSpace(os.Getenv("APPLEWORM_MODEL_PROVIDER_CONFIG")),
		filepath.Join("config", "model-providers.json"),
		filepath.Join("..", "..", "config", "model-providers.json"),
	}
	if exe, err := os.Executable(); err == nil {
		paths = append(paths, filepath.Join(filepath.Dir(filepath.Dir(exe)), "config", "model-providers.json"))
	}
	for _, path := range paths {
		if path == "" {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var cfg catalog
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", "", fmt.Errorf("venice provider catalog %s: %w", path, err)
		}
		baseURL := strings.TrimRight(strings.TrimSpace(cfg.Venice.BaseURL), "/")
		model := strings.TrimSpace(cfg.Venice.Models["extra-heavy"])
		if baseURL == "" || model == "" {
			return "", "", fmt.Errorf("venice provider catalog %s missing base_url or extra-heavy model", path)
		}
		if baseURL != officialVeniceBaseURL {
			return "", "", fmt.Errorf("venice provider catalog %s must use official Venice origin %s", path, officialVeniceBaseURL)
		}
		return baseURL, model, nil
	}
	return "", "", errors.New("venice provider catalog not found")
}

func callClaudeChainSynthesis(prompt string) (string, string, error) {
	bin := firstExistingExecutable(os.Getenv("APPLEWORM_CLAUDE_BIN"), filepath.Join(os.Getenv("HOME"), ".local", "bin", "claude"), "claude")
	if bin == "" {
		return "", "", errors.New("claude binary not found")
	}
	model := firstNonEmptyString(
		os.Getenv("APPLEWORM_CHAIN_SYNTHESIS_CLAUDE_MODEL"),
		os.Getenv("APPLEWORM_ESCALATE_MODEL"),
		os.Getenv("APPLEWORM_MODEL"),
		"claude-opus-5-5",
	)
	ctx, cancel := context.WithTimeout(context.Background(), chainSynthesisTimeout(180*time.Second))
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-p", prompt, "--model", model, "--max-turns", "1")
	cmd.Stdin = strings.NewReader("")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", model, fmt.Errorf("claude synthesis failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return string(out), model, nil
}

func callCodexChainSynthesis(prompt string) (string, string, error) {
	bin := firstExistingExecutable(os.Getenv("APPLEWORM_CODEX_BIN"), filepath.Join(os.Getenv("HOME"), ".local", "bin", "codex"), "codex")
	if bin == "" {
		return "", "", errors.New("codex binary not found")
	}
	model := firstNonEmptyString(os.Getenv("APPLEWORM_CHAIN_SYNTHESIS_CODEX_MODEL"), os.Getenv("APPLEWORM_CODEX_HUNT_MODEL"), os.Getenv("APPLEWORM_CODEX_MODEL"))
	reasoning := firstNonEmptyString(os.Getenv("APPLEWORM_CHAIN_SYNTHESIS_CODEX_REASONING_EFFORT"), os.Getenv("APPLEWORM_CODEX_REASONING_EFFORT"), "low")
	root, _ := os.Getwd()
	args := []string{"--ask-for-approval", "never", "exec", "--cd", root, "--sandbox", "read-only", "--skip-git-repo-check", "--color", "never"}
	if reasoning != "" {
		args = append(args, "-c", fmt.Sprintf("model_reasoning_effort=%q", reasoning))
	}
	if model != "" {
		args = append(args, "--model", model)
	}
	args = append(args, "-")
	ctx, cancel := context.WithTimeout(context.Background(), chainSynthesisTimeout(180*time.Second))
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(prompt)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", model, fmt.Errorf("codex synthesis failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return string(out), model, nil
}

func callMLXChainSynthesis(prompt string) (string, string, error) {
	base := strings.TrimRight(firstNonEmptyString(os.Getenv("APPLEWORM_LOCAL_LLM_URL"), "http://127.0.0.1:8899/v1"), "/")
	model := firstNonEmptyString(os.Getenv("APPLEWORM_CHAIN_SYNTHESIS_MLX_MODEL"), os.Getenv("APPLEWORM_LOCAL_LLM_QUALITY_MODEL"), os.Getenv("APPLEWORM_LOCAL_LLM_MODEL"), "mlx-community/Qwen3-Coder-30B-A3B-Instruct-3bit")
	text, err := callOpenAICompatibleChainSynthesis(base, model, "", prompt, chainSynthesisTimeout(90*time.Second))
	return text, model, err
}

func callOpenAICompatibleChainSynthesis(base, model, apiKey, prompt string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	body := map[string]any{
		"model":       model,
		"temperature": 0,
		"max_tokens":  1800,
		"messages": []map[string]string{
			{"role": "system", "content": "Return only valid JSON. Do not provide exploitability verdicts."},
			{"role": "user", "content": prompt},
		},
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	req.Header.Set("content-type", "application/json")
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("authorization", "Bearer "+strings.TrimSpace(apiKey))
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		rawErr, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return "", &openAICompatibleStatusError{Status: res.StatusCode, Body: string(rawErr)}
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(res.Body).Decode(&parsed); err != nil {
		return "", err
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("OpenAI-compatible provider returned no choices")
	}
	return parsed.Choices[0].Message.Content, nil
}

func runShellModelCommand(command, prompt string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), chainSynthesisTimeout(timeout))
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	cmd.Stdin = strings.NewReader(prompt)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("model command failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

func chainSynthesisTimeout(d time.Duration) time.Duration {
	if raw := strings.TrimSpace(os.Getenv("APPLEWORM_CHAIN_SYNTHESIS_TIMEOUT_MS")); raw != "" {
		if ms, err := time.ParseDuration(raw + "ms"); err == nil && ms > 0 {
			return ms
		}
	}
	return d
}

func firstExistingExecutable(candidates ...string) string {
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		if strings.Contains(candidate, string(os.PathSeparator)) {
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
				return candidate
			}
			continue
		}
		if p, err := exec.LookPath(candidate); err == nil {
			return p
		}
	}
	return ""
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func chainSynthesisPrompt(candidates []chainBridgeCandidate, limit int) string {
	if limit <= 0 {
		limit = 6
	}
	type promptCandidate struct {
		SourceLeadKey string `json:"source_lead_key"`
		SourceFacts   string `json:"source_facts"`
		SinkLeadKey   string `json:"sink_lead_key"`
		SinkFacts     string `json:"sink_facts"`
		Reason        string `json:"reason"`
	}
	var rows []promptCandidate
	for i, c := range candidates {
		if i >= 12 {
			break
		}
		rows = append(rows, promptCandidate{
			SourceLeadKey: c.Source.LeadKey,
			SourceFacts:   chainNodeBrief(c.Source),
			SinkLeadKey:   c.Sink.LeadKey,
			SinkFacts:     chainNodeBrief(c.Sink),
			Reason:        c.Reason,
		})
	}
	raw, _ := json.MarshalIndent(rows, "", "  ")
	return strings.TrimSpace(fmt.Sprintf(`You are APPLEWORM chain synthesis. You do not decide exploitability or submission readiness.
Given proven chain components, produce at most %d targeted bridge hunts. A bridge hunt must name the exact missing transition between two existing components and a falsifiable local probe.

Rules:
- Return only valid JSON: {"bridges":[...]}.
- Use only source_lead_key and sink_lead_key values from the input.
- Each bridge must have: source_lead_key, sink_lead_key, hypothesis, target, boundary, probe, required_artifact, reject_if, skill, reward_ceiling_usd, confidence.
- required_artifact must be an observable side effect, crash/log from a distinct victim, protected readback, Target Flag, or equivalent. A return code or ResultCode alone is invalid.
- reject_if must be a concrete negative artifact, not "if it fails".
- No broad brainstorming. No claims that a bug exists. These are hunt tasks only.

Candidate component pairs:
%s`, limit, string(raw)))
}

func veniceChainSynthesisPrompt(candidates []chainBridgeCandidate, limit int) (string, map[string]string) {
	if limit <= 0 {
		limit = 6
	}
	type promptCandidate struct {
		SourceLeadKey        string `json:"source_lead_key"`
		SourceStageClass     string `json:"source_stage_class"`
		SourceCurrentTier    string `json:"source_current_tier"`
		SourceTargetTier     string `json:"source_target_tier"`
		SourceRewardCeiling  int    `json:"source_reward_ceiling_usd,omitempty"`
		SourceHasArtifact    bool   `json:"source_has_artifact"`
		SourceSynthesisDepth int    `json:"source_synthesis_depth"`
		SinkLeadKey          string `json:"sink_lead_key"`
		SinkStageClass       string `json:"sink_stage_class"`
		SinkCurrentTier      string `json:"sink_current_tier"`
		SinkTargetTier       string `json:"sink_target_tier"`
		SinkRewardCeiling    int    `json:"sink_reward_ceiling_usd,omitempty"`
		SinkHasArtifact      bool   `json:"sink_has_artifact"`
		SinkSynthesisDepth   int    `json:"sink_synthesis_depth"`
	}
	aliases := map[string]string{}
	leadAliases := map[string]string{}
	aliasFor := func(leadKey string) string {
		if alias := leadAliases[leadKey]; alias != "" {
			return alias
		}
		alias := fmt.Sprintf("component-%02d", len(leadAliases)+1)
		leadAliases[leadKey] = alias
		aliases[alias] = leadKey
		return alias
	}
	rows := make([]promptCandidate, 0, minInt(len(candidates), 12))
	for i, candidate := range candidates {
		if i >= 12 {
			break
		}
		rows = append(rows, promptCandidate{
			SourceLeadKey:        aliasFor(candidate.Source.LeadKey),
			SourceStageClass:     scrubbedChainStage(candidate.Source.Stage),
			SourceCurrentTier:    scrubbedChainTier(candidate.Source.CurrentTier),
			SourceTargetTier:     scrubbedChainTier(candidate.Source.TargetTier),
			SourceRewardCeiling:  candidate.Source.RewardCeiling,
			SourceHasArtifact:    strings.TrimSpace(candidate.Source.Artifact) != "",
			SourceSynthesisDepth: candidate.Source.SynthesisDepth,
			SinkLeadKey:          aliasFor(candidate.Sink.LeadKey),
			SinkStageClass:       scrubbedChainStage(candidate.Sink.Stage),
			SinkCurrentTier:      scrubbedChainTier(candidate.Sink.CurrentTier),
			SinkTargetTier:       scrubbedChainTier(candidate.Sink.TargetTier),
			SinkRewardCeiling:    candidate.Sink.RewardCeiling,
			SinkHasArtifact:      strings.TrimSpace(candidate.Sink.Artifact) != "",
			SinkSynthesisDepth:   candidate.Sink.SynthesisDepth,
		})
	}
	raw, _ := json.MarshalIndent(rows, "", "  ")
	prompt := strings.TrimSpace(fmt.Sprintf(`You are APPLEWORM chain synthesis. You do not decide exploitability or submission readiness.
The packet is structurally scrubbed: component keys are opaque aliases and only typed routing metadata is included. Do not ask for source, paths, payloads, evidence excerpts, or target dumps.
Produce at most %d targeted bridge hunts. A bridge hunt must name the missing transition between two listed components and a falsifiable local probe.

Rules:
- Return only valid JSON: {"bridges":[...]}.
- Use only source_lead_key and sink_lead_key values from the input.
- Each bridge must have: source_lead_key, sink_lead_key, hypothesis, target, boundary, probe, required_artifact, reject_if, skill, reward_ceiling_usd, confidence.
- required_artifact must be an observable side effect, crash/log from a distinct victim, protected readback, Target Flag, or equivalent. A return code or ResultCode alone is invalid.
- reject_if must be a concrete negative artifact, not "if it fails".
- No broad brainstorming. No claims that a bug exists. These are hunt tasks only.

Scrubbed component pairs:
%s`, limit, string(raw)))
	return prompt, aliases
}

func scrubbedChainStage(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "target-flag":
		return "target-flag"
	case "validated-primitive", "controlled-primitive", "race-primitive", "sandbox-data-primitive", "kernel-primitive", "browser-primitive":
		return "primitive"
	case "artifact", "side-effect", "crash", "gatekeeper":
		return "artifact"
	case "sandbox-foothold", "tcc-data", "wireless-entry":
		return "foothold"
	case "delivery-boundary":
		return "boundary"
	case "bridge-hunt":
		return "bridge-hunt"
	default:
		return "unknown"
	}
}

func scrubbedChainTier(value string) string {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "A", "B", "C", "D":
		return strings.ToUpper(strings.TrimSpace(value))
	default:
		return "unknown"
	}
}

func remapChainBridgeLeadAliases(bridges []chainBridge, aliases map[string]string) {
	for i := range bridges {
		if leadKey := aliases[bridges[i].SourceLeadKey]; leadKey != "" {
			bridges[i].SourceLeadKey = leadKey
		}
		if leadKey := aliases[bridges[i].SinkLeadKey]; leadKey != "" {
			bridges[i].SinkLeadKey = leadKey
		}
	}
}

func parseChainBridgeLLMOutput(text string) ([]chainBridge, error) {
	text = stripJSONFences(strings.TrimSpace(text))
	var wrapped struct {
		Bridges []chainBridge `json:"bridges"`
	}
	if err := json.Unmarshal([]byte(text), &wrapped); err == nil && len(wrapped.Bridges) > 0 {
		return wrapped.Bridges, nil
	}
	var arr []chainBridge
	if err := json.Unmarshal([]byte(text), &arr); err == nil {
		return arr, nil
	}
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start >= 0 && end > start {
		if err := json.Unmarshal([]byte(text[start:end+1]), &wrapped); err == nil {
			return wrapped.Bridges, nil
		}
	}
	return nil, errors.New("no valid chain bridge JSON")
}

func stripJSONFences(text string) string {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "```") {
		lines := strings.Split(text, "\n")
		if len(lines) >= 3 {
			lines = lines[1:]
			if strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "```") {
				lines = lines[:len(lines)-1]
			}
			return strings.TrimSpace(strings.Join(lines, "\n"))
		}
	}
	return text
}

func chainBridgeCandidates(nodes []chainNode, limit int) []chainBridgeCandidate {
	var out []chainBridgeCandidate
	for i := range nodes {
		if chainNodeIsChainBridgePseudoComponent(nodes[i]) {
			continue
		}
		for j := range nodes {
			if i == j || strings.TrimSpace(nodes[i].LeadKey) == "" || strings.TrimSpace(nodes[j].LeadKey) == "" {
				continue
			}
			if chainNodeIsChainBridgePseudoComponent(nodes[j]) {
				continue
			}
			if chainBridgeNodesSameEndpoint(nodes[i], nodes[j]) {
				continue
			}
			score, reason := chainBridgePairScore(nodes[i], nodes[j])
			if score <= 0 {
				continue
			}
			out = append(out, chainBridgeCandidate{Source: nodes[i], Sink: nodes[j], Score: score, Reason: reason})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Source.RewardCeiling+out[i].Sink.RewardCeiling != out[j].Source.RewardCeiling+out[j].Sink.RewardCeiling {
			return out[i].Source.RewardCeiling+out[i].Sink.RewardCeiling > out[j].Source.RewardCeiling+out[j].Sink.RewardCeiling
		}
		return out[i].Source.LeadKey+"|"+out[i].Sink.LeadKey < out[j].Source.LeadKey+"|"+out[j].Sink.LeadKey
	})
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}

func filterChainBridgeCandidatesByEndpoint(candidates []chainBridgeCandidate, sourceLead, sinkLead string) []chainBridgeCandidate {
	sourceLead = strings.TrimSpace(sourceLead)
	sinkLead = strings.TrimSpace(sinkLead)
	if sourceLead == "" && sinkLead == "" {
		return candidates
	}
	out := make([]chainBridgeCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		if sourceLead != "" && !chainBridgeLeadKeyMatches(candidate.Source.LeadKey, sourceLead) {
			continue
		}
		if sinkLead != "" && !chainBridgeLeadKeyMatches(candidate.Sink.LeadKey, sinkLead) {
			continue
		}
		out = append(out, candidate)
	}
	return out
}

func chainBridgeLeadKeyMatches(got, want string) bool {
	got = strings.TrimSpace(got)
	want = strings.TrimSpace(want)
	if got == "" || want == "" {
		return false
	}
	if got == want {
		return true
	}
	return compactLeadKey(got) == compactLeadKey(want)
}

func filterChainBridgeCandidatesBySearch(candidates []chainBridgeCandidate, query string) []chainBridgeCandidate {
	tokens := chainSearchTokens(query)
	if len(tokens) == 0 {
		return candidates
	}
	matchTokens := chainHighSignalSearchTokens(tokens)
	if len(matchTokens) == 0 {
		matchTokens = tokens
	}
	out := make([]chainBridgeCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		pairTokens := chainBridgeCandidateSearchTokenSet(candidate)
		matchesAll := true
		for _, tok := range matchTokens {
			if !chainNodeMatchesSearchToken(pairTokens, tok) {
				matchesAll = false
				break
			}
		}
		if matchesAll {
			out = append(out, candidate)
		}
	}
	return out
}

func chainBridgeCandidateSearchTokenSet(candidate chainBridgeCandidate) map[string]bool {
	out := chainNodeEndpointSearchTokenSet(candidate.Source)
	for tok := range chainNodeEndpointSearchTokenSet(candidate.Sink) {
		out[tok] = true
	}
	return out
}

func chainNodeEndpointSearchTokenSet(node chainNode) map[string]bool {
	out := map[string]bool{}
	for _, tok := range chainSearchTokens(strings.Join([]string{node.LeadKey, node.Surface}, " ")) {
		out[tok] = true
	}
	return out
}

func chainNodeIsChainBridgePseudoComponent(node chainNode) bool {
	if strings.EqualFold(strings.TrimSpace(node.Surface), "chain-bridge") {
		return true
	}
	return chainBridgePseudoLeadKey(node.LeadKey)
}

// chainSynthesisKeyNormalized collapses the separator variants a lead key picks up
// as it moves between representations: workspace slugging rewrites ":" to "_", and
// bridge labels join with "-". Normalizing to a single separator is what makes depth
// detection independent of which form re-entered the graph. Before this, the guard
// prefix-matched "chain-synthesis:" and "chain_synthesis_" but not the slugified
// "chain-synthesis_...", so those rows re-entered as apparently-real components and
// nested one level deeper per pass.
func chainSynthesisKeyNormalized(key string) string {
	norm := strings.ToLower(strings.TrimSpace(key))
	norm = strings.ReplaceAll(norm, "_", "-")
	norm = strings.ReplaceAll(norm, ":", "-")
	return norm
}

// chainSynthesisDepthFromKey recovers synthesis depth from a lead key. Only for rows
// that predate chainNode.SynthesisDepth; live code paths use chainNodeSynthesisDepth.
func chainSynthesisDepthFromKey(key string) int {
	return strings.Count(chainSynthesisKeyNormalized(key), "chain-synthesis")
}

// chainNodeSynthesisDepth prefers the typed field and falls back to the key only for
// legacy rows.
func chainNodeSynthesisDepth(node chainNode) int {
	if node.SynthesisDepth > 0 {
		return node.SynthesisDepth
	}
	return chainSynthesisDepthFromKey(node.LeadKey)
}

// chainNodeSynthesisRoots returns the real leaf components a node was synthesized
// from. A non-synthetic node is its own root.
func chainNodeSynthesisRoots(node chainNode) []string {
	if chainNodeSynthesisDepth(node) == 0 {
		key := strings.TrimSpace(node.LeadKey)
		if key == "" {
			return nil
		}
		return []string{key}
	}
	return nil
}

func chainBridgePseudoLeadKey(key string) bool {
	norm := chainSynthesisKeyNormalized(key)
	norm = strings.TrimPrefix(norm, "yield-")
	return strings.HasPrefix(norm, "bridge-") ||
		strings.HasPrefix(norm, "chain-bridge-") ||
		strings.Contains(norm, "chain-synthesis")
}

func chainBridgePairScore(source, sink chainNode) (int, string) {
	sourceScore := chainBridgeSourceScore(source)
	sinkScore := chainBridgeSinkScore(sink)
	if sourceScore == 0 || sinkScore == 0 {
		return 0, ""
	}
	text := strings.ToLower(chainNodeBrief(source) + " " + chainNodeBrief(sink))
	score := sourceScore + sinkScore
	if containsAny(text, "backupd", "diskimage", "disk image", "hfs", "filesystem") {
		score += 25
	}
	if containsAny(text, "app sandbox", "sandbox", "seatbelt") && containsAny(text, "protected", "tcc", "fda", "root", "kernel") {
		score += 20
	}
	if containsAny(text, "target flag", "controlled write", "controlled read", "pc control") {
		score += 20
	}
	if overlap := distinctiveTokenOverlap(chainNodeBrief(source), chainNodeBrief(sink)); overlap > 0 {
		score += overlap * 8
	}
	if score < 55 {
		return 0, ""
	}
	return score, fmt.Sprintf("source/reach score=%d sink/impact score=%d overlap=%d", sourceScore, sinkScore, distinctiveTokenOverlap(chainNodeBrief(source), chainNodeBrief(sink)))
}

func chainBridgeSourceScore(node chainNode) int {
	text := strings.ToLower(chainNodeBrief(node))
	score := 0
	if containsAny(text, "app sandbox", "sandbox", "seatbelt", "mach", "xpc", "listener", "service", "endpoint", "broker") {
		score += 30
	}
	if containsAny(text, "confused deputy", "deputy", "reach", "delivery", "trigger", "input", "attacker", "public", "unentitled") {
		score += 25
	}
	if containsAny(text, "backupd", "quicklook", "mdworker", "spotlight", "blastdoor", "webkit", "safari", "airdrop") {
		score += 15
	}
	return score
}

func chainBridgeSinkScore(node chainNode) int {
	text := strings.ToLower(chainNodeBrief(node))
	score := 0
	if containsAny(text, "target flag", "flag_captured", "controlled write", "controlled read", "arbitrary write", "arbitrary read", "pc control", "code execution") {
		score += 35
	}
	if containsAny(text, "kernel", "root", "privileged", "hfs", "filesystem", "parser", "diskarbitrationd", "tcc.db", "tcc", "fda", "protected") {
		score += 30
	}
	if containsAny(text, "crash", "memory-safety", "oob", "overflow", "uaf", "type confusion", "race", "toctou") {
		score += 20
	}
	return score
}

func deterministicChainBridges(candidates []chainBridgeCandidate, limit int) []chainBridge {
	if limit <= 0 {
		limit = 6
	}
	var bridges []chainBridge
	for _, c := range candidates {
		if len(bridges) >= limit {
			break
		}
		target := chainBridgeTarget(c)
		bridges = append(bridges, chainBridge{
			SourceLeadKey:    c.Source.LeadKey,
			SinkLeadKey:      c.Sink.LeadKey,
			Hypothesis:       fmt.Sprintf("Bridge %s into %s by proving the missing delivery/privilege transition, not by reusing either component alone.", c.Source.LeadKey, c.Sink.LeadKey),
			Target:           target,
			Boundary:         "distinct Apple victim or privileged/default consumer receives attacker-controlled input from the source component and reaches the sink component",
			Probe:            chainBridgeProbe(c),
			RequiredArtifact: "one-run artifact showing the source component caused the sink component in a distinct victim: crash/log/protected readback/Target Flag; return code alone is invalid",
			RejectIf:         "only the source primitive fires, only the sink harness fires, or the artifact is same-process/no-boundary",
			Skill:            chainBridgeSkill(target + " " + c.Source.Stage + " " + c.Sink.Stage),
			RewardCeiling:    maxInt(c.Source.RewardCeiling, c.Sink.RewardCeiling),
			Confidence:       minInt(95, 45+c.Score/3),
		})
	}
	return bridges
}

func validateChainBridges(raw []chainBridge, candidates []chainBridgeCandidate, source, model string) []chainBridge {
	candidateKeys := map[string]chainBridgeCandidate{}
	nodeKeys := map[string]bool{}
	for _, c := range candidates {
		candidateKeys[c.Source.LeadKey+"\x00"+c.Sink.LeadKey] = c
		nodeKeys[c.Source.LeadKey] = true
		nodeKeys[c.Sink.LeadKey] = true
	}
	now := time.Now().UTC().Format(time.RFC3339)
	seen := map[string]bool{}
	var out []chainBridge
	for _, b := range raw {
		b.SourceLeadKey = strings.TrimSpace(b.SourceLeadKey)
		b.SinkLeadKey = strings.TrimSpace(b.SinkLeadKey)
		if b.SourceLeadKey == "" || b.SinkLeadKey == "" || b.SourceLeadKey == b.SinkLeadKey {
			continue
		}
		if !nodeKeys[b.SourceLeadKey] || !nodeKeys[b.SinkLeadKey] {
			continue
		}
		c := candidateKeys[b.SourceLeadKey+"\x00"+b.SinkLeadKey]
		if chainBridgeCandidateSameEndpoint(c) {
			continue
		}
		if strings.TrimSpace(b.Hypothesis) == "" || strings.TrimSpace(b.Target) == "" || strings.TrimSpace(b.Probe) == "" || strings.TrimSpace(b.RequiredArtifact) == "" || strings.TrimSpace(b.RejectIf) == "" {
			continue
		}
		if chainBridgeWeakArtifact(b.RequiredArtifact) {
			continue
		}
		if b.Skill == "" {
			b.Skill = chainBridgeSkill(b.Target + " " + b.Hypothesis + " " + b.Boundary)
		}
		if b.RewardCeiling <= 0 {
			b.RewardCeiling = maxInt(c.Source.RewardCeiling, c.Sink.RewardCeiling)
		}
		if b.Confidence <= 0 {
			b.Confidence = minInt(95, 45+c.Score/3)
		}
		if b.Status == "" {
			b.Status = "open"
		}
		b.Source = source
		b.Model = model
		b.RelatedLeadKeys = dedupeStrings([]string{b.SourceLeadKey, b.SinkLeadKey})
		if b.BridgeKey == "" {
			b.BridgeKey = chainBridgeKey(b)
		}
		if b.CreatedAt == "" {
			b.CreatedAt = now
		}
		b.UpdatedAt = now
		if seen[b.BridgeKey] {
			continue
		}
		seen[b.BridgeKey] = true
		out = append(out, b)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RewardCeiling != out[j].RewardCeiling {
			return out[i].RewardCeiling > out[j].RewardCeiling
		}
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].BridgeKey < out[j].BridgeKey
	})
	return out
}

func chainBridgeCandidateSameEndpoint(c chainBridgeCandidate) bool {
	return chainBridgeNodesSameEndpoint(c.Source, c.Sink)
}

func chainBridgeNodesSameEndpoint(source, sink chainNode) bool {
	sourceID := chainBridgeEndpointIdentity(source.LeadKey, source.Surface, source.Strategy)
	sinkID := chainBridgeEndpointIdentity(sink.LeadKey, sink.Surface, sink.Strategy)
	if sourceID != "" && sourceID == sinkID {
		return true
	}
	sourceSurface := compactLeadKey(source.Surface)
	sinkSurface := compactLeadKey(sink.Surface)
	return sourceSurface != "" && sourceSurface == sinkSurface
}

func chainBridgeSameEndpoint(bridge chainBridge) bool {
	sourceID := chainBridgeEndpointIdentity(bridge.SourceLeadKey)
	sinkID := chainBridgeEndpointIdentity(bridge.SinkLeadKey)
	if sourceID != "" && sourceID == sinkID {
		return true
	}
	return chainBridgeSelfTarget(bridge.Target)
}

func chainBridgeSelfTarget(target string) bool {
	const sep = " -> "
	for start := 0; start < len(target); {
		idx := strings.Index(target[start:], sep)
		if idx < 0 {
			return false
		}
		idx += start
		left := compactLeadKey(target[:idx])
		right := compactLeadKey(target[idx+len(sep):])
		if left != "" && left == right {
			return true
		}
		start = idx + len(sep)
	}
	return false
}

func chainBridgeEndpointIdentity(parts ...string) string {
	for _, raw := range parts {
		if id := chainBridgeEndpointIdentityPart(raw); id != "" {
			return id
		}
	}
	return ""
}

func chainBridgeEndpointIdentityPart(raw string) string {
	// Canonical lead identity first (strips yield: and <kind>|lead: finding-signature wrappers), so a
	// lead and its own finding-signature alias are one endpoint and never synthesize a self-chain.
	raw = learning.LeadRoutingIdentity(raw)
	for {
		next := raw
		for _, prefix := range []string{"yield:", "leak|", "crash|", "flag|", "artifact|", "primitive|", "hold|"} {
			next = strings.TrimPrefix(next, prefix)
		}
		if next == raw {
			break
		}
		raw = strings.TrimSpace(next)
	}
	id := compactLeadKey(raw)
	for {
		next := id
		for _, prefix := range []string{"yield", "leak", "crash", "flag", "artifact", "primitive", "hold"} {
			next = strings.TrimPrefix(next, prefix)
		}
		if next == id {
			break
		}
		id = next
	}
	return id
}

func chainBridgeWeakArtifact(artifact string) bool {
	low := strings.ToLower(artifact)
	return containsAny(low, "return code only", "resultcode only", "result code only") ||
		(containsAny(low, "return code", "resultcode", "exit status") && !containsAny(low, "log", "crash", "readback", "side effect", "side-effect", "target flag", "protected", "distinct", "victim"))
}

func chainBridgeKey(b chainBridge) string {
	base := chainBridgeSlug(strings.Join([]string{"bridge", b.SourceLeadKey, b.SinkLeadKey, b.Target}, " "))
	if base == "" {
		base = fmt.Sprintf("bridge-%d", time.Now().UnixNano())
	}
	if len(base) > 140 {
		base = base[:140]
	}
	return base
}

func chainBridgeSlug(s string) string {
	var out []rune
	lastDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			out = append(out, r)
			lastDash = false
			continue
		}
		if !lastDash {
			out = append(out, '-')
			lastDash = true
		}
	}
	return strings.Trim(string(out), "-")
}

func chainNodeBrief(node chainNode) string {
	return strings.TrimSpace(strings.Join([]string{
		node.LeadKey,
		node.Surface,
		node.Strategy,
		node.Stage,
		node.Artifact,
		node.Evidence,
		node.FAR,
		node.NextUpgrade,
	}, " "))
}

func chainBridgeTarget(c chainBridgeCandidate) string {
	source := firstNonEmptyString(c.Source.Surface, c.Source.Strategy, c.Source.LeadKey)
	sink := firstNonEmptyString(c.Sink.Surface, c.Sink.Strategy, c.Sink.LeadKey)
	return strings.TrimSpace(source + " -> " + sink)
}

// chainBridgeProbe derives the deterministic bridge probe from the TYPED chain
// node fields (Stage enum, Surface, LeadKey, NextUpgrade), never from keyword
// matches over node prose. The previous keyword switch matched "filesystem" in
// bundle IDs such as com.apple.filesystems.smbfs and sent unrelated bridges
// (tcc:SSFileCopySender -> smbfs symlink race, NFS/SMB crash pairs, cd9660/msdos
// mount parsers) to a hardcoded backupd/sparsebundle recipe that exercised
// neither endpoint. A probe must name the two real endpoints and the sink-side
// artifact implied by the sink's stage.
func chainBridgeProbe(c chainBridgeCandidate) string {
	source := chainBridgeEndpointLabel(c.Source)
	sink := chainBridgeEndpointLabel(c.Sink)
	delivery := fmt.Sprintf("record the denied baseline from the App-Sandbox producer, then drive %s (stage=%s) as the delivery step", source, chainBridgeStageLabel(c.Source.Stage))
	var capture string
	switch strings.ToLower(strings.TrimSpace(c.Sink.Stage)) {
	case "controlled-primitive":
		capture = fmt.Sprintf("shape that delivery into the controlled primitive inside %s and run Target Flag capture with victim/process provenance", sink)
	case "race-primitive":
		capture = fmt.Sprintf("make the distinct %s victim consume the attacker-controlled path/state inside its race window and capture the victim-side log or readback naming the swapped object", sink)
	case "sandbox-data-primitive":
		capture = fmt.Sprintf("make %s return protected bytes or persist state the producer was denied, and capture the out-of-process readback", sink)
	default:
		capture = fmt.Sprintf("reach %s (stage=%s) from that delivery in the distinct victim and capture its crash IPS/panic/log carrying the delivered input hash", sink, chainBridgeStageLabel(c.Sink.Stage))
	}
	probe := delivery + "; " + capture
	if next := strings.TrimSpace(c.Sink.NextUpgrade); next != "" {
		probe += "; sink next_upgrade: " + next
	}
	return probe
}

func chainBridgeEndpointLabel(node chainNode) string {
	surface := strings.TrimSpace(node.Surface)
	lead := strings.TrimSpace(node.LeadKey)
	switch {
	case surface != "" && lead != "" && !strings.EqualFold(surface, lead):
		return fmt.Sprintf("%s [%s]", surface, lead)
	case surface != "":
		return surface
	case lead != "":
		return lead
	default:
		return "the chain component"
	}
}

func chainBridgeStageLabel(stage string) string {
	if stage = strings.TrimSpace(stage); stage != "" {
		return stage
	}
	return "unknown"
}

// refreshDeterministicChainBridgeProbes re-derives the probe of every open
// deterministic-fallback bridge from its current endpoint nodes so stale
// generator output in the persisted ledger is corrected on the next backfill.
// LLM/command-authored bridges keep their own probe text.
func refreshDeterministicChainBridgeProbes(graph *chainGraph) int {
	if graph == nil || len(graph.Bridges) == 0 {
		return 0
	}
	nodes := make(map[string]chainNode, len(graph.Nodes))
	for _, node := range graph.Nodes {
		if key := strings.TrimSpace(node.LeadKey); key != "" {
			nodes[key] = node
		}
	}
	changed := 0
	for i := range graph.Bridges {
		bridge := &graph.Bridges[i]
		if bridge.Source != "deterministic-fallback" || bridge.Status != "open" {
			continue
		}
		source, okSource := nodes[strings.TrimSpace(bridge.SourceLeadKey)]
		sink, okSink := nodes[strings.TrimSpace(bridge.SinkLeadKey)]
		if !okSource || !okSink {
			continue
		}
		probe := chainBridgeProbe(chainBridgeCandidate{Source: source, Sink: sink})
		if probe == bridge.Probe {
			continue
		}
		bridge.Probe = probe
		changed++
	}
	return changed
}

func chainBridgeSkill(text string) string {
	low := strings.ToLower(text)
	switch {
	case containsAny(low, "target flag", "controlled write", "controlled read", "pc control"):
		return "apple-target-flags"
	case containsAny(low, "xpc", "mach", "listener", "endpoint"):
		return "xpc-lifetime-confusion"
	case containsAny(low, "tcc", "fda", "protected", "sandbox"):
		return "sideeffect-to-impact-upgrade"
	case containsAny(low, "hfs", "filesystem", "parser", "crash", "memory-safety"):
		return "crash-to-controlled-primitive"
	case containsAny(low, "airdrop", "awdl", "bluetooth", "wireless", "proximity"):
		return "wireless-proximity-chain"
	case containsAny(low, "webkit", "safari", "webcontent", "browser"):
		return "browser-sandbox-chain"
	default:
		return "push-harder"
	}
}

// chainBridgesEqualIgnoringTimestamps reports whether two rows carry the same content.
// CreatedAt/UpdatedAt are excluded because the caller stamps UpdatedAt unconditionally on
// every pass; comparing them would make every re-run look like a refinement and rewrite the
// ledger. Every other field is compared, so a refinement of any content field is a change.
func chainBridgesEqualIgnoringTimestamps(a, b chainBridge) bool {
	a.CreatedAt, a.UpdatedAt = "", ""
	b.CreatedAt, b.UpdatedAt = "", ""
	return reflect.DeepEqual(a, b)
}

// upsertChainBridge returns true when the graph actually changed, which is what the caller
// ORs into the `changed` flag that decides whether the ledger is persisted. Returning false
// on the update path (the prior behaviour) mutated the in-memory graph and then discarded
// it, so a pass that only REFINED existing rows exited 0 with nothing written.
func upsertChainBridge(graph *chainGraph, bridge chainBridge) bool {
	if strings.TrimSpace(bridge.BridgeKey) == "" {
		return false
	}
	for i := range graph.Bridges {
		if graph.Bridges[i].BridgeKey == bridge.BridgeKey {
			if graph.Bridges[i].CreatedAt != "" && bridge.CreatedAt == "" {
				bridge.CreatedAt = graph.Bridges[i].CreatedAt
			}
			if chainBridgesEqualIgnoringTimestamps(graph.Bridges[i], bridge) {
				// Idempotent re-run: do not rewrite the ledger for a timestamp bump.
				return false
			}
			graph.Bridges[i] = bridge
			return true
		}
	}
	graph.Bridges = append(graph.Bridges, bridge)
	return true
}

func filterChainBridges(bridges []chainBridge, status string, limit int) []chainBridge {
	status = strings.ToLower(strings.TrimSpace(status))
	out := make([]chainBridge, 0, len(bridges))
	for _, bridge := range bridges {
		if status != "" && status != "all" && strings.ToLower(strings.TrimSpace(bridge.Status)) != status {
			continue
		}
		out = append(out, bridge)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RewardCeiling != out[j].RewardCeiling {
			return out[i].RewardCeiling > out[j].RewardCeiling
		}
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].UpdatedAt > out[j].UpdatedAt
	})
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}

func printChainBridges(bridges []chainBridge) {
	if len(bridges) == 0 {
		fmt.Println("(no synthesized chain bridges)")
		return
	}
	fmt.Println("Synthesized chain bridge hunts:")
	for _, bridge := range bridges {
		fmt.Printf("%s source=%s sink=%s reward=$%d confidence=%d source-model=%s/%s\n", bridge.BridgeKey, bridge.SourceLeadKey, bridge.SinkLeadKey, bridge.RewardCeiling, bridge.Confidence, bridge.Source, bridge.Model)
		if bridge.Skill != "" {
			fmt.Printf("skill: %s\n", bridge.Skill)
		}
		fmt.Printf("hypothesis: %s\n", bridge.Hypothesis)
		fmt.Printf("target: %s\n", bridge.Target)
		fmt.Printf("boundary: %s\n", bridge.Boundary)
		fmt.Printf("probe: %s\n", bridge.Probe)
		fmt.Printf("required-artifact: %s\n", bridge.RequiredArtifact)
		fmt.Printf("reject-if: %s\n", bridge.RejectIf)
	}
}

func dedupeStrings(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}
