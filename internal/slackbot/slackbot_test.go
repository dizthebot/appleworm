package slackbot

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunnerHuntShowsOnlyPendingFindingAlerts(t *testing.T) {
	root := t.TempDir()
	learn := filepath.Join(root, "data", "learning")
	if err := os.MkdirAll(filepath.Join(learn, "cursors"), 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(learn, "outcomes.jsonl"), `{"surface":"x","strategy":"y","outcome":"parsed"}`+"\n")
	writeTestFile(t, filepath.Join(learn, "findings.jsonl"), `{"surface":"old-one","kind":"leak"}`+"\n"+`{"surface":"old-two","kind":"crash"}`+"\n")
	writeTestFile(t, filepath.Join(learn, "findings.jsonl.slack_cursor"), "2\n")
	got := summarizeRunnerHunt(root)
	if !strings.Contains(got, "to-triage findings `0`") {
		t.Fatalf("expected pending-only wording, got: %s", got)
	}
	if strings.Contains(got, "confirmed findings") || strings.Contains(got, "historical") || strings.Contains(got, "finding ledger") {
		t.Fatalf("must not surface historical finding counts in hunt status: %s", got)
	}
}

func TestStatusSummaryIsParsedDashboard(t *testing.T) {
	root := t.TempDir()
	worktree := filepath.Join(root, "appleworm")
	output := filepath.Join(worktree, "data", "research")
	state := filepath.Join(output, "state")
	submissions := filepath.Join(root, "submissions", "staged")
	if err := os.MkdirAll(filepath.Join(worktree, "logs"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(submissions, 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(worktree, "logs", "daemon.log"), "2026/05/28 12:00:00 INFO APPLEWORM Autonomous Daemon started successfully\n2026/05/28 12:00:01 INFO Slack Socket Mode connected for app mentions\n")
	writeTestFile(t, filepath.Join(state, "current_coverage.json"), `{"session_id":"s1","event":"recon_planned","updated_at":"2026-05-28T10:00:00Z","planned_cells":2,"completed_cells":1,"finding_count":3,"cells":[{"vector":"TCC Bypass Chains","status":"pending","finding_count":2}]}`)
	writeTestFile(t, filepath.Join(state, "lead_index.json"), `{"updated_at":"2026-05-28T10:00:00Z","lead_count":2,"leads":[{"title":"TCC chain PoC","path":"/hunts/tcc.md","status":"verified","tags":["tcc","chain"]},{"title":"TADFU HOLD","path":"/hunts/tadfu.md","status":"deferred","tags":["hardware"]}]}`)
	writeTestFile(t, filepath.Join(state, "resource_status.json"), `{"free_gb":1353,"total_gb":1858,"pressure":"ok","should_start_jobs":true,"cleanup_required":false}`)
	writeTestFile(t, filepath.Join(worktree, "data", "self-improvement", "runtime-policy.json"), `{"policy_hash":"abcdef1234567890","focus_vectors":["Hardware Interface Exploitation"],"optimization_types":["bounty_optimization"]}`)
	writeTestFile(t, filepath.Join(worktree, "data", "variant-hunting", "latest-plan.json"), `{"generated_at":"2026-05-28T10:00:00Z","release_count":2,"cve_count":5,"comparable_targets":[{"cve_id":"CVE-2026-12345","component":"Kernel","vuln_class":"use_after_free","payout_hint":"$100K-$250K"}]}`)
	writeTestFile(t, filepath.Join(worktree, "scripts", "mlx-server.sh"), "#!/usr/bin/env bash\nif [ \"$1\" = status-detail ]; then echo 'down model= profile=fast port=8899 paused=0'; else echo down; fi\n")
	writeTestFile(t, filepath.Join(root, "submissions", "finding.md"), "draft")

	bot := New(Config{
		WorktreeDir:          worktree,
		ResearchRoot:         root,
		ResearchOutputDir:    output,
		SubmissionStagingDir: submissions,
		WorkerCount:          4,
		MaxParallelHunts:     8,
	})

	status := bot.statusSummary()
	for _, want := range []string{"*APPLEWORM dashboard*", "*Hunt:*", "*Resources:*", "*Leads:*", "blocked `1`", "user/hardware blocked `1`", "*Variants:*", "CVE-2026-12345", "*Submissions:*", "ready/staged `0`", "*Steering:*"} {
		if !strings.Contains(status, want) {
			t.Fatalf("status missing %q:\n%s", want, status)
		}
	}
	for _, want := range []string{"frontier in-flight: claude", "codex", "MLX advisory: `down`"} {
		if !strings.Contains(status, want) {
			t.Fatalf("status resource line missing %q:\n%s", want, status)
		}
	}
	if strings.Contains(status, "in-flight agents: claude") {
		t.Fatalf("status kept ambiguous frontier/MLX wording:\n%s", status)
	}
	if strings.Contains(status, "confirmed findings") || strings.Contains(status, "historical") || strings.Contains(status, "finding ledger") {
		t.Fatalf("dashboard must not surface historical finding counts:\n%s", status)
	}
	if strings.Contains(status, "APPLEWORM local Codex-first configuration") {
		t.Fatalf("metadata lead leaked into status: %s", status)
	}
}

func TestResourceQuestionGetsDirectAnswer(t *testing.T) {
	root := t.TempDir()
	worktree := filepath.Join(root, "appleworm")
	output := filepath.Join(worktree, "data", "research")
	state := filepath.Join(output, "state")
	if err := os.MkdirAll(filepath.Join(worktree, "logs"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(worktree, "logs", "daemon.log"), strings.Join([]string{
		"2026/05/28 12:00:00 INFO APPLEWORM Autonomous Daemon started successfully",
		"2026/05/28 12:00:01 INFO Executing real vulnerability hunt cell_id cell-1",
		"2026/05/28 12:00:02 INFO agent provider execution starting provider codex cell_id cell-1",
		"2026/05/28 12:00:03 INFO Executing real vulnerability hunt cell_id cell-2",
		"2026/05/28 12:00:04 INFO Hunt completed successfully cell_id cell-2",
	}, "\n"))
	writeTestFile(t, filepath.Join(state, "current_coverage.json"), `{"planned_cells":2,"completed_cells":1}`)
	writeTestFile(t, filepath.Join(state, "resource_status.json"), `{"free_gb":1353,"total_gb":1858,"pressure":"ok","should_start_jobs":true,"cleanup_required":false}`)
	writeTestFile(t, filepath.Join(worktree, "scripts", "mlx-server.sh"), "#!/usr/bin/env bash\nif [ \"$1\" = status-detail ]; then echo 'down model= profile=fast port=8899 paused=0'; else echo down; fi\n")

	bot := New(Config{WorktreeDir: worktree, ResearchOutputDir: output, WorkerCount: 4, MaxParallelHunts: 8})
	reply := bot.answerMention("<@U123> resource usage? How many leads concurrently?", "U999")
	for _, want := range []string{"*APPLEWORM resource usage*", "*CPU:*", "*Memory:*", "active `1`", "started `2/2`", "limit `8`", "workers `4`", "*Frontier in-flight:*", "*MLX advisory:* `down`"} {
		if !strings.Contains(reply, want) {
			t.Fatalf("resource reply missing %q:\n%s", want, reply)
		}
	}
	if strings.Contains(reply, "*In-flight agents:*") {
		t.Fatalf("resource reply kept ambiguous in-flight wording: %s", reply)
	}
	if strings.Contains(reply, "*APPLEWORM dashboard*") {
		t.Fatalf("resource question fell back to dashboard: %s", reply)
	}
}

func TestLastVariantRefreshLineSupersedesRecoveredMLXRestart(t *testing.T) {
	worktree := t.TempDir()
	if err := os.MkdirAll(filepath.Join(worktree, "logs"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(worktree, "scripts"), 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(worktree, "logs", "variant-refresh.log"), strings.Join([]string{
		"[2026-07-11T19:48:51] ERROR: MLX restart still failed after variant-refresh; status=down.",
	}, "\n"))
	writeTestFile(t, filepath.Join(worktree, "scripts", "mlx-server.sh"), "#!/usr/bin/env bash\necho 'up model=mlx-community/Qwen3-14B-4bit profile=fast port=8899 paused=0'\n")
	if err := os.Chmod(filepath.Join(worktree, "scripts", "mlx-server.sh"), 0755); err != nil {
		t.Fatal(err)
	}

	got := lastVariantRefreshLine(worktree)
	if strings.Contains(got, "ERROR: MLX restart still failed") {
		t.Fatalf("expected recovered MLX line, got stale failure: %s", got)
	}
	if !strings.Contains(got, "MLX recovered after variant-refresh") || !strings.Contains(got, "Qwen3-14B-4bit") {
		t.Fatalf("expected recovered MLX summary, got: %s", got)
	}
}

func TestNaturalQuestionUsesLLMAnswerer(t *testing.T) {
	root := t.TempDir()
	worktree := filepath.Join(root, "appleworm")
	output := filepath.Join(worktree, "data", "research")
	state := filepath.Join(output, "state")
	requireDirs(t, filepath.Join(worktree, "logs"), state)
	writeTestFile(t, filepath.Join(worktree, "logs", "daemon.log"), "2026/05/28 12:00:00 INFO APPLEWORM Autonomous Daemon started successfully\n")
	writeTestFile(t, filepath.Join(state, "current_coverage.json"), `{"session_id":"s1","planned_cells":2,"completed_cells":1}`)
	writeTestFile(t, filepath.Join(state, "resource_status.json"), `{"free_gb":1353,"total_gb":1858,"pressure":"ok","should_start_jobs":true}`)

	called := false
	bot := New(Config{
		WorktreeDir:       worktree,
		ResearchRoot:      root,
		ResearchOutputDir: output,
		WorkerCount:       4,
		MaxParallelHunts:  8,
		LLMAnswersEnabled: true,
		LLMAnswerer: func(ctx context.Context, question string, snapshot map[string]string) (string, error) {
			called = true
			if !strings.Contains(question, "cpu usage") {
				t.Fatalf("unexpected question: %q", question)
			}
			if !strings.Contains(snapshot["resources"], "*CPU:*") {
				t.Fatalf("snapshot missing resources: %#v", snapshot)
			}
			return "*LLM answer*\nCPU and memory are in the resource snapshot. xapp-secret-token", nil
		},
	})

	reply := bot.answerMention("<@U123> cpu usage?", "U999")
	if !called {
		t.Fatal("LLM answerer was not called")
	}
	if !strings.Contains(reply, "*LLM answer*") || strings.Contains(reply, "xapp-secret-token") || !strings.Contains(reply, "[redacted]") {
		t.Fatalf("unexpected LLM reply: %s", reply)
	}
	if strings.Contains(reply, "*APPLEWORM dashboard*") || strings.Contains(reply, "*APPLEWORM resource usage*") {
		t.Fatalf("natural question fell back to deterministic reply: %s", reply)
	}
}

func TestLatestLeadQuestionGetsConcreteFinding(t *testing.T) {
	root := t.TempDir()
	output := filepath.Join(root, "data", "research")
	session := filepath.Join(output, "appleworm-session-1")
	state := filepath.Join(output, "state")
	requireDirs(t, session, state)
	writeTestFile(t, filepath.Join(state, "current_coverage.json"), `{"session_id":"appleworm-session-1","planned_cells":1}`)
	writeTestFile(t, filepath.Join(session, "findings.json"), `{
  "finding_count": 2,
  "results": [{
    "cell_id": "cell-1",
    "provider": "codex",
    "model": "gpt-5.5",
    "end_time": "2026-05-28T11:20:00Z",
    "findings": [
      {
        "id": "f1",
        "cell_id": "cell-1",
        "timestamp": "2026-05-28T11:19:00Z",
        "type": "auth_pattern",
        "severity": "medium",
        "description": "DeviceInterface exposes TADFU DFU XPC methods.",
        "evidence": "CMD: strings DeviceInterface\nPATH: /Library/Apple/System/Library/PrivateFrameworks/DeviceInterface.framework/Versions/A/DeviceInterface\nOUTPUT: complete_dfu",
        "is_promising": true,
        "tags": ["tadfu", "dfu"]
      }
    ]
  }]
}`)
	bot := New(Config{ResearchOutputDir: output})
	reply := bot.answerMention("<@U123> What's the latest lead?", "U999")
	for _, want := range []string{"*APPLEWORM latest lead*", "DeviceInterface exposes TADFU", "Target:", "Next:"} {
		if !strings.Contains(reply, want) {
			t.Fatalf("lead reply missing %q:\n%s", want, reply)
		}
	}
	if strings.Contains(reply, "*APPLEWORM dashboard*") {
		t.Fatalf("lead question fell back to dashboard: %s", reply)
	}
}

func TestLeadSummaryPrefersLiveYieldQueue(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	mem := filepath.Join(binDir, "appleworm-mem")
	script := `#!/bin/sh
if [ "$1" = "yield-plan" ]; then
case " $* " in
  *" -autonomous "*) ;;
  *) echo "missing -autonomous" >&2; exit 3 ;;
esac
cat <<'JSON'
[{"kind":"high-reward-lead","priority":126,"lead_key":"research-intel-thumbnail-zero-click-victim-artifact-template","reward_ceiling_usd":1000000,"skill":"reachability-harness-generator","required_artifact":"distinct Apple victim IPS/log"}]
JSON
elif [ "$1" = "hot-targets" ]; then
cat <<'JSON'
[{"key":"quicklook_thumbnails-applejpegxl__libjxl","score":216,"budget":"open","target":{"boundary":"QuickLook thumbnails","parser":"AppleJPEGXL","format":"jxl","class":"memory-safety-codec","method":"structure-preserving-fuzz"}}]
JSON
else
exit 2
fi
`
	if err := os.WriteFile(mem, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	output := filepath.Join(root, "data", "research")
	session := filepath.Join(output, "appleworm-session-1")
	if err := os.MkdirAll(session, 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(session, "findings.json"), `{"results":[{"findings":[{"description":"stale CAF AudioToolbox fallback"}]}]}`)

	bot := New(Config{WorktreeDir: root, ResearchOutputDir: output})
	reply := bot.leadSummary("what are the best current leads")
	for _, want := range []string{"*APPLEWORM best current leads*", "research-intel-thumbnail-zero-click", "QuickLook thumbnails / AppleJPEGXL / jxl"} {
		if !strings.Contains(reply, want) {
			t.Fatalf("live lead reply missing %q:\n%s", want, reply)
		}
	}
	if strings.Contains(reply, "stale CAF") {
		t.Fatalf("lead summary used stale fallback despite live queue:\n%s", reply)
	}
}

func TestSummarizeLeadsFiltersMetadata(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "lead_index.json")
	writeTestFile(t, path, `{"updated_at":"2026-05-28T10:00:00Z","lead_count":3,"leads":[
{"title":"Rules of engagement","path":"/Users/example/Source/research/apple/CLAUDE.md","status":"verified","tags":["chain"]},
{"title":"APPLEWORM M2 runtime settings","path":"/Users/example/Source/research/apple/config/runtime.yaml","status":"verified","tags":["chain"]},
{"title":"Info","path":"/Users/example/Source/research/apple/hunts/foo/Info.plist","status":"unknown","tags":["tcc"]},
{"title":"TCC chain PoC","path":"/Users/example/Source/research/apple/hunts/tcc.md","status":"verified","tags":["tcc","chain"]}
]}`)
	got := summarizeLeads(path)
	if strings.Contains(got, "Rules of engagement") || strings.Contains(got, "runtime settings") || strings.Contains(got, "Info") {
		t.Fatalf("metadata lead leaked: %s", got)
	}
	if !strings.Contains(got, "TCC chain PoC") {
		t.Fatalf("real lead missing: %s", got)
	}
}

func TestSummarizeLeadsGivesGenericFindingsUsefulNames(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "lead_index.json")
	writeTestFile(t, path, `{"updated_at":"2026-05-28T10:00:00Z","lead_count":1,"leads":[
{"title":"findings","path":"/Users/example/Source/research/apple/appleworm/appleworm-session-1/findings.json","status":"verified","tags":["sip","sandbox","xpc"],"priority_score":140}
]}`)

	got := summarizeLeads(path)
	if strings.Contains(got, "`findings`") {
		t.Fatalf("generic findings title leaked: %s", got)
	}
	if !strings.Contains(got, "Lead: sip/sandbox/xpc") {
		t.Fatalf("derived lead title missing: %s", got)
	}
}

func TestClusterQuestionReturnsPayoutChains(t *testing.T) {
	output := t.TempDir()
	state := filepath.Join(output, "state")
	writeTestFile(t, filepath.Join(state, "lead_index.json"), `{"updated_at":"2026-05-28T10:00:00Z","lead_count":2,"clusters":[
{"id":"media_parser_zero_click","topic":"Media parser / EXR 0-click chain","payout_tier":"$100K-$250K","status":"active","priority_score":220,"lead_count":2,"lead_titles":["exr_imessage_chain_submission.zip"],"reasons":["0-click media/parser chain surface","evidence or PoC artifact"]}
]}`)
	bot := New(Config{ResearchOutputDir: output})

	reply := bot.answerMention("<@U123> do we have clustered huge payout chains?", "U999")
	for _, want := range []string{"*APPLEWORM lead clusters*", "Media parser / EXR", "$100K-$250K", "exr_imessage_chain_submission.zip"} {
		if !strings.Contains(reply, want) {
			t.Fatalf("cluster reply missing %q:\n%s", want, reply)
		}
	}
}

func TestSummarizeRecentErrorsIgnoresRestartCancellation(t *testing.T) {
	lines := []string{
		"2026/05/28 13:08:12 ERROR Vector hunting failed error canceled",
		"2026/05/28 13:08:12 WARN  Failed to store final coverage snapshot error canceled",
		"2026/05/28 13:08:12 ERROR agent provider execution failed error context canceled",
		"2026/05/28 13:08:12 ERROR Some hunting operations failed error_count 7 total_cells 8",
	}
	if got := summarizeRecentErrors(lines); got != "none in current daemon run" {
		t.Fatalf("restart cancellations counted as issues: %s", got)
	}
}

func TestSteeringCommandPersistsDirective(t *testing.T) {
	worktree := t.TempDir()
	bot := New(Config{WorktreeDir: worktree})

	reply := bot.answerMention("<@U123> steer focus TCC chains with SIP-on evidence", "U999")
	if !strings.Contains(reply, "Steering updated") {
		t.Fatalf("unexpected steering reply: %s", reply)
	}
	data, err := os.ReadFile(filepath.Join(worktree, "data", "slack-steering", "current.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "focus TCC chains") {
		t.Fatalf("directive not persisted: %s", string(data))
	}
	if got := bot.answerMention("steer status", "U999"); !strings.Contains(got, "focus TCC chains") {
		t.Fatalf("status missing directive: %s", got)
	}
}

func TestPriorityIntelStatementPersistsSteering(t *testing.T) {
	worktree := t.TempDir()
	bot := New(Config{WorktreeDir: worktree})

	reply := bot.answerMention("<@U123> SIP bypasses pay a LOT btw", "U999")
	if !strings.Contains(reply, "Priority captured") {
		t.Fatalf("priority statement was not captured: %s", reply)
	}
	if strings.Contains(reply, "*APPLEWORM dashboard*") {
		t.Fatalf("priority statement fell back to dashboard: %s", reply)
	}
	data, err := os.ReadFile(filepath.Join(worktree, "data", "slack-steering", "current.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Prioritize SIP bypass chains") {
		t.Fatalf("SIP steering not persisted: %s", string(data))
	}
}

func TestCodeAgentCommandDefaultsToCodex(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "repo")
	bot := New(Config{CodeCodexBin: "/tmp/codex"})

	cmd, agentName, err := bot.codeAgentCommand(context.Background(), repo, "do it")
	if err != nil {
		t.Fatal(err)
	}
	if agentName != "codex" {
		t.Fatalf("agent = %q, want codex", agentName)
	}
	if cmd.Path != "/tmp/codex" {
		t.Fatalf("path = %q, want /tmp/codex", cmd.Path)
	}
	if cmd.Dir != repo {
		t.Fatalf("dir = %q, want %q", cmd.Dir, repo)
	}
	args := strings.Join(cmd.Args, "\x00")
	for _, want := range []string{"exec", "--ask-for-approval", "never", "--cd", repo, "--sandbox", "workspace-write", "--skip-git-repo-check", "--color", "never", "--ephemeral"} {
		if !strings.Contains(args, want) {
			t.Fatalf("codex args missing %q: %#v", want, cmd.Args)
		}
	}
	if cmd.Args[1] != "--ask-for-approval" {
		t.Fatalf("codex approval flag must be global before exec: %#v", cmd.Args)
	}
	if indexArg(cmd.Args, "--ask-for-approval") > indexArg(cmd.Args, "exec") {
		t.Fatalf("codex approval flag must precede exec subcommand: %#v", cmd.Args)
	}
	if got := cmd.Args[len(cmd.Args)-1]; got != "-" {
		t.Fatalf("last arg = %q, want stdin prompt marker", got)
	}
	if strings.Contains(args, "--print") {
		t.Fatalf("codex command unexpectedly used claude print mode: %#v", cmd.Args)
	}
	if got := codeAgentCoauthor(agentName); !strings.Contains(got, "OpenAI Codex") {
		t.Fatalf("codex coauthor = %q", got)
	}
}

func TestCodeAgentCommandSupportsClaudeFallback(t *testing.T) {
	bot := New(Config{
		CodeProvider:  "claude",
		CodeClaudeBin: "/tmp/claude",
		CodeModel:     "test-model",
	})

	cmd, agentName, err := bot.codeAgentCommand(context.Background(), "/tmp/repo", "do it")
	if err != nil {
		t.Fatal(err)
	}
	if agentName != "claude" {
		t.Fatalf("agent = %q, want claude", agentName)
	}
	args := strings.Join(cmd.Args, "\x00")
	for _, want := range []string{"/tmp/claude", "--print", "--dangerously-skip-permissions", "--no-session-persistence", "--model", "test-model"} {
		if !strings.Contains(args, want) {
			t.Fatalf("claude args missing %q: %#v", want, cmd.Args)
		}
	}
	if got := codeAgentCoauthor(agentName); !strings.Contains(got, "Claude Fable") {
		t.Fatalf("claude coauthor = %q", got)
	}
}

func TestCodeAgentCommandRejectsUnknownProvider(t *testing.T) {
	bot := New(Config{CodeProvider: "llama"})

	if _, _, err := bot.codeAgentCommand(context.Background(), "/tmp/repo", "do it"); err == nil {
		t.Fatal("expected unsupported provider error")
	}
}

func TestStructuredLeadQuestionsDoNotRunAgent(t *testing.T) {
	for _, question := range []string{
		"current leads?",
		"what are the best current leads?",
		"latest findings",
		"status",
		"resources?",
	} {
		if !shouldUseStructuredReply(strings.ToLower(question)) {
			t.Fatalf("question should use structured reply: %q", question)
		}
	}
}

func indexArg(args []string, want string) int {
	for i, arg := range args {
		if arg == want {
			return i
		}
	}
	return -1
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(path, "finding.md") {
		content = content + time.Now().String()
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func requireDirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
}
