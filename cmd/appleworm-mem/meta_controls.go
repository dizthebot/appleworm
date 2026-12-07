package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

func cmdVerificationEvidence(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "verification-evidence: record|status required")
		os.Exit(2)
	}
	switch args[0] {
	case "record":
		fs := flag.NewFlagSet("verification-evidence record", flag.ExitOnError)
		session := fs.String("session", "", "session/pass id")
		root := fs.String("root", "", "source root")
		cwd := fs.String("cwd", "", "working directory where command ran")
		command := fs.String("command", "", "exact command line observed")
		argvRaw := fs.String("argv", "", "exact executed argv as JSON array; preferred over shell command parsing")
		kind := fs.String("kind", "", "optional verifier kind override")
		scope := fs.String("scope", "", "change/evidence scope")
		status := fs.String("status", "", "passed|failed|rejected; defaults from command safety and exit code")
		exitCode := fs.Int("exit-code", -999, "observed process exit code")
		outputSummary := fs.String("output-summary", "", "short output summary or artifact pointer")
		jsonOut := fs.Bool("json", false, "emit the written row as JSON")
		_ = fs.Parse(args[1:])
		argv, err := parseVerificationEvidenceArgv(*argvRaw)
		if err != nil {
			fmt.Fprintln(os.Stderr, "verification-evidence record:", err)
			os.Exit(2)
		}
		if strings.TrimSpace(*command) == "" && len(argv) == 0 {
			fmt.Fprintln(os.Stderr, "verification-evidence record: -command or -argv required")
			os.Exit(2)
		}
		if *exitCode == -999 {
			fmt.Fprintln(os.Stderr, "verification-evidence record: -exit-code required")
			os.Exit(2)
		}
		rec, err := learning.RecordVerificationEvidence(learning.VerificationEvidenceRecord{
			SessionID:     *session,
			Root:          *root,
			CWD:           *cwd,
			Command:       *command,
			Argv:          argv,
			Kind:          *kind,
			Scope:         *scope,
			Status:        *status,
			ExitCode:      *exitCode,
			OutputSummary: *outputSummary,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(rec)
			return
		}
		fmt.Printf("recorded verification evidence status=%s kind=%s id=%s\n", rec.Status, rec.Kind, rec.ID)
		if rec.RejectReason != "" {
			fmt.Printf("reject=%s\n", rec.RejectReason)
		}
	case "status":
		fs := flag.NewFlagSet("verification-evidence status", flag.ExitOnError)
		n := fs.Int("n", 20, "recent rows to include")
		jsonOut := fs.Bool("json", false, "emit JSON stats")
		_ = fs.Parse(args[1:])
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(learning.VerificationEvidenceStatsFor(*n))
			return
		}
		fmt.Print(learning.VerificationEvidenceSummary(*n))
	default:
		fmt.Fprintln(os.Stderr, "verification-evidence: record|status required")
		os.Exit(2)
	}
}

func parseVerificationEvidenceArgv(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var argv []string
	if err := json.Unmarshal([]byte(raw), &argv); err != nil {
		return nil, fmt.Errorf("-argv must be a JSON string array: %w", err)
	}
	for i, arg := range argv {
		if strings.TrimSpace(arg) == "" {
			return nil, fmt.Errorf("-argv[%d] is empty", i)
		}
	}
	return argv, nil
}

func cmdSubagentPolicy(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "subagent-policy: check required")
		os.Exit(2)
	}
	switch args[0] {
	case "check":
		fs := flag.NewFlagSet("subagent-policy check", flag.ExitOnError)
		role := fs.String("role", "", "readonly|checker|mutator")
		category := fs.String("category", "", "read|search|disasm|build-test|ledger-write|source-write|runtime-exec|vm-device|package-write|delegate|final-verification")
		agent := fs.String("agent", "", "agent id")
		maker := fs.String("maker", "", "maker agent id for checker separation")
		checker := fs.String("checker", "", "checker agent id for mutator separation")
		depth := fs.Int("depth", 0, "delegation depth")
		active := fs.Int("active", 0, "currently active sibling subagents")
		maxDepth := fs.Int("max-depth", 1, "maximum delegation depth")
		maxConcurrent := fs.Int("max-concurrent", 4, "maximum active sibling subagents")
		jsonOut := fs.Bool("json", false, "emit JSON decision")
		_ = fs.Parse(args[1:])
		decision := learning.EvaluateSubagentPolicy(learning.SubagentPolicyRequest{
			Role:             learning.SubagentRole(*role),
			Category:         learning.SubagentToolCategory(*category),
			AgentID:          *agent,
			MakerID:          *maker,
			CheckerID:        *checker,
			Depth:            *depth,
			ActiveConcurrent: *active,
			Limits: learning.SubagentPolicyLimits{
				MaxDepth:      *maxDepth,
				MaxConcurrent: *maxConcurrent,
			},
		})
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(decision)
		} else if decision.Allowed {
			fmt.Println("allow: allowed")
		} else {
			fmt.Printf("deny: %s\n", decision.Reason)
		}
		if !decision.Allowed {
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "subagent-policy: check required")
		os.Exit(2)
	}
}

func cmdSkillUsage(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "skill-usage: record|status required")
		os.Exit(2)
	}
	switch args[0] {
	case "record":
		fs := flag.NewFlagSet("skill-usage record", flag.ExitOnError)
		name := fs.String("name", "", "skill name; defaults from parent directory")
		path := fs.String("path", "", "path to SKILL.md")
		action := fs.String("action", "use", "view|use|patch|archive|pin|unpin")
		createdBy := fs.String("created-by", "", "agent/operator that created the sidecar row")
		provenance := fs.String("provenance", "", "source/build/context provenance for this usage")
		jsonOut := fs.Bool("json", false, "emit the updated entry as JSON")
		_ = fs.Parse(args[1:])
		entry, err := learning.RecordSkillUsage(learning.SkillUsageRecord{
			Name:       *name,
			Path:       *path,
			Action:     learning.SkillUsageAction(*action),
			CreatedBy:  *createdBy,
			Provenance: *provenance,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(entry)
			return
		}
		fmt.Printf("recorded skill usage name=%s action=%s state=%s use=%d view=%d patch=%d\n", entry.Name, entry.LastAction, entry.State, entry.UseCount, entry.ViewCount, entry.PatchCount)
	case "status":
		fs := flag.NewFlagSet("skill-usage status", flag.ExitOnError)
		jsonOut := fs.Bool("json", false, "emit JSON sidecar")
		_ = fs.Parse(args[1:])
		doc := learning.ReadSkillUsageDoc()
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(doc)
			return
		}
		fmt.Printf("SKILL USAGE SIDECAR entries=%d updated_unix=%d\n", len(doc.Entries), doc.UpdatedUnix)
		for _, entry := range doc.Entries {
			fmt.Printf("- %s state=%s use=%d view=%d patch=%d path=%s\n", entry.Name, entry.State, entry.UseCount, entry.ViewCount, entry.PatchCount, entry.Path)
		}
	default:
		fmt.Fprintln(os.Stderr, "skill-usage: record|status required")
		os.Exit(2)
	}
}
