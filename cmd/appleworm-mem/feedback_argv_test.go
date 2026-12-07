package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Use the real command in a subprocess because malformed argv exits the CLI.
// All writes, including escalation projections, stay inside the fixture root.
func TestFeedbackArgvHelper(t *testing.T) {
	if os.Getenv("APPLEWORM_TEST_FEEDBACK_ARGV_HELPER") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			learning.SetDataRoot("data/learning")
			cmdFeedback(os.Args[i+1:])
			return
		}
	}
	t.Fatal("missing helper argv separator")
}

func runFeedbackArgv(t *testing.T, root string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestFeedbackArgvHelper$", "--"}, args...)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "APPLEWORM_TEST_FEEDBACK_ARGV_HELPER=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return string(out), exit.ExitCode()
	}
	t.Fatalf("launch helper: %v", err)
	return "", -1
}

func TestFeedbackArgvRejectsUnparsedArgumentsBeforeWriting(t *testing.T) {
	for _, kind := range []string{"action", "observation"} {
		for _, tc := range []struct {
			name string
			args []string
			want string
		}{
			{"bool operand", []string{"-lead", "fixture", "-resource-delta", "text", "-outcome", "parsed"}, "text"},
			{"leading positional", []string{"stray", "-lead", "fixture"}, "stray"},
			{"trailing positional", []string{"-lead", "fixture", "trailing"}, "trailing"},
			{"end of flags", []string{"-lead", "fixture", "--", "-outcome", "parsed"}, "-outcome"},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				out, code := runFeedbackArgv(t, root, append([]string{kind}, tc.args...)...)
				if code != 2 || !strings.Contains(out, "feedback "+kind+": unexpected positional argument") || !strings.Contains(out, tc.want) {
					t.Fatalf("exit=%d output=%q; want exit 2 naming unexpected positional argument %q", code, out, tc.want)
				}
				if _, err := os.Stat(filepath.Join(root, "data", "learning", "feedback.jsonl")); !os.IsNotExist(err) {
					t.Fatalf("rejected command must not create a ledger, stat error=%v", err)
				}
			})
		}
	}
}

func TestFeedbackArgvValidBoolSyntaxPreservesFollowingFlags(t *testing.T) {
	for _, tc := range []struct {
		arg  string
		want bool
	}{
		{"-resource-delta", true},
		{"-resource-delta=true", true},
		{"-resource-delta=false", false},
	} {
		t.Run(tc.arg, func(t *testing.T) {
			root := t.TempDir()
			out, code := runFeedbackArgv(t, root, "action", "-id", "fixture-action", "-lead", "fixture", tc.arg,
				"-action-type", "meta-evolve", "-cheap-filter", "CLI fixture", "-oracle", "JSON readback",
				"-expected-artifact", "feedback.jsonl", "-stop-rule", "fixture row recorded", "-input", "following flags survived")
			if code != 0 || !strings.Contains(out, "recorded feedback action") {
				t.Fatalf("valid action exit=%d output=%s", code, out)
			}
			out, code = runFeedbackArgv(t, root, "observation", "-id", "fixture-action", "-lead", "fixture", tc.arg,
				"-outcome", "runnable", "-oracle-result", "following flags survived", "-failure-class", "none",
				"-next-action", "extend", "-artifact", "NONE", "-memory-write", "appleworm-mem intervene -tier loop -change fixture")
			if code != 0 || !strings.Contains(out, "recorded feedback observation") {
				t.Fatalf("valid observation exit=%d output=%s", code, out)
			}
			raw, err := os.ReadFile(filepath.Join(root, "data", "learning", "feedback.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			rows := strings.Split(strings.TrimSpace(string(raw)), "\n")
			if len(rows) != 2 {
				t.Fatalf("want action and observation, got %d rows", len(rows))
			}
			for i, line := range rows {
				var rec learning.FeedbackRecord
				if err := json.Unmarshal([]byte(line), &rec); err != nil {
					t.Fatal(err)
				}
				if rec.ResourceDelta != tc.want || rec.ID != "fixture-action" || rec.Lead != "fixture" {
					t.Fatalf("row %d lost flags: %+v", i, rec)
				}
				if i == 0 && rec.Input != "following flags survived" || i == 1 && rec.OracleResult != "following flags survived" {
					t.Fatalf("row %d lost downstream flag: %+v", i, rec)
				}
			}
		})
	}
}

func TestFeedbackArgvRejectsOtherwiseValidCommandsWithoutAppending(t *testing.T) {
	for _, kind := range []string{"action", "observation"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			action := []string{"action", "-id", "fixture-action", "-lead", "fixture", "-action-type", "meta-evolve",
				"-cheap-filter", "CLI fixture", "-oracle", "JSON readback", "-expected-artifact", "feedback.jsonl",
				"-stop-rule", "fixture row recorded"}
			if out, code := runFeedbackArgv(t, root, action...); code != 0 {
				t.Fatalf("seed action exit=%d output=%s", code, out)
			}
			ledger := filepath.Join(root, "data", "learning", "feedback.jsonl")
			before, err := os.ReadFile(ledger)
			if err != nil {
				t.Fatal(err)
			}
			args := append([]string(nil), action...)
			if kind == "observation" {
				args = []string{kind, "-id", "fixture-action", "-lead", "fixture", "-outcome", "runnable",
					"-oracle-result", "fixture result", "-failure-class", "none", "-next-action", "extend",
					"-memory-write", "appleworm-mem intervene -tier loop -change fixture"}
			} else {
				args[2] = "second-action"
				args[4] = "second-lead"
			}
			args = append(args, "-resource-delta", "stray", "-artifact", "silently ignored")
			out, code := runFeedbackArgv(t, root, args...)
			if code != 2 || !strings.Contains(out, "unexpected positional argument \"stray\"") {
				t.Fatalf("exit=%d output=%q; want argument rejection before writing", code, out)
			}
			after, err := os.ReadFile(ledger)
			if err != nil || string(after) != string(before) {
				t.Fatalf("rejected command changed existing ledger: read error=%v\nbefore=%s\nafter=%s", err, before, after)
			}
		})
	}
}
