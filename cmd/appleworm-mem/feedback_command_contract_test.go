package main

import (
	"strings"
	"testing"
)

const validGeneratedFeedbackAction = "./bin/appleworm-mem feedback action -lead blocker-unlock:external-admission " +
	"-action-type meta-evolve -target 'yield blocker external-admission' -input 'count=3' " +
	"-cheap-filter 'confirm blocker_class=external-admission still lacks a structured admission delta' " +
	"-oracle 'admission-scan structured verdict' " +
	"-expected-artifact 'structured resource-delta artifact for the exact related lead' " +
	"-stop-rule 'resource-delta artifact recorded or exact still-blocked class named' " +
	"&& ./bin/appleworm-mem yield-plan next -json -n 20"

const validGeneratedFeedbackObservation = "./bin/appleworm-mem feedback observation -id abc -lead zero-click-scout:messages " +
	"-outcome runnable -oracle-result 'scout completed' -artifact work/leads/zero/zero_click_scout.md " +
	"-failure-class none -next-action extend " +
	"-memory-write './bin/appleworm-mem observe -lead zero-click-scout:messages -surface messages-blastdoor -strategy zero-click-scout -outcome parsed -class 0-click-victim-artifact-template -method runtime-trace -location zero-click-scout:messages-blastdoor'"

// RED: the exact defect two source requests reported and that sat unfixed for 32 days --
// a generated queue command the CLI rejects with exit 2.
func TestGeneratedFeedbackActionIssuesRejectsCLIRejectedCommands(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    string
	}{{
		name:    "omits cheap-filter entirely",
		command: strings.Replace(validGeneratedFeedbackAction, "-cheap-filter 'confirm blocker_class=external-admission still lacks a structured admission delta' ", "", 1),
		want:    "-action-type, -cheap-filter, and -oracle required",
	}, {
		name:    "cheap-filter present but empty",
		command: strings.Replace(validGeneratedFeedbackAction, "'confirm blocker_class=external-admission still lacks a structured admission delta'", "''", 1),
		want:    "-action-type, -cheap-filter, and -oracle required",
	}, {
		name:    "omits expected-artifact",
		command: strings.Replace(validGeneratedFeedbackAction, "-expected-artifact 'structured resource-delta artifact for the exact related lead' ", "", 1),
		want:    "-expected-artifact required",
	}, {
		name:    "vague stop rule",
		command: strings.Replace(validGeneratedFeedbackAction, "'resource-delta artifact recorded or exact still-blocked class named'", "'until done'", 1),
		want:    "-stop-rule must be objective",
	}, {
		name:    "omits stop-rule",
		command: strings.Replace(validGeneratedFeedbackAction, "-stop-rule 'resource-delta artifact recorded or exact still-blocked class named' ", "", 1),
		want:    "-stop-rule required",
	}, {
		name:    "proactive loop without progress marker",
		command: validGeneratedFeedbackAction + " ; ./bin/appleworm-mem feedback action -lead l -action-type verify -cheap-filter c -oracle o -expected-artifact a -stop-rule 'artifact recorded' -loop-kind proactive -loop-trigger feedback-row",
		want:    "-progress-marker required",
	}, {
		name:    "omits lead",
		command: strings.Replace(validGeneratedFeedbackAction, "-lead blocker-unlock:external-admission ", "", 1),
		want:    "lead required",
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issues := GeneratedFeedbackActionIssues(tc.command)
			if len(issues) == 0 {
				t.Fatalf("command must be flagged as CLI-rejected: %s", tc.command)
			}
			if !strings.Contains(strings.Join(issues, " | "), tc.want) {
				t.Fatalf("issue %q does not name the rejection %q", issues, tc.want)
			}
		})
	}
}

// GREEN opposite edge: valid commands, and commands this check has no business touching, must
// stay silent. A gate that flags neighboring valid rows is worse than the defect it catches.
func TestGeneratedFeedbackActionIssuesKeepsValidAndUnrelatedCommandsClean(t *testing.T) {
	cases := []struct{ name, command string }{
		{"valid compound command", validGeneratedFeedbackAction},
		{"no feedback action at all", "./bin/appleworm-mem yield-plan next -json -n 20 && ./bin/appleworm-mem doctor"},
		{"empty command", ""},
		{"proactive loop with progress marker", validGeneratedFeedbackAction + " -loop-kind proactive -loop-trigger feedback-row -progress-marker 'data/learning/feedback.jsonl gains a paired observation for this resolution key'"},
		{"values carrying shell substitution and separators", `id=x-$(date -u +%Y%m%dT%H%M%SZ); ./bin/appleworm-mem feedback action -id "$id" -lead smb-xsym -action-type verify -target 'smbfs:_smbfs_readlink' -input "seed; with; semicolons" -cheap-filter "sample still decodes" -oracle "verify-vm -sip-on smoke" -expected-artifact "$art" -stop-rule "IPS captured in a distinct victim or typed blocker recorded" -provenance "source_rev=$(git rev-parse HEAD);target_build=26A5421a" && echo done`},
		{"observation commands are not this check's business", `./bin/appleworm-mem feedback observation -id abc -lead l -outcome runnable -oracle-result "ok" -artifact NONE -failure-class none -next-action extend -memory-write "./bin/appleworm-mem observe -lead l"`},
		{"unrelated binary named feedback action", `./other-tool feedback action -lead l`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if issues := GeneratedFeedbackActionIssues(tc.command); len(issues) != 0 {
				t.Fatalf("valid/unrelated command must not be flagged, got %q for %s", issues, tc.command)
			}
		})
	}
}

func TestGeneratedFeedbackObservationIssuesRejectsClasslessObserveMemoryWrite(t *testing.T) {
	command := strings.Replace(validGeneratedFeedbackObservation, " -class 0-click-victim-artifact-template", "", 1)
	issues := GeneratedFeedbackObservationIssues(command)
	if len(issues) == 0 {
		t.Fatalf("classless generated observe memory-write must be flagged: %s", command)
	}
	joined := strings.Join(issues, " | ")
	for _, want := range []string{"memory-write", "observe", "-class"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("issue must name %q, got %q", want, issues)
		}
	}
}

func TestGeneratedFeedbackObservationIssuesRejectsImplicitCoverageClass(t *testing.T) {
	command := "./bin/appleworm-mem feedback observation -id abc -lead webkit:ipc " +
		"-outcome runnable -oracle-result ok -artifact NONE -failure-class none -next-action extend " +
		"-memory-write './bin/appleworm-mem observe -lead webkit:ipc -surface \"WebKit browser sandbox\" -strategy browser-sandbox-escape -outcome parsed -method runtime-trace -location webkit:ipc'"
	issues := GeneratedFeedbackObservationIssues(command)
	if len(issues) == 0 {
		t.Fatalf("generated observe memory-write must spell out -class instead of relying on coverage inference: %s", command)
	}
	if joined := strings.Join(issues, " | "); !strings.Contains(joined, "-class") {
		t.Fatalf("implicit-class issue must name -class, got %q", issues)
	}
}

func TestGeneratedFeedbackObservationIssuesRejectsInvalidCoverageMethod(t *testing.T) {
	command := strings.Replace(validGeneratedFeedbackObservation, "runtime-trace", "deterministic-scan", 1)
	issues := GeneratedFeedbackObservationIssues(command)
	if len(issues) == 0 {
		t.Fatalf("generated observe memory-write must reject out-of-vocabulary coverage method: %s", command)
	}
	if joined := strings.Join(issues, " | "); !strings.Contains(joined, "-method") || !strings.Contains(joined, "deterministic-scan") {
		t.Fatalf("invalid-method issue must name -method and value, got %q", issues)
	}
}

func TestGeneratedFeedbackObservationIssuesKeepsValidAndUnrelatedCommandsClean(t *testing.T) {
	cases := []struct{ name, command string }{
		{"valid observation memory write", validGeneratedFeedbackObservation},
		{"no feedback observation", validGeneratedFeedbackAction},
		{"observation without memory write", "./bin/appleworm-mem feedback observation -id abc -lead l -outcome runnable -oracle-result ok -artifact NONE -failure-class none -next-action extend"},
		{"non-observe memory write", "./bin/appleworm-mem feedback observation -id abc -lead l -outcome runnable -oracle-result ok -artifact NONE -failure-class none -next-action extend -memory-write './bin/appleworm-mem learn -surface s -claim c'"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if issues := GeneratedFeedbackObservationIssues(tc.command); len(issues) != 0 {
				t.Fatalf("valid/unrelated observation must not be flagged, got %q for %s", issues, tc.command)
			}
		})
	}
}

// The doctor check must FAIL on a queue that hands out a rejected command and PASS on a clean
// queue -- including when the offending command is a blocked row's unblock command, which is the
// only instruction such a row carries.
func TestDoctorGeneratedFeedbackCommandHealth(t *testing.T) {
	broken := strings.Replace(validGeneratedFeedbackAction, "-oracle 'admission-scan structured verdict' ", "", 1)

	ok, detail := doctorGeneratedFeedbackCommandHealth([]yieldNextItem{
		{Kind: "blocker-unlock", LeadKey: "blocker-unlock:external-admission", NextCommand: validGeneratedFeedbackAction},
		{Kind: "high-reward-lead", LeadKey: "reachable-parser:ssh", NextCommand: "./bin/appleworm-mem hot-targets -n 40"},
	})
	if !ok {
		t.Fatalf("clean queue must pass, got %s", detail)
	}

	ok, detail = doctorGeneratedFeedbackCommandHealth([]yieldNextItem{
		{Kind: "blocker-unlock", LeadKey: "blocker-unlock:external-admission", NextUnblockCommand: broken},
	})
	if ok {
		t.Fatalf("queue handing out a CLI-rejected unblock command must fail doctor")
	}
	if !strings.Contains(detail, "next_unblock_command") || !strings.Contains(detail, "blocker-unlock:external-admission") {
		t.Fatalf("detail must name the offending row and field, got %s", detail)
	}

	if ok, _ := doctorGeneratedFeedbackCommandHealth(nil); !ok {
		t.Fatalf("empty queue is not a generated-command defect")
	}
}

func TestDoctorGeneratedFeedbackCommandHealthFlagsClasslessObservationMemoryWrite(t *testing.T) {
	broken := strings.Replace(validGeneratedFeedbackObservation, " -class 0-click-victim-artifact-template", "", 1)
	ok, detail := doctorGeneratedFeedbackCommandHealth([]yieldNextItem{
		{Kind: "zero-click-scout", LeadKey: "zero-click-scout:messages", NextCommand: broken},
	})
	if ok {
		t.Fatalf("queue handing out a classless observe memory-write must fail doctor")
	}
	for _, want := range []string{"zero-click-scout:messages", "next_command", "memory-write", "-class"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail missing %q: %s", want, detail)
		}
	}
}

func TestDoctorGeneratedFeedbackCommandHealthFlagsMalformedAPPLEWORMMemNextCommand(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command string
		want    string
	}{
		{
			name:    "missing subcommand",
			command: "./bin/appleworm-mem -old 27.0 -old-build -new 27.0 -new-build -old-cache old -new-cache new -deadline -s artifact.json",
			want:    "missing a subcommand",
		},
		{
			name:    "empty diff flags",
			command: "./bin/appleworm-mem diff -old 27.0 -old-build -new 27.0 -new-build -old-cache old -new-cache new -images /usr/sbin/cupsd -deadline -s artifact.json",
			want:    "flag -old-build requires a value",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, detail := doctorGeneratedFeedbackCommandHealth([]yieldNextItem{
				{Kind: "variant-diff", LeadKey: "apple-cve-cve-2026-84554-macos-27-cups", NextCommand: tc.command},
			})
			if ok {
				t.Fatalf("malformed appleworm-mem queue command must fail doctor")
			}
			for _, want := range []string{"variant-diff", "apple-cve-cve-2026-84554-macos-27-cups", "next_command", tc.want} {
				if !strings.Contains(detail, want) {
					t.Fatalf("detail missing %q: %s", want, detail)
				}
			}
		})
	}
}

// Every command the live producers actually emit must satisfy the contract. This is the guard
// that covers producers added after this file, without anyone remembering to write a test.
func TestLiveYieldProducersEmitRunnableFeedbackActions(t *testing.T) {
	for _, autonomous := range []bool{false, true} {
		rows := yieldNextItems(yieldNextOptions{Limit: 60, Autonomous: autonomous})
		if len(rows) == 0 {
			t.Skipf("no queue rows available in this environment (autonomous=%v)", autonomous)
		}
		if issues := yieldQueueFeedbackCommandIssues(rows); len(issues) != 0 {
			t.Fatalf("live producers emit CLI-rejected feedback actions (autonomous=%v): %v", autonomous, issues)
		}
	}
}
