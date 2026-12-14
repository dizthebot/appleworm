package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
)

// Generated-command contract check.
//
// Every yield/blocker/repair producer hand-builds the `./bin/appleworm-mem feedback action ...`
// string a hunter is told to run. Nothing checked that the string it built would actually be
// ACCEPTED by that command. When a producer omitted or emptied a required field the defect was
// discovered the only way left: a hunter pasted the queue's next_command, got
// `feedback action: -action-type, -cheap-filter, and -oracle required` (exit 2), burned the
// attempt, and filed a source request. Two such requests sat unfixed in
// work/overseer-source-requests/ for 32 days (2026-07-29-method-rotation-next-command-missing-cheap-filter.md,
// 20260729-feedback-action-next-command-cheap-filter.md) and were the oldest rows in that inbox.
//
// The prior protection was a per-generator, opt-in substring assertion in tests
// (assertFeedbackActionCommandHasLoopBounds). That is weak in three ways this file removes:
// it is substring matching, which the rulebook forbids for gates; it cannot see an EMPTY value,
// a vague stop rule, or a proactive loop with no progress marker, all of which the CLI rejects;
// and it only guards the generators someone remembered to write a test for, so every new
// producer ships unguarded.
//
// Here the command is tokenized like a shell would, its flags are parsed into the same
// learning.FeedbackRecord the CLI builds, and learning.ValidateFeedbackAction (the exact
// function RecordFeedback calls) decides. The contract cannot drift from the CLI because it is
// the same function, and a producer added tomorrow is covered without touching this file.

// feedbackActionCommandPrefix is the invocation this contract governs. Producers emit the
// binary path literally, so matching the token pair is derivation from the emitted command,
// not a hardcoded target list.
const feedbackActionSubcommand = "feedback action"
const feedbackObservationSubcommand = "feedback observation"

var feedbackActionValueFlags = map[string]bool{
	"id": true, "lead": true, "action-type": true, "boundary": true, "target": true,
	"input": true, "cheap-filter": true, "oracle": true, "expected-artifact": true,
	"provenance": true, "confirmation-role": true, "stop-rule": true,
	"progress-marker": true, "lane": true, "loop-kind": true, "loop-trigger": true,
	"resolution-key": true, "reconcile-after-unix": true,
}

var feedbackObservationValueFlags = map[string]bool{
	"id": true, "lead": true, "outcome": true, "oracle-result": true, "artifact": true,
	"failure-class": true, "failure-subtype": true, "next-action": true, "memory-write": true,
	"provenance": true, "pre-target-blocked": true, "resolved-by": true, "required-build": true,
	"required-base": true, "required-capability": true, "required-resource": true,
}

var observeValueFlags = map[string]bool{
	"lead": true, "surface": true, "strategy": true, "outcome": true, "class": true,
	"method": true, "location": true, "build": true, "old-build": true, "evidence": true,
	"note": true, "coverage-key": true, "pre-target-blocked": true, "failure-subtype": true,
}

type cmdWord struct {
	text     string
	quoted   bool
	operator bool
}

// tokenizeShellCommand splits a command the way a POSIX shell word-splits it: single quotes are
// literal, double quotes allow escapes, `$( )` and backticks are consumed whole so their inner
// spaces never split a value, and control operators become their own tokens so one invocation
// can be sliced out of a compound command.
func tokenizeShellCommand(command string) []cmdWord {
	var (
		tokens  []cmdWord
		cur     strings.Builder
		started bool
		quoted  bool
	)
	flush := func() {
		if started {
			tokens = append(tokens, cmdWord{text: cur.String(), quoted: quoted})
			cur.Reset()
			started = false
			quoted = false
		}
	}
	runes := []rune(command)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		switch c {
		case ' ', '\t', '\n', '\r':
			flush()
		case '\'':
			started, quoted = true, true
			for i++; i < len(runes) && runes[i] != '\''; i++ {
				cur.WriteRune(runes[i])
			}
		case '"':
			started, quoted = true, true
			for i++; i < len(runes) && runes[i] != '"'; i++ {
				if runes[i] == '\\' && i+1 < len(runes) {
					i++
				}
				cur.WriteRune(runes[i])
			}
		case '\\':
			if i+1 < len(runes) {
				i++
				started = true
				cur.WriteRune(runes[i])
			}
		case '$', '`':
			// Command substitution: consume the whole construct as part of the current word.
			if c == '`' {
				started = true
				cur.WriteRune(c)
				for i++; i < len(runes) && runes[i] != '`'; i++ {
					cur.WriteRune(runes[i])
				}
				cur.WriteRune('`')
				continue
			}
			started = true
			cur.WriteRune(c)
			if i+1 < len(runes) && runes[i+1] == '(' {
				depth := 0
				for i++; i < len(runes); i++ {
					cur.WriteRune(runes[i])
					if runes[i] == '(' {
						depth++
					} else if runes[i] == ')' {
						depth--
						if depth == 0 {
							break
						}
					}
				}
			}
		case '&', '|', ';':
			flush()
			op := string(c)
			if i+1 < len(runes) && runes[i+1] == c && c != ';' {
				op += string(c)
				i++
			}
			tokens = append(tokens, cmdWord{text: op, operator: true})
		default:
			started = true
			cur.WriteRune(c)
		}
	}
	flush()
	return tokens
}

// feedbackActionInvocations returns the token slice of every `feedback action` invocation in the
// command, each cut at the next control operator so a compound command yields one slice per call.
func feedbackActionInvocations(command string) [][]cmdWord {
	if !strings.Contains(command, feedbackActionSubcommand) {
		return nil
	}
	return applewormMemSubcommandInvocations(command, "feedback", "action")
}

func feedbackObservationInvocations(command string) [][]cmdWord {
	if !strings.Contains(command, feedbackObservationSubcommand) {
		return nil
	}
	return applewormMemSubcommandInvocations(command, "feedback", "observation")
}

func observeInvocations(command string) [][]cmdWord {
	if !strings.Contains(command, "observe") {
		return nil
	}
	return applewormMemSubcommandInvocations(command, "observe")
}

func applewormMemSubcommandInvocations(command string, subcommand ...string) [][]cmdWord {
	if len(subcommand) == 0 {
		return nil
	}
	tokens := tokenizeShellCommand(command)
	var out [][]cmdWord
	for i := 0; i+len(subcommand) <= len(tokens); i++ {
		matched := true
		for j, want := range subcommand {
			if tokens[i+j].operator || tokens[i+j].quoted || tokens[i+j].text != want {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		if i == 0 || !strings.HasSuffix(tokens[i-1].text, "appleworm-mem") {
			continue
		}
		end := i + len(subcommand)
		for end < len(tokens) && !tokens[end].operator {
			end++
		}
		out = append(out, tokens[i+len(subcommand):end])
	}
	return out
}

func tokenFlagValues(tokens []cmdWord, valueFlags map[string]bool) map[string]string {
	values := map[string]string{}
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok.quoted || !strings.HasPrefix(tok.text, "-") || tok.text == "-" {
			continue
		}
		name := strings.TrimLeft(tok.text, "-")
		if eq := strings.Index(name, "="); eq >= 0 {
			values[name[:eq]] = name[eq+1:]
			continue
		}
		if !valueFlags[name] {
			// Boolean or unknown flag: record presence without consuming a value.
			if _, seen := values[name]; !seen {
				values[name] = ""
			}
			continue
		}
		if i+1 < len(tokens) {
			next := tokens[i+1]
			consumable := next.quoted || !strings.HasPrefix(next.text, "-")
			if consumable {
				values[name] = next.text
				i++
				continue
			}
		}
		values[name] = ""
	}
	return values
}

// feedbackRecordFromTokens maps parsed flags onto the same record the CLI flagset builds.
func feedbackRecordFromTokens(tokens []cmdWord) learning.FeedbackRecord {
	values := tokenFlagValues(tokens, feedbackActionValueFlags)
	return learning.FeedbackRecord{
		Kind:             "action",
		ID:               values["id"],
		Lead:             values["lead"],
		ActionType:       values["action-type"],
		Boundary:         values["boundary"],
		Target:           values["target"],
		Input:            values["input"],
		CheapFilter:      values["cheap-filter"],
		Oracle:           values["oracle"],
		ExpectedArtifact: values["expected-artifact"],
		Provenance:       values["provenance"],
		ConfirmationRole: values["confirmation-role"],
		StopRule:         values["stop-rule"],
		ProgressMarker:   values["progress-marker"],
		Lane:             strings.TrimSpace(values["lane"]),
		LoopKind:         values["loop-kind"],
		LoopTrigger:      values["loop-trigger"],
		ResolutionKey:    values["resolution-key"],
	}
}

// GeneratedFeedbackActionIssues returns one issue per `feedback action` invocation in the command
// that the CLI would reject. A command with no such invocation is not this check's business and
// returns nothing.
func GeneratedFeedbackActionIssues(command string) []string {
	var issues []string
	for _, tokens := range feedbackActionInvocations(command) {
		rec := feedbackRecordFromTokens(tokens)
		if err := learning.ValidateFeedbackAction(rec); err != nil {
			issues = append(issues, err.Error())
		}
	}
	return issues
}

// GeneratedFeedbackObservationIssues audits generated `feedback observation` commands for
// memory-write payloads that would silently write an outcome row without a coverage class. The
// observe CLI intentionally keeps omitted-class rows exit-0 for legacy callers, so generated queue
// commands need a deterministic preflight instead of relying on the caller noticing stderr.
func GeneratedFeedbackObservationIssues(command string) []string {
	var issues []string
	for _, tokens := range feedbackObservationInvocations(command) {
		values := tokenFlagValues(tokens, feedbackObservationValueFlags)
		for _, issue := range generatedObserveMemoryWriteIssues(values["memory-write"]) {
			issues = append(issues, issue)
		}
	}
	return issues
}

func generatedObserveMemoryWriteIssues(command string) []string {
	var issues []string
	for _, tokens := range observeInvocations(command) {
		values := tokenFlagValues(tokens, observeValueFlags)
		lead := firstNonEmpty([]string{values["lead"]}, "(unknown lead)")
		if !generatedObserveCoverageClassValid(values["class"]) {
			issues = append(issues, fmt.Sprintf("feedback observation memory-write observe for %s has missing/invalid -class %q; pass -class from: %s", lead, strings.TrimSpace(values["class"]), strings.Join(learning.CoverageClassNames(), ", ")))
		}
		if !generatedObserveCoverageMethodValid(values["method"]) {
			issues = append(issues, fmt.Sprintf("feedback observation memory-write observe for %s has missing/invalid -method %q; pass -method from: %s", lead, strings.TrimSpace(values["method"]), strings.Join(coverageMethodNamesSorted(), ", ")))
		}
		if strings.TrimSpace(values["location"]) == "" {
			issues = append(issues, fmt.Sprintf("feedback observation memory-write observe for %s omits -location; pass a stable coverage location", lead))
		}
	}
	return issues
}

func generatedObserveCoverageClassValid(class string) bool {
	class = strings.TrimSpace(class)
	if class == "" {
		return false
	}
	for _, name := range learning.CoverageClassNames() {
		if class == name {
			return true
		}
	}
	return false
}

func generatedObserveCoverageMethodValid(method string) bool {
	return learning.CoverageMethods[strings.TrimSpace(method)]
}

func GeneratedAPPLEWORMMemCommandIssues(command string) []string {
	var issues []string
	tokens := tokenizeShellCommand(command)
	for i := 0; i < len(tokens); i++ {
		if tokens[i].operator || !strings.HasSuffix(tokens[i].text, "appleworm-mem") {
			continue
		}
		end := i + 1
		for end < len(tokens) && !tokens[end].operator {
			end++
		}
		args := tokens[i+1 : end]
		if len(args) == 0 {
			issues = append(issues, "appleworm-mem invocation has no subcommand")
			continue
		}
		first := args[0]
		if first.operator || (!first.quoted && strings.HasPrefix(first.text, "-")) {
			issues = append(issues, fmt.Sprintf("appleworm-mem invocation is missing a subcommand before %q", first.text))
			continue
		}
		if first.text == "diff" {
			for _, issue := range applewormMemDiffCommandIssues(args[1:]) {
				issues = append(issues, issue)
			}
		}
	}
	return issues
}

func applewormMemDiffCommandIssues(tokens []cmdWord) []string {
	args := make([]string, 0, len(tokens))
	for _, token := range tokens {
		args = append(args, token.text)
	}
	if err := validateDiffCommandArgs(args); err != nil {
		return []string{"appleworm-mem diff argv rejected: " + err.Error()}
	}
	return nil
}

// yieldQueueFeedbackCommandIssues audits every command a queue row hands a hunter. Both fields are
// checked because a blocked row's runnable instruction lives in next_unblock_command, and a row
// whose unblock command cannot be recorded is exactly the row nobody can retire.
func yieldQueueFeedbackCommandIssues(rows []yieldNextItem) []string {
	seen := map[string]bool{}
	var issues []string
	for _, row := range rows {
		for field, command := range map[string]string{
			"next_command":         row.NextCommand,
			"next_unblock_command": row.NextUnblockCommand,
		} {
			for _, issue := range GeneratedFeedbackActionIssues(command) {
				key := fmt.Sprintf("%s|%s|%s|%s", row.Kind, row.LeadKey, field, issue)
				if seen[key] {
					continue
				}
				seen[key] = true
				issues = append(issues, fmt.Sprintf("%s row %s %s: %s", row.Kind, row.LeadKey, field, issue))
			}
			for _, issue := range GeneratedFeedbackObservationIssues(command) {
				key := fmt.Sprintf("%s|%s|%s|%s", row.Kind, row.LeadKey, field, issue)
				if seen[key] {
					continue
				}
				seen[key] = true
				issues = append(issues, fmt.Sprintf("%s row %s %s: %s", row.Kind, row.LeadKey, field, issue))
			}
			for _, issue := range GeneratedAPPLEWORMMemCommandIssues(command) {
				key := fmt.Sprintf("%s|%s|%s|%s", row.Kind, row.LeadKey, field, issue)
				if seen[key] {
					continue
				}
				seen[key] = true
				issues = append(issues, fmt.Sprintf("%s row %s %s: %s", row.Kind, row.LeadKey, field, issue))
			}
		}
	}
	sort.Strings(issues)
	return issues
}

// doctorGeneratedFeedbackCommandHealth is the doctor-facing verdict. It runs on the queue rows
// doctor already computed, so the check adds no extra queue build.
func doctorGeneratedFeedbackCommandHealth(rows []yieldNextItem) (bool, string) {
	issues := yieldQueueFeedbackCommandIssues(rows)
	if len(issues) == 0 {
		return true, fmt.Sprintf("%d queue row(s) audited; every generated feedback action/observation satisfies the CLI contract", len(rows))
	}
	return false, fmt.Sprintf("%d generated feedback command issue(s): %s", len(issues), summarizeIssues(issues, 3))
}
