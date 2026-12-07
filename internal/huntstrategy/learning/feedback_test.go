package learning

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testFixtureStopRule = "test fixture action is closed by the paired observation or assertion"
const testFixtureExpectedArtifact = "test fixture observation or assertion"

func recordFeedbackForTest(t *testing.T, rec FeedbackRecord) (FeedbackRecord, error) {
	t.Helper()
	if rec.Kind == "action" {
		if strings.TrimSpace(rec.ExpectedArtifact) == "" {
			rec.ExpectedArtifact = testFixtureExpectedArtifact
		}
		if strings.TrimSpace(rec.StopRule) == "" {
			rec.StopRule = testFixtureStopRule
		}
	}
	return RecordFeedback(rec)
}

func TestFeedbackRecordAndSummary(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-a",
		ActionType:       "verify",
		CheapFilter:      "sample decodes",
		Oracle:           "verify-gate",
		ExpectedArtifact: "ips",
		StopRule:         "package only after verify-gate records an IPS artifact, otherwise pair observation and pivot",
		Provenance:       "source_rev=abc123;target_build=25F84;input_sha256=sha256:seed",
		ResolutionKey:    "lead-a:current-backlog",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	if action.ID == "" {
		t.Fatalf("action id was not generated")
	}
	observation, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		Lead:         "lead-a",
		Outcome:      "rejected",
		OracleResult: "decoder refused malformed box",
		Artifact:     "work/leads/lead-a/evidence/rejection.txt",
		FailureClass: "format-gate",
		NextAction:   "modify",
		MemoryWrite:  "appleworm-mem observe -lead lead-a -outcome rejected",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if observation.ID != action.ID {
		t.Fatalf("observation id=%q want action id=%q", observation.ID, action.ID)
	}
	if observation.ResolutionKey != action.ResolutionKey {
		t.Fatalf("observation resolution_key=%q want inherited action key %q", observation.ResolutionKey, action.ResolutionKey)
	}
	if observation.Provenance != action.Provenance {
		t.Fatalf("observation provenance=%q want inherited action provenance %q", observation.Provenance, action.Provenance)
	}
	stats := FeedbackStatsFor(10)
	if stats.Total != 2 || stats.Actions != 1 || stats.Observations != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if stats.ByFailureClass["format-gate"] != 1 {
		t.Fatalf("failure class not counted: %+v", stats.ByFailureClass)
	}
	if stats.UnpairedActions != 0 || stats.UnpairedObservations != 0 || stats.MissingID != 0 {
		t.Fatalf("unexpected pairing stats: %+v", stats)
	}
	if out := FeedbackSummary(10); indexOf(out, "FEEDBACK LOOP LEDGER") < 0 || indexOf(out, "format-gate=1") < 0 {
		t.Fatalf("summary missing expected fields: %q", out)
	}
}

func TestFeedbackConfirmationRoleValidatesAndPersists(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-confirmation-role",
		ActionType:       "static-audit",
		CheapFilter:      "changed leaf present",
		Oracle:           "source diff reviewer",
		ExpectedArtifact: "typed dataflow note",
		ConfirmationRole: "dataflow_checker",
		StopRule:         "continue only if the checker records a typed dataflow note, otherwise pair observation",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	if action.ConfirmationRole != "dataflow-checker" {
		t.Fatalf("confirmation_role=%q, want dataflow-checker", action.ConfirmationRole)
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-bad-confirmation-role",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		ConfirmationRole: "model-said-so",
		StopRule:         "checker must emit deterministic artifact or reject the action",
	}); err == nil {
		t.Fatal("invalid confirmation_role must be rejected")
	}
}

func TestFeedbackActionLoopShapeValidatesAndPersists(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-loop-shape",
		ActionType:       "meta-evolve",
		CheapFilter:      "feedback row still current",
		Oracle:           "deterministic regression test",
		ExpectedArtifact: "test output",
		StopRule:         "continue only if regression fails before patch and passes after patch",
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   "regression test fails before patch and passes after patch",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	if action.LoopKind != "proactive" {
		t.Fatalf("loop_kind=%q, want proactive", action.LoopKind)
	}
	if action.LoopTrigger != "feedback-row" {
		t.Fatalf("loop_trigger=%q, want feedback-row", action.LoopTrigger)
	}
	if action.ProgressMarker != "regression test fails before patch and passes after patch" {
		t.Fatalf("progress_marker=%q", action.ProgressMarker)
	}
	stats := FeedbackStatsFor(10)
	if stats.ByLoopKind["proactive"] != 1 || stats.ByLoopTrigger["feedback-row"] != 1 {
		t.Fatalf("loop shape stats missing proactive feedback-row action: %+v", stats)
	}
	if out := FeedbackSummary(10); !strings.Contains(out, "loop kinds") || !strings.Contains(out, "proactive=1") {
		t.Fatalf("feedback summary missing loop shape counts: %q", out)
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-bad-loop-kind",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject the action",
		LoopKind:         "forever",
		LoopTrigger:      "user-prompt",
	}); err == nil {
		t.Fatal("invalid loop_kind must be rejected")
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-missing-loop-trigger",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject the action",
		LoopKind:         "time",
	}); err == nil {
		t.Fatal("time/proactive feedback action without loop_trigger must be rejected")
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-proactive-missing-progress-marker",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
	}); err == nil {
		t.Fatal("proactive feedback action without progress_marker must be rejected")
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-time-placeholder-progress-marker",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopKind:         "time",
		LoopTrigger:      "timer",
		ProgressMarker:   "tbd",
	}); err == nil {
		t.Fatal("time feedback action with placeholder progress_marker must be rejected")
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-proactive-self-assessed-progress-marker",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   "LLM confidence says the issue is fixed",
	}); err == nil || !strings.Contains(err.Error(), "self-assessment") {
		t.Fatalf("self-assessed progress_marker error=%v, want self-assessment rejection", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-proactive-model-counter-progress-marker",
		ActionType:       "verify",
		CheapFilter:      "model capability row exists",
		Oracle:           "pipeline metrics JSON",
		ExpectedArtifact: "model_task_outcomes row count",
		StopRule:         "stop when pipeline metrics records the model_task_outcomes row count increase or pair a no-change observation",
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   "model_task_outcomes row count increases for combo id",
	}); err != nil {
		t.Fatalf("external model_task_outcomes counter progress_marker must stay allowed: %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-proactive-model-confidence-telemetry-marker",
		ActionType:       "verify",
		CheapFilter:      "model capability row exists",
		Oracle:           "pipeline metrics JSON",
		ExpectedArtifact: "model_task_outcomes confidence histogram",
		StopRule:         "stop when pipeline metrics writes the model_task_outcomes confidence histogram or pair a no-change observation",
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   "model_task_outcomes confidence histogram changes",
	}); err != nil {
		t.Fatalf("external confidence telemetry marker must stay allowed: %v", err)
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-proactive-manual-trigger",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopKind:         "proactive",
		LoopTrigger:      "user-prompt",
	}); err == nil {
		t.Fatal("proactive feedback action must not accept a user-prompt trigger")
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-time-lease-trigger",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopKind:         "time",
		LoopTrigger:      "lease",
	}); err == nil {
		t.Fatal("time feedback action must not accept a lease trigger")
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-trigger-without-kind",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopTrigger:      "feedback-row",
	}); err == nil || !strings.Contains(err.Error(), "-loop-kind") {
		t.Fatalf("feedback action with loop_trigger but no loop_kind error=%v, want loop-kind rejection", err)
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-turn-event-trigger",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopKind:         "turn",
		LoopTrigger:      "event",
	}); err == nil || !strings.Contains(err.Error(), "not compatible") {
		t.Fatalf("turn action with event trigger error=%v, want compatibility rejection", err)
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-goal-feedback-trigger",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopKind:         "goal",
		LoopTrigger:      "feedback-row",
	}); err == nil || !strings.Contains(err.Error(), "not compatible") {
		t.Fatalf("goal action with feedback-row trigger error=%v, want compatibility rejection", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-manual-turn-trigger",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopKind:         "turn",
		LoopTrigger:      "user-prompt",
	}); err != nil {
		t.Fatalf("manual turn trigger must stay allowed: %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-lease-goal-trigger",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopKind:         "goal",
		LoopTrigger:      "lease",
	}); err != nil {
		t.Fatalf("lease goal trigger must stay allowed: %v", err)
	}
}

func TestFeedbackObservationInheritsProgressMarker(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-progress-marker-inherits",
		ActionType:       "cli-flag-probe",
		CheapFilter:      "overseer runs representative CLI flag",
		Oracle:           "spawnSync status and parseable output",
		ExpectedArtifact: "PASS status or typed invalid-command observation",
		StopRule:         "stop when cliFlagHealth changes or paired failure observation records unchanged blocker",
		LoopKind:         "proactive",
		LoopTrigger:      "event",
		ProgressMarker:   "cliFlagHealth status changes for this probe",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	observation, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           action.ID,
		Lead:         action.Lead,
		Outcome:      "hold",
		OracleResult: "cli probe still failing with same invalid flag",
		Artifact:     "NONE",
		FailureClass: "invalid-command",
		NextAction:   "modify",
		MemoryWrite:  "appleworm-mem intervene -tier soft -change 'cli probe still failing'",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if observation.ProgressMarker != action.ProgressMarker {
		t.Fatalf("observation progress_marker=%q, want %q", observation.ProgressMarker, action.ProgressMarker)
	}
}

func TestFeedbackObservationCannotOverrideActionLoopShape(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-loop-shape-binding",
		ActionType:       "meta-evolve",
		Target:           "cliFlagHealth",
		CheapFilter:      "feedback row still reports same blocker",
		Oracle:           "overseer cli probe",
		ExpectedArtifact: "typed feedback observation for cliFlagHealth",
		StopRule:         "rerun only when cliFlagHealth status changes or repair records no-change",
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   "cliFlagHealth status changes",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	_, err = recordFeedbackForTest(t, FeedbackRecord{
		Kind:           "observation",
		ID:             action.ID,
		Lead:           action.Lead,
		Outcome:        "hold",
		OracleResult:   "cliFlagHealth status unchanged",
		Artifact:       "NONE",
		FailureClass:   "transient-infra",
		NextAction:     "retry-later",
		MemoryWrite:    "appleworm-mem intervene -tier soft -change 'cliFlagHealth unchanged'",
		LoopKind:       action.LoopKind,
		LoopTrigger:    action.LoopTrigger,
		ProgressMarker: "different marker that would bypass no-progress matching",
	})
	if err == nil || !strings.Contains(err.Error(), "-progress-marker") {
		t.Fatalf("observation loop marker override error=%v, want progress-marker mismatch", err)
	}
}

func TestFeedbackObservationCannotBindToDifferentLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-a",
		ActionType:       "verify",
		CheapFilter:      "sample reaches parser",
		Oracle:           "deterministic checker",
		ExpectedArtifact: "typed observation for lead-a",
		StopRule:         "checker records the result for lead-a",
		LoopKind:         "turn",
		LoopTrigger:      "user-prompt",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	_, err = recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           action.ID,
		Lead:         "lead-b",
		Outcome:      "hold",
		OracleResult: "checker result belongs to lead-b",
		Artifact:     "NONE",
		FailureClass: "invalid-command",
		NextAction:   "modify",
		MemoryWrite:  "appleworm-mem intervene -tier loop -change 'repair lead binding'",
	})
	if err == nil || !strings.Contains(err.Error(), "does not match paired action") {
		t.Fatalf("cross-lead observation error=%v, want paired-action lead mismatch", err)
	}
}

func TestFeedbackActionRejectsRecurringRetryWithoutProgressDelta(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-recurring-no-progress",
		ActionType:       "meta-evolve",
		Target:           "cliFlagHealth",
		CheapFilter:      "feedback row still reports same blocker",
		Oracle:           "overseer cli probe",
		ExpectedArtifact: "typed feedback observation for cliFlagHealth",
		StopRule:         "rerun only when cliFlagHealth status changes or repair action changes the marker",
		LoopKind:         "proactive",
		LoopTrigger:      "feedback-row",
		ProgressMarker:   "cliFlagHealth status changes",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	_, err = recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           action.ID,
		Lead:         action.Lead,
		Outcome:      "hold",
		OracleResult: "cliFlagHealth status unchanged",
		Artifact:     "NONE",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
		MemoryWrite:  "appleworm-mem intervene -tier soft -change 'cliFlagHealth unchanged'",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             action.Lead,
		ActionType:       action.ActionType,
		Target:           action.Target,
		CheapFilter:      "feedback row still reports same blocker",
		Oracle:           action.Oracle,
		ExpectedArtifact: action.ExpectedArtifact,
		StopRule:         action.StopRule,
		LoopKind:         action.LoopKind,
		LoopTrigger:      action.LoopTrigger,
		ProgressMarker:   action.ProgressMarker,
	}); err == nil || !strings.Contains(err.Error(), "prior recurring action") {
		t.Fatalf("same recurring no-progress action error=%v, want prior recurring action rejection", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             action.Lead,
		ActionType:       action.ActionType,
		Target:           action.Target,
		CheapFilter:      "resource delta reports blocker changed",
		Oracle:           action.Oracle,
		ExpectedArtifact: action.ExpectedArtifact,
		StopRule:         action.StopRule,
		LoopKind:         action.LoopKind,
		LoopTrigger:      "resource-delta",
		ProgressMarker:   action.ProgressMarker,
	}); err != nil {
		t.Fatalf("resource-delta recurring retry must be allowed: %v", err)
	}
}

func TestFeedbackActionRejectsRewordedResourceProbeWithoutDelta(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind: "action", Lead: "screen-sharing-credential-gate", ActionType: "verify",
		Target: "screensharingd:Kerberos/preauthorized-auth-state", CheapFilter: "credential state probe",
		Oracle: "verify-gate plus klist", ExpectedArtifact: "credential state audit",
		StopRule: "retry only after a credential resource delta", LoopKind: "proactive",
		LoopTrigger: "event", ProgressMarker: "CREDENTIAL_STATE_AVAILABLE",
	})
	if err != nil {
		t.Fatalf("record first action: %v", err)
	}
	if _, err = recordFeedbackForTest(t, FeedbackRecord{
		Kind: "observation", ID: action.ID, Lead: action.Lead, Outcome: "hold",
		OracleResult: "credential state unavailable", Artifact: "evidence/credential-state.txt",
		FailureClass: "transient-infra", FailureSubtype: "prerequisite-missing",
		NextAction: "retry-later", MemoryWrite: "appleworm-mem observe -outcome hold -note prerequisite-missing",
	}); err != nil {
		t.Fatalf("record blocked observation: %v", err)
	}

	_, err = recordFeedbackForTest(t, FeedbackRecord{
		Kind: "action", Lead: action.Lead, ActionType: "verify",
		Target: "screensharingd:HandleKerberosAuthenticationMessage", CheapFilter: "rephrased credential probe",
		Oracle: "verify-gate wrapping credential_delta_audit.sh", ExpectedArtifact: "fresh credential audit",
		StopRule: "retry only after the credential state changes", LoopKind: "proactive",
		LoopTrigger: "event", ProgressMarker: "credential state hash or availability changes",
	})
	if err == nil || !strings.Contains(err.Error(), "resource delta") {
		t.Fatalf("reworded blocked probe error=%v, want resource-delta rejection", err)
	}

	if _, err = recordFeedbackForTest(t, FeedbackRecord{
		Kind: "action", Lead: action.Lead, ActionType: "verify",
		Target: "screensharingd:HandleKerberosAuthenticationMessage", CheapFilter: "credential resource changed",
		Oracle: "verify-gate wrapping credential_delta_audit.sh", ExpectedArtifact: "fresh credential audit",
		StopRule: "record the changed credential state", LoopKind: "proactive",
		LoopTrigger: "resource-delta", ProgressMarker: "credential state hash or availability changes",
	}); err != nil {
		t.Fatalf("resource-delta retry must remain allowed: %v", err)
	}
}

func TestFeedbackActionRequiresObjectiveStopRule(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-missing-stop",
		ActionType:       "verify",
		CheapFilter:      "sample still decodes",
		Oracle:           "verify-gate",
		ExpectedArtifact: "IPS or typed blocker",
		Provenance:       "source_rev=abc123;target_build=25F84;input_sha256=sha256:seed",
	}); err == nil {
		t.Fatal("feedback action without stop_rule must be rejected")
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-vague-stop",
		ActionType:       "verify",
		CheapFilter:      "sample still decodes",
		Oracle:           "verify-gate",
		ExpectedArtifact: "IPS or typed blocker",
		StopRule:         "until done",
		Provenance:       "source_rev=abc123;target_build=25F84;input_sha256=sha256:seed",
	}); err == nil {
		t.Fatal("feedback action with vague stop_rule must be rejected")
	}
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-self-assessed-stop",
		ActionType:       "verify",
		CheapFilter:      "sample still decodes",
		Oracle:           "verify-gate",
		ExpectedArtifact: "IPS or typed blocker",
		StopRule:         "stop when the model says the fix is good",
		Provenance:       "source_rev=abc123;target_build=25F84;input_sha256=sha256:seed",
	}); err == nil || !strings.Contains(err.Error(), "self-assessment") {
		t.Fatalf("self-assessed stop_rule error=%v, want self-assessment rejection", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-objective-stop",
		ActionType:       "verify",
		CheapFilter:      "sample still decodes",
		Oracle:           "verify-gate",
		ExpectedArtifact: "IPS or typed blocker",
		StopRule:         "package only when verify-gate exits 0 and writes a Gate-0 artifact, otherwise pair observation and pivot",
		Provenance:       "source_rev=abc123;target_build=25F84;input_sha256=sha256:seed",
	}); err != nil {
		t.Fatalf("objective external stop_rule must stay allowed: %v", err)
	}
}

func TestFeedbackActionRequiresExpectedArtifact(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := RecordFeedback(FeedbackRecord{
		Kind:        "action",
		Lead:        "lead-missing-artifact",
		ActionType:  "verify",
		CheapFilter: "sample still decodes",
		Oracle:      "verify-gate",
		StopRule:    "package only after verify-gate records an IPS artifact, otherwise pair observation and pivot",
		Provenance:  "source_rev=abc123;target_build=25F84;input_sha256=sha256:seed",
	}); err == nil || !strings.Contains(err.Error(), "-expected-artifact") {
		t.Fatalf("feedback action without expected_artifact error=%v, want -expected-artifact rejection", err)
	}
}

func TestFeedbackStatsUsesLatestObservationForMemoryWriteHealth(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	rows := []FeedbackRecord{
		{Unix: now - 2, ID: "repairable", Kind: "action", Lead: "lead-a", ActionType: "meta-evolve", CheapFilter: "exact id", Oracle: "doctor", StopRule: "test fixture action is closed by the paired observation or assertion"},
		// This shape predates the RecordFeedback guard that rejects MemoryWriteNone.
		{Unix: now - 1, ID: "repairable", Kind: "observation", Lead: "lead-a", Outcome: "invalid", OracleResult: "mistyped command", FailureClass: "invalid-command", NextAction: "modify", MemoryWrite: "NONE", MemoryWriteKind: MemoryWriteNone},
	}
	f, err := os.OpenFile(feedbackFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		b, marshalErr := json.Marshal(row)
		if marshalErr != nil {
			_ = f.Close()
			t.Fatal(marshalErr)
		}
		if _, writeErr := f.Write(append(b, '\n')); writeErr != nil {
			_ = f.Close()
			t.Fatal(writeErr)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Unix:         now,
		ID:           "repairable",
		Kind:         "observation",
		Lead:         "lead-a",
		Outcome:      "parsed",
		OracleResult: "corrected command verified",
		FailureClass: "none",
		NextAction:   "modify",
		MemoryWrite:  "appleworm-mem intervene -tier loop -change corrected",
	}); err != nil {
		t.Fatal(err)
	}

	if stats := FeedbackStatsFor(10); stats.MissingMemoryWrite != 0 {
		t.Fatalf("superseded same-id observation still poisons memory-write health: %+v", stats)
	}
}

func TestFeedbackRecordPersistsPreTargetBlocked(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-pretarget",
		ActionType:       "verify",
		CheapFilter:      "admission only",
		Oracle:           "pre-target resource check",
		ExpectedArtifact: "typed blocker",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	observation, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:                  action.ID,
		Kind:                "observation",
		Lead:                action.Lead,
		Outcome:             "hold",
		OracleResult:        "producer absent before target trigger",
		Artifact:            "work/leads/lead-pretarget/evidence/pretarget.txt",
		FailureClass:        "transient-infra",
		FailureSubtype:      "producer-absent",
		NextAction:          "retry-later",
		MemoryWrite:         "./bin/appleworm-mem observe -lead lead-pretarget -surface pretarget -strategy admission -outcome hold",
		PreTargetBlocked:    true,
		PreTargetBlockedSet: true,
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if !observation.PreTargetBlockedSet || !observation.PreTargetBlocked {
		t.Fatalf("pre-target blocked state not persisted: %+v", observation)
	}
}

func TestFeedbackRecordNormalizesPreTargetBlockedFromMemoryWrite(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-memorywrite-pretarget",
		ActionType:       "verify",
		CheapFilter:      "admission only",
		Oracle:           "pre-target resource check",
		ExpectedArtifact: "typed blocker",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	observation, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:             action.ID,
		Kind:           "observation",
		Lead:           action.Lead,
		Outcome:        "hold",
		OracleResult:   "exact protected Tart victim absent; TARGET_TRIGGER_SENT=0",
		Artifact:       "work/leads/lead-memorywrite-pretarget/evidence/pretarget.txt",
		FailureClass:   "transient-infra",
		FailureSubtype: "tart-vm",
		NextAction:     "retry-later",
		MemoryWrite:    "./bin/appleworm-mem observe -lead lead-memorywrite-pretarget -surface WebKit -strategy variant-diff -outcome hold -failure-subtype tart-vm -pre-target-blocked=true -note 'TARGET_TRIGGER_SENT=0'",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if !observation.PreTargetBlockedSet || !observation.PreTargetBlocked {
		t.Fatalf("memory_write pre-target flag was not normalized on write: %+v", observation)
	}
	rows := FeedbackRecords(0)
	if len(rows) != 2 || !rows[1].PreTargetBlockedSet || !rows[1].PreTargetBlocked {
		t.Fatalf("memory_write pre-target flag was not normalized on read: %+v", rows)
	}
}

func TestFeedbackRecordInfersPreTargetBlockedFromHostPolicySubtype(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "lead-host-policy-pretarget",
		ActionType:       "verify",
		CheapFilter:      "host policy preflight",
		Oracle:           "pre-target host policy check",
		ExpectedArtifact: "typed blocker",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	observation, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:             action.ID,
		Kind:           "observation",
		Lead:           action.Lead,
		Outcome:        "hold",
		OracleResult:   "LaunchServices denied managed host policy before target execution; TARGET_TRIGGER_SENT=0",
		Artifact:       "work/leads/lead-host-policy-pretarget/evidence/pretarget.txt",
		FailureClass:   "transient-infra",
		FailureSubtype: "host-policy",
		NextAction:     "retry-later",
		MemoryWrite:    "./bin/appleworm-mem observe -lead lead-host-policy-pretarget -surface quicklook -strategy admission -outcome hold -failure-subtype host-policy -note 'TARGET_TRIGGER_SENT=0'",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if !observation.PreTargetBlockedSet || !observation.PreTargetBlocked {
		t.Fatalf("host-policy pre-target blocker was not inferred from typed fields: %+v", observation)
	}
}

func TestRecordFeedbackRejectsMismatchedArtifactSHA256(t *testing.T) {
	SetDataRoot(t.TempDir())
	artifact := filepath.Join(t.TempDir(), "evidence.txt")
	if err := os.WriteFile(artifact, []byte("current artifact bytes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("current artifact bytes\n"))

	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		ID:          "artifact-prov",
		Lead:        "artifact-prov-lead",
		ActionType:  "verify",
		CheapFilter: "artifact exists",
		Oracle:      "sha256",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}

	_, err = recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           action.ID,
		Lead:         action.Lead,
		Outcome:      "hold",
		OracleResult: "artifact hash copied from model output",
		Artifact:     artifact,
		FailureClass: "none",
		NextAction:   "modify",
		MemoryWrite:  "appleworm-mem observe -lead artifact-prov-lead -outcome hold",
		Provenance:   "source_rev=abc;target_build=26A5388g;artifact_sha256=" + strings.Repeat("0", 64),
	})
	if err == nil || !strings.Contains(err.Error(), "artifact_sha256 mismatch") {
		t.Fatalf("mismatched artifact provenance error=%v, want artifact_sha256 mismatch", err)
	}

	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           action.ID,
		Lead:         action.Lead,
		Outcome:      "hold",
		OracleResult: "artifact hash measured from bytes",
		Artifact:     artifact,
		FailureClass: "none",
		NextAction:   "modify",
		MemoryWrite:  "appleworm-mem observe -lead artifact-prov-lead -outcome hold",
		Provenance:   fmt.Sprintf("source_rev=abc;target_build=26A5388g;artifact_sha256=%x", sum),
	}); err != nil {
		t.Fatalf("matching artifact provenance rejected: %v", err)
	}
}

func TestFeedbackStatsStillReportsLatestMissingMemoryWrite(t *testing.T) {
	SetDataRoot(t.TempDir())
	row := FeedbackRecord{Unix: time.Now().Unix(), ID: "still-bad", Kind: "observation", Lead: "lead-b", Outcome: "invalid", OracleResult: "mistyped command", FailureClass: "invalid-command", NextAction: "modify", MemoryWrite: "NONE", MemoryWriteKind: MemoryWriteNone}
	b, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(feedbackFile(), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if stats := FeedbackStatsFor(10); stats.MissingMemoryWrite != 1 {
		t.Fatalf("latest invalid observation must remain visible: %+v", stats)
	}
}

func TestFeedbackFailureSubtypeNormalizes(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        "lead-a",
		ActionType:  "verify",
		CheapFilter: "lab resource check",
		Oracle:      "doctor",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	observation, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:             action.ID,
		Kind:           "observation",
		Lead:           "lead-a",
		Outcome:        "hold",
		OracleResult:   "Tart base missing",
		FailureClass:   "transient-infra",
		FailureSubtype: " tart-vm ",
		NextAction:     "retry-later",
		MemoryWrite:    "appleworm-mem feedback observation -lead lead-a",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if observation.FailureSubtype != "tart-vm" {
		t.Fatalf("failure subtype=%q, want trimmed tart-vm", observation.FailureSubtype)
	}
	rows := FeedbackRecords(0)
	if len(rows) != 2 || rows[1].FailureSubtype != "tart-vm" {
		t.Fatalf("failure subtype did not persist: %+v", rows)
	}
}

func TestFeedbackReachabilityWallRequiresTypedSubtype(t *testing.T) {
	SetDataRoot(t.TempDir())

	for _, tc := range []struct {
		name       string
		outcome    string
		nextAction string
		artifact   string
	}{
		{name: "retry later", outcome: "hold", nextAction: "retry-later"},
		{name: "modify", outcome: "hold", nextAction: "modify"},
		{name: "pivot", outcome: "hold", nextAction: "pivot"},
		{name: "terminal suppress", outcome: "rejected", nextAction: "suppress", artifact: "work/leads/reachability-terminal/evidence/static-audit.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			action, err := recordFeedbackForTest(t, FeedbackRecord{
				Kind:        "action",
				Lead:        "reachability-" + strings.ReplaceAll(tc.name, " ", "-"),
				ActionType:  "verify",
				CheapFilter: "victim route exists",
				Oracle:      "observer",
			})
			if err != nil {
				t.Fatalf("recordFeedbackForTest(t, action): %v", err)
			}
			_, err = recordFeedbackForTest(t, FeedbackRecord{
				ID:           action.ID,
				Kind:         "observation",
				Lead:         action.Lead,
				Outcome:      tc.outcome,
				OracleResult: "consumer route absent before trigger",
				Artifact:     tc.artifact,
				FailureClass: "reachability-wall",
				NextAction:   tc.nextAction,
				MemoryWrite:  "appleworm-mem observe -lead reachability-retry -outcome hold",
			})
			if err == nil || !strings.Contains(err.Error(), "failure-subtype required") {
				t.Fatalf("untyped reachability observation error=%v, want failure-subtype required", err)
			}
		})
	}

	typed, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        "reachability-typed",
		ActionType:  "verify",
		CheapFilter: "victim route exists",
		Oracle:      "observer",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, typed action): %v", err)
	}
	closed, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:             typed.ID,
		Kind:           "observation",
		Lead:           "reachability-typed",
		Outcome:        "rejected",
		OracleResult:   "no inbound caller",
		Artifact:       "work/leads/reachability-typed/evidence/static-audit.txt",
		FailureClass:   "reachability-wall",
		FailureSubtype: "dead-code",
		NextAction:     "suppress",
		MemoryWrite:    "appleworm-mem observe -lead reachability-typed -outcome rejected",
	})
	if err != nil {
		t.Fatalf("typed terminal reachability observation rejected: %v", err)
	}
	if closed.FailureSubtype != "dead-code" {
		t.Fatalf("typed failure subtype=%q, want dead-code", closed.FailureSubtype)
	}
}

func TestFeedbackNextActionCanonicalizesTypedSpelling(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        "reachability-next-action",
		ActionType:  "verify",
		CheapFilter: "victim route exists",
		Oracle:      "observer",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	got, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:             action.ID,
		Kind:           "observation",
		Lead:           "reachability-next-action",
		Outcome:        "hold",
		OracleResult:   "consumer route absent before trigger",
		FailureClass:   "reachability-wall",
		FailureSubtype: "consumer-absent",
		NextAction:     "Retry Later",
		MemoryWrite:    "appleworm-mem observe -lead reachability-next-action -outcome hold",
	})
	if err != nil {
		t.Fatalf("typed reachability observation rejected: %v", err)
	}
	if got.NextAction != "retry-later" {
		t.Fatalf("next_action=%q, want retry-later", got.NextAction)
	}
}

func TestFeedbackLegacyUntypedReachabilitySubtypeCoversEveryNextAction(t *testing.T) {
	for _, nextAction := range []string{"", "retry-later", "modify", "pivot", "suppress"} {
		got := normalizeFeedbackFailureSubtype(FeedbackRecord{
			Kind:         "observation",
			FailureClass: "reachability-wall",
			NextAction:   nextAction,
		})
		if got != "legacy-untyped" {
			t.Fatalf("next_action=%q subtype=%q, want legacy-untyped", nextAction, got)
		}
	}
}

func TestFeedbackExternalBlockerSubtypeCanonicalizesFailureClass(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        "locked-aqua-observer",
		ActionType:  "verify",
		CheapFilter: "observer preflight",
		Oracle:      "verify-gate",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	observation, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:             action.ID,
		Kind:           "observation",
		Lead:           "locked-aqua-observer",
		Outcome:        "invalid",
		OracleResult:   "/bin/ps denied EPERM before target in locked Aqua session",
		Artifact:       "work/session-preflight.txt",
		FailureClass:   "invalid-command",
		FailureSubtype: "session-absent",
		NextAction:     "modify",
		MemoryWrite:    "appleworm-mem observe -lead locked-aqua-observer -outcome hold",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if observation.FailureClass != "transient-infra" {
		t.Fatalf("failure class=%q, want transient-infra for typed external blocker", observation.FailureClass)
	}
}

func TestFeedbackRejectsTransientInfraNegativeVerdict(t *testing.T) {
	for _, tc := range []struct {
		name        string
		outcome     string
		nextAction  string
		memoryWrite string
		want        string
	}{
		{name: "negative observation", outcome: "rejected", nextAction: "pivot", memoryWrite: "none", want: "cannot use negative outcome"},
		{name: "negative memory write", outcome: "hold", nextAction: "pivot", memoryWrite: "./bin/appleworm-mem observe -lead infra-blocked-lead -outcome rejected", want: "cannot write negative attempt outcome"},
		{name: "terminal next action", outcome: "hold", nextAction: "suppress", memoryWrite: "none", want: "cannot use terminal next action"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetDataRoot(t.TempDir())
			action, err := recordFeedbackForTest(t, FeedbackRecord{
				Kind:        "action",
				Lead:        "infra-blocked-lead",
				ActionType:  "verify",
				CheapFilter: "producer inventory",
				Oracle:      "runtime observer",
			})
			if err != nil {
				t.Fatalf("recordFeedbackForTest(t, action): %v", err)
			}
			_, err = recordFeedbackForTest(t, FeedbackRecord{
				ID:           action.ID,
				Kind:         "observation",
				Lead:         action.Lead,
				Outcome:      tc.outcome,
				OracleResult: "stock producer absent before the target boundary",
				Artifact:     "work/leads/infra-blocked-lead/evidence/preflight.txt",
				FailureClass: "transient-infra",
				NextAction:   tc.nextAction,
				MemoryWrite:  tc.memoryWrite,
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("recordFeedbackForTest(t, %s) error=%v, want %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestFeedbackAllowsTransientInfraRetryAndResteer(t *testing.T) {
	for _, tc := range []struct {
		name       string
		outcome    string
		nextAction string
	}{
		{name: "retry later", outcome: "hold", nextAction: "retry-later"},
		{name: "pivot without negative learning", outcome: "hold", nextAction: "pivot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetDataRoot(t.TempDir())
			action, err := recordFeedbackForTest(t, FeedbackRecord{
				Kind:        "action",
				Lead:        "infra-blocked-lead",
				ActionType:  "verify",
				CheapFilter: "producer inventory",
				Oracle:      "runtime observer",
			})
			if err != nil {
				t.Fatalf("recordFeedbackForTest(t, action): %v", err)
			}
			if _, err := recordFeedbackForTest(t, FeedbackRecord{
				ID:           action.ID,
				Kind:         "observation",
				Lead:         action.Lead,
				Outcome:      tc.outcome,
				OracleResult: "stock producer absent before the target boundary",
				Artifact:     "work/leads/infra-blocked-lead/evidence/preflight.txt",
				FailureClass: "transient-infra",
				NextAction:   tc.nextAction,
				MemoryWrite:  "./bin/appleworm-mem observe -lead infra-blocked-lead -outcome infra_error",
			}); err != nil {
				t.Fatalf("recordFeedbackForTest(t, %s): %v", tc.name, err)
			}
		})
	}
}

func TestFeedbackFailureSubtypeInfersTartVMPreGuestBlocker(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "verify-vm:macos-26.5.2-25f84-sipon",
		ActionType:       "verify",
		CheapFilter:      "run VM smoke",
		Oracle:           "verify-vm",
		ExpectedArtifact: "guest verdict",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	observation, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           action.ID,
		Kind:         "observation",
		Lead:         action.Lead,
		Outcome:      "invalid",
		OracleResult: "verify-vm status=error vm=appleworm-vm-91622 evidence=clone failed after 6 retries: utimes(2) failed: Operation not permitted",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
		MemoryWrite:  "verify-vm failed before guest boot; retry after Tart recovers",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if observation.FailureSubtype != "tart-vm" {
		t.Fatalf("failure subtype=%q, want inferred tart-vm", observation.FailureSubtype)
	}
}

func TestFeedbackFailureSubtypeInfersSigningProfileBlocker(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "research-intel-remote-url-scheme-apple-handler-confusion",
		ActionType:       "verify",
		CheapFilter:      "GUI Maps consumer present",
		Oracle:           "verify-gate",
		ExpectedArtifact: "signed sandbox producer trigger",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	observation, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           action.ID,
		Kind:         "observation",
		Lead:         action.Lead,
		Outcome:      "hold",
		OracleResult: "verify-gate exit 71: GUI session and Maps consumer present; security reported 0 valid code-signing identities; no target trigger sent",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
		MemoryWrite:  "pre-target blocker; no Maps target trigger sent",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if observation.FailureSubtype != "signing-profile" {
		t.Fatalf("failure subtype=%q, want inferred signing-profile", observation.FailureSubtype)
	}
}

func TestFeedbackFailureSubtypeDoesNotInferGenericVerifyVMRunError(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             "verify-vm:appleworm-amfi-recovery-20260718",
		ActionType:       "verify",
		CheapFilter:      "guest command smoke",
		Oracle:           "verify-vm",
		ExpectedArtifact: "guest verdict",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	observation, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           action.ID,
		Kind:         "observation",
		Lead:         action.Lead,
		Outcome:      "run_error",
		OracleResult: "verify-vm status=run_error vm=appleworm-vm-N evidence=<nil>",
		FailureClass: "transient-infra",
		NextAction:   "modify",
		MemoryWrite:  "fix guest command quoting and rerun",
	})
	if err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	if observation.FailureSubtype != "" {
		t.Fatalf("failure subtype=%q, want empty for generic run_error", observation.FailureSubtype)
	}
}

func TestFeedbackValidation(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{Kind: "action", Lead: "x", StopRule: "test fixture action is closed by the paired observation or assertion"}); err == nil {
		t.Fatalf("expected invalid action to fail")
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{Kind: "observation", Lead: "x", Outcome: "rejected"}); err == nil {
		t.Fatalf("expected invalid observation to fail")
	}
}

func TestRecordFeedbackRejectsPlaceholderProvenance(t *testing.T) {
	SetDataRoot(t.TempDir())
	_, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        "lead-a",
		ActionType:  "harness-build",
		CheapFilter: "admit exact provenance before target",
		Oracle:      "feedback action admission",
		Provenance:  "source_rev=8b6cplaceholder;target_build=PLACEHOLDER;input_sha256=NONE",
	})
	if err == nil || !strings.Contains(err.Error(), "provenance source_rev contains placeholder") {
		t.Fatalf("placeholder provenance err=%v, want source_rev rejection", err)
	}
	if stats := FeedbackStatsFor(10); stats.Total != 0 {
		t.Fatalf("rejected placeholder provenance entered ledger: %+v", stats)
	}
}

func TestRecordFeedbackAllowsPendingArtifactProvenance(t *testing.T) {
	SetDataRoot(t.TempDir())
	_, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        "lead-a",
		ActionType:  "harness-build",
		CheapFilter: "artifact hash is produced after the run",
		Oracle:      "feedback action admission",
		Provenance:  "source_rev=abc123;target_build=26A5416b;input_sha256=NONE;artifact_sha256=PENDING",
	})
	if err != nil {
		t.Fatalf("pending artifact provenance rejected: %v", err)
	}
}

func TestFeedbackObservationRejectsUnknownExplicitID(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:               "lead-a-good",
		Kind:             "action",
		Lead:             "lead-a",
		ActionType:       "verify",
		CheapFilter:      "filter",
		Oracle:           "oracle",
		ExpectedArtifact: "artifact",
	}); err != nil {
		t.Fatal(err)
	}
	_, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           "lead-a-typo",
		Kind:         "observation",
		Lead:         "lead-a",
		Outcome:      "runnable",
		OracleResult: "preflight found missing hardware",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
		MemoryWrite:  "appleworm-mem observe -lead lead-a",
	})
	if err == nil || !strings.Contains(err.Error(), "no matching action") {
		t.Fatalf("expected unknown action id rejection, got %v", err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnpairedObservations != 0 {
		t.Fatalf("rejected observation must not create pairing debt: %+v", stats)
	}
}

func TestFeedbackObservationWithoutActionFails(t *testing.T) {
	SetDataRoot(t.TempDir())
	_, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		Lead:         "lead-a",
		Outcome:      "runnable",
		OracleResult: "preflight found missing hardware",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
		MemoryWrite:  "appleworm-mem observe -lead lead-a",
	})
	if err == nil || !strings.Contains(err.Error(), "record feedback action first") {
		t.Fatalf("expected missing action rejection, got %v", err)
	}
}

func TestFeedbackObservationRequiresMemoryWrite(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        "lead-a",
		ActionType:  "verify",
		CheapFilter: "sample decodes",
		Oracle:      "verify-gate",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = recordFeedbackForTest(t, FeedbackRecord{
		ID:           action.ID,
		Kind:         "observation",
		Lead:         "lead-a",
		Outcome:      "rejected",
		OracleResult: "decoder refused malformed box",
		FailureClass: "format-gate",
		NextAction:   "modify",
	})
	if err == nil || !strings.Contains(err.Error(), "-memory-write required") {
		t.Fatalf("expected missing memory_write rejection, got %v", err)
	}
	if stats := FeedbackStatsFor(10); stats.MissingMemoryWrite != 0 || stats.Observations != 0 {
		t.Fatalf("rejected observation must not enter feedback ledger: %+v", stats)
	}

	_, err = recordFeedbackForTest(t, FeedbackRecord{
		ID:           action.ID,
		Kind:         "observation",
		Lead:         "lead-a",
		Outcome:      "rejected",
		OracleResult: "decoder refused malformed box",
		FailureClass: "format-gate",
		NextAction:   "modify",
		MemoryWrite:  "NONE",
		Artifact:     "evidence/decoder-rejection.log",
	})
	if err == nil || !strings.Contains(err.Error(), "-memory-write required") {
		t.Fatalf("expected NONE sentinel memory_write rejection, got %v", err)
	}
	if stats := FeedbackStatsFor(10); stats.MissingMemoryWrite != 0 || stats.Observations != 0 {
		t.Fatalf("NONE sentinel observation must not enter feedback ledger: %+v", stats)
	}

	_, err = recordFeedbackForTest(t, FeedbackRecord{
		ID:           action.ID,
		Kind:         "observation",
		Lead:         "lead-a",
		Outcome:      "rejected",
		OracleResult: "decoder refused malformed box",
		FailureClass: "format-gate",
		NextAction:   "modify",
		MemoryWrite:  "appleworm-mem observe -lead lead-a -outcome rejected",
		Artifact:     "evidence/decoder-rejection.log",
	})
	if err != nil {
		t.Fatalf("valid observe command must remain accepted: %v", err)
	}
}

func TestFeedbackObservationRequiresArtifactForTerminalVerdict(t *testing.T) {
	tests := []struct {
		name       string
		outcome    string
		nextAction string
	}{
		{name: "rejected", outcome: "rejected", nextAction: "pivot"},
		{name: "wall", outcome: "wall", nextAction: "retry-later"},
		{name: "quarantined", outcome: "quarantined", nextAction: "suppress"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			SetDataRoot(t.TempDir())
			action, err := recordFeedbackForTest(t, FeedbackRecord{
				Kind:        "action",
				Lead:        "terminal-lead",
				ActionType:  "verify",
				CheapFilter: "target exists",
				Oracle:      "runtime readback",
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = recordFeedbackForTest(t, FeedbackRecord{
				ID:             action.ID,
				Kind:           "observation",
				Lead:           "terminal-lead",
				Outcome:        tc.outcome,
				OracleResult:   "terminal verdict without persisted evidence",
				Artifact:       "NONE",
				FailureClass:   "reachability-wall",
				FailureSubtype: "consumer-absent",
				NextAction:     tc.nextAction,
				MemoryWrite:    "appleworm-mem observe -lead terminal-lead -outcome hold",
			})
			if err == nil || !strings.Contains(err.Error(), "durable -artifact required") {
				t.Fatalf("expected terminal artifact rejection, got %v", err)
			}
		})
	}
}

func TestFeedbackObservationAllowsArtifactlessRetryableHold(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        "retryable-lead",
		ActionType:  "verify",
		CheapFilter: "target exists",
		Oracle:      "runtime readback",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:             action.ID,
		Kind:           "observation",
		Lead:           "retryable-lead",
		Outcome:        "hold",
		OracleResult:   "method remains open",
		Artifact:       "NONE",
		FailureClass:   "reachability-wall",
		FailureSubtype: "consumer-absent",
		NextAction:     "retry-later",
		MemoryWrite:    "appleworm-mem observe -lead retryable-lead -outcome hold",
	}); err != nil {
		t.Fatalf("retryable hold should remain admissible: %v", err)
	}
}

func TestFeedbackObservationRejectsTransientInfraTerminalOutcomes(t *testing.T) {
	for _, outcome := range []string{"wall", "illegal"} {
		t.Run(outcome, func(t *testing.T) {
			SetDataRoot(t.TempDir())
			action, err := recordFeedbackForTest(t, FeedbackRecord{
				Kind:        "action",
				Lead:        "infra-blocked-lead",
				ActionType:  "verify",
				CheapFilter: "producer exists",
				Oracle:      "runtime readback",
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = recordFeedbackForTest(t, FeedbackRecord{
				ID:             action.ID,
				Kind:           "observation",
				Lead:           "infra-blocked-lead",
				Outcome:        outcome,
				OracleResult:   "producer unavailable before target runtime",
				Artifact:       "evidence/producer-absence.txt",
				FailureClass:   "transient-infra",
				FailureSubtype: "producer-absent",
				NextAction:     "retry-later",
				MemoryWrite:    "appleworm-mem observe -lead infra-blocked-lead -outcome hold",
			})
			if err == nil || !strings.Contains(err.Error(), "transient-infra cannot use negative outcome") {
				t.Fatalf("expected transient-infra %s rejection, got %v", outcome, err)
			}
		})
	}
}

func TestFeedbackIssueRecordsCompletePairedContext(t *testing.T) {
	SetDataRoot(t.TempDir())
	wrote, err := RecordFeedbackIssue(FeedbackIssue{
		Source:    "package-lint",
		Severity:  "FAIL",
		Label:     "submission package lint",
		Detail:    "submissions/draft: EVIDENCE_MANIFEST.txt missing",
		Context:   "submission package failed lint and needs repair or quarantine",
		Reproduce: "appleworm-mem package-lint -dir submissions/draft",
		Resolver:  "inspect REPORT.md, EVIDENCE_MANIFEST.txt, COMPLETENESS.txt, evidence/",
		Verify:    "appleworm-mem package-lint -dir submissions/draft exits zero",
		Evidence:  "submissions/draft; submissions/draft/EVIDENCE_MANIFEST.txt",
	})
	if err != nil {
		t.Fatalf("RecordFeedbackIssue: %v", err)
	}
	if !wrote {
		t.Fatalf("first issue should be recorded")
	}
	rows := FeedbackRecords(0)
	if len(rows) != 2 {
		t.Fatalf("issue should record action+observation, got %d rows", len(rows))
	}
	if rows[0].Kind != "action" || rows[1].Kind != "observation" || rows[0].ID != rows[1].ID {
		t.Fatalf("issue records not paired: %+v", rows)
	}
	if rows[1].FailureClass != "package-lint" {
		t.Fatalf("package-lint issue failure class = %q", rows[1].FailureClass)
	}
	if rows[1].MemoryWriteKind != MemoryWriteCommand {
		t.Fatalf("feedback issue observation memory_write_kind=%q, want %q", rows[1].MemoryWriteKind, MemoryWriteCommand)
	}
	if indexOf(rows[1].Input, "reproduce=appleworm-mem package-lint -dir submissions/draft") < 0 ||
		indexOf(rows[1].StopRule, "package-lint") < 0 ||
		indexOf(rows[1].MemoryWrite, "feedback issue") < 0 ||
		indexOf(rows[1].MemoryWrite, "-evidence 'submissions/draft") < 0 {
		t.Fatalf("issue observation missing resolver context: %+v", rows[1])
	}
	out := FeedbackIssueSummary(10)
	for _, want := range []string{"submission package lint", "reproduce=appleworm-mem package-lint", "resolver=inspect REPORT.md", "verify=appleworm-mem package-lint", "evidence=submissions/draft"} {
		if indexOf(out, want) < 0 {
			t.Fatalf("issue summary missing %q: %s", want, out)
		}
	}
}

func TestFeedbackIssueFailureClassUsesStructuredSource(t *testing.T) {
	tests := []struct {
		issue FeedbackIssue
		want  string
	}{
		{FeedbackIssue{Source: "pipeline", Label: "pipeline_alert"}, "pipeline-alert"},
		{FeedbackIssue{Source: "doctor", Label: "live overseer singleton"}, "doctor-health"},
		{FeedbackIssue{Source: "self-audit", Label: "self-audit warn"}, "self-audit"},
		{FeedbackIssue{Source: "capability", Label: "capability health crit"}, "capability-health"},
		{FeedbackIssue{Source: "cli", Label: "cli_probe_yield-next-json"}, "cli-health"},
		{FeedbackIssue{Source: "overseer", Label: "post-change rollback"}, "overseer-health"},
		{FeedbackIssue{Source: "custom", Label: "unknown"}, "loop-health"},
	}
	for _, tt := range tests {
		if got := tt.issue.failureClass(); got != tt.want {
			t.Fatalf("failureClass(%+v) = %q, want %q", tt.issue, got, tt.want)
		}
	}
}

func TestFeedbackIssueScopeSplitsControlPlaneLead(t *testing.T) {
	SetDataRoot(t.TempDir())
	wrote, err := RecordFeedbackIssue(FeedbackIssue{
		Source:      "package-lint",
		Severity:    "FAIL",
		Label:       "submission package lint",
		Scope:       "submissions/draft",
		Detail:      "submissions/draft: multiple lint rules failed",
		Fingerprint: "package:submissions/draft",
		Context:     "package lint failed needs a scoped repair lane",
		Reproduce:   "appleworm-mem package-lint -dir submissions/draft",
		Resolver:    "repair or quarantine the package",
		Verify:      "appleworm-mem package-lint -dir submissions/draft exits zero",
		Evidence:    "submissions/draft",
	})
	if err != nil || !wrote {
		t.Fatalf("RecordFeedbackIssue scoped write = %v, %v", wrote, err)
	}
	rows := FeedbackRecords(0)
	if len(rows) != 2 {
		t.Fatalf("scoped issue should record action+observation, got %d rows", len(rows))
	}
	for _, row := range rows {
		if row.Lead != "appleworm-issue:package-lint-submission_package_lint:submissions_draft" {
			t.Fatalf("scoped issue lead = %q", row.Lead)
		}
		if indexOf(row.Input, "scope=submissions/draft") < 0 {
			t.Fatalf("scoped issue input missing scope: %+v", row)
		}
	}
}

func TestFeedbackIssueSummaryFilteredSuppressesResolvedIssues(t *testing.T) {
	SetDataRoot(t.TempDir())
	recordTestIssue := func(label, detail string) {
		t.Helper()
		wrote, err := RecordFeedbackIssue(FeedbackIssue{
			Source:    "doctor",
			Severity:  "WARN",
			Label:     label,
			Detail:    detail,
			Context:   "doctor warning should steer a concrete repair only while it still reproduces",
			Reproduce: "appleworm-mem doctor",
			Resolver:  "repair the named doctor warning",
			Verify:    "appleworm-mem doctor no longer emits the warning",
			Evidence:  "appleworm-mem doctor",
		})
		if err != nil {
			t.Fatalf("RecordFeedbackIssue(%s): %v", label, err)
		}
		if !wrote {
			t.Fatalf("issue %s was unexpectedly deduped", label)
		}
	}
	recordTestIssue("runtime source dirty", "2 dirty files")
	recordTestIssue("launchd hunt job running", "state = spawn scheduled")

	out := FeedbackIssueSummaryFiltered(10, func(r FeedbackRecord) bool {
		return r.Target == "runtime source dirty"
	})
	if indexOf(out, "runtime source dirty") >= 0 {
		t.Fatalf("resolved issue stayed visible: %s", out)
	}
	if indexOf(out, "launchd hunt job running") < 0 {
		t.Fatalf("active issue missing: %s", out)
	}
	if indexOf(out, "suppressed 1 resolved issue") < 0 {
		t.Fatalf("suppression count missing: %s", out)
	}

	allResolved := FeedbackIssueSummaryFiltered(10, func(FeedbackRecord) bool { return true })
	if indexOf(allResolved, "none active; suppressed 2 resolved issue") < 0 {
		t.Fatalf("all-resolved summary wrong: %s", allResolved)
	}
}

func TestFeedbackIssueListFilteredReturnsResolvedStructuredRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	recordTestIssue := func(label, detail string) {
		t.Helper()
		wrote, err := RecordFeedbackIssue(FeedbackIssue{
			Source:    "doctor",
			Severity:  "WARN",
			Label:     label,
			Detail:    detail,
			Context:   "doctor warning should steer a concrete repair only while it still reproduces",
			Reproduce: "appleworm-mem doctor",
			Resolver:  "repair the named doctor warning",
			Verify:    "appleworm-mem doctor no longer emits the warning",
			Evidence:  "appleworm-mem doctor",
		})
		if err != nil || !wrote {
			t.Fatalf("RecordFeedbackIssue(%s) = %v, %v", label, wrote, err)
		}
	}
	recordTestIssue("runtime source dirty", "2 dirty files")
	recordTestIssue("launchd hunt job running", "state = spawn scheduled")

	list := FeedbackIssueListFiltered(10, func(r FeedbackRecord) bool {
		return r.Target == "runtime source dirty"
	})
	if len(list.Active) != 1 || list.Active[0].Target != "launchd hunt job running" || list.Active[0].Resolved {
		t.Fatalf("active list wrong: %+v", list.Active)
	}
	if len(list.Resolved) != 1 || list.Resolved[0].Target != "runtime source dirty" || !list.Resolved[0].Resolved {
		t.Fatalf("resolved list wrong: %+v", list.Resolved)
	}
	if list.Resolved[0].Resolution != "current-state" {
		t.Fatalf("resolution = %q, want current-state", list.Resolved[0].Resolution)
	}
	if list.Resolved[0].ActiveKey == "" || list.Resolved[0].ResolutionKey == "" {
		t.Fatalf("resolved item missing stable keys: %+v", list.Resolved[0])
	}
	if list.Suppressed != 1 || list.Deduped != 0 || list.Ignored != 0 {
		t.Fatalf("counters wrong: %+v", list)
	}
}

func TestFeedbackIssueListFilteredSuppressesNegativeResolutionObservation(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "appleworm-issue:doctor-crash_corpus_suspicious_signatures"
	key := "doctor:crash corpus suspicious signatures"
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:             "action",
		Lead:             lead,
		ActionType:       "verify",
		CheapFilter:      "crash corpus suspicious rows present",
		Oracle:           "doctor",
		ExpectedArtifact: "data/learning/crash_corpus_audit.jsonl",
		ResolutionKey:    key,
	})
	if err != nil {
		t.Fatalf("RecordFeedback action: %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:          "observation",
		ID:            action.ID,
		Lead:          lead,
		Outcome:       "rejected",
		OracleResult:  "resolved ImageIOXPCService rows as invalid Gate-0",
		Artifact:      "data/learning/crash_corpus_audit.jsonl",
		FailureClass:  "none",
		NextAction:    "suppress",
		MemoryWrite:   "crash-audit record rows as invalid-gate0",
		ResolvedBy:    "crash-audit verifier",
		ResolutionKey: key,
	}); err != nil {
		t.Fatalf("RecordFeedback observation: %v", err)
	}

	list := FeedbackIssueListFiltered(10, nil)
	if len(list.Active) != 0 {
		t.Fatalf("negative resolution observation stayed active: %+v", list.Active)
	}
	if list.Suppressed != 0 || list.Ignored != 0 {
		t.Fatalf("standalone resolution observation should be hidden bookkeeping, got %+v", list)
	}
}

func TestFeedbackIssueSuccessfulContinueIsTerminalButBlockedContinueStaysActive(t *testing.T) {
	SetDataRoot(t.TempDir())
	rows := []FeedbackRecord{
		{
			ID:           "issue-success",
			Kind:         "observation",
			Lead:         "appleworm-issue:successful-queue-repair",
			Target:       "queue lifecycle",
			Outcome:      "parsed",
			OracleResult: "queue repair verified; continue with the next lead",
			FailureClass: "none",
			NextAction:   "continue",
			MemoryWrite:  "verified queue repair",
		},
		{
			ID:           "issue-blocked",
			Kind:         "observation",
			Lead:         "appleworm-issue:blocked-queue-repair",
			Target:       "queue lifecycle",
			Outcome:      "hold",
			OracleResult: "repair is still blocked",
			FailureClass: "transient-infra",
			NextAction:   "continue",
			MemoryWrite:  "retry after resource delta",
		},
		{
			ID:           "issue-modify",
			Kind:         "observation",
			Lead:         "appleworm-issue:repair-still-required",
			Target:       "queue lifecycle",
			Outcome:      "parsed",
			OracleResult: "issue intake parsed",
			FailureClass: "none",
			NextAction:   "modify",
			MemoryWrite:  "implement the repair",
		},
	}
	for _, row := range rows {
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID: row.ID, Kind: "action", Lead: row.Lead, ActionType: "meta-evolve",
			CheapFilter: "issue fixture", Oracle: "issue fixture", ExpectedArtifact: "typed result",

			StopRule: "test fixture action is closed by the paired observation or assertion"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range rows {
		if _, err := recordFeedbackForTest(t, row); err != nil {
			t.Fatal(err)
		}
	}

	list := FeedbackIssueListFiltered(10, nil)
	if len(list.Resolved) != 0 || list.Ignored != 1 {
		t.Fatalf("successful continue observation must be terminal bookkeeping, not an active issue: %+v", list)
	}
	if len(list.Active) != 2 {
		t.Fatalf("blocked continue and parsed modify observations must remain active: %+v", list)
	}
}

func TestFeedbackIssueSummaryFilteredDedupesActiveIssues(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "appleworm-issue:doctor-launchd_hunt_job_running"
	id := "issue-doctor-launchd_hunt_job_running"
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          id,
		Kind:        "action",
		Lead:        lead,
		ActionType:  "meta-evolve",
		CheapFilter: "doctor emitted WARN",
		Oracle:      "doctor",
	}); err != nil {
		t.Fatal(err)
	}
	for _, result := range []string{"WARN: stale launchd detail", "WARN: fresh launchd detail"} {
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:            id,
			Kind:          "observation",
			Lead:          lead,
			Target:        "launchd hunt job running",
			Outcome:       "parsed",
			Oracle:        "doctor",
			OracleResult:  result,
			FailureClass:  "doctor-health",
			NextAction:    "modify",
			MemoryWrite:   "recorded issue observation",
			ResolutionKey: "doctor:launchd hunt job running",
		}); err != nil {
			t.Fatal(err)
		}
	}

	out := FeedbackIssueSummaryFiltered(10, nil)
	if strings.Count(out, "- id="+id) != 1 {
		t.Fatalf("duplicate active issue rows should be coalesced: %s", out)
	}
	if indexOf(out, "fresh launchd detail") < 0 || indexOf(out, "stale launchd detail") >= 0 {
		t.Fatalf("summary should keep only the newest active row: %s", out)
	}
	if indexOf(out, "deduped 1 duplicate issue row") < 0 {
		t.Fatalf("duplicate count missing: %s", out)
	}
}

func TestFeedbackIssueSummaryFilteredIgnoresBookkeepingOnlyRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "appleworm-issue:self-audit-historical_pairing"
	id := "issue-self-audit-historical-pairing"
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          id,
		Kind:        "action",
		Lead:        lead,
		ActionType:  "meta-evolve",
		CheapFilter: "pairing repair",
		Oracle:      "feedback",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           id,
		Kind:         "observation",
		Lead:         lead,
		Outcome:      "parsed",
		OracleResult: "paired historical self-audit structured issue action in current doctor window",
		FailureClass: "loop-health",
		NextAction:   "no source change; keep future structured issue action and observation close together",
		MemoryWrite:  "paired historical row",
	}); err != nil {
		t.Fatal(err)
	}

	out := FeedbackIssueSummaryFiltered(10, nil)
	if indexOf(out, "paired historical self-audit") >= 0 {
		t.Fatalf("bookkeeping-only row should not be an active issue: %s", out)
	}
	if indexOf(out, "ignored 1 bookkeeping row") < 0 {
		t.Fatalf("ignored bookkeeping count missing: %s", out)
	}
}

func TestFeedbackIssueSummaryFilteredIgnoresTerminalIssueSuccessRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          "structured-self-audit-authority-20260719",
		Kind:        "action",
		Lead:        "appleworm-issue:structured-self-audit-authority",
		ActionType:  "meta-evolve",
		Target:      "cmd/appleworm-mem/yield_next.go; runner/overseer.mjs",
		CheapFilter: "structured self_audit_findings.json exists and parses",
		Oracle:      "focused tests plus deploy-m2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           "structured-self-audit-authority-20260719",
		Kind:         "observation",
		Lead:         "appleworm-issue:structured-self-audit-authority",
		Target:       "cmd/appleworm-mem/yield_next.go; runner/overseer.mjs",
		Outcome:      "parsed",
		Oracle:       "deploy-m2; data/self_audit_findings.json; yield-plan next",
		OracleResult: "M2 HEAD clean; findings exploration OK; yield-plan next has no exploration-recovery",
		Artifact:     "cmd/appleworm-mem/yield_next_test.go; runner/test-overseer-self-audit-structured.mjs",
		FailureClass: "none",
		NextAction:   "suppress",
		MemoryWrite:  "structured self-audit findings authoritative",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          "issue-pipeline-active",
		Kind:        "action",
		Lead:        "appleworm-issue:pipeline-active",
		ActionType:  "meta-evolve",
		Target:      "pipeline alert",
		CheapFilter: "pipeline emitted WARN",
		Oracle:      "pipeline",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:            "issue-pipeline-active",
		Kind:          "observation",
		Lead:          "appleworm-issue:pipeline-active",
		Target:        "pipeline alert",
		Outcome:       "parsed",
		Oracle:        "pipeline",
		OracleResult:  "WARN: still active queue issue",
		FailureClass:  "pipeline-alert",
		NextAction:    "modify",
		MemoryWrite:   "repair active pipeline issue",
		ResolutionKey: "pipeline:still-active",
	}); err != nil {
		t.Fatal(err)
	}

	out := FeedbackIssueSummaryFiltered(10, nil)
	if indexOf(out, "structured-self-audit-authority") >= 0 {
		t.Fatalf("terminal success row should not stay active: %s", out)
	}
	if indexOf(out, "issue-pipeline-active") < 0 {
		t.Fatalf("active modify issue disappeared: %s", out)
	}
	if indexOf(out, "ignored 1 bookkeeping row") < 0 {
		t.Fatalf("ignored terminal-success count missing: %s", out)
	}
}

func TestFeedbackIssueSummaryFilteredIgnoresHumanOnlyPayoutLoopOpen(t *testing.T) {
	SetDataRoot(t.TempDir())
	doctorLead := "appleworm-issue:doctor-payout_loop_open"
	selfAuditLead := "appleworm-issue:self-audit-self-audit_appleworm-mem"
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          "issue-doctor-payout_loop_open",
		Kind:        "action",
		Lead:        doctorLead,
		ActionType:  "meta-evolve",
		CheapFilter: "doctor emitted WARN",
		Oracle:      "doctor",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:            "issue-doctor-payout_loop_open",
		Kind:          "observation",
		Lead:          doctorLead,
		Target:        "payout loop open",
		Outcome:       "parsed",
		Oracle:        "doctor",
		OracleResult:  "WARN: payout loop open",
		FailureClass:  "doctor-health",
		NextAction:    "modify",
		MemoryWrite:   "recorded doctor issue",
		ResolutionKey: "doctor:payout loop open",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          "issue-self-audit-appleworm-mem",
		Kind:        "action",
		Lead:        selfAuditLead,
		ActionType:  "meta-evolve",
		CheapFilter: "self-audit emitted WARN",
		Oracle:      "self-audit",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           "issue-self-audit-appleworm-mem",
		Kind:         "observation",
		Lead:         selfAuditLead,
		Target:       "self-audit appleworm-mem",
		Input:        "detail=appleworm-mem: doctor WARN: [WARN] payout loop open — 67 confirmed findings await outcome feedback\nfingerprint=self-audit:appleworm-mem",
		Outcome:      "parsed",
		Oracle:       "self-audit",
		OracleResult: "WARN: appleworm-mem: doctor WARN: [WARN] payout loop open — 67 confirmed findings await outcome feedback",
		FailureClass: "loop-health",
		NextAction:   "modify",
		MemoryWrite:  "recorded self-audit issue",
	}); err != nil {
		t.Fatal(err)
	}

	out := FeedbackIssueSummaryFiltered(10, nil)
	if strings.Count(out, "- id=") != 0 {
		t.Fatalf("human-only payout backlog should not be active repair debt: %s", out)
	}
	if indexOf(out, "ignored 2 bookkeeping row") < 0 {
		t.Fatalf("payout backlog bookkeeping count missing: %s", out)
	}
	if got := feedbackIssueDoctorLabelFromSelfAuditText("appleworm-mem: doctor CRIT: [CRIT] runtime source dirty — dirty files"); got != "runtime source dirty" {
		t.Fatalf("doctor mirror label parser failed for CRIT: %q", got)
	}
}

func TestFeedbackIssueSummaryFilteredDedupesPackageLintByPackage(t *testing.T) {
	SetDataRoot(t.TempDir())
	pkg := "submissions/1784000001-package"
	records := []struct {
		id     string
		result string
		input  string
		key    string
	}{
		{
			id:     "issue-package-lint-legacy",
			result: "FAIL: " + pkg + ": legacy root README.txt present",
			input:  "fingerprint=" + pkg + ": legacy root README.txt present",
			key:    "package-lint:" + pkg + ": legacy root README.txt present",
		},
		{
			id:     "issue-package-lint-current",
			result: "FAIL: " + pkg + ": apple/REPORT.md contains EDIT placeholder",
			input:  "scope=/Users/example/appleworm/" + pkg + "\nfingerprint=package:" + pkg,
			key:    "package-lint:" + pkg,
		},
	}
	for _, record := range records {
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:          record.id,
			Kind:        "action",
			Lead:        "appleworm-issue:package-lint-submission_package_lint",
			ActionType:  "meta-evolve",
			CheapFilter: "package-lint emitted FAIL",
			Oracle:      "package-lint",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:            record.id,
			Kind:          "observation",
			Lead:          "appleworm-issue:package-lint-submission_package_lint",
			Target:        "submission package lint",
			Input:         record.input,
			Outcome:       "parsed",
			Oracle:        "package-lint",
			OracleResult:  record.result,
			FailureClass:  "package-lint",
			NextAction:    "modify",
			MemoryWrite:   "recorded package lint issue",
			ResolutionKey: record.key,
		}); err != nil {
			t.Fatal(err)
		}
	}

	out := FeedbackIssueSummaryFiltered(10, nil)
	if strings.Count(out, "source=package-lint") != 1 {
		t.Fatalf("package-lint rows for the same package should be coalesced: %s", out)
	}
	if indexOf(out, "EDIT placeholder") < 0 || indexOf(out, "legacy root README") >= 0 {
		t.Fatalf("summary should keep only the newest package row: %s", out)
	}
	if indexOf(out, "deduped 1 duplicate issue row") < 0 {
		t.Fatalf("package duplicate count missing: %s", out)
	}
	if got := feedbackIssueSubmissionPackageFromText("notsubmissions/1784000001-package: unrelated text"); got != "" {
		t.Fatalf("submission package parser matched non-boundary token: %q", got)
	}
}

func TestFeedbackIssueCarriesCanonicalResolutionKey(t *testing.T) {
	SetDataRoot(t.TempDir())
	wrote, err := RecordFeedbackIssue(FeedbackIssue{
		Source:      "package-lint",
		Severity:    "FAIL",
		Label:       "submission package lint",
		Detail:      "submissions/draft: EVIDENCE_MANIFEST.txt missing",
		Fingerprint: "package:submissions/draft",
		Context:     "package lint needs a durable repair or quarantine signal",
		Reproduce:   "appleworm-mem package-lint -dir submissions/draft",
		Resolver:    "repair or quarantine package",
		Verify:      "appleworm-mem package-lint -dir submissions/draft exits zero",
		Evidence:    "submissions/draft",
	})
	if err != nil || !wrote {
		t.Fatalf("RecordFeedbackIssue = %v, %v", wrote, err)
	}

	rows := FeedbackRecords(0)
	if len(rows) != 2 {
		t.Fatalf("issue should record action+observation, got %d rows", len(rows))
	}
	for _, row := range rows {
		if row.ResolutionKey != "package-lint:submissions/draft" {
			t.Fatalf("resolution key = %q, want package-lint:submissions/draft in %+v", row.ResolutionKey, row)
		}
		if indexOf(row.Input, "resolution_key=package-lint:submissions/draft") < 0 {
			t.Fatalf("input missing resolution key: %+v", row)
		}
	}
	if out := FeedbackIssueSummary(10); indexOf(out, "resolution_key=package-lint:submissions/draft") < 0 {
		t.Fatalf("summary missing resolution key: %s", out)
	}
}

func TestFeedbackIssueSummarySuppressesNewerTypedResolutionOnly(t *testing.T) {
	const key = "overseer:structured-issue-resolution-contract"

	recordIssue := func(t *testing.T) {
		t.Helper()
		wrote, err := RecordFeedbackIssue(FeedbackIssue{
			Source:      "overseer",
			Severity:    "WARN",
			Label:       "structured issue resolution contract",
			Detail:      "feedback issues cannot retire repaired rows without typed resolution",
			Fingerprint: "structured-issue-resolution-contract",
			Context:     "structured issue retirement must use typed fields instead of prose/path matching",
			Reproduce:   "appleworm-mem feedback issues -n 10",
			Resolver:    "extend feedback issue schema with resolution_key and resolved_by fields",
			Verify:      "go test ./internal/huntstrategy/learning -run TestFeedbackIssueSummarySuppressesNewerTypedResolutionOnly",
			Evidence:    "internal/huntstrategy/learning/feedback.go",
		})
		if err != nil || !wrote {
			t.Fatalf("RecordFeedbackIssue = %v, %v", wrote, err)
		}
	}
	recordResolution := func(t *testing.T, id, resolutionKey, resolvedBy, outcome, failureClass, lead string) {
		t.Helper()
		if lead == "" {
			lead = "feedback-resolution:" + strings.ReplaceAll(resolutionKey, ":", "-")
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			Kind:             "action",
			ID:               id,
			Lead:             lead,
			ActionType:       "verify",
			CheapFilter:      "typed issue resolution",
			Oracle:           "go-test",
			ExpectedArtifact: "summary suppression",
			ResolutionKey:    resolutionKey,
		}); err != nil {
			t.Fatalf("recordFeedbackForTest(t, action): %v", err)
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			Kind:          "observation",
			ID:            id,
			Lead:          lead,
			Outcome:       outcome,
			OracleResult:  "typed resolution observation",
			FailureClass:  failureClass,
			NextAction:    "suppress",
			MemoryWrite:   "typed resolution recorded",
			ResolutionKey: resolutionKey,
			ResolvedBy:    resolvedBy,
		}); err != nil {
			t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
		}
	}
	assertActive := func(t *testing.T, out string) {
		t.Helper()
		if indexOf(out, "structured issue resolution contract") < 0 {
			t.Fatalf("issue should remain active: %s", out)
		}
	}
	assertSuppressed := func(t *testing.T, out string) {
		t.Helper()
		if indexOf(out, "structured issue resolution contract") >= 0 {
			t.Fatalf("issue should be suppressed: %s", out)
		}
		if indexOf(out, "suppressed 1 resolved issue") < 0 {
			t.Fatalf("suppression count missing: %s", out)
		}
	}

	cases := []struct {
		name          string
		beforeIssue   bool
		resolutionKey string
		resolvedBy    string
		outcome       string
		failureClass  string
		wantSuppress  bool
	}{
		{
			name:          "older matching resolution is stale",
			beforeIssue:   true,
			resolutionKey: key,
			resolvedBy:    "go test",
			outcome:       "parsed",
			failureClass:  "none",
		},
		{
			name:          "mismatched key",
			resolutionKey: "overseer:other",
			resolvedBy:    "go test",
			outcome:       "parsed",
			failureClass:  "none",
		},
		{
			name:          "missing resolved by",
			resolutionKey: key,
			outcome:       "parsed",
			failureClass:  "none",
		},
		{
			name:          "failed resolution",
			resolutionKey: key,
			resolvedBy:    "go test",
			outcome:       "invalid",
			failureClass:  "invalid-command",
		},
		{
			name:          "newer successful resolution",
			resolutionKey: key,
			resolvedBy:    "go test",
			outcome:       "parsed",
			failureClass:  "none",
			wantSuppress:  true,
		},
		{
			name:          "newer successful appleworm issue lead resolution is not listed as issue",
			resolutionKey: key,
			resolvedBy:    "go test",
			outcome:       "parsed",
			failureClass:  "none",
			wantSuppress:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			SetDataRoot(t.TempDir())
			lead := ""
			if strings.Contains(tc.name, "appleworm issue lead") {
				lead = "appleworm-issue:overseer-structured_issue_resolution_contract"
			}
			if tc.beforeIssue {
				recordResolution(t, "resolution-before", tc.resolutionKey, tc.resolvedBy, tc.outcome, tc.failureClass, lead)
				recordIssue(t)
			} else {
				recordIssue(t)
				recordResolution(t, "resolution-after", tc.resolutionKey, tc.resolvedBy, tc.outcome, tc.failureClass, lead)
			}
			out := FeedbackIssueSummary(10)
			if tc.wantSuppress {
				assertSuppressed(t, out)
			} else {
				assertActive(t, out)
			}
		})
	}
}

func TestFeedbackIssueSummarySuppressesNewerSameLeadTerminalSuccess(t *testing.T) {
	SetDataRoot(t.TempDir())
	lead := "appleworm-issue:hunter-stale-resume-row-terminal-submitted"
	wrote, err := RecordFeedbackIssue(FeedbackIssue{
		Source:      "hunter",
		Severity:    "WARN",
		Label:       "stale-resume-row-terminal-submitted",
		Detail:      "submitted lead still appears in resume queue",
		Fingerprint: "submitted-lead-resume",
		Context:     "resume queue must not steer the overseer toward submitted leads",
		Reproduce:   "appleworm-mem yield-plan next",
		Resolver:    "exclude sent packages unless impact-tier-change is set",
		Verify:      "yield-plan next omits the submitted lead",
		Evidence:    "internal/huntstrategy/learning/escalation_test.go",
	})
	if err != nil || !wrote {
		t.Fatalf("RecordFeedbackIssue = %v, %v", wrote, err)
	}
	before := FeedbackIssueSummary(10)
	if indexOf(before, "hunter-stale-resume-row-terminal-submitted") < 0 {
		t.Fatalf("issue should start active: %s", before)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:               "fix-submitted-resume",
		Kind:             "action",
		Lead:             lead,
		ActionType:       "meta-evolve",
		CheapFilter:      "RED/GREEN resume queue regression",
		Oracle:           "go-test",
		ExpectedArtifact: "focused escalation tests",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           "fix-submitted-resume",
		Kind:         "observation",
		Lead:         lead,
		Outcome:      "runnable",
		OracleResult: "RED missing typed admission failed; GREEN sent package omitted from NextEscalation",
		FailureClass: "none",
		NextAction:   "extend",
		MemoryWrite:  "self-improvement completed; continue hunting",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	after := FeedbackIssueSummary(10)
	if indexOf(after, "hunter-stale-resume-row-terminal-submitted") >= 0 {
		t.Fatalf("newer same-lead terminal success should suppress old issue: %s", after)
	}
	if indexOf(after, "suppressed 1 resolved issue") < 0 {
		t.Fatalf("suppression count missing: %s", after)
	}
}

func TestFeedbackIssueSummaryIgnoresTerminalQuarantineWithCauseClass(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          "fix-invalid-target-flag-package",
		Kind:        "action",
		Lead:        "appleworm-issue:invalid-target-flag-package-admission",
		ActionType:  "meta-evolve",
		CheapFilter: "package-lint invalid target flag regression",
		Oracle:      "go-test",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, action): %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           "fix-invalid-target-flag-package",
		Kind:         "observation",
		Lead:         "appleworm-issue:invalid-target-flag-package-admission",
		Outcome:      "quarantined",
		OracleResult: "GREEN recursive evidence/poc provenance guard rejects invalid Target Flag package",
		FailureClass: "target-flag-provenance",
		NextAction:   "extend",
		MemoryWrite:  "package moved to quarantine with structured invalid-provenance cause",
		Artifact:     "submissions/quarantine/1784868108-heifstereo-cfrelease/QUARANTINE_META.json",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, observation): %v", err)
	}
	out := FeedbackIssueSummary(10)
	if indexOf(out, "invalid-target-flag-package-admission") >= 0 {
		t.Fatalf("terminal quarantine row should not stay active: %s", out)
	}
	if indexOf(out, "ignored 1 bookkeeping row") < 0 {
		t.Fatalf("terminal quarantine should be counted as ignored bookkeeping: %s", out)
	}
}

func TestFeedbackIssueSummaryResolvesLegacyIssueByMatchingID(t *testing.T) {
	SetDataRoot(t.TempDir())
	legacyID := "appleworm-issue_legacy-control-plane-warning"
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		ID:          legacyID,
		Lead:        "appleworm-issue:legacy-control-plane-warning",
		ActionType:  "meta-evolve",
		CheapFilter: "legacy issue reproduction",
		Oracle:      "external health oracle",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, legacy action): %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           legacyID,
		Lead:         "appleworm-issue:legacy-control-plane-warning",
		Oracle:       "feedback stale-action reconciler",
		Outcome:      "invalid",
		OracleResult: "watchdog reconciled before the real oracle completed",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
		MemoryWrite:  "legacy watchdog reconciliation",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, legacy issue): %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           legacyID,
		Lead:         "feedback-resolution:legacy-control-plane-warning",
		Outcome:      "runnable",
		OracleResult: "shell parsers and runtime health pass",
		FailureClass: "none",
		NextAction:   "suppress",
		MemoryWrite:  "legacy issue resolved by external oracle",
		ResolvedBy:   "zsh -n scripts/deploy-m2.sh && appleworm-mem doctor",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, legacy resolution): %v", err)
	}

	out := FeedbackIssueSummary(10)
	if indexOf(out, "legacy-control-plane-warning") >= 0 {
		t.Fatalf("matching legacy issue stayed active: %s", out)
	}
	if indexOf(out, "suppressed 1 resolved issue") < 0 {
		t.Fatalf("legacy suppression count missing: %s", out)
	}
}

func TestFeedbackIssueSummaryKeepsLegacyIssueForDifferentID(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		ID:          "appleworm-issue_legacy-control-plane-warning",
		Lead:        "appleworm-issue:legacy-control-plane-warning",
		ActionType:  "meta-evolve",
		CheapFilter: "legacy issue reproduction",
		Oracle:      "external health oracle",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, legacy action): %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		ID:          "appleworm-issue_other-warning",
		Lead:        "feedback-resolution:other-warning",
		ActionType:  "verify",
		CheapFilter: "unrelated issue reproduction",
		Oracle:      "unrelated oracle",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, unrelated action): %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           "appleworm-issue_legacy-control-plane-warning",
		Lead:         "appleworm-issue:legacy-control-plane-warning",
		Oracle:       "feedback stale-action reconciler",
		Outcome:      "invalid",
		OracleResult: "watchdog reconciled before the real oracle completed",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
		MemoryWrite:  "legacy watchdog reconciliation",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, legacy issue): %v", err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           "appleworm-issue_other-warning",
		Lead:         "feedback-resolution:other-warning",
		Outcome:      "runnable",
		OracleResult: "unrelated oracle passed",
		FailureClass: "none",
		NextAction:   "suppress",
		MemoryWrite:  "unrelated issue resolved",
		ResolvedBy:   "unrelated oracle",
	}); err != nil {
		t.Fatalf("recordFeedbackForTest(t, unrelated resolution): %v", err)
	}

	out := FeedbackIssueSummary(10)
	if indexOf(out, "legacy-control-plane-warning") < 0 {
		t.Fatalf("unrelated id suppressed legacy issue: %s", out)
	}
}

func TestFeedbackIssueRejectsMissingContext(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := RecordFeedbackIssue(FeedbackIssue{
		Source:   "doctor",
		Severity: "WARN",
		Label:    "feedback pairing debt",
		Detail:   "7 rows",
	}); err == nil {
		t.Fatalf("expected missing issue context to fail")
	}
}

func TestFeedbackIssueDedupe(t *testing.T) {
	SetDataRoot(t.TempDir())
	issue := FeedbackIssue{
		Source:      "doctor",
		Severity:    "WARN",
		Label:       "feedback pairing debt",
		Detail:      "7 unpaired rows",
		Fingerprint: "feedback pairing debt",
		Context:     "doctor warning should be repairable",
		Reproduce:   "appleworm-mem doctor",
		Resolver:    "repair stale paired feedback",
		Verify:      "appleworm-mem doctor no longer emits feedback pairing debt",
		Evidence:    "data/learning/feedback.jsonl",
	}
	wrote, err := RecordFeedbackIssue(issue)
	if err != nil || !wrote {
		t.Fatalf("first issue write = %v, %v", wrote, err)
	}
	wrote, err = RecordFeedbackIssue(issue)
	if err != nil {
		t.Fatalf("second issue write errored: %v", err)
	}
	if wrote {
		t.Fatalf("second issue should dedupe")
	}
	issue.Detail = "8 unpaired rows"
	wrote, err = RecordFeedbackIssue(issue)
	if err != nil {
		t.Fatalf("dynamic detail issue write errored: %v", err)
	}
	if wrote {
		t.Fatalf("same fingerprint with dynamic detail should dedupe")
	}
	if rows := FeedbackRecords(0); len(rows) != 2 {
		t.Fatalf("deduped issue should still have only one pair, got %d rows", len(rows))
	}
}

func TestFeedbackIssueReoccurrenceAfterDedupeWindowWritesNewPair(t *testing.T) {
	SetDataRoot(t.TempDir())
	issue := FeedbackIssue{
		Source:      "doctor",
		Severity:    "FAIL",
		Label:       "live hunter singleton",
		Detail:      "0 pid(s):",
		Fingerprint: "live hunter singleton",
		Context:     "runtime-loop issues stop autonomous repair",
		Reproduce:   "appleworm-mem doctor",
		Resolver:    "restart or repair the source/deploy path",
		Verify:      "appleworm-mem doctor exits zero",
		Evidence:    "hunt.log",
	}
	id := feedbackIssueID(issue.Source, issue.Label, issue.feedbackFingerprint())
	key := feedbackIssueDefaultResolutionKey(issue.Source, issue.feedbackFingerprint())
	oldUnix := time.Now().Add(-(time.Duration(feedbackIssueDedupeSec)*time.Second + time.Hour)).Unix()
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          id,
		Kind:        "action",
		Lead:        "appleworm-issue:doctor-live_hunter_singleton",
		ActionType:  "meta-evolve",
		CheapFilter: "doctor emitted FAIL",
		Oracle:      "doctor",
		Unix:        oldUnix,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:            id,
		Kind:          "observation",
		Lead:          "appleworm-issue:doctor-live_hunter_singleton",
		Target:        issue.Label,
		Input:         issue.feedbackInput(),
		Outcome:       "parsed",
		Oracle:        "doctor",
		OracleResult:  "FAIL: " + issue.Detail,
		FailureClass:  "doctor-health",
		NextAction:    "modify",
		MemoryWrite:   "structured issue fed into feedback",
		ResolutionKey: key,
		Unix:          oldUnix + 1,
	}); err != nil {
		t.Fatal(err)
	}

	wrote, err := RecordFeedbackIssue(issue)
	if err != nil || !wrote {
		t.Fatalf("recurring issue write = %v, %v", wrote, err)
	}
	rows := FeedbackRecords(0)
	if len(rows) != 4 {
		t.Fatalf("recurring issue should append a new action/observation pair, got %d rows", len(rows))
	}
	if rows[2].Kind != "action" || rows[3].Kind != "observation" || rows[2].ID != rows[3].ID {
		t.Fatalf("recurring issue did not append a paired action/observation: %+v", rows[2:])
	}
	if rows[2].ID == id {
		t.Fatalf("recurring issue reused historical id %q", id)
	}
	if rows[2].ResolutionKey != key || rows[3].ResolutionKey != key {
		t.Fatalf("recurring issue lost stable resolution key: %+v", rows[2:])
	}
}

func TestFeedbackPairingUsesFullLedgerForWindowRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:               "pair-across-window",
		Kind:             "action",
		Lead:             "lead-a",
		ActionType:       "verify",
		CheapFilter:      "filter",
		Oracle:           "oracle",
		ExpectedArtifact: "artifact",
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:               fmt.Sprintf("filler-action-%d", i),
			Kind:             "action",
			Lead:             fmt.Sprintf("filler-%d", i),
			ActionType:       "verify",
			CheapFilter:      "filter",
			Oracle:           "oracle",
			ExpectedArtifact: "artifact",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:           "pair-across-window",
		Kind:         "observation",
		Lead:         "lead-a",
		Outcome:      "fixed",
		OracleResult: "matched older action",
		FailureClass: "none",
		NextAction:   "reorder",
		MemoryWrite:  "appleworm-mem intervene",
	}); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(1)
	if stats.UnpairedObservations != 0 {
		t.Fatalf("observation paired by action outside window counted as debt: %+v", stats)
	}
}

func TestFeedbackPairingDoesNotCountFreshActionAsDebt(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:               "fresh-action",
		Kind:             "action",
		Lead:             "lead-a",
		ActionType:       "verify",
		CheapFilter:      "filter",
		Oracle:           "oracle",
		ExpectedArtifact: "artifact",
	}); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnpairedActions != 0 {
		t.Fatalf("fresh action should be in-flight, not pairing debt: %+v", stats)
	}
}

func TestFeedbackOldOrphanedActionAgesOutOfPairingDebt(t *testing.T) {
	SetDataRoot(t.TempDir())
	// Orphaned action from a cycle that was stall-killed >6h ago: no observation ever comes.
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          "orphan-old",
		Kind:        "action",
		Lead:        "killed-cycle",
		ActionType:  "verify",
		CheapFilter: "filter",
		Oracle:      "verify-gate",
		Unix:        time.Now().Add(-7 * time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnpairedActions != 0 {
		t.Fatalf("old orphaned action must not count as pairing debt: %+v", stats)
	}
	if stats.AbandonedActions != 1 {
		t.Fatalf("old orphaned action must be counted as abandoned: %+v", stats)
	}
}

func TestFeedbackRecentUnpairedActionStillCountsAsDebt(t *testing.T) {
	SetDataRoot(t.TempDir())
	// Opposite edge: an action from ~1h ago with no observation is still real in-flight debt
	// (past the 30-min grace, well under the 6h orphan cutoff).
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          "recent-unpaired",
		Kind:        "action",
		Lead:        "live-cycle",
		ActionType:  "verify",
		CheapFilter: "filter",
		Oracle:      "verify-gate",
		Unix:        time.Now().Add(-1 * time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnpairedActions != 1 {
		t.Fatalf("recent unpaired action must still count as debt: %+v", stats)
	}
	if stats.AbandonedActions != 0 {
		t.Fatalf("recent unpaired action must not be treated as abandoned: %+v", stats)
	}
}

func TestFeedbackLongRunningActionGracePreventsFalsePairingDebt(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          "long-static-audit",
		Kind:        "action",
		Lead:        "ipsw-cross-version-diff:ios:example",
		ActionType:  "static-audit",
		CheapFilter: "diff exists",
		Oracle:      "disasm diff + Gate-0 artifact",
		Unix:        time.Now().Add(-45 * time.Minute).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnpairedActions != 0 {
		t.Fatalf("long-running static-audit action should still be in-flight, not debt: %+v", stats)
	}
}

func TestFeedbackOrphanWithResolvedSiblingKeyIsNotDebt(t *testing.T) {
	SetDataRoot(t.TempDir())
	// The finding-audit spot-check loop issues the same deterministic task under a
	// fresh action id every cycle, all sharing one resolution_key. When one cycle
	// writes a REAL observation the task provably ran; a sibling action id that was
	// stall-killed before writing its own observation is NOT genuine pairing debt.
	// The ReconcileStaleFeedbackActions watchdog already skips that sibling (so it
	// never synthesizes an observation for it); the doctor stat must apply the same
	// resolution_key predicate or it lights a permanent false-positive WARN.
	key := "crash-audit-clean:398:398:3"
	now := time.Now()
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:            "spotcheck-sibling-paired",
		Kind:          "action",
		Lead:          "finding-audit:crash-corpus-spotcheck",
		ActionType:    "finding-audit",
		CheapFilter:   "filter",
		Oracle:        "triage",
		ResolutionKey: key,
		Unix:          now.Add(-2 * time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:            "spotcheck-sibling-paired",
		Kind:          "observation",
		Lead:          "finding-audit:crash-corpus-spotcheck",
		Oracle:        "triage",
		Outcome:       "parsed",
		OracleResult:  "spot-check confirmed prior disposition",
		FailureClass:  "none",
		NextAction:    "modify",
		MemoryWrite:   "memo",
		ResolutionKey: key,
		Unix:          now.Add(-2 * time.Hour).Add(time.Minute).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	// Sibling action, distinct id, stall-killed before its own observation. Same key.
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:            "spotcheck-sibling-orphan",
		Kind:          "action",
		Lead:          "finding-audit:crash-corpus-spotcheck",
		ActionType:    "finding-audit",
		CheapFilter:   "filter",
		Oracle:        "triage",
		ResolutionKey: key,
		Unix:          now.Add(-90 * time.Minute).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnpairedActions != 0 {
		t.Fatalf("sibling orphan with resolved resolution_key must not count as debt: %+v", stats)
	}
	if stats.AbandonedActions != 0 {
		t.Fatalf("sibling orphan with resolved key must not be counted as abandoned either: %+v", stats)
	}
}

func TestFeedbackOrphanWithUnresolvedKeyStillCountsAsDebt(t *testing.T) {
	SetDataRoot(t.TempDir())
	// Opposite edge: an orphan whose resolution_key has NO real sibling observation
	// is genuine in-flight pairing debt and must still be counted.
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:            "spotcheck-lonely-orphan",
		Kind:          "action",
		Lead:          "finding-audit:crash-corpus-spotcheck",
		ActionType:    "finding-audit",
		CheapFilter:   "filter",
		Oracle:        "triage",
		ResolutionKey: "crash-audit-clean:999:999:9",
		Unix:          time.Now().Add(-90 * time.Minute).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnpairedActions != 1 {
		t.Fatalf("orphan with no resolved sibling key must still count as debt: %+v", stats)
	}
}

func TestReconcileStaleFeedbackActionsPairsScopedRows(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now()
	for _, rec := range []FeedbackRecord{
		{
			ID:               "verify-stale",
			Kind:             "action",
			Lead:             "verify-vm:macos-26.5-25f71-sipon",
			ActionType:       "verify",
			Boundary:         "throwaway Tart VM",
			Target:           "/tmp/repro.sh",
			CheapFilter:      "filter",
			Oracle:           "guest run",
			ExpectedArtifact: "guest status",
			Unix:             now.Add(-2 * time.Hour).Unix(),
		},
		{
			ID:               "verify-recent",
			Kind:             "action",
			Lead:             "verify-vm:macos-26.5-25f71-sipon",
			ActionType:       "verify",
			Boundary:         "throwaway Tart VM",
			Target:           "/tmp/recent.sh",
			CheapFilter:      "filter",
			Oracle:           "guest run",
			ExpectedArtifact: "guest status",
			Unix:             now.Add(-20 * time.Minute).Unix(),
		},
		{
			ID:               "yield-stale",
			Kind:             "action",
			Lead:             "yield:other",
			ActionType:       "verify",
			Boundary:         "stock target",
			Target:           "target",
			CheapFilter:      "filter",
			Oracle:           "verify-gate",
			ExpectedArtifact: "stdout",
			Unix:             now.Add(-2 * time.Hour).Unix(),
		},
	} {
		if _, err := recordFeedbackForTest(t, rec); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ReconcileStaleFeedbackActions(FeedbackReconcileOptions{
		LeadPrefix: "verify-vm:",
		ActionType: "verify",
		MinAge:     90 * time.Minute,
		Now:        now,
		Reason:     "test producer exited",
	})
	if err != nil {
		t.Fatalf("ReconcileStaleFeedbackActions: %v", err)
	}
	if res.Written != 1 || len(res.Candidates) != 1 || res.Candidates[0].ID != "verify-stale" {
		t.Fatalf("unexpected reconcile result: %+v", res)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnpairedActions != 1 {
		t.Fatalf("only recent scoped row should remain pairing debt: %+v", stats)
	}
	records := FeedbackRecords(10)
	found := false
	for _, r := range records {
		if r.ID == "verify-stale" && r.Kind == "observation" {
			found = true
			if r.FailureClass != "loop-health" || r.NextAction != "modify" || r.MemoryWrite == "" || r.Outcome != "invalid" {
				t.Fatalf("unexpected synthetic observation: %+v", r)
			}
		}
	}
	if !found {
		t.Fatalf("missing synthetic observation in records: %+v", records)
	}
}

func TestReconcileStaleFeedbackActionsMirrorObservation(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now()
	for _, rec := range []FeedbackRecord{
		{ID: "mirror", Kind: "action", Lead: "yield:lead-a", ActionType: "meta-evolve", CheapFilter: "fixture", Oracle: "test", StopRule: "paired or reconciled", Unix: now.Add(-2 * time.Hour).Unix()},
		{ID: "canonical", Kind: "action", Lead: "lead-a", ActionType: "meta-evolve", CheapFilter: "fixture", Oracle: "test", StopRule: "paired or reconciled", Unix: now.Add(-119 * time.Minute).Unix()},
		{ID: "canonical", Kind: "observation", Lead: "lead-a", ActionType: "meta-evolve", Oracle: "real checker", OracleResult: "fixture result", Outcome: "parsed", FailureClass: "none", NextAction: "pivot", MemoryWrite: "real result", Unix: now.Add(-118 * time.Minute).Unix()},
		{ID: "unpaired", Kind: "action", Lead: "yield:lead-b", ActionType: "meta-evolve", CheapFilter: "fixture", Oracle: "test", StopRule: "paired or reconciled", Unix: now.Add(-2 * time.Hour).Unix()},
	} {
		if _, err := recordFeedbackForTest(t, rec); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ReconcileStaleFeedbackActions(FeedbackReconcileOptions{MinAge: 90 * time.Minute, Now: now, FailureClass: "transient-infra", NextAction: "retry-later"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Written != 2 {
		t.Fatalf("written=%d, want 2", res.Written)
	}
	for _, rec := range FeedbackRecords(10) {
		if rec.Kind != "observation" || !IsStaleActionReconcilerRecord(rec) {
			continue
		}
		switch rec.ID {
		case "mirror":
			if rec.FailureClass != "none" || rec.NextAction != "continue" || !strings.Contains(rec.OracleResult, "canonical") {
				t.Fatalf("mirror pairing: %+v", rec)
			}
		case "unpaired":
			if rec.FailureClass != "transient-infra" || rec.NextAction != "retry-later" {
				t.Fatalf("unpaired changed: %+v", rec)
			}
		}
	}
}

func TestReconcileStaleFeedbackActionsCoversAllActionTypesInWindow(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now()
	records := []FeedbackRecord{
		{
			ID: "old-outside-window", Kind: "action", Lead: "old", ActionType: "verify",
			CheapFilter: "filter", Oracle: "oracle", StopRule: "test fixture action is closed by the paired observation or assertion", Unix: now.Add(-3 * time.Hour).Unix(),
		},
		{
			ID: "pkg-stale", Kind: "action", Lead: "package-lead", ActionType: "package",
			CheapFilter: "package lint", Oracle: "package-lint", StopRule: "test fixture action is closed by the paired observation or assertion", Unix: now.Add(-75 * time.Minute).Unix(),
		},
		{
			ID: "build-stale", Kind: "action", Lead: "build-lead", ActionType: "harness-build",
			CheapFilter: "clang present", Oracle: "clang", StopRule: "test fixture action is closed by the paired observation or assertion", Unix: now.Add(-70 * time.Minute).Unix(),
		},
		{
			ID: "verify-stale", Kind: "action", Lead: "verify-lead", ActionType: "verify",
			CheapFilter: "target present", Oracle: "verify-gate", StopRule: "test fixture action is closed by the paired observation or assertion", Unix: now.Add(-65 * time.Minute).Unix(),
		},
		{
			ID: "already-observed", Kind: "action", Lead: "done-lead", ActionType: "mutation",
			CheapFilter: "mutator present", Oracle: "mutator", StopRule: "test fixture action is closed by the paired observation or assertion", Unix: now.Add(-80 * time.Minute).Unix(),
		},
		{
			ID: "already-observed", Kind: "observation", Lead: "done-lead", Outcome: "parsed",
			OracleResult: "already paired", FailureClass: "none", NextAction: "pivot", MemoryWrite: "paired",
			Unix: now.Add(-79 * time.Minute).Unix(),
		},
	}
	for _, rec := range records {
		if _, err := recordFeedbackForTest(t, rec); err != nil {
			t.Fatal(err)
		}
	}

	res, err := ReconcileStaleFeedbackActions(FeedbackReconcileOptions{
		MinAge:      30 * time.Minute,
		WindowLimit: 5,
		Now:         now,
		Reason:      "doctor feedback watchdog",
	})
	if err != nil {
		t.Fatalf("ReconcileStaleFeedbackActions: %v", err)
	}
	if res.Written != 3 {
		t.Fatalf("written=%d want 3: %+v", res.Written, res)
	}
	got := map[string]bool{}
	for _, c := range res.Candidates {
		got[c.ID] = true
	}
	for _, id := range []string{"pkg-stale", "build-stale", "verify-stale"} {
		if !got[id] {
			t.Fatalf("missing reconciled id %s in %+v", id, res.Candidates)
		}
	}
	if got["old-outside-window"] || got["already-observed"] {
		t.Fatalf("reconciled excluded row(s): %+v", res.Candidates)
	}

	stats := FeedbackStatsFor(20)
	if stats.UnpairedActions != 1 {
		t.Fatalf("only outside-window action should remain debt: %+v", stats)
	}
}

func TestReconcileStaleFeedbackActionsHonorsStructuredDeadline(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now()
	records := []FeedbackRecord{
		{
			ID: "long-running", Kind: "action", Lead: "verify-vm:base", ActionType: "verify",
			CheapFilter: "base present", Oracle: "guest oracle", StopRule: "test fixture action is closed by the paired observation or assertion",
			Unix: now.Add(-45 * time.Minute).Unix(), ReconcileAfterUnix: now.Add(15 * time.Minute).Unix(),
		},
		{
			ID: "ordinary-stale", Kind: "action", Lead: "ordinary", ActionType: "verify",
			CheapFilter: "target present", Oracle: "local oracle", StopRule: "test fixture action is closed by the paired observation or assertion",
			Unix: now.Add(-45 * time.Minute).Unix(),
		},
	}
	for _, rec := range records {
		if _, err := recordFeedbackForTest(t, rec); err != nil {
			t.Fatal(err)
		}
	}

	res, err := ReconcileStaleFeedbackActions(FeedbackReconcileOptions{
		MinAge: 30 * time.Minute,
		Now:    now,
		Reason: "doctor feedback watchdog",
	})
	if err != nil {
		t.Fatalf("ReconcileStaleFeedbackActions: %v", err)
	}
	if res.Written != 1 || len(res.Candidates) != 1 || res.Candidates[0].ID != "ordinary-stale" {
		t.Fatalf("deadline-bearing action must remain live while ordinary stale action reconciles: %+v", res)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnpairedActions != 0 {
		t.Fatalf("in-flight deadline-bearing action must not count as pairing debt: %+v", stats)
	}
}

func TestReconcileStaleFeedbackActionsRespectsLongRunningActionGrace(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now()
	records := []FeedbackRecord{
		{
			ID: "active-static-audit", Kind: "action", Lead: "ipsw-cross-version-diff:ios:active", ActionType: "static-audit",
			CheapFilter: "diff exists", Oracle: "disasm diff + runtime artifact", StopRule: "test fixture action is closed by the paired observation or assertion", Unix: now.Add(-45 * time.Minute).Unix(),
		},
		{
			ID: "abandoned-static-audit", Kind: "action", Lead: "ipsw-cross-version-diff:ios:abandoned", ActionType: "static-audit",
			CheapFilter: "diff exists", Oracle: "disasm diff + runtime artifact", StopRule: "test fixture action is closed by the paired observation or assertion", Unix: now.Add(-5 * time.Hour).Unix(),
		},
		{
			ID: "ordinary-stale", Kind: "action", Lead: "ordinary", ActionType: "cli-smoke",
			CheapFilter: "target present", Oracle: "local oracle", StopRule: "test fixture action is closed by the paired observation or assertion", Unix: now.Add(-45 * time.Minute).Unix(),
		},
	}
	for _, rec := range records {
		if _, err := recordFeedbackForTest(t, rec); err != nil {
			t.Fatal(err)
		}
	}

	res, err := ReconcileStaleFeedbackActions(FeedbackReconcileOptions{
		MinAge: 30 * time.Minute,
		Now:    now,
		Reason: "doctor feedback watchdog",
	})
	if err != nil {
		t.Fatalf("ReconcileStaleFeedbackActions: %v", err)
	}
	got := map[string]bool{}
	for _, c := range res.Candidates {
		got[c.ID] = true
	}
	if got["active-static-audit"] {
		t.Fatalf("active long-running static-audit action must not reconcile early: %+v", res)
	}
	if !got["abandoned-static-audit"] || !got["ordinary-stale"] || res.Written != 2 {
		t.Fatalf("expected abandoned long action and ordinary stale action only: %+v", res)
	}
}

func TestRecordFeedbackActionUsesRuntimeDeadlineGrace(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Setenv("APPLEWORM_FEEDBACK_ACTION_RECONCILE_AFTER_SEC", "8100")
	rec, err := recordFeedbackForTest(t, FeedbackRecord{
		ID:          "runtime-deadline",
		Kind:        "action",
		Lead:        "lead",
		ActionType:  "verify",
		CheapFilter: "filter",
		Oracle:      "oracle",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Unix == 0 || rec.ReconcileAfterUnix < rec.Unix+8099 || rec.ReconcileAfterUnix > rec.Unix+8101 {
		t.Fatalf("runtime deadline not derived from env grace: %+v", rec)
	}
}

func TestRecordFeedbackRejectsDuplicateUnresolvedActionButAllowsResolvedRetryAndDistinctMethod(t *testing.T) {
	SetDataRoot(t.TempDir())
	base := FeedbackRecord{
		Kind:        "action",
		Lead:        "research-intel-security-asn1-trustd-certificate-parser",
		ActionType:  "brainstorm",
		Target:      "Security.framework / trustd ASN.1 certificate parser",
		CheapFilter: "confirm consumer exists",
		Oracle:      "appleworm-mem verify-gate wrapped consumer run",
	}
	first, err := recordFeedbackForTest(t, base)
	if err != nil {
		t.Fatalf("first action: %v", err)
	}

	if _, err := recordFeedbackForTest(t, base); err == nil || !strings.Contains(err.Error(), "matching unresolved action") {
		t.Fatalf("duplicate unresolved action error=%v, want matching unresolved action rejection", err)
	}

	distinct := base
	distinct.Target = "Security.framework:_X509ExtensionParseAppleExtension"
	if _, err := recordFeedbackForTest(t, distinct); err != nil {
		t.Fatalf("distinct target must remain admissible: %v", err)
	}

	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           first.ID,
		Lead:         base.Lead,
		Outcome:      "parsed",
		OracleResult: "bounded audit completed",
		Artifact:     "work/evidence.md",
		FailureClass: "none",
		NextAction:   "extend",
		MemoryWrite:  "recorded bounded audit",
	}); err != nil {
		t.Fatalf("observation: %v", err)
	}
	if _, err := recordFeedbackForTest(t, base); err != nil {
		t.Fatalf("resolved action must be retryable: %v", err)
	}
}

func TestRecordFeedbackRejectsDuplicateObservationButAllowsChangedOracleResult(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:          "action",
		Lead:          "blocker-unlock:producer-materialization",
		ActionType:    "meta-evolve",
		Target:        "yield blocker producer-materialization",
		CheapFilter:   "typed inventory",
		Oracle:        "producer admission",
		ResolutionKey: "blocker-unlock:producer-materialization:test",
	})
	if err != nil {
		t.Fatalf("action: %v", err)
	}
	observation := FeedbackRecord{
		Kind:           "observation",
		ID:             action.ID,
		Lead:           action.Lead,
		Outcome:        "hold",
		OracleResult:   "typed inventory has no admitted producer",
		Artifact:       "work/evidence.md",
		FailureClass:   "transient-infra",
		FailureSubtype: "producer-absent",
		NextAction:     "retry-later",
		MemoryWrite:    "record producer blocker",
	}
	if _, err := recordFeedbackForTest(t, observation); err != nil {
		t.Fatalf("first observation: %v", err)
	}

	duplicate := observation
	duplicate.MemoryWrite = "same result expressed by a second caller"
	if _, err := recordFeedbackForTest(t, duplicate); err == nil || !strings.Contains(err.Error(), "matching observation") {
		t.Fatalf("duplicate observation error=%v, want matching observation rejection", err)
	}

	changed := observation
	changed.OracleResult = "typed inventory now admits an exact producer"
	changed.FailureClass = "none"
	changed.FailureSubtype = ""
	changed.NextAction = "extend"
	changed.MemoryWrite = "record producer admission"
	if _, err := recordFeedbackForTest(t, changed); err != nil {
		t.Fatalf("changed oracle result must remain admissible: %v", err)
	}

	if got := len(FeedbackRecords(0)); got != 3 {
		t.Fatalf("feedback rows=%d, want action plus two distinct observations", got)
	}
}

func TestRecordFeedbackRejectsPlaceholderObservationFields(t *testing.T) {
	SetDataRoot(t.TempDir())
	action, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:        "action",
		Lead:        "ipsw-cross-version-diff:macos:ipswxd-placeholder-regression",
		ActionType:  "verify",
		CheapFilter: "unit fixture",
		Oracle:      "unit oracle",
	})
	if err != nil {
		t.Fatalf("action: %v", err)
	}

	for _, tc := range []struct {
		name string
		mut  func(*FeedbackRecord)
		want string
	}{
		{
			name: "oracle result",
			mut:  func(r *FeedbackRecord) { r.OracleResult = "t" },
			want: "oracle-result",
		},
		{
			name: "failure class",
			mut:  func(r *FeedbackRecord) { r.FailureClass = "t" },
			want: "failure-class",
		},
		{
			name: "next action",
			mut:  func(r *FeedbackRecord) { r.NextAction = "t" },
			want: "next-action",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := FeedbackRecord{
				Kind:         "observation",
				ID:           action.ID,
				Lead:         action.Lead,
				Outcome:      "parsed",
				OracleResult: "unit oracle produced a typed result",
				FailureClass: "none",
				NextAction:   "extend",
				MemoryWrite:  "recorded placeholder-field regression result",
			}
			tc.mut(&rec)
			if _, err := recordFeedbackForTest(t, rec); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("RecordFeedback error=%v, want %s placeholder rejection", err, tc.want)
			}
		})
	}

	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		Kind:         "observation",
		ID:           action.ID,
		Lead:         action.Lead,
		Outcome:      "parsed",
		OracleResult: "unit oracle produced a typed result",
		FailureClass: "none",
		NextAction:   "extend",
		MemoryWrite:  "recorded non-placeholder observation",
	}); err != nil {
		t.Fatalf("valid observation: %v", err)
	}
}

// TestReconcileStaleFeedbackActionsRespectsResolutionKey pins the structural fix
// for the finding-audit spot-check phantom-stale class: the same deterministic
// task issued under two action ids that share a resolution_key must not produce a
// phantom watchdog observation once one id has a REAL observation. The opposite
// edge (a sibling whose only key-match is a reconciler-synthesized observation,
// and a keyless truly-unpaired action) must still be reconciled.
func TestReconcileStaleFeedbackActionsRespectsResolutionKey(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now()
	records := []FeedbackRecord{
		// Sibling A: real observation for the shared resolution_key.
		{
			ID: "audit-a", Kind: "action", Lead: "finding-audit:ignored-submission-spotcheck",
			ActionType: "finding-audit", CheapFilter: "ignored-list", Oracle: "LLM spot-check", StopRule: "test fixture action is closed by the paired observation or assertion",
			ResolutionKey: "ignored-audit-clean:34:13", Unix: now.Add(-70 * time.Minute).Unix(),
		},
		{
			ID: "audit-a", Kind: "observation", Lead: "finding-audit:ignored-submission-spotcheck",
			ActionType: "finding-audit", Outcome: "parsed", OracleResult: "row checked, no change",
			FailureClass: "none", NextAction: "pivot", MemoryWrite: "audit clean",
			ResolutionKey: "ignored-audit-clean:34:13", Unix: now.Add(-69 * time.Minute).Unix(),
		},
		// Sibling B: same resolution_key, NO real observation of its own.
		{
			ID: "audit-b", Kind: "action", Lead: "finding-audit:ignored-submission-spotcheck",
			ActionType: "finding-audit", CheapFilter: "ignored-list", Oracle: "LLM spot-check", StopRule: "test fixture action is closed by the paired observation or assertion",
			ResolutionKey: "ignored-audit-clean:34:13", Unix: now.Add(-68 * time.Minute).Unix(),
		},
		// Control: keyless action with no observation must still be reconciled.
		{
			ID: "keyless-stale", Kind: "action", Lead: "verify-lead", ActionType: "verify",
			CheapFilter: "target", Oracle: "verify-gate", StopRule: "test fixture action is closed by the paired observation or assertion", Unix: now.Add(-72 * time.Minute).Unix(),
		},
		// Sibling C-a: same key, already reconciled (its own paired observation is
		// reconciler-synthesized, not a real one).
		{
			ID: "recon-sib", Kind: "action", Lead: "finding-audit:other-spotcheck",
			ActionType: "finding-audit", CheapFilter: "ignored-list", Oracle: "LLM spot-check", StopRule: "test fixture action is closed by the paired observation or assertion",
			ResolutionKey: "ignored-audit-clean:99:1", Unix: now.Add(-74 * time.Minute).Unix(),
		},
		{
			ID: "recon-sib", Kind: "observation", Lead: "finding-audit:other-spotcheck",
			ActionType: "finding-audit", Outcome: "invalid",
			Oracle: "feedback stale-action reconciler", OracleResult: "watchdog synth",
			FailureClass: "transient-infra", NextAction: "retry-later", MemoryWrite: "reconciled",
			ResolutionKey: "ignored-audit-clean:99:1", Unix: now.Add(-73 * time.Minute).Unix(),
		},
		// Sibling C-b: same key, no observation of its own. Because the key carries
		// only a reconciler observation (no REAL one), this must still be reconciled.
		{
			ID: "recon-only", Kind: "action", Lead: "finding-audit:other-spotcheck",
			ActionType: "finding-audit", CheapFilter: "ignored-list", Oracle: "LLM spot-check", StopRule: "test fixture action is closed by the paired observation or assertion",
			ResolutionKey: "ignored-audit-clean:99:1", Unix: now.Add(-72 * time.Minute).Unix(),
		},
	}
	for _, rec := range records {
		if _, err := recordFeedbackForTest(t, rec); err != nil {
			t.Fatal(err)
		}
	}

	res, err := ReconcileStaleFeedbackActions(FeedbackReconcileOptions{
		MinAge: 30 * time.Minute,
		Now:    now,
		Reason: "doctor feedback watchdog",
	})
	if err != nil {
		t.Fatalf("ReconcileStaleFeedbackActions: %v", err)
	}
	got := map[string]bool{}
	for _, c := range res.Candidates {
		got[c.ID] = true
	}
	if got["audit-b"] {
		t.Fatalf("audit-b shares a resolved resolution_key and must NOT be reconciled: %+v", res.Candidates)
	}
	if !got["keyless-stale"] {
		t.Fatalf("keyless truly-unpaired action must still be reconciled: %+v", res.Candidates)
	}
	if !got["recon-only"] {
		t.Fatalf("action whose key only has a reconciler observation must still be reconciled: %+v", res.Candidates)
	}
}

func TestReconcileStaleFeedbackActionsHandlesLegacyInvalidLoopBinding(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now()
	legacy := FeedbackRecord{
		ID:               "legacy-invalid-loop",
		Kind:             "action",
		Lead:             "loop-shape-smoke",
		ActionType:       "verify",
		CheapFilter:      "sample",
		Oracle:           "checker",
		ExpectedArtifact: "artifact",
		StopRule:         "checker must emit deterministic artifact or reject action",
		LoopKind:         "turn",
		LoopTrigger:      "event",
		Unix:             now.Add(-2 * time.Hour).Unix(),
	}
	f, err := os.OpenFile(feedbackFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(f).Encode(legacy); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	res, err := ReconcileStaleFeedbackActions(FeedbackReconcileOptions{
		MinAge: 30 * time.Minute,
		Now:    now,
		Reason: "doctor feedback watchdog",
	})
	if err != nil {
		t.Fatalf("ReconcileStaleFeedbackActions: %v", err)
	}
	if len(res.Candidates) != 1 || res.Candidates[0].ID != legacy.ID {
		t.Fatalf("reconciled candidates=%+v, want only %q", res.Candidates, legacy.ID)
	}
	rows := FeedbackRecords(0)
	if len(rows) != 2 {
		t.Fatalf("feedback rows=%d, want action plus reconciler observation", len(rows))
	}
	obs := rows[1]
	if obs.Kind != "observation" || obs.ID != legacy.ID {
		t.Fatalf("second row=%+v, want paired observation", obs)
	}
	if obs.LoopKind != "" || obs.LoopTrigger != "" {
		t.Fatalf("reconciler observation kept invalid legacy loop binding: kind=%q trigger=%q", obs.LoopKind, obs.LoopTrigger)
	}
}

func TestFeedbackTransientInfraSkew(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i := 0; i < 5; i++ {
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			Kind:        "action",
			Lead:        "infra",
			ActionType:  "verify",
			CheapFilter: "syntax",
			Oracle:      "verify-gate",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			Kind:         "observation",
			Lead:         "infra",
			Outcome:      "hold",
			OracleResult: "tool unavailable",
			Artifact:     "work/leads/infra/evidence/preflight.txt",
			FailureClass: "transient-infra",
			NextAction:   "retry-later",
			MemoryWrite:  "appleworm-mem observe -outcome infra_error",
		}); err != nil {
			t.Fatal(err)
		}
	}
	stats := FeedbackStatsFor(20)
	if stats.TransientInfra != 5 || stats.TransientInfraRate != 1 {
		t.Fatalf("unexpected transient infra stats: %+v", stats)
	}
	if out := FeedbackSummary(20); indexOf(out, "loop friction") < 0 {
		t.Fatalf("expected loop friction warning in summary, got: %q", out)
	}
}

func TestFeedbackTransientInfraSkewIgnoresMetaBookkeeping(t *testing.T) {
	SetDataRoot(t.TempDir())
	rows := []FeedbackRecord{
		{ID: "meta-infra", Kind: "observation", Lead: "feedback-transient-infra", Outcome: "hold", OracleResult: "fresh transient-infra still high", Artifact: "work/leads/feedback-transient-infra/evidence/measurement.txt", FailureClass: "transient-infra", NextAction: "retry-later", MemoryWrite: "meta measurement"},
		{ID: "overseer-infra", Kind: "observation", Lead: "overseer-self-improvement-20260712", ActionType: "meta-evolve", Outcome: "parsed", OracleResult: "overseer measured infra", FailureClass: "transient-infra", NextAction: "retry-later", MemoryWrite: "meta measurement"},
		{ID: "issue-infra", Kind: "observation", Lead: "appleworm-issue:pipeline-alert", Outcome: "parsed", OracleResult: "pipeline alert", FailureClass: "transient-infra", NextAction: "modify", MemoryWrite: "structured issue"},
		{ID: "reconciler-infra", Kind: "observation", Lead: "verify-vm:macos-26.5-25f71-sipon", ActionType: "verify", Oracle: "feedback stale-action reconciler", Outcome: "invalid", OracleResult: "doctor feedback watchdog", FailureClass: "transient-infra", NextAction: "retry-later", MemoryWrite: "feedback stale-action reconciled"},
		{ID: "real-infra", Kind: "observation", Lead: "verify-vm:macos-26.5-25f71-sipon", ActionType: "verify", Oracle: "appleworm-mem verify-vm -sip-on", Outcome: "error", OracleResult: "clone failed after retries", FailureClass: "transient-infra", NextAction: "retry-later", MemoryWrite: "verify-vm error"},
	}
	for _, row := range rows {
		actionType := row.ActionType
		if actionType == "" {
			actionType = "meta-evolve"
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:          row.ID,
			Kind:        "action",
			Lead:        row.Lead,
			ActionType:  actionType,
			CheapFilter: "test",
			Oracle:      "test",
			StopRule:    "test",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := recordFeedbackForTest(t, row); err != nil {
			t.Fatal(err)
		}
	}

	stats := FeedbackStatsFor(20)
	if stats.ByFailureClass["transient-infra"] != len(rows) {
		t.Fatalf("failure-class count should preserve ledger labels: %+v", stats)
	}
	if stats.TransientInfra != 1 || stats.TransientInfraRate != 0.20 {
		t.Fatalf("meta bookkeeping should not drive infra skew: %+v", stats)
	}
	if out := FeedbackSummary(20); indexOf(out, "loop friction") >= 0 {
		t.Fatalf("meta bookkeeping should not emit loop friction warning, got: %q", out)
	}
}

func TestFeedbackTransientInfraSkewIgnoresTypedPrerequisiteAbsences(t *testing.T) {
	rows := []FeedbackRecord{
		{Kind: "observation", Lead: "signed-probe", FailureClass: "transient-infra", FailureSubtype: "signing-profile"},
		{Kind: "observation", Lead: "wireless-probe", FailureClass: "transient-infra", FailureSubtype: "session-absent"},
		{Kind: "observation", Lead: "device-probe", FailureClass: "transient-infra", FailureSubtype: "device-absent"},
		{Kind: "observation", Lead: "gui-probe", FailureClass: "transient-infra", FailureSubtype: "gui-session"},
		{Kind: "observation", Lead: "policy-probe", FailureClass: "transient-infra", FailureSubtype: "host-policy"},
		{Kind: "observation", Lead: "prereq-probe", FailureClass: "transient-infra", FailureSubtype: "prerequisite-missing"},
		{Kind: "observation", Lead: "admission-probe", FailureClass: "transient-infra", FailureSubtype: "external-admission"},
		{Kind: "observation", Lead: "vm-probe", FailureClass: "transient-infra", FailureSubtype: "tart-vm"},
	}

	count := 0
	for _, row := range rows {
		if FeedbackObservationCountsForInfraSkew(row) {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("tooling infra skew count=%d, want only the Tart failure counted", count)
	}
}

func TestFeedbackIssueRecordResolutionKeyCollapsesLegacyDoctorRows(t *testing.T) {
	legacy := FeedbackRecord{
		Kind:   "observation",
		ID:     "issue-doctor-feedback_pairing_debt-74e945f7",
		Lead:   "appleworm-issue:doctor-feedback_pairing_debt",
		Oracle: "doctor",
		Target: "feedback pairing debt",
	}
	current := FeedbackRecord{
		Kind:          "observation",
		ID:            "issue-doctor-feedback_pairing_debt-75f5c8e2",
		Lead:          "appleworm-issue:doctor-feedback_pairing_debt",
		Oracle:        "doctor",
		Target:        "feedback pairing debt",
		ResolutionKey: "doctor:feedback pairing debt",
		Input:         "detail=6 unpaired action/observation row(s)\nfingerprint=feedback pairing debt\nresolution_key=doctor:feedback pairing debt",
	}
	legacyKey := feedbackIssueRecordResolutionKey(legacy)
	currentKey := feedbackIssueRecordResolutionKey(current)
	if legacyKey == "" {
		t.Fatalf("legacy doctor issue row must derive a resolution key, got empty")
	}
	if legacyKey != currentKey {
		t.Fatalf("legacy key=%q must collapse onto current key=%q", legacyKey, currentKey)
	}
	if got, want := feedbackIssueActiveKey(legacy), feedbackIssueActiveKey(current); got != want {
		t.Fatalf("legacy active key=%q must match current active key=%q so they dedup", got, want)
	}

	nonIssue := FeedbackRecord{
		Kind:   "observation",
		ID:     "some-hunt-observation",
		Lead:   "quicklook-imageio-jp2",
		Oracle: "verify-vm",
		Target: "feedback pairing debt",
	}
	if key := feedbackIssueRecordResolutionKey(nonIssue); key != "" {
		t.Fatalf("non-issue row must not synthesize a resolution key, got %q", key)
	}

	explicit := FeedbackRecord{
		Kind:          "observation",
		ID:            "issue-doctor-some-other",
		Lead:          "appleworm-issue:doctor-some-other",
		Oracle:        "doctor",
		Target:        "feedback pairing debt",
		ResolutionKey: "doctor:some-other-check",
	}
	if key := feedbackIssueRecordResolutionKey(explicit); key != "doctor:some-other-check" {
		t.Fatalf("explicit resolution key must win, got %q", key)
	}
}

// TestFeedbackUnbankedAssertedFindingIsCountedAndNamed pins the live 2026-07-31 loss: a cycle
// asserted a Gate-0 artifact (outcome=flagged) on the StoreKit/ASOctaneSupportXPCService lead, but
// its observe command carried neither -novel/-converted nor -evidence/-far, so recordFinding banked
// nothing and no escalation row existed for GATE 0c to work. The counters must fire AND name the
// lead -- a bare count cannot be rescued, because rescuing means re-running observe for that lead.
func TestFeedbackUnbankedAssertedFindingIsCountedAndNamed(t *testing.T) {
	SetDataRoot(t.TempDir())
	const lead = "fsl_ios_23f84_0585caa2f96e_firmware-static-lead-in-ios-23f84"
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID: "octane-act", Kind: "action", Lead: lead,
		ActionType: "verify", CheapFilter: "filter", Oracle: "distinct-victim oslog",
		ExpectedArtifact: "victim oslog",

		StopRule: "test fixture action is closed by the paired observation or assertion"}); err != nil {
		t.Fatal(err)
	}
	legacy := FeedbackRecord{
		Unix: time.Now().Unix(),
		ID:   "octane-act", Kind: "observation", Lead: lead,
		Outcome:      "flagged",
		OracleResult: "distinct victim ASOctaneSupportXPCService driven by uid=501 harness",
		FailureClass: "none", NextAction: "convert",
		MemoryWrite:     "appleworm-mem observe -surface storekit -outcome flagged -note 'reach proven'",
		MemoryWriteKind: MemoryWriteObserveIncomplete,
	}
	line, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(feedbackFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnregisteredFindingOutcome != 1 {
		t.Fatalf("asserted-but-unbanked finding must be counted: %+v", stats)
	}
	if len(stats.UnregisteredFindingLeads) != 1 || stats.UnregisteredFindingLeads[0] != lead {
		t.Fatalf("unbanked finding must name its lead, got %v", stats.UnregisteredFindingLeads)
	}
	// MissingMemoryWrite must stay 0: the field is populated, just impotent. Conflating the two is
	// what let this pass doctor -- the old gate only read MissingMemoryWrite.
	if stats.MissingMemoryWrite != 0 {
		t.Fatalf("a present-but-incomplete observe is not a MISSING memory_write: %+v", stats)
	}
}

// TestRecordFeedbackRejectsUnregisterableFindingOutcome prevents the warning above from being
// created by new writes. Finding-asserting outcomes must carry an observe command that can bank
// the artifact; blocker outcomes remain valid without novelty because they are telemetry only.
func TestRecordFeedbackRejectsUnregisterableFindingOutcome(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID: "finding-act", Kind: "action", Lead: "finding-lead",
		ActionType: "verify", CheapFilter: "filter", Oracle: "victim artifact",
		ExpectedArtifact: "artifact",

		StopRule: "test fixture action is closed by the paired observation or assertion"}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID: "finding-act", Kind: "observation", Lead: "finding-lead",
		Outcome: "leaked", OracleResult: "protected bytes", FailureClass: "none", NextAction: "convert",
		MemoryWrite: "appleworm-mem observe -lead finding-lead -outcome leaked -evidence work/leak.txt",
	}); err == nil || !strings.Contains(err.Error(), "finding-asserting -memory-write") {
		t.Fatalf("unregisterable finding observation must be rejected, got %v", err)
	}

	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID: "hold-act", Kind: "action", Lead: "hold-lead",
		ActionType: "verify", CheapFilter: "filter", Oracle: "blocker",
		ExpectedArtifact: "blocker note",

		StopRule: "test fixture action is closed by the paired observation or assertion"}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID: "hold-act", Kind: "observation", Lead: "hold-lead",
		Outcome: "hold", OracleResult: "producer absent", FailureClass: "transient-infra", NextAction: "retry-later",
		MemoryWrite: "appleworm-mem observe -lead hold-lead -outcome hold",
	}); err != nil {
		t.Fatalf("non-finding observation must remain valid: %v", err)
	}
}

// TestFeedbackCompleteObserveIsNotFlaggedAsUnbanked is the negative half: an observe carrying both
// a novelty flag and an artifact banks a finding and must not trip the doctor gate, or the alarm
// fires on every healthy cycle and gets ignored.
func TestFeedbackCompleteObserveIsNotFlaggedAsUnbanked(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID: "good-act", Kind: "action", Lead: "good-lead",
		ActionType: "verify", CheapFilter: "filter", Oracle: "ips",
		ExpectedArtifact: "ips",

		StopRule: "test fixture action is closed by the paired observation or assertion"}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID: "good-act", Kind: "observation", Lead: "good-lead",
		Outcome: "crashed", OracleResult: "root victim IPS", FailureClass: "none", NextAction: "convert",
		MemoryWrite: "appleworm-mem observe -lead good-lead -outcome crashed -novel -evidence work/x.ips",
	}); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnregisteredFindingOutcome != 0 || len(stats.UnregisteredFindingLeads) != 0 {
		t.Fatalf("complete observe must not be reported as unbanked: %+v", stats)
	}
}

// TestFeedbackNonAssertingOutcomeIsNotUnbanked guards the majority of the ledger: `outcome=hold`
// and the `outcome=success` bookkeeping lanes bank nothing BY DESIGN, and counting them would bury
// the real signal.
func TestFeedbackNonAssertingOutcomeIsNotUnbanked(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i, oc := range []string{"hold", "success", "blocked"} {
		id := fmt.Sprintf("noassert-%d", i)
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID: id, Kind: "action", Lead: "l" + id,
			ActionType: "verify", CheapFilter: "f", Oracle: "o", ExpectedArtifact: "a",

			StopRule: "test fixture action is closed by the paired observation or assertion"}); err != nil {
			t.Fatal(err)
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID: id, Kind: "observation", Lead: "l" + id,
			Outcome: oc, OracleResult: "no artifact", FailureClass: "transient-infra", NextAction: "retry-later",
			MemoryWrite: "appleworm-mem observe -lead l" + id + " -outcome " + oc,
		}); err != nil {
			t.Fatal(err)
		}
	}
	stats := FeedbackStatsFor(10)
	if stats.UnregisteredFindingOutcome != 0 {
		t.Fatalf("non-asserting outcomes must never count as unbanked findings: %+v", stats)
	}
}

func TestFeedbackStructuredNonFindingMemoryCommandsAreNotProseDebt(t *testing.T) {
	SetDataRoot(t.TempDir())
	for i, memoryWrite := range []string{
		"appleworm-mem learn -surface quicklook -claim producer-fixed -validated",
		"./bin/appleworm-mem intervene -tier loop -scope feedback -change fixed",
	} {
		id := fmt.Sprintf("structured-memory-%d", i)
		lead := "structured-memory-" + strconv.Itoa(i)
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:               id,
			Kind:             "action",
			Lead:             lead,
			ActionType:       "meta-evolve",
			CheapFilter:      "source row exists",
			Oracle:           "focused regression",
			ExpectedArtifact: "test output",
			StopRule:         "test fixture action is closed by the paired observation or assertion",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := recordFeedbackForTest(t, FeedbackRecord{
			ID:           id,
			Kind:         "observation",
			Lead:         lead,
			Outcome:      "runnable",
			OracleResult: "self-improvement command recorded",
			FailureClass: "none",
			NextAction:   "extend",
			MemoryWrite:  memoryWrite,
		}); err != nil {
			t.Fatal(err)
		}
	}
	stats := FeedbackStatsFor(10)
	if stats.UnregisteredMemoryWrite != 0 || stats.UnregisteredFindingOutcome != 0 {
		t.Fatalf("learn/intervene memory commands must not count as prose debt: %+v", stats)
	}
	if out := FeedbackSummary(10); strings.Contains(out, "memory-write hygiene") {
		t.Fatalf("summary should not report hygiene debt for structured learn/intervene writes: %q", out)
	}
}

func TestFeedbackStatsReclassifiesLegacyProseMemoryCommands(t *testing.T) {
	SetDataRoot(t.TempDir())
	row := FeedbackRecord{
		Unix:            time.Now().Unix(),
		ID:              "legacy-memory-command",
		Kind:            "observation",
		Lead:            "legacy-memory-command",
		Outcome:         "runnable",
		OracleResult:    "old binary recorded an exact intervention as prose",
		FailureClass:    "none",
		NextAction:      "extend",
		MemoryWrite:     "appleworm-mem intervene -tier loop -scope feedback -change fixed",
		MemoryWriteKind: MemoryWriteProse,
	}
	f, err := os.OpenFile(feedbackFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(row)
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	stats := FeedbackStatsFor(10)
	if stats.UnregisteredMemoryWrite != 0 || stats.UnregisteredFindingOutcome != 0 {
		t.Fatalf("legacy stored prose kind must be reclassified for exact memory commands: %+v", stats)
	}
}

// TestFeedbackBankedLeadIsNotReportedAsUnbanked pins the second 2026-07-31 lesson: a lead can be
// rescued through a path that is NOT the original incomplete observation (e.g. a manual observe,
// or an earlier/later cycle that did pass -evidence). Once a confirmed finding exists for the
// lead, the stale incomplete observation must not keep the doctor alarm ringing.
func TestFeedbackBankedLeadIsNotReportedAsUnbanked(t *testing.T) {
	SetDataRoot(t.TempDir())
	const lead = "rescued-lead"
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID: "rescue-act", Kind: "action", Lead: lead,
		ActionType: "verify", CheapFilter: "filter", Oracle: "distinct-victim oslog",
		ExpectedArtifact: "victim oslog",

		StopRule: "test fixture action is closed by the paired observation or assertion"}); err != nil {
		t.Fatal(err)
	}
	legacy := FeedbackRecord{
		Unix: time.Now().Unix(),
		ID:   "rescue-act", Kind: "observation", Lead: lead,
		Outcome:      "leaked",
		OracleResult: "distinct victim leaked heap pointer",
		FailureClass: "none", NextAction: "convert",
		MemoryWrite:     "appleworm-mem observe -surface s -outcome leaked -note 'incomplete, missing -evidence'",
		MemoryWriteKind: MemoryWriteObserveIncomplete,
	}
	line, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	feedback, err := os.OpenFile(feedbackFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := feedback.Write(append(line, '\n')); err != nil {
		_ = feedback.Close()
		t.Fatal(err)
	}
	if err := feedback.Close(); err != nil {
		t.Fatal(err)
	}
	// Now bank the same lead through a different mechanism (e.g. the operator ran the observe).
	f := struct {
		Unix     int64   `json:"unix"`
		Lead     string  `json:"lead"`
		Surface  string  `json:"surface"`
		Strategy string  `json:"strategy"`
		Kind     string  `json:"kind"`
		Reward   float64 `json:"reward"`
		Evidence string  `json:"evidence"`
		Sig      string  `json:"sig"`
		Note     string  `json:"note"`
	}{
		Unix: time.Now().Unix(), Lead: lead, Surface: "s", Strategy: "st",
		Kind: "leak", Reward: 3, Evidence: "work/x.txt",
		Sig: "leak|lead:" + lead, Note: "rescued via separate path",
	}
	b, _ := json.Marshal(f)
	findingsPath := filepath.Join(DataRoot(), "findings.jsonl")
	if err := os.MkdirAll(filepath.Dir(findingsPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(findingsPath, append(b, '\n'), 0644); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnregisteredFindingOutcome != 0 || len(stats.UnregisteredFindingLeads) != 0 {
		t.Fatalf("already-banked lead must not be reported as unbanked: %+v", stats)
	}
}

// TestFeedbackIssueObservationIsNotUnbanked guards against using finding outcomes to resolve
// infrastructure/meta feedback issues. Such observations bank nothing by design (the issue is not
// a hunt lead) and must not drown the unbanked-finding alarm. Observed 2026-07-31 after resolving
// pipeline-alert and doctor-unbanked issues with outcome=leaked.
func TestFeedbackIssueObservationIsNotUnbanked(t *testing.T) {
	SetDataRoot(t.TempDir())
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID: "issue-act", Kind: "action", Lead: "appleworm-issue:pipeline-pipeline_alert",
		ActionType: "meta-evolve", CheapFilter: "node runner/pipeline-metrics.mjs --json", Oracle: "pipeline-metrics",
		ExpectedArtifact: "ALERTS=0",

		StopRule: "test fixture action is closed by the paired observation or assertion"}); err != nil {
		t.Fatal(err)
	}
	if _, err := recordFeedbackForTest(t, FeedbackRecord{
		ID: "issue-act", Kind: "observation", Lead: "appleworm-issue:pipeline-pipeline_alert",
		Outcome: "leaked", OracleResult: "ALERTS=0", FailureClass: "none", NextAction: "modify",
		MemoryWrite: "node runner/pipeline-metrics.mjs --json > /tmp/pm.json",
	}); err != nil {
		t.Fatal(err)
	}
	stats := FeedbackStatsFor(10)
	if stats.UnregisteredFindingOutcome != 0 || len(stats.UnregisteredFindingLeads) != 0 {
		t.Fatalf("appleworm-issue observations must not count as unbanked findings: %+v", stats)
	}
}

// TestIsStaleActionReconcilerRecord pins the structured marker as the single
// source of truth for watchdog-synthesized rows, and proves a REAL observation
// that merely quotes the reconciler wording in its free-text fields is not
// mistaken for one.
func TestIsStaleActionReconcilerRecord(t *testing.T) {
	synthesized := FeedbackRecord{
		Kind:         "observation",
		Oracle:       StaleActionReconcilerOracle,
		Outcome:      "invalid",
		FailureClass: "loop-health",
		NextAction:   "modify",
		MemoryWrite:  "feedback stale-action reconciled; no vulnerability outcome changed",
	}
	if !IsStaleActionReconcilerRecord(synthesized) {
		t.Fatalf("reconciler-synthesized row not detected by structured marker")
	}
	if FeedbackObservationCountsForInfraSkew(synthesized) {
		t.Fatalf("reconciler-synthesized row counted toward transient-infra skew")
	}

	real := FeedbackRecord{
		Kind:         "observation",
		Oracle:       "appleworm-mem verify-vm SIP-on guest transcript",
		Outcome:      "hold",
		FailureClass: "transient-infra",
		NextAction:   "retry-later",
		OracleResult: "prior doctor feedback watchdog row for this lead was superseded; guest booted and printed sw_vers",
		MemoryWrite:  "./bin/appleworm-mem observe -lead x -outcome hold",
	}
	if IsStaleActionReconcilerRecord(real) {
		t.Fatalf("real observation quoting watchdog wording misdetected as reconciler-synthesized")
	}
	if !FeedbackObservationCountsForInfraSkew(real) {
		t.Fatalf("real transient-infra observation dropped from skew accounting")
	}
}

// writeRawFeedbackRows appends rows verbatim, bypassing RecordFeedback validation, so a test
// can reproduce the exact ledger shape the stale-action watchdog leaves behind.
func writeRawFeedbackRows(t *testing.T, rows []FeedbackRecord) {
	t.Helper()
	f, err := os.OpenFile(feedbackFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}()
	for _, row := range rows {
		b, marshalErr := json.Marshal(row)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if _, writeErr := f.Write(append(b, '\n')); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
}

func reconcilerAbandonedPair(now int64, i int, lead string) []FeedbackRecord {
	id := fmt.Sprintf("abandoned-%d", i)
	return []FeedbackRecord{
		{Unix: now - 2, ID: id, Kind: "action", Lead: lead, ActionType: "static-audit", CheapFilter: "cheap", Oracle: "bounded disasm", StopRule: "artifact or hard-wall"},
		{Unix: now - 1, ID: id, Kind: "observation", Lead: lead, Oracle: StaleActionReconcilerOracle,
			Outcome: "invalid", OracleResult: "doctor feedback watchdog: action crossed pairing-debt grace without matching observation",
			FailureClass: "transient-infra", NextAction: "retry-later",
			MemoryWrite: "feedback stale-action reconciled; no vulnerability outcome changed", MemoryWriteKind: MemoryWriteProse},
	}
}

func reconcilerCompletedPair(now int64, i int, lead string) []FeedbackRecord {
	id := fmt.Sprintf("completed-%d", i)
	return []FeedbackRecord{
		{Unix: now - 2, ID: id, Kind: "action", Lead: lead, ActionType: "static-audit", CheapFilter: "cheap", Oracle: "bounded disasm", StopRule: "artifact or hard-wall"},
		{Unix: now - 1, ID: id, Kind: "observation", Lead: lead, Oracle: "bounded disasm",
			Outcome: "parsed", OracleResult: "leaf decoded", FailureClass: "none", NextAction: "extend",
			MemoryWrite: "./bin/appleworm-mem observe -lead " + lead + " -outcome parsed", MemoryWriteKind: MemoryWriteObserve},
	}
}

// TestFeedbackStatsCountsWatchdogReconciledActions is the RED edge: a window in which the hunt
// cycles keep dying before writing their own observation must surface as ReconciledActions even
// though the watchdog zeroes UnpairedActions/AbandonedActions and the rows are excluded from the
// transient-infra skew rate. Before this counter existed that state was invisible to every gate.
func TestFeedbackStatsCountsWatchdogReconciledActions(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	var rows []FeedbackRecord
	for i := 0; i < 10; i++ {
		rows = append(rows, reconcilerAbandonedPair(now, i, fmt.Sprintf("lead-abandoned-%d", i))...)
	}
	for i := 0; i < 40; i++ {
		rows = append(rows, reconcilerCompletedPair(now, i, fmt.Sprintf("lead-done-%d", i))...)
	}
	writeRawFeedbackRows(t, rows)

	stats := FeedbackStatsFor(0)
	if stats.Actions != 50 {
		t.Fatalf("action count drifted: got %d want 50", stats.Actions)
	}
	if stats.ReconciledActions != 10 {
		t.Fatalf("watchdog-reconciled actions not counted: got %d want 10 (%+v)", stats.ReconciledActions, stats)
	}
	if stats.ReconciledActionRate < 0.199 || stats.ReconciledActionRate > 0.201 {
		t.Fatalf("reconciled rate wrong: got %.4f want 0.20", stats.ReconciledActionRate)
	}
	// The blind spot this counter exists to close: every pre-existing signal reads clean.
	if stats.UnpairedActions != 0 || stats.AbandonedActions != 0 || stats.TransientInfra != 0 {
		t.Fatalf("fixture no longer reproduces the blind spot (unpaired=%d abandoned=%d infra=%d)", stats.UnpairedActions, stats.AbandonedActions, stats.TransientInfra)
	}
	if len(stats.ReconciledActionLeads) == 0 || len(stats.ReconciledActionLeads) > reconciledActionLeadsMax {
		t.Fatalf("reconciled leads must be named and bounded: %v", stats.ReconciledActionLeads)
	}
	if stats.Actions < FeedbackReconciledActionMinActions || stats.ReconciledActionRate < FeedbackReconciledActionWatchThreshold {
		t.Fatalf("fixture must cross the doctor warn threshold: actions=%d rate=%.4f", stats.Actions, stats.ReconciledActionRate)
	}
	if summary := FeedbackSummary(0); !strings.Contains(summary, "ABANDONED CYCLES") || !strings.Contains(summary, "reconciled actions 10") {
		t.Fatalf("summary hides abandoned cycles: %s", summary)
	}
}

// TestFeedbackStatsReconciledActionsOppositeEdges is the GREEN edge: a healthy loop must not trip
// the gate, and an action that was watchdog-reconciled but LATER received a real observation for
// the same id is a recovered cycle, not an abandoned one.
func TestFeedbackStatsReconciledActionsOppositeEdges(t *testing.T) {
	SetDataRoot(t.TempDir())
	now := time.Now().Unix()
	var rows []FeedbackRecord
	for i := 0; i < 50; i++ {
		rows = append(rows, reconcilerCompletedPair(now, i, fmt.Sprintf("lead-done-%d", i))...)
	}
	// One cycle was reconciled by the watchdog and then genuinely observed for the same id.
	rows = append(rows, reconcilerAbandonedPair(now, 99, "lead-recovered")...)
	rows = append(rows, FeedbackRecord{
		Unix: now, ID: "abandoned-99", Kind: "observation", Lead: "lead-recovered", Oracle: "bounded disasm",
		Outcome: "parsed", OracleResult: "cycle resumed and produced the artifact", FailureClass: "none", NextAction: "extend",
		MemoryWrite: "./bin/appleworm-mem observe -lead lead-recovered -outcome parsed", MemoryWriteKind: MemoryWriteObserve,
	})
	writeRawFeedbackRows(t, rows)

	stats := FeedbackStatsFor(0)
	if stats.ReconciledActions != 0 {
		t.Fatalf("recovered cycle still counted as abandoned: got %d want 0 (%+v)", stats.ReconciledActions, stats)
	}
	if stats.ReconciledActionRate != 0 {
		t.Fatalf("healthy loop reported a nonzero abandonment rate: %.4f", stats.ReconciledActionRate)
	}
	if stats.Actions < FeedbackReconciledActionMinActions {
		t.Fatalf("opposite edge must have enough actions to be gated: %d", stats.Actions)
	}
	if summary := FeedbackSummary(0); strings.Contains(summary, "ABANDONED CYCLES") {
		t.Fatalf("healthy loop must not emit the abandoned-cycle line: %s", summary)
	}
}
