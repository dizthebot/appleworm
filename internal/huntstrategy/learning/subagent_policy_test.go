package learning

import (
	"strings"
	"testing"
)

func TestReadonlySubagentCannotMutateState(t *testing.T) {
	for _, cat := range []SubagentToolCategory{
		SubagentToolSourceWrite,
		SubagentToolLedgerWrite,
		SubagentToolRuntimeExec,
		SubagentToolVMDevice,
		SubagentToolPackageWrite,
	} {
		got := EvaluateSubagentPolicy(SubagentPolicyRequest{
			Role:     SubagentRoleReadonly,
			Category: cat,
		})
		if got.Allowed {
			t.Fatalf("readonly category %s allowed, want denied", cat)
		}
	}
}

func TestReadonlySubagentCanReadAndDisassemble(t *testing.T) {
	for _, cat := range []SubagentToolCategory{SubagentToolRead, SubagentToolSearch, SubagentToolDisasm} {
		got := EvaluateSubagentPolicy(SubagentPolicyRequest{Role: SubagentRoleReadonly, Category: cat})
		if !got.Allowed {
			t.Fatalf("readonly category %s denied: %s", cat, got.Reason)
		}
	}
}

func TestCheckerCannotRunMakerMutation(t *testing.T) {
	got := EvaluateSubagentPolicy(SubagentPolicyRequest{
		Role:     SubagentRoleChecker,
		Category: SubagentToolRuntimeExec,
	})
	if got.Allowed {
		t.Fatalf("checker runtime mutation allowed, want denied")
	}
	if !strings.Contains(got.Reason, "checker") {
		t.Fatalf("reason=%q", got.Reason)
	}
}

func TestMutatorCannotSelfVerify(t *testing.T) {
	got := EvaluateSubagentPolicy(SubagentPolicyRequest{
		Role:      SubagentRoleMutator,
		Category:  SubagentToolSourceWrite,
		AgentID:   "agent-a",
		CheckerID: "agent-a",
	})
	if got.Allowed {
		t.Fatal("mutator with same checker id allowed, want denied")
	}

	final := EvaluateSubagentPolicy(SubagentPolicyRequest{
		Role:     SubagentRoleMutator,
		Category: SubagentToolFinalVerification,
	})
	if final.Allowed {
		t.Fatal("mutator final verification allowed, want denied")
	}
}

func TestSubagentPolicyBoundsDepthAndConcurrency(t *testing.T) {
	depth := EvaluateSubagentPolicy(SubagentPolicyRequest{
		Role:     SubagentRoleReadonly,
		Category: SubagentToolRead,
		Depth:    2,
		Limits:   SubagentPolicyLimits{MaxDepth: 1, MaxConcurrent: 4},
	})
	if depth.Allowed || !strings.Contains(depth.Reason, "depth") {
		t.Fatalf("depth decision=%+v", depth)
	}

	concurrency := EvaluateSubagentPolicy(SubagentPolicyRequest{
		Role:             SubagentRoleReadonly,
		Category:         SubagentToolRead,
		ActiveConcurrent: 4,
		Limits:           SubagentPolicyLimits{MaxDepth: 1, MaxConcurrent: 4},
	})
	if concurrency.Allowed || !strings.Contains(concurrency.Reason, "max_concurrent") {
		t.Fatalf("concurrency decision=%+v", concurrency)
	}
}
