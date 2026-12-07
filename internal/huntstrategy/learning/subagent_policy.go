package learning

import (
	"fmt"
	"strings"
)

type SubagentRole string

const (
	SubagentRoleReadonly SubagentRole = "readonly"
	SubagentRoleChecker  SubagentRole = "checker"
	SubagentRoleMutator  SubagentRole = "mutator"
)

type SubagentToolCategory string

const (
	SubagentToolRead              SubagentToolCategory = "read"
	SubagentToolSearch            SubagentToolCategory = "search"
	SubagentToolDisasm            SubagentToolCategory = "disasm"
	SubagentToolBuildTest         SubagentToolCategory = "build-test"
	SubagentToolLedgerWrite       SubagentToolCategory = "ledger-write"
	SubagentToolSourceWrite       SubagentToolCategory = "source-write"
	SubagentToolRuntimeExec       SubagentToolCategory = "runtime-exec"
	SubagentToolVMDevice          SubagentToolCategory = "vm-device"
	SubagentToolPackageWrite      SubagentToolCategory = "package-write"
	SubagentToolDelegate          SubagentToolCategory = "delegate"
	SubagentToolFinalVerification SubagentToolCategory = "final-verification"
)

type SubagentPolicyLimits struct {
	MaxDepth      int `json:"max_depth"`
	MaxConcurrent int `json:"max_concurrent"`
}

type SubagentPolicyRequest struct {
	Role             SubagentRole         `json:"role"`
	Category         SubagentToolCategory `json:"category"`
	AgentID          string               `json:"agent_id,omitempty"`
	MakerID          string               `json:"maker_id,omitempty"`
	CheckerID        string               `json:"checker_id,omitempty"`
	Depth            int                  `json:"depth"`
	ActiveConcurrent int                  `json:"active_concurrent"`
	Limits           SubagentPolicyLimits `json:"limits"`
}

type SubagentPolicyDecision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

func DefaultSubagentPolicyLimits() SubagentPolicyLimits {
	return SubagentPolicyLimits{MaxDepth: 1, MaxConcurrent: 4}
}

func EvaluateSubagentPolicy(req SubagentPolicyRequest) SubagentPolicyDecision {
	req.Role = SubagentRole(strings.ToLower(strings.TrimSpace(string(req.Role))))
	req.Category = SubagentToolCategory(strings.ToLower(strings.TrimSpace(string(req.Category))))
	if req.Limits.MaxDepth <= 0 {
		req.Limits.MaxDepth = DefaultSubagentPolicyLimits().MaxDepth
	}
	if req.Limits.MaxConcurrent <= 0 {
		req.Limits.MaxConcurrent = DefaultSubagentPolicyLimits().MaxConcurrent
	}
	if req.Depth > req.Limits.MaxDepth {
		return deny(fmt.Sprintf("subagent depth %d exceeds max_depth %d", req.Depth, req.Limits.MaxDepth))
	}
	if req.ActiveConcurrent >= req.Limits.MaxConcurrent {
		return deny(fmt.Sprintf("active subagents %d meets max_concurrent %d", req.ActiveConcurrent, req.Limits.MaxConcurrent))
	}
	if req.Category == "" {
		return deny("tool category required")
	}
	if !knownSubagentToolCategory(req.Category) {
		return deny(fmt.Sprintf("unknown tool category %q", req.Category))
	}
	switch req.Role {
	case SubagentRoleReadonly:
		if !subagentCategoryIn(req.Category, SubagentToolRead, SubagentToolSearch, SubagentToolDisasm) {
			return deny(fmt.Sprintf("readonly subagent cannot use %s", req.Category))
		}
	case SubagentRoleChecker:
		if !subagentCategoryIn(req.Category, SubagentToolRead, SubagentToolSearch, SubagentToolDisasm, SubagentToolBuildTest, SubagentToolFinalVerification) {
			return deny(fmt.Sprintf("checker subagent cannot use %s", req.Category))
		}
		if req.Category == SubagentToolFinalVerification && sameNonEmpty(req.AgentID, req.MakerID) {
			return deny("checker cannot final-verify an artifact it made")
		}
	case SubagentRoleMutator:
		if subagentCategoryIn(req.Category, SubagentToolDelegate, SubagentToolFinalVerification) {
			return deny(fmt.Sprintf("mutator subagent cannot use %s", req.Category))
		}
		if sameNonEmpty(req.AgentID, req.CheckerID) {
			return deny("mutator cannot be its own checker")
		}
	default:
		return deny(fmt.Sprintf("unknown subagent role %q", req.Role))
	}
	return SubagentPolicyDecision{Allowed: true, Reason: "allowed"}
}

func deny(reason string) SubagentPolicyDecision {
	return SubagentPolicyDecision{Allowed: false, Reason: reason}
}

func knownSubagentToolCategory(cat SubagentToolCategory) bool {
	return subagentCategoryIn(cat,
		SubagentToolRead,
		SubagentToolSearch,
		SubagentToolDisasm,
		SubagentToolBuildTest,
		SubagentToolLedgerWrite,
		SubagentToolSourceWrite,
		SubagentToolRuntimeExec,
		SubagentToolVMDevice,
		SubagentToolPackageWrite,
		SubagentToolDelegate,
		SubagentToolFinalVerification,
	)
}

func subagentCategoryIn(cat SubagentToolCategory, allowed ...SubagentToolCategory) bool {
	for _, item := range allowed {
		if cat == item {
			return true
		}
	}
	return false
}

func sameNonEmpty(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	return a != "" && b != "" && a == b
}
