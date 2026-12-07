package main

import "testing"

// A blocked no-progress row must not serve the same lane command it already ran.
// Regression: the 26.4 NetAuth variant-triage row (CVE-2026-20701) sat at
// status=routed-no-progress / blocker_class=method-rotation while its served
// next_command remained the exact `sed -n '1,220p' <artifact>` triage the hunter
// had already completed and recorded as no-progress. unlock_condition demanded a
// new artifact/method/host/boundary delta before retry, so the served headline
// action contradicted the row's own contract and the row re-served forever.
func TestYieldNextBlockedRowServesUnblockCommandAsNext(t *testing.T) {
	item := yieldNextItem{
		Kind:               "variant-triage",
		LeadKey:            "apple-cve-cve-2026-20701-macos-26-4-netauth",
		Status:             "routed-no-progress",
		BlockerClass:       "method-rotation",
		NextCommand:        "sed -n '1,220p' work/variant-diff/leads/x.json",
		NextUnblockCommand: "./scripts/method-rotate.py --lead apple-cve-cve-2026-20701-macos-26-4-netauth --blocker-class method-rotation",
	}
	annotateYieldNextBlockerContract(&item)
	if item.NextCommand != item.NextUnblockCommand {
		t.Fatalf("blocked row still serves already-run lane command: next=%q unblock=%q", item.NextCommand, item.NextUnblockCommand)
	}
	if item.BlockedNextCommand != "sed -n '1,220p' work/variant-diff/leads/x.json" {
		t.Fatalf("lane command not preserved for context: %q", item.BlockedNextCommand)
	}
}

// Opposite edge 1: an unblocked row keeps its lane command untouched.
func TestYieldNextUnblockedRowKeepsLaneCommand(t *testing.T) {
	item := yieldNextItem{
		Kind:        "variant-triage",
		LeadKey:     "open-row",
		Status:      "open",
		NextCommand: "sed -n '1,220p' work/variant-diff/leads/y.json",
	}
	annotateYieldNextBlockerContract(&item)
	if item.NextCommand != "sed -n '1,220p' work/variant-diff/leads/y.json" {
		t.Fatalf("unblocked row lane command was rewritten: %q", item.NextCommand)
	}
	if item.BlockedNextCommand != "" {
		t.Fatalf("unblocked row must not record a blocked lane command: %q", item.BlockedNextCommand)
	}
}

// Opposite edge 2: a recent-service cooldown row is waiting on time, not on a
// method delta, so re-running the same lane command after the cooldown IS the
// correct next action. It must keep its lane command.
func TestYieldNextCooldownRowKeepsLaneCommand(t *testing.T) {
	item := yieldNextItem{
		Kind:               "variant-triage",
		LeadKey:            "cooldown-row",
		Status:             "cooldown",
		BlockerClass:       "recent-service-cooldown",
		NextCommand:        "sed -n '1,220p' work/variant-diff/leads/z.json",
		NextUnblockCommand: "wait",
	}
	annotateYieldNextBlockerContract(&item)
	if item.NextCommand != "sed -n '1,220p' work/variant-diff/leads/z.json" {
		t.Fatalf("cooldown row lane command was rewritten: %q", item.NextCommand)
	}
}

// Opposite edge 3: a blocked row with no unblock command must not be blanked.
func TestYieldNextBlockedRowWithoutUnblockKeepsLaneCommand(t *testing.T) {
	item := yieldNextItem{
		Kind:        "high-reward-lead",
		LeadKey:     "no-unblock",
		Status:      "routed-no-progress",
		NextCommand: "./bin/appleworm-mem workspace -lead no-unblock",
	}
	annotateYieldNextBlockerContract(&item)
	if item.NextCommand == "" {
		t.Fatalf("blocked row without unblock command had next_command blanked")
	}
}
