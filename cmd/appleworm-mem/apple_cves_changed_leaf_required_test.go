package main

import (
	"context"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

func TestAppleCVEMarkNeedsDiffAcceptsChangedLeafRequiredAndPreservesLastDiffed(t *testing.T) {
	lead := "apple-cve-cve-2026-43715-safari-26-5-2-webkit"
	store, evidence := markDiffedFixture(t, lead, true)
	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(context.Background(), store, lead,
		"diffed", evidence, appleCVEMarkStatusContextOverride{}, intelligence.AppleCVEBlockerNone); err != nil {
		t.Fatalf("fixture diffed mark rejected: %v", err)
	}
	before, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if before.LastDiffed == "" || before.LastDiffed == "0" {
		t.Fatalf("fixture last_diffed=%q, want completed-diff timestamp", before.LastDiffed)
	}

	override := appleCVEMarkStatusContextOverride{
		Substatus: intelligence.AppleCVESubstatusChangedLeafRequired,
	}
	if _, err := markAppleCVELeadWithCacheAdmissionContextAndBlocker(context.Background(), store, lead,
		"needs-diff", evidence, override, intelligence.AppleCVEBlockerNone); err != nil {
		t.Fatalf("changed-leaf-required mark rejected: %v", err)
	}
	if _, err := repairAppleCVENeedsDiffCache(context.Background(), store, lead); err != nil {
		t.Fatalf("cache repair rejected changed-leaf-required row: %v", err)
	}
	after, err := appleCVEFindLeadRow(context.Background(), store, lead)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "needs-diff" || after.StatusSubstatus != intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("stored status=%q substatus=%q, want needs-diff/%s", after.Status, after.StatusSubstatus, intelligence.AppleCVESubstatusChangedLeafRequired)
	}
	if after.LastDiffed != before.LastDiffed {
		t.Fatalf("last_diffed changed from %q to %q", before.LastDiffed, after.LastDiffed)
	}
}

func TestAppleCVEMarkNeedsDiffStillRejectsUnknownSubstatus(t *testing.T) {
	if _, _, err := appleCVEMarkContextOverrideForStatus("needs-diff", "evidence",
		appleCVEMarkStatusContextOverride{Substatus: "generic-predicate-found", Reason: "not canonical"}, nil); err == nil {
		t.Fatal("needs-diff accepted an unknown status_substatus")
	}
	if _, _, err := appleCVEMarkContextOverrideForStatus("needs-diff", "evidence",
		appleCVEMarkStatusContextOverride{Substatus: "queued-diff"}, nil); err == nil {
		t.Fatal("queued-diff accepted a missing status reason")
	}
}
