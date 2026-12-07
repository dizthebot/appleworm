package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writePortalSnapshot(t *testing.T, dir string, entries []StandingProtectionEntry) string {
	t.Helper()
	p := filepath.Join(dir, "submitted_surfaces_portal_2099_01_01.json")
	led := StandingProtectionLedger{Version: 1, Kind: "submitted-surfaces-portal", Entries: entries}
	raw, err := json.Marshal(led)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func withPortalRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "data", "learning"), 0o755); err != nil {
		t.Fatal(err)
	}
	learningRoot := filepath.Join(root, "data", "learning")
	SetDataRoot(learningRoot)
	t.Cleanup(func() { SetDataRoot("data/learning") })
	return learningRoot
}

func TestIngestPortalVerdicts_RecordsDispositionsAndIsIdempotent(t *testing.T) {
	learningRoot := withPortalRoot(t)
	dir := filepath.Dir(learningRoot)
	p := writePortalSnapshot(t, dir, []StandingProtectionEntry{
		{Token: "coeff-compose-underflow", Reason: "2026-09-30 portal snapshot: In progress, libcorecrypto underflow.", Ticket: "OE9000000000002"},
		{Token: "caf-chan-overflow", Reason: "2026-09-30 portal snapshot: Reproduced, CAF AudioFileStream overflow.", Ticket: "OE9000000000003"},
		{Token: "iogpu-oob-write", Reason: "OE9000000000004 Closed: IOGPUDevice kernel OOB write.", Ticket: "OE9000000000004"},
		{Token: "smbfs-dup", Reason: "2026-09-30 portal snapshot: Duplicate, smbfs symlink-cache desync.", Ticket: "OE9000000000005"},
		// no disposition verb -> skipped, never silently dropped
		{Token: "alias-without-verb", Reason: "alias for another ticket", Ticket: "OE9000000000006"},
		// no ticket -> skipped
		{Token: "no-ticket-entry", Reason: "Reviewing: Safari Reader MathML XSS."},
	})

	res, err := IngestPortalVerdicts(p, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, v := range LoadVerdicts() {
		got[v.Ticket] = v.Status
	}
	if got["OE9000000000002"] != "pending" {
		t.Fatalf("in-progress must map to pending via canonicalVerdictStatus, got %q", got["OE9000000000002"])
	}
	if got["OE9000000000003"] != "accepted" {
		t.Fatalf("reproduced must map to accepted, got %q", got["OE9000000000003"])
	}
	if got["OE9000000000004"] != "rejected" {
		t.Fatalf("closed must map to rejected, got %q", got["OE9000000000004"])
	}
	if got["OE9000000000005"] != "duplicate" {
		t.Fatalf("duplicate must map to duplicate, got %q", got["OE9000000000005"])
	}
	if _, ok := got["OE9000000000006"]; ok {
		t.Fatalf("verb-less entry must be skipped, not recorded")
	}
	if res.Recorded != 4 {
		t.Fatalf("recorded=%d want 4", res.Recorded)
	}
	if res.Skipped != 2 {
		t.Fatalf("skipped=%d want 2 (no-disposition + no-ticket)", res.Skipped)
	}
	// every skipped row must name its reason for the operator
	for _, r := range res.Rows {
		if r.Action == VerdictSyncActionSkipped && r.Reason == "" {
			t.Fatalf("skipped row %q must carry a reason", r.Package)
		}
	}

	// idempotent re-run: nothing new, no duplicate ledger rows
	before := len(LoadVerdicts())
	res2, err := IngestPortalVerdicts(p, false)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Recorded != 0 {
		t.Fatalf("re-run must record nothing, recorded=%d", res2.Recorded)
	}
	if after := len(LoadVerdicts()); after != before {
		t.Fatalf("re-run must not append rows: before=%d after=%d", before, after)
	}
}

func TestIngestPortalVerdicts_AdvanceOnlyNeverRewritesDecided(t *testing.T) {
	learningRoot := withPortalRoot(t)
	dir := filepath.Dir(learningRoot)
	// operator hand-records a REJECT for a ticket the snapshot still calls "In progress"
	RecordVerdict(AppleVerdict{Ticket: "OE9000000000007", Surface: "hand-recorded surface", Status: "rejected"})
	p := writePortalSnapshot(t, dir, []StandingProtectionEntry{
		{Token: "stale-in-progress", Reason: "2026-09-30 portal snapshot: In progress, still open.", Ticket: "OE9000000000007"},
	})
	res, err := IngestPortalVerdicts(p, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Recorded != 0 {
		t.Fatalf("a decided row must not be rewritten by a stale snapshot: recorded=%d", res.Recorded)
	}
	for _, v := range LoadVerdicts() {
		if v.Ticket == "OE9000000000007" && v.Status != "rejected" {
			t.Fatalf("hand reject must survive, got %q", v.Status)
		}
	}
}

func TestIngestPortalVerdicts_DryRunWritesNothing(t *testing.T) {
	learningRoot := withPortalRoot(t)
	dir := filepath.Dir(learningRoot)
	p := writePortalSnapshot(t, dir, []StandingProtectionEntry{
		{Token: "accepted-one", Reason: "2026-09-30 portal snapshot: Reproduced.", Ticket: "OE9000000000008"},
	})
	res, err := IngestPortalVerdicts(p, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.WouldRecord != 1 || res.Recorded != 0 {
		t.Fatalf("dry-run: would=%d recorded=%d", res.WouldRecord, res.Recorded)
	}
	if len(LoadVerdicts()) != 0 {
		t.Fatalf("dry-run must write nothing")
	}
}
