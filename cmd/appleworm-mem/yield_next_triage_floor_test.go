package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/hazcod/appleworm/internal/huntstrategy/learning"
	"github.com/hazcod/appleworm/internal/intelligence"
)

// variant-triage floor. Measured on the runtime host: 166+ diffed rows carry diff evidence and a lead
// key (triage-ready) yet the autonomous queue served ~2 variant-triage while cve-miss-review and
// new-surface-scout were served in volume. APPLEWORM_VARIANT_TRIAGE_FLOOR is a small floor, not a pin.

const triageFloorEnv = "APPLEWORM_VARIANT_TRIAGE_FLOOR"

func triageFloorItem(i int) yieldNextItem {
	return yieldNextItem{
		Kind: "variant-triage", Priority: 195 - i%4, RewardCeilingUSD: 100000, NextCommand: "x",
		LeadKey: fmt.Sprintf("apple-cve-cve-2026-9%04d-macos-26-6-smb", i),
	}
}

func triageFloorFiller(kind string, n int) []yieldNextItem {
	items := make([]yieldNextItem, 0, n)
	for i := 0; i < n; i++ {
		items = append(items, yieldNextItem{
			Kind: kind, Priority: 200 - i, RewardCeilingUSD: 250000, NextCommand: "x",
			LeadKey: fmt.Sprintf("%s-lead-%02d", kind, i),
		})
	}
	return items
}

func countTriageRows(items []yieldNextItem) int {
	return countYieldItems(items, func(it yieldNextItem) bool { return it.Kind == "variant-triage" })
}

func leadKeysOf(items []yieldNextItem) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.LeadKey)
	}
	return out
}

func TestDiversifyServesTheVariantTriageFloorForALargeBacklog(t *testing.T) {
	t.Setenv(triageFloorEnv, "")
	// 24 higher-ranked rows from other lanes, then a 10-row triage backlog ranked behind them. The
	// one promotion the planner already had pulls a single triage row to slot 2; the other nine sat
	// beyond the 20-row window.
	items := triageFloorFiller("high-reward-lead", 24)
	for i := 0; i < 10; i++ {
		items = append(items, triageFloorItem(i))
	}
	got := diversifyYieldNextItems(items, 20)
	window := got[:20]
	if n := countTriageRows(window); n < 3 {
		t.Fatalf("a large triage-ready backlog must hold the floor of 3 in the 20-row window, got %d: %v", n, yieldNextKindsForTest(window))
	}
	// A floor, not a pin: the other lane still owns the rest of the window.
	if n := countYieldItems(window, func(it yieldNextItem) bool { return it.Kind == "high-reward-lead" }); n < 14 {
		t.Fatalf("the floor must not pin the window: only %d high-reward-lead rows left: %v", n, yieldNextKindsForTest(window))
	}
}

func TestDiversifyVariantTriageFloorStarvesNothing(t *testing.T) {
	t.Run("no triage rows leaves the queue untouched", func(t *testing.T) {
		items := append(triageFloorFiller("high-reward-lead", 22), triageFloorFiller("chain-upgrade", 6)...)
		t.Setenv(triageFloorEnv, "0")
		off := diversifyYieldNextItems(items, 20)
		t.Setenv(triageFloorEnv, "3")
		on := diversifyYieldNextItems(items, 20)
		if !reflect.DeepEqual(leadKeysOf(off), leadKeysOf(on)) {
			t.Fatalf("with zero triage rows the floor must change nothing:\noff=%v\non =%v", yieldNextKindsForTest(off), yieldNextKindsForTest(on))
		}
	})
	t.Run("fewer triage rows than the floor pulls what exists", func(t *testing.T) {
		t.Setenv(triageFloorEnv, "3")
		items := append(triageFloorFiller("high-reward-lead", 24), triageFloorItem(0))
		got := diversifyYieldNextItems(items, 20)
		if n := countTriageRows(got[:20]); n != 1 {
			t.Fatalf("the single queued triage row must be served, got %d: %v", n, yieldNextKindsForTest(got[:20]))
		}
		if len(got) != len(items) {
			t.Fatalf("the floor swaps rows, it must not add or drop any: %d -> %d", len(items), len(got))
		}
	})
	t.Run("blocked triage rows never count toward the floor", func(t *testing.T) {
		t.Setenv(triageFloorEnv, "3")
		items := triageFloorFiller("high-reward-lead", 24)
		for i := 0; i < 6; i++ {
			it := triageFloorItem(i)
			it.Status = "routed-no-progress"
			items = append(items, it)
		}
		got := diversifyYieldNextItems(items, 20)
		if n := countTriageRows(got[:20]); n > 1 {
			t.Fatalf("method-rotation-parked triage rows are not runnable and must not be pulled in: %v", yieldNextKindsForTest(got[:20]))
		}
	})
	t.Run("a window that already holds the floor is not touched", func(t *testing.T) {
		t.Setenv(triageFloorEnv, "3")
		items := []yieldNextItem{triageFloorItem(0), triageFloorItem(1), triageFloorItem(2)}
		items = append(items, triageFloorFiller("high-reward-lead", 22)...)
		items = append(items, triageFloorItem(3))
		before := leadKeysOf(items[:20])
		after := reassertYieldNextVariantTriageFloor(items, 20)
		if !reflect.DeepEqual(before, leadKeysOf(after[:20])) {
			t.Fatalf("floor already met: window must be identical\nbefore=%v\nafter =%v", before, leadKeysOf(after[:20]))
		}
	})
}

func TestVariantTriageFloorKeepsReservedLanesAndTheFrontHalf(t *testing.T) {
	// Every lane that owns a reserved slot has a backlog, and so does triage. The floor may only
	// displace unreserved back-half rows.
	build := func() []yieldNextItem {
		items := triageFloorFiller("high-reward-lead", 14)
		items = append(items, triageFloorFiller("cve-miss-review", 10)...)
		for i := 0; i < 5; i++ {
			items = append(items, yieldNextItem{
				Kind: "variant-needs-diff", Priority: 150 - i, RewardCeilingUSD: 500000, NextCommand: "x",
				LeadKey: fmt.Sprintf("apple-cve-cve-2026-8%04d-macos-27-kernel", i), StatusSubstatus: "missing-version-cache",
			})
		}
		for i := 0; i < 12; i++ {
			items = append(items, triageFloorItem(i))
		}
		return items
	}
	t.Setenv(triageFloorEnv, "0")
	off := diversifyYieldNextItems(build(), 20)
	t.Setenv(triageFloorEnv, "3")
	on := diversifyYieldNextItems(build(), 20)

	count := func(items []yieldNextItem, kind string) int {
		return countYieldItems(items[:20], func(it yieldNextItem) bool { return it.Kind == kind })
	}
	if n := count(on, "variant-triage"); n < 3 {
		t.Fatalf("the floor must be met alongside the reservations, got %d triage rows: %v", n, yieldNextKindsForTest(on[:20]))
	}
	for _, kind := range []string{"cve-miss-review", "variant-needs-diff"} {
		if count(on, kind) < count(off, kind) {
			t.Fatalf("%s lost a reserved slot to the triage floor: off=%d on=%d\nwindow=%v", kind, count(off, kind), count(on, kind), yieldNextKindsForTest(on[:20]))
		}
	}
	if !reflect.DeepEqual(leadKeysOf(off[:10]), leadKeysOf(on[:10])) {
		t.Fatalf("the front half keeps its ranking:\noff=%v\non =%v", yieldNextKindsForTest(off[:10]), yieldNextKindsForTest(on[:10]))
	}
}

// The floor moves triage forward; it must not rob the stages that feed or follow it. A back half made
// only of variant lifecycle rows (and a front-locked row) offers no displaceable victim, so nothing moves.
func TestVariantTriageFloorNeverDisplacesAnotherVariantLifecycleStage(t *testing.T) {
	t.Setenv(triageFloorEnv, "3")
	var items []yieldNextItem
	items = append(items, triageFloorFiller("high-reward-lead", 10)...)
	for i, kind := range []string{"variant-diff", "variant-mutation", "variant-map", "variant-diff", "cve-miss-review", "variant-needs-diff", "known-wall", "variant-miss-review", "variant-diff", "variant-map"} {
		items = append(items, yieldNextItem{Kind: kind, Priority: 180 - i, RewardCeilingUSD: 500000, NextCommand: "x", LeadKey: fmt.Sprintf("%s-%d", kind, i)})
	}
	for i := 0; i < 4; i++ {
		items = append(items, triageFloorItem(i))
	}
	before := leadKeysOf(items)
	after := reassertYieldNextVariantTriageFloor(items, 20)
	if !reflect.DeepEqual(before, leadKeysOf(after)) {
		t.Fatalf("no displaceable back-half row: the queue must be returned unchanged\nbefore=%v\nafter =%v", before, leadKeysOf(after))
	}
	// One displaceable row appears in the back half: exactly that row is swapped out, nothing else moves.
	items[17] = yieldNextItem{Kind: "webkit-pattern-seed", Priority: 40, NextCommand: "x", LeadKey: "seed-17"}
	got := reassertYieldNextVariantTriageFloor(items, 20)
	if got[17].Kind != "variant-triage" {
		t.Fatalf("the seed in the back half is the only legal victim: %v", yieldNextKindsForTest(got[:20]))
	}
	for i := range got {
		if i != 17 && got[i].LeadKey != items[i].LeadKey && !(i >= 20 && got[i].LeadKey == "seed-17") {
			t.Fatalf("only the victim and the swapped-in triage row may move; row %d changed: %s -> %s", i, items[i].LeadKey, got[i].LeadKey)
		}
	}
}

func TestVariantTriageFloorConfiguration(t *testing.T) {
	cases := []struct {
		env                         string
		floor, total, pool, slots20 int
		slots8, slots3              int
	}{
		{env: "", floor: 3, total: 8, pool: 32, slots20: 3, slots8: 2, slots3: 0},
		{env: "0", floor: 0, total: 8, pool: 8, slots20: 0, slots8: 0, slots3: 0},
		{env: "5", floor: 5, total: 8, pool: 32, slots20: 5, slots8: 2, slots3: 0},
		{env: "12", floor: 12, total: 12, pool: 48, slots20: 5, slots8: 2, slots3: 0},
		{env: "-1", floor: 3, total: 8, pool: 32, slots20: 3, slots8: 2, slots3: 0},
		{env: "many", floor: 3, total: 8, pool: 32, slots20: 3, slots8: 2, slots3: 0},
	}
	for _, tc := range cases {
		t.Setenv(triageFloorEnv, tc.env)
		if got := yieldNextVariantTriageFloor(); got != tc.floor {
			t.Fatalf("%q: floor = %d, want %d", tc.env, got, tc.floor)
		}
		if got := yieldNextVariantTriageTotalCap(); got != tc.total {
			t.Fatalf("%q: total cap = %d, want %d", tc.env, got, tc.total)
		}
		if got := yieldNextVariantTriagePoolCap(); got != tc.pool {
			t.Fatalf("%q: pool cap = %d, want %d", tc.env, got, tc.pool)
		}
		// Never more than a quarter of the served window, so other lanes keep three quarters.
		if got := yieldNextVariantTriageFloorSlots(20); got != tc.slots20 {
			t.Fatalf("%q: slots(20) = %d, want %d", tc.env, got, tc.slots20)
		}
		if got := yieldNextVariantTriageFloorSlots(8); got != tc.slots8 {
			t.Fatalf("%q: slots(8) = %d, want %d", tc.env, got, tc.slots8)
		}
		if got := yieldNextVariantTriageFloorSlots(3); got != tc.slots3 {
			t.Fatalf("%q: slots(3) = %d, want %d", tc.env, got, tc.slots3)
		}
	}
	// The row-priority line is derived from the queue scoring, not restated.
	t.Setenv(triageFloorEnv, "")
	if got, want := yieldNextVariantTriageFloorMinPriority(), 170+90/5; got != want {
		t.Fatalf("floor min priority = %d, want %d", got, want)
	}
}

// triageBacklogFixture seeds `count` diffed rows whose evidence is on disk, so each is triage-ready,
// and returns the lead keys. Rows at version `headVersion` sort first (newest-version-first matrix
// order); the rest are at version 26.6.
func triageBacklogFixture(t *testing.T, dir string, head, tail int, headVersion string) (headLeads, tailLeads []string) {
	t.Helper()
	writeTestFile(t, filepath.Join(dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-07","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(dir, "chain.json"), `{"version":1,"nodes":[]}`)
	writeTestFile(t, filepath.Join(dir, "intel.json"), researchIntelFixture(""))
	writeTestFile(t, filepath.Join(dir, "rewards.json"), bountyRewardsFixture(""))
	seed := func(i int, version string) string {
		slug := version
		if version == "26.6" {
			slug = "26-6"
		}
		lead := fmt.Sprintf("apple-cve-cve-2026-9%04d-macos-%s-smb%02d", i, slug, i)
		evidence := filepath.Join("work", "leads", lead, "evidence", "REACH.md")
		writeTestFile(t, filepath.Join(dir, evidence), "TARGET_TRIGGER_SENT=0\nfailure_class=reachability-wall\n")
		seedAppleCVERow(t, dir, intelligence.AppleCVEMatrixRow{
			CVEID:           fmt.Sprintf("CVE-2026-9%04d", i),
			AdvisoryURL:     "https://support.apple.com/en-us/149035",
			Product:         "macOS",
			Version:         version,
			Component:       fmt.Sprintf("SMB%02d", i),
			Impact:          "Mounting a maliciously crafted SMB network share may lead to system termination",
			Category:        "memory_corruption",
			VulnClass:       "memory safety",
			Status:          "diffed",
			StatusSubstatus: "needs-triage",
			Priority:        95,
			DiffEvidence:    evidence,
			TargetImages:    []string{"/sbin/mount_smbfs", "com.apple.filesystems.smbfs"},
			LeadKey:         lead,
		})
		return lead
	}
	for i := 0; i < head; i++ {
		headLeads = append(headLeads, seed(i, headVersion))
	}
	for i := 0; i < tail; i++ {
		tailLeads = append(tailLeads, seed(100+i, "26.6"))
	}
	return headLeads, tailLeads
}

func parkedLedgerJSON(t *testing.T, leads []string) string {
	t.Helper()
	rows := map[string]learning.Escalation{}
	for _, lead := range leads {
		rows[lead] = parkedEscalation(lead, "gui-session", 30)
	}
	body, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// The producer cut the ready list to a fixed 8 BEFORE the autonomous filters ran. The head of that list is
// the newest-version rows, which are exactly the ones the loop has hammered into a park, so the filters
// removed all of them and ~150 other triage-ready rows were never emitted.
func TestYieldNextAutonomousTriageSurvivesAParkedHeadOfLine(t *testing.T) {
	t.Setenv(triageFloorEnv, "")
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Chdir(dir)
	headLeads, tailLeads := triageBacklogFixture(t, dir, 12, 24, "27")
	writeTestFile(t, filepath.Join(dir, "learning", "escalations.json"), parkedLedgerJSON(t, headLeads))

	items := yieldNextItems(yieldNextOptions{Limit: 20, MinReward: 100000, StaleDays: 3, PackageRoot: "", Autonomous: true})
	window := items
	if len(window) > 20 {
		window = window[:20]
	}
	parkedHead := map[string]bool{}
	for _, lead := range headLeads {
		parkedHead[lead] = true
	}
	for _, it := range items {
		if it.Kind == "variant-triage" && parkedHead[it.LeadKey] {
			t.Fatalf("parked lead %s was served", it.LeadKey)
		}
	}
	if n := countTriageRows(window); n < 3 {
		t.Fatalf("with 24 runnable triage-ready rows behind 12 parked ones the queue must serve the floor of 3, got %d: %v", n, yieldNextKindsForTest(window))
	}
	if n := countTriageRows(items); n > yieldNextVariantTriageTotalCap() {
		t.Fatalf("the finished queue carries at most %d triage rows, got %d", yieldNextVariantTriageTotalCap(), n)
	}
	served := map[string]bool{}
	for _, it := range items {
		served[it.LeadKey] = true
	}
	any := false
	for _, lead := range tailLeads {
		any = any || served[lead]
	}
	if !any {
		t.Fatalf("no 26.6 triage row reached the queue: %v", yieldNextKindsForTest(items))
	}
}

func TestYieldNextTriageFloorOffRestoresTheLegacyFixedCut(t *testing.T) {
	t.Setenv(triageFloorEnv, "0")
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Chdir(dir)
	headLeads, _ := triageBacklogFixture(t, dir, 12, 24, "27")
	writeTestFile(t, filepath.Join(dir, "learning", "escalations.json"), parkedLedgerJSON(t, headLeads))
	items := yieldNextItems(yieldNextOptions{Limit: 20, MinReward: 100000, StaleDays: 3, PackageRoot: "", Autonomous: true})
	if n := countTriageRows(items); n != 0 {
		t.Fatalf("APPLEWORM_VARIANT_TRIAGE_FLOOR=0 keeps the legacy fixed cut of 8 (all parked here), got %d triage rows", n)
	}
}

func TestYieldNextFromAppleCVEsEmitsAPoolWiderThanTheCeiling(t *testing.T) {
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Chdir(dir)
	triageBacklogFixture(t, dir, 0, 40, "27")
	opts := yieldNextOptions{Limit: 20, MinReward: 100000, StaleDays: 3, PackageRoot: ""}

	t.Setenv(triageFloorEnv, "")
	pool := countTriageRows(yieldNextFromAppleCVEs(opts))
	if pool <= yieldNextVariantTriageBaseCap || pool > yieldNextVariantTriagePoolCap() {
		t.Fatalf("producer pool = %d, want between the ceiling (%d) and the pool cap (%d)", pool, yieldNextVariantTriageBaseCap, yieldNextVariantTriagePoolCap())
	}
	t.Setenv(triageFloorEnv, "0")
	if legacy := countTriageRows(yieldNextFromAppleCVEs(opts)); legacy != yieldNextVariantTriageBaseCap {
		t.Fatalf("floor off: producer emits the legacy fixed %d, got %d", yieldNextVariantTriageBaseCap, legacy)
	}

	// The wider pool is trimmed back to the legacy ceiling by the planner, so the finished queue never
	// carries more triage rows than it did before.
	t.Setenv(triageFloorEnv, "")
	var many []yieldNextItem
	for i := 0; i < 30; i++ {
		many = append(many, triageFloorItem(i))
	}
	if n := countTriageRows(diversifyYieldNextItems(many, 40)); n != yieldNextVariantTriageTotalCap() {
		t.Fatalf("diversify must trim the pool to the ceiling %d, got %d", yieldNextVariantTriageTotalCap(), n)
	}
}

// `apple-cves auto-diff-join` marks needs-diff rows diffed from deterministic pair-differ leads. The
// triage lane keys off the row's evidence readiness, so these rows are triage-ready like any other
// diffed row and count toward the floor.
func TestYieldNextAutoDiffJoinRowsAreTriageReadyAndCountTowardTheFloor(t *testing.T) {
	t.Setenv(triageFloorEnv, "")
	row := adjRow("CVE-2026-70001", "26.6", adjImage)
	row.Priority = 95
	f := newAdjFixture(t, row)
	writeTestFile(t, filepath.Join(f.dir, "lanes.json"), `{"version":1,"updated_at":"2026-07-07","sources":[],"lanes":[]}`)
	writeTestFile(t, filepath.Join(f.dir, "chain.json"), `{"version":1,"nodes":[]}`)
	writeTestFile(t, filepath.Join(f.dir, "intel.json"), researchIntelFixture(""))
	writeTestFile(t, filepath.Join(f.dir, "rewards.json"), bountyRewardsFixture(""))
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", adjImage, "macOS 26.6 (25G72)"),
	})
	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil || len(result.Joined) != 1 {
		t.Fatalf("auto-diff-join setup: joined=%d err=%v skipped=%+v", len(result.Joined), err, result.Skipped)
	}
	joined := f.row(row.LeadKey)
	if joined.Status != "diffed" || joined.StatusSubstatus != appleCVEAutoDiffJoinSubstatus {
		t.Fatalf("setup: row = %s/%s, want diffed/%s", joined.Status, joined.StatusSubstatus, appleCVEAutoDiffJoinSubstatus)
	}
	if !appleCVEVariantTriageReady(joined) {
		t.Fatalf("an auto-diff-join row with a concrete changed leaf must be triage-ready: %+v", joined)
	}
	// The substatus survives only until the next store open re-derives it (needs-triage), so assert
	// the producer's per-row decision directly on the row exactly as the join wrote it: nothing in
	// the triage gate may key off the substatus.
	direct := yieldNextItemForAppleCVE(joined, yieldQueueKindVariantTriage)
	if direct.ExecutionIntent == nil || direct.ExecutionIntent.AppleCVEVariantTriage == nil ||
		!yieldNextVariantTriageFloorCandidate(direct) {
		t.Fatalf("a row with status_substatus=%s must build a runnable floor-eligible triage item: %+v", joined.StatusSubstatus, direct)
	}
	needsTriage := joined
	needsTriage.StatusSubstatus = "needs-triage"
	if want, got := direct.Priority, yieldNextItemForAppleCVE(needsTriage, yieldQueueKindVariantTriage).Priority; want != got {
		t.Fatalf("auto-diff-join and needs-triage rows must rank identically: %d vs %d", want, got)
	}
	items := yieldNextItems(yieldNextOptions{Limit: 20, MinReward: 100000, StaleDays: 3, PackageRoot: "", Autonomous: true})
	got := findYieldNextItem(items, func(it yieldNextItem) bool {
		return it.Kind == "variant-triage" && it.LeadKey == row.LeadKey
	})
	if got == nil {
		t.Fatalf("auto-diff-join row must reach the queue as variant-triage: %v", yieldNextKindsForTest(items))
	}
	if got.ExecutionIntent == nil || got.ExecutionIntent.AppleCVEVariantTriage == nil {
		t.Fatalf("auto-diff-join triage row must carry the typed intent: %+v", *got)
	}
	if !yieldNextVariantTriageFloorCandidate(*got) {
		t.Fatalf("a runnable high-priority auto-diff-join row must count toward the floor (priority %d, min %d)", got.Priority, yieldNextVariantTriageFloorMinPriority())
	}
}
