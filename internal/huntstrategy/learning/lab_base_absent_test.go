package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/labresources"
)

func TestLabBaseAbsentObservationRequiresTypedGuest(t *testing.T) {
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })
	action, err := recordFeedbackForTest(t, FeedbackRecord{Kind: "action", Lead: "lead:missing-guest", ActionType: "verify", CheapFilter: "typed inventory checked", Oracle: "lab inventory"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = recordFeedbackForTest(t, FeedbackRecord{Kind: "observation", ID: action.ID, Lead: action.Lead, Outcome: "hold", OracleResult: "guest absent", FailureClass: "transient-infra", FailureSubtype: labBaseAbsentSubtype, NextAction: "retry-later", MemoryWrite: "appleworm-mem feedback observation -lead lead:missing-guest"})
	if err == nil || !strings.Contains(err.Error(), "required-build") {
		t.Fatalf("missing guest identity must be rejected with command hint: %v", err)
	}
}

// writeLabInventory stages a typed lab inventory holding exactly one registered
// base and points the gate at it.
func writeLabInventory(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "lab-resources.yaml")
	body := `version: 1
runtime_host: test
hosts: []
tart:
  clone_prefix: appleworm-vm-
  sip_off_base: macos-27.0-26a5425a-sipoff
  sip_on_base: macos-27.0-26a5425a-sipon
  protected_bases:
    - macos-27.0-26a5425a-sipoff
    - macos-27.0-26a5425a-sipon
  bases:
    - name: macos-27.0-26a5425a-sipoff
      macos_version: "27.0"
      build: 26A5425a
      sip: "off"
      role: verify-sipoff
      status: protected
    - name: macos-27.0-26a5425a-sipon
      macos_version: "27.0"
      build: 26A5425a
      sip: "on"
      role: sip-dependent-verify
      status: protected
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	t.Setenv(labresources.EnvConfigPath, path)
	ResetLabResourcesCache()
	t.Cleanup(ResetLabResourcesCache)
}

func tartVMRow(required string) FeedbackRecord {
	return FeedbackRecord{
		Kind:           "observation",
		Lead:           "lead:tart-subtype-gate",
		Outcome:        "hold",
		FailureClass:   "transient-infra",
		FailureSubtype: "tart-vm",
		RequiredBuild:  required,
		NextAction:     "retry-later",
	}
}

// FAILURE REPRO: a tart-vm row naming a build that is NOT in typed tart.bases is
// an absent-historical-base blocker and must be retyped, with the original claim
// preserved.
func TestLabBaseAbsentRetypeFiresOnUnregisteredBuild(t *testing.T) {
	writeLabInventory(t)
	got := applyFeedbackLabBaseAbsentRetype(tartVMRow("25F84"))
	if got.FailureSubtype != labBaseAbsentSubtype {
		t.Fatalf("failure_subtype = %q, want %q", got.FailureSubtype, labBaseAbsentSubtype)
	}
	if got.FailureSubtypeRetyped != "tart-vm" {
		t.Fatalf("failure_subtype_retyped = %q, want tart-vm", got.FailureSubtypeRetyped)
	}
	if got.FailureSubtypeRetypedBy != "25F84" {
		t.Fatalf("failure_subtype_retyped_by = %q, want 25F84", got.FailureSubtypeRetypedBy)
	}
}

func TestLabBaseAbsentRetypeFiresOnTypedPrerequisiteMissing(t *testing.T) {
	writeLabInventory(t)
	row := tartVMRow("25F84")
	row.FailureSubtype = "prerequisite-missing"
	got := applyFeedbackLabBaseAbsentRetype(row)
	if got.FailureSubtype != labBaseAbsentSubtype || got.FailureSubtypeRetyped != "prerequisite-missing" {
		t.Fatalf("missing exact guest must enter base demand: %+v", got)
	}
}

func TestLabBaseAbsentRetypeLeavesOtherPrerequisites(t *testing.T) {
	writeLabInventory(t)
	for _, build := range []string{"", "26A5425a"} {
		row := tartVMRow(build)
		row.FailureSubtype = "prerequisite-missing"
		got := applyFeedbackLabBaseAbsentRetype(row)
		if got.FailureSubtype != "prerequisite-missing" || got.FailureSubtypeRetyped != "" {
			t.Fatalf("unproven or registered prerequisite retyped: %+v", got)
		}
	}
}

// OPPOSITE EDGE 1: a registered build is genuine lane health. Retyping it would
// break the fleet-delta release valve that legitimately unparks contention rows.
func TestLabBaseAbsentRetypeLeavesRegisteredBuildAsTartVM(t *testing.T) {
	writeLabInventory(t)
	got := applyFeedbackLabBaseAbsentRetype(tartVMRow("26A5425a"))
	if got.FailureSubtype != "tart-vm" {
		t.Fatalf("failure_subtype = %q, want tart-vm for a registered build", got.FailureSubtype)
	}
	if got.FailureSubtypeRetyped != "" {
		t.Fatalf("retyped a registered build: %q", got.FailureSubtypeRetyped)
	}
}

// OPPOSITE EDGE 2: a row that declares NO required base/build carries no evidence
// about its class. Guessing from prose is the substring gate this change removes,
// so the row must be left exactly as written.
func TestLabBaseAbsentRetypeIgnoresUndeclaredRow(t *testing.T) {
	writeLabInventory(t)
	got := applyFeedbackLabBaseAbsentRetype(tartVMRow(""))
	if got.FailureSubtype != "tart-vm" || got.FailureSubtypeRetyped != "" {
		t.Fatalf("undeclared row mutated: subtype=%q retyped=%q", got.FailureSubtype, got.FailureSubtypeRetyped)
	}
}

// OPPOSITE EDGE 3: a resource_delta row is the broadcast that the resource
// ARRIVED. Retyping it would repoint the release valve at a key nothing is
// parked on, exactly as applyFeedbackCapabilityRefutation refuses to refute one.
func TestLabBaseAbsentRetypeNeverTouchesResourceDelta(t *testing.T) {
	writeLabInventory(t)
	row := tartVMRow("25F84")
	row.ResourceDelta = true
	got := applyFeedbackLabBaseAbsentRetype(row)
	if got.FailureSubtype != "tart-vm" {
		t.Fatalf("resource_delta row retyped to %q", got.FailureSubtype)
	}
}

// OPPOSITE EDGE 4: with no readable inventory the gate has no oracle and must not
// manufacture an absence verdict.
func TestLabBaseAbsentRetypeHoldsWithoutInventory(t *testing.T) {
	t.Setenv(labresources.EnvConfigPath, filepath.Join(t.TempDir(), "missing.yaml"))
	ResetLabResourcesCache()
	t.Cleanup(ResetLabResourcesCache)
	got := applyFeedbackLabBaseAbsentRetype(tartVMRow("25F84"))
	if got.FailureSubtype != "tart-vm" {
		t.Fatalf("manufactured absence verdict without an inventory: %q", got.FailureSubtype)
	}
}

// An ABSENT base phrase in a legacy untyped row is class 2, not fleet contention.
func TestLegacyTartBaseMissingPhraseTypesLabBaseAbsent(t *testing.T) {
	got := normalizeFeedbackFailureSubtype(FeedbackRecord{
		Kind:         "observation",
		FailureClass: "transient-infra",
		OracleResult: "verify-vm: tart base missing for 25F84",
	})
	if got != labBaseAbsentSubtype {
		t.Fatalf("legacy subtype = %q, want %q", got, labBaseAbsentSubtype)
	}
}

// ...while a genuine clone/boot failure on a registered base stays tart-vm.
func TestLegacyCloneFailureStaysTartVM(t *testing.T) {
	got := normalizeFeedbackFailureSubtype(FeedbackRecord{
		Kind:         "observation",
		FailureClass: "transient-infra",
		OracleResult: "tart clone failed: utimes(2) Operation not permitted",
	})
	if got != "tart-vm" {
		t.Fatalf("legacy subtype = %q, want tart-vm", got)
	}
}

func TestLabBaseDemandQueueGroupsAndRanks(t *testing.T) {
	writeLabInventory(t)
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })

	write := func(lead, build string, delta bool, subtype string) {
		r := FeedbackRecord{
			Kind:           "observation",
			Lead:           lead,
			Outcome:        "hold",
			OracleResult:   "absent",
			Artifact:       "NONE",
			FailureClass:   "transient-infra",
			FailureSubtype: subtype,
			RequiredBuild:  build,
			NextAction:     "retry-later",
			ResourceDelta:  delta,
			MemoryWrite:    "none",
		}
		// Write the row straight to the ledger: this test exercises the demand
		// AGGREGATOR, not action/observation pairing, and pairing every row would
		// couple it to unrelated action-validation rules.
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		f, err := os.OpenFile(feedbackFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatalf("open ledger: %v", err)
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatalf("write ledger: %v", err)
		}
		f.Close()
	}
	write("lead-a", "25F84", false, labBaseAbsentSubtype)
	write("lead-b", "25F84", false, labBaseAbsentSubtype)
	write("lead-c", "25G72", false, labBaseAbsentSubtype)
	// A delta row ANNOUNCES arrival and is not demand.
	write("lead-d", "25E253", true, labBaseAbsentSubtype)
	// A build already in typed tart.bases is not demand.
	write("lead-e", "26A5425a", false, labBaseAbsentSubtype)
	// A different blocker class is not base demand.
	write("lead-f", "", false, "gui-session")

	got := LabBaseDemandQueue(0)
	if len(got) != 2 {
		t.Fatalf("demand groups = %d (%v), want 2", len(got), got)
	}
	if got[0].Build != "25F84" || got[0].LeadCount != 2 {
		t.Fatalf("top demand = %+v, want 25F84 with 2 leads", got[0])
	}
	if got[1].Build != "25G72" || got[1].LeadCount != 1 {
		t.Fatalf("second demand = %+v, want 25G72 with 1 lead", got[1])
	}
	for _, d := range got {
		if !d.Typed {
			t.Fatalf("typed demand reported untyped: %+v", d)
		}
	}
}

func TestTypedPrerequisiteMissingAppearsInLabBaseDemand(t *testing.T) {
	writeLabInventory(t)
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })
	row := tartVMRow("25F84")
	row.Lead = "ipsw-cross-version-diff:missing-guest"
	row.FailureSubtype = "prerequisite-missing"
	row = applyFeedbackLabBaseAbsentRetype(row)
	b, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(feedbackFile(), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	got := LabBaseDemandQueue(0)
	if len(got) != 1 || got[0].Build != "25F84" || got[0].LeadCount != 1 || got[0].Leads[0] != row.Lead {
		t.Fatalf("typed guest demand missing: %+v", got)
	}
}

func TestLabBaseDemandQueueAdmitsTypedUpstreamBlockerRows(t *testing.T) {
	writeLabInventory(t)
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })
	var buf []byte
	add := func(lead, build, subtype string) {
		b, _ := json.Marshal(FeedbackRecord{Kind: "observation", Lead: lead, Outcome: "hold", FailureClass: "transient-infra", FailureSubtype: subtype, RequiredBuild: build, NextAction: "retry-later"})
		buf = append(append(buf, b...), '\n')
	}
	add("lead-gui-typed", "25H11", "gui-session")         // typed + absent: demand
	add("lead-gui-registered", "26A5425a", "gui-session") // registered: not demand
	add("lead-gui-untyped", "", "gui-session")            // untyped: not demand
	add("lead-other", "25H11", "device-absent")           // unrelated subtype: not demand
	if err := os.WriteFile(feedbackFile(), buf, 0o644); err != nil {
		t.Fatal(err)
	}
	got := LabBaseDemandQueue(0)
	if len(got) != 1 || got[0].Build != "25H11" || got[0].LeadCount != 1 || got[0].Leads[0] != "lead-gui-typed" {
		t.Fatalf("demand = %+v, want only typed absent gui-session row", got)
	}
}

// FAILURE REPRO (2026-12-14 live ledger): lead writers stored "27.2/26B118",
// "27.2_26B118" and "26.7.2/25G332" in the typed build field. Those never match
// tart.bases and the demand builder rejects them as build-malformed.
func TestLabBaseDemandQueueCanonicalizesLegacyBuildSpellings(t *testing.T) {
	writeLabInventory(t)
	dir := t.TempDir()
	SetDataRoot(dir)
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })

	write := func(lead, build string) {
		r := FeedbackRecord{
			Kind: "observation", Lead: lead, Outcome: "hold", OracleResult: "absent",
			Artifact: "NONE", FailureClass: "transient-infra", FailureSubtype: labBaseAbsentSubtype,
			RequiredBuild: build, NextAction: "retry-later", MemoryWrite: "none",
		}
		b, _ := json.Marshal(r)
		f, err := os.OpenFile(feedbackFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.Write(append(b, '\n'))
		f.Close()
	}
	write("lead-a", "26B118")
	write("lead-b", "27.2/26B118")
	write("lead-c", "27.2_26B118")
	write("lead-d", "26.7.2/25G332")
	// Registered under its canonical build: satisfied, not demand.
	write("lead-e", "27.0/26A5425a")
	// Not a recognised spelling: stays visibly malformed, never guessed.
	write("lead-f", "role=cve-victim macOS 26.6.1/25G76")

	got := LabBaseDemandQueue(0)
	byBuild := map[string]LabBaseDemand{}
	for _, d := range got {
		byBuild[d.Build] = d
	}
	if d := byBuild["26B118"]; d.LeadCount != 3 {
		t.Fatalf("26B118 group = %+v, want 3 leads merged from bare+slash+underscore (all: %v)", d, got)
	}
	if _, ok := byBuild["25G332"]; !ok {
		t.Fatalf("26.7.2/25G332 not canonicalized to 25G332: %v", got)
	}
	if _, ok := byBuild["26A5425a"]; ok {
		t.Fatalf("demand satisfied by inventory under canonical build still open: %v", got)
	}
	if _, ok := byBuild["role=cve-victim macOS 26.6.1/25G76"]; !ok {
		t.Fatalf("garbage build must stay visible as-is: %v", got)
	}
	if len(got) != 3 {
		t.Fatalf("groups = %d (%v), want 3", len(got), got)
	}
}

func TestFeedbackRequiredBuildWriteGateStoresCanonicalBuild(t *testing.T) {
	writeLabInventory(t)
	for in, want := range map[string]string{
		"27.2/26B118": "26B118", "27.2_26B118": "26B118", "26B118": "26B118",
		"SIP-off": "SIP-off", "": "",
	} {
		r := canonicalizeFeedbackRequiredBuild(FeedbackRecord{RequiredBuild: in})
		if r.RequiredBuild != want {
			t.Errorf("RequiredBuild %q -> %q, want %q", in, r.RequiredBuild, want)
		}
	}
	// A registered build spelled with a version must not retype as absent.
	got := applyFeedbackLabBaseAbsentRetype(canonicalizeFeedbackRequiredBuild(tartVMRow("27.0/26A5425a")))
	if got.FailureSubtype != "tart-vm" {
		t.Fatalf("registered build retyped as %q", got.FailureSubtype)
	}
}

// pinLiveHostBuild overrides the live host build for the test.
func pinLiveHostBuild(t *testing.T, build string) {
	t.Helper()
	old := liveHostBuild
	liveHostBuild = func() string { return labresources.NormalizeAppleBuild(build) }
	t.Cleanup(func() { liveHostBuild = old })
}

func hostExactRow(lead, hostBuild, required string) FeedbackRecord {
	r := tartVMRow(required)
	r.Lead = lead
	r.HostEnv = &HostEnv{Build: hostBuild}
	return r
}

func demandHasLead(q []LabBaseDemand, lead string) bool {
	for _, d := range q {
		for _, l := range d.Leads {
			if l == lead {
				return true
			}
		}
	}
	return false
}

func writeLedgerRows(t *testing.T, rows ...FeedbackRecord) {
	t.Helper()
	SetDataRoot(t.TempDir())
	t.Cleanup(func() { SetDataRoot(defaultDataRoot) })
	f, err := os.OpenFile(feedbackFile(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	defer f.Close()
	for _, r := range rows {
		r.Kind = "observation"
		r.Outcome = "hold"
		r.OracleResult = "absent"
		r.Artifact = "NONE"
		r.FailureClass = "transient-infra"
		r.NextAction = "retry-later"
		r.MemoryWrite = "none"
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
}

// The row asked for "the live host's base" (typed HostEnv.Build == RequiredBuild);
// the host moved on and its base is registered, so the requirement moved with it.
func TestHostExactRequirementSupersededByRegisteredLiveHostBase(t *testing.T) {
	writeLabInventory(t)
	pinLiveHostBuild(t, "26A5425a")
	stale := hostExactRow("lead-stale", "26C5035r", "26C5035r")
	if reg, decl := FeedbackRequiredLabBaseRegistered(stale); !reg || !decl {
		t.Fatalf("superseded host-exact row = (%v,%v), want (true,true)", reg, decl)
	}
	specific := hostExactRow("lead-specific", "26A5425a", "25G76")
	if reg, decl := FeedbackRequiredLabBaseRegistered(specific); reg || !decl {
		t.Fatalf("specific cross-version row = (%v,%v), want (false,true)", reg, decl)
	}
	writeLedgerRows(t, stale, specific)
	q := LabBaseDemandQueue(0)
	if demandHasLead(q, "lead-stale") {
		t.Fatalf("superseded host-exact row still demand: %+v", q)
	}
	if !demandHasLead(q, "lead-specific") {
		t.Fatalf("specific row missing from demand: %+v", q)
	}
}

func TestHostExactRequirementStaysDemandWhenLiveHostBaseUnregistered(t *testing.T) {
	writeLabInventory(t)
	pinLiveHostBuild(t, "26C5056a") // host moved, but no base registered for it
	row := hostExactRow("lead-nobase", "26C5035r", "26C5035r")
	if reg, decl := FeedbackRequiredLabBaseRegistered(row); reg || !decl {
		t.Fatalf("got (%v,%v), want (false,true)", reg, decl)
	}
	writeLedgerRows(t, row)
	if q := LabBaseDemandQueue(0); !demandHasLead(q, "lead-nobase") {
		t.Fatalf("row must remain demand: %+v", q)
	}
}

func TestHostExactRequirementEqualToLiveHostStaysDemand(t *testing.T) {
	writeLabInventory(t)
	pinLiveHostBuild(t, "26C5035r")
	row := hostExactRow("lead-current", "26C5035r", "26C5035r")
	if reg, decl := FeedbackRequiredLabBaseRegistered(row); reg || !decl {
		t.Fatalf("got (%v,%v), want (false,true)", reg, decl)
	}
	writeLedgerRows(t, row)
	if q := LabBaseDemandQueue(0); !demandHasLead(q, "lead-current") {
		t.Fatalf("row must remain demand: %+v", q)
	}
}

func TestHostExactSupersessionIsSIPStrict(t *testing.T) {
	writeLabInventory(t)
	pinLiveHostBuild(t, "26A5425a")
	row := hostExactRow("lead-sip", "26C5035r", "26C5035r")
	row.SIPEnabled = true
	if reg, decl := FeedbackRequiredLabBaseRegistered(row); !reg || !decl {
		t.Fatalf("sip-on row with sip-on live base = (%v,%v), want (true,true)", reg, decl)
	}
}

func TestNilHostEnvBehavesAsBefore(t *testing.T) {
	writeLabInventory(t)
	pinLiveHostBuild(t, "26A5425a")
	row := tartVMRow("26C5035r")
	row.Lead = "lead-nohost"
	if reg, decl := FeedbackRequiredLabBaseRegistered(row); reg || !decl {
		t.Fatalf("nil HostEnv row = (%v,%v), want (false,true)", reg, decl)
	}
	baseOnly := FeedbackRecord{RequiredBase: "macos-26-old-base", HostEnv: &HostEnv{Build: "26C5035r"}}
	if reg, decl := FeedbackRequiredLabBaseRegistered(baseOnly); reg || !decl {
		t.Fatalf("base-name-only row must never supersede, got (%v,%v)", reg, decl)
	}
	writeLedgerRows(t, row)
	if q := LabBaseDemandQueue(0); !demandHasLead(q, "lead-nohost") {
		t.Fatalf("nil HostEnv row must remain demand: %+v", q)
	}
}

func TestLabBaseDemandQueueWithoutInventoryStillCounts(t *testing.T) {
	t.Setenv(labresources.EnvConfigPath, filepath.Join(t.TempDir(), "missing.yaml"))
	ResetLabResourcesCache()
	t.Cleanup(ResetLabResourcesCache)
	row := tartVMRow("25F84")
	row.Lead = "lead-noinv"
	writeLedgerRows(t, row)
	if q := LabBaseDemandQueue(0); !demandHasLead(q, "lead-noinv") {
		t.Fatalf("unreadable inventory must not drop demand: %+v", q)
	}
}
