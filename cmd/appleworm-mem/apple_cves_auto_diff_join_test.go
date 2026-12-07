package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hazcod/appleworm/internal/intelligence"
)

// `apple-cves auto-diff-join` converts needs-diff rows whose diff the deterministic pair
// differ ALREADY produced. Measured on the runtime host: ~10 LLM-cycle diffs/day against
// 660+ needs-diff rows, while work/variant-diff/leads held 4,591 leads, 82 rows of which
// join exactly on (image basename, version). The join is deterministic, so it must be
// every bit as strict as the cycle it replaces: the same evidence admission, the same
// version identity the cache-readiness reader uses, and no certification from a lead that
// is only a file-hash marker.

const (
	adjLeadsRel   = "work/variant-diff/leads"
	adjImage      = "/usr/lib/system/libsystem_notify.dylib"
	adjOtherImage = "/usr/lib/system/libsystem_kernel.dylib"
)

type adjFixture struct {
	t     *testing.T
	dir   string
	store *intelligence.AppleCVEStore
}

func adjRow(cve, version string, images ...string) intelligence.AppleCVEMatrixRow {
	return intelligence.AppleCVEMatrixRow{
		CVEID:        cve,
		AdvisoryURL:  "https://support.apple.com/en-us/128067",
		ReleaseName:  "macOS Tahoe " + version,
		Product:      "macOS",
		Version:      version,
		Component:    "Libnotify",
		Category:     "memory-corruption",
		Status:       "needs-diff",
		Priority:     85,
		TargetImages: images,
		LeadKey:      "apple-cve-" + strings.ToLower(cve) + "-macos-" + strings.ReplaceAll(version, ".", "-") + "-libnotify",
	}
}

// newAdjFixture isolates everything the join reads. Evidence references are validated
// against the working directory and /tmp is refused as "temporary", so the fixture chdirs
// into its own tree and names lead files by the repo-relative path production uses. The
// build manifest is pinned to an ABSENT file so no host manifest changes a version.
func newAdjFixture(t *testing.T, rows ...intelligence.AppleCVEMatrixRow) *adjFixture {
	t.Helper()
	dir := t.TempDir()
	setYieldNextFixtureEnv(t, dir)
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", filepath.Join(dir, "no-such-manifest.json"))
	t.Chdir(dir)
	for _, row := range rows {
		seedAppleCVERow(t, dir, row)
	}
	store, err := intelligence.NewAppleCVEStore(filepath.Join(dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	f := &adjFixture{t: t, dir: dir, store: store}
	// Opening the store runs the route backfill, which may rewrite seeded rows (carrier
	// re-derivation, status resets). A fixture that drifted would make every "left alone"
	// assertion below vacuous, so pin the seeded state once, here.
	for _, seeded := range rows {
		got := f.row(seeded.LeadKey)
		if got.Status != "needs-diff" || !reflect.DeepEqual(got.TargetImages, seeded.TargetImages) {
			t.Fatalf("fixture drifted on store open: %s status=%q targets=%v, seeded %v", seeded.LeadKey, got.Status, got.TargetImages, seeded.TargetImages)
		}
	}
	return f
}

func (f *adjFixture) opts() autoDiffJoinAppleCVEsOptions {
	return autoDiffJoinAppleCVEsOptions{Product: "all", LeadsDir: adjLeadsRel}
}

// writeLeads writes one leads artifact (a JSON array, or a bare object) and returns the
// repo-relative path the evidence is expected to name.
func (f *adjFixture) writeLeads(name string, payload any) string {
	f.t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	rel := adjLeadsRel + "/" + name
	writeTestFile(f.t, filepath.Join(f.dir, filepath.FromSlash(rel)), string(body))
	return rel
}

func (f *adjFixture) row(leadKey string) intelligence.AppleCVEMatrixRow {
	f.t.Helper()
	row, err := appleCVEFindLeadRow(context.Background(), f.store, leadKey)
	if err != nil {
		f.t.Fatal(err)
	}
	return row
}

func adjLead(leadType, binary, newVersion string) map[string]any {
	return map[string]any{
		"id":              "ipswxd-" + leadType,
		"source":          "ipsw-cross-version-diff",
		"lead_type":       leadType,
		"target_binary":   binary,
		"target_function": "_notify_register_check",
		"old_version":     "macOS 26.5 (25F84)",
		"new_version":     newVersion,
	}
}

// adjParseEvidence reads the typed evidence layout. A line that is not KEY: value fails the
// test, so a prose line cannot sneak into what downstream readers treat as structure.
func adjParseEvidence(t *testing.T, evidence string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(evidence, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			t.Fatalf("evidence line %q is not KEY: value in %q", line, evidence)
		}
		out[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return out
}

func adjSkipReason(t *testing.T, result autoDiffJoinAppleCVEsResult, leadKey string) string {
	t.Helper()
	for _, skipped := range result.Skipped {
		if skipped.LeadKey == leadKey {
			return skipped.Reason
		}
	}
	t.Fatalf("lead %s is not in skipped=%+v joined=%+v", leadKey, result.Skipped, result.Joined)
	return ""
}

func adjJoinedKeys(result autoDiffJoinAppleCVEsResult) []string {
	keys := make([]string, 0, len(result.Joined))
	for _, joined := range result.Joined {
		keys = append(keys, joined.LeadKey)
	}
	return keys
}

// The core contract: an exact (image basename, version) match marks the row diffed with the
// join substatus and TYPED evidence naming the matched lead files and per-lead_type counts.
// Lead files may be a JSON array or a bare object, and version labels may be bare or carry a
// build; only leads for THIS row's image at THIS version are counted.
func TestAutoDiffJoinMarksExactImageAndVersionDiffed(t *testing.T) {
	row := adjRow("CVE-2026-70001", "26.6", adjImage)
	f := newAdjFixture(t, row)
	arrayFile := f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", adjImage, "macOS 26.6 (25G72)"),
		adjLead("patched_predicate", adjImage, "macOS 26.6 (25G72)"),
		adjLead("patched_function", adjOtherImage, "macOS 26.6 (25G72)"),
	})
	objectFile := f.writeLeads("25F83__25G72__arm64e__bbbb2222.json",
		adjLead("patched_function", adjImage, "26.6"))

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Joined) != 1 || len(result.Skipped) != 0 {
		t.Fatalf("joined=%+v skipped=%+v, want exactly the one matching row joined", result.Joined, result.Skipped)
	}
	joined := result.Joined[0]
	if joined.LeadKey != row.LeadKey || joined.CVEID != row.CVEID || joined.Status != "diffed" {
		t.Fatalf("joined entry=%+v", joined)
	}
	// Directory order: the lead files are read sorted by name, so evidence is deterministic.
	if want := []string{objectFile, arrayFile}; !reflect.DeepEqual(joined.LeadFiles, want) {
		t.Fatalf("lead files=%v, want %v", joined.LeadFiles, want)
	}
	if want := map[string]int{"patched_function": 2, "patched_predicate": 1}; !reflect.DeepEqual(joined.LeadTypes, want) {
		t.Fatalf("lead type counts=%v, want %v (the other image's lead must not be counted)", joined.LeadTypes, want)
	}
	if result.LeadFiles != 2 || result.LeadsIndexed != 4 {
		t.Fatalf("index summary files=%d leads=%d, want 2 files / 4 leads", result.LeadFiles, result.LeadsIndexed)
	}

	got := f.row(row.LeadKey)
	if got.Status != "diffed" || got.StatusSubstatus != appleCVEAutoDiffJoinSubstatus {
		t.Fatalf("status=%q substatus=%q, want diffed/%s", got.Status, got.StatusSubstatus, appleCVEAutoDiffJoinSubstatus)
	}
	if !reflect.DeepEqual(got.TargetImages, []string{adjImage}) {
		t.Fatalf("the join must not rewrite target_images, got %v", got.TargetImages)
	}
	if got.DiffBlockerCode != "" {
		t.Fatalf("diff_blocker_code=%q; a certified diff carries no input blocker", got.DiffBlockerCode)
	}
	evidence := adjParseEvidence(t, got.DiffEvidence)
	for key, want := range map[string]string{
		"AUTO_DIFF_JOIN":   appleCVEAutoDiffJoinEvidenceVersion,
		"JOIN_VERSION":     "26.6",
		"TARGET_IMAGES":    adjImage,
		"MATCHED_IMAGES":   adjImage,
		"LEAD_FILES":       objectFile + ", " + arrayFile,
		"LEAD_TYPE_COUNTS": "patched_function=2, patched_predicate=1",
	} {
		if evidence[key] != want {
			t.Fatalf("evidence %s=%q, want %q (evidence=%q)", key, evidence[key], want, got.DiffEvidence)
		}
	}

	// The audit re-validates every stored diffed row from its evidence; a join that the
	// audit would immediately flag or revert is churn, not progress.
	for _, issue := range auditAppleCVERows([]intelligence.AppleCVEMatrixRow{got}).Issues {
		switch issue.Kind {
		case "uncertified-diff", "missing-evidence-ref", "empty-location", "hollow-evidence", "compressed-evidence":
			t.Fatalf("audit flags the joined row: %+v", issue)
		}
	}

	// The mark must be durable and idempotent: a second pass finds nothing to join, and the
	// typed marker survives a store re-open (the store re-derives substatus on open, so the
	// evidence is the durable provenance).
	again, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Joined) != 0 {
		t.Fatalf("second pass re-joined %+v", again.Joined)
	}
	reopened, err := intelligence.NewAppleCVEStore(filepath.Join(f.dir, "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	persisted, err := appleCVEFindLeadRow(context.Background(), reopened, row.LeadKey)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Status != "diffed" || adjParseEvidence(t, persisted.DiffEvidence)["AUTO_DIFF_JOIN"] != appleCVEAutoDiffJoinEvidenceVersion {
		t.Fatalf("persisted status=%q evidence=%q", persisted.Status, persisted.DiffEvidence)
	}
}

// Image match with a version mismatch must NOT mark, and neither may a version match on a
// different image. The matching row rides in the same run so the oracle demonstrably can say
// yes: a no-op implementation would fail the positive assertion, not pass the negative ones.
func TestAutoDiffJoinRequiresImageAndVersionMatch(t *testing.T) {
	match := adjRow("CVE-2026-70001", "26.6", adjImage)
	staleVersion := adjRow("CVE-2026-70002", "26.5", adjImage)
	otherImage := adjRow("CVE-2026-70003", "26.6", adjOtherImage)
	f := newAdjFixture(t, match, staleVersion, otherImage)
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", adjImage, "macOS 26.6 (25G72)"),
	})
	before := map[string]intelligence.AppleCVEMatrixRow{
		staleVersion.LeadKey: f.row(staleVersion.LeadKey),
		otherImage.LeadKey:   f.row(otherImage.LeadKey),
	}

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{match.LeadKey}) {
		t.Fatalf("joined=%v, want only %s", got, match.LeadKey)
	}
	for _, key := range []string{staleVersion.LeadKey, otherImage.LeadKey} {
		if reason := adjSkipReason(t, result, key); reason != autoDiffJoinSkipNoLeadMatch {
			t.Fatalf("%s skipped for %q, want %q", key, reason, autoDiffJoinSkipNoLeadMatch)
		}
		after := f.row(key)
		prior := before[key]
		if after.Status != "needs-diff" || after.StatusSubstatus != prior.StatusSubstatus ||
			after.DiffEvidence != prior.DiffEvidence || !reflect.DeepEqual(after.TargetImages, prior.TargetImages) {
			t.Fatalf("%s was modified by a non-matching join: before=%+v after=%+v", key, prior, after)
		}
	}
}

// DryRun lists exactly what a real run would mark -- evidence included -- and writes nothing.
func TestAutoDiffJoinDryRunListsWithoutWriting(t *testing.T) {
	row := adjRow("CVE-2026-70001", "26.6", adjImage)
	f := newAdjFixture(t, row)
	leadFile := f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", adjImage, "macOS 26.6"),
	})
	before := f.row(row.LeadKey)

	opts := f.opts()
	opts.DryRun = true
	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{row.LeadKey}) {
		t.Fatalf("dry-run joined=%v, want it to list %s", got, row.LeadKey)
	}
	if adjParseEvidence(t, result.Joined[0].Evidence)["LEAD_FILES"] != leadFile {
		t.Fatalf("dry-run evidence=%q must carry the evidence a real run would write", result.Joined[0].Evidence)
	}
	after := f.row(row.LeadKey)
	if after.Status != before.Status || after.StatusSubstatus != before.StatusSubstatus ||
		after.DiffEvidence != before.DiffEvidence || after.LastDiffed != before.LastDiffed {
		t.Fatalf("dry-run wrote: before=%+v after=%+v", before, after)
	}
	rows, err := f.store.Matrix(context.Background(), intelligence.AppleCVEQuery{Product: "all", Status: "needs-diff", Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatalf("needs-diff rows after dry-run=%+v err=%v, want the row still queued", rows, err)
	}
}

// Lead version labels DRIFT: generated "<version> (<build>)" prose has disagreed with the
// typed build manifest (25D2140 labelled 26.3 and 26.3.1; it is 26.3.2). The readiness reader
// resolves a label through the manifest, so the join must too -- otherwise a lead labelled
// 26.6 that is really build 25D2140 would certify a 26.6 row against the wrong build pair.
func TestAutoDiffJoinResolvesLeadVersionThroughBuildManifest(t *testing.T) {
	trueVersion := adjRow("CVE-2026-70001", "26.3.2", adjImage)
	labelled := adjRow("CVE-2026-70002", "26.6", adjImage)
	f := newAdjFixture(t, trueVersion, labelled)
	manifest := filepath.Join(f.dir, "macos_variant_targets.json")
	writeTestFile(t, manifest, `[{"version":"26.3.2","build":"25D2140","source_type":"ipsw"}]`)
	t.Setenv("APPLEWORM_MACOS_VARIANT_TARGETS", manifest)
	f.writeLeads("25D2140__mislabelled__arm64e__cccc3333.json", []map[string]any{
		adjLead("patched_function", adjImage, "macOS 26.6 (25D2140)"),
	})

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{trueVersion.LeadKey}) {
		t.Fatalf("joined=%v, want the 26.3.2 row (build 25D2140) and NOT the row matching the stale 26.6 label", got)
	}
	if reason := adjSkipReason(t, result, labelled.LeadKey); reason != autoDiffJoinSkipNoLeadMatch {
		t.Fatalf("mislabelled-version row skipped for %q, want %q", reason, autoDiffJoinSkipNoLeadMatch)
	}
}

// A file-hash marker (modified_surface_binary, or a recompile-dominated lead) records that a
// binary's bytes changed, not WHAT changed. finalizeAppleCVEVariantDiffIntentArtifact only
// marks diffed on a concrete leaf; a deterministic join that certified on a marker would
// move rows out of the diff queue with nothing for triage to read. Mixed matches still join,
// and the evidence then names only the leads that justified the mark.
func TestAutoDiffJoinDoesNotCertifyHashMarkerOnlyMatches(t *testing.T) {
	markerOnly := adjRow("CVE-2026-70001", "26.6", adjImage)
	mixed := adjRow("CVE-2026-70002", "26.6", adjOtherImage)
	f := newAdjFixture(t, markerOnly, mixed)
	recompile := adjLead("patched_function", adjImage, "macOS 26.6")
	recompile["metadata"] = map[string]any{"recompile_dominated": "true"}
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("modified_surface_binary", adjImage, "macOS 26.6"),
		recompile,
		adjLead("patched_function", adjOtherImage, "macOS 26.6"),
		adjLead("modified_surface_binary", adjOtherImage, "macOS 26.6"),
	})

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{mixed.LeadKey}) {
		t.Fatalf("joined=%v, want only the row with a concrete lead", got)
	}
	if want := map[string]int{"patched_function": 1}; !reflect.DeepEqual(result.Joined[0].LeadTypes, want) {
		t.Fatalf("joined lead types=%v, want %v: hash markers must not be counted as certification", result.Joined[0].LeadTypes, want)
	}
	if reason := adjSkipReason(t, result, markerOnly.LeadKey); reason != autoDiffJoinSkipNoConcreteLead {
		t.Fatalf("marker-only row skipped for %q, want %q", reason, autoDiffJoinSkipNoConcreteLead)
	}
	if got := f.row(markerOnly.LeadKey); got.Status != "needs-diff" {
		t.Fatalf("marker-only row status=%q, want it left in the diff queue", got.Status)
	}
}

// The pair differ's leads are macOS artifacts, and iOS/iPadOS version numbers coincide with
// macOS ones. A product-specific row must never be certified from them (auto-map refuses the
// same rows for the same reason).
func TestAutoDiffJoinSkipsProductSpecificRows(t *testing.T) {
	mac := adjRow("CVE-2026-70001", "26.6", adjImage)
	ios := adjRow("CVE-2026-70002", "26.6", "/System/Library/PrivateFrameworks/MadeUpIOSOnly.framework/MadeUpIOSOnly")
	ios.Product, ios.Component, ios.ReleaseName = "iOS", "MadeUpIOSOnly", "iOS 26.6"
	ios.LeadKey = "apple-cve-cve-2026-70002-ios-26-6-madeupiosonly"
	f := newAdjFixture(t, mac, ios)
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", adjImage, "macOS 26.6"),
		adjLead("patched_function", "/System/Library/PrivateFrameworks/MadeUpIOSOnly.framework/MadeUpIOSOnly", "macOS 26.6"),
	})
	if got := f.row(ios.LeadKey); got.Status != "needs-diff" {
		t.Fatalf("fixture drifted: ios row status=%q, want needs-diff", got.Status)
	}

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{mac.LeadKey}) {
		t.Fatalf("joined=%v, want only the macOS row", got)
	}
	if reason := adjSkipReason(t, result, ios.LeadKey); reason != autoDiffJoinSkipProductSpecific {
		t.Fatalf("iOS row skipped for %q, want %q", reason, autoDiffJoinSkipProductSpecific)
	}
}

// changed-leaf-required records that a TARGETED diff already ran and attributed no
// CVE-specific leaf. A pair-level lead for the same image does not answer that question, so
// joining it would launder an explicit negative outcome into a certified diff.
func TestAutoDiffJoinLeavesChangedLeafRequiredRowsAlone(t *testing.T) {
	parked := adjRow("CVE-2026-70001", "26.6", adjImage)
	fresh := adjRow("CVE-2026-70002", "26.6", adjImage)
	f := newAdjFixture(t, parked, fresh)
	if err := f.store.MarkLeadTargetsWithContext(context.Background(), parked.LeadKey, "needs-diff",
		intelligence.AppleCVESubstatusChangedLeafRequired, "targeted variant diff completed without a concrete changed leaf",
		adjImage, []string{adjImage}); err != nil {
		t.Fatal(err)
	}
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", adjImage, "macOS 26.6"),
	})

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{fresh.LeadKey}) {
		t.Fatalf("joined=%v, want only the row without a recorded targeted-diff outcome", got)
	}
	if reason := adjSkipReason(t, result, parked.LeadKey); reason != autoDiffJoinSkipChangedLeafRequired {
		t.Fatalf("changed-leaf-required row skipped for %q, want %q", reason, autoDiffJoinSkipChangedLeafRequired)
	}
	if got := f.row(parked.LeadKey); got.Status != "needs-diff" || got.StatusSubstatus != intelligence.AppleCVESubstatusChangedLeafRequired {
		t.Fatalf("parked row=%q/%q, want it untouched", got.Status, got.StatusSubstatus)
	}
}

// The join goes through the SAME evidence admission as `apple-cves mark -status diffed`. A leads
// artifact whose sidecar contradicts its filename build pair is the real shipped failure
// (work/variant-diff/leads/26A5421a__26A5425a__arm64e__0abae7bb.json carried 25 ImageIO rows
// from a six-build-old cache): the lead file names the image and version, yet certifying from
// it would attribute the diff to the wrong build pair.
func TestAutoDiffJoinHonorsSidecarAdmission(t *testing.T) {
	blocked := adjRow("CVE-2026-70001", "26.6", adjImage)
	admitted := adjRow("CVE-2026-70002", "26.6", adjOtherImage)
	f := newAdjFixture(t, blocked, admitted)
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{adjLead("patched_function", adjImage, "macOS 26.6")})
	writeTestFile(t, filepath.Join(f.dir, adjLeadsRel, "25F84__25G72__arm64e__aaaa1111.json.sidecar"),
		`{"old_cache":"/stage/25D2140__MacOS/dyld_shared_cache_arm64e","new_cache":"/stage/25G72__MacOS/dyld_shared_cache_arm64e","completion_status":"complete","lead_count":1}`)
	f.writeLeads("25F84__25G72__arm64e__bbbb2222.json", []map[string]any{adjLead("patched_function", adjOtherImage, "macOS 26.6")})
	writeTestFile(t, filepath.Join(f.dir, adjLeadsRel, "25F84__25G72__arm64e__bbbb2222.json.sidecar"),
		`{"old_cache":"/stage/25F84__MacOS/dyld_shared_cache_arm64e","new_cache":"/stage/25G72__MacOS/dyld_shared_cache_arm64e","completion_status":"complete","lead_count":1}`)

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{admitted.LeadKey}) {
		t.Fatalf("joined=%v, want only the row whose sidecar agrees with its filename", got)
	}
	reason := adjSkipReason(t, result, blocked.LeadKey)
	if !strings.HasPrefix(reason, "evidence validation: ") || !strings.Contains(reason, "build mismatch") {
		t.Fatalf("mismatched-build row skipped for %q, want the evidence admission's build-identity refusal", reason)
	}
	if got := f.row(blocked.LeadKey); got.Status != "needs-diff" {
		t.Fatalf("mismatched-build row status=%q, want it left queued", got.Status)
	}
}

// A typed diff_blocker_code is authoritative. The row's code must keep refusing the join, and a
// stated non-blocking code must survive it: a join must not blank a column it did not name.
func TestAutoDiffJoinRespectsTypedBlockerCode(t *testing.T) {
	blocking := adjRow("CVE-2026-70001", "26.6", adjImage)
	blocking.DiffBlockerCode = intelligence.AppleCVEBlockerMissingInput
	clear := adjRow("CVE-2026-70002", "26.6", adjOtherImage)
	clear.DiffBlockerCode = intelligence.AppleCVEBlockerNone
	f := newAdjFixture(t, blocking, clear)
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", adjImage, "macOS 26.6"),
		adjLead("patched_function", adjOtherImage, "macOS 26.6"),
	})
	if got := f.row(blocking.LeadKey); got.DiffBlockerCode != intelligence.AppleCVEBlockerMissingInput {
		t.Fatalf("fixture drifted: blocker code=%q", got.DiffBlockerCode)
	}

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{clear.LeadKey}) {
		t.Fatalf("joined=%v, want only the row without a blocking typed code", got)
	}
	if reason := adjSkipReason(t, result, blocking.LeadKey); !strings.HasPrefix(reason, "evidence validation: ") {
		t.Fatalf("blocked row skipped for %q, want the evidence admission's typed-blocker refusal", reason)
	}
	if got := f.row(blocking.LeadKey); got.Status != "needs-diff" || got.DiffBlockerCode != intelligence.AppleCVEBlockerMissingInput {
		t.Fatalf("blocked row=%q/%q, want it untouched", got.Status, got.DiffBlockerCode)
	}
	if got := f.row(clear.LeadKey); got.Status != "diffed" || got.DiffBlockerCode != intelligence.AppleCVEBlockerNone {
		t.Fatalf("joined row=%q blocker=%q, want diffed with its stated code preserved", got.Status, got.DiffBlockerCode)
	}
}

// The measured join is on image BASENAME. When every lead for that (basename, version) names one
// binary, a differing directory -- or a bare basename with no directory at all -- is still the same
// image, so it joins; the evidence keeps both spellings (TARGET_IMAGES vs MATCHED_IMAGES) so a
// reader can see the path difference instead of having it normalised away.
func TestAutoDiffJoinAcceptsUniqueBinaryAtDifferentDirectory(t *testing.T) {
	const (
		rowAImage  = "/usr/lib/system/libsystem_notify.dylib"
		leadAImage = "/usr/lib/libsystem_notify.dylib"
		rowBImage  = "/usr/lib/system/libsystem_kernel.dylib"
		leadBImage = "libsystem_kernel.dylib"
	)
	rowA := adjRow("CVE-2026-70001", "26.6", rowAImage)
	rowB := adjRow("CVE-2026-70002", "26.6", rowBImage)
	f := newAdjFixture(t, rowA, rowB)
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", leadAImage, "macOS 26.6"),
		adjLead("patched_function", leadBImage, "macOS 26.6"),
	})

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Joined) != 2 || len(result.Skipped) != 0 {
		t.Fatalf("joined=%+v skipped=%+v, want both basename-only matches joined", result.Joined, result.Skipped)
	}
	for _, c := range []struct{ lead, row, matched string }{
		{rowA.LeadKey, rowAImage, leadAImage},
		{rowB.LeadKey, rowBImage, leadBImage},
	} {
		evidence := adjParseEvidence(t, f.row(c.lead).DiffEvidence)
		if evidence["TARGET_IMAGES"] != c.row || evidence["MATCHED_IMAGES"] != c.matched {
			t.Fatalf("%s evidence target=%q matched=%q, want target=%q matched=%q", c.lead,
				evidence["TARGET_IMAGES"], evidence["MATCHED_IMAGES"], c.row, c.matched)
		}
	}
}

// A basename shared by DISTINCT binaries at one version cannot certify by name alone. An exact
// path match still wins, a basename that resolves to a single binary is still accepted when the
// directories differ (the measured join), and an unresolvable collision matches nothing.
func TestAutoDiffJoinBasenameCollisionNeedsExactPath(t *testing.T) {
	const (
		pathA = "/usr/lib/system/libsystem_notify.dylib"
		pathB = "/usr/lib/libsystem_notify.dylib"
	)
	exact := adjRow("CVE-2026-70001", "26.6", pathA)
	collided := adjRow("CVE-2026-70002", "26.6", "/System/Library/PrivateFrameworks/libsystem_notify.dylib")
	f := newAdjFixture(t, exact, collided)
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", pathA, "macOS 26.6"),
		adjLead("patched_function", pathB, "macOS 26.6"),
	})

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{exact.LeadKey}) {
		t.Fatalf("joined=%v, want only the exact-path row", got)
	}
	if evidence := adjParseEvidence(t, result.Joined[0].Evidence); evidence["MATCHED_IMAGES"] != pathA {
		t.Fatalf("matched images=%q, want only the exact-path binary %q", evidence["MATCHED_IMAGES"], pathA)
	}
	if reason := adjSkipReason(t, result, collided.LeadKey); reason != autoDiffJoinSkipAmbiguous {
		t.Fatalf("collided row skipped for %q, want %q", reason, autoDiffJoinSkipAmbiguous)
	}
}

// A row maps to several images and the pair differ covered only some of them. The row still
// joins (the diff of the covered image exists), but the evidence must say which target images
// had NO lead, so a partial join never reads as full coverage of the row's scope.
func TestAutoDiffJoinNamesUnmatchedTargetImages(t *testing.T) {
	row := adjRow("CVE-2026-70001", "26.6", adjImage, adjOtherImage)
	f := newAdjFixture(t, row)
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", adjImage, "macOS 26.6"),
	})

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{row.LeadKey}) {
		t.Fatalf("joined=%v, want the partially covered row joined", got)
	}
	evidence := adjParseEvidence(t, f.row(row.LeadKey).DiffEvidence)
	if evidence["TARGET_IMAGES"] != adjImage+", "+adjOtherImage ||
		evidence["MATCHED_IMAGES"] != adjImage ||
		evidence["UNMATCHED_TARGET_IMAGES"] != adjOtherImage {
		t.Fatalf("evidence=%v, want matched=%s and unmatched=%s", evidence, adjImage, adjOtherImage)
	}

	// Fully covered rows keep the key (stable schema) with an empty value.
	full := adjRow("CVE-2026-70002", "26.6", adjOtherImage)
	g := newAdjFixture(t, full)
	g.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", adjOtherImage, "macOS 26.6"),
	})
	if _, err := autoDiffJoinAppleCVEs(context.Background(), g.store, g.opts()); err != nil {
		t.Fatal(err)
	}
	fullEvidence := adjParseEvidence(t, g.row(full.LeadKey).DiffEvidence)
	if value, ok := fullEvidence["UNMATCHED_TARGET_IMAGES"]; !ok || value != "" {
		t.Fatalf("fully covered row evidence=%v, want UNMATCHED_TARGET_IMAGES present and empty", fullEvidence)
	}
}

// The leads are macOS dyld-cache pair diffs. A row for a non-macOS product (Xcode here) whose
// version number coincides with a macOS release must not be certified from them, even though
// its image path and version both "match".
func TestAutoDiffJoinSkipsNonMacOSProducts(t *testing.T) {
	const xcodeImage = "/System/Library/PrivateFrameworks/XcodeSupport.framework/XcodeSupport"
	mac := adjRow("CVE-2026-70001", "26.6", xcodeImage)
	xcode := adjRow("CVE-2026-70002", "26.6", xcodeImage)
	xcode.Product, xcode.ReleaseName, xcode.Component = "Xcode", "Xcode 26.6", "XcodeSupport"
	xcode.LeadKey = "apple-cve-cve-2026-70002-xcode-26-6-xcodesupport"
	f := newAdjFixture(t, mac, xcode)
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{
		adjLead("patched_function", xcodeImage, "macOS 26.6"),
	})

	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{mac.LeadKey}) {
		t.Fatalf("joined=%v, want only the macOS row", got)
	}
	if reason := adjSkipReason(t, result, xcode.LeadKey); reason != autoDiffJoinSkipNotMacOS {
		t.Fatalf("Xcode row skipped for %q, want %q", reason, autoDiffJoinSkipNotMacOS)
	}
	if got := f.row(xcode.LeadKey); got.Status != "needs-diff" {
		t.Fatalf("Xcode row status=%q, want it left queued", got.Status)
	}
}

// -n caps JOINS, not rows scanned. Rows scan newest version first, so the unmatched 26.7 row
// sorts AHEAD of the two matching 26.6 rows: a limit applied to the scan would stop on it and
// report joined=0 for a matrix that has matches.
func TestAutoDiffJoinLimitCapsJoinsNotScan(t *testing.T) {
	unmatched := adjRow("CVE-2026-70000", "26.7", adjImage)
	first := adjRow("CVE-2026-70001", "26.6", adjImage)
	second := adjRow("CVE-2026-70002", "26.6", adjImage)
	f := newAdjFixture(t, unmatched, first, second)
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{adjLead("patched_function", adjImage, "macOS 26.6")})

	opts := f.opts()
	opts.Limit = 1
	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Joined) != 1 {
		t.Fatalf("joined=%+v skipped=%+v, want exactly 1 join under -n 1 even though a non-matching row scans first", result.Joined, result.Skipped)
	}
	diffed := 0
	for _, key := range []string{first.LeadKey, second.LeadKey} {
		if f.row(key).Status == "diffed" {
			diffed++
		}
	}
	if diffed != 1 || f.row(unmatched.LeadKey).Status != "needs-diff" {
		t.Fatalf("%d matching rows diffed (want 1), unmatched status=%q (want needs-diff)", diffed, f.row(unmatched.LeadKey).Status)
	}
}

// -lead restricts the pass to one row, like auto-map -lead.
func TestAutoDiffJoinSingleLeadMode(t *testing.T) {
	first := adjRow("CVE-2026-70001", "26.6", adjImage)
	second := adjRow("CVE-2026-70002", "26.6", adjImage)
	f := newAdjFixture(t, first, second)
	f.writeLeads("25F84__25G72__arm64e__aaaa1111.json", []map[string]any{adjLead("patched_function", adjImage, "macOS 26.6")})

	opts := f.opts()
	opts.LeadKey = second.LeadKey
	result, err := autoDiffJoinAppleCVEs(context.Background(), f.store, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := adjJoinedKeys(result); !reflect.DeepEqual(got, []string{second.LeadKey}) {
		t.Fatalf("joined=%v, want only %s", got, second.LeadKey)
	}
	if got := f.row(first.LeadKey); got.Status != "needs-diff" {
		t.Fatalf("unselected row status=%q, want untouched", got.Status)
	}

	// A selected row that is not needs-diff is reported, never silently re-marked.
	again, err := autoDiffJoinAppleCVEs(context.Background(), f.store, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Joined) != 0 || adjSkipReason(t, again, second.LeadKey) != autoDiffJoinSkipNotNeedsDiff {
		t.Fatalf("second -lead pass joined=%+v skipped=%+v, want %q", again.Joined, again.Skipped, autoDiffJoinSkipNotNeedsDiff)
	}
}

// A missing leads dir is a misconfiguration, not an empty result: joined=0 would read as
// "nothing matched" and hide that nothing was looked at.
func TestAutoDiffJoinFailsOnMissingLeadsDir(t *testing.T) {
	row := adjRow("CVE-2026-70001", "26.6", adjImage)
	f := newAdjFixture(t, row)
	opts := f.opts()
	opts.LeadsDir = "work/variant-diff/no-such-leads"
	if _, err := autoDiffJoinAppleCVEs(context.Background(), f.store, opts); err == nil {
		t.Fatal("a missing leads dir must be an error")
	}
	if got := f.row(row.LeadKey); got.Status != "needs-diff" {
		t.Fatalf("row status=%q after a failed pass", got.Status)
	}
}

// The default is derived from the same work dir every other lead-cache reader uses
// (APPLEWORM_DIFF_WORKDIR, else work/variant-diff), not hardcoded.
func TestAutoDiffJoinDefaultLeadsDirFollowsDiffWorkDir(t *testing.T) {
	t.Setenv("APPLEWORM_DIFF_WORKDIR", "")
	if got, want := autoDiffJoinLeadsDir(""), filepath.Join("work", "variant-diff", "leads"); got != want {
		t.Fatalf("default leads dir=%q, want %q", got, want)
	}
	t.Setenv("APPLEWORM_DIFF_WORKDIR", filepath.Join("custom", "root"))
	if got, want := autoDiffJoinLeadsDir("  "), filepath.Join("custom", "root", "leads"); got != want {
		t.Fatalf("env-derived leads dir=%q, want %q", got, want)
	}
	if got := autoDiffJoinLeadsDir("explicit/dir"); got != "explicit/dir" {
		t.Fatalf("explicit leads dir=%q, want it to win", got)
	}
}

// CLI wiring: flags, the exact summary line, stdout-only JSON, and the dry-run notice on
// stderr (so a parser of the summary line is never disturbed).
func TestAutoDiffJoinCLIWiring(t *testing.T) {
	t.Chdir("../..")
	bin := filepath.Join(t.TempDir(), "appleworm-mem")
	build := exec.Command("go", "build", "-o", bin, "./cmd/appleworm-mem")
	if out, err := build.CombinedOutput(); err != nil {
		t.Skipf("build unavailable: %v %s", err, out)
	}

	dir := t.TempDir()
	row := adjRow("CVE-2026-70001", "26.6", adjImage)
	seedAppleCVERow(t, dir, row)
	body, err := json.Marshal([]map[string]any{adjLead("patched_function", adjImage, "macOS 26.6")})
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, adjLeadsRel, "25F84__25G72__arm64e__aaaa1111.json"), string(body))

	run := func(args ...string) (string, string) {
		t.Helper()
		cmd := exec.Command(bin, append([]string{"apple-cves", "auto-diff-join"}, args...)...)
		// Point the binary at the FIXTURE ledger, never the repo's live data/intel/cve.db.
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "APPLEWORM_INTEL_DB="+filepath.Join(dir, "cve.db"), "APPLEWORM_DIFF_WORKDIR=")
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("auto-diff-join %v: %v\nstdout=%s\nstderr=%s", args, err, stdout.String(), stderr.String())
		}
		return stdout.String(), stderr.String()
	}

	stdout, stderr := run("-dry-run")
	if !strings.Contains(stdout, "apple-cves auto-diff-join: joined=1 skipped=0\n") {
		t.Fatalf("dry-run stdout=%q, want the exact joined/skipped summary line (default leads dir)", stdout)
	}
	if !strings.Contains(stderr, "dry-run") {
		t.Fatalf("dry-run stderr=%q, want a notice that nothing was written", stderr)
	}

	stdout, _ = run("-json", "-product", "macOS", "-leads-dir", adjLeadsRel, "-lead", row.LeadKey)
	var payload struct {
		Joined []struct {
			LeadKey string `json:"lead_key"`
			Status  string `json:"status"`
		} `json:"joined"`
		Skipped []json.RawMessage `json:"skipped"`
	}
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("-json stdout is not parseable: %v\nstdout=%q", err, stdout)
	}
	if len(payload.Joined) != 1 || payload.Joined[0].LeadKey != row.LeadKey || payload.Joined[0].Status != "diffed" || payload.Skipped == nil {
		t.Fatalf("payload=%+v, want the row joined as diffed and an explicit (possibly empty) skipped list", payload)
	}

	stdout, _ = run()
	if !strings.Contains(stdout, "apple-cves auto-diff-join: joined=0 skipped=0\n") {
		t.Fatalf("second run stdout=%q, want nothing left to join", stdout)
	}
}
