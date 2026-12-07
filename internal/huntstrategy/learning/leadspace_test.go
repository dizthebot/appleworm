package learning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLeadWorkspaceRecordsSearchesAndCleansTempOnClose(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Setenv("APPLEWORM_WORKER", "cycle-1")

	evidence := filepath.Join(dir, "proof.txt")
	if err := os.WriteFile(evidence, []byte("victim proof"), 0o644); err != nil {
		t.Fatal(err)
	}
	Observe(AttemptResult{
		Lead: "sibling-a", Surface: "ImageIO:foo", Strategy: "bounds",
		Outcome: "hold", Evidence: evidence, Note: "primitive reached",
	})
	info, err := LeadWorkspaceForKey("sibling-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(info.RunTmpDir); err != nil {
		t.Fatalf("active lead run_tmp missing: %v", err)
	}
	if err := os.WriteFile(filepath.Join(info.RunTmpDir, "scratch.bin"), []byte("tmp"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := AddLeadWorkspaceFact("sibling-a", "ImageIO foo sibling lacks count floor before copy", "otool foo+0x44", []string{"sibling-b"}); err != nil {
		t.Fatal(err)
	}
	results := SearchLeadWorkspaces("foo count floor", 5)
	if len(results) != 1 || results[0].LeadKey != "sibling-a" {
		t.Fatalf("search results = %+v", results)
	}

	wall := "hard_wall:OOB read only; flag=commpage-user; failed=no attacker-controlled store; alternate=tried 2ch+groom; root_cause=load faults before store"
	Observe(AttemptResult{
		Lead: "sibling-a", Surface: "ImageIO:foo", Strategy: "bounds",
		Outcome: "rejected", Walled: true, Note: wall,
	})
	if _, err := os.Stat(info.RunTmpDir); !os.IsNotExist(err) {
		t.Fatalf("closed lead run_tmp still exists/stat err=%v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(info.EvidenceDir, "*proof.txt")); len(matches) != 1 {
		t.Fatalf("copied evidence matches = %v", matches)
	}
	var m LeadWorkspaceManifest
	b, err := os.ReadFile(info.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m.Status != "closed" || m.CloseReason == "" {
		t.Fatalf("manifest status=%q reason=%q", m.Status, m.CloseReason)
	}
	if len(m.Facts) != 1 || len(m.RelatedLeads) != 1 || m.RelatedLeads[0] != "sibling-b" {
		t.Fatalf("manifest facts/related = %+v / %+v", m.Facts, m.RelatedLeads)
	}
}

func TestWallEscalationClosesLeadWorkspace(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Setenv("APPLEWORM_WORKER", "cycle-2")

	OpenEscalation("lead-wall", "surface", "0x4141", "")
	info, err := EnsureLeadWorkspace(AttemptResult{Lead: "lead-wall", Surface: "surface"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(info.TmpDir, "large.tmp"), []byte("tmp"), 0o644); err != nil {
		t.Fatal(err)
	}
	wall := "hard_wall:primitive; flag=tcc; failed=no tccd write; alternate=tried spoofed bundle; root_cause=caller authz before write"
	if !WallEscalation("lead-wall", wall) {
		t.Fatal("WallEscalation should accept real hard wall")
	}
	if _, err := os.Stat(info.TmpDir); !os.IsNotExist(err) {
		t.Fatalf("tmp dir still exists/stat err=%v", err)
	}
}

func TestLeadWorkspaceLongKeyUsesBoundedDirAndPreservesManifestKey(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Setenv("APPLEWORM_WORKER", "cycle-long-key")

	longKey := "research-intel:" + strings.Repeat("webkit/browser/sandbox/conversion/", 18) + "trusted-count-leaf"
	info, err := LeadWorkspaceForKey(longKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := filepath.Base(info.Root); len(got) > leadWorkspaceDirComponentMax {
		t.Fatalf("workspace dir component too long: len=%d name=%q", len(got), got)
	}
	if filepath.Base(info.Root) == safeName(longKey) {
		t.Fatalf("long key should be hashed/truncated, got raw safe component")
	}
	if !strings.Contains(filepath.Base(info.Root), "--") {
		t.Fatalf("long key workspace dir should include hash suffix: %q", filepath.Base(info.Root))
	}
	again, err := LeadWorkspaceForKey(longKey)
	if err != nil {
		t.Fatal(err)
	}
	if again.Root != info.Root {
		t.Fatalf("long key workspace path not stable: %q != %q", again.Root, info.Root)
	}

	Observe(AttemptResult{
		Lead:     longKey,
		Surface:  "WebKit",
		Strategy: "conversion",
		Outcome:  "parsed",
		Note:     "long key preservation check",
	})
	var m LeadWorkspaceManifest
	b, err := os.ReadFile(info.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m.LeadKey != longKey {
		t.Fatalf("manifest lead_key lost full key: len=%d got=%q", len(m.LeadKey), m.LeadKey)
	}
	if m.Paths.Root != info.Root {
		t.Fatalf("manifest path root=%q, want %q", m.Paths.Root, info.Root)
	}
}

func TestLeadWorkspaceLifecycleSynchronizesExactYieldAlias(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })

	for _, key := range []string{"browser-webcontent", "yield:browser-webcontent", "browser-webcontent-sibling"} {
		Observe(AttemptResult{Lead: key, Surface: "WebContent", Outcome: "parsed"})
	}
	reason := "hard_wall:primitive=verify-vm;flag=not_applicable;failed=PRE_TARGET tart-vm;alternate=stage exact base;root_cause=base absent"
	if err := CloseLeadWorkspace("browser-webcontent", reason); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"browser-webcontent", "yield:browser-webcontent"} {
		info, _ := LeadWorkspaceForKey(key)
		m, ok := LeadDossierFor(info)
		if !ok || m.Status != "closed" || m.CloseReason != reason {
			t.Fatalf("close did not synchronize %q: %+v ok=%v", key, m, ok)
		}
	}
	sibling, _ := LeadWorkspaceForKey("browser-webcontent-sibling")
	if m, _ := LeadDossierFor(sibling); m.Status != "open" {
		t.Fatalf("unrelated sibling lifecycle changed: %+v", m)
	}

	if err := ReopenLeadWorkspace("yield:browser-webcontent", "resource delta"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"browser-webcontent", "yield:browser-webcontent"} {
		info, _ := LeadWorkspaceForKey(key)
		m, ok := LeadDossierFor(info)
		if !ok || m.Status != "open" || m.CloseReason != "" {
			t.Fatalf("reopen did not synchronize %q: %+v ok=%v", key, m, ok)
		}
	}
}

// TestLeadWorkspaceCoolsAfterConsecutivePreTargetHolds proves a lead that keeps
// stopping before the Apple target trigger is cooled off the STRUCTURED
// pre_target_blocked field (not note prose) once it passes the threshold, and that
// the cooldown is reversible the instant an attempt actually reaches the target.
func TestLeadWorkspaceCoolsAfterConsecutivePreTargetHolds(t *testing.T) {
	dir := t.TempDir()
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Setenv("APPLEWORM_WORKER", "cycle-1")

	ev := filepath.Join(dir, "blocker.txt")
	if err := os.WriteFile(ev, []byte("preflight blocker"), 0o644); err != nil {
		t.Fatal(err)
	}
	readStatus := func(lead string) LeadWorkspaceManifest {
		info, err := LeadWorkspaceForKey(lead)
		if err != nil {
			t.Fatal(err)
		}
		var m LeadWorkspaceManifest
		b, err := os.ReadFile(info.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	// Two reworded pre-target holds stay OPEN (below threshold): the reword must not
	// matter and two is not yet a stuck loop.
	notes := []string{"blocker A networkd absent", "blocker B reworded differently"}
	for _, n := range notes {
		Observe(AttemptResult{
			Lead: "necp-sim", Surface: "chain-upgrade", Strategy: "conv-lane",
			Outcome: "hold", Evidence: ev, Note: n,
			PreTargetBlocked: true, PreTargetBlockedSet: true,
		})
	}
	if m := readStatus("necp-sim"); !strings.EqualFold(m.Status, "open") {
		t.Fatalf("after 2 pre-target holds status=%q want open (counter=%d)", m.Status, m.ConsecutiveNoProgressHolds)
	}

	// Third consecutive pre-target hold (again reworded) crosses the threshold -> cooled.
	Observe(AttemptResult{
		Lead: "necp-sim", Surface: "chain-upgrade", Strategy: "conv-lane",
		Outcome: "hold", Evidence: ev, Note: "blocker C yet another wording",
		PreTargetBlocked: true, PreTargetBlockedSet: true,
	})
	if m := readStatus("necp-sim"); m.Status != leadStatusCooledNoProgress {
		t.Fatalf("after 3 pre-target holds status=%q want %q (counter=%d)", m.Status, leadStatusCooledNoProgress, m.ConsecutiveNoProgressHolds)
	} else if m.ConsecutiveNoProgressHolds != 3 {
		t.Fatalf("consecutive counter=%d want 3", m.ConsecutiveNoProgressHolds)
	} else if strings.TrimSpace(m.CoolReason) == "" {
		t.Fatal("cooled lead missing CoolReason")
	}

	// Opposite edge: an attempt that REACHES the target (pre_target_blocked false)
	// must reset the counter and re-open the lead -- the cooldown is a backoff, not a wall.
	Observe(AttemptResult{
		Lead: "necp-sim", Surface: "chain-upgrade", Strategy: "conv-lane",
		Outcome: "hold", Evidence: ev, Note: "reached target, primitive held",
	})
	if m := readStatus("necp-sim"); !strings.EqualFold(m.Status, "open") {
		t.Fatalf("after a target-reaching attempt status=%q want open (counter=%d)", m.Status, m.ConsecutiveNoProgressHolds)
	} else if m.ConsecutiveNoProgressHolds != 0 {
		t.Fatalf("counter=%d want 0 after progress", m.ConsecutiveNoProgressHolds)
	} else if strings.TrimSpace(m.CoolReason) != "" {
		t.Fatalf("CoolReason=%q want cleared after re-open", m.CoolReason)
	}
}

// TestProvenDuplicateClosesOnScopedSubmittedSurface locks the structural fix for the
// open-but-submitted recurring-waste class: a confirmed runtime WIN whose surface matches a
// SCOPED already-submitted ledger row must close the dossier so it stops re-scheduling, while a
// clean win and a win behind an UNSCOPED blanket token must both stay open.
func TestProvenDuplicateClosesOnScopedSubmittedSurface(t *testing.T) {
	dir := t.TempDir()
	// submitted_surfaces.json lives one directory ABOVE the learning store (data/).
	writeStandingProtectionLedgerForTest(t, filepath.Join(dir, "submitted_surfaces.json"),
		"submitted-surfaces", "keyboardservices textreplacement", "imageio")
	SetDataRoot(filepath.Join(dir, "learning"))
	t.Cleanup(func() { SetDataRoot("data/learning") })
	t.Setenv("APPLEWORM_WORKER", "cycle-dup")

	statusFor := func(t *testing.T, key string) (string, string) {
		t.Helper()
		info, err := LeadWorkspaceForKey(key)
		if err != nil {
			t.Fatal(err)
		}
		var m LeadWorkspaceManifest
		b, err := os.ReadFile(info.ManifestPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m.Status, m.CloseReason
	}

	// MUST close: leaked win on a SCOPED (multi-token) submitted-surface row.
	if err := RecordLeadWorkspace(AttemptResult{
		Lead: "ks-dup", Surface: "KeyboardServices TextReplacement",
		Strategy: "current-build-sipon-replay", Outcome: "leaked", Note: "fresh marker row",
	}, 0); err != nil {
		t.Fatal(err)
	}
	if st, reason := statusFor(t, "ks-dup"); st != "closed" || !strings.Contains(reason, "duplicate-submitted") {
		t.Fatalf("scoped proven duplicate not closed: status=%q reason=%q", st, reason)
	}

	// MUST NOT close (neighboring valid behavior): a leaked win on a clean, unmatched surface.
	if err := RecordLeadWorkspace(AttemptResult{
		Lead: "clean-win", Surface: "SomeOtherComponent:newLeaf",
		Strategy: "bounds", Outcome: "leaked", Note: "distinct victim bytes",
	}, 0); err != nil {
		t.Fatal(err)
	}
	if st, _ := statusFor(t, "clean-win"); st != "open" {
		t.Fatalf("clean proven win must stay open, got status=%q", st)
	}

	// MUST NOT close (distinct-primitive protection): a leaked win behind an UNSCOPED single-token
	// blanket row ("imageio") must NOT be closed -- it could be a structurally distinct new primitive.
	if err := RecordLeadWorkspace(AttemptResult{
		Lead: "imageio-distinct", Surface: "ImageIO:brandNewLeaf",
		Strategy: "distinct-primitive", Outcome: "leaked", Note: "new OOB write",
	}, 0); err != nil {
		t.Fatal(err)
	}
	if st, _ := statusFor(t, "imageio-distinct"); st != "open" {
		t.Fatalf("distinct primitive behind blanket token must stay open, got status=%q", st)
	}
}
