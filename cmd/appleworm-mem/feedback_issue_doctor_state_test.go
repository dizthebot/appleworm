package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// chdirForDoctorStateTest isolates the relative data/ paths the doctor-state resolver reads.
func chdirForDoctorStateTest(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })
	return dir
}

func stubLiveDoctorForStateTest(t *testing.T, out []byte, err error) *bool {
	t.Helper()
	called := false
	orig := feedbackIssueRunLiveDoctor
	feedbackIssueRunLiveDoctor = func(time.Duration) ([]byte, error) {
		called = true
		return out, err
	}
	t.Cleanup(func() { feedbackIssueRunLiveDoctor = orig })
	return &called
}

func TestFeedbackIssueCurrentDoctorStateUsesCompleteDoctorLaneSnapshot(t *testing.T) {
	dir := chdirForDoctorStateTest(t)
	writeSelfAuditSummaryForTest(t, filepath.Join(dir, "data", "self_audit_summary.json"),
		"HEALTH WARN | cyc 3\nWARN:appleworm-mem doctor WARN: [WARN] runtime source dirty — 1 dirty file; [WARN] appleworm-mem binary/source parity — binary=aaa source=bbb\n")
	writeTestFile(t, filepath.Join(dir, "data", "learning", "doctor_latest.json"), fmt.Sprintf(`{"version":1,"generated_unix":%d,"lanes":[
{"label":"runtime source dirty","status":"WARN","detail":"1 dirty file"},
{"label":"appleworm-mem binary/source parity","status":"WARN","detail":"binary=aaa source=bbb"},
{"label":"Apple CVE lifecycle queue","status":"PASS","detail":"rows=1"}]}`, time.Now().Unix()))
	liveCalled := stubLiveDoctorForStateTest(t, nil, context.DeadlineExceeded)

	labels, _, ok := feedbackIssueCurrentDoctorState()
	if !ok {
		t.Fatal("fresh complete doctor lane snapshot rejected")
	}
	for _, want := range []string{"runtime source dirty", "appleworm-mem binary/source parity"} {
		if !labels[normalizedFeedbackIssueText(want)] {
			t.Fatalf("snapshot WARN lane %q missing, so its open issue would read as resolved: %+v", want, labels)
		}
	}
	if labels[normalizedFeedbackIssueText("Apple CVE lifecycle queue")] {
		t.Fatalf("snapshot PASS lane reported active: %+v", labels)
	}
	if *liveCalled {
		t.Fatal("complete doctor lane snapshot still spawned a live doctor probe")
	}
}

func TestDoctorLaneSnapshotWriterRoundTripsAndExpires(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "learning", "doctor_latest.json")
	lanes := []doctorLaneResult{
		{Label: "appleworm-mem binary/source parity", Status: "WARN", Detail: "binary=aaa source=bbb"},
		{Label: "Tart VM health", Status: "WARN", Detail: "guest-readiness transient: boot slow"},
		{Label: "Apple CVE lifecycle queue", Status: "PASS", Detail: "rows=1"},
	}
	if err := writeDoctorLaneSnapshot(path, lanes, time.Now()); err != nil {
		t.Fatal(err)
	}
	labels, deploySafe, ok := feedbackIssueDoctorSnapshotState(path, 30*time.Minute)
	if !ok {
		t.Fatal("fresh doctor lane snapshot rejected")
	}
	if len(labels) != 2 || !labels[normalizedFeedbackIssueText("appleworm-mem binary/source parity")] || !labels[feedbackIssueTartVMHealthLabel] {
		t.Fatalf("snapshot labels = %+v, want exactly the two WARN lanes", labels)
	}
	if !deploySafe[feedbackIssueTartVMHealthLabel] {
		t.Fatalf("deploy-safe Tart VM WARN lost through the snapshot: %+v", deploySafe)
	}
	if err := writeDoctorLaneSnapshot(path, lanes, time.Now().Add(-45*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := feedbackIssueDoctorSnapshotState(path, 30*time.Minute); ok {
		t.Fatal("doctor lane snapshot older than the freshness window was trusted")
	}
}

func TestFeedbackIssueCurrentDoctorStateLossyMirrorWithoutCompleteDoctorIsUnknown(t *testing.T) {
	for name, summary := range map[string]string{
		"bundled WARN line names only its first lane": "HEALTH WARN | cyc 3\nWARN:appleworm-mem doctor WARN: [WARN] runtime source dirty — 1 dirty file; [WARN] appleworm-mem binary/source parity — binary=aaa source=bbb\n",
		"FAIL line hides every WARN lane":             "HEALTH CRIT | cyc 3\nCRIT:appleworm-mem doctor FAIL: [FAIL] live hunter singleton — 0 pid(s)\n",
		"incomplete probe names no lane":              "HEALTH WARN | cyc 3\nWARN:appleworm-mem doctor probe timed out (transient-infra); no failed check observed, so this is not doctor FAIL\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := chdirForDoctorStateTest(t)
			writeSelfAuditSummaryForTest(t, filepath.Join(dir, "data", "self_audit_summary.json"), summary)
			stubLiveDoctorForStateTest(t, nil, context.DeadlineExceeded)

			if labels, _, ok := feedbackIssueCurrentDoctorState(); ok {
				t.Fatalf("prose doctor mirror treated as the complete lane set: %+v", labels)
			}
		})
	}
}

func TestFeedbackIssueLiveDoctorStateRejectsKilledPartialProbe(t *testing.T) {
	stubLiveDoctorForStateTest(t, []byte("[PASS] data dir writable — data/learning\n[WARN] runtime source dirty — 1 dirty file\n"), context.DeadlineExceeded)

	if labels, _, ok := feedbackIssueLiveDoctorState(time.Second); ok {
		t.Fatalf("killed doctor probe claimed a complete lane set from its first lines: %+v", labels)
	}
}

func TestFeedbackIssueRunLiveDoctorReportsDeadlineForKilledProbe(t *testing.T) {
	script := filepath.Join(t.TempDir(), "slow-doctor")
	writeTestFile(t, script, "#!/bin/sh\necho '[WARN] runtime source dirty — 1 dirty file'\nexec sleep 5\n")
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	origArg0 := os.Args[0]
	os.Args[0] = script
	t.Cleanup(func() { os.Args[0] = origArg0 })

	out, err := feedbackIssueRunLiveDoctor(300 * time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("killed live doctor err = %v, want context.DeadlineExceeded", err)
	}
	if !strings.Contains(string(out), "[WARN] runtime source dirty") {
		t.Fatalf("partial live doctor output lost: %q", out)
	}
}
