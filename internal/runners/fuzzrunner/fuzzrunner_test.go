package fuzzrunner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/hazcod/appleworm/internal/runners/huntlog"
	"github.com/hazcod/appleworm/internal/runners/pocrunner"
	"github.com/hazcod/appleworm/internal/types"
)

// mockPocRunner is a test double for pocrunner.Runner.
type mockPocRunner struct {
	called bool
	run    pocrunner.PocRun
	result pocrunner.PocResult
	err    error
}

func (m *mockPocRunner) Execute(ctx context.Context, run pocrunner.PocRun) (pocrunner.PocResult, error) {
	m.called = true
	m.run = run
	return m.result, m.err
}

// memoryLog is a huntlog.Log that keeps events in memory for assertions.
type memoryLog struct {
	events []huntlog.HuntEvent
}

func (m *memoryLog) Append(ctx context.Context, event huntlog.HuntEvent) error {
	m.events = append(m.events, event)
	return nil
}

func (m *memoryLog) AppendBatch(ctx context.Context, events []huntlog.HuntEvent) error {
	m.events = append(m.events, events...)
	return nil
}

func (m *memoryLog) ReadSince(seq int64) ([]huntlog.HuntEvent, error) {
	var out []huntlog.HuntEvent
	for _, e := range m.events {
		if e.Seq > seq {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *memoryLog) Project(name string, targetPath string) error { return nil }

func validTestAnchor() DisasmAnchor {
	return DisasmAnchor{
		Function:         "DecodeImageFrame",
		Offset:           16,
		TrustedField:     "count",
		MutationStrategy: "interesting32-le",
		CoverageTarget:   "CGDataProviderCopyData",
		ReplayOracle:     "appleworm-fuzz replay expects parsed-or-crashed with FZ marker",
		SeedSHA256:       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Surface:          "imageio-png",
	}
}

func TestRunnerRejectsBatchWithoutAnchor(t *testing.T) {
	mock := &mockPocRunner{}
	ml := &memoryLog{}
	cfg := config.VerificationConfig{Enabled: true, TargetHost: "127.0.0.1"}
	runner := NewLocalRunner(cfg, WithPocRunner(mock), WithHuntLog(ml))

	spec := FuzzBatchSpec{
		types.FuzzBatchSpec{Format: "png", BatchSize: 10, Round: 1},
		DisasmAnchor{}, // empty
	}

	res, err := runner.RunBatch(context.Background(), spec)
	if err != nil {
		t.Fatalf("RunBatch returned error: %v", err)
	}
	if res.Outcome != "rejected" {
		t.Fatalf("expected outcome rejected, got %q", res.Outcome)
	}
	if !contains(res.Detail, "missing disasm anchor") {
		t.Fatalf("expected missing anchor detail, got %q", res.Detail)
	}
	if mock.called {
		t.Fatal("poc runner should not have been called for rejected batch")
	}

	// A rejected batch still logs fuzz/started and fuzz/completed.
	foundStarted, foundCompleted := false, false
	for _, ev := range ml.events {
		switch ev.Type {
		case "fuzz/started":
			foundStarted = true
		case "fuzz/completed":
			foundCompleted = true
		}
	}
	if !foundStarted {
		t.Error("expected fuzz/started event for rejected batch")
	}
	if !foundCompleted {
		t.Error("expected fuzz/completed event for rejected batch")
	}
}

func TestNewLocalRunnerUsesConfiguredPocProvider(t *testing.T) {
	cfg := config.VerificationConfig{Enabled: true, Provider: "tart"}
	runner := NewLocalRunner(cfg)
	lr, ok := runner.(*localRunner)
	if !ok {
		t.Fatalf("NewLocalRunner returned %T, want *localRunner", runner)
	}
	if _, ok := lr.pocRunner.(*pocrunner.TartRunner); !ok {
		t.Fatalf("configured fuzz runner poc provider=%T, want Tart provider", lr.pocRunner)
	}
}

func TestRunnerAcceptsBatchWithAnchor(t *testing.T) {
	mock := &mockPocRunner{
		result: pocrunner.PocResult{
			Observation: &types.Observation{
				Outcome:       types.OutcomeParsed,
				TriggerStdout: "FZ c00000.png\nFZ c00001.png\nDONE\n",
			},
		},
	}
	ml := &memoryLog{}
	cfg := config.VerificationConfig{Enabled: true, TargetHost: "127.0.0.1"}
	runner := NewLocalRunner(cfg, WithPocRunner(mock), WithHuntLog(ml))

	spec := FuzzBatchSpec{
		types.FuzzBatchSpec{Format: "png", BatchSize: 10, Round: 1},
		validTestAnchor(),
	}

	res, err := runner.RunBatch(context.Background(), spec)
	if err != nil {
		t.Fatalf("RunBatch returned error: %v", err)
	}
	if res.Outcome == "rejected" {
		t.Fatalf("expected batch to run, got rejected: %s", res.Detail)
	}
	if !mock.called {
		t.Fatal("poc runner should have been called")
	}
	if len(mock.run.PocFiles) == 0 {
		t.Fatal("expected poc files in run")
	}
	if _, ok := mock.run.PocFiles["harness.c"]; !ok {
		t.Fatal("expected harness.c in poc files")
	}
	if res.Executed != 2 {
		t.Fatalf("expected executed=2, got %d", res.Executed)
	}
}

func TestCoverageGateFlagsExecutedZero(t *testing.T) {
	mock := &mockPocRunner{
		result: pocrunner.PocResult{
			Observation: &types.Observation{
				Outcome:       types.OutcomeInfraErr,
				TriggerStdout: "",
			},
		},
	}
	cfg := config.VerificationConfig{Enabled: true, TargetHost: "127.0.0.1"}
	runner := NewLocalRunner(cfg, WithPocRunner(mock))

	spec := FuzzBatchSpec{
		types.FuzzBatchSpec{Format: "png", BatchSize: 10, Round: 1},
		validTestAnchor(),
	}

	res, err := runner.RunBatch(context.Background(), spec)
	if err != nil {
		t.Fatalf("RunBatch returned error: %v", err)
	}
	if res.Executed != 0 {
		t.Fatalf("expected executed=0, got %d", res.Executed)
	}
	if !contains(res.Detail, "coverage_target_missed") {
		t.Fatalf("expected coverage_target_missed flag, got %q", res.Detail)
	}
}

func TestAnchorGateRejectsSpecificMissingFields(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", t.TempDir())
	tests := []struct {
		name   string
		mutate func(*DisasmAnchor)
		want   string
	}{
		{"function missing", func(a *DisasmAnchor) { a.Function = "" }, "Function"},
		{"field missing", func(a *DisasmAnchor) { a.TrustedField = "" }, "TrustedField"},
		{"strategy missing", func(a *DisasmAnchor) { a.MutationStrategy = "" }, "MutationStrategy"},
		{"coverage missing", func(a *DisasmAnchor) { a.CoverageTarget = "" }, "CoverageTarget"},
		{"oracle missing", func(a *DisasmAnchor) { a.ReplayOracle = "" }, "ReplayOracle"},
		{"seed hash missing", func(a *DisasmAnchor) { a.SeedSHA256 = "" }, "SeedSHA256"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			anchor := validTestAnchor()
			tc.mutate(&anchor)
			err := AnchorGate(PreExecuteEvent{Event{Spec: FuzzBatchSpec{FuzzBatchSpec: types.FuzzBatchSpec{}, DisasmAnchor: anchor}}})
			if err == nil {
				t.Fatal("expected error")
			}
			if !contains(err.Error(), tc.want) {
				t.Fatalf("expected error to mention %q, got %q", tc.want, err.Error())
			}
		})
	}
}

func TestDispatcherInvokesListenersInOrder(t *testing.T) {
	d := NewDispatcher()
	var order []string
	d.On(EventPreExecute, func(ev interface{}) error {
		order = append(order, "a")
		return nil
	})
	d.On(EventPreExecute, func(ev interface{}) error {
		order = append(order, "b")
		return nil
	})
	if err := d.Dispatch(PreExecuteEvent{}); err != nil {
		t.Fatalf("dispatch error: %v", err)
	}
	if len(order) != 2 || order[0] != "a" || order[1] != "b" {
		t.Fatalf("expected ordered listeners, got %v", order)
	}
}

func TestBuildWitnessCorpusDeterministic(t *testing.T) {
	witness := []byte("PXR-USDCmagic!XXXXrest-of-bytes")
	fields := []types.WitnessField{{Offset: 16, Length: 4, Endian: "le", Hint: "count"}}
	c1 := BuildWitnessCorpus(witness, fields, 12, 10, rand.New(rand.NewSource(1)))
	c2 := BuildWitnessCorpus(witness, fields, 12, 10, rand.New(rand.NewSource(1)))
	if len(c1) != len(c2) {
		t.Fatalf("corpus lengths differ")
	}
	for i := range c1 {
		if string(c1[i]) != string(c2[i]) {
			t.Fatalf("sample %d differs", i)
		}
	}
}

func TestFuzzFormatsSorted(t *testing.T) {
	formats := FuzzFormats()
	if len(formats) == 0 {
		t.Fatal("expected formats")
	}
	for i := 1; i < len(formats); i++ {
		if formats[i] < formats[i-1] {
			t.Fatalf("formats not sorted: %v", formats)
		}
	}
}

func TestRecordMissingAnchorWritesProjectMemory(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", "")
	dir := t.TempDir()
	origDir, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(origDir)

	recordMissingAnchor("imageio-png", "missing Function")
	path := filepath.Join("memory-snapshot", "project_imageio-png_disasm_anchor.md")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected project memory file: %v", err)
	}
	body, _ := os.ReadFile(path)
	if !contains(string(body), "REJECTED") {
		t.Fatalf("expected REJECTED marker in project memory, got %q", body)
	}
}

func TestRecordMissingAnchorAnchorsNestedWorkingDirectoryAtCheckoutRoot(t *testing.T) {
	t.Setenv("APPLEWORM_ROOT", "")
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module github.com/hazcod/appleworm\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	nested := filepath.Join(root, "internal", "runners", "fuzzrunner")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatalf("mkdir nested cwd: %v", err)
	}
	origDir, _ := os.Getwd()
	if err := os.Chdir(nested); err != nil {
		t.Fatalf("chdir nested cwd: %v", err)
	}
	defer os.Chdir(origDir)

	recordMissingAnchor("imageio-png", "missing Function")

	want := filepath.Join(root, "memory-snapshot", "project_imageio-png_disasm_anchor.md")
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("expected root project memory file: %v", err)
	}
	wrong := filepath.Join(nested, "memory-snapshot", "project_imageio-png_disasm_anchor.md")
	if _, err := os.Stat(wrong); !os.IsNotExist(err) {
		t.Fatalf("nested cwd memory stub exists: err=%v", err)
	}
}

func contains(s, substr string) bool {
	return len(substr) > 0 && len(s) >= len(substr) && (s == substr || len(s) > 0 && containsInternal(s, substr))
}

func containsInternal(s, substr string) bool {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestWitnessMutationProducesPocFiles(t *testing.T) {
	witness := []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10}
	mock := &mockPocRunner{
		result: pocrunner.PocResult{
			Observation: &types.Observation{
				Outcome:       types.OutcomeParsed,
				TriggerStdout: "FZ w00000.png\nDONE\n",
			},
		},
	}
	cfg := config.VerificationConfig{Enabled: true, TargetHost: "127.0.0.1"}
	runner := NewLocalRunner(cfg, WithPocRunner(mock))

	spec := FuzzBatchSpec{
		types.FuzzBatchSpec{
			Format:    "png",
			BatchSize: 4,
			Round:     1,
			WitnessFiles: []types.WitnessFile{{
				Name:         "witness.png",
				ContentB64:   base64.StdEncoding.EncodeToString(witness),
				Fields:       []types.WitnessField{{Offset: 8, Length: 4, Endian: "le", Hint: "count"}},
				PreserveLead: 4,
			}},
		},
		validTestAnchor(),
	}

	_, err := runner.RunBatch(context.Background(), spec)
	if err != nil {
		t.Fatalf("RunBatch returned error: %v", err)
	}
	if !mock.called {
		t.Fatal("poc runner not called")
	}
	// The witness should produce at least one mutated poc file (w*.png) in the run.
	found := false
	for name := range mock.run.PocFiles {
		if len(name) >= 2 && name[:1] == "w" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected witness-derived poc file (w*.png) in run, got %v", mock.run.PocFiles)
	}
}

func TestFuzzEventPayloadJSON(t *testing.T) {
	payload := huntlog.FuzzPayload{
		Format:           "png",
		Surface:          "imageio-png",
		AnchorFunction:   "DecodeImageFrame",
		AnchorOffset:     16,
		TrustedField:     "count",
		MutationStrategy: "interesting32-le",
		CoverageTarget:   "CGDataProviderCopyData",
		ReplayOracle:     "appleworm-fuzz replay",
		SeedSHA256:       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Outcome:          "parsed",
		Executed:         42,
		CrashSignature:   "abc123",
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded huntlog.FuzzPayload
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Format != "png" ||
		decoded.Outcome != "parsed" ||
		decoded.Executed != 42 ||
		decoded.CoverageTarget != "CGDataProviderCopyData" ||
		decoded.ReplayOracle != "appleworm-fuzz replay" ||
		decoded.SeedSHA256 == "" ||
		decoded.CrashSignature != "abc123" {
		t.Fatalf("payload round-trip failed: %+v", decoded)
	}
}

func TestSubmittedFunctionUsesExactAlias(t *testing.T) {
	known := TriageCrashSignature("CompressedInterleave4 + 0x20", "0x12340000")
	if known.Class != "known_submitted" {
		t.Fatalf("expected exact submitted alias, got %+v", known)
	}
	nearMiss := TriageCrashSignature("NotCompressedInterleave4", "0x12340000")
	if nearMiss.Class == "known_submitted" {
		t.Fatalf("substring-only match must not suppress a different function: %+v", nearMiss)
	}
}

func TestStructuredCrashSignatureDedupe(t *testing.T) {
	dir := t.TempDir()
	origDir, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origDir)

	ips := `{"threads":[{"triggered":true,"frames":[{"image":"ImageIO","symbol":"DecodeImageFrame + 12"},{"image":"CoreGraphics","symbol":"CGDataProviderCopyData"}]}]}`
	sig := buildCrashSignature("png", validTestAnchor(), "26A999", "QuickLookThumbnailing", "DecodeImageFrame + 12", "0x12340000", ips, "crasher-bytes")
	if sig.ID() == "" || sig.FARClass != "nonzero" || len(sig.TopFrames) != 2 {
		t.Fatalf("bad signature: %+v", sig)
	}
	if !fuzzCrashIsNew(sig) {
		t.Fatal("first sighting must be new")
	}
	if fuzzCrashIsNew(sig) {
		t.Fatal("second sighting must dedupe")
	}
	sameCrashDifferentInput := sig
	sameCrashDifferentInput.CrasherSHA256 = "different-input-hash"
	if fuzzCrashIsNew(sameCrashDifferentInput) {
		t.Fatal("different crasher bytes must not bypass structured crash dedupe")
	}
	sig.TargetBuild = "26A1000"
	if !fuzzCrashIsNew(sig) {
		t.Fatal("different target build must be a different structured signature")
	}
}
