package fuzzrunner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/hazcod/appleworm/internal/huntstrategy"
	"github.com/hazcod/appleworm/internal/runners/huntlog"
	"github.com/hazcod/appleworm/internal/runners/pocrunner"
	"github.com/hazcod/appleworm/internal/runners/shared"
	"github.com/hazcod/appleworm/internal/types"
)

// localRunner executes fuzz batches against a configured target host.
type localRunner struct {
	cfg        config.VerificationConfig
	dispatcher *Dispatcher
	pocRunner  pocrunner.Runner
	huntLog    huntlog.Log
}

// Option configures a localRunner.
type Option func(*localRunner)

// WithPocRunner injects a pocrunner.Runner. Used in tests to avoid real target
// execution.
func WithPocRunner(r pocrunner.Runner) Option {
	return func(lr *localRunner) { lr.pocRunner = r }
}

// WithHuntLog injects a huntlog.Log. Used in tests to capture logged events.
func WithHuntLog(l huntlog.Log) Option {
	return func(lr *localRunner) { lr.huntLog = l }
}

// WithDispatcher injects a Dispatcher. Used in tests to attach spy listeners.
func WithDispatcher(d *Dispatcher) Option {
	return func(lr *localRunner) { lr.dispatcher = d }
}

// NewLocalRunner returns a Runner backed by local/SSH execution against the
// configured target. It registers the default policy listeners (anchor gate,
// coverage gate) so callers get identical behavior whether they use the activity
// wrapper or the CLI.
func NewLocalRunner(cfg config.VerificationConfig, opts ...Option) Runner {
	r := &localRunner{cfg: cfg}
	for _, opt := range opts {
		opt(r)
	}
	if r.pocRunner == nil {
		r.pocRunner = pocrunner.NewRunner(cfg)
	}
	if r.huntLog == nil {
		logPath := cfg.HuntLogPath
		if logPath == "" {
			logPath = "data/hunt_events.jsonl"
		}
		if hl, err := huntlog.Open(logPath); err == nil {
			r.huntLog = hl
		} else {
			log.Printf("fuzzrunner: hunt log open failed (%s): %v", logPath, err)
		}
	}
	if r.dispatcher == nil {
		d := NewDispatcher()
		d.On(EventPreExecute, AnchorGate)
		d.On(EventPostExecute, CoverageGate)
		r.dispatcher = d
	}
	return r
}

// RunBatch generates one mutated batch for a format family and runs it through
// the real Apple parser on the target. It is the volume engine the loop was
// missing: instead of one synthesized PoC per CVE lead, it pushes BatchSize
// structure-aware mutations of a valid seed through the shipping decoder in a
// single isolated child process.
func (r *localRunner) RunBatch(ctx context.Context, spec FuzzBatchSpec) (FuzzBatchResult, error) {
	res := FuzzBatchResult{types.FuzzBatchResult{Format: spec.Format}}

	r.appendFuzzEvent(ctx, spec, huntlog.FuzzStarted, &res)

	// Pre-execute listeners can abort the batch (e.g. missing disasm anchor).
	if err := r.dispatcher.Dispatch(PreExecuteEvent{Event: Event{Type: EventPreExecute, Spec: spec}}); err != nil {
		res.Outcome = string(types.OutcomeRejected)
		res.Detail = err.Error()
		r.appendFuzzEvent(ctx, spec, huntlog.FuzzCompleted, &res)
		return res, nil
	}

	fam, ok := FuzzFamilies[spec.Format]
	if !ok {
		res.Detail = "unknown fuzz format: " + spec.Format
		r.appendFuzzEvent(ctx, spec, huntlog.FuzzCompleted, &res)
		return res, nil
	}
	if spec.BatchSize <= 0 {
		spec.BatchSize = 1500
	}
	// Deterministic-per-batch RNG: round number + a per-format offset so two formats
	// fuzzing the same round explore different streams.
	rng := newRand(spec.Round*1_000_003 + int64(fnv(spec.Format)))

	seeds := fam.Seeds()
	poc := map[string]string{fam.HarnessName: fam.HarnessSrc}

	// Witness-driven corpus: symbolic/concolic violation witnesses seed
	// structure-preserving mutations of the disasm-anchored trusted field(s).
	witnessNames := map[string]bool{}
	witnessIdx := 0
	if len(spec.WitnessFiles) > 0 {
		witnessBudget := spec.BatchSize / 2
		perWitness := witnessBudget / len(spec.WitnessFiles)
		if perWitness < 1 {
			perWitness = 1
		}
		for _, wf := range spec.WitnessFiles {
			raw, err := base64.StdEncoding.DecodeString(wf.ContentB64)
			if err != nil {
				log.Printf("fuzzrunner: witness decode failed name=%s err=%v", wf.Name, err)
				continue
			}
			corpus := BuildWitnessCorpus(raw, wf.Fields, wf.PreserveLead, perWitness, rng)
			for _, sample := range corpus {
				name := fmt.Sprintf("w%05d.%s", witnessIdx, fam.Ext)
				poc[name] = string(sample)
				witnessNames[name] = true
				witnessIdx++
			}
		}
	}

	// Random exploration seeds fill the rest of the batch.
	randomCount := spec.BatchSize - witnessIdx
	if randomCount < 0 {
		randomCount = 0
	}
	for i := 0; i < randomCount; i++ {
		seed := seeds[rng.Intn(len(seeds))]
		var mutated []byte
		if fam.Text {
			mutated = MutateText([]byte(seed), rng)
		} else {
			mutated = MutateBinary([]byte(seed), rng)
		}
		poc[fmt.Sprintf("c%05d.%s", i, fam.Ext)] = string(mutated)
	}

	// Positive-control seeds: KNOWN crashers run UNMUTATED.
	controlNames := map[string]bool{}
	for ci, cs := range fam.Controls() {
		name := fmt.Sprintf("ctl%03d.%s", ci, fam.Ext)
		poc[name] = cs
		controlNames[name] = true
	}

	vspec := types.VerifySpec{
		PocFiles:       poc,
		Trigger:        fmt.Sprintf("./harness *.%s", fam.Ext),
		SemanticOracle: spec.DisasmAnchor.SemanticOracle,
		ReadbackOracle: spec.DisasmAnchor.ReadbackOracle,
		WaitSeconds:    3,
		ScratchSubdir:  "fuzz-" + spec.Format,
	}
	if len(spec.WitnessFiles) > 0 {
		vspec.WitnessFiles = make(map[string]string, len(spec.WitnessFiles))
		for _, wf := range spec.WitnessFiles {
			vspec.WitnessFiles[wf.Name] = wf.ContentB64
		}
	}

	// Emit the execute event so listeners can observe the trigger script.
	triggerScript := fmt.Sprintf("cd fuzz-%s && ./harness *.%s", spec.Format, fam.Ext)
	r.dispatcher.Dispatch(ExecuteEvent{Event: Event{Type: EventExecute, Spec: spec}, TriggerScript: triggerScript})

	// Run the batch through the pocrunner seam.
	run := pocrunner.PocRunFromVerifySpec(vspec, r.cfg)
	pocRes, err := r.pocRunner.Execute(ctx, run)
	if err != nil {
		res.Detail = "verify error: " + err.Error()
		r.appendFuzzEvent(ctx, spec, huntlog.FuzzCompleted, &res)
		return res, nil
	}

	obs := pocRes.Observation
	if obs == nil {
		res.Detail = "no observation; " + pocRes.Detail
		r.appendFuzzEvent(ctx, spec, huntlog.FuzzCompleted, &res)
		return res, nil
	}
	res.Outcome = string(obs.Outcome)
	res.Executed = strings.Count(obs.TriggerStdout, "FZ ")
	res.CrasherName = LastFuzzInput(obs.TriggerStdout)
	res.FaultingFn = obs.FaultingFn
	res.FAR = obs.FAR
	res.NewReports = obs.NewReports
	res.VictimProcName = pocRes.VictimProcName

	if obs.Outcome != types.OutcomeCrashed {
		res.Detail = fmt.Sprintf("executed=%d outcome=%s; verify_detail=%q; out=%q",
			res.Executed, res.Outcome, pocRes.Detail, Tail(obs.TriggerStdout, 400))
		if res.Outcome != string(types.OutcomeInfraErr) && res.Executed > 0 {
			huntstrategy.RecordCoverage("fuzz:"+spec.Format, res.Outcome, false, fmt.Sprintf("executed=%d", res.Executed))
		}
		log.Printf("fuzzrunner: batch result format=%s outcome=%s executed=%d detail=%q",
			spec.Format, res.Outcome, res.Executed, res.Detail)
		r.dispatcher.Dispatch(PostExecuteEvent{Event: Event{Type: EventPostExecute, Spec: spec}, Result: &res})
		r.appendFuzzEvent(ctx, spec, huntlog.FuzzCompleted, &res)
		r.dispatcher.Dispatch(ResultEvent{Event: Event{Type: EventResult, Spec: spec}, Result: res})
		return res, nil
	}

	res.Crashed = true
	if controlNames[res.CrasherName] {
		huntstrategy.RecordCoverage("fuzz:"+spec.Format, "control_ok", false, "known-crasher seed fired; harness validated")
		log.Printf("fuzzrunner: positive-control PASS format=%s control=%s", spec.Format, res.CrasherName)
		res.Detail = "positive-control crash (known submitted seed); harness validated, not reported as new"
		res.Crashed = false
		r.dispatcher.Dispatch(PostExecuteEvent{Event: Event{Type: EventPostExecute, Spec: spec}, Result: &res})
		r.appendFuzzEvent(ctx, spec, huntlog.FuzzCompleted, &res)
		r.dispatcher.Dispatch(ResultEvent{Event: Event{Type: EventResult, Spec: spec}, Result: res})
		return res, nil
	}

	// Gate-0 triage.
	triage := TriageCrashSignature(res.FaultingFn, obs.FAR)
	res.Detail = triage.Class + ": " + triage.Reason
	huntstrategy.RecordCoverage("fuzz:"+spec.Format, triage.Class, triage.Surfaceable, orNA(res.FaultingFn))

	crasherBody := ""
	if body, ok := poc[res.CrasherName]; ok && res.CrasherName != "" {
		crasherBody = body
	}
	signature := buildCrashSignature(spec.Format, spec.DisasmAnchor, run.TargetBuild, res.VictimProcName, res.FaultingFn, obs.FAR, obs.IPSText, crasherBody)
	res.CrashSignature = signature.ID()
	saved := filepath.Join("data", "fuzz-crashes", spec.Format, sanitizeKey(triage.Class+"-"+res.CrashSignature))
	_ = os.MkdirAll(saved, 0o700)
	if crasherBody != "" {
		_ = shared.SecureWriteFile(filepath.Join(saved, "crasher."+fam.Ext), []byte(crasherBody))
	}
	if obs.IPSText != "" {
		_ = shared.SecureWriteFile(filepath.Join(saved, "report.ips.txt"), []byte(obs.IPSText))
	}
	_ = shared.SecureWriteFile(filepath.Join(saved, "trigger.txt"), []byte(Tail(obs.TriggerStdout, 4000)))
	res.SavedDir = saved

	if !triage.Surfaceable {
		log.Printf("fuzzrunner: crash triaged out format=%s class=%s fn=%s far=%s reason=%s",
			spec.Format, triage.Class, orNA(res.FaultingFn), orNA(obs.FAR), triage.Reason)
		r.dispatcher.Dispatch(PostExecuteEvent{Event: Event{Type: EventPostExecute, Spec: spec}, Result: &res})
		r.appendFuzzEvent(ctx, spec, huntlog.FuzzCompleted, &res)
		r.appendArtifactEvent(ctx, spec, saved)
		r.dispatcher.Dispatch(ResultEvent{Event: Event{Type: EventResult, Spec: spec}, Result: res})
		return res, nil
	}

	if fuzzCrashIsNew(signature) {
		res.Finding = fmt.Sprintf(
			"FUZZ CRASH CANDIDATE [%s — %s]: %s parser (%s) — faulting fn %s, FAR %s, mutated input %s. Crasher+report saved at %s. %s",
			triage.Class, triage.Tier, fam.Label, strings.ToUpper(spec.Format), orNA(res.FaultingFn), orNA(obs.FAR), res.CrasherName, saved, triage.Reason)
	} else {
		res.Detail = "crash signature already reported: " + res.CrashSignature
	}

	r.dispatcher.Dispatch(PostExecuteEvent{Event: Event{Type: EventPostExecute, Spec: spec}, Result: &res})
	r.appendFuzzEvent(ctx, spec, huntlog.FuzzCompleted, &res)
	r.appendArtifactEvent(ctx, spec, saved)
	r.dispatcher.Dispatch(ResultEvent{Event: Event{Type: EventResult, Spec: spec}, Result: res})
	return res, nil
}

// appendFuzzEvent writes a fuzz/started or fuzz/completed event. Errors are
// logged but never abort the batch, because the log is observational.
func (r *localRunner) appendFuzzEvent(ctx context.Context, spec FuzzBatchSpec, et huntlog.EventType, res *FuzzBatchResult) {
	if r.huntLog == nil {
		return
	}
	payload := huntlog.FuzzPayload{
		Format:           spec.Format,
		Surface:          spec.DisasmAnchor.Surface,
		AnchorFunction:   spec.DisasmAnchor.Function,
		AnchorOffset:     spec.DisasmAnchor.Offset,
		TrustedField:     spec.DisasmAnchor.TrustedField,
		MutationStrategy: spec.DisasmAnchor.MutationStrategy,
		CoverageTarget:   spec.DisasmAnchor.CoverageTarget,
		ReplayOracle:     spec.DisasmAnchor.ReplayOracle,
		SemanticOracle:   spec.DisasmAnchor.SemanticOracle,
		ReadbackOracle:   spec.DisasmAnchor.ReadbackOracle,
		SeedSHA256:       spec.DisasmAnchor.SeedSHA256,
		Outcome:          res.Outcome,
		Executed:         res.Executed,
		Crashed:          res.Crashed,
		CrasherName:      res.CrasherName,
		FaultingFn:       res.FaultingFn,
		FAR:              res.FAR,
		VictimProcName:   res.VictimProcName,
		CrashSignature:   res.CrashSignature,
		Detail:           res.Detail,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		log.Printf("fuzzrunner: marshal fuzz event: %v", err)
		return
	}
	if err := r.huntLog.Append(ctx, huntlog.HuntEvent{Type: string(et), Payload: b}); err != nil {
		log.Printf("fuzzrunner: append %s event: %v", et, err)
	}
}

// appendArtifactEvent writes an artifact/recorded event for a captured crash dir.
func (r *localRunner) appendArtifactEvent(ctx context.Context, spec FuzzBatchSpec, path string) {
	if r.huntLog == nil {
		return
	}
	artifactID := spec.DisasmAnchor.Surface + ":" + spec.Format + ":" + filepath.Base(path)
	if artifactID == ":::" {
		artifactID = spec.Format + ":" + filepath.Base(path)
	}
	payload, _ := json.Marshal(huntlog.ArtifactPayload{
		ArtifactID: artifactID,
		RunID:      spec.Format,
		Type:       "fuzz_crasher",
		Path:       path,
	})
	if err := r.huntLog.Append(ctx, huntlog.HuntEvent{Type: string(huntlog.ArtifactRecorded), Payload: payload}); err != nil {
		log.Printf("fuzzrunner: append artifact event: %v", err)
	}
}
