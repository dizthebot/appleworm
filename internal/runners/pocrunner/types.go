package pocrunner

import (
	"context"
	"log"

	"github.com/hazcod/appleworm/internal/config"
	"github.com/hazcod/appleworm/internal/types"
)

// PocRun is a self-contained PoC execution request.
type PocRun struct {
	RunID                   string            `json:"run_id"`
	TargetBuild             string            `json:"target_build"`
	TargetHost              string            `json:"target_host"`
	TargetUser              string            `json:"target_user"`
	SSHKeyPath              string            `json:"ssh_key_path"`
	ScratchDir              string            `json:"scratch_dir"`
	ScratchSubdir           string            `json:"scratch_subdir"`
	CrashDir                string            `json:"crash_dir"`
	PocFiles                map[string]string `json:"poc_files"`
	Setup                   []string          `json:"setup"`
	Trigger                 string            `json:"trigger"`
	ExpectedCrashSubstr     string            `json:"expected_crash_substr"`
	ExpectedVictimProcNames []string          `json:"expected_victim_proc_names"`
	SemanticOracle          string            `json:"semantic_oracle,omitempty"`
	ReadbackOracle          string            `json:"readback_oracle,omitempty"`
	WaitSeconds             int               `json:"wait_seconds"`
	TriggerCapSeconds       int               `json:"trigger_cap_seconds"`
	SIPRequired             bool              `json:"sip_required"`
	ConnectSec              int               `json:"connect_sec"`
	// SIPCheckOverride is test-only. When non-nil it forces the SIP gate result
	// without executing csrutil.
	SIPCheckOverride *bool `json:"-"`
	// LoadCeilingOverride is test-only. When non-nil it overrides the production
	// verify_load_ceiling tuning threshold.
	LoadCeilingOverride *float64 `json:"-"`
}

// PocResult reports the outcome of a PoC run. Fields are intentionally
// orthogonal: exit state, crash state, gate state, and raw artifacts can all
// be inspected independently.
type PocResult struct {
	ExitCode        *int               `json:"exit_code,omitempty"`
	Signal          *string            `json:"signal,omitempty"`
	TimedOut        bool               `json:"timed_out"`
	Crashed         bool               `json:"crashed"`
	CrashReportPath string             `json:"crash_report_path"`
	VictimProcName  string             `json:"victim_proc_name"`
	Gate0Status     string             `json:"gate0_status"`
	RawLog          string             `json:"trigger_stdout"`
	Detail          string             `json:"detail"`
	Verified        bool               `json:"verified"`
	MatchedReport   string             `json:"matched_report"`
	ArtifactText    string             `json:"artifact_text"`
	NewReports      []string           `json:"new_reports"`
	Observation     *types.Observation `json:"observation,omitempty"`
}

// Runner executes a PocRun and returns a PocResult.
type Runner interface {
	Execute(ctx context.Context, run PocRun) (PocResult, error)
}

// EventType identifies a point in the pocRunner pipeline.
type EventType string

const (
	EventPreExecute  EventType = "pre_execute"
	EventExecute     EventType = "execute"
	EventPostExecute EventType = "post_execute"
	EventResult      EventType = "result"
)

// Event is the base type dispatched to listeners.
type Event struct {
	Type EventType
	Run  PocRun
}

// PreExecuteEvent is dispatched before any target mutation occurs.
type PreExecuteEvent struct {
	Event
}

// ExecuteEvent is dispatched around the trigger execution.
type ExecuteEvent struct {
	Event
	TriggerScript string
}

// PostExecuteEvent is dispatched after the trigger has finished and crash
// reports have been diffed, but before the final result is returned.
type PostExecuteEvent struct {
	Event
	Result *PocResult
}

// ResultEvent is dispatched with the final result right before it is returned.
type ResultEvent struct {
	Event
	Result PocResult
}

// Listener receives a concrete event and may return an error. A listener error
// is logged and does not prevent subsequent listeners from running, but the
// aggregate error is returned to the caller so Execute can abort on policy
// rejections.
type Listener func(event interface{}) error

// Dispatcher manages ordered event listeners.
type Dispatcher struct {
	listeners map[EventType][]Listener
}

// NewDispatcher returns an empty dispatcher.
func NewDispatcher() *Dispatcher {
	return &Dispatcher{
		listeners: make(map[EventType][]Listener),
	}
}

// On registers a listener for an event type. Listeners are invoked in
// registration order.
func (d *Dispatcher) On(eventType EventType, listener Listener) {
	if d.listeners == nil {
		d.listeners = make(map[EventType][]Listener)
	}
	d.listeners[eventType] = append(d.listeners[eventType], listener)
}

// Dispatch invokes all listeners registered for the event's type in order. If
// a listener returns an error, the error is logged and invocation continues.
// The first error encountered is returned so Execute can treat policy
// rejections as aborts.
func (d *Dispatcher) Dispatch(event interface{}) error {
	var et EventType
	switch event.(type) {
	case PreExecuteEvent:
		et = EventPreExecute
	case ExecuteEvent:
		et = EventExecute
	case PostExecuteEvent:
		et = EventPostExecute
	case ResultEvent:
		et = EventResult
	default:
		return nil
	}
	var firstErr error
	for _, l := range d.listeners[et] {
		if err := l(event); err != nil {
			log.Printf("pocrunner: listener error for %s: %v", et, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// PocRunFromVerifySpec maps the public VerifySpec into a PocRun, filling in
// execution defaults from the supplied config.
func PocRunFromVerifySpec(in types.VerifySpec, cfg config.VerificationConfig) PocRun {
	return PocRun{
		TargetHost:          cfg.TargetHost,
		TargetUser:          cfg.TargetUser,
		SSHKeyPath:          cfg.SSHKeyPath,
		ScratchDir:          cfg.ScratchDir,
		ScratchSubdir:       in.ScratchSubdir,
		CrashDir:            cfg.CrashDir,
		PocFiles:            in.PocFiles,
		Setup:               in.Setup,
		Trigger:             in.Trigger,
		ExpectedCrashSubstr: in.ExpectCrashSubstr,
		SemanticOracle:      in.SemanticOracle,
		ReadbackOracle:      in.ReadbackOracle,
		WaitSeconds:         in.WaitSeconds,
		ConnectSec:          cfg.ConnectSec,
		SIPCheckOverride:    cfg.SIPCheckOverride,
		LoadCeilingOverride: cfg.LoadCeilingOverride,
	}
}
