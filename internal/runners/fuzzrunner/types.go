package fuzzrunner

import (
	"context"

	"github.com/hazcod/appleworm/internal/types"
)

// DisasmAnchor documents the vulnerable function, trusted field, and mutation
// strategy for a fuzz batch. CLAUDE.md Gate 1 requires this for every batch:
// fuzzing must be disasm-anchored and structure-preserving.
type DisasmAnchor struct {
	Function         string `json:"function"`                  // vulnerable leaf function from disassembly/RE
	Offset           int    `json:"offset"`                    // byte offset of the trusted field in the sample
	TrustedField     string `json:"trusted_field"`             // e.g. "count", "size", "index", "width"
	MutationStrategy string `json:"mutation_strategy"`         // e.g. "interesting32-le", "text-digits"
	CoverageTarget   string `json:"coverage_target"`           // branch/function/sink the batch must reach
	ReplayOracle     string `json:"replay_oracle"`             // deterministic replay checker expected after fuzzing
	SemanticOracle   string `json:"semantic_oracle,omitempty"` // domain-state oracle for non-crash bugs
	ReadbackOracle   string `json:"readback_oracle,omitempty"` // concrete readback command/API proving state or leak
	SeedSHA256       string `json:"seed_sha256"`               // hash of the seed/witness bytes this batch mutates
	Surface          string `json:"surface,omitempty"`         // canonical surface name for project memory
}

// FuzzBatchSpec asks the runner to generate one mutated batch for a format family
// and run it through the real Apple parser on the target. It embeds the public
// types.FuzzBatchSpec and adds the required disasm anchor.
type FuzzBatchSpec struct {
	types.FuzzBatchSpec
	DisasmAnchor DisasmAnchor `json:"disasm_anchor"`
}

// FuzzBatchResult reports what one batch did. It embeds the public
// types.FuzzBatchResult so it maps cleanly to activity callers.
type FuzzBatchResult struct {
	types.FuzzBatchResult
}

// Runner executes a FuzzBatchSpec and returns a FuzzBatchResult.
type Runner interface {
	RunBatch(ctx context.Context, spec FuzzBatchSpec) (FuzzBatchResult, error)
}

// EventType identifies a point in the fuzzRunner pipeline.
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
	Spec FuzzBatchSpec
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
	Result *FuzzBatchResult
}

// ResultEvent is dispatched with the final result right before it is returned.
type ResultEvent struct {
	Event
	Result FuzzBatchResult
}

// Listener receives a concrete event and may return an error. A listener error
// is logged and does not prevent subsequent listeners from running, but the
// aggregate error is returned to the caller so RunBatch can abort on policy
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
// The first error encountered is returned so RunBatch can treat policy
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
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
