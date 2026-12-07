package reanalysisrunner

import (
	"context"
	"log"
)

// AnalysisRequest names a binary and the function or address to inspect.
type AnalysisRequest struct {
	BinaryPath      string `json:"binary_path"`
	FunctionSymbol  string `json:"function_symbol,omitempty"`
	FunctionAddress string `json:"function_address,omitempty"`
	Build           string `json:"build,omitempty"`
	ProviderHint    string `json:"provider_hint,omitempty"`
}

// Xref records a cross-reference from or to the analyzed function.
type Xref struct {
	Kind    string `json:"kind"`    // call|read|write|string_ref
	From    string `json:"from"`    // symbol or address
	To      string `json:"to"`      // symbol or address
	Context string `json:"context"` // disassembly line or note
}

// TrustedFieldCandidate surfaces a load instruction that may be reading an
// attacker-controlled length/count/index field. These are hypotheses until
// validated by a human or by a coverage oracle.
type TrustedFieldCandidate struct {
	Name       string `json:"name"`                  // e.g. "offset_0x12"
	Offset     string `json:"offset"`                // hex or decimal offset in input/struct
	Width      int    `json:"width,omitempty"`       // 1|2|4|8 bytes
	Feeds      string `json:"feeds,omitempty"`       // copy|alloc|loop|array|branch
	SourceLine string `json:"source_line,omitempty"` // raw disassembly line
}

// AnalysisResult is the structured evidence returned for one function.
// Every provider must fill Binary, Function, Address, Assembly, and Limitations.
type AnalysisResult struct {
	Binary                 string                  `json:"binary"`
	Function               string                  `json:"function"`
	Address                string                  `json:"address,omitempty"`
	Assembly               []string                `json:"assembly,omitempty"`
	Pseudocode             string                  `json:"pseudocode,omitempty"`
	Strings                []string                `json:"strings,omitempty"`
	Xrefs                  []Xref                  `json:"xrefs,omitempty"`
	Callers                []string                `json:"callers,omitempty"`
	Callees                []string                `json:"callees,omitempty"`
	TrustedFieldCandidates []TrustedFieldCandidate `json:"trusted_field_candidates,omitempty"`
	Limitations            []string                `json:"limitations,omitempty"`
	Provider               string                  `json:"provider"`
	Cached                 bool                    `json:"cached"`
}

// Runner executes an AnalysisRequest and returns an AnalysisResult.
type Runner interface {
	Analyze(ctx context.Context, req AnalysisRequest) (AnalysisResult, error)
}

// EventType identifies a point in the reanalysis pipeline.
type EventType string

const (
	EventPreExecute  EventType = "pre_execute"
	EventExecute     EventType = "execute"
	EventPostExecute EventType = "post_execute"
	EventResult      EventType = "result"
)

// Event is the base type dispatched to listeners.
type Event struct {
	Type    EventType
	Request AnalysisRequest
}

// PreExecuteEvent is dispatched before any tool invocation.
type PreExecuteEvent struct {
	Event
}

// ExecuteEvent is dispatched around the tool invocation.
type ExecuteEvent struct {
	Event
}

// PostExecuteEvent is dispatched after the result is populated but before it is returned.
type PostExecuteEvent struct {
	Event
	Result *AnalysisResult
}

// ResultEvent is dispatched with the final result.
type ResultEvent struct {
	Event
	Result AnalysisResult
}

// Listener receives a concrete event and may return an error. A listener error
// is logged and does not prevent subsequent listeners from running, but the
// aggregate error is returned so Analyze can abort on policy rejections.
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
// The first error encountered is returned so Analyze can treat policy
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
			log.Printf("reanalysisrunner: listener error for %s: %v", et, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}
