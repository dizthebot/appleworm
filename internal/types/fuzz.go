package types

// WitnessField describes a byte range inside a witness file that a symbolic or
// concolic engine identified as a trusted length/count/index/size field feeding
// the vulnerable sink. The fuzzer mutates only these offsets while keeping the
// rest of the witness intact, producing a structure-preserving seed corpus.
type WitnessField struct {
	Offset int    `json:"offset"`           // byte offset in witness
	Length int    `json:"length"`           // 1, 2, 4, or 8 bytes
	Endian string `json:"endian"`           // "le" or "be"
	Signed bool   `json:"signed,omitempty"` // whether field is signed
	Hint   string `json:"hint,omitempty"`   // e.g. "count", "size", "index", "width", "height"
}

// WitnessFile carries a concrete violation witness from a symbolic/concolic
// engine (KLEE, SymQEMU, angr, wsolver, etc.) into the APPLEWORM fuzz loop. Content
// is base64-encoded binary so the spec remains JSON-safe.
type WitnessFile struct {
	Name         string         `json:"name"`          // filename used in scratch dir, e.g. "witness.exr"
	ContentB64   string         `json:"content_b64"`   // base64-encoded witness bytes
	Fields       []WitnessField `json:"fields"`        // disasm-anchored trusted fields to mutate
	PreserveLead int            `json:"preserve_lead"` // bytes at start that must not be mutated
}

// FuzzBatchSpec asks the fuzzer to generate one mutated batch for a format
// family and run it through the real Apple parser on the target.
type FuzzBatchSpec struct {
	Format         string        `json:"format"`     // "usd", "png", "gif" (a key in seed corpus)
	BatchSize      int           `json:"batch_size"` // default 1500
	Round          int64         `json:"round"`      // deterministic RNG seed/campaign round
	SemanticOracle string        `json:"semantic_oracle,omitempty"`
	ReadbackOracle string        `json:"readback_oracle,omitempty"`
	WitnessFiles   []WitnessFile `json:"witness_files,omitempty"`
}

// FuzzBatchResult reports what one batch did. Crashed=true means a real parser
// fault fired (signal exit plus fresh .ips), which is a Gate-0 runtime artifact.
type FuzzBatchResult struct {
	Format         string   `json:"format"`
	Executed       int      `json:"executed"`     // inputs processed before the harness ended
	Crashed        bool     `json:"crashed"`      // a memory-safety crash fired on batch
	Outcome        string   `json:"outcome"`      // verify OutcomeClass as string
	CrasherName    string   `json:"crasher_name"` // input file harness was on when it died
	FaultingFn     string   `json:"faulting_fn"`  // frame-0 symbol from .ips, if one landed
	FAR            string   `json:"far"`          // fault address from .ips, if any
	NewReports     []string `json:"new_reports"`
	VictimProcName string   `json:"victim_proc_name,omitempty"` // crashing Apple process, if parsed
	CrashSignature string   `json:"crash_signature,omitempty"`  // structured dedupe signature id
	SavedDir       string   `json:"saved_dir"`                  // where crasher input + ips were preserved
	Finding        string   `json:"finding"`                    // Slack-ready finding line, empty if none
	Detail         string   `json:"detail"`
}
