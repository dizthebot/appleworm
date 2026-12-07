# APPLEWORM Capability Seams

APPLEWORM uses explicit runner seams so execution backends and policy hooks can change without forking consumers.

## `pocRunner`

Service definition: `internal/runners/pocrunner/types.go`

```go
Execute(ctx, PocRun) (PocResult, error)
```

Events:

- `poc/pre-execute`
- `poc/execute`
- `poc/post-execute`
- `poc/result`

Providers:

- `local`: executes on the local host or over SSH.
- `tart`: uploads one payload script and delegates execution to `appleworm-mem verify-vm`, preserving Tart locks, clone cleanup, SIP/base admission, crash evidence copy-out, guest developer-tool bans, and feedback rows.

Consumers:

- `cmd/appleworm-verify`
- `fuzzRunner`

## `fuzzRunner`

Service definition: `internal/runners/fuzzrunner/types.go`

```go
RunBatch(ctx, FuzzBatchSpec) (FuzzBatchResult, error)
```

Events:

- `fuzz/pre-execute`
- `fuzz/execute`
- `fuzz/post-execute`
- `fuzz/result`

Providers:

- `local`: builds a mutated batch and delegates executions to `pocRunner`.
- Future: coverage-guided provider using AFL++/jackalope-style feedback.

Consumers:

- `cmd/appleworm-fuzz`
- Runner/skills that schedule structure-preserving fuzz batches.

## `huntLog`

Service definition: `internal/runners/huntlog/interface.go`

```go
Append(ctx, HuntEvent) error
ReadSince(seq int64) ([]HuntEvent, error)
Project(name string, state any) error
```

Provider:

- `jsonl`: single `data/hunt_events.jsonl` file.

Consumers:

- `cmd/appleworm-mem`
- `scripts/self_audit.py`
- `runner/overseer.mjs`

## Policy Hooks

`poc/pre-execute`: SIP-state check, target-version check, load guard, headless-target surface ban.

`poc/post-execute`: `procName` boundary check, crash report parsing, Gate-0 verdict.

`fuzz/pre-execute`: disasm-anchor, seed/witness SHA-256, and campaign admission checks.

`fuzz/post-execute`: coverage-target, crash-signature, and replay oracle checks.

## Not Seamed Yet

- LLM/subagent backends are still in `runner/*.mjs`.
- Filesystem access remains direct; a `tool-fs` seam may be useful later.
