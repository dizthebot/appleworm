# APPLEWORM Architecture

This document maps the live APPLEWORM composition: runner orchestration, Go seams, durable ledgers, and documentation tiers. Read before changing `internal/runners/`, `cmd/`, `runner/`, or rulebook files.

## Capability Seams

| Seam | Service Definition | Default Provider | Consumers |
| --- | --- | --- | --- |
| `pocRunner` | `internal/runners/pocrunner.Runner` | `local` execution; optional `tart` provider delegates to `appleworm-mem verify-vm` | `cmd/appleworm-verify`, `fuzzRunner` |
| `fuzzRunner` | `internal/runners/fuzzrunner.Runner` | `local` batch builder delegating executions to `pocRunner` | `cmd/appleworm-fuzz` |
| `huntLog` | `internal/runners/huntlog.Log` | `jsonl` (`data/hunt_events.jsonl`) | `pocRunner`, `fuzzRunner`, `cmd/appleworm-mem`, `scripts/self_audit.py`, `runner/overseer.mjs` |

`verification.provider=tart` or `APPLEWORM_POC_RUNNER_PROVIDER=tart` routes verification through disposable Tart VMs while keeping `verify-vm` as the single Tart lifecycle authority.

## Turn Flow

```text
poc/pre-execute   -> banned-surface gate, SIP gate
poc/execute       -> load guard, scratch prep, auto-compile, trigger cap-wrapper
poc/post-execute  -> victim-proc gate, crash diffing, outcome classification
poc/result        -> final result, hunt log append
```

`fuzzRunner` adds `fuzz/pre-execute` and `fuzz/post-execute` around the same pipeline.

## Orchestration

The hunter prefers Claude subscription OAuth. While that subscription is usage-capped,
`~/.appleworm_anthropic_key` enables the `claude-api` billing fallback ahead of K3/Codex.
API cycles run one worker with a $5 per-cycle CLI budget; this is not a total-account
spending cap. Subscription probes never receive the API key, and successful probes
restore subscription routing. API failures, depleted credits, and budget exhaustion
persist a reprobe-window cooldown before another API attempt. Missing keys preserve
the existing fallback order. API credentials stay outside the repository.

- `runner/hunt-orchestrator.mjs` (with thin `hunt-claude.mjs` compatibility wrapper), `runner/hunt-codex.mjs`, `runner/hunt-k3.mjs`: agent backends.
- `runner/overseer.mjs`: audits outcomes, packages, duplicate risk, capability health, and loop health.
- `runner/pipeline-metrics.mjs`, `runner/adaptive-control.mjs`: status projection, ranking, focus rotation.
- `cmd/appleworm-mem`: memory, queue, lifecycle, doctor, and verification support spine.

## Durable State

Dirty shared-checkout paths do not prove edit ownership. Overseer finalization and
interrupted-change recovery preserve unattributed files, staging, and HEAD rather
than automatically committing or restoring them. Preservation does not validate
the edits; committed-change validation is a separate path.
Self-audit is a sensor/projection producer. The overseer owns every non-OK self-audit finding, repair routing, and operator Slack/status delivery.

`data/hunt_events.jsonl` is the append-only source for typed event state. Existing JSON/JSONL files under `data/learning/`, `data/intel/`, and `data/self_audit_*.json` are durable ledgers or projections consumed by the runner, overseer, self-audit, and doctor.

## Documentation Tiers

| Tier | Home | Responsibility |
| --- | --- | --- |
| Standing orders | `AGENTS.md`, `CLAUDE.md` | Rules needed in every session |
| Architecture | `docs/architecture.md` | Composition map, seams, turn flow |
| Execution surface | `docs/appleworm-execution-map.md` | Subprocesses, temp paths, state files |
| Seams/events | `docs/appleworm-seams.md`, `docs/appleworm-events.md` | Seam design and event vocabulary |
| Rationale | `docs/agent-notes/` | Decision records and rule changes |
| Skills | `skills/<name>/SKILL.md` | Detailed procedures |

## Where New Behavior Goes

| Goal | Mechanism |
| --- | --- |
| Add PoC execution backend | implement a `pocRunner.Runner` provider |
| Add fuzzing backend | implement a `fuzzRunner.Runner` provider |
| Add policy gate | register listener on `poc/pre-execute`, `poc/post-execute`, or fuzz equivalents |
| Add source-review stage | append typed review-lane events |
| Record durable state | append a `HuntEvent` to `huntLog` |
| Regenerate read-model | call `huntLog.Project(name, targetPath)` |
| Change a standing rule | update `AGENTS.md` / `CLAUDE.md` and add/update `docs/agent-notes/` |
