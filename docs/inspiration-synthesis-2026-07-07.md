# APPLEWORM Inspiration Synthesis 2026-07-07

Source snapshots reviewed:

- CyberStrike `a8715db7`
- Pentest-Swarm-AI `ca19c93`
- CAI `1c79507`
- Trail of Bits, "VMs won't contain cyber-capable agents" (2026-08-26)

This document is the durable adoption map for ideas pulled from those systems. It is intentionally not a praise list. Each item says whether APPLEWORM already absorbed the idea, partially covers it, or should queue it as future work.

## Model Use

CyberStrike treats model access as an intelligence layer: provider normalization, model-family prompt adapters, provider auto-detection, local OpenAI-compatible endpoints, and exact provider/model identity in runtime context. Its important lesson for APPLEWORM is that model behavior should be normalized at the boundary, not handled by scattered transcript regexes.

Pentest-Swarm-AI keeps a simple provider interface with Claude/Ollama/LM Studio style backends, per-agent provider inheritance, `HealthCheck`, context-window validation, strict mode for LLM errors, tool-use capability flags, Claude prompt caching, retries with backoff, and explicit token/cache usage fields.

CAI goes deeper on model operations: centralized config (`CAI_MODEL`, per-agent overrides, temperature/top_p/max_tokens), model aliases, pricing metadata, session/global usage tracking, gateway TPM/RPM pacing, auto-compaction thresholds, tracing switches, streaming, and structured output types. Its strongest lesson is that model choice, cost, rate, context, and traceability are first-class runtime state.

APPLEWORM adoption:

- Done: Codex provider failure/cap detection is scoped to the current attempt tail, not the whole transcript. This prevents stale Claude/Codex text from poisoning model health.
- Done: Heartbeat now reports recent-window cycles separately from current-run total, and includes `providers claude:<state>/codex:<state>/mlx:<state>`.
- Done: MLX is local-first but non-authoritative. It can pre-gather recon facts and polish Slack prose; it cannot decide exploitability, dead/NEG, read-vs-write, Target Flags, packaging, or submission.
- Done: MLX on-demand no longer writes empty `done` recon notes.
- Partial: APPLEWORM has model roles (`TRIAGE_MODEL`, `ESCALATE_MODEL`, `CODEX_MODEL`, local MLX), but there is no single provider interface for all model use.
- Done: `provider_call/started` and `provider_call/completed` events now project to `data/provider_calls.json` with `{run_id, cycle, role, provider, model, prompt_tokens_est, status, failure_class, attempt_tail_sha256, started, duration}` for health, caps, cost/rate analysis, and regressions.
- Backlog: Add a model budget/rate limiter. For subscription models this is not dollar cost, but it still needs RPM/TPM/cap pacing and clear idle/capped windows.
- Backlog: Add prompt cache accounting if Claude/Codex surfaces expose it; otherwise record approximate stable-prompt reuse.

## Agent Architecture

CyberStrike has specialized agents plus skill packs with concrete commands, prerequisites, `chains_with`, severity boosts, tags, and signing fields. The transferable idea is not OWASP content; it is machine-readable methodology metadata that lets the runner choose and chain skills deliberately.

Pentest-Swarm-AI is a real stigmergic swarm: agents have independent trigger predicates, write to a shared blackboard, and pheromone weights decay so stale findings cool down. It avoids a central planner bottleneck and lets new agents join by declaring what they react to.

CAI models the system as agents, tools, handoffs, patterns, turns, tracing, and HITL. It supports specialized agents, handoff descriptions, handoff input filters, dynamic instructions, context injection, and max-turn controls. The transferable idea is typed delegation: a lead should move from selector to exploit builder to verifier to red-team/package through explicit contracts, not through one giant prompt.

APPLEWORM adoption:

- Done: APPLEWORM has domain skills, a depth-first escalation queue, package gates, and separate hunter/overseer roles.
- Done: Active leads use leases so parallel workers do not collide.
- Partial: Skill loading is mostly prose-triggered. Skill metadata is not yet rich enough for automatic sequencing, prerequisites, or severity-chain boosts.
- Partial: Hunter phases exist in prompt text and queues, but not every handoff is typed yet.
- Done: `agent_task/started`, `agent_artifact/claimed`, and `agent_task/completed` project to `data/agent_tasks.json`, giving parallel workers explicit file ownership, expected artifact, and completion checks.
- Backlog: Add skill frontmatter fields for `phase`, `win_class`, `prerequisites`, `chains_with`, `gate_artifacts`, `target_flag_applicability`, `default_oracle`, and `negative_policy_traps`.
- Backlog: Add typed handoff records for `lead_selected`, `primitive_reached`, `verify_requested`, `redteam_requested`, `package_ready`, and `human_submission_verdict`. Each handoff should have a schema and doctor check.
- Backlog: Split the monolithic hunter final answer into structured sub-results: `runtime_artifact`, `feedback_observation`, `lease_release`, `package_delta`, `next_escalation`.

## Memory And Ranking

Pentest-Swarm-AI's memory hardening is directly relevant: pheromone clamp, Ed25519 provenance, MemoryGraft-style anomaly scanning, and per-agent rate limits. The key lesson is that a shared memory system is an attack surface and a self-poisoning surface even without an external attacker.

CyberStrike's skill signing reinforces the same point: methodology content and agent memory need integrity checks when downstream agents trust them.

CAI's usage/tracing records show a second memory dimension: not just what the agent concluded, but which model/tool/turn produced it and how expensive or reliable it was.

APPLEWORM adoption:

- Done: `appleworm-mem doctor` has a memory anomaly watch for duplicate signatures, repeated payload groups, and hottest-lead concentration.
- Done: Feedback loop ledger now requires paired action/observation rows and `memory_write`; the recent missing-memory-write debt was backfilled with explicit `RETROFIT` notes rather than invented evidence.
- Done: Submitted-surface denylist now keeps both helpd slug and HelpData/Help Viewer alias so the submitted finding is not re-hunted under wording variants.
- Partial: APPLEWORM has reward/yield scoring and stale-stage surfacing, but no formal pheromone half-life table by finding type.
- Partial: APPLEWORM records feedback provenance as append-only JSONL, but rows are not signed and memory content is not tamper-evident.
- Backlog: Add append-only row hashes or signatures for high-impact ledgers: findings, escalations, feedback, interventions, submitted surfaces.
- Backlog: Add per-lead and per-agent rate limits so one hot surface, such as repeated hardware-gated audioaccessoryd/rapportd attempts, cannot dominate recent observations without a new artifact or method.
- Backlog: Add decay/deboost rules: stale hardware-hold, repeated no-distinct-victim, and repeated transient-infra should cool unless the next action names new hardware, new delivery, or a new oracle.

## Safety And Execution

Pentest-Swarm-AI enforces scope in the tool layer, registers cleanup before execution, and runs cleanup on SIGINT/crash/budget cancel. CAI has guardrails, SSRF protections for fetch tools, max-turn and interaction limits, and tool event streams. CyberStrike uses context guards to keep model output phase-bound.

APPLEWORM already has stronger Apple-specific submission gates than these projects, but the execution hygiene lesson still applies: safety must be enforced by code and doctors, not only prompts.

APPLEWORM adoption:

- Done: Gate 0, Target Flag, red-team, package-lint, weak-proof quarantine, stale escalation quarantine, and self-audit are enforced in APPLEWORM-specific code and skills.
- Done: Hunter kills whole process groups on timeout/stall and releases worker leases.
- Done: MLX is isolated in its own launchd job and cannot crash the hunter.
- Done: Tart is now a first-class `pocRunner` provider, but it delegates to `appleworm-mem verify-vm` instead of spawning raw VM lifecycle commands. This keeps clone locks, cleanup, guest proof, SIP/base admission, evidence copy-out, and feedback paired in one authority.
- Done: `config/lab-resources.yaml` declares Tart VM feature profiles (`headless-min`, `gui-victim`, `network-victim`, `hardware-victim`) with no host shares. The default profile is headless and limited to guest-agent control.
- Done: `appleworm-mem doctor` checks Tart containment posture: profile metadata, source contracts banning background `tart run`, verify-vm-backed provider routing, scrubbed subprocess environment, and unmanaged running APPLEWORM clones.
- Partial: Cleanup exists in several places, but there is no central cleanup registry for every harness/action.
- Partial: Tool scope is mostly encoded in prompts and helper commands; some shell execution paths remain broad because Apple local research needs flexibility.
- Backlog: Add a cleanup registry for generated harnesses, VM clones, launch agents, crash watchers, and temporary files. Doctor should report unclosed cleanup handles.
- Backlog: Add structured output validation for hunter and overseer reports before memory writes. Invalid shape should be a loop defect, not a silently accepted prose answer.
- Backlog: Add prompt-injection/data-boundary wrappers around untrusted web/public-intel/diff output copied into model prompts.

Trail of Bits containment lesson: an off-the-shelf VM is not a sufficient safety boundary for a capable autonomous cyber agent because useful VM features create host attack surface: networking, display, file transfer, shared state, and host control paths. For APPLEWORM that maps to three concrete rules: minimize VM features by profile, keep every Tart run under `verify-vm` lifecycle locks and cleanup, and make containment drift visible in doctor output rather than relying on prompt discipline.

## Operator Experience

CAI's event stream and tracing, Pentest-Swarm's campaign watch, and CyberStrike's TUI/model picker all point to the same operator principle: Slack should show concise state, while detailed traces stay queryable on disk.

APPLEWORM adoption:

- Done: Slack action cards avoid report-body spam; heartbeat is compact.
- Done: Heartbeat now distinguishes `cycles/window` from run total and reports provider state.
- Done: Doctor/self-audit are the trusted health summaries.
- Partial: There is no compact run trace browser tying cycle, provider call, feedback action, observation, outcome, package, and Slack card together.
- Backlog: Add a `run trace` command to `appleworm-mem` that joins cycle logs, provider attempts, leases, feedback rows, outcomes, packages, and Slack handoff cursors for a given run or lead.

## Priority Backlog

P0:

- Provider-call ledger and doctor check.
- Structured hunter/overseer output schemas for memory writes and package state.
- Prevent empty/low-information MLX recon notes. Done in `a52b2ffb`.
- Tart containment posture doctor check. Done.

P1:

- Skill metadata frontmatter and loader checks.
- Typed handoff records across lead selection, exploit, verification, red-team, package, and human verdict.
- Memory row hashing/signing for feedback/findings/escalations.
- Per-lead rate limits and stale hot-lead deboost.

P2:

- Central cleanup registry.
- Model budget/rate pacing.
- Run trace command.
- Prompt-injection wrappers for untrusted external content.
- Optional operator view for campaign/watch state.

## Non-Goals

- Do not let local MLX become an exploitability judge. It is a cheap assistant for extraction, summarization, dedup, and prose polish only.
- Do not import generic pentest workflows that conflict with Apple Gate 0, Target Flag rules, or static-only standing risk.
- Do not chase agent architecture for its own sake. Each new role or handoff must reduce false submissions, raise payout conversion, or prevent wasted cycles.
