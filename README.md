<div align="center">

# 🪱 APPLEWORM

**An autonomous agent that hunts zero-day vulnerabilities in shipping Apple software — and proves them at runtime before it writes a single line of a report.**

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![Node](https://img.shields.io/badge/Node-ESM-339933?logo=node.js&logoColor=white)
![Target](https://img.shields.io/badge/target-macOS%20%7C%20iOS-black?logo=apple&logoColor=white)
![License](https://img.shields.io/badge/license-GPLv3-blue)

</div>

---

APPLEWORM is a self-directed vulnerability-research system. Point it at a build of macOS or iOS and it runs the loop a human researcher runs: recall what it already knows, pick a lead, reverse-engineer the target, build a proof-of-concept, **run it inside a clean virtual machine of the real shipping OS**, and keep only the findings that actually fired. A separate Overseer audits every cycle and lands one measured improvement — to the system itself.

The defining rule is **runtime proof**. Static reasoning — *"this looks exploitable"* — is never enough. A finding exists only when a runtime artifact (a crash with the vulnerable function on the faulting thread, a kernel log line, or a captured side effect) shows the bug firing **in a distinct victim process, across a real security boundary**. Everything else is a hypothesis the loop keeps working or discards. That single rule is what keeps a model-driven hunter from drowning in confident hallucinations.

## What makes it different

- **It proves; it does not guess.** A hard gate rejects any finding without a runtime artifact from a real victim process. No working PoC, no report.
- **It runs against the real OS.** PoCs execute in ephemeral [Tart](https://github.com/cirruslabs/tart) VMs of the actual shipping build with System Integrity Protection enabled, auto-tracking the latest seed.
- **It improves itself.** An Overseer process reviews outcomes, coverage, duplicate risk, and loop health each cycle, then makes exactly one measured change — maker and checker are never the same process.
- **It remembers.** Every outcome — a win, a wall, or a disproven false positive — is written to typed ledgers with full provenance, so the loop never re-walks a dead end or re-hunts a killed lead on the same build.
- **It is honest by construction.** Gates key off *structured fields*, never fuzzy text matching; severity is built metric-by-metric with hedging language banned; an inflated finding is treated as worse than none.

## Architecture

```
          ┌──────────────────────────────────────────────────────────┐
          │                        OVERSEER                           │
          │   audits outcomes · coverage · dup risk · loop health     │
          │   →  lands one measured improvement per cycle             │
          └────────────────▲───────────────────────┬─────────────────┘
                           │ outcomes               │ steering
                           │                        ▼
   ┌───────────┐    ┌──────┴──────────────────────────────────────────┐
   │  MEMORY   │◀──▶│                     HUNTER                        │
   │   (Go)    │    │  recall → select lead → reverse-engineer →        │
   │  ledgers  │    │  build PoC → run in VM → capture artifact →       │
   │ coverage  │    │  verify → red-team → package                      │
   │ findings  │    └──────┬───────────────────────────────────────────┘
   └───────────┘           │ runs the PoC
                           ▼
                  ┌────────────────────────┐
                  │   Tart VM  (SIP-on)     │   ← real shipping macOS / iOS build
                  │   distinct victim       │
                  │   runtime artifact  ────┼──▶  crash IPS · kernel log · side effect
                  └────────────────────────┘
```

A **Node orchestration layer** drives the hunt and the Overseer; a **Go memory and tooling spine** stores experiential memory and runs target verification; a **virtualization layer** executes every PoC against the real OS.

## The hunt loop

1. **Recall** — load memory: prior outcomes, the coverage map, dead ends, and already-submitted findings.
2. **Select** — pick or resume a lead by expected yield, rotating across payout frames so no high-value surface starves.
3. **Reverse-engineer** — disassemble the target leaf and identify the trusted field, the boundary it crosses, and the victim that consumes it.
4. **Build** — write a *structure-preserving* PoC. No blind fuzzing: every campaign is disassembly-anchored and coverage-guided, driving the exact trusted field.
5. **Run** — execute inside an ephemeral SIP-on VM of the real build; the harness produces the input, a *distinct* victim consumes it across the boundary.
6. **Capture** — collect the runtime artifact: a crash/panic IPS, a dtrace/kernel log line, or an observable side effect the attacker could not otherwise produce.
7. **Verify** — clear a twelve-point checklist (return code ≠ proof; verify on the SIP-on target version; the OS default runtime, not a contrived runner; end-to-end and double-verified; …).
8. **Red-team** — adopt a default-**REJECT** stance and survive fifteen rejection angles, or abandon the lead.
9. **Package** — assemble a report only for a finding that survived, with a bijective map from every claim to the evidence that backs it.
10. **Learn** — record the outcome (*win* / *wall* / *killed-false-positive*) with provenance; the Overseer folds it into the next cycle.

## The gates

| Gate | Stage | The discipline it enforces |
|------|-------|----------------------------|
| **0** | Runtime proof | No static-only findings. The artifact must fault in a distinct victim that received attacker input across a delivery or privilege boundary — never in the PoC harness itself. |
| **1** | Hunt | Target profile and honest payout tiers; ranked strategies (CVE-variant analysis, trust-boundary audits, TOCTOU at privilege transitions, forgotten surfaces); strict fuzzing discipline. |
| **2** | Verify | The twelve-point verification checklist before anything may be called *verified*. |
| **3** | Red team | Default REJECT. An unprovable or inflated finding costs more than reporting nothing. |
| **4** | Submit | One report per finding, every claim mapped to evidence, scope checked. |

## Self-improvement

- The **Overseer** is a separate process from the hunter — the hunter proposes and runs targets; the Overseer verifies, scores, and steers.
- Feedback is stored as **typed records with structured provenance** (source / build / artifact identity), so stale cross-cycle evidence is replayed and re-checked rather than trusted as a wall, a duplicate, or a ready finding.
- A **false-positive ledger** durably records every convincing-but-wrong lead with its disproof and cost, so the same artifact never burns the loop twice.
- **Coverage** is tracked per *surface × bug-class × build*. A "dead" verdict is scoped to the exact methodology and build that produced it, and auto-reopens when the build changes, a new bug class applies, or the surface resurfaces in an advisory.

## Multi-model routing

The hunter routes cycles across frontier models with budget awareness and falls back to a local on-box model of last resort when every provider is capped. Judgment gates — kill a false positive, break a stuck loop — always run on a frontier model; bulk extraction runs deterministically or on the local model. The final verdict on a finding is always the system's own, never a single model's say-so.

## Repository layout

```
runner/     Node orchestration — the hunter, the Overseer, adaptive control
cmd/        Go binaries — memory spine, target verification, fuzzing, RE, chat
internal/   Go libraries — learning ledgers, the PoC runner, intel, scoring
skills/     ~100 hunting playbooks and methodology, loaded on demand
docs/       architecture, event seams, and design rationale
config/     campaign and lab-resource definitions
CLAUDE.md   the operating rulebook (rules of engagement)
AGENTS.md   shared agent rules
```

## Build and verify

```bash
make build                               # build the Go spine
make test                                # run the suite
node --check runner/hunt-orchestrator.mjs
node --check runner/overseer.mjs
make health                              # loop + host health gate
```

> Fresh checkouts are not ready to run. Host-specific safety state and the local
> disable marker are intentionally kept out of version control; verify a
> checkout's safety controls before starting any service from it.

## Design principles

- **Structured signals, not substring matching.** Every gate, router, and scorer keys off typed enums, statuses, and ledger columns — never keyword-matching of free text, which false-fires and rots silently as wording drifts.
- **One source of truth.** A set, threshold, or mapping that more than one site depends on is defined once and imported — never hand-copied into a parallel list that drifts out of sync.
- **Default-open visibility.** Detection iterates everything and excludes only by an explicit, justified blacklist; nothing goes invisible merely because it is new or forgotten.
- **Maker ≠ checker.** The component that proposes or runs a target never casts the final verdict on its own claim.
- **Fail fast on dead work.** A long-running job must move a real artifact — a byte counter, a log phase, a typed row — within a bounded window, or it is terminated and recorded, not left to spin.

## Responsible disclosure

APPLEWORM is built for **authorized security research and coordinated disclosure** through the Apple Security Bounty. It exists to find bugs so they can be fixed. Do not point it at systems you are not authorized to test.

This repository is the **hunting framework**. Research artifacts, proof-of-concept payloads for live findings, submission packages, crash logs, credentials, and host-specific runtime state are kept out of version control by design.

## License

[GNU General Public License v3.0](LICENSE).
