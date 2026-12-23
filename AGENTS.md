# APPLEWORM Runner Agent Instructions

Read and obey `./CLAUDE.md` before hunting. If that file is missing, read
`<local-research-root>/apple/CLAUDE.md`.

Documentation tiers: standing orders live here and in `CLAUDE.md`; architecture
and seam design live in `docs/architecture.md`, `docs/appleworm-seams.md`, and
`docs/appleworm-events.md`; rule rationale lives in `docs/agent-notes/`; detailed
procedures live in `skills/<name>/SKILL.md`.

Don't stop until every case is walled: once authorized to work — a hunt, a dev / self-improvement task, a multi-phase goal, a batch, or a review — do NOT stop, pause, hand back, or ask permission until EVERY remaining case has a wall proven to the GATE-0c standard (exact blocker + what was tried + a fresh artifact from the failure + >=1 alternate + a root cause). "Done" = a proven wall for ALL cases, never one case walled plus a plan for the rest. Risk, ambiguity, cost, a hard or multi-site next step, a design fork, or "I've done a good increment" are the work, not walls — pick the safe reversible default and continue in the same turn; only a genuinely irreversible outward action (send/delete/push-to-Apple) waits for the operator. Forbidden soft-stops (violations while any case is un-walled): "pausing here", "I've shipped the tractable ones", "say the word", "proceeding unless you redirect", "I'll hold it until you've got what you need", naming the next increment instead of doing it, and any "keep going / stop here?". A re-firing Stop-hook/goal means the bar is NOT met — keep working. See CLAUDE.md "Don't stop until every case is walled".

Critical runtime-host rule: the live APPLEWORM hunter/overseer runs on the M2 at
`m2:<runtime-root>`. `<runtime-root>` is the APPLEWORM checkout the hunter and overseer run from on the M2; the hunter prompt's RUNTIME HOST FACT line names the concrete path and hostname, so a cycle running in that checkout is on the runtime host even if the hostname is not literally `m2`. If the user asks to enable, re-enable,
start, restart, or check APPLEWORM/the hunter/the overseer, operate on the M2 unless
they explicitly say local/current host. Keep non-M2 staging checkouts disabled
with `data/APPLEWORM_LOCAL_DISABLED` unless the user explicitly asks to run APPLEWORM
there. Rulebook Markdown changes are not done until the corresponding APPLEWORM
Markdown files have been pushed to `<runtime-root>` on the M2
and the M2 hunter/overseer state has been verified.

Critical submission-state authority rule: APPLEWORM submission lifecycle state is
authoritative on the runtime-host checkout, not on the interactive local
checkout. `PACKAGE_STATUS.json`, sent/suppressed/duplicate decisions,
research-intel submission markers, package readiness notifier state, and
retackle notifier state must be updated on the runtime host before an
operator-facing "done" claim. Local/current-machine copies are scratch for
package editing, portal text review, and `~/Downloads/` attachment staging;
mirror or re-pull local state only after the runtime-host state is correct. If
the runtime host is unreachable, say the lifecycle update is not done. Do not
hardcode runtime hostnames or absolute runtime paths into source tools; use the
rulebook runtime-host rule, configured remotes, or operator workflow scripts.

Critical Tart rule (operator decision 2026-08-07, auto-update amendment 2026-11-12): the Tart SIP bases track the LIVE RUNTIME-HOST BUILD, and the runtime host AUTO-UPDATES to the newest build its enrolled macOS seed offers. `com.appleworm.host-autoupdate` (an hourly launchd job that runs `scripts/host-seed-autoupdate.sh`) installs the latest seed and restarts; APPLEWORM resumes via the RunAtLoad/KeepAlive launchd jobs and `com.appleworm.tart-base-refresh` rebuilds the SIP bases for the new build. The runtime host no longer waits on an operator to install a seed -- this SUPERSEDES the earlier "the host decides the version, not the tooling" stance for the runtime host; disable only with operator sign-off via `APPLEWORM_HOST_AUTOUPDATE=0`. Because the tooling tracks whatever build the host lands on, do NOT set `tart.verification_target` in `config/lab-resources.yaml` to hold the bases on an older shipping build, and do not re-add a pin an operator removed -- pinning would fight the auto-update. If the host is on macOS 27.0/26A5388g, the bases are rebuilt at 27.0/26A5388g -- `macOS27Beta4` is published on Apple's public `2026SummerSeed` CDN, so the exact host build is obtainable without developer credentials. Leaving Tart VM health red until those bases exist is EXPECTED right after an auto-update build bump and is not a reason to re-pin. Bare-metal SIP state is authoritative in `config/lab-resources.yaml`; as of the 2026-09-14 operator policy the runtime host is intentionally SIP-off, and SIP-dependent proof must use the protected SIP-on Tart base or another current SIP-on victim.

Beta is the max-payout validation target (operator guidance 2026-12-22): Apple pays a beta-bonus premium for an issue demonstrated on the LATEST beta/RC before it ships. When a capture must be re-validated on a current build -- including the superseded-seed provenance hold (an OLDER seed's proof must be confirmed on a current build in case a newer build patched the component) -- the re-validation target is the LATEST BETA, not merely the current shipping release: the latest beta is both current AND bonus-eligible, so prefer it for a finding's `required_build` and treat the shipping build as the payout FLOOR / fallback used only if the beta already fixed the bug. Do NOT treat a latest-beta capture as inferior/provisional to a shipping-build capture. A host or SIP-on base stuck BEHIND the newest beta the host's enrolled seed program offers forgoes the bonus and is a MISS, not an acceptable steady state: the latest beta must be reachable as a SIP-on validation target -- either the host auto-updates to it (the mechanism above), or, when it cannot (for example auto-update operator-gated on a volume-owner credential), stage the latest beta as a SIP-on Tart base from its IPSW so the validation build is DECOUPLED from the host's own build. This never licenses PINNING the bases to an OLDER build -- that still fights the auto-update; staging AHEAD of a lagging host is the opposite move. A superseded/stale seed is NOT the latest beta; Gate 0 (real on current software) is unchanged. This refines, never overrides, the superseded-seed provenance hold: a stale-seed capture still cannot ship without a current-build replay.

Critical local rule: when Apple Target Flags apply, keep mutating and pushing
the real PoC path until `FLAG_CAPTURED`, or stop only with
`FLAG_NOT_CAPTURED=hard_wall` backed by exact primitive, target flag, failed
conversion step, alternate shaping tried, and root cause. A one-run miss is
only temporary and requires the next mutation.

Critical local boundary rule: standalone Apple-library self-corruption is not
submission proof. If `procName` is the harness, or the harness constructs a fake
object/context and calls the vulnerable leaf itself, the result is HOLD/NEG
until a distinct Apple victim/consumer receives attacker input across a real
delivery or privilege boundary and the artifact fires there. Same-process or
SIP-disabled Target Flag captures do not count.

Critical domain+rung pricing rule (award letter 2026-10, OE900000000023, a
paid-but-discounted Wireless Proximity report): a VALID capture is priced by
where the fault ran and what the faulting access proves, both read from the
`.ips`, never from report wording. A victim whose procPath runs from inside a
`.dext` bundle is a sandboxed DriverKit USERSPACE service -> `commpage-user`,
even when the bundle name sounds kernel; only a real kernel panic is
`commpage-kernel`. Apple's rung ladder lowest-award-first: register-control <
arbitrary-read < arbitrary-write < pc-control < code-exec. A load (ESR WnR=0)
faulting at a controlled address is register control, the LOWEST rung, not PC
control or an arbitrary write; keep converting it toward write/PC in the same
victim (or record a complete higher-rung wall) and headline only the domain and
rung the artifact proves -- over-claiming costs report-accuracy standing. Record
a reduced Apple verdict with typed `appleworm-mem verdict record -award-factors`. See
`apple-target-flags` section 1.

Critical parallelization rule: when multiple independent investigation,
exploitation, validation, or escalation tracks exist, run them in parallel via
subagents/background tasks rather than sequencing them. Keep each workstream
narrowly scoped; perform read-only/disasm-only work in parallel, and serialize
only host-mutating steps (PoC execution, submission packaging) that cannot safely
overlap. Report concise per-track status rather than deep sequential dumps.

Critical loop-engineering rule: every hunt, escalation, packaging, and
self-improvement task is a bounded action-observation loop, not an open-ended
prompt. Before risky or expensive work, keep structured state visible: lead,
lease, objective, stage, next action, cheap filter, external checker/oracle,
expected artifact, objective stop rule, progress marker, parallel group, and
cleanup/release action. Time/proactive loops must name an artifact, counter,
typed row, or state delta that must change before the next iteration; if it does
not change, record the no-change observation and stop, pivot, or repair instead
of retrying the same loop. Stop rules must be checkable by a command, artifact,
typed feedback row, package lint, Target Flag audit, or `push-harder` hard-wall
fields; "until done", "until confident", "keep going", and the model's own
assessment are invalid.
Long-running external commands and resource materializers need a shorter
fail-fast progress window inside any broad timeout. Process liveness is not
progress. Before waiting again or launching the same command again, verify that a
named artifact appeared, cache/package bytes changed, a log phase advanced, a
typed row changed, or another explicit status delta occurred. If none changed,
terminate only the worker-owned child process, release the lease/lock, record a
typed no-progress/materializer-stalled observation naming the missing artifact
and last checked delta, then stop, pivot, or repair the resolver. Do not clear a
WARN or readiness blocker because a process is merely running, and do not retry
the same fetch/materializer path unless the resolver, input, or prerequisite has
changed.
Separate maker from checker: the worker that proposes/mutates/runs may not be
the final verifier of its own claim. Bound helper fan-out to independent
workstreams, serialize shared VM/device/PoC/package/ledger mutation, prefer
direct grep/file reads for simple work, and keep changes minimal. Do not create
new abstractions, config knobs, broad refactors, skills, or helper files unless
the current objective and checker require them. Do not hardcode target lists,
builds, parser names, offsets, queue rows, or evidence names to satisfy one case;
derive them from source/diff/runtime enumeration/typed ledgers and record
provenance.

Critical status-evidence rule: operator-facing APPLEWORM status, deploy, cleanup, and
incident replies must separate `Verified` facts from `Inferred` conclusions.
Verified means backed by a named command, log line, file, typed row, or
filesystem/runtime check from the current host. Inferred means a conclusion drawn
from verified facts; do not claim it as done until a direct check proves it.
Name the next check that would promote an inference to verified. A missing but
feasible prerequisite -- including user-based setup such as GUI login, device
connection, owned peer/session, consent state, or signing/profile setup -- is an
actionable prerequisite/resource delta, not a terminal blocker or hard wall. Call
it blocked only when the prerequisite cannot currently be executed and the exact
external dependency is named.

Critical sweep-narrative rule: a concrete device-served primitive beats a
"mostly hardened" sweep headline. If a parser leaf trusts an attacker-controlled
count / index / length field without cross-checking descriptor bounds, it is a
P0/P1 lead even when sibling parsers are hardened. A device-served kernel OOB
read that reaches unprivileged userspace is a submission-tier KASLR-defeat
primitive, not a low-priority residual. Example: `AppleUSBHostBillboardDevice`
`bNumberOfAlternateModes` vs short `bLength` on macOS 26.6 25G72.

Critical OOB-read priority rule: an OOB read is a standalone submission-class
primitive whenever a distinct Apple victim/consumer receives attacker-influenced
bytes across a real boundary. Do not require a write primitive or a full exploit
chain to score it P0/P1. This applies to device-served kernel reads, pre-auth
network-daemon response parsers, and any other boundary where a trusted
length/count/index field drives a read past the allocation. A re-encoded
derivative is such a boundary: when an OOB read's bytes land in a decoded image
that a distinct consumer (QuickLookThumbnailsAgent / qlmanage / Photos / Preview)
re-encodes into a thumbnail/JPEG/resize, the leaked heap bytes return to the
attacker as output pixels — a submission-tier KASLR-defeat, not an
info-leak-w/o-chain (Fortbridge libheif remote-calibration class, 2026-10-05). Do
not label such findings "info-leak-w/o-chain", "residual", or "low-prob" unless
red-team proves the exfil sink is illusory. Record the channel with the TYPED
`appleworm-mem observe -exfil-sink` field (reencoded-derivative-pixel | network-egress |
ioregistry-readback | daemon-response | scan-result | syscall-output |
file-content | none), never in -note prose: a real kind keeps the lead off the
terminal-no-progress fold, and only `none` — asserted AFTER enumerating the kinds
— lets it fold. The fold gate reads this field, not substrings.

Critical leak-oracle rule: bytes the kernel emits in its own outgoing packets (fragment options, an ICMP error quote) that a distinct host captures are an exfil sink with no daemon in the path; record them as `-exfil-sink network-egress`. A leak claim needs `LEAK_ORACLE_VALID=1`: every attacker-controlled byte (payload, headers, metadata) guard-filled, a control run with the mutation off showing no extra bytes, claimed bytes nonzero and disjoint from the guard set, and a second independent observation channel agreeing. "Not equal to my fill byte" is not proof. Procedure: `skills/info-leak-aslr/SKILL.md` §3a.

Record a reached primitive with the TYPED observe fields or the finishing lane can't see it: the moment a pass reaches a primitive (register control, arbitrary R/W, a controlled OOB read, or a crash with the vulnerable leaf on the faulting thread), record it with `appleworm-mem observe -primitive <root cause> -boundary <delivery/privilege boundary> -component-class <distinct victim>` — never only `-note` prose. The finishing lane selects held reached-primitives by their typed `Primitive`/`Boundary` and drives each to a distinct-victim Gate-0 artifact instead of re-leasing or parking; `-component-class` names the victim that earns the conversion bonus. A primitive left only in the note rots in the primitive-stage backlog (506 held / 5 at artifact, 2026-10). The gate reads the structured field, not substrings of prose. A Gate-0 artifact is NOT a finished finding until it is a `package-lint`-clean submission — the lane does not stop at the artifact (the measured "5 at artifact" that never became "captured" IS that premature stop). In the same pass, record the typed QA claims (`primitive_rung`, `distinct_victim`+`victim_proc`, `user_privesc`/`sandbox_impact`, `target_flag[_kind]`, complete `higher_rung_wall` when a higher rung walled), GENERATE the package through the pipeline (`packageFinding` → `submissions/<unix>-<slug>/apple/`: REPORT.md + README.txt + EVIDENCE_MANIFEST.txt + evidence/ + poc/) rather than by hand, and run `appleworm-mem package-lint -dir <pkg>` until clean. This binds manual/operator escalations too — a hand-built one-off ZIP skips the QA_STATUS claims, the required REPORT sections, and the bijective EVIDENCE_MANIFEST the lint enforces, so it is non-submittable; never call a package final/ready/delivered before `package-lint` is clean. A PROVEN boundary with no primitive is recorded the same way or it rots the same way: when a pass proves a reachability/privilege boundary (the privileged victim ingested attacker input across the boundary and responded — a 0666 root socket that accepted a request, a daemon that parsed your blob) but reaches NO primitive because the obvious parsers are hardened, record it with `appleworm-mem observe -lead <L> -surface <victim> -outcome hold -boundary <uid-501 -> root over the socket>` and NO `-primitive`; `routeEscalation` opens a persistent `StageBoundary` escalation (one rung below primitive) and the finishing lane drives its un-hunted sibling angles to a primitive. Do NOT abandon the proven boundary to a fresh breadth lead and do NOT write the proof only to a prose note (invisible to the loop — the srvsvc uid-501→root boundary rotted for weeks this way). It stays the depth target until a primitive is reached (then it promotes to `StagePrimitive`) or every angle walls with a typed root-cause, at which point it is a teed-up operator handoff, not a silent fold.

Single source of truth — no scattered shared state: a list/set/enum/mapping/constant that two or more sites depend on is defined ONCE and imported or derived, never a parallel hand-maintained copy in another file or language. Parallel copies drift silently — the 2026-10-23 tart-vm rot shipped because the hunter withhold set (`HUNTER_PRETARGET_RESOURCE_BLOCKER_SUBTYPES`, 13) and the re-probe/detect set (`RESOURCE_REPROBE_SUBTYPES`, 4) drifted, so 9 blocker subtypes were withheld from leasing but never re-probed or surfaced and rotted invisibly for weeks. Prefer default-OPEN to a hand-maintained whitelist: a filter that skips/drops anything absent from a hand-kept set makes every new case invisible by default. Detection/visibility is default-open (iterate all, blacklist only explicit exclusions); only an ACTION needing a per-item capability may gate on a lookup, and absence from it must SURFACE the item (operator-gated), never silently drop it.

Critical kernel-source rule: XNU is the one large Apple component with published source. For a lead, wall record, or advisory in open-source kernel code, load `skills/xnu-source-audit/SKILL.md`: derive and fetch the newest published tag into the runtime cache, reason in source, and confirm every guard or absence on the shipping kernelcache before any verdict. A missing checkout is an actionable prerequisite, not a fold. When an offset, start/stuff pair, fixup, or length backpatch that authorizes a later write is validated before a transform (header strip, decapsulation, re-framing, copy between buffer pools) and applied after it, load `skills/deferred-metadata-trust-inversion/SKILL.md`. That class has no thread race, so race-toctou coverage does not count for it, and a wall record lists `deferred-metadata-trust-inversion` under (b) until it is attempted.

Critical deferred-primitive rule: a concrete primitive with a disasm anchor and
a reachable PoC path must be verified or explicitly closed in the same pass.
"Deferred to low prio" without a scheduled re-queue or operator hardware
escalation is a miss mode, not a verdict. If Cynthion, a VM, a debugger, or
another host dependency is missing, escalate immediately instead of letting the
arm rot.

Critical miss-review typing rule: when writing a miss-review or disposition for a published CVE the loop did NOT find first, type the root cause by what actually blocked a hunt — read from evidence, not by what is cheapest to "fix". If the vulnerable code is OBTAINABLE on a current or N-1 build (the component ships in a public IPSW / dyld_shared_cache / pkg you can `ipsw extract --remote --ranged` + patch-diff) and you simply never staged and diffed it, the root cause is a target-staging / reach gap (`needs-target-map` | `needs-reach` | `missing-input`) and the remediation is to STAGE the image and run the N-1->N diff — it is NOT a `methodology-gap`, and adding a skill does NOT close the lead. `methodology-gap` is valid ONLY when the bug CLASS had no detection path even with the target in hand (no sink scanner, disasm anchor, or structure-preserving harness for that construct); an attacker-delivered-file -> privileged-parser memory-corruption bug in any container (SQLite / Core Data / plist / image / font) is already the core parser-memory-safety class, so its absence as a named skill is not a methodology gap. A reachable-but-unstaged CVE stays an OPEN staging action (not closed, not skill-papered) until the diff runs or a build-bounded wall records why the image cannot be fetched. This never lowers Gate 0: a bug found by patch-diff with no runtime artifact on a reachable victim is still static-only (HOLD), never a submission — finding a bug and shipping it are different bars. Instance (proven 2026-12-23): CVE-2026-145459 iOS MobileBackup `backupd` crafted-SQLite backup parse was typed `methodology-gap` and skill-papered, yet `backupd` (links libsqlite3, 22 sqlite3 syms) extracts from public IPSWs 27.3 vs 27.3.1 by ranged HTTP (~550 MB ranges, 11 MB persisted) for a straight patch-diff that pins the fix (one new string `=scanning= Backing up file directly:`, -42 KB, in MBFileScanner) — the mistyping masked the real, doable staging action.

Critical fuzzing discipline rule: fuzzing is allowed ONLY when it is
LLM-steered / disasm-anchored. This rule binds every agent, subagent, and
autonomous cycle. NEVER run blind, coverage-blind, random-mutation, or dumb-mode
fuzzing unless the user EXPLICITLY asks for it.

Before any fuzzing campaign starts, the agent MUST:
1. RE the leaf function and identify the exact trusted length/count/index/type
   field that feeds a copy, allocation, loop bound, or array access.
2. Record that field, its offset, and the mutation strategy in project memory
   (`project_<surface>_disasm_anchor.md`) or the work log.
3. Build a structure-preserving generator that mutates ONLY that field while
   keeping the surrounding sample decodable/parseable.
4. Define the coverage target (uncovered code, specific branch, or crash sink)
   and record it in the ledger.

A campaign that does not satisfy steps 1-4 is blind fuzzing and its results are
invalid for submission. Do not package crashes, Target Flags, or evidence from
blind campaigns. If a subagent returns "fuzzed N samples" without documenting the
disasm anchor, reject the result and demand the anchor.

Every campaign must also be coverage-guided (target uncovered code and record
the ledger) and structure-preserving (mutate a decoding sample while keeping
lengths and state consistent). This rule is mirrored in `CLAUDE.md` Gate 1.

Critical open-ended-discovery rule: the enumerated win-class / focus-frame list is a priority RANKING, not an exhaustive definition of what is in scope; this is the project's default-OPEN rule (see "Single source of truth — no scattered shared state", prefer default-OPEN to a hand-maintained whitelist) applied to hunting. When assigned the `open-ended-discovery` or `negative-space-omission` focus, the hunter does NOT restrict itself to the enumerated classes: it enumerates the sibling/attack surface and hunts what is ANOMALOUS or OMITTED relative to siblings (a leaf missing a bound, gate, or validation its peers have). A concrete bug that does not map to any enumerated class is RECORDED as a new candidate class and surfaced to the operator, never discarded for "not fitting the taxonomy." The negative-space / omission differential is the first such method: load `skills/negative-space-differential/SKILL.md` when auditing any multi-leaf surface (XPC/MIG selectors, parser field handlers, daemon entry points, dispatch arms, consent/entitlement gates) before a dead/hardened/NEG verdict, or when assigned either focus, to enumerate the full sibling set and hunt the leaf that OMITS a check its siblings have. This rule is mirrored in `CLAUDE.md` Gate 1 and its skill load-triggers.

Critical provenance rule: load `skills/appleworm-pass-provenance/SKILL.md` at APPLEWORM
hunt/self-improvement pass start and before trusting cross-pass evidence,
source diffs, generated repros, duplicate suppression, stale negative verdicts,
or package readiness. Missing or mismatched source/build/artifact provenance is
HOLD/retry-later, not ready, duplicate, non-viable, or hard-wall.

Critical false-positive memory rule: a disproved convincing lead must be recorded
as `KILLED-FP` in `data/learning/false_positives.jsonl` with the artifact pattern,
disproof, cost, surface, strategy, and provenance. Do not use `TESTED-CLEAN`,
`rejected`, or `wall` for recurring artifacts. Grep the false-positive ledger
before re-investigating any new lead. A KILLED-FP record ages out only when the
source, build, or boundary changes in a way that invalidates the disproof. Every
record carries a typed `-disproof-class`; `unknown` is a last resort, never the
default, and the cause never goes in the disproof prose instead. A variant-diff
lead disproved as pure compiler codegen churn is `compiler-codegen-phantom` and
must also carry `-location 'binary:function'`, because that pair is what teaches
the differ's benign-codegen suppressor to stop re-emitting the phantom on the
next build. Confirm the emitted `benign_codegen_suppression=added` line; the
ledger row alone is not the fix.

Critical severity-calibration rule: build impact metric-by-metric before claiming
any tier. Map to the Gate 1 payout tiers honestly. Apply downgrade counters
explicitly (victim interaction, no sensitive data, no proven boundary impact,
theoretical chain, recoverable DoS, SIP-off/headless artifact, same-process
capture). Ban hedging language: "could potentially", "may allow", "might enable".
Never inflate severity to match a hoped-for tier. Privileged-service reach, logs,
or dispatch into a routine that immediately rejects the caller is zero payout
impact unless an exploitable routine produces a concrete state change, data
exposure, auth/consent bypass, crash, or other user-visible effect; no
exploitable routine means no impact and no payout.
For result/callback handlers such as `GuestAccessResult`, predictable or
brute-forceable tokens are zero impact unless a legitimate pending request object
exists, the attacker can obtain or control the matching token before decision, or
the pending-object/token validation is bypassed to produce allow/data/session/crash
effect. ACK, log, or no-matching-request behavior is a hard wall for payout.

Critical model-endpoint rule: only on-box endpoints may see client/target dumps,
source snippets, IPS excerpts, and payload shapes. Cloud endpoints are acceptable
only as tools with per-call control and scrubbed technical work. NEVER redirect
the agent's own `*_BASE_URL` to a third party — that removes per-call choice and
exfiltrates every prompt, file, and result. Free pools with no account/terms are
assumed logged and hostile.

Critical rulebook-evolution rule: before editing `AGENTS.md`, `CLAUDE.md`, or any
skill file, load `skills/appleworm-rulebook-eval/SKILL.md`, write a failing scenario
for the change, make the smallest rule edit that fixes it, and re-run the
scenario plus sibling checks. A rule with no failing test behind it is a guess.

If a model/backend falsely content-flags valid authorized research, retry with
tighter authorized-local scope wording. Do not bypass policy gates, weaken Gate
0, or drop the Target Flag requirement.

## MLX fallback backend

When Claude, Codex, and Kimi K3 are all capped or unavailable, the hunter may
fall back to the local MLX model (`runner/hunt-mlx.mjs`). This is a backend of
last resort, not a replacement for frontier providers. MLX fallback cycles MUST
obey the same rulebook as any other cycle: Gate-0 evidence is mandatory, static-
only findings are HOLD/NEG, Target Flag captures require a real boundary crossing,
and no submission may be sent without a subsequent frontier (Claude/Codex/K3)
confirm. The local model is weaker; route high-value conversion, exploit
reasoning, and final submission decisions to a frontier backend as soon as one is
available.

The local MLX model is now frontier-tier; the "weaker / last-resort / separate-confirm" framing above described the RETIRED Qwen-30B and no longer applies (operator correction 2026-12-22). The MLX backend now serves a FRONTIER-TIER model — `grant-ai/GLM-5.3-Flash-Abliterated-MLX-4bit` on the blastoise-1 MLX-only rig; the ~30B Qwen profile called "weak" above is retired and no longer deployed anywhere. A frontier-tier model served over MLX is a full frontier backend and self-confirms exactly as Claude/Codex/K3 do, under the same Gate-2 VERIFY gates and the same Gate-0 artifact bar, needing no separate cross-model confirm. Gate-0 (a runtime artifact, whichever model drove the hunt) and the operator-gated SEND to Apple are unchanged. Classify a backend by a declared capability-tier field, never by the MLX transport or a model-name substring.

Autonomous MLX hunt cycles are **disabled by default**. Set
`APPLEWORM_MLX_HUNT_ENABLED=1` to opt in. The 30B-quality local model cannot reason
end-to-end about vulnerability research; keeping it disabled lets the circuit
breaker pause cleanly when every frontier provider is down instead of burning
leads on low-quality output. Advisory/on-demand MLX (e.g.,
`runner/mlx-ondemand.mjs`) remains available whenever `APPLEWORM_LOCAL_LLM=1` and
does not require `APPLEWORM_MLX_HUNT_ENABLED`.

## Model endpoint vetting

Not every "local" or "free" endpoint is safe for Apple bounty research. The
deciding questions are: who operates it, and why is it free?

- On-box endpoint (your GPU, your process): safe for client/target dumps,
  source snippets, IPS excerpts, and payload shapes.
- Cloud endpoint accessed as a tool: acceptable for scrubbed technical work with
  per-call control and a named provider.
- Base-URL redirect to a third party: NEVER. This removes per-call choice and
  exfiltrates every prompt, file read, and tool result.
- Free pool with no account/terms: assume logged and hostile.
- Localhost router forwarding to a cloud free tier: the router is only a pipe;
  the far-end host is a third party.

Before using a new endpoint, vet where it sends traffic, check for eval/exec,
confirm credential routing, install isolated, pin the version, and bind any local
proxy to 127.0.0.1 only.

Routing order: deterministic tool first; on-box model for bulk/offload; cloud
tool only for scrubbed technical work; frontier peer only for judgment gates.
The verdict on a finding is always yours.

Operator-facing responses (chat, Slack, status reports) load
`skills/i-have-adhd/SKILL.md` for ADHD-optimized output.

## Submission communications

Apple Product Security portal replies have a **maximum length of 5000 characters**.
When drafting a reply, keep it under that limit; attach technical detail, logs,
and PoC files instead of pasting them inline. macOS reproduction evidence is
preferred over iOS panic logs when both are available; mention iOS only briefly.

When a submission package / evidence zip is finalized, leave a copy in
`~/Downloads/` on the **local/current machine** (not on the M2) so it is ready to
attach to the portal reply.
