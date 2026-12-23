# Apple Security Research — Rules of Engagement

Canonical rulebook for the APPLEWORM autonomous hunter, read at the start of every cycle alongside `./AGENTS.md`. This is the always-on **core**: the judgment that prevents a bad submission. The detailed phase PROCEDURES live in `./skills/<name>/SKILL.md`, loaded per the hunter prompt's Class→skill router (see "Skill load-triggers"). **This core is mirrored from the interactive `apple/AGENTS.md`** — keep the two in sync; changes deploy here via `scripts/deploy-m2.sh`. M2 may improve itself, but durable self-authored skill deltas belong in `skills.local/` on the runtime root, not in the mirrored canonical `skills/` tree. `scripts/deploy-m2.sh` snapshots live skill edits into `skills.local/` before refreshing the mirror, then replays `skills.local/` into the active `skills/` tree so local improvements survive redeploys without polluting the source mirror.

Documentation tiers: standing orders live here and in `AGENTS.md`; architecture
and seam design live in `docs/architecture.md`, `docs/appleworm-seams.md`, and
`docs/appleworm-events.md`; rule rationale lives in `docs/agent-notes/`; detailed
procedures live in `skills/<name>/SKILL.md`.

## APPLEWORM Runtime Host

The live APPLEWORM hunter/overseer belongs on the M2 remote, not an interactive local checkout. Treat `m2:<runtime-root>` as the runtime root. `<runtime-root>` is the APPLEWORM checkout the hunter and overseer run from on the M2; the hunter prompt's RUNTIME HOST FACT line names the concrete path and hostname, so a cycle running in that checkout is on the runtime host even if the hostname is not literally `m2`. If an operator asks to enable, re-enable, start, restart, or check "APPLEWORM", "the hunter", or "the overseer", operate on the M2 unless they explicitly say local/current host. Keep non-M2 staging checkouts disabled with `data/APPLEWORM_LOCAL_DISABLED` unless the operator explicitly asks to run APPLEWORM there.

Any rulebook Markdown change that affects the autonomous loop (`AGENTS.md`, `CLAUDE.md`, or relevant skill docs) is incomplete until the corresponding file is pushed to `<runtime-root>` on the M2 and the M2 hunter/overseer state is verified.

APPLEWORM submission lifecycle state is authoritative on the runtime-host checkout, not on the interactive local checkout. `PACKAGE_STATUS.json`, sent/suppressed/duplicate decisions, research-intel submission markers, package readiness notifier state, and retackle notifier state must be updated on the runtime host before an operator-facing "done" claim. Local/current-machine copies are scratch for package editing, portal text review, and `~/Downloads/` attachment staging; mirror or re-pull local state only after the runtime-host state is correct. If the runtime host is unreachable, say the lifecycle update is not done. Do not hardcode runtime hostnames or absolute runtime paths into source tools; use the rulebook runtime-host rule, configured remotes, or operator workflow scripts.

**Tart bases track the live host build, and the runtime host auto-updates to the latest seed (operator decision 2026-08-07, auto-update amendment 2026-11-12).** The Tart SIP bases track the live runtime-host build, and the runtime host AUTO-UPDATES to the newest build its enrolled macOS seed offers: `com.appleworm.host-autoupdate` (hourly launchd job → `scripts/host-seed-autoupdate.sh`) installs the latest seed and restarts, APPLEWORM resumes via the RunAtLoad/KeepAlive launchd jobs, and `com.appleworm.tart-base-refresh` rebuilds the SIP bases for the new build. The runtime host no longer waits on an operator to install a seed — this SUPERSEDES the earlier "the host decides the version, not the tooling" stance for the runtime host; disable only with operator sign-off via `APPLEWORM_HOST_AUTOUPDATE=0`. Because the tooling tracks whatever build the host lands on, do NOT set `tart.verification_target` in `config/lab-resources.yaml` to hold the SIP bases on an older shipping build, and do not re-add a pin an operator removed — pinning fights the auto-update. Host on macOS 27.0/26A5388g means the bases are rebuilt at 27.0/26A5388g — `macOS27Beta4` is published on Apple's public `2026SummerSeed` CDN, so the exact host build is obtainable without developer credentials. Tart VM health staying red until those bases exist is expected right after an auto-update build bump and is not a reason to re-pin. Bare-metal SIP state is authoritative in `config/lab-resources.yaml`; as of the 2026-09-14 operator policy the runtime host is intentionally SIP-off, and SIP-dependent proof must use the protected SIP-on Tart base or another current SIP-on victim.

**Beta is the max-payout validation target (operator guidance 2026-12-22).** Apple pays a beta-bonus premium for an issue demonstrated on the LATEST beta/RC before it ships. When a capture must be re-validated on a current build — including the superseded-seed provenance hold (an OLDER seed's proof must be confirmed on a current build in case a newer build patched the component) — the re-validation target is the LATEST BETA, not merely the current shipping release: the latest beta is both current AND bonus-eligible, so prefer it for a finding's `required_build` and treat the shipping build as the payout FLOOR / fallback used only if the beta already fixed the bug. Do NOT treat a latest-beta capture as inferior/provisional to a shipping-build capture. A host or SIP-on base stuck BEHIND the newest beta the host's enrolled seed program offers forgoes the bonus and is a MISS, not an acceptable steady state: the latest beta must be reachable as a SIP-on validation target — either the host auto-updates to it (the mechanism above), or, when it cannot (for example auto-update operator-gated on a volume-owner credential), stage the latest beta as a SIP-on Tart base from its IPSW so the validation build is DECOUPLED from the host's own build. This never licenses PINNING the bases to an OLDER build — that still fights the auto-update; staging AHEAD of a lagging host is the opposite move. A superseded/stale seed is NOT the latest beta; Gate 0 (real on current software) is unchanged. This refines, never overrides, the superseded-seed provenance hold: a stale-seed capture still cannot ship without a current-build replay.

## ⛔ GATE 0 — NO STATIC-ONLY SUBMISSIONS (program-survival rule, read first)

Static-only reports — findings without a runtime proof — have been rejected, with consequences for program standing. That lesson is encoded here as a hard rule.

The mandate is absolute: any report must be fully validated against shipping software and include a working PoC. A static-only submission is never acceptable.

HARD RULE — a finding ships ONLY if the ZIP contains a runtime artifact proving the bug fired on the shipping target:
- a crash / panic IPS with the vulnerable function on the faulting thread, OR
- a dtrace probe / kernel log line showing the privileged side executed the leaf with attacker-controlled bytes, OR
- captured observable side-effect output (leaked bytes the attacker provably could not supply, or a readback showing changed state the caller cannot otherwise mutate).

GATE 0 BOUNDARY CLAUSE (added 2026-06-10 after OE900000000025): the crash IPS must fault inside a DISTINCT VICTIM process that received the attacker input across a delivery/privilege boundary, not inside the PoC harness. The vulnerable function on the faulting thread is necessary but NOT sufficient. A crash whose `procName` is your own harness, parsing a file the harness itself created in the same process and same uid, is a self-inflicted crash and proves nothing about a security boundary; it is a HOLD, never a submission. For a userspace memory-safety bug the artifact must show the leaf faulting inside a real consumer that ingested the input across a boundary (a sandboxed App-Store-class app target, a system daemon, BlastDoor, QuickLookThumbnailsAgent, Spotlight `mdworker`, WindowServer, etc.); the harness may only PRODUCE the malicious file. Check `procName` in every crash IPS before treating it as a Gate-0 artifact.

LIBRARY / SELF-CORRUPTION CLAUSE (2026-06-29, OE90000000000020 -> OE9000000000016): standalone caller proving Apple library corrupts its own address space is not bounty-ready boundary proof, even when leaf real/exported/crashes in shipping `libcorecrypto.dylib`. If crashing `procName` is harness, or harness constructs/fakes vulnerable object then calls leaf itself, classify HOLD/NEG unless real Apple consumer or privileged service receives attacker-controlled bytes across boundary and Gate-0 artifact fires in that victim. "Library bug is submission" is no longer acceptable counter-argument.

## GATE 0b — Target Flags first when Apple supports them

If a report category supports a Target Flag, pursue the real runtime flag on the shipping target before calling the finding ready; never use synthetic ASB/commpage values as stand-ins or describe them as "the flag". **Load the `apple-target-flags` skill** for classification, harness shapes, and the capture-run VALIDITY audit (full-64-bit match / no-loopback bits / real provenance / distinct-victim capture run). A claimed `FLAG_CAPTURED` is a HOLD pending that audit, never an auto-send — two fabricated captures (OE900000000025, OE900000000026) auto-shipped and were rejected not-actionable.

Target Flag corollary: flag captured by same-process harness, fake/shaped in-process object/context, value read from commpage by PoC, or SIP-disabled capture run is not valid ASB capture. For library primitives, flag capture must still be produced by vulnerable primitive after attacker input crosses into real victim/consumer; shaping toy context proves mechanics, not bounty impact.

DOMAIN + RUNG pricing (award letter 2026-10, OE900000000023 — a paid-but-discounted Wireless Proximity report): a valid capture is priced by WHERE the fault ran and WHAT the faulting access proves, both read from the `.ips`, never from the report wording. (1) A victim whose procPath runs from inside a `.dext` bundle is a sandboxed DriverKit USERSPACE service → `commpage-user`, even when the bundle name sounds kernel; only a real kernel panic is `commpage-kernel`. (2) Apple's rung ladder, lowest award first: register-control < arbitrary-read < arbitrary-write < pc-control < code-exec. A load (ESR WnR=0) that faults at a controlled address is register control — the LOWEST rung, NOT PC control or an arbitrary write. Register control is HELD for conversion (drive the same primitive to write/PC in the same victim, or record a complete higher-rung wall), never shipped as the ceiling and never discarded. Headline only the domain and rung the artifact proves — over-claiming costs report-accuracy standing. `package-lint` enforces this structurally (`packageTargetFlagRungDomainIssues` off `internal/ips` `ExecDomain`/`FaultAccess`); the hunter declares typed `QA_STATUS` claims `target_flag_kind`/`primitive_rung`/`higher_rung_wall`; record a reduced Apple verdict with `appleworm-mem verdict record -award-factors`. Load `apple-target-flags` §1.

## GATE 0c — Don't fold early (symmetric twin of GATE 0)

The twin of GATE 0: stop UNDER-claiming. The reject machinery here (Gate 3, the 15 angles, "default REJECT", "NEG worse than no-submit") makes folding the path of least resistance, so real findings die at the first "hardened/patched/can't-reach/NEG" for a fraction of a submission's effort — the base model's biggest failure is quitting too early. A "dead/wall/hardened" verdict is UNTRUSTED until verified as hard as a WIN (TL;DR #11): **load `push-harder` before writing ANY dead/patched/NEG verdict, or before stopping once you reach a primitive (register control / arbitrary R-W / TCC-DB write).** A real hard wall needs ALL of: exact primitive reached, exact flag/target attempted, a fresh IPS/log/tccutil from the failed conversion, ≥1 alternate shaping tried, and a root cause for why the primitive can't meet the semantics without becoming a different bug. Budget, model uncertainty, "probably patched", a generic crash, a null FAR, or one missed run are temporary blockers, never hard walls. If a Target Flag applies (GATE 0b), the lead isn't done at `FLAG_NOT_CAPTURED` unless it clears that bar — keep mutating toward `FLAG_CAPTURED`.

## Structural coverage audits — don't let dead verdicts rot

A "dead" / "fold" / "hardwall" / "neg" verdict must never be scoped to a component; it is only valid for the **methodology + bug class + build** that produced it. The loop must self-correct when coverage gaps appear.

### Required wall record (load `known-walls`)
Before recording any surface as dead, the project memory MUST list:
- (a) the exact bug class attempted,
- (b) the bug classes NOT attempted,
- (c) the build the wall was proven on,
- (d) a concrete reason a different bug class cannot live on the same surface.
If (b) or (d) are missing, the verdict is `build-bounded HOLD`, not `dead`.

### Shipped-ticket structural coverage gate
A component that carries a submitted Apple ticket must not be marked `walled` / `dead` / `covered` from a sibling daemon image alone. Before a terminal coverage verdict on such a component, require BOTH:
- (i) >= 1 coverage cell on the CVE-advisory's OWN target image (not merely the sibling daemon image that happens to surface the symptom), and
- (ii) the wall-record (b) `classes-not-attempted` and (d) `why-no-other-class` fields populated.
A submitted-ticket image is not coverage. The gate is typed: missing (i) returns `submitted-ticket-own-image-missing`; missing (b) returns `submitted-ticket-wall-record-b-missing`; missing (d) returns `submitted-ticket-wall-record-d-missing`.

### `needs-diff` / `needs-reach` timeout
A lead with `status: needs-diff` or `needs-reach` is a deferred action item, not a wall. The overseer must:
- Schedule the diff + reach probe within the same session for high-signal components (advisory top-queue, priority ≥ 90).
- If it cannot be scheduled, downgrade it explicitly with a build-bounded reason and a concrete re-probe date.
- Never let a high-signal component sit in `needs-diff` across multiple sessions without action.

This is enforced structurally: `scripts/enforce_needs_diff_timeout.py` runs from `scripts/self_audit.py` every `APPLEWORM_NEEDS_DIFF_ENFORCER_INTERVAL_SEC` (default 1h). After `APPLEWORM_NEEDS_DIFF_TIMEOUT_DAYS` (default 7) with no diff/reach probe, it marks priority ≥ 90 cues as `queued-diff` and lower-priority cues as `deferred` with a build-bounded reason via `appleworm-mem research-intel mark`. The `research-intel-needs-diff` self-audit finding surfaces promotion/deferral actions and any enforcer errors.

### Methodology-coverage re-open trigger
A previously-dead component is automatically re-opened when:
- A new build drops and the component changed,
- A new bug class was never attempted on the component,
- The current advisory names the component high-signal,
- The wall record is missing the required (a)–(d) coverage list.
On re-open, load the appropriate skill (e.g., `hardware-accelerator-kext` for accelerator kexts) and audit with the missing methodology.

### Post-mortem to skill pipeline
When the loop misses a bug class on a component it had marked dead:
1. Write a post-mortem memory file (`project_appleworm_<topic>_postmortem_YYYY-MM-DD.md`).
2. Update `known-walls`, the per-surface skill, and any affected intel entries.
3. Schedule a coverage audit of all other components with the same methodology gap.

### Miss-review root-cause typing — reach gap != methodology gap
When writing a miss-review/disposition for a published CVE the loop did not find first, type the root cause by what actually blocked a hunt, not by what is cheapest to "fix":
- If the vulnerable code is OBTAINABLE on a current or N-1 build (ships in a public IPSW / dyld_shared_cache / pkg you can `ipsw extract --remote --ranged` + patch-diff) and you simply never staged and diffed it, the root cause is a **target-staging / reach gap** (`needs-target-map` | `needs-reach` | `missing-input`); the remediation is to STAGE the image and run the N-1->N diff. It is NOT a `methodology-gap`, and adding a skill does NOT close the lead.
- `methodology-gap` is valid ONLY when the bug CLASS had no detection path even with the target in hand. An attacker-delivered-file -> privileged-parser memory-corruption bug in any container (SQLite / Core Data / plist / image / font) is already the core parser-memory-safety class; its absence as a named skill is not a methodology gap.
- A reachable-but-unstaged CVE stays an OPEN staging action until the diff runs or a build-bounded wall records why the image cannot be fetched. This never lowers Gate 0: a bug found by patch-diff with no runtime artifact on a reachable victim is still static-only (HOLD), never a submission.
Instance (proven 2026-12-23): CVE-2026-145459 (iOS MobileBackup `backupd` crafted-SQLite backup parse) was typed `methodology-gap` and skill-papered, yet `backupd` extracts from public IPSWs (27.3 vs 27.3.1) by ranged HTTP for a straight patch-diff (one new string `Backing up file directly`, -42 KB, in MBFileScanner). The mistyping masked the real, doable staging action.

## Sweep-narrative bias — concrete primitive beats association
A sweep that finds **one concrete length-trusting primitive** is NOT a "mostly hardened" surface. Do not let the headline "systematically bounds-checked" downgrade a verified device-served OOB read into a "residual low-prob lead." The existence of hardened sibling parsers (IOUSBHostFamily core, HID, Audio, NCM) says nothing about whether `AppleUSBHostBillboardDevice`, a Hub walker, or an IAD parser validates its array count against descriptor length. Each parser is its own leaf; each array count is its own primitive.

**Rule:**
- Any device-served parser that reads an attacker-controlled `count` / `index` / `length` field and uses it to loop or index into a descriptor WITHOUT a visible `bLength` / `wTotalLength` cross-check is a **P0/P1 lead**, not a residual.
- A sweep may conclude "NEG" for the audited leaves only. It may NOT conclude "NEG" for unaudited leaves by association, and it may NOT label a concrete primitive "low prio" because other leaves were hardened.
- Before a component family is declared dead, every leaf named in the sweep's "residual" list must either be verified or explicitly queued with a build-bounded reason.

## OOB-read / KASLR-defeat priority — any boundary, not just device-served
A kernel or privileged-daemon OOB READ that returns attacker-influenced bytes to a **distinct unprivileged victim** is a **submission-tier finding**, not a consolation prize. It defeats KASLR / ASLR, enables chaining, and crosses a real privilege boundary. This applies to device-served kernel reads (kernel heap → uid=501), to pre-auth network-daemon response parsers that copy past the end of an allocation into their reply (heap metadata / slide → remote/unprivileged client), and to a userspace parser OOB read whose bytes are **re-encoded into a derivative image** that the attacker gets back (leaked heap → output pixels).

**Reference instances:**
- `AppleUSBHostBillboardDevice` `UsbBillboardSupportedModes` leak (device-served kernel heap → `IORegistry`).
- Re-encoded-derivative pixel exfil (Fortbridge libheif remote-calibration write-up, 2026-10-05): an image-parser OOB read whose bytes land in the decoded plane, then a distinct consumer (QuickLookThumbnailsAgent / `qlmanage` / Photos / Preview) re-encodes a thumbnail/JPEG/resize and returns the leaked heap bytes to the attacker as output pixels. The lossy downscale is survivable (median of each source byte's block). This is a submission-tier KASLR-defeat, not an info-leak-w/o-chain; the re-encode step IS the exfil sink. The two libheif bugs themselves were advisory-sourced, so this is a variant-by-spec hunt on Apple's own CMPhoto/ImageIO HEIF decode (derived-item / grid geometry vs backing-plane), not a code-reuse variant.
- Kernel-emitted packet exfil (public guest-to-host write-up, 2026-10; Linux fix `6785011f8b16`): bytes past a packet's linear data left the host as IPv4 options in fragments the host itself emitted, captured by a distinct host. No daemon is in the path; the typed sink is `network-egress`.
- `screensharingd` `SendRSAResponsePlainAuthentication` reading `length@0x88` from a 140-byte RSA response and copying `0xffff` bytes into an `NSData` (pre-auth heap OOB read). **Mapped by a prior pass to CVE-2026-43777 (Apple tier = DoS, credited Junming C. / Chapoly1305) — but VERIFIED 2026-08-14: the code is byte-identical on 26.6.1/25G76 and 27.0/26A5388g, i.e. NEVER PATCHED, so that mapping is unproven. The OOB read demonstrably executes (len=10 -> `ldrh` 126 B past the calloc) but does NOT fault and the bytes are consumed as RSA ciphertext, never returned. NOT submittable for lack of any observable side effect — NOT because it is fixed. Re-open if a fault or leak primitive is found.** **Patched by 27.3/26C5047e (length gate at 0x10006aee0: rsaDataLen >= 0x18a and len@0x88 < 0x101; runtime proof on SIP-on VM: "rejecting auth because client sent invalid RSA plain data" for len 0xffff); re-open only on builds before that.**

**Rule:**
- Any OOB read with a reachable exfil sink to a distinct victim (IORegistry, scan result, syscall output, file content, daemon response, network reply, **re-encoded-derivative pixel read-back**, **kernel-emitted network egress**) is scored as a **Tier-B/C lead** minimum, not Tier-D info-leak-w/o-chain.
- Record the channel with the TYPED `appleworm-mem observe -exfil-sink` field (`reencoded-derivative-pixel` | `network-egress` | `ioregistry-readback` | `daemon-response` | `scan-result` | `syscall-output` | `file-content` | `none`), never in `-note` prose. A real kind keeps the lead off the terminal-no-progress fold; only `none` — asserted AFTER enumerating the kinds — lets it fold. The fold gate (`terminalNoProgressHoldEvent`) reads this field, not substrings, so "no exfil channel" in a note can no longer auto-park an OOB-read lead.
- Do not require a companion write primitive to keep an OOB read alive. Capture the leak/read artifact first, then hunt the write primitive in parallel.
- The loopback trap still applies: leaked bytes must be provably non-attacker-supplied (kernel pointers, heap slide, other-process data).
- A leak claim needs `LEAK_ORACLE_VALID=1`: every attacker-controlled byte (payload, headers, metadata) guard-filled, a control run with the mutation off showing no extra bytes, claimed bytes nonzero and disjoint from the guard set, and a second independent observation channel agreeing. "Not equal to my fill byte" is not proof. Procedure: `info-leak-aslr` §3a.
- The phrases "info-leak-w/o-chain", "residual", and "low-prob" are forbidden for this class unless red-team proves the exfil sink is illusory.

## Deferred concrete primitives rot — verify or escalate in the same pass
A concrete primitive (disasm anchor + reachable code path + candidate PoC) that is pushed to "low prio" or "deferred" without a scheduled re-queue or operator escalation has a high probability of being lost. This happened to `AppleUSBHostBillboardDevice` (flagged 2026-06-22, deferred six weeks, then captured externally), `AppleUSBXDCI` (staged PoC waiting for Cynthion), and the USB short-response siblings.

**Rule:**
- If a primitive has a disasm anchor, it must be verified or explicitly closed with a build-bounded reason in the same pass.
- If verification is blocked by missing hardware (Cynthion, GreatFET, test device), a sacrificial VM, or a debugger, escalate to the operator immediately and schedule a timed re-queue.
- "Hardware not available" is not a verdict; it is a blocker that must be resolved or the arm must be explicitly parked with the exact dependency and next retry condition recorded in project memory.
- **Record a reached primitive with the TYPED observe fields, or the finishing lane can't see it.** The moment a pass reaches a primitive (register control, arbitrary R/W, a controlled OOB read, or a crash with the vulnerable leaf on the faulting thread), record it with `appleworm-mem observe -primitive <root cause> -boundary <delivery/privilege boundary> -component-class <distinct victim>` — the typed fields, never only `-note` prose. The finishing lane (`yieldNextFromFinishingLane`) selects held reached-primitives by their typed `Primitive`/`Boundary` and drives each one to a distinct-victim Gate-0 artifact instead of re-leasing or parking it; `-component-class` names the victim that earns the conversion bonus. A primitive left only in the note is invisible to the lane and rots in the primitive-stage backlog (measured 2026-10: 506 held, 5 at artifact, 0 captured). Same discipline as the OOB-read `-exfil-sink` field: the gate keys off the structured field, never substrings of prose.
- **A Gate-0 artifact is not a finished finding until it is a `package-lint`-clean submission — the lane does not stop at the artifact.** The measured "5 at artifact, 0 captured" IS that premature stop. In the SAME pass, drive each distinct-victim Gate-0 artifact to a submittable package: (1) record the typed QA claims (`primitive_rung`, `distinct_victim`+`victim_proc`, `user_privesc`/`sandbox_impact`, `target_flag[_kind]`, and a complete `higher_rung_wall` when a higher rung walled); (2) GENERATE it through the pipeline (`packageFinding` → `submissions/<unix>-<slug>/apple/` = REPORT.md + README.txt + EVIDENCE_MANIFEST.txt + evidence/ + poc/), never by hand; (3) run `appleworm-mem package-lint -dir <pkg>` and iterate until clean. A Gate-0 artifact with no lint-clean package rots exactly like a primitive left only in a note. This binds MANUAL/operator escalations too: a hand-assembled one-off ZIP is a miss mode — it skips the QA_STATUS claims, the required REPORT sections, and the bijective EVIDENCE_MANIFEST that `package-lint` enforces, so it is non-submittable. NEVER call a package final/ready/delivered, or stage it to `~/Downloads`, before `package-lint -dir` is clean.
- **A PROVEN boundary with no primitive is also recorded with the typed field, or it rots the same way.** When a pass proves a reachability/privilege boundary — the privileged victim ingested attacker input across the boundary and responded (a 0666 root socket that accepted a request, a daemon that parsed your blob) — but reaches NO primitive because the obvious parsers are hardened, record it with `appleworm-mem observe -lead <L> -surface <victim> -outcome hold -boundary <uid-501 -> root over the socket>` and NO `-primitive`. `routeEscalation` opens a persistent `StageBoundary` escalation (one rung below primitive) and the finishing lane drives its un-hunted sibling angles (other opnums/parsers/leafs) to a primitive. Do NOT abandon the proven boundary to a fresh breadth lead, and do NOT write the proof only to a prose memory note — a prose note is invisible to the loop, so the proven boundary rots (the srvsvc uid-501→root boundary rotted for weeks exactly this way). The boundary stays the depth target until a primitive is reached (then it promotes to `StagePrimitive` via the reached-primitive rule above) or every angle walls with a typed root-cause, at which point it is a teed-up operator-taste handoff, not a silent fold.

- **A package held for a shipping-build provenance gap is recorded with the TYPED `required_*` fields, not a prose note, or the ready/sent gate is blind to it.** When you hold a package because its runtime proof ran on a lab base/build the shipping release has SUPERSEDED (a seed vs the shipping build, or a newer build whose security content touches the finding's component), record the hold with the typed fields: `appleworm-mem package-status -dir <d> -status hold -blocker-class lab-base-absent -required-build <shipping-build> -required-base <sipon-base> -required-sip on -next-action "replay on <build> SIP-on, then clear with -required-build NONE"` -- never a prose-only note. The submit/sent gate (`packageReadyLabResourceRequirementIssues`, single source in `packageLintIssuesForStatus`) refuses submit-ready/gated-review/sent while any `required_*` is set, and the `doctor` sweep auto-downgrades a promoted one back into the lab-base hold lane; a prose note is invisible to the gate, so a prose-held package can still be promoted and shipped on a patched build (the PackageKit 1797268158 near-miss: proof on 27.3 seed 26C5056a while shipping 27.3 = 26C62 patched the exact component). Clear only after replaying the proof on the required build, with `-required-build NONE -required-base NONE`.

## Frame rotation and ledger hygiene

A re-queued high-value surface is meaningless if the hunter never visits its payout frame. The loop must balance exploitation of current focus with coverage of starved high-tier frames.

### Frame rotation fairness
- No payout frame may be starved for >36h when it contains active high-signal leads (priority ≥ 90 or advisory top-queue).
- When a component family is re-queued at P0/P1 (e.g., accelerator kexts for memory-corruption), the focus MUST rotate to that frame for at least one full hunter cycle so the new methodology gets airtime.
- The adaptive controller's `data/focus.json` state is a runtime artifact, not a permanent strategy. If self-audit reports a frame starving while the current focus is lower-priority, override rotation explicitly.

### Ledger hygiene
- `data/submitted_surfaces.json`, `data/submitted_surfaces_portal_*.json`, and `data/learning/suppress.json` MUST exist, be in sync across hosts, and be committed/clean before any deploy. A missing or dirty submitted-surfaces ledger silently disables the crash/flag gate and `packageFinding` dedup, causing submitted/dead arms to re-rank at their frozen mean.
- Before each deploy: `git status --short data/submitted_surfaces.json data/submitted_surfaces_portal_*.json internal/huntstrategy/learning/feedback.go`. If dirty, reconcile with the operator/M2 ground truth; do not deploy with stale ledgers.
- Any change to these ledgers must be accompanied by a note naming the ticket or reason; unexplained drift is a blocker.

## False-positive memory — KILLED-FP

A convincing lead that took significant time to disprove will re-appear in the next scan, session, or tool output and waste the same time again unless the artifact and disproof are durably recorded.

**Rule:**
- Use `KILLED-FP` for a lead that was investigated and disproven. Do not use `TESTED-CLEAN`, `rejected`, or `wall` for these — those states describe the target, not the recurring artifact.
- Record: what the artifact looked like (signature/pattern/sample), the disproof, the cost in minutes, the surface/strategy, and the build/source context.
- Store it in `data/learning/false_positives.jsonl` via `appleworm-mem observe -outcome killed-fp`. `-build` is REQUIRED and names the exact target build the disproof was read from; the command exits 2 without it.
- Always pass the typed `-disproof-class` (`compiler-codegen-phantom` | `input-validated-before-use` | `same-process-self-boundary` | `loopback-attacker-supplied` | `oracle-tautology` | `by-design-constant` | `recoverable-dos` | `not-apple-boundary` | `duplicate-submitted` | `environment-side-effect` | `stale-provenance` | `unknown`). `unknown` is a last resort, never the default, and the cause never goes in the disproof prose instead: recurrence analytics and every downstream suppressor key off the typed field.
- **A disproof that cites a guard is valid only on that guard's build.** If the disproof rests on a specific check, bound, validator, or instruction pair, re-disassemble that guard on the OLDEST supported build in the matrix before writing the row — the guard you are citing may BE the vendor's patch. This lost CVE-2026-84572 (udf `ReadCurEntry` `cmp x22,x0 / b.gt`).
- A variant-diff lead disproved as pure compiler codegen churn (if-chain lowered to a jump table, ARC strong-setter expansion, rebased address materialization) is `-disproof-class compiler-codegen-phantom` AND must carry `-location 'binary:function'`. That pair is what teaches the differ's benign-codegen suppressor, so the same phantom does not re-rank on the next build; a binary-only location deliberately suppresses nothing rather than blinding a whole image. Confirm the emitted `benign_codegen_suppression=added` line — the ledger row alone is not the fix. If a later retrospective proves the symbol really was patched, record the miss class `benign-codegen-false-negative`, which permanently refuses further suppression of that symbol.
- An UNANCHORED killed-fp row (no `-build`) is a build-bounded HOLD, never a dead verdict. `falsePositiveProvenanceCompatible` treats it as suppressing nothing, so the arm stays huntable on every build until someone re-checks it and records an anchored row.
- Before investigating any new lead, grep the false-positive ledger. If the same artifact pattern was already killed on THIS build, reuse the verdict and cite the prior record.
- A killed-fp record ages out only when the source code, target build, or boundary changes in a way that invalidates the disproof. Until then it is a durable negative result **for the build it names**.

This is the structured-field replacement for free-text "don't re-hunt" notes and per-lead mental memory. Gates must key off the ledger, not prose.

## Status evidence and actionable prerequisites

Operator-facing APPLEWORM status, deploy, cleanup, and incident replies must separate `Verified` facts from `Inferred` conclusions. Verified means backed by a named command, log line, file, typed row, or filesystem/runtime check from the current host. Inferred means a conclusion drawn from verified facts; do not claim it as done until a direct check proves it. Name the next check that would promote an inference to verified.

A missing but feasible prerequisite is an action, not a terminal blocker or hard wall. This includes user-based setup such as GUI login, device connection, owned peer/session setup, consent state, or signing/profile setup. Treat it as an actionable prerequisite/resource delta while it can plausibly be performed; call it blocked only when the prerequisite cannot currently be executed and the exact external dependency is named.

## Skill load-triggers (procedures moved out of this core)

Load the matching skill BEFORE the phase — it carries the detailed checklist this core only summarizes:
- **feedback-loop-optimizer** — at the start of every hunt/self-improvement cycle and whenever writing outcomes to memory: typed action → cheap filter → external oracle/checker → observation with objective stop_rule, progress marker for time/proactive loops, structured provenance/state, bounded parallelism, and durable memory write.
- **apple-verify-gates** — before calling ANY finding verified/ready: the §1–§12 VERIFY checklist (return-code≠proof, SIP-on target-version, MTE→reproduce on M2, default runtime, end-to-end + double-verify, public-API differential, static reach ≠ reach, oracle validity).
- **apple-verify-memsafety** — before claiming any OOB / UAF / heap / stack / type-confusion primitive (caller trace 2+ frames, `malloc_size`, ObjC msgSend, NULL-deref vs write, IOKit `IOExternalMethodArguments` ABI table, decode read-vs-write).
- **apple-red-team** — before calling anything submittable (the 15 rejection angles, counter-argument rule, anti-pattern traps, the loop's false-positive taxonomy).
- **apple-submission-report** — when writing, finishing, reviewing, or opening `apple/REPORT.md`, drafting portal copy, or assembling the Apple upload ZIP under `apple/` (report structure, ZIP/Xcode rules, evidence-claim mapping, file audit, cadence, resubmission, PoC standards, cleanup, pre-submit checklist). Load for report work even when the request does not say package or ZIP.
- **apple-target-flags** — when a finding reaches register control / arbitrary R-W / code-exec / TCC-DB modification, or to classify a flag as not-applicable.
- **appleworm-pass-provenance** — at hunt/self-improvement pass start, and before trusting cross-pass evidence, source diffs, generated repros, duplicate suppression, stale negative verdicts, or package readiness. It pins source/build/artifact provenance; a mismatch is HOLD/retry-later, not ready/duplicate/non-viable/hard-wall.
- **auth-bypass** — when auditing any authentication boundary: local Aqua/session-state auth (keychain/userauthd, Authorization Services, LocalAuthentication, CryptoTokenKit/SmartCard, daemon auth helpers) AND network-facing authentication protocols (SRP/PAKE, RFB/VNC/Screen Sharing, SSH, IPSec/racoon, VPN, wireless pairing). Covers stale success return codes, unchecked `A mod N == 0`, and security-type negotiation accepted as auth-complete.
- **sqlite-persistent-store-parse** — when a privileged or sandboxed consumer opens an attacker-delivered SQLite / Core Data / WAL / persistent-store DB and parses rows/blobs/serialized values (MobileBackup/backupd/AMPDevicesAgent iOS-backup ingest, Spotlight/mdworker importers, knowledgeC/biome, chat.db). Drive the trusted count/byte-length/varint/class-tag past SQLite's own checks; Gate-0 needs a crash in the DISTINCT consumer, never the harness. Anchored on CVE-2026-145459 (in-the-wild).
- **network-transport-mitm** — when auditing whether a shipping Apple TLS/transport client (Security/Network.framework/CFNetwork/boringssl) accepts a forged, mis-chained, wrong-host, or downgraded session from a privileged-network-position attacker. Complements auth-bypass (handshake state machines); this owns certificate/trust/negotiation validation. Honest tier: usually Tier-D unless the intercepted session carries credentials or trusted config/update content.
- **hardware-accelerator-kext** — when hunting AppleAVE2, AppleAVD, ANE, GPU, JPEG, scaler kexts; use lifecycle / state-machine / race methodology, NOT dispatch-size overflow or parser counted-writes.
- **deferred-metadata-trust-inversion** — when an offset, start/stuff pair, fixup, or length backpatch that authorizes a later write is validated before a transform (header strip, decapsulation, re-framing, copy between buffer pools) and applied after it. Check and use are pipeline stages, not a thread race, so race-toctou coverage does not count; list the class in wall-record (b) until it is attempted.
- **negative-space-differential** — before any dead/hardened/NEG verdict on a surface with sibling leaves (an XPC/MIG interface with many selectors, a parser with many field-handlers, a daemon with many entry points, a dispatch table, a resource reachable by several code paths). Enumerate ALL siblings, find the guard the majority enforce, and flag the sibling that OMITS it. The omission bug has no dangerous construct to match — only the sibling differential reveals it. Project-wide; `auth-bypass` and the capability-deputy census are instances.
- **xnu-source-audit** — when a lead, wall record, or advisory names open-source kernel code: derive and fetch the newest published XNU tag into the runtime cache, reason in source, and confirm every guard or absence on the shipping kernelcache before any verdict. A missing checkout is an actionable prerequisite, not a fold.
- **appleworm-rulebook-eval** — before editing `AGENTS.md`, `CLAUDE.md`, or any skill file, and after any rule change. Add/run a failing scenario so the rule text actually instructs.

Authoring or refining a skill (the `meta-evolve` medium): follow `skills/skill-standard.md` — the kind taxonomy (class / process / dossier), the required house-shape sections per kind, the evidence-anchor rule, and the additive-only editing rule that forbids weakening a skill that already works.

## Formatting

Do not hard-wrap prose at 80 columns or any fixed width. Apple submission packages use Markdown for the primary written report (`REPORT.md` + `README.md`); supplementary evidence (`TARGET_FLAG_RESULT_*.txt`, logs, IPS, command output) stays plain text. Preserve exact line breaks only for code/logs/crash excerpts/tables.

## Output style — operator chat (ADHD-optimized)

Operator-facing chat loads `skills/i-have-adhd/SKILL.md` and follows its rules: lead with the next action, number bounded steps, restate state every turn, suppress tangents, give concrete time estimates, make wins visible, and drop preamble/recap/closings. Hunter-loop prompts keep their existing task-optimized structure and do not load this skill.

## Structured signals, not substring matching (HARD RULE)

Every APPLEWORM gate, classifier, router, and scorer keys off STRUCTURED fields — typed enums (`winClasses`, `CoverageMethods`), typed statuses (`PACKAGE_STATUS`, escalation `Stage`/`Status`, the verdict ledger), explicit tags/flags, and structured ledger columns — NEVER substring/keyword matching of free-text report/note/prose. Substring matching is brittle: it false-flags a legitimate finding that is worded differently, false-fires on an incidental mention, and rots silently as wording drifts. If a gate needs a signal that is not yet structured, ADD the structured field first (extend the schema and make the producer populate it), then gate on that field. A substring-matching gate is a defect even when it appears to work today.

## Single source of truth — no scattered shared state (HARD RULE)

A list, set, enum, mapping, threshold, or constant that more than one site depends on is defined ONCE and imported or derived — never re-typed as a parallel hand-maintained copy in another file or language. Parallel copies drift silently and one goes stale unnoticed: the 2026-10-23 tart-vm rot shipped because the hunter's withhold set (`HUNTER_PRETARGET_RESOURCE_BLOCKER_SUBTYPES`, 13 subtypes) and the re-probe/detect set (`RESOURCE_REPROBE_SUBTYPES`, 4) were parallel copies that drifted — 9 blocker subtypes were withheld from leasing yet never re-probed or surfaced, so they rotted invisibly for weeks. When two languages must share a set, generate or export it from the one definition; never hand-copy it.

Corollary — prefer default-OPEN to a hand-maintained whitelist. A filter that `continue`s, drops, or skips anything absent from a hand-kept set makes every new or forgotten case invisible BY DEFAULT. Detection and visibility must be default-open: iterate everything and exclude only by an explicit, justified blacklist. Only an ACTION that genuinely needs a per-item capability may gate on a lookup — and absence from that lookup must SURFACE the item (operator-gated), never silently drop it.

## TL;DR (rules broken most)

1. Return code != proof. Observable side effect only.
2. SIP-off = artifact, not vuln — verify on the SIP-on target version (EXCEPT App-Sandbox/Seatbelt/TCC boundaries, which are SIP-independent when a denied-baseline proves enforcement).
3. Theoretical chain = don't report. Build it. Run it. Show impact.
4. Leaf function != vuln. Trace 2+ caller frames for memory-safety claims.
5. Subagent/loop "EXPLOITABLE" verdict = untrusted. Verify every address yourself.
6. Static call-graph reference != runtime reach. Need a panic IPS / log line from the privileged side.
7. Recoverable DoS without boundary bypass = NEG / out of scope.
8. PoC must run in the target's default runtime, not a contrived runner (shrunken pthread, lowered rlimit, GuardMalloc, DYLD_INSERT).
9. If Target Flags apply, push for the flag (or a 300%-sure hard wall) before calling the finding ready; a `FLAG_CAPTURED` must be produced by the primitive crossing the boundary, never read in-process and embedded.
10. MTE tag-fault on the M5 host != unexploitable — reproduce on the non-MTE M2 (§2a).
11. Subagent/loop "NEG / can't-reach / hardened" = untrusted too — break the wall yourself before folding. Verify the WIN as hard as the wall.
12. A CONTROLLED OOB READ (attacker controls the read address) is an arbitrary-read primitive (commpage-user capturable + info-leak), NOT recoverable DoS — steer it to a secret AND surface the value before classifying as DoS.

13. Standalone Apple-library self-corruption is not a boundary. Need distinct victim/consumer artifact; fake contexts and same-process Target Flags stay HOLD.
14. **Concrete primitive beats sweep narrative.** A verified length-trusting count/index/length field is P0/P1 even if sibling parsers are hardened. A device-served kernel OOB read that reaches userspace, or a pre-auth daemon OOB read that returns bytes to a distinct client, is a submission-tier KASLR-defeat primitive, not a low-priority residual.
15. **Deferred primitives rot.** If you have a disasm anchor and a candidate PoC, verify or explicitly close it in the same pass. "Low prio / deferred" without a re-queue or operator hardware escalation is a miss mode, not a verdict.
16. **Prove the oracle could have said no.** Any "state changed / file gone / value absent" artifact needs an `ORACLE_VALID=1` assertion showing the same uid and same API saw the victim PRESENT before the trigger, plus a privileged re-check. `test -e` is false on EACCES, so a victim behind a `700` dir is permanently "absent"; asymmetric victim/control perms make the gate a tautology. Replay count and DOUBLE_VERIFY do not protect against this — a deterministic-by-construction artifact survives both.

## Severity calibration — honest tiers, no hedging

A report's severity must be anchored to demonstrated impact, not wishful thinking. Apple triagers see 50–200 reports a day and give each roughly ten minutes. Inflated severity burns trust and wastes the 5000-character portal reply budget on defensive explanations.

**Process before claiming any tier:**
1. Build the impact metric-by-metric: attacker position, boundary crossed, bytes affected, attacker control over the primitive, exfil sink or state change, preconditions, and whether a chain is proven or only theoretical.
2. Map to the APPLEWORM payout tiers in Gate 1: S ($250K+), A ($100K+), B ($50–100K), C ($25–50K), D ($5–25K), NEG ($0 + standing strike).
3. Apply downgrade counters explicitly: victim interaction required, no sensitive data reachable, no proven cross-user/boundary impact, theoretical chain, recoverable DoS, SIP-off/headless artifact, or same-process capture.
4. **Banned phrases:** "could potentially", "may allow", "might enable", "under certain conditions", "with some effort". Use "demonstrates", "proves", "returns", "writes", or "reads" only for what the artifact actually shows.

**Examples:**
- A controlled kernel OOB read that leaks heap slide to an unprivileged userspace process is Tier-B/C (KASLR defeat, real boundary), not Tier-D.
- The same read without a proven exfil sink is a HOLD, not a Tier-D submission.
- A read primitive with no write primitive or code-exec chain stays at the read tier; do not call it Critical because "it could lead to code execution".

If the honest tier is lower than you hoped, either build the chain or report the lower tier. Never inflate.

Privileged-service reach, logs, or dispatch into a routine that immediately rejects the caller is zero payout impact unless an exploitable routine produces a concrete state change, data exposure, auth/consent bypass, crash, or other user-visible effect. No exploitable routine means no impact and no payout.

For result/callback handlers such as `GuestAccessResult`, predictable or brute-forceable tokens are zero impact unless a legitimate pending request object exists, the attacker can obtain or control the matching token before decision, or the pending-object/token validation is bypassed to produce allow/data/session/crash effect. ACK, log, or no-matching-request behavior is a hard wall for payout.

## The Golden Rule

Cannot demonstrate end-to-end, visually, on stock SIP-on macOS = NOT a vuln. No report.

## MLX fallback backend (backend of last resort)

When Claude, Codex, and Kimi K3 are all capped or unavailable, the autonomous
hunter may route cycles to the local MLX model via `runner/hunt-mlx.mjs`. MLX
fallback is explicitly allowed for capped-fallback operation, but it remains the
backend of last resort and is bound by the same gates:

- Autonomous MLX hunt cycles are **disabled by default**. Set
  `APPLEWORM_MLX_HUNT_ENABLED=1` to opt in. The 30B-quality local model cannot reason
  end-to-end about vulnerability research; keeping it disabled lets the circuit
  breaker pause cleanly when every frontier provider is down instead of burning
  leads on low-quality output.
- Gate-0 is NOT relaxed. A finding written under `findings/` must still carry a
  runtime artifact (crash/panic IPS, dtrace log, FLAG_CAPTURED, or captured
  observable side-effect). Static-only output is a HOLD, never a submission.
- Target Flags still require the real capture-run audit from
  `apple-target-flags`: full 64-bit match, zero loopback bits, value produced by
  the primitive across a boundary, and a distinct victim process.
- MLX output is never a final verdict or submission authority. Any package-ready
  claim must receive a subsequent frontier (Claude/Codex/K3) confirm before it is
  marked submit-ready or sent to Apple.
- **The local MLX model is now frontier-tier; the "weaker / last-resort / separate-confirm" framing above described the RETIRED Qwen-30B and no longer applies (operator correction 2026-12-22).** The MLX backend now serves a FRONTIER-TIER model — `grant-ai/GLM-5.3-Flash-Abliterated-MLX-4bit` on the blastoise-1 MLX-only rig; the ~30B Qwen profile the surrounding text calls "weak" is retired and no longer deployed anywhere. A frontier-tier model served over MLX is a full frontier backend for verdict purposes: it self-confirms exactly as Claude/Codex/K3 do, under the same Gate-2 VERIFY gates and the same Gate-0 artifact bar — no weaker, no stronger — and needs no separate cross-model confirm. Unchanged: Gate-0 (a runtime artifact is required whichever model drove the hunt) and the operator-gated SEND to Apple. Classify a backend by a declared capability-tier field, never by the MLX transport or a model-name substring.
- Source/control-plane changes remain overseer-owned. A hunt cycle must not edit
  `runner/`, `scripts/`, `internal/`, `cmd/`, `skills/`, `AGENTS.md`, or
  `CLAUDE.md`; route those to the overseer.

Advisory/on-demand MLX (e.g., `runner/mlx-ondemand.mjs`) remains available
whenever `APPLEWORM_LOCAL_LLM=1` and does not require `APPLEWORM_MLX_HUNT_ENABLED`.

The local model has smaller context and weaker reasoning, so keep MLX cycles on
cap-safe yield work and bounded artifact gathering. Move conversion, PAC/PC/flag
escalation, and final packaging back to a frontier backend as soon as capacity
returns.

## Model endpoint vetting

Not every "local" or "free" endpoint is safe for Apple bounty research. The deciding questions are: **who operates it?** and **why is it free?**

- **On-box endpoint (your GPU, your process):** safe for client/target dumps, source snippets, IPS excerpts, and payload shapes. This is the only tier that may see sensitive material.
- **Cloud endpoint accessed as a tool:** acceptable for scrubbed technical work if the provider is a named company with real terms. You choose what leaves on every call.
- **Base-URL redirect (`*_BASE_URL` pointed at a third party):** NEVER. A redirect removes the per-call choice and exfiltrates every prompt, file read, and tool result. This is not a config change; it is an exfiltration channel you built yourself.
- **Free pool with no account/terms:** assume logged and hostile. Do not send client/target material.
- **Router on localhost forwarding to a cloud free tier:** the router is only a pipe; the host at the far end is a third party. Treat it as cloud, not local.

**Before using any new endpoint:** fetch it without installing if possible, read where it sends traffic, check for `eval`/`exec`/`subprocess`/`pickle`, confirm credentials go only to their intended service, install it isolated, pin the version, and bind any local proxy to `127.0.0.1` never `0.0.0.0`.

**Routing order:**
1. Deterministic tool first (grep, sink scanner, jq, bounded extraction).
2. On-box model for bulk/offload of scrubbed or client material.
3. Cloud tool only for scrubbed technical work with per-call control.
4. Frontier peer only for judgment gates (kill false positives, break stuck loops), never for bulk.

The verdict on a finding is always yours; a model endpoint widens input but never closes a verdict.

## Don't stop until every case is walled (no premature stops — ALL authorized work)
Once authorized to work — a hunt, a dev / self-improvement task, a multi-phase goal, a batch, a review — you do NOT stop, pause, hand back, or ask permission until EVERY remaining case has a wall PROVEN to the GATE-0c standard: exact blocker reached, exact thing attempted, a fresh artifact/log/command output from the failure, >=1 alternate tried, and a root cause for why it cannot proceed. "Done" = a proven wall for ALL cases, never a proven wall for one case plus a plan for the rest.

These are NOT walls — they are the work; resolve them and continue, silently, in the same turn: risk, ambiguity, cost, a hard or multi-site next step, a design fork, "I've done a good increment", "the rest needs a schema change / careful work", or needing to choose between options (pick the safe, reversible default and proceed). Only a genuinely IRREVERSIBLE outward action — send/delete/push-to-Apple/anything hard to undo — waits for the operator; reversible dev work, probes, and reads never do.

Forbidden soft-stops — each is a rule violation whenever any case is still un-walled: "pausing here", "I've shipped the tractable ones", "say the word and I'll continue", "proceeding unless you redirect", "I'll hold it until you've got what you need", "this is risky/ambiguous so I'll checkpoint", naming the "next increment" as a sign-off instead of doing it, and any "should I keep going / stop here / one more push?". If one case is genuinely walled, record it in ONE sentence and IMMEDIATELY continue to the next un-walled case — summarize-and-wait is a stop. A re-firing Stop-hook or goal means the bar is NOT met: keep working, do not re-explain the pause. Only a proven wall for every case, or the user saying stop, ends the work. (Generalizes GATE 0c beyond vuln verdicts and supersedes the former hunt-only "No stop-prompts during hunting".)
## Context Awareness (every session start)

Read `MEMORY.md` index + relevant project memories · scan `0day-hunt/reports/`, `~/Desktop/`, `~/Downloads/vuln*_submission.zip` for prior work · check the dead-end list (don't re-hunt) · check Apple ticket status (don't duplicate live tickets) · run a **methodology-coverage audit**: for any component marked `dead`/`fold`/`hardwall`/`neg` that appears in the current advisory high-signal list or changed in the latest build, verify the wall record contains the required (a)–(d) coverage list from `known-walls`; if not, re-probe with the missing methodology. Load `appleworm-pass-provenance` before trusting or suppressing any cross-cycle evidence: old build/source/package proof is HOLD/retry until replayed or matched by exact source/build/artifact provenance. On a macOS build bump, run `appleworm-mem coverage -gaps` and re-probe patched/hardened surfaces for regression — a mitigation Apple removed (REVERSED) is a high-priority lead, not a dead one (see `known-walls`).

## Hunt Reflex — check before every move

These fire automatically before any significant action. A "no" means stop and fix the violation before spending the next token.

- **Long-running work fail-fast?** For external commands/resource materializers, process liveness is not progress. Within a bounded observation window, require a named artifact, byte counter, log phase, typed row, or status delta to change. If none changed, terminate only the worker-owned child, release the lease/lock, record typed no-progress/materializer-stalled with missing artifact + last checked delta, and stop/pivot/repair before retrying. Never clear a WARN/readiness blocker because a process is merely running.
- **Goal visible?** State the objective in one line and have a written plan/todo before touching anything.
- **Loop bounded?** Before risky/expensive work, name the structured loop state: lead, lease, objective, stage, next action, cheap filter, external checker/oracle, expected artifact, objective stop rule, progress marker, parallel group, and cleanup/release action. Time/proactive loops need artifact/counter/typed-row/state-delta marker that changes before next iteration; no-change means paired observation plus stop/pivot/repair. "Until done/confident" is not a stop rule.
- **Maker/checker separated?** The worker that proposes, mutates, or runs the target cannot be the final verifier of its own claim. Completion needs deterministic output, a Gate-0 artifact, package lint, Target Flag audit, or a checker subagent reviewing produced artifacts.
- **Right host?** Mutating work belongs on the M2 runtime root unless the operator explicitly asked for local. Non-M2 checkouts stay disabled via `data/APPLEWORM_LOCAL_DISABLED`.
- **Provenance loaded?** Before trusting cross-pass evidence, source diffs, generated repros, duplicate suppression, stale negative verdicts, or package readiness, load `appleworm-pass-provenance`.
- **Gate 0 artifact?** A finding ships only with a runtime artifact from a distinct victim across a real boundary. Static-only, harness-only, or same-process captures are HOLD/NEG.
- **Omission differential run?** On any surface with sibling leaves (XPC/MIG selectors, parser field-handlers, daemon entry points, dispatch arms, entitlement/consent gates), diff which siblings enforce a check and which skip it BEFORE any dead/hardened/NEG verdict. The highest-value bugs are negative space — an innocent-looking leaf missing the guard its siblings have (hotd0g, CVE-2026-84556); positive-space scanners (sinks, fortify-density, variant-diff) are blind to it. Load `negative-space-differential`.
- **Blind fuzzing?** Every campaign must be disasm-anchored, structure-preserving, and coverage-guided with the trusted field + mutation strategy recorded. Reject "fuzzed N samples" with no anchor.
- **Target Flag pushed hard enough?** If Target Flags apply, keep mutating toward `FLAG_CAPTURED`. `FLAG_NOT_CAPTURED` is only valid as a `hard_wall` with exact primitive, target flag, failed conversion step, alternate shaping, and root cause.
- **OOB read scored honestly?** A device-served or pre-auth daemon OOB read that reaches a distinct victim is a submission-tier primitive. Do not require a write primitive or label it residual/low-prob.
- **Bulk volume routed?** Never read huge traces/logs/dumps into the main context. Extract deterministically first, then hand small fragments to the offload/local model.
- **Finding verified?** Before claiming verified, load `apple-verify-gates` (and `apple-verify-memsafety` for memory-safety claims). Clear every §.
- **Red team passed?** Before submission, load `apple-red-team` and survive the default-REJECT stance.
- **Severity honest?** Build impact metric-by-metric. Ban hedging language ("could potentially", "may allow"). Never inflate to match a hoped-for tier.
- **False positive recorded?** A disproved convincing lead gets `KILLED-FP` with artifact + disproof + cost, not `TESTED-CLEAN`. Grep the false-positive ledger before re-investigating.
- **Model endpoint vetted?** Only on-box endpoints see client/target dumps. Never redirect the agent's own `*_BASE_URL` to a third party.
- **Parallel safe?** Read-only/disasm work runs in parallel; host-mutating steps (PoC execution, submission packaging) serialize.
- **Minimal and derived?** Do not create new abstractions, config knobs, broad refactors, skills, or helper files unless the current objective and checker require them. Do not hardcode target lists, builds, parser names, offsets, queue rows, or evidence names; derive them from source/diff/runtime enumeration/typed ledgers and record provenance.
- **Rule change tested?** Before editing `AGENTS.md`, `CLAUDE.md`, or any skill, load `appleworm-rulebook-eval` and add/run a failing scenario.

## Gate 1 — HUNT

**Target profile (high payout):** sandbox escape (App Sandbox → uid=501) · privesc (uid=501→root, root→kernel) · TCC bypass (Camera/Mic/FDA/Contacts/Location) · 0-click RCE (iMessage, RCS, AirDrop) · kernel code-exec + PAC bypass.

**Payout tiers (+ standing cost):** S $250K+ (0-click RCE, kernel RCE+PAC) · A $100K+ (sandbox→full system, lockscreen-with-data) · B $50-100K (TCC bypass, privesc chain) · C $25-50K (partial sandbox escape, significant data exfil) · D $5-25K (info leak enabling chain, auth bypass, logic bug) · **NEG $0 + standing strike** (DoS-only, theoretical chain, info-leak-w/o-chain, by-design, SIP-off artifact). NEG is worse than no-submit — each strike raises standing risk.

**Hunt strategies (ranked ROI):** CVE variant analysis (grep sibling paths for the same pattern) · trust-boundary audit (XPC/MIG/IOKit; flag `SecTaskCreateFromSelf`, `mach_host_self()` acceptance, PID-based auth) · fortify-density scan · semantic confusion (path/type/encoding disagreement) · TOCTOU at privilege transitions · forgotten surfaces (CUPS, mDNSResponder, configd, qlmanage, mdimporter, USB/BT/NFC/Thunderbolt parsers) · differential (sandbox vs not, SIP-on vs off, version N vs N-1) · **negative-space / omission differential** (enumerate a leaf's siblings — interface selectors, parser field-handlers, entry points, dispatch arms, entitlement/consent gates — and flag the one that OMITS a check the others enforce; the bug is the missing guard, not a bad construct; load `negative-space-differential`) · chain building.

**Fuzzing discipline:** NEVER blind/coverage-blind/random-mutation fuzzing unless the user EXPLICITLY asks. Every campaign must be structure-preserving (start from a sample that decodes; mutate only count/size/index/type fields keeping lengths self-consistent) AND coverage-guided (target uncovered code; consult/record the ledger) AND disasm-anchored (RE the leaf first, drive the exact trusted field). Before launching, document the leaf function, the trusted field, the mutation strategy, and the coverage target in project memory; results without that anchor are invalid for submission.

**Open-ended discovery (default-open hunting):** the enumerated win-class / focus-frame list above is a priority RANKING, not an exhaustive definition of what is in scope; this is the project's default-OPEN rule (see "Single source of truth — no scattered shared state", prefer default-OPEN to a hand-maintained whitelist) applied to hunting. When assigned the `open-ended-discovery` or `negative-space-omission` focus, the hunter does NOT restrict itself to the enumerated classes: it enumerates the sibling/attack surface and hunts what is ANOMALOUS or OMITTED relative to siblings (a leaf missing a bound, gate, or validation its peers have). A concrete bug that does not map to any enumerated class is RECORDED as a new candidate class and surfaced to the operator, never discarded for "not fitting the taxonomy." The negative-space / omission differential (load `negative-space-differential`) is the first such method.

**Kill criteria:** 30-min timebox per lead, then pivot · 4-hour deep-dive max before a forced red-team pass · subagents trusted only for factual enumeration (strings/symbols/protocol names), never an EXPLOITABLE verdict.

## Gate 2 — VERIFY → load apple-verify-gates

Before calling ANYTHING verified, clear the §1–§12 checklist in **apple-verify-gates** (memory-safety also loads **apple-verify-memsafety**). Index: §1 return-code≠proof · §2 SIP-on target-version · §2a MTE→reproduce on the non-MTE M2 · §3 default runtime (no contrived runner) · §4 zero assumptions · §5/§6 end-to-end + double-verify in a clean env · §7 confirmation bias · §8 recording optional · §9 memory-safety leaf-decode · §10 public-API differential · §11 static reach ≠ reach · §12 oracle validity (`ORACLE_VALID=1` before any absence claim).

## Gate 3 — RED TEAM → load apple-red-team

Default stance: REJECT. Role-play an Apple analyst trying to reject; survive all 15 rejection angles with reproducible evidence or abandon. NEG is worse than no-submit. Don't switch to cheerleader mode when the user wants a submission — defend or fold.

## Gate 4 — SUBMIT → load apple-submission-report

`apple/REPORT.md` is the full Apple-facing submission text; do not generate `comment.txt`. ZIP is built from `apple/` only: `REPORT.md`, manifest, PoC source, logs, and the Gate-0 runtime artifact. Bijective file-reference mapping. Public-API differential run. One submission per ticket; resubmit only when the impact TIER changes. Log the ticket in `project_apple_bounty` memory.

## Scope (software Apple delivers)

Apple Security Bounty pays for Apple software and any other software delivered by Apple. That includes third-party and open-source components Apple ships in its OS images, apps, and firmware (for example OpenSSH, curl, libarchive), even where Apple did not author or modify the code. Bugs in software Apple does not deliver (FortiClient, Microsoft, user-downloaded apps, Homebrew packages) → report to that vendor, not Apple. Don't spend red-team cycles on software Apple does not deliver unless evaluating a chain through an Apple boundary.
