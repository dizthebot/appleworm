---
name: appleworm-external-research-synthesis
description: >
  Synthesize recent external research (AFW-to-RCE, LLM/agentic red teaming, mitigation economics)
  into Apple-specific hunt tactics. Load when a lead involves file-write primitives, Apple
  Intelligence / Siri / App Intents / agentic boundaries, or when evaluating a primitive against
  Apple's mitigation stack (MIE, PAC, CFI, chaotic type, guard objects).
---

# APPLEWORM External Research Synthesis

This skill converts three external research streams into actionable Apple hunt tactics:

1. **Ethiack — "Write Once, Shell Everywhere"**: arbitrary file write (AFW) to RCE methodology.
2. **Hamza Mhirsi et al. — LLM/agentic red-teaming tool catalog**: Garak, PyRIT, Agentic Radar, etc.
3. **Brandon Azad — "What makes a good mitigation and where LLMs might take us"**: degrees-of-freedom / economics lens on mitigations and LLM-assisted research.

Use it as a decision aid, not a substitute for runtime proof.

---

## 1. AFW → RCE on Apple targets

### 1.1 Grade the primitive first
Score every file-write primitive on four axes (from Ethiack):

| Axis | Best case | Worst case |
|---|---|---|
| Destination control | fully controlled path | forced prefix / fixed path |
| Content control | arbitrary bytes | strict format validation |
| Filename control | no constraint | forced suffix (e.g., `.jpg`) |
| Write mode | overwrite / append | create-exclusive |

A **forced suffix** kills more techniques than a forced prefix. **Append-only** still works for line-oriented targets (profiles, plists, configs). **Create-exclusive** is an existence oracle — use it to fingerprint before exploiting.

### 1.2 Apple-specific execution sinks
Avoid the Linux catalog (`/proc`, `/etc/ld.so.preload`, cron, systemd, `/etc/passwd`). On Apple targets, prefer sinks that are writable by the same user/process and later read/executed by a distinct Apple victim:

| Sink | Trigger | Constraints |
|---|---|---|
| `~/Library/LaunchAgents/*.plist` | next login / `launchctl load` | user-writable; needs plist format; triggers on load |
| `/Library/LaunchDaemons/*.plist` | next boot / `launchctl load` | needs root write or privilege-escalation primitive |
| `launchd` StartShellScript / ProgramArgument paths | daemon restart / reload | often root-owned; needs existing writable target |
| Shell profiles (`~/.bash_profile`, `~/.zshenv`, `/etc/profile.d/*.sh`) | next interactive/login shell | user or shared-admin writable |
| `~/.ssh/authorized_keys` | SSH connection | sshd reachable and running |
| Application bundles (`*.app/Contents/MacOS/`, helper tools, plug-ins) | next app launch | user often owns their own apps; SIP/notarization block system apps |
| `node_modules/<pool>/worker.js` (Piscina, Tinypool, thread-stream, jest-worker) | next worker spawn | Electron/Node apps only; app bundle writable |
| Python `.pth` / `sitecustomize.py` in writable site-packages | next interpreter start | Python-based Apple tools or user apps |
| Ruby `config/boot.rb`, `site-packages`, Bootsnap cache | next process start | rare on Apple; map target first |
| `~/Library/Application Support/` config/cache files consumed by daemons | next daemon read | needs a real consumer across a boundary |
| Shortcuts / Automations / App Intents definitions | next invocation | high-value agentic boundary |

### 1.3 Fingerprint with the write-probe oracle
An AFW is also a path oracle. Use error differentials (status code, body length, latency, `errno`) to map:

- OS family / container / distro / language version via probe paths.
- Whether a candidate sink exists and is writable.
- Whether the target is a stripped container (then OS-level sinks are dead).

On macOS specifically, probe for SIP-protected vs. user-writable locations, sandbox writeable paths, and the target process's effective UID.

### 1.4 Conversion checklist for AFW leads
- [ ] Confirm destination control, content control, filename control, write mode.
- [ ] Confirm a **distinct Apple victim** will read/execute the written file (not the same process that wrote it).
- [ ] If the sink needs a trigger, confirm the trigger is reachable without further user interaction (0-click weighted highest).
- [ ] If SIP / notarization / library validation blocks the sink, pivot to a user-owned app bundle, helper tool, or config-driven sink.
- [ ] Use the write-probe oracle to avoid guessing paths/versions.

---

## 2. LLM / agentic attack surface on Apple

Generic LLM red-teaming tools (Garak, PyRIT, Promptmap, LLMFuzzer, PurpleLlama, Agentic Radar, Whistleblower, ART, TextAttack) are mostly built for cloud/API chat models. They are **not directly applicable** to Apple code. Use their **methodology**, not their payloads.

### 2.1 Apple surfaces in this space
- **Apple Intelligence** — on-device inference, Private Cloud Compute, semantic indexing, Genmoji, Image Playground, Writing Tools.
- **Siri** — voice/text intent parsing, App Intents, Shortcuts invocation.
- **Shortcuts / Automations** — already proven RCE/sandbox-escape surface; now reachable via LLM-driven tool use.
- **App Intents** — app-exposed actions the model can call; watch for missing caller authz or over-broad parameter handling.
- **Core ML / Neural Engine / ANECompiler** — model deserialization, compilation caches, model file parsers.
- **Vision / NaturalLanguage / Translation frameworks** — on-device NLP pipelines reachable from sandboxed apps.
- **Live Activities / notifications / widgets** — surfaces the model can influence that cross process boundaries.

### 2.2 Tool-to-Apple mapping

| Tool | Reuse the idea, not the binary |
|---|---|
| **PyRIT** | Orchestration framework — useful for building Apple-specific attack campaigns (prompt → App Intent → file write / network call / IPC). Build an adapter, don't run generic probes. |
| **Agentic Radar** | High-value concept: map agents → tools → MCP servers. Do the same for Siri → App Intents → daemon IPC. |
| **LLMFuzzer** | Only use if structure-preserving and disasm-anchored. Blind prompt fuzzing is banned. |
| Garak / DeepTeam / Promptmap / PurpleLlama / Whistleblower / ART / TextAttack | Low direct value for Apple code unless evaluating an Apple-shipped model or classifier. |

### 2.3 Lead-quality rule
A jailbreak or prompt injection only becomes an APPLEWORM lead if it **crosses a real boundary**: e.g., a sandboxed app feeds the model a malicious prompt that causes it to write to a privileged location, invoke a restricted intent, or leak another app's data. Model-only safety failures are out of scope.

---

## 3. Mitigation-aware primitive evaluation (Azad)

### 3.1 Core lens
A mitigation is a **change to the system** (OS, compiler, allocator) that preserves program behavior while removing an **unneeded degree of freedom** the attacker relied on. Good mitigations cut at **funnel points** — places where many exploit paths converge — not at arbitrary edges.

### 3.2 Apple's known funnel points
| Mitigation | Degree of freedom removed | Implication for APPLEWORM |
|---|---|---|
| **Chaotic type / guard objects** (MIE secure allocators) | Known spatial relationships between distinct heap objects | Heap grooming / linear overflow / UAF reuse across types is much harder. Prioritize bugs where the primitive does **not** depend on placing two objects next to each other. |
| **ASLR / kASLR** | Predictable load/base addresses | Info-leak primitives remain high value. |
| **PAC / CFI** | Corrupted pointers / control-flow edges | Need PAC signing/forgery gadgets or data-only attacks. |
| **MTE** | Tag reuse / use-after-free via tag mismatch | Need tag reuse/confusion or move to non-MTE host for proof. |
| **Sandbox / TCC** | Unneeded syscalls / protected data access | Privilege-escalation and TCC-modification leads remain high value. |

### 3.3 Strategic implications
- **Heap layout-dependent primitives are de-prioritized** unless you have a concrete MIE bypass or the bug is intra-object.
- **Logic bugs, type confusion, semantic differentials, auth-bypass, and confused-deputy** become relatively more attractive because they bypass the heap-mitigation funnel.
- **MIE-bypass class** (`skills/mie-bypass/SKILL.md`) is the natural escalation path for memory-corruption leads that hit MIE.
- **Bespoke exploit paths are cheaper with LLMs** — old "this is too tedious to exploit" arguments no longer hold; re-evaluate previously discarded primitives.

### 3.4 Evaluating a new primitive
Ask:
1. What degree of freedom does this primitive exploit?
2. Is it an **arbitrary choice** the program is invariant to (e.g., ASLR slide) or an **unneeded capability** (e.g., writing the GOT)?
3. Does Apple's mitigation stack remove that degree of freedom?
4. If yes, is there a **funnel-point bypass** or a sibling primitive that does not need it?
5. Is the primitive **post-arbitrary-read-write**? If so, cutting edges there is weak; push earlier in the chain.

---

## 4. How APPLEWORM should use LLMs

Brandon Azad's take, adapted for APPLEWORM:

- **LLMs are a metric/measuring tool for distance in exploit space**, not a replacement for understanding.
- **Use LLMs to partition and search the idea space** — generate hypotheses, enumerate variants, explain a function, reverse a binary slice, compare bugs.
- **Do not let the LLM do the VR itself** without manual validation. LLM-found bugs tend to cluster; avoid the pigeonholing effect.
- **LLMs are strong at memory corruption, weak at deep logic bugs**. For XNU VM, complex state machines, and semantic differentials, manual reasoning still wins.
- **Closed source is not a barrier**. LLMs + reversing tools can recover source-like structure from Apple binaries. Treat XNU/dyld-cache binaries as readable.
- **Outsource hacking, not understanding**. Every LLM-generated lead must be understood, validated with a runtime artifact, and recorded with provenance.

### 4.1 Banned uses
- Blind / random / coverage-blind fuzzing orchestrated by an LLM without a disasm anchor.
- Packaging a crash or Target Flag from an LLM-generated PoC without a distinct-victim runtime proof.
- Treating an LLM's "probably exploitable" verdict as evidence.

---

## 5. Quick-reference checklists

### AFW lead
- [ ] Grade primitive on destination / content / filename / write-mode axes.
- [ ] Use write-probe oracle to fingerprint sink existence and writability.
- [ ] Pick an Apple-specific sink from §1.2 (not Linux-only paths).
- [ ] Confirm distinct Apple victim reads/executes the written file.
- [ ] Verify SIP / notarization / sandbox do not block the sink.

### Agentic / Apple Intelligence lead
- [ ] Identify the real boundary crossed (sandbox → model, model → App Intent, intent → daemon, etc.).
- [ ] Name the attacker-controlled field and the privileged consumer.
- [ ] Build an Apple-specific adapter/orchestrator; do not run generic cloud-LLM tools.
- [ ] Confirm the effect is not just a model-safety failure.

### Mitigation evaluation
- [ ] Identify the degree of freedom the primitive needs.
- [ ] Check whether Apple has a funnel-point mitigation removing it.
- [ ] If blocked, search for a sibling primitive that avoids that degree of freedom.
- [ ] For memory-corruption leads, plan the MIE/PAC/CFI bypass path early.

---

## Sources

- Ethiack: [Write Once, Shell Everywhere: Turning Arbitrary File Writes into RCE](https://ethiack.com/info-hub/research/write-once-shell-everywhere-arbitrary-file-writes-into-rce)
- Hamza Mhirsi et al. LinkedIn post: [AI red teaming tools](https://www.linkedin.com/posts/hamza-mhirsi_aisecurity-llmsecurity-redteam-share-7493599067709734912-FbXF/)
- Brandon Azad, Calif Official: [Meet the Hackers #2: What makes a good mitigation and where LLMs might take us](https://www.youtube.com/live/KlUJmsg2uRE)
