# APPLEWORM skill-authoring standard

The quality bar every `skills/<name>/SKILL.md` is held to. `meta-evolve` names the house shape in one line; this doc is the enforceable version of it. Adapted from the "HARDLINE" discipline in public recon-skill packs, but bent to APPLEWORM's own Gate-0 obsession: a skill earns its place by teaching DERIVATION and by carrying a runtime-artifact verification step, not by listing targets.

Read this before authoring a new skill (`meta-evolve` step 3) or editing an existing one.

## Editing rule — additive by default, never weaken

A skill that already works is an asset. When you edit one, you may ADD a missing required section or append to an existing one; you may NOT delete, shorten, or reword an existing invariant, derivation rule, wall, evidence anchor, or recorded offset. If a change would remove substantive content, it is not an improvement — stop. Conformance is reached by adding what's missing, not by rewriting what's there.

## Three kinds of skill (require only what fits — a blanket template weakens skills)

Not every skill is a bug-class hunt skill, and forcing the full house shape onto the others adds noise, which is its own kind of weakening. Classify first, then apply the matching requirements.

- **Class skill** — hunts a specific bug class (memory-safety, logic, info-leak, sandbox/TCC, race, type-confusion, …). Examples: `info-leak-aslr`, `integer-overflow-alloc`, `race-toctou`, `privileged-sink-gap`, `video-codec`. Requires the FULL house shape below.
- **Process / meta skill** — governs HOW you hunt, verify, package, or evolve, not a single bug class. Examples: `push-harder`, `meta-evolve`, `feedback-loop-optimizer`, `lead-brainstorm`, `known-walls`, `verify-on-target`, the `apple-*` gate skills. Requires: tight frontmatter, a clear trigger, and grounding in real outcomes — but NO forced Gate-0 template.
- **Component dossier** — records the reach, offsets, and audited-state of one named component so a hunt resumes instead of cold-starting. Examples: `airdrop-sharingd`, `rapportd`, `applejpegxl`, `imk-xpc`. Requires: evidence anchors, the reach path, and known-walls. "Derive-don't-hardcode" is relaxed here — a dossier's specific recorded vaddrs/offsets are the point; do not strip them.

## Frontmatter discipline (all kinds)

- `name`: the kebab-case dir name.
- `description`: one tight sentence that starts with when to use it and says the surface/class. No marketing filler ("powerful", "comprehensive", "advanced", "seamless", "robust"). Don't restate the name.

Optional routing metadata may be added when it helps the runner choose or chain skills. Keep values comma-separated or YAML-list scalars, derived from the skill's real procedure:

- `phase`: review-lane phase(s), such as `threat-model`, `entrypoint-discovery`, `context-enrichment`, `hypothesis-generation`, `hypothesis-validation`, `expert-validation`, `packaging`, or `orchestration`.
- `win_class`: vulnerability or bounty class the skill hunts or verifies.
- `entrypoint_types`: concrete entrypoints the skill knows how to handle, such as `xpc`, `mach`, `iokit`, `quicklook`, `spotlight`, `hardware-descriptor`, or `network-daemon`.
- `trusted_fields`: attacker-controlled field categories the skill reasons about, such as `count`, `length`, `index`, `type`, or `state`.
- `prerequisites`: typed packets or proof needed before use.
- `chains_with`: skills that naturally follow or precede this one.
- `gate_artifacts`: artifacts the skill produces or requires.
- `target_flag_applicability`: `commpage-user`, `commpage-kernel`, `tcc`, or `not_applicable` when known.
- `default_oracle`: the preferred external checker.
- `validator_roles`: independent checker roles the skill can serve.
- `negative_policy_traps`: false-positive or standing-risk traps the runner should surface.

Metadata is an index hint, not a rule override. It must never weaken the skill body, bypass Gate 0, or replace source/build/artifact provenance.

## Full house shape (class skills)

Every class skill carries these, in this spirit (headings may vary; info-leak-aslr is the reference exemplar):

1. **Invariant** — the one sentence that is true of every instance of this bug class. The thing you are pattern-matching for.
2. **Derive-don't-hardcode** — WHERE the class recurs and HOW to find the next instance from the binary/diff, not a frozen list of targets. A fixed target list rots; a derivation rule compounds.
3. **Gated-vs-ungated differential** — the security decision that the vulnerable path skips and a sibling path makes. The asymmetry IS the bug.
4. **Trigger surface / reach** — the delivery boundary and the entrypoint that actually reaches the leaf. Static call-graph reference is not reach.
5. **Gate-0 Verify (mandatory)** — the exact runtime artifact that proves an instance fired on the shipping target: a crash/panic IPS faulting in the leaf inside a distinct victim, a dtrace/log line showing the privileged side ran the leaf on attacker bytes, or a captured observable side-effect (leaked non-supplyable bytes / changed state the caller can't otherwise reach). Name the oracle. No skill is done without this section.
6. **Known walls** — the false positives and dead shapes for this class, so the loop doesn't re-burn them. Cross-reference `known-walls`.
7. **The appleworm-mem loop** — the exact `observe` / `learn` commands to record the outcome, so the surface compounds into memory.

## Evidence anchor (all kinds) — the HARDLINE import

A skill must cite at least one CONCRETE anchor it was derived from: a real function+vaddr, an IPS, a captured artifact, or a CVE/ticket — never a bare hypothesis. This mirrors Gate 0: just as a finding needs a runtime artifact, a skill needs a proven instance behind its claim. `meta-evolve` already requires SKILL-NEW be "grounded in the CONCRETE evidence that motivated it"; this makes it a standing requirement, not just a creation-time one.

## Before you commit a skill

- Kind classified; only the matching requirements applied.
- Class skills: all seven sections present; the Gate-0 Verify section names a real oracle.
- ≥1 concrete evidence anchor cited.
- Frontmatter tight, no marketing filler.
- The edit is additive — `git diff` shows no substantive deletions.
- Not a `known-walls`-listed dead/policy-NEG class.
