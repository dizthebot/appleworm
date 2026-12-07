---
name: appleworm-mitigation-aware-scoring
description: >
  Score and rank APPLEWORM leads by the degree of freedom they exploit and whether Apple's mitigation
  stack removes that degree of freedom. Use during lead generation, lease selection, and when
  deciding whether to keep iterating on a memory-corruption primitive.
---

# Mitigation-Aware Lead Scoring

Brandon Azad's framework: a mitigation removes an **unneeded degree of freedom** the attacker relied on. Good mitigations cut at funnel points. This skill turns that lens into a lead-ranking heuristic.

## Degree-of-freedom tags

Tag every lead with the primary degree of freedom it needs:

| Tag | Meaning | Apple's mitigation funnel |
|---|---|---|
| `heap-spatial` | Needs known spatial relationship between distinct heap objects (linear overflow, UAF reuse, offset OOB) | **chaotic type / guard objects / MIE** — heavily restricted |
| `heap-intra` | Corruption stays inside one object/struct | Less restricted; still needs primitive quality |
| `type-confusion` | Dynamic dispatch / cast / deserialization confusion | CFI / cast guard / secure coding; logic-heavy |
| `logic` | Missing check, semantic differential, auth bypass, confused deputy | Usually bypasses memory mitigations entirely |
| `auth-bypass` | Weak/no credential verification, credential-class confusion | Auth framework / entitlement checks |
| `info-leak` | Leaks pointers/slide/data to defeat ASLR/kASLR | Still valuable; ASLR remains a funnel |
| `post-readwrite` | Already has arbitrary read/write; needs escalation | Strongly connected component — edges here are weak cuts; push earlier |
| `mie-bypass-needed` | Memory corruption hits MTE/PAC/CFI and needs a bypass | Requires concrete bypass gadget or non-MTE host proof |

## Scoring heuristics

Default priority (highest first):

1. `logic` / `auth-bypass` / `type-confusion` that crosses a real boundary → highest (bypass memory mitigations).
2. `info-leak` from a 0-click boundary → high (KASLR/ASLR defeat).
3. `heap-intra` with clear control → medium-high.
4. `heap-spatial` **only if** an MIE/MTE bypass path is attached → medium.
5. `heap-spatial` without bypass → low; do not lease unless no better lead exists.
6. `post-readwrite` without an earlier funnel point → lowest; push the chain earlier before spending cycles.

## Applying the score

When leasing or ranking:
```
${MEM} lease -key <slug> -surface <s> -strategy <x> -class <c> -method <m> -location <binary:function> \
  -note "dof=<tag> mitigation_funnel=<name> bypass=<path|none>"
```

If `dof=heap-spatial` and `bypass=none`, require the lead to also have a concrete plan to achieve `mie-bypass-needed` before claiming it is high priority.

## Escalation rule

When a memory-corruption lead stalls because of MIE/PAC/CFI, do not mark it `hold` indefinitely. Either:
- Read `skills/mie-bypass/SKILL.md` and pursue a concrete bypass, or
- Re-tag as `logic`/`type-confusion` and find a sibling primitive that does not need the blocked degree of freedom.

## Link to external research

This operationalizes Brandon Azad's insight that Apple's heap hardening removes the attacker's ability to establish known spatial relationships. APPLEWORM should therefore overweight primitives that do not need spatial control.
