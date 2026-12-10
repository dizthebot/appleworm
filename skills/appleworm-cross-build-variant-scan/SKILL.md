---
name: appleworm-cross-build-variant-scan
description: >
  When Apple patches a bug, automatically scan for unpatched siblings using the same bug shape
  across kernelcache, dylib, kext, and on-disk bundle images. Use after a CVE diff or when a
  patched function reveals the exact check that was missing.
---

# Cross-Build Variant Scanner

Apple often patches one instance of a bug class while siblings remain. This skill automates the search for those siblings.

## Trigger conditions

Run a variant scan when:
- A CVE diff (N-1 → N) shows a new bounds check, length validation, or type guard.
- Your own finding is patched in a new build.
- A static audit reveals a missing check in one function and you suspect the same pattern elsewhere.

## Pick the pair before you pick the bug shape

A variant scan inherits whatever the diff pair let it see. Apple lands most pre-release
security fixes MID-BETA-CYCLE, and ships a release's accumulated batch in the FIRST beta
of the next train, so a same-line shipping N-1 -> N pair is the pair LEAST likely to
contain them. Diffing only that pair makes you read already-patched bytes and write up
Apple's own fix as inherent hardening.

Three structurally distinct pair kinds exist. Enumerate all three for the fix version and
run every one whose inputs are already staged before forming any verdict:

| pair kind | old -> new | what it carries |
|---|---|---|
| `same-line` | shipping N-1 -> shipping N | the fix ONLY when it shipped in a point release |
| `intra-train-beta` | consecutive betas inside the fix train | mid-cycle fixes; highest signal per byte |
| `shipping-to-next-train-first-beta` | last shipping build of train N -> first beta of train N+1 | a whole release's fix batch |

`./bin/appleworm-mem apple-cves variant-demand -json` emits these as typed `derived_pairs`
rows carrying `pair_kind`. Read the kind from that field; never re-derive a pair kind by
eyeballing build tokens, and never hardcode a build.

Two traps this closes:

- **Unchanged component version is not a pair veto.** Picking a kernelcache pair by kext
  version bump is correct for shipping pairs and INVERTED for intra-train beta pairs: a
  kext routinely keeps its version across the exact beta pair that carries the fix. For
  those pairs use the uniform prologue-padding size delta as the noise filter instead,
  and treat any function whose delta falls outside that baseline as a real change.
- **A guard present in a beta and absent in the previous shipping build is a
  PRE-DISCLOSURE lead on the shipping build**, not evidence the surface is hardened. Its
  direction relative to build class is the signal. Queue it before the advisory publishes.

A "class exhausted" / `dead` verdict whose supporting diffs all used one pair kind is
build-class bounded. Record the build CLASS (shipping vs beta) the evidence was computed
on and downgrade the verdict to `build-bounded HOLD` until the other staged pairs are run.

## Bug-shape extraction

From the patched function, extract:
1. **Function signature** — arguments and return type.
2. **Trusted field** — the count/length/index that now gets checked.
3. **Guard pattern** — the exact comparison or helper that was added (e.g., `cmp len, min`, `umulh`, `bzero` before copy).
4. **Sibling signatures** — other functions with similar argument patterns or call sites.

## Scan targets

Prioritize in this order:

1. **Same binary, same author** — other functions in the patched dylib/kext.
2. **Same framework, different binaries** — e.g., other ImageIO codecs, other IOUSBHostFamily plugins.
3. **Same bug class, adjacent surfaces** — e.g., if a USB descriptor parser was patched, check Bluetooth, Thunderbolt, NFC descriptor parsers.
4. **Older builds** — the same binary in iOS N-1, N-2, etc., may still be unpatched.
5. **Userland bundles / plug-ins** — on-disk bundles the dyld-cache diff cannot see.

## Tools

- `skills/signature-scan/SKILL.md` — the base skill for sweeping a bug shape across a binary.
- `${MEM} diff -old <N-1> -new <N>` — identify what changed.
- `${MEM} ipsw-stage` — stage iOS/iPadOS kernelcaches for cross-build scanning.
- `rtk otool -tV`, `rtk nm`, `rtk rg` — manual or scripted signature matching.

## Workflow

1. Confirm the patched function and the exact guard.
2. Write a regex or binary signature for the **vulnerable** code pattern (pre-patch).
3. Scan all relevant binaries for the vulnerable pattern.
4. For each hit, check if the new-build guard is present.
5. If absent, treat as a new lead; lease it and validate with a runtime artifact.

## Variant lead format

```
${MEM} lease -key <patched-lead>-variant-<n> -surface <sibling> -strategy signature-scan \
  -class <c> -method static-audit|structure-preserving-fuzz \
  -location <sibling-binary:function> \
  -note "parent=<patched-lead> guard=<pattern> build=<N> sibling=<sibling>"
```

## Upstream-divergence audit (OSS Apple ships as a fork)

For OSS Apple ships as a fork (apple-oss-distributions zlib, libxml2, libarchive, curl, ...), diff Apple's fork against the matching upstream tag for REMOVED or WEAKENED guards in rewritten fast paths. A check upstream keeps and the fork drops is a P1 lead regardless of fuzz results.

## Important

A signature match is not a finding. You must still:
- Prove the sibling is reachable from a real boundary.
- Build a structure-preserving trigger.
- Capture a runtime artifact.

Do not package static signature matches as submissions.
