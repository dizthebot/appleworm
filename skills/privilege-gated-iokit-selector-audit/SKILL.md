---
name: privilege-gated-iokit-selector-audit
description: Audit root/entitlement-gated IOKit user-client selector handlers for memory-safety bugs reachable via entitled root daemons or confused-deputy paths.
---

# Privilege-gated IOKit selector-handler audit

A root/entitlement-gated IOKit user client is NOT a wall — it is a privileged parser that only a few root daemons can feed. APPLEWORM missed this shape because direct `uid=501` probes return `kIOReturnNotPrivileged`, so the loop discarded whole user clients before reversing their selector handlers. The gap is real: the handler itself often trusts attacker-influenced size/count fields from `IOExternalMethodArguments` and copies, allocates, or loops without a sane upper-bound check. Future cycles must reverse the selector table from the KDK/dyld cache FIRST, characterize the handler's trusted-field usage SECOND, and only then decide whether a deputy can deliver the payload.

Scope: CLASSIC in-kernel IOKit user clients whose `IOServiceOpen` or per-selector dispatch is gated by root, `kIOReturnNotPrivileged` entitlement string, or capability-bit checks that `uid=501` cannot satisfy. NOT classic ungated user clients (see `iokit-userclient-reach`). NOT DriverKit DEXTs (see `device-served-parser`).

## Invariant

Every instance of this class is a selector handler that receives attacker-influenced bytes from `IOExternalMethodArguments` and uses a trusted length/count/size/divisor field to drive a copy, allocation, loop bound, or array index without a sane upper-bound check. The gate is privilege, not absence of parser state.

## Derive-don't-hardcode

1. **Enumerate gated user clients.** From the kernelcache / KDK, find `IOUserClient` subclasses whose `initWithTask` / `IOServiceOpen` path calls `IOTaskHasEntitlement` or checks `task->sec_token.val[0] == 0` / `kauth_cred_getuid(cred) == 0`. Record the entitlement string and whether root alone is sufficient.
2. **Decode the selector table.** Classic IOKit clients expose either `sMethods` (static `IOExternalMethod` array) or override `externalMethod`. Recover:
   - selector index → handler function pointer,
   - per-selector `flags` (scalar/structure/async),
   - `count0`/`count1` for scalar counts,
   - `structureInputSize` / `structureOutputSize` constants or ranges.
3. **Audit each handler for the trusted-field pattern.** In each selector handler, trace where these `IOExternalMethodArguments` offsets are loaded:
   - `scalarInputCount` at 0x20,
   - `scalarOutputCount` at 0x28,
   - `structureInput` at 0x30, `structureInputSize` at 0x38, `structureInputDescriptor` at 0x40,
   - `structureOutput` at 0x58, `structureOutputSize` at 0x60, `structureOutputDescriptor` at 0x68.
   Flag any selector where a loaded size/count reaches `memcpy`, `memmove`, `bcopy`, `IOMalloc`, `IOBufferMemoryDescriptor::withCapacity`, a loop bound, or an array index WITHOUT an upper-bound check against a constant that matches the descriptor's declared maximum.
4. **Hunt trusted-size arithmetic anti-patterns.** A size or count field that drives a sink is suspicious regardless of its exact shape. Common forms:
   - the field is used directly as a byte count for copy/alloc,
   - the field is divided or shifted and the result is used as an element count or allocation size, while the minimum-size check does not match the divisor/alignment,
   - the field is added to another attacker-controlled value before bounds logic,
   - the descriptor declares a fixed maximum but the handler reads the runtime size and trusts it.
   Record: the raw field, the arithmetic, the minimum/maximum checks, and the actual sink.
5. **Cross-check the descriptor constant.** `IOExternalMethod` tables often declare `structureOutputSize` as a fixed constant. If the handler reads the runtime `structureOutputSize` and it can exceed that constant, or if the table declares 0 (variable-size), the runtime value is the trusted field — that is the lead.
6. **Reachability via entitled root daemons.** For each gated user client, find every root daemon that holds the required entitlement (`codesign -d --entitlements - /path/to/daemon`). Then ask:
   - Does the daemon vend an XPC/Mach service that an unprivileged caller can reach?
   - Does any daemon method accept caller-influenced data and forward it into the gated selector?
   - Does the daemon open the user client itself and leak a connection, or does it perform the privileged op at an attacker-named path?
   Use `xpc-entitlement-audit` and `privileged-sink-gap` as sibling skills.
7. **Build the reachable-selector bitmap from the deputy side.** A static bug plus a plausible deputy is a `HOLD` lead. A deputy that already forwards data to ANY selector of the same client is a strong signal that sibling selectors can be added.

## Gated-vs-ungated differential

A correctly gated selector checks the caller's entitlement/root bit BEFORE parsing, and the parser itself caps every size/count to a small fixed maximum that matches the `IOExternalMethod` descriptor. The bug is when the gate is correct (the caller is entitled) but the parser trusts the entitled caller's input sizes anyway. The security decision — "how many bytes may this selector consume?" — is skipped because the selector table or the handler treats the caller-supplied size as authoritative.

## Trigger surface / reach

The privileged side is reached when:
- A root daemon holding the required entitlement opens the user client and calls `IOConnectCallMethod` / `IOConnectCallStructMethod` with attacker-influenced bytes, OR
- A root daemon's XPC/Mach handler accepts unprivileged input and forwards it into the gated selector (confused deputy), OR
- A sandbox escape / local privilege escalation gives the attacker the entitlement directly.

High-value target families: any `IOUserClient` subclass gated by a `com.apple.private.*` entitlement, root-only access, or a capability bit. Past instances include memory/cache controllers, performance/power controllers, hardware accelerators, GPU/AGX families, and keystore/Secure Enclave proxies. New Apple Silicon kexts are prime candidates because their user clients are often entitlement-gated and lightly reviewed from the unprivileged side.

## Gate-0 Verify

The artifact must show the privileged handler consuming attacker-controlled bytes across a real boundary, not self-corruption in a harness:

1. **Static anchor:** disassembly of the selector handler showing the exact `IOExternalMethodArguments` offset loaded (e.g., `ldr x8, [x21, #0x60]` for `structureOutputSize`), the absence of an upper-bound check, and the sink instruction (`bl _memcpy`, `bl _IOMalloc`, loop terminator, array-index `ldr`).
2. **Reach proof:** a dtrace / log / probe showing a root daemon (or a signed test binary holding the entitlement) calling the target selector with attacker-influenced bytes and the kernel handler executing the vulnerable path. Direct `uid=501` refusal is expected and is NOT a wall verdict.
3. **Runtime primitive:** a kernel panic/crash report (`.panic`/`.ips`) faulting inside the selector handler, OR an observable side effect (e.g., kernel memory exfil via output buffer) that proves the trusted size drove a read/write past the allocation.
4. **Boundary proof:** the payload originated from an unprivileged process or from a distinct victim daemon, not from a synthetic harness that calls the leaf directly. Same-process self-corruption is HOLD/NEG until a real deputy is found.

Oracle: run the trigger from `uid=501` through the deputy daemon and capture the kernel artifact; compare fault address / register values against the static anchor.

## Known walls

- Direct `kIOReturnNotPrivileged` from `uid=501` is expected; it is NOT a hard wall if a root daemon holds the entitlement. Record it and move to deputy analysis.
- A selector whose handler immediately returns an error for empty input may still be a parser once the state-gate is flipped; see `iokit-userclient-reach` for state-gated init sequences.
- `structureInputSize` declared as a fixed constant in the descriptor AND capped by the handler is usually correct; the lead is when the runtime value is trusted or the cap is missing.
- Entitlement strings that no shipping daemon holds are currently unreachable but should be recorded as `chain` nodes — new daemons or beta reorgs can activate them.
- DEXT / DriverKit user clients are AMFI-gated (`com.apple.developer.driverkit.userclient-access`) and unreachable from root daemons in the same way; use `device-served-parser` instead.
- Recoverable kernel panic / defensive panic on a reached selector = NEG unless the panic itself proves an attacker-controlled write/read.

## The appleworm-mem loop

Record a discovered primitive:
```bash
./bin/appleworm-mem observe -lead <slug> -surface iokit:<user-client-class> \
  -strategy privilege-gated-selector-handler-audit -outcome hold \
  -note "selector <N> loads <IOExternalMethodArguments offset> <field> without upper bound; arithmetic <A>; sink <insn>; entitlement <E>; holder daemons <list>"
```

Record a real wall (no deputy, no daemon holds entitlement):
```bash
./bin/appleworm-mem learn -surface iokit:<user-client-class> \
  -claim "selector <N> gated by <entitlement>; no shipping root daemon holds it and no deputy forwards data; revisit if a new daemon gains <entitlement>" -validated
```

Record a reusable heuristic when a pattern hits:
```bash
./bin/appleworm-mem learn -surface iokit:privilege-gated-selectors \
  -claim "IOKit user-client selectors that trust structureOutputSize/structureInputSize/scalarInputCount without upper-bound check are reachable through entitled root daemons; audit deputy XPC surfaces" -validated
```

## Evidence anchor

This skill was motivated by a concrete instance on macOS 26.x / T6050: the `AppleT6050MemCacheController` user-client selector handler trusts `structureOutputSize` from `IOExternalMethodArguments` and performs arithmetic on it without a matching upper-bound check. The gate is `com.apple.private.mcc.datacollection-access`, held by root daemons `PerfPowerServices`, `perfpowermetricd`, `powerlogHelperd`, and `PerfPowerServicesExtended`. None currently expose the vulnerable selector to `uid=501`, so the primitive is a `HOLD` / `chain` node. The static shape — gated selector handler + trusted size/count field + root-daemon entitlement holders — is the reusable template; the MCC case is one instance of it.
