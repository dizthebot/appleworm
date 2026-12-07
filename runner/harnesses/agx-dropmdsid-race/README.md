# agx-dropmdsid-race

A reusable, parametric harness for the AGX **DropMDSID** cross-queue check/use/clear TOCTOU in the kernel GPU driver (`AGXCommandQueue::processKernelCommand`, kernel command type `0x10002`). It drives the bug entirely through **public, unprivileged `MTLResidencySet` API** — no entitlement, uid=501.

## The bug this provokes

`AGXDropMDSIDKernelCommand::parseAndValidate` bounds a client-controlled u16 `mdsid` to `<0x100` but the kernel applies **no per-queue/owner check** on it. In `processKernelCommand`, the DropMDSID branch reads `table[mdsid].valid` and `.hwdsid` (→`w20`) **before** taking the lock, then inside the lock indexes a per-hwdsid slot by the **stale** `w20` (`slot = base + w20*0x60`) and NULLs an 8-byte pointer at `slot+0x50`; a final `table[mdsid]` clear happens **unlocked** after the unlock. Two queues dropping the same client-chosen `mdsid` concurrently can make the in-lock writes land on the wrong hwdsid slot — a pointer NULL / state desync under an attacker-influenceable index.

The mdsid namespace is **≤256 global**; the attacker selects it indirectly and forces collisions by exhausting the namespace. The harness saturates it (>256 live resident groups across queues; a queue caps at 32 residency sets) and churns whole-set teardowns so the framework recycles/drops mdsids.

Trusted field (drive this): the resource-group `mdsid` at `resourceGroup+0x8`, emitted by `-[AGX..FamilyCommandBuffer dropResourceGroups:count:]` from the `MTLResidencySet` commit/removeAllocation lifecycle.

## ⚠️ Status on the current train: DEAD CODE (build-bounded NEG)

`AGXAccelerator::isHWDSIDAvailable` is a hardcoded `return false` in every GPU-family copy on macOS 26A434 (M2/M3/M4/M5) and iPadOS, so no `mdsid`/`hwdsid` is ever assigned and **no DropMDSID command is ever generated** — the vulnerable branch is unreachable. Verified by the kernel-fbt oracle: `getHWDSID`/`deprioritizeHWDSID` execute 0 times over 65k GPU commands.

**Do not run the race expecting a panic on the current train.** Gate it on the re-open trigger:

```bash
appleworm-mem symbol-census reopen-check -symbol __ZN14AGXAccelerator17isHWDSIDAvailableEh
```

Exit 0 (non-const-false somewhere) ⇒ the feature is live on some build/device ⇒ the race is real there; run this harness on a SIP-off sacrificial host of that silicon.

## Pair with the reachability oracle

Before (and instead of) a blind panic run, confirm what actually executes:

```bash
# does the DropMDSID kernel path even run under this harness on this silicon?
APPLEWORM_FBT_REACH_ENABLED=1 appleworm-mem reach-probe \
  -module com.apple.AGXG14X -leaf '*getHWDSID*' \
  -workload "$(dirname "$0")/run.sh 1 2 8 300 0" -lead <lead>
# executed=false  ⇒ feature off, path dead  (current train)
# executed=true   ⇒ feature live, proceed to the race
```

## Quick start (SIP-off sacrificial host ONLY)

```bash
./run.sh [threads] [queues] [sets-per-queue<=32] [churn] [wait 0|1]
# default: ./run.sh 8 6 28 20000 0
```

A panic lands in `/Library/Logs/DiagnosticReports/*.panic` with the faulting frame in `AGXCommandQueue::processKernelCommand`; that IPS is the Gate-0 artifact. **Never run on the SIP-on primary** — a GPU/kernel fault reboots the machine.

## Parameters

| Arg | Default | Description |
|---|---|---|
| threads | `8` | concurrent worker threads (each owns its queues) |
| queues | `6` | command queues per thread (beats the 32 residency-sets/queue cap) |
| sets-per-queue | `28` | resident residency sets per queue (≤32); total live groups ≈ threads·queues·sets |
| churn | `20000` | destroy+recreate cycles (each recycles an mdsid under pressure) |
| wait | `0` | `1` forces `waitUntilCompleted` per cycle (slower; forces GPU execution) |
