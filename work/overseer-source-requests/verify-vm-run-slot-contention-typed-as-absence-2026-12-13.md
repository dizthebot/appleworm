# Source request: verify-vm run-slot contention is typed as tart-vm ABSENCE and parks live conversions

Status: partially resolved by 9733ebe5 (2026-12-13, interactive session); item 3 remains open. Owner: overseer.

Resolved in 9733ebe5:
- Items 1, 2 and 4. Contention is typed `tart-run-slot` (learning.TartRunSlotSubtype). It is NOT a ResourceAbsenceClass, so it never parks an escalation, never counts as an attempt, and never overwrites next_mutation. A delta-release is therefore unnecessary.
- verify-vm emits the subtype at all 3 contention sites (run-slot lock, runtime VM lock, fleet capacity).
- The doctor keys on the typed field.
- The hunter has a bounded 30-minute lease cooldown (APPLEWORM_RUN_SLOT_CONTENTION_COOLDOWN_SEC) and contract text.
- The JS literal `tart-run-slot` joins the resource-absence-subtypes-js-single-source request.

Still open: item 3 (rank base builds below waiting verify-vm; packer `<wait 'TEXT'>` fail-fast on a static framebuffer).

## Defect
`cmd/appleworm-mem/verifyvm.go` reports run-slot contention (the slot is busy, the fleet is healthy) as `failure_subtype=tart-vm` with `pre_target=true`. This happens at both the run-slot lock (~L855) and the fleet-capacity wait (~L952). The hunter records it as typed `tart-vm` pre-target-blocked, and `ParkEscalationPreTargetAttempt` parks the lead as if the Tart fleet were absent. Two mechanisms then keep it parked:
- A fleet-scoped tart-vm resource_delta releases only parks with attempts_since_progress <= 1 (`escalationFleetDeltaSpeaksForLead`). Any active conversion lead (asp >> 1) is never released by the next successful verify-vm.
- `escalate-reprobe` re-admits tart-vm parks only after the 7-day rot window.
So a 1-hour busy slot parks the best leads for about 7 days.

## Live incident (2026-12-13, operator-induced)
A manual `tart-cve-victim-stage.sh --build 26B118` packer build held the only slot (cap=1) from 18:21Z. It wedged waiting for screen text `APPLEWORM_TART_BOOTSTRAP_DONE` (a Photos window was frontmost; framebuffer static) and was stopped at 19:05Z. Meanwhile 3 hunter conversions hit contention:
- the OfficeImport .pptx leak lead (asp 20), parked tart-vm
- `yield:capability-opportunity:critical-output-stale`
- the mdimporter image lead
I released them with own-lead resource-delta rows. Nothing autonomous would have done that.

## Required shape
1. Type contention distinctly, e.g. `failure_subtype=tart-run-slot` (runtime-lab class in `learning.ResourceAbsenceClass`, the single definition, and in the reprobe map).
2. When verify-vm acquires a slot, it records a fleet-scoped `tart-run-slot` resource_delta. For this subtype the delta releases EVERY park regardless of asp, because the missing resource was the slot itself, not lead-specific progress.
3. Optional: rank base builds (tart-cve-victim-stage, tart-base-refresh) below hunter verify-vm. Start them only when no verify-vm is waiting, and have the packer `<wait 'TEXT'>` steps fail fast (minutes, not the 3h bounded deadline) when the framebuffer is static.
4. The JS subtype copies (see resource-absence-subtypes-js-single-source-2026-12-13.md) must learn the new subtype from the same Go source.

## Verify
A unit test: contention returns `tart-run-slot`. A fleet delta releases an asp=20 `tart-run-slot` park but not an asp=20 `tart-vm` park.


Item 3 (partial): verify-vm now writes a pid-keyed waiter marker while queued for a run slot; scripts/tart-cve-victim-stage.sh defers when a live waiter exists (tests: TestVerifyVMRunSlotWaiterMarkerLifecycle, test-tart-cve-victim-stage.sh cases 13-14). Not done: same guard in tart-base-refresh.sh, packer <wait> static-framebuffer fail-fast.
