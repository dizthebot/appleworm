#!/usr/bin/env python3
"""chain_health_audit.py -- effect-based standing guards for the chain/coverage loop.

WHY THIS EXISTS (operator, 2026-12-14: "ensure everything is wired, we can't have ANY
more of these gaps"): the overseer was blind to the single reason max-payout chains never
land -- `appleworm-mem chain candidates` reports composable_now=0 while proven-tier chains
exist, because grant_rung is populated on ~4/477 escalation rows and (until the grant-rung
backfill actuator lands) nothing derives it. self_audit.py had NO chain-composition check,
so the self-improvement pass was never pointed at it.

DESIGN: every check asserts an OUTCOME (a loop EFFECT), never "does actuator X have a
caller". A caller-grep guard floods false positives -- an actuator can be wired indirectly
(wrapper scripts, Go-internal calls inside escalate-backfill, watchdog daemons); two
sessions independently hit that trap on 2026-12-14. An effect check cannot be fooled by
indirection: either composable_now>0 or it is not; either reopen_now walls sit unreopened
or they do not.

Each check returns a self_audit-compatible tuple (level, key, detail, action) with
level in OK/WARN/CRIT, so it drops straight into audit()'s add(*finding). Standalone:
    python3 scripts/chain_health_audit.py [--json] [--strict]
Importable (wired into self_audit.py audit()):
    from chain_health_audit import chain_health_findings
    for f in chain_health_findings(): add(*f)
"""
import json
import os
import subprocess
import sys

ROOT = os.environ.get("APPLEWORM_ROOT") or os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)
MEM = os.environ.get("APPLEWORM_MEM_BIN") or os.path.join(ROOT, "bin", "appleworm-mem")
TIMEOUT = int(os.environ.get("APPLEWORM_CHAIN_HEALTH_TIMEOUT_SEC") or "60")


def _mem_json(args):
    """Run an appleworm-mem subcommand and parse its JSON. Returns (data, err)."""
    try:
        p = subprocess.run(
            [MEM] + args,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return None, "timeout after %ss" % TIMEOUT
    except Exception as e:  # noqa: BLE001 - surface any spawn failure as a WARN, never crash
        return None, "spawn: %s" % e
    if p.returncode != 0:
        return None, "exit %d: %s" % (p.returncode, (p.stderr or "").strip()[:200])
    try:
        return json.loads(p.stdout or "{}"), ""
    except Exception as e:  # noqa: BLE001
        return None, "json: %s" % e


def _link_lead(cand):
    """Best-effort human label for the link that blocks this chain."""
    for k in ("weakest_lead", "weakest_role"):
        v = (cand.get(k) or "").strip()
        if v:
            return v
    links = cand.get("links") or []
    if links:
        return (links[-1].get("lead_key") or links[-1].get("identity") or "").strip()
    return (cand.get("id") or "").strip()[:60]


def chain_composability_finding(data=None):
    """composable_now>0 when candidate chains exist -- else the proven links need primitive->code-exec conversion (grant_rung is now derived; a crash caps honestly at register-control)."""
    err = ""
    if data is None:
        data, err = _mem_json(["chain", "candidates", "-json", "-dry-run"])
    if data is None:
        return (
            "WARN",
            "chain-composability",
            "chain candidates recompute failed (%s); composability unknown" % err,
            "re-run `appleworm-mem chain candidates -json` from the runtime root and inspect",
        )
    cands = data.get("candidates") or []
    composable = int(data.get("composable_now") or 0)
    proven = [c for c in cands if (c.get("proven_tier") or "").strip()]
    if not cands:
        return ("OK", "chain-composability", "no chain candidates in the pool yet", "")
    if composable > 0:
        return (
            "OK",
            "chain-composability",
            "%d composable-now chain(s) of %d candidate(s); %d proven-tier"
            % (composable, len(cands), len(proven)),
            "",
        )
    # The defect: candidates exist (often proven-tier) but ZERO compose.
    top = ", ".join(_link_lead(c) for c in (proven or cands)[:4]) or "(see `chain gaps`)"
    detail = (
        "composable_now=0 of %d chain candidate(s) (%d proven-tier). grant_rung IS now derived "
        "(crash faults cap honestly at register-control); chains still do not compose because no "
        "proven link grants a capability that satisfies its successor's requires -- local-position "
        "requires derive to code-exec and a crash-derived grant tops out at register-control. "
        "Proven links stuck below the required capability: %s"
        % (len(cands), len(proven), top)
    )
    action = (
        "NOT a data-backfill gap -- the grant-rung backfill actuator already shipped and grant_rung "
        "is derived. The binding constraint is primitive->code-exec CONVERSION on the proven links "
        "(route=conversion): a crash proves at most register-control, so drive each held reached-"
        "primitive to a code-exec (or capability-matching) grant on its own distinct victim via the "
        "finishing/conversion lane -- hunting work, not an actuator. Where a successor's required "
        "position is genuinely reachable from a lower capability, instead set an explicit "
        "requires_capability on that lead. Links to convert: %s" % top
    )
    return ("WARN", "chain-composability", detail, action)


def wall_audit_effect_finding(data=None):
    """False walls classified reopen_now must actually get reopened, not rot.

    wall-audit -dry-run classifies prior walls without applying. If it finds walls that
    SHOULD reopen (decision reopen_now) while nothing runs `wall-audit -apply` on a
    schedule, those dead leads rot -- shrinking the pool that chains draw from.
    """
    err = ""
    if data is None:
        data, err = _mem_json(["wall-audit", "-dry-run", "-json"])
    if data is None:
        return (
            "WARN",
            "wall-audit-effect",
            "wall-audit dry-run failed (%s); false-wall recovery unknown" % err,
            "re-run `appleworm-mem wall-audit -dry-run -json` from the runtime root",
        )
    counts = data.get("counts") or data.get("Counts") or {}
    reopen = int(counts.get("reopen_now") or 0)
    requeue = int(counts.get("requeue_on_resource") or 0)
    rows = int(data.get("rows") or len(data.get("entries") or data.get("Entries") or []))
    if reopen == 0 and requeue == 0:
        return (
            "OK",
            "wall-audit-effect",
            "no false wall is classified reopen_now/requeue (rows=%d)" % rows,
            "",
        )
    return (
        "WARN",
        "wall-audit-effect",
        "wall-audit classifies %d wall(s) reopen_now + %d requeue, but the reopener has no "
        "periodic caller (confirmed orphan 2026-12-14) -- these dead leads rot and shrink the "
        "chain pool" % (reopen, requeue),
        "wire `appleworm-mem wall-audit -apply` into the overseer periodic reconcile block "
        "(next to escalate-reconcile), then confirm reopen_now drains to 0",
    )


# Cross-language contract with internal/huntstrategy/learning (Go is the single source of truth;
# these two string values mirror the serialized enum — not a re-typed rung ladder):
#   _GRANT_SOURCE_CRASH mirrors GrantRungSourceCrash  ("crash")
#   _RUNG_FLOOR         mirrors ips.RungRegisterControl ("register-control"), the LOWEST rung.
# Because register-control is the floor, "outranks register-control" == "any other known rung",
# so the check needs ONLY these two values, never a parallel RungRank copy.
_GRANT_SOURCE_CRASH = "crash"
_RUNG_FLOOR = "register-control"


def crash_grant_floor_finding(rows=None):
    """No crash-sourced grant_rung may outrank register-control (the honest floor a crash proves).

    A crash proves only that a leaf faulted with attacker influence = register-control. Attacker-
    controlled value+address (arbitrary-write), a readback oracle (arbitrary-read), or PC/code
    control are BEYOND what a fault shows, so a higher grant_rung must come from a vetted source
    (observe / submitted-ledger), never a crash. Verifies the actuator's crash-floor cap holds every
    pass: maker = the backfill actuator caps crash grants at the floor; checker = this assertion.
    Keyed SPECIFICALLY on source==crash so legacy vetted rungs (source absent, pending tagging) and
    genuinely vetted higher rungs are never flagged.
    """
    if rows is None:
        try:
            with open(os.path.join(ROOT, "data", "learning", "escalations.json")) as f:
                store = json.load(f)
            rows = list(store.values()) if isinstance(store, dict) else (store or [])
        except Exception as e:  # noqa: BLE001 - surface as WARN, never crash the audit
            return (
                "WARN",
                "crash-grant-floor",
                "could not read escalations store to verify the crash-grant floor: %s" % e,
                "check data/learning/escalations.json is readable from the runtime root",
            )
    crash = [r for r in rows if isinstance(r, dict) and r.get("grant_rung_source") == _GRANT_SOURCE_CRASH]
    bad = [r for r in crash if (r.get("grant_rung") or "") not in ("", _RUNG_FLOOR)]
    if not bad:
        return (
            "OK",
            "crash-grant-floor",
            "all %d crash-sourced grant_rung(s) honestly capped at register-control" % len(crash),
            "",
        )
    sample = ", ".join("%s=%s" % (r.get("lead_key", "?"), r.get("grant_rung")) for r in bad[:4])
    return (
        "WARN",
        "crash-grant-floor",
        "%d crash-sourced grant_rung(s) OUTRANK register-control — a crash proves only register-control, "
        "so a higher rung derived from a fault is an over-claim that manufactures fake chains: %s"
        % (len(bad), sample),
        "re-cap these to register-control (a crash can't prove attacker value+address); a vetted higher "
        "rung must carry grant_rung_source=observe/submitted-ledger, never crash",
    )


def chain_health_findings():
    """All chain-loop effect checks, for self_audit audit() to add(*f).

    GAP D (high-signal coverage gaps surfaced but never leased for re-probe) is tracked
    separately: `coverage -gaps` rows carry no priority/high-signal field, so an honest
    check needs the advisory-priority join, and the fix lives in the lease queue (overseer
    lane). Keeping a mis-keyed coverage check here would false-OK and mask the gap.
    """
    return [
        chain_composability_finding(),
        wall_audit_effect_finding(),
        crash_grant_floor_finding(),
        grants_coverage_finding(),
    ]


def grants_coverage_finding():
    """A reached primitive with a typed attacker position (requires) but grants=unknown cannot
    compose -- the chain composer reads the typed grants -- and, not being in any chain, earns no
    finishing-lane nudge either (the lane only re-leases runtime-positive primitives), so it rots
    silently as composition fuel and earns $0 as an un-chained floor primitive. Surface it so the
    overseer types the grant from each victim's known position every pass, instead of an operator
    typing positions by hand (a one-off the loop never repeats). Structured-field check only
    (stage/requires/grants); the grant itself needs the hunter -- a daemon-name boundary cannot be
    mapped to a position by keyword (CLAUDE.md structured-not-substring)."""
    try:
        with open(os.path.join(ROOT, "data", "learning", "escalations.json")) as f:
            raw = json.load(f)
    except Exception as e:
        return ("WARN", "grants-coverage",
                "could not read escalations store to check grant-position coverage: %s" % e,
                "check data/learning/escalations.json is readable from the runtime root")
    rows = raw if isinstance(raw, list) else list(raw.values())
    prim = {"primitive", "artifact", "control", "flag", "pc", "rce"}

    def known(v):
        v = (v or "").strip()
        return v != "" and v != "unknown"

    stuck = [str(r.get("lead_key") or "").strip() for r in rows
             if isinstance(r, dict) and (r.get("status") or "").strip() == "open"
             and (r.get("stage") or "").strip() in prim
             and known(r.get("requires")) and not known(r.get("grants"))]
    stuck = [s for s in stuck if s]
    if not stuck:
        return ("OK", "grants-coverage",
                "every open reached-primitive with a typed requires also has a typed grants", "")
    sample = ", ".join(stuck[:6])
    detail = ("%d open reached-primitive(s) carry a typed attacker position but grants=unknown, so the "
              "chain composer cannot chain them and they earn $0 as un-chained floor primitives -- "
              "composition fuel rotting silently. Leads: %s" % (len(stuck), sample))
    action = ("type each one's grant from its known victim so the composer can reach it: `appleworm-mem "
              "observe -lead <K> -surface <S> -outcome hold -grants "
              "<kernel|root|other-uid-daemon|uid501-unsandboxed|...> [-grant-rung <rung> "
              "-grant-capability <cap>]`. The loop self-types the fuel every pass (not an operator "
              "one-off); %d link(s) unblock." % len(stuck))
    return ("WARN", "grants-coverage", detail, action)


def main(argv):
    as_json = "--json" in argv
    strict = "--strict" in argv
    findings = chain_health_findings()
    if as_json:
        print(
            json.dumps(
                [
                    {"level": l, "key": k, "detail": d, "action": a}
                    for (l, k, d, a) in findings
                ],
                indent=2,
            )
        )
    else:
        for (level, key, detail, action) in findings:
            print("[%s] %s: %s" % (level, key, detail))
            if action and level != "OK":
                print("    -> %s" % action)
    worst = {"OK": 0, "WARN": 1, "CRIT": 2}
    rc = max((worst.get(l, 1) for (l, _, _, _) in findings), default=0)
    return 1 if (strict and rc >= 1) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
