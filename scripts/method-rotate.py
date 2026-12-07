#!/usr/bin/env python3
# APPLEWORM method-rotation oracle.
#
# Blocked leads with blocker_class=method-rotation use this script to break out
# of same-method churn. It reads the last two observations for a lead, names the
# repeated failed method, then either proposes one different boundary/victim/
# observer method or records a complete hard-wall observation.
#
# Usage:
#   scripts/method-rotate.py --lead <lead-key> [--dry-run] [--hard-wall]
#
# Returns 0 when a rotation plan or hard-wall observation was emitted/recorded.
import sys, os, json, re, subprocess, argparse

root = os.environ.get("APPLEWORM_ROOT") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
learning_dir = os.environ.get("APPLEWORM_LEARNING_DIR") or os.path.join(root, "data", "learning")
feedback_path = os.path.join(learning_dir, "feedback.jsonl")
appleworm_mem = os.path.join(root, "bin", "appleworm-mem")

METHOD_SIGNATURE_FIELDS = ["action_type", "boundary", "target", "failure_class", "failure_subtype", "memory_write"]

ROTATION_TABLE = [
    # (matches_repeated_method, matches_lead_context, proposed_method_label, proposed_action_type, proposed_boundary, proposed_target_hint, proposed_memory_write)
    ("same-process|harness|self-boundary|no-distinct-victim", "", "stock consumer across real boundary", "verify", "real Apple consumer boundary", "stock consumer/victim", "arm distinct-victim observer and run trigger through stock consumer"),
    ("sip-off|sip_disabled|sip=off", "", "SIP-on run with same observer", "verify", "SIP-on host-exact Tart base", "SIP-on consumer", "run verify-vm SIP-on then trigger through stock consumer"),
    ("static|diff only|static diff", "", "runtime trigger through stock consumer", "verify", "runtime trigger boundary", "stock consumer runtime", "build structure-preserving sample and deliver across boundary"),
    ("return code|exit code|rc=|exit=", "", "crash/log observer instead of return-code", "verify", "distinct-victim observer boundary", "crash/log observer", "arm log/crash observer before trigger; reject return-code-only"),
    ("jsc.*shell|shell.*jsc|javascriptcore.*shell|shell.*javascriptcore", "browser|webkit|safari|webcontent", "Safari/WebContent instead of JSC shell", "verify", "Safari WebContent boundary", "Safari.app/WebContent", "open payload in Safari; observe WebContent crash/log"),
    ("python.*construct|construct.*object|fake.*object", "", "deliver via real protocol/file boundary", "verify", "protocol/file consumer boundary", "real consumer input path", "produce file/message and let stock consumer parse it"),
    ("observer.*after|armed after", "", "arm observer BEFORE trigger", "verify", "observer-armed-before-trigger", "observer timing", "start log/crash observer before running trigger command"),
    ("xpc.*direct|direct call", "xpc|service|daemon", "XPC message via real Mach boundary", "verify", "Mach/XPC boundary", "stock XPC consumer", "send schema-correct XPC message to real service"),
    ("kernel.*userclient|iokit", "kernel|iokit|ioaccelerator", "unprivileged IOKit userclient request", "verify", "IOKit userclient boundary", "kernel userclient", "ABI-correct external method via userclient"),
    ("tcc.*prompt|prompt", "tcc|sandbox|privacy", "denied-baseline plus mediated request", "verify", "TCC/sandbox mediator boundary", "TCC/privacy daemon", "denied baseline then mediated request preserving path/identity"),
]


def parse_args(argv):
    p = argparse.ArgumentParser(description="APPLEWORM method-rotation oracle")
    p.add_argument("--lead", required=True, help="stable lead key to rotate")
    p.add_argument("--feedback-path", default=feedback_path, help="path to feedback.jsonl")
    p.add_argument("--dry-run", action="store_true", help="print rotation plan without recording")
    p.add_argument("--hard-wall", action="store_true", help="force hard-wall observation")
    p.add_argument("--blocker-class", default="method-rotation", help="blocker class being resolved")
    p.add_argument("--resolution-key", default="", help="optional blocker-unlock resolution key to close when the rotation is serviced")
    p.add_argument("--resolved-by", default="", help="optional oracle string proving the blocker-unlock row was serviced")
    return p.parse_args(argv[1:])


def load_feedback(path):
    records = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        pass
    return records


def records_for_lead(records, lead):
    def canonical_lead(value):
        value = str(value or "").strip().lower()
        while value.startswith("yield:"):
            value = value[len("yield:"):]
        return value

    lead_key = canonical_lead(lead)
    out = []
    for r in records:
        if canonical_lead(r.get("lead", "")) == lead_key:
            out.append(r)
    return out


def method_signature(rec):
    parts = []
    for f in METHOD_SIGNATURE_FIELDS:
        v = method_signature_value(f, rec.get(f, ""))
        if v:
            parts.append(f"{f}={v}")
    return " | ".join(parts) if parts else "unknown"


def method_signature_value(field, value):
    v = str(value or "").strip().lower()
    if v in ("", "none", "n/a", "-"):
        return ""
    return v


# Typed next_action values (feedback schema enum) that mean "this method is
# exhausted, change something". `pivot` is the only one: `retry-later` is a
# transient-infra hold, and extend/modify/convert/package are still-advancing.
# Keyed on the structured enum, never on prose in the note.
METHOD_EXHAUSTION_NEXT_ACTIONS = {"pivot"}


def observation_exhausted_method(observation):
    """True when the observation typed the method itself as exhausted.

    A run that completed cleanly and still concluded `next_action=pivot` has
    proven its method dead exactly as firmly as one that errored, so it must
    count even though `failure_class=none`.
    """
    return (
        str((observation or {}).get("next_action", "") or "").strip().lower()
        in METHOD_EXHAUSTION_NEXT_ACTIONS
    )


def observation_has_failed_method_signal(observation):
    return bool(
        method_signature_value("failure_class", observation.get("failure_class", ""))
        or method_signature_value("failure_subtype", observation.get("failure_subtype", ""))
        or observation_exhausted_method(observation)
    )


def paired_action_for_observation(actions, observation):
    if not actions or not observation:
        return {}
    obs_id = str(observation.get("id", "") or "")
    if obs_id:
        for action in reversed(actions):
            if str(action.get("id", "") or "") == obs_id:
                return action
    obs_unix = observation.get("unix")
    try:
        obs_unix = int(obs_unix)
    except (TypeError, ValueError):
        obs_unix = None
    candidates = []
    for action in actions:
        try:
            action_unix = int(action.get("unix", 0) or 0)
        except (TypeError, ValueError):
            action_unix = 0
        if obs_unix is None or action_unix <= obs_unix:
            candidates.append((action_unix, action))
    if not candidates:
        return {}
    candidates.sort(key=lambda row: row[0])
    return candidates[-1][1]


def merged_action_observation_signature(action, observation):
    merged = dict(action or {})
    for key, value in (observation or {}).items():
        if value not in ("", None):
            merged[key] = value
    return method_signature(merged)


def repeated_method(observations, actions=None):
    """Return the dominant repeated method across the last two observations."""
    if len(observations) < 2:
        if len(observations) == 1 and str(observations[-1].get("next_action", "") or "").strip().lower() == "pivot":
            signature = merged_action_observation_signature(
                paired_action_for_observation(actions or [], observations[-1]),
                observations[-1],
            )
            if signature != "unknown":
                return signature
        return None
    if not all(observation_has_failed_method_signal(o) for o in observations[-2:]):
        return None
    # The method identity (action_type/boundary/target) lives on the ACTION row,
    # not the observation. Merge each observation with its paired action so the
    # two-observation path sees the same fields the single-observation path does;
    # otherwise a repeated method is invisible whenever the observations carry
    # only failure_class.
    merged = [
        {
            **(paired_action_for_observation(actions or [], o) or {}),
            **{k: v for k, v in (o or {}).items() if v not in ("", None)},
        }
        for o in observations[-2:]
    ]
    sigs = [method_signature(m) for m in merged]
    # Simple equality: if the two latest signatures share a failure class or target, surface it.
    common = []
    for f in METHOD_SIGNATURE_FIELDS:
        v1 = method_signature_value(f, merged[0].get(f, ""))
        v2 = method_signature_value(f, merged[1].get(f, ""))
        if v1 and v1 == v2:
            common.append(f"{f}={v1}")
    if common:
        return "; ".join(common)
    if sigs[0] == "unknown" or sigs[1] == "unknown":
        return None
    # Fallback: longest common token substring in signatures.
    tokens1 = set(re.findall(r"[a-z0-9_]+", sigs[0]))
    tokens2 = set(re.findall(r"[a-z0-9_]+", sigs[1]))
    shared = tokens1 & tokens2 - {"action", "type", "boundary", "target", "failure", "class", "subtype", "memory", "write", "unknown"}
    if shared:
        return "repeated: " + ", ".join(sorted(shared)[:4])
    return None


def propose_rotation(lead, repeated):
    lead_lower = lead.lower()
    rotated = None
    for method_re, context_re, label, action_type, boundary, target_hint, memory_write in ROTATION_TABLE:
        if re.search(method_re, repeated):
            if context_re and not re.search(context_re, lead_lower):
                continue
            rotated = {
                "label": label,
                "action_type": action_type,
                "boundary": boundary,
                "target_hint": target_hint,
                "memory_write": memory_write,
            }
            break
    if rotated is None:
        rotated = {
            "label": "rotate one of boundary/victim/observer/input-shape",
            "action_type": "verify",
            "boundary": "different real Apple boundary",
            "target_hint": "different stock consumer or observer",
            "memory_write": "change exactly one of: boundary, victim binary, observer, or input shape; keep the changed-leaf trusted field constant",
        }
    return rotated


def shell_quote(s):
    if not s:
        return "''"
    if re.match(r"^[a-zA-Z0-9_./:-]+$", s):
        return s
    return "'" + s.replace("'", "'\"'\"'") + "'"


def record_feedback_action(lead, target, input_text, oracle, expected, resolution_key=""):
    cmd = [
        appleworm_mem, "feedback", "action",
        "-lead", lead,
        "-action-type", "meta-evolve",
        "-boundary", "yield-queue method-rotation blocker class",
        "-target", target,
        "-input", input_text,
        "-cheap-filter", "read last two observations for the named lead; confirm repeated failed method before rotating",
        "-oracle", oracle,
        "-expected-artifact", expected,
        "-stop-rule", "paired observation records the selected next method or a typed no-change blocker before the blocked lead is reranked",
    ]
    if resolution_key:
        cmd.extend(["-resolution-key", resolution_key])
    return subprocess.run(cmd, cwd=root, capture_output=True, text=True)


def record_feedback_observation(lead, outcome, oracle_result, failure_class, next_action, memory_write, artifact="NONE", action_id="", resolved_by=""):
    cmd = [
        appleworm_mem, "feedback", "observation",
        "-id", action_id,
        "-lead", lead,
        "-outcome", outcome,
        "-oracle-result", oracle_result,
        "-failure-class", failure_class,
        "-next-action", next_action,
        "-memory-write", memory_write,
        "-artifact", artifact,
    ]
    if resolved_by:
        cmd.extend(["-resolved-by", resolved_by])
    return subprocess.run(cmd, cwd=root, capture_output=True, text=True)


def feedback_action_id(output):
    match = re.search(r"recorded feedback action id=([^\s]+)", output or "")
    return match.group(1) if match else ""


def main(argv):
    args = parse_args(argv)
    records = load_feedback(args.feedback_path)
    lead_records = records_for_lead(records, args.lead)
    observations = [r for r in lead_records if r.get("kind") == "observation"]
    actions = [r for r in lead_records if r.get("kind") == "action"]

    repeated = repeated_method(observations, actions)
    rotation = propose_rotation(args.lead, repeated or "")

    input_text = (
        f"blocker_class={args.blocker_class} lead={args.lead} "
        f"recent_observations={len(observations)} recent_actions={len(actions)} "
        f"repeated_method={repeated or 'unknown'}"
    )

    if args.hard_wall:
        outcome = "wall"
        oracle_result = (
            f"hard-wall: lead={args.lead} repeated_method={repeated or 'unknown'} "
            "alternate_shaping=tried boundary/victim/observer rotation; "
            "root_cause=no viable real Apple consumer boundary for this changed leaf"
        )
        next_action = "suppress"
        failure_class = "none"
        memory_write = (
            f"./bin/appleworm-mem observe -lead {shell_quote(args.lead)} "
            "-surface blocker-unlock -strategy method-rotation -outcome rejected "
            f"-walled -note {shell_quote(oracle_result)}"
        )
        artifact = os.path.join(
            "work",
            "leads",
            "yield_blocker-unlock_method-rotation",
            "evidence",
            re.sub(r"[^a-zA-Z0-9._-]+", "-", args.lead).strip("-").lower() + "-hard-wall.txt",
        )
    else:
        outcome = "parsed"
        oracle_result = (
            f"rotation-plan: lead={args.lead} repeated_method={repeated or 'unknown'} "
            f"next_method={rotation['label']} boundary={rotation['boundary']} "
            f"target_hint={rotation['target_hint']}"
        )
        next_action = "modify"
        failure_class = "none"
        memory_write = (
            f"./bin/appleworm-mem observe -lead {shell_quote(args.lead)} "
            "-surface blocker-unlock -strategy method-rotation -outcome parsed "
            f"-note {shell_quote(oracle_result)}"
        )
        artifact = "NONE"

    plan = {
        "lead": args.lead,
        "recent_observations": len(observations),
        "recent_actions": len(actions),
        "repeated_method": repeated,
        "rotation": rotation,
        "hard_wall": args.hard_wall,
        "oracle_result": oracle_result,
    }

    print(json.dumps(plan, indent=2))

    if args.dry_run:
        return 0

    if not repeated and not args.hard_wall:
        print(
            f"method-rotate: no repeated failed method for {args.lead}; refusing to record a blocker-unlock resolution",
            file=sys.stderr,
        )
        return 1

    if args.hard_wall:
        artifact_dir = os.path.dirname(os.path.join(root, artifact))
        os.makedirs(artifact_dir, exist_ok=True)
        with open(os.path.join(root, artifact), "w", encoding="utf-8") as handle:
            handle.write(oracle_result + "\n")

    # Record paired action/observation.
    target = f"method-rotation:{args.lead}"
    oracle = f"read last two observations for {args.lead}, name repeated method, then run one different boundary/victim/observer method or record hard-wall"
    expected = f"paired observation naming blocker_class={args.blocker_class} and rotated method or hard-wall fields for lead={args.lead}"

    resolved_by = args.resolved_by or (
        f"scripts/method-rotate.py lead={args.lead} blocker_class={args.blocker_class} "
        f"mode={'hard-wall' if args.hard_wall else 'rotation-plan'}"
    )

    act = record_feedback_action(args.lead, target, input_text, oracle, expected, resolution_key=args.resolution_key)
    if act.returncode != 0:
        print(f"method-rotate: feedback action failed: {act.stderr.strip()}", file=sys.stderr)
        return 1

    action_id = feedback_action_id(act.stdout)
    if not action_id:
        print("method-rotate: feedback action returned no action id; refusing an implicitly paired observation", file=sys.stderr)
        return 1

    obs = record_feedback_observation(
        args.lead, outcome, oracle_result, failure_class, next_action,
        memory_write, artifact, action_id=action_id, resolved_by=resolved_by if args.resolution_key else "",
    )
    if obs.returncode != 0:
        print(f"method-rotate: feedback observation failed: {obs.stderr.strip()}", file=sys.stderr)
        return 1

    print(f"method-rotate: recorded paired feedback for {args.lead}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
