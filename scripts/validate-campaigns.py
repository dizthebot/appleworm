#!/usr/bin/env python3
"""Validate APPLEWORM managed fuzzing campaign specs."""

import argparse
import json
import os
import sys
from pathlib import Path


ROOT = Path(os.environ.get("APPLEWORM_ROOT", Path(__file__).resolve().parents[1])).resolve()

REQUIRED_TOP = {
    "id": str,
    "method": str,
    "runner": str,
    "instrumentation": str,
    "launchd_label": str,
    "work_dir": str,
    "asset_dir": str,
    "harness_source": str,
    "structure_doc": str,
    "seed_generator": str,
    "seeds_dir": str,
    "out_dir": str,
    "harness": str,
    "build": dict,
    "tier_policy": dict,
    "cleanup_policy": dict,
    "steering": dict,
    "llm_disasm_steering": dict,
}

REQUIRED_TIERS = ("stage", "smoke", "micro", "sustained")
REQUIRED_MICRO_NUMERIC = (
    "duration_sec",
    "min_execs",
    "min_edges",
    "min_free_disk_gb",
    "min_free_memory_gb",
    "max_load_per_core",
    "max_output_gb",
)
REQUIRED_SUSTAINED_NUMERIC = (
    "min_free_disk_gb",
    "min_free_memory_gb",
    "max_load_per_core",
    "max_output_gb",
)
REQUIRED_CLEANUP_NUMERIC = (
    "keep_archives",
    "max_out_gb",
    "max_queue_files",
    "max_queue_gb",
    "min_free_disk_gb",
)
REQUIRED_CLEANUP_STRING = (
    "archive_dir",
)
REQUIRED_STEERING = {
    "coverage_guided": bool,
    "structure_preserving": bool,
    "disasm_anchored": bool,
    "framework": str,
    "target_symbols": list,
    "reach_evidence": str,
    "runtime_reach": str,
    "mutation_fields": list,
    "mutation_scope": str,
}

REQUIRED_LLM_DISASM_STEERING = {
    "required": bool,
    "analysis_artifact": str,
    "model_policy": dict,
    "decision_challenge": dict,
    "llm_role": str,
    "disassembly_sources": list,
    "target_functions": list,
    "input_grammar": str,
    "mutation_hypotheses": list,
    "coverage_objectives": list,
    "stop_or_rotate": list,
    "refresh_triggers": list,
}
REQUIRED_MODEL_POLICY_PHASES = ("planning", "monitoring", "refresh")
REQUIRED_MODEL_POLICY_FIELDS = ("profile", "purpose")
REQUIRED_DECISION_CHALLENGE = {
    "required": bool,
    "reviewer_profile": str,
    "challenged_decisions": list,
    "evidence_required": list,
    "push_triggers": list,
    "rejection_rules": list,
    "escalation_actions": list,
}


def rel(root, path):
    p = Path(path)
    return p if p.is_absolute() else root / p


def load_spec(path):
    with Path(path).open() as f:
        return json.load(f)


def validate_spec(root, spec):
    errors = []
    for key, typ in REQUIRED_TOP.items():
        if key not in spec:
            errors.append("missing required key %s" % key)
        elif not isinstance(spec[key], typ):
            errors.append("%s must be %s" % (key, typ.__name__))

    cid = spec.get("id", "")
    if cid and not all(ch.isalnum() or ch in "-_" for ch in cid):
        errors.append("id must contain only alnum, dash, underscore")

    if spec.get("retired") is not True:
        for key in ("harness_source", "structure_doc", "seed_generator"):
            value = spec.get(key)
            if isinstance(value, str) and not rel(root, value).exists():
                errors.append("%s path missing: %s" % (key, value))

    build = spec.get("build", {})
    if isinstance(build, dict):
        if not isinstance(build.get("compiler", "clang"), str):
            errors.append("build.compiler must be a string")
        for key in ("cflags", "ldflags"):
            if not isinstance(build.get(key, []), list):
                errors.append("build.%s must be a list" % key)

    tiers = spec.get("tier_policy", {})
    if isinstance(tiers, dict):
        for tier in REQUIRED_TIERS:
            if tier not in tiers:
                errors.append("tier_policy.%s missing" % tier)
        micro = tiers.get("micro", {})
        if isinstance(micro, dict):
            for key in REQUIRED_MICRO_NUMERIC:
                if key not in micro:
                    errors.append("tier_policy.micro.%s missing" % key)
                elif not isinstance(micro[key], (int, float)):
                    errors.append("tier_policy.micro.%s must be numeric" % key)
        sustained = tiers.get("sustained", {})
        if isinstance(sustained, dict):
            for key in REQUIRED_SUSTAINED_NUMERIC:
                if key not in sustained:
                    errors.append("tier_policy.sustained.%s missing" % key)
                elif not isinstance(sustained[key], (int, float)):
                    errors.append("tier_policy.sustained.%s must be numeric" % key)

    cleanup = spec.get("cleanup_policy", {})
    if isinstance(cleanup, dict):
        for key in REQUIRED_CLEANUP_STRING:
            if key not in cleanup:
                errors.append("cleanup_policy.%s missing" % key)
            elif not isinstance(cleanup[key], str):
                errors.append("cleanup_policy.%s must be a string" % key)
        for key in REQUIRED_CLEANUP_NUMERIC:
            if key not in cleanup:
                errors.append("cleanup_policy.%s missing" % key)
            elif not isinstance(cleanup[key], (int, float)):
                errors.append("cleanup_policy.%s must be numeric" % key)
        preserve = cleanup.get("preserve_globs")
        if not isinstance(preserve, list) or not preserve:
            errors.append("cleanup_policy.preserve_globs must be a non-empty list")
        if cleanup.get("cmin_enabled") is not None and not isinstance(cleanup.get("cmin_enabled"), bool):
            errors.append("cleanup_policy.cmin_enabled must be boolean")
        if cleanup.get("cmin_enabled") is True:
            if not isinstance(cleanup.get("minimized_corpus_dir"), str) or not cleanup.get("minimized_corpus_dir"):
                errors.append("cleanup_policy.minimized_corpus_dir missing")
            if not isinstance(cleanup.get("cmin_timeout_sec"), (int, float)):
                errors.append("cleanup_policy.cmin_timeout_sec must be numeric")

    steering = spec.get("steering", {})
    if isinstance(steering, dict):
        for key, typ in REQUIRED_STEERING.items():
            if key not in steering:
                errors.append("steering.%s missing" % key)
            elif not isinstance(steering[key], typ):
                errors.append("steering.%s must be %s" % (key, typ.__name__))
        for key in ("coverage_guided", "structure_preserving", "disasm_anchored"):
            if steering.get(key) is not True:
                errors.append("steering.%s must be true" % key)
    if isinstance(steering.get("target_symbols"), list) and not steering["target_symbols"]:
        errors.append("steering.target_symbols must not be empty")
    if isinstance(steering.get("mutation_fields"), list) and not steering["mutation_fields"]:
        errors.append("steering.mutation_fields must not be empty")

    llm = spec.get("llm_disasm_steering", {})
    if isinstance(llm, dict):
        for key, typ in REQUIRED_LLM_DISASM_STEERING.items():
            if key not in llm:
                errors.append("llm_disasm_steering.%s missing" % key)
            elif not isinstance(llm[key], typ):
                errors.append("llm_disasm_steering.%s must be %s" % (key, typ.__name__))
        if llm.get("required") is not True:
            errors.append("llm_disasm_steering.required must be true")
        artifact = llm.get("analysis_artifact")
        if spec.get("retired") is not True and isinstance(artifact, str) and artifact and not rel(root, artifact).is_file():
            errors.append("llm_disasm_steering.analysis_artifact missing: %s" % artifact)
        model_policy = llm.get("model_policy")
        if isinstance(model_policy, dict):
            for key in REQUIRED_MODEL_POLICY_PHASES:
                phase = model_policy.get(key)
                if not isinstance(phase, dict):
                    errors.append("llm_disasm_steering.model_policy.%s missing" % key)
                    continue
                for field in REQUIRED_MODEL_POLICY_FIELDS:
                    if not isinstance(phase.get(field), str) or not phase.get(field).strip():
                        errors.append("llm_disasm_steering.model_policy.%s.%s missing" % (key, field))
        challenge = llm.get("decision_challenge")
        if isinstance(challenge, dict):
            for key, typ in REQUIRED_DECISION_CHALLENGE.items():
                if key not in challenge:
                    errors.append("llm_disasm_steering.decision_challenge.%s missing" % key)
                elif not isinstance(challenge[key], typ):
                    errors.append("llm_disasm_steering.decision_challenge.%s must be %s" % (key, typ.__name__))
            if challenge.get("required") is not True:
                errors.append("llm_disasm_steering.decision_challenge.required must be true")
            for key in ("challenged_decisions", "evidence_required", "push_triggers", "rejection_rules", "escalation_actions"):
                val = challenge.get(key)
                if isinstance(val, list) and not any(isinstance(x, str) and x.strip() for x in val):
                    errors.append("llm_disasm_steering.decision_challenge.%s must contain at least one non-empty string" % key)
        for key in (
            "disassembly_sources",
            "target_functions",
            "mutation_hypotheses",
            "coverage_objectives",
            "stop_or_rotate",
            "refresh_triggers",
        ):
            val = llm.get(key)
            if isinstance(val, list) and not any(isinstance(x, str) and x.strip() for x in val):
                errors.append("llm_disasm_steering.%s must contain at least one non-empty string" % key)

    return errors


def iter_specs(root, selected=None):
    spec_dir = root / "config" / "campaigns"
    for path in sorted(spec_dir.glob("*.json")):
        spec = load_spec(path)
        if selected and spec.get("id") not in selected:
            continue
        yield path, spec


def main():
    ap = argparse.ArgumentParser(description="Validate managed APPLEWORM campaign specs.")
    ap.add_argument("campaign_id", nargs="*")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    selected = set(args.campaign_id)
    results = []
    ok = True
    for path, spec in iter_specs(root, selected):
        errors = validate_spec(root, spec)
        ok = ok and not errors
        results.append({"path": str(path), "id": spec.get("id"), "errors": errors})

    if selected:
        found = {r["id"] for r in results}
        for missing in sorted(selected - found):
            ok = False
            results.append({"path": None, "id": missing, "errors": ["campaign spec not found"]})

    if args.json:
        print(json.dumps({"ok": ok, "results": results}, sort_keys=True))
    else:
        for result in results:
            if result["errors"]:
                print("FAIL %s: %s" % (result["id"], "; ".join(result["errors"])))
            else:
                print("OK %s" % result["id"])
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
