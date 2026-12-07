#!/usr/bin/env python3
"""Stage and verify APPLEWORM-managed fuzzing campaigns from tracked source."""

import argparse
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(os.environ.get("APPLEWORM_ROOT", Path(__file__).resolve().parents[1])).resolve()
TOOL_SEARCH_DIRS = (
    Path("/opt/homebrew/bin"),
    Path("/usr/local/bin"),
)


def rel(root, path):
    p = Path(path)
    return p if p.is_absolute() else root / p


def resolve_executable(name):
    resolved = shutil.which(name)
    if resolved:
        return resolved
    if Path(name).name != name:
        return None
    for directory in TOOL_SEARCH_DIRS:
        candidate = directory / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def import_validator():
    path = Path(__file__).with_name("validate-campaigns.py")
    spec = importlib.util.spec_from_file_location("validate_campaigns", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_specs(root):
    specs = {}
    for path in sorted((root / "config" / "campaigns").glob("*.json")):
        with path.open() as f:
            spec = json.load(f)
        spec["_spec_path"] = str(path)
        specs[spec["id"]] = spec
    return specs


def validate_or_die(root, spec):
    validator = import_validator()
    errors = validator.validate_spec(root, spec)
    if errors:
        raise SystemExit("invalid campaign %s: %s" % (spec.get("id", "?"), "; ".join(errors)))


def find_spec(root, campaign_id=None, work_dir=None):
    specs = load_specs(root)
    if campaign_id:
        if campaign_id not in specs:
            raise SystemExit("unknown campaign id: %s" % campaign_id)
        spec = specs[campaign_id]
        validate_or_die(root, spec)
        return spec
    if work_dir:
        wanted = rel(root, work_dir).resolve()
        for spec in specs.values():
            if rel(root, spec["work_dir"]).resolve() == wanted:
                validate_or_die(root, spec)
                return spec
        raise SystemExit("no managed campaign spec owns work dir: %s" % wanted)
    raise SystemExit("campaign id or --from-work-dir required")


def run(cmd, cwd=None, timeout=None):
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            "command failed (%d): %s\n%s%s"
            % (proc.returncode, " ".join(map(str, cmd)), proc.stdout, proc.stderr)
        )
    return proc


def dir_size_gb(path):
    p = Path(path)
    if not p.exists():
        return 0.0
    proc = subprocess.run(["du", "-sk", str(p)], capture_output=True, text=True)
    if proc.returncode == 0 and proc.stdout.split():
        return int(proc.stdout.split()[0]) / (1024 ** 2)
    total = 0
    for root, _, files in os.walk(p):
        for name in files:
            try:
                total += (Path(root) / name).stat().st_size
            except OSError:
                pass
    return total / (1024 ** 3)


def free_disk_gb(path):
    return shutil.disk_usage(path).free / (1024 ** 3)


def copy_file(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def has_interesting(path):
    p = Path(path)
    if not p.exists():
        return False
    if p.is_file():
        return p.stat().st_size > 0
    for item in p.rglob("*"):
        if item.is_file() and item.stat().st_size > 0:
            return True
    return False


def archive_campaign(root, spec, reason):
    work_dir = rel(root, spec["work_dir"])
    policy = spec.get("cleanup_policy", {})
    archive_root = rel(root, policy.get("archive_dir", "work/campaign-archives/%s" % spec["id"]))
    preserve = policy.get("preserve_globs", [])
    matches = []
    for pattern in preserve:
        for item in work_dir.glob(pattern):
            if has_interesting(item):
                matches.append(item)
    if not matches:
        return None
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    dst = archive_root / ("%s-%s" % (stamp, reason))
    dst.mkdir(parents=True, exist_ok=True)
    for item in matches:
        rel_item = item.relative_to(work_dir)
        target = dst / rel_item
        if item.is_dir():
            shutil.copytree(item, target, dirs_exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)
    return dst


def prune_archives(root, spec):
    policy = spec.get("cleanup_policy", {})
    keep = int(policy.get("keep_archives", 5))
    archive_root = rel(root, policy.get("archive_dir", "work/campaign-archives/%s" % spec["id"]))
    if keep <= 0 or not archive_root.exists():
        return
    dirs = sorted([p for p in archive_root.iterdir() if p.is_dir()], key=lambda p: p.name)
    for old in dirs[:-keep]:
        shutil.rmtree(old, ignore_errors=True)


def cleanup_if_needed(root, spec, clean=False):
    out_dir = rel(root, spec["out_dir"])
    policy = spec.get("cleanup_policy", {})
    max_out_gb = float(policy.get("max_out_gb", 12))
    min_free_disk_gb = float(policy.get("min_free_disk_gb", 25))
    reason = None
    if clean:
        reason = "clean"
    elif out_dir.exists() and dir_size_gb(out_dir) > max_out_gb:
        reason = "out-cap"
    elif free_disk_gb(root) < min_free_disk_gb:
        reason = "disk-pressure"

    archived = None
    if reason:
        archived = archive_campaign(root, spec, reason)
        shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    prune_archives(root, spec)
    return archived


def prune_micro_outputs(root, spec):
    micro_dir = rel(root, spec.get("micro_out_dir", rel(root, spec["work_dir"]) / "micro-out"))
    if micro_dir.exists():
        shutil.rmtree(micro_dir, ignore_errors=True)
    micro_dir.mkdir(parents=True, exist_ok=True)
    return micro_dir


def generate_seeds(root, spec):
    seed_dir = rel(root, spec["seeds_dir"])
    seed_dir.mkdir(parents=True, exist_ok=True)
    generator = rel(root, spec["seed_generator"])
    run([sys.executable, str(generator), str(seed_dir)], cwd=root, timeout=30)
    seeds = [p for p in seed_dir.rglob("*") if p.is_file() and p.stat().st_size > 0]
    if not seeds:
        raise RuntimeError("seed generator produced no non-empty seeds: %s" % seed_dir)
    return seeds


def compile_harness(root, spec):
    source = rel(root, spec["harness_source"])
    harness = rel(root, spec["harness"])
    harness.parent.mkdir(parents=True, exist_ok=True)
    build = spec.get("build", {})
    cmd = (
        [build.get("compiler", "clang")]
        + build.get("cflags", ["-O2"])
        + [str(source), "-o", str(harness)]
        + build.get("ldflags", [])
    )
    run(cmd, cwd=root, timeout=60)
    harness.chmod(0o755)
    return harness


def copy_assets(root, spec):
    work_dir = rel(root, spec["work_dir"])
    work_dir.mkdir(parents=True, exist_ok=True)
    copy_file(rel(root, spec["harness_source"]), work_dir / "harness.c")
    copy_file(rel(root, spec["structure_doc"]), work_dir / "STRUCTURE.md")
    llm = spec.get("llm_disasm_steering", {})
    artifact = llm.get("analysis_artifact") if isinstance(llm, dict) else ""
    if artifact:
        copy_file(rel(root, artifact), work_dir / "LLM_DISASM_STEERING.md")
    with (work_dir / ".campaign.json").open("w") as f:
        json.dump({k: v for k, v in spec.items() if not k.startswith("_")}, f, indent=2, sort_keys=True)
        f.write("\n")


def smoke(root, spec, seeds):
    harness = rel(root, spec["harness"])
    timeout = int(spec.get("tier_policy", {}).get("smoke", {}).get("seed_timeout_sec", 5))
    micro = spec.get("tier_policy", {}).get("micro", {})
    expect_crashes = int(micro.get("min_crashes", 0)) > 0
    for seed in seeds:
        try:
            run([str(harness), str(seed)], cwd=root, timeout=timeout)
        except RuntimeError as e:
            # Crash-reproduction campaigns (e.g. XPC parser leads) use a harness
            # that raises SIGSEGV when the distinct victim crashes. Accept these
            # as smoke success when the micro tier explicitly expects crashes.
            msg = str(e)
            if expect_crashes and ("(-11)" in msg or "(-6)" in msg):
                print("smoke: accepted crash signal on %s (micro min_crashes=%d)" %
                      (seed, micro["min_crashes"]), file=sys.stderr)
                continue
            raise


def resource_preflight(root, spec, tier="sustained"):
    policy = spec.get("tier_policy", {}).get(tier, spec.get("tier_policy", {}).get("sustained", {}))
    guard = root / "scripts" / "resource-guard.py"
    if not guard.exists():
        return None
    cmd = [
        sys.executable,
        str(guard),
        "--once",
        "--root",
        str(root),
        "--path",
        str(rel(root, spec["out_dir"])),
        "--label",
        spec["id"],
        "--min-disk-gb",
        str(policy.get("min_free_disk_gb", 25)),
        "--min-free-memory-gb",
        str(policy.get("min_free_memory_gb", 2.0)),
        "--max-load-per-core",
        str(policy.get("max_load_per_core", 4.0)),
        "--max-path-gb",
        str(policy.get("max_output_gb", 12)),
    ]
    proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError("resource guard blocked %s campaign: %s%s" % (tier, proc.stdout, proc.stderr))
    return proc.stdout.strip()


def find_frida_runtime(afl_fuzz):
    candidates = []
    env_path = os.environ.get("AFL_PATH")
    if env_path:
        candidates.append(Path(env_path))
    afl_path = shutil.which(afl_fuzz) or afl_fuzz
    afl_bin = Path(afl_path).resolve().parent
    candidates.extend([
        afl_bin,
        afl_bin / "../lib/afl",
        afl_bin / "../libexec",
        Path("/opt/homebrew/opt/afl++/lib/afl"),
        Path("/opt/homebrew/opt/afl++/libexec"),
        Path("/usr/local/opt/afl++/lib/afl"),
        Path("/usr/local/opt/afl++/libexec"),
    ])
    for cand in candidates:
        if (cand / "afl-frida-trace.so").exists():
            return str(cand.resolve())
    return None


def parse_fuzzer_stats(path):
    kv = {}
    try:
        for line in Path(path).read_text(errors="replace").splitlines():
            key, sep, value = line.partition(":")
            if sep:
                kv[key.strip()] = value.strip()
    except OSError:
        return {}
    out = {}
    for key in ("execs_done", "edges_found", "saved_crashes", "saved_hangs", "corpus_count"):
        try:
            out[key] = int(kv.get(key, "0") or 0)
        except ValueError:
            out[key] = 0
    try:
        out["execs_per_sec"] = float(kv.get("execs_per_sec", "0") or 0)
    except ValueError:
        out["execs_per_sec"] = 0.0
    return out


def run_micro(root, spec):
    micro = spec.get("tier_policy", {}).get("micro", {})
    duration = int(micro.get("duration_sec", 45))
    min_execs = int(micro.get("min_execs", 100))
    min_edges = int(micro.get("min_edges", 1))
    afl_fuzz = os.environ.get("APPLEWORM_AFL_FUZZ_BIN", micro.get("afl_fuzz_bin", "afl-fuzz"))
    afl_path = resolve_executable(afl_fuzz)
    if not afl_path:
        raise RuntimeError("afl-fuzz missing for micro tier: %s" % afl_fuzz)

    instrumentation = spec.get("instrumentation", "frida")
    mode_args = []
    env = os.environ.copy()
    if instrumentation == "frida":
        frida = None
        if spec.get("frida_runtime"):
            candidate = rel(root, spec["frida_runtime"])
            if (candidate / "afl-frida-trace.so").exists():
                frida = str(candidate)
        if not frida:
            frida = find_frida_runtime(afl_fuzz)
        if not frida:
            raise RuntimeError("frida runtime missing for micro tier")
        env["AFL_PATH"] = frida
        mode_args = ["-O"]
    elif instrumentation != "source":
        raise RuntimeError("unknown instrumentation mode: %s" % instrumentation)

    micro_out = prune_micro_outputs(root, spec)
    cmd = [
        afl_path,
        *mode_args,
        "-i",
        str(rel(root, spec["seeds_dir"])),
        "-o",
        str(micro_out),
        "--",
        str(rel(root, spec["harness"])),
        "@@",
    ]
    env.update({
        "AFL_NO_UI": "1",
        "AFL_SKIP_CPUFREQ": "1",
        "AFL_NO_AFFINITY": "1",
        "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1",
    })
    proc = subprocess.Popen(cmd, cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    deadline = time.time() + duration
    output = []
    while time.time() < deadline and proc.poll() is None:
        time.sleep(1)
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
    if proc.stdout:
        try:
            output = proc.stdout.read().splitlines()[-40:]
        except Exception:
            output = []

    stats = parse_fuzzer_stats(micro_out / "default" / "fuzzer_stats")
    execs = int(stats.get("execs_done", 0))
    edges = int(stats.get("edges_found", 0))
    if execs < min_execs or edges < min_edges:
        raise RuntimeError(
            "micro tier insufficient progress: execs=%d/%d edges=%d/%d tail=%s"
            % (execs, min_execs, edges, min_edges, " | ".join(output[-8:]))
        )
    return {"out_dir": str(micro_out), "stats": stats, "duration_sec": duration}


def write_state(root, spec, tier, archived, micro_result=None, guard=None):
    work_dir = rel(root, spec["work_dir"])
    state = {
        "id": spec["id"],
        "tier": tier,
        "ts": int(time.time()),
        "work_dir": str(work_dir),
        "harness": str(rel(root, spec["harness"])),
        "seeds_dir": str(rel(root, spec["seeds_dir"])),
        "out_dir": str(rel(root, spec["out_dir"])),
        "archived": str(archived) if archived else None,
        "micro": micro_result,
        "resource_guard": guard,
    }
    with (work_dir / ".campaign-state.json").open("w") as f:
        json.dump(state, f, indent=2, sort_keys=True)
        f.write("\n")
    return state


def main():
    ap = argparse.ArgumentParser(description="Stage an APPLEWORM-managed fuzzing campaign.")
    ap.add_argument("campaign_id", nargs="?")
    ap.add_argument("--from-work-dir")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--tier", choices=("validate", "stage", "smoke", "micro", "sustained", "cleanup"), default="stage")
    ap.add_argument("--clean", action="store_true")
    ap.add_argument("--reuse", action="store_true", help="Preserve existing output unless cleanup policy forces archival.")
    ap.add_argument("--skip-micro-run", action="store_true", help="Validate micro config but do not launch AFL.")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    root = args.root.resolve()
    spec = find_spec(root, args.campaign_id, args.from_work_dir)

    if args.tier == "validate":
        result = {"id": spec["id"], "valid": True}
        print(json.dumps(result, sort_keys=True) if args.json else "OK %s" % spec["id"])
        return 0

    archived = cleanup_if_needed(root, spec, args.clean and not args.reuse or args.tier == "cleanup")
    if args.tier == "cleanup":
        state = write_state(root, spec, args.tier, archived)
        print(json.dumps(state, sort_keys=True) if args.json else "cleaned %s" % spec["id"])
        return 0

    copy_assets(root, spec)
    seeds = generate_seeds(root, spec)
    compile_harness(root, spec)
    if args.tier in ("smoke", "micro", "sustained"):
        smoke(root, spec, seeds)
    micro_result = None
    guard = None
    if args.tier in ("micro", "sustained"):
        guard = resource_preflight(root, spec, "micro")
        if not args.skip_micro_run:
            micro_result = run_micro(root, spec)
    if args.tier == "sustained":
        guard = resource_preflight(root, spec, "sustained")
    state = write_state(root, spec, args.tier, archived, micro_result, guard)

    if args.json:
        print(json.dumps(state, sort_keys=True))
    else:
        print("staged %s tier=%s work_dir=%s seeds=%d" % (spec["id"], args.tier, rel(root, spec["work_dir"]), len(seeds)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
