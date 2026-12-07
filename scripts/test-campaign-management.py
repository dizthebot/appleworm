#!/usr/bin/env python3
import importlib.util
import json
import os
import plistlib
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_script(name):
    path = ROOT / "scripts" / name
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_managed_parser_specs_validate():
    proc = subprocess.run(
        ["python3", "scripts/validate-campaigns.py", "imageio-afl", "coretext-font-afl", "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True


def test_default_jackalope_campaign_lifecycle_is_managed():
    spec = json.loads((ROOT / "config" / "campaigns" / "coretext-font-afl.json").read_text())
    assert spec["method"] == "parser-jackalope"

    plist_bytes = (ROOT / "scripts" / "com.appleworm.jackalope.plist").read_bytes()
    plist = plistlib.loads(plist_bytes)
    args = plist["ProgramArguments"]
    # dcf60edc: the agent runs the rotation launcher, which derives the campaign
    # from select-active-parser-campaign.py instead of a hardcoded --campaign-id,
    # and stays alive across clean AFL exits (KeepAlive=true, not SuccessfulExit).
    assert any(a.endswith("scripts/run-active-parser-campaign.sh") for a in args), args
    assert "--campaign-id" not in args, "plist must not pin a campaign; rotation selects it"
    assert plist["KeepAlive"] is True
    launcher = (ROOT / "scripts" / "run-active-parser-campaign.sh").read_text()
    assert "select-active-parser-campaign.py" in launcher
    assert '--campaign-id "$CAMPAIGN_ID"' in launcher
    assert "config/campaigns/${CAMPAIGN_ID}.json" in launcher

    watchdog = (ROOT / "scripts" / "jackalope_watchdog.py").read_text()
    audit = (ROOT / "scripts" / "self_audit.py").read_text()
    assert '"coretext-font-afl"' in watchdog
    assert '"coretext-font-afl"' in audit
    assert "afl-coretext-font.log" in audit


def test_validator_rejects_missing_steering():
    validator = load_script("validate-campaigns.py")
    spec = validator.load_spec(ROOT / "config" / "campaigns" / "imageio-afl.json")
    spec["steering"] = dict(spec["steering"])
    spec["steering"].pop("target_symbols")
    errors = validator.validate_spec(ROOT, spec)
    assert any("steering.target_symbols" in err for err in errors)


def test_validator_requires_llm_disasm_steering():
    validator = load_script("validate-campaigns.py")
    spec = validator.load_spec(ROOT / "config" / "campaigns" / "imageio-afl.json")
    spec.pop("llm_disasm_steering")
    errors = validator.validate_spec(ROOT, spec)
    assert any("missing required key llm_disasm_steering" in err for err in errors)

    spec = validator.load_spec(ROOT / "config" / "campaigns" / "imageio-afl.json")
    spec["llm_disasm_steering"] = dict(spec["llm_disasm_steering"])
    spec["llm_disasm_steering"]["model_policy"] = {"planning": "heavy"}
    errors = validator.validate_spec(ROOT, spec)
    assert any("llm_disasm_steering.model_policy.monitoring missing" in err for err in errors)
    spec = validator.load_spec(ROOT / "config" / "campaigns" / "imageio-afl.json")
    spec["llm_disasm_steering"] = dict(spec["llm_disasm_steering"])
    spec["llm_disasm_steering"].pop("decision_challenge")
    errors = validator.validate_spec(ROOT, spec)
    assert any("llm_disasm_steering.decision_challenge missing" in err for err in errors)


def test_validator_allows_retired_campaigns_without_stage_assets():
    validator = load_script("validate-campaigns.py")
    spec = validator.load_spec(ROOT / "config" / "campaigns" / "imageio-afl.json")
    spec["retired"] = True
    spec["harness_source"] = "campaigns/missing-retired/harness.c"
    spec["structure_doc"] = "campaigns/missing-retired/STRUCTURE.md"
    spec["seed_generator"] = "campaigns/missing-retired/seed_corpus.py"
    spec["llm_disasm_steering"] = dict(spec["llm_disasm_steering"])
    spec["llm_disasm_steering"]["analysis_artifact"] = "campaigns/missing-retired/LLM_DISASM_STEERING.md"
    errors = validator.validate_spec(ROOT, spec)
    assert not any("path missing" in err or "analysis_artifact missing" in err for err in errors)

    spec["retired"] = False
    errors = validator.validate_spec(ROOT, spec)
    assert any("harness_source path missing" in err for err in errors)
    assert any("llm_disasm_steering.analysis_artifact missing" in err for err in errors)


def test_retired_afl_runner_is_a_silent_noop():
    proc = subprocess.run(
        [
            "scripts/run-afl-frida-parser.sh",
            "work/coverage-fuzz/coretext-font",
            "--campaign-id",
            "coretext-font-afl",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout == ""
    assert proc.stderr == ""


def test_active_afl_runner_does_not_take_retired_noop_path():
    with tempfile.TemporaryDirectory(prefix="appleworm-active-runner-") as tmp:
        root = Path(tmp)
        (root / "config" / "campaigns").mkdir(parents=True)
        (root / "config" / "campaigns" / "unit.json").write_text(
            json.dumps({"id": "unit", "retired": False})
        )
        proc = subprocess.run(
            [
                str(ROOT / "scripts" / "run-afl-frida-parser.sh"),
                str(root / "work" / "unit"),
                "--campaign-id",
                "unit",
                "--no-restage",
            ],
            cwd=ROOT,
            env={**os.environ, "APPLEWORM_ROOT": str(root)},
            capture_output=True,
            text=True,
            timeout=10,
        )

        assert proc.returncode != 0


def test_validator_rejects_missing_resource_policy():
    validator = load_script("validate-campaigns.py")
    spec = validator.load_spec(ROOT / "config" / "campaigns" / "imageio-afl.json")
    spec["cleanup_policy"] = dict(spec["cleanup_policy"])
    spec["cleanup_policy"].pop("max_queue_files")
    errors = validator.validate_spec(ROOT, spec)
    assert any("cleanup_policy.max_queue_files missing" in err for err in errors)

    spec = validator.load_spec(ROOT / "config" / "campaigns" / "imageio-afl.json")
    spec["tier_policy"] = dict(spec["tier_policy"])
    spec["tier_policy"]["sustained"] = dict(spec["tier_policy"]["sustained"])
    spec["tier_policy"]["sustained"].pop("min_free_disk_gb")
    errors = validator.validate_spec(ROOT, spec)
    assert any("tier_policy.sustained.min_free_disk_gb missing" in err for err in errors)


def test_resource_guard_process_tree_accounting():
    guard = load_script("resource-guard.py")
    with tempfile.TemporaryDirectory(prefix="appleworm-guard-") as tmp:
        guard.ps_rows = lambda: [
            {"pid": 101, "ppid": 1, "rss_kb": 1024, "cmd": "parent"},
            {"pid": 102, "ppid": 101, "rss_kb": 2048, "cmd": "child"},
        ]
        args = type("Args", (), {
            "root": Path(tmp),
            "path": Path(tmp),
            "pid": 101,
            "min_disk_gb": 0,
            "min_free_memory_gb": 0,
            "max_load_per_core": 999,
            "max_path_gb": 999,
            "max_process_tree_rss_gb": 999,
        })()
        metrics = guard.check(args)
        assert metrics["process_tree_pids"] == [101, 102]
        assert metrics["process_tree_rss_gb"] > 0
        assert metrics["ok"] is True


def test_resource_guard_process_tree_uses_pgrep_without_ps():
    guard = load_script("resource-guard.py")
    guard.RESOURCE_GUARD_PS_PROBES = False
    guard.child_pids = lambda pid: [202] if pid == 201 else []

    rss, pids = guard.process_tree_rss_gb(201)

    assert rss is None
    assert pids == [201, 202]


def test_stage_campaign_copies_llm_disasm_artifact():
    stage_mod = load_script("stage-campaign.py")
    with tempfile.TemporaryDirectory(prefix="appleworm-stage-") as tmp:
        root = Path(tmp)
        asset = root / "campaigns" / "unit"
        asset.mkdir(parents=True)
        (asset / "harness.c").write_text("int main(void){return 0;}\n")
        (asset / "STRUCTURE.md").write_text("structure\n")
        (asset / "seed.py").write_text("#!/usr/bin/env python3\n")
        (asset / "LLM_DISASM_STEERING.md").write_text("steering\n")
        spec = {
            "id": "unit",
            "work_dir": "work/coverage-fuzz/unit",
            "harness_source": "campaigns/unit/harness.c",
            "structure_doc": "campaigns/unit/STRUCTURE.md",
            "llm_disasm_steering": {
                "analysis_artifact": "campaigns/unit/LLM_DISASM_STEERING.md",
            },
        }

        stage_mod.copy_assets(root, spec)

        work = root / "work" / "coverage-fuzz" / "unit"
        assert (work / "LLM_DISASM_STEERING.md").read_text() == "steering\n"
        assert json.loads((work / ".campaign.json").read_text())["llm_disasm_steering"]["analysis_artifact"]


def test_stage_campaign_resolves_tool_outside_restricted_path():
    stage_mod = load_script("stage-campaign.py")
    with tempfile.TemporaryDirectory(prefix="appleworm-tool-resolution-") as tmp:
        homebrew_bin = Path(tmp) / "homebrew" / "bin"
        homebrew_bin.mkdir(parents=True)
        afl_fuzz = homebrew_bin / "afl-fuzz"
        afl_fuzz.write_text("#!/bin/sh\nexit 0\n")
        afl_fuzz.chmod(0o755)

        original_path = stage_mod.os.environ.get("PATH")
        original_dirs = stage_mod.TOOL_SEARCH_DIRS
        try:
            stage_mod.os.environ["PATH"] = "/usr/bin:/bin"
            stage_mod.TOOL_SEARCH_DIRS = (homebrew_bin,)
            assert stage_mod.resolve_executable("afl-fuzz") == str(afl_fuzz)
            assert stage_mod.resolve_executable("definitely-not-an-appleworm-tool") is None
        finally:
            stage_mod.TOOL_SEARCH_DIRS = original_dirs
            if original_path is None:
                stage_mod.os.environ.pop("PATH", None)
            else:
                stage_mod.os.environ["PATH"] = original_path


def test_campaign_hygiene_reports_queue():
    hygiene_mod = load_script("campaign-hygiene.py")
    with tempfile.TemporaryDirectory(prefix="appleworm-hygiene-") as tmp:
        root = Path(tmp)
        (root / "config" / "campaigns").mkdir(parents=True)
        work = root / "work" / "coverage-fuzz" / "unit"
        queue = work / "out" / "default" / "queue"
        queue.mkdir(parents=True)
        (queue / "id:000000,orig:seed").write_bytes(b"seed")
        (work / "out" / "default" / "fuzzer_stats").write_text("execs_done : 1\n")
        spec = {
            "id": "unit",
            "work_dir": "work/coverage-fuzz/unit",
            "out_dir": "work/coverage-fuzz/unit/out",
            "harness": "work/coverage-fuzz/unit/harness",
            "cleanup_policy": {
                "archive_dir": "work/campaign-archives/unit",
                "keep_archives": 2,
                "max_queue_files": 10,
                "max_queue_gb": 1,
                "max_out_gb": 1,
                "preserve_globs": ["out/default/fuzzer_stats"],
            },
        }
        (root / "config" / "campaigns" / "unit.json").write_text(json.dumps(spec))
        result = hygiene_mod.hygiene(root, "unit")
        assert result["queue_files"] == 1
        assert result["over_cap"] is False
        assert result["archived"] is None


def test_campaign_hygiene_afl_active_uses_pgrep_without_ps():
    hygiene_mod = load_script("campaign-hygiene.py")
    calls = []

    def fake_output(argv, timeout=5):
        calls.append(argv)
        if argv[:2] == ["pgrep", "-fl"]:
            return "123 afl-fuzz -o /tmp/appleworm-campaign/out/default\n"
        raise AssertionError("ps fallback should not run when pgrep proves AFL active")

    hygiene_mod.CAMPAIGN_HYGIENE_PS_PROBES = False
    hygiene_mod.bounded_command_output = fake_output

    assert hygiene_mod.afl_active(Path("/tmp/appleworm-campaign/out"))
    assert calls == [["pgrep", "-fl", "afl-fuzz"]]


def test_campaign_hygiene_afl_active_skips_ps_by_default():
    hygiene_mod = load_script("campaign-hygiene.py")
    calls = []

    def fake_output(argv, timeout=5):
        calls.append(argv)
        if argv[:2] == ["pgrep", "-fl"]:
            return ""
        raise AssertionError("ps fallback should be opt-in")

    hygiene_mod.CAMPAIGN_HYGIENE_PS_PROBES = False
    hygiene_mod.bounded_command_output = fake_output

    assert not hygiene_mod.afl_active(Path("/tmp/appleworm-campaign/out"))
    assert calls == [["pgrep", "-fl", "afl-fuzz"]]


def test_campaign_hygiene_archives_when_requested():
    hygiene_mod = load_script("campaign-hygiene.py")
    with tempfile.TemporaryDirectory(prefix="appleworm-hygiene-") as tmp:
        root = Path(tmp)
        (root / "config" / "campaigns").mkdir(parents=True)
        work = root / "work" / "coverage-fuzz" / "unit"
        queue = work / "out" / "default" / "queue"
        queue.mkdir(parents=True)
        (queue / "id:000000,orig:seed").write_bytes(b"seed")
        stats = work / "out" / "default" / "fuzzer_stats"
        stats.write_text("execs_done : 1\n")
        spec = {
            "id": "unit",
            "work_dir": "work/coverage-fuzz/unit",
            "out_dir": "work/coverage-fuzz/unit/out",
            "harness": "work/coverage-fuzz/unit/harness",
            "cleanup_policy": {
                "archive_dir": "work/campaign-archives/unit",
                "keep_archives": 2,
                "max_queue_files": 10,
                "max_queue_gb": 1,
                "max_out_gb": 1,
                "preserve_globs": ["out/default/fuzzer_stats"],
            },
        }
        (root / "config" / "campaigns" / "unit.json").write_text(json.dumps(spec))
        result = hygiene_mod.hygiene(root, "unit", archive=True)
        assert result["archived"]
        archived_stats = Path(result["archived"]) / "out" / "default" / "fuzzer_stats"
        assert archived_stats.read_text() == stats.read_text()


def main():
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)


if __name__ == "__main__":
    main()
