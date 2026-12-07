APPLEWORM runner
===========

The live autonomous system is runner-native:

- `runner/hunt-orchestrator.mjs` is the main hunt loop. It reads memory, resumes or leases leads, builds prompts, runs Claude when available, falls back to Codex breadth cycles when Claude is usage-capped, records outcomes, and packages confirmed runtime artifacts.
- `runner/overseer.mjs` audits loop health, packages, duplicate risk, capability gaps, and APPLEWORM self-improvement opportunities.
- `cmd/appleworm-mem` is the Go memory/tooling spine: recall, leases, coverage, promotion, package audit inputs, suppression, and doctor checks.

`runner/hunt-claude.mjs` is a thin same-process compatibility wrapper for existing operator commands. `runner/hunt.mjs` and `runner/hunt-codex.mjs` are legacy/manual smoke entrypoints. They remain syntax-checked by `make verify`, but launchd and deployment use `hunt-orchestrator.mjs`.

Setup
-----

1. Build the Go spine from the repo root:

   `make build`

2. Ensure Claude CLI auth exists for the subscription path (`claude login` or `claude setup-token`). The runner removes `ANTHROPIC_API_KEY` so it does not fall onto the low-TPM API-key path.

3. Ensure Codex CLI auth exists on the M2 for fallback breadth cycles:

   `codex login`

4. Optional: put a Venice API key in `~/.appleworm_venice_key` (mode `600`) to enable
   scrubbed chain-synthesis hints. Venice is pinned to the official endpoint and
   receives only opaque, typed chain metadata; its key is not exported to hunter
   or overseer child processes and it is never used for tool-capable agent loops.

Run
---

From the repo root:

`node runner/hunt-orchestrator.mjs`

Smoke test one serial cycle:

`APPLEWORM_CYCLES=1 APPLEWORM_MAX_WORKERS=1 node runner/hunt-orchestrator.mjs`

The M2 launchd path and `scripts/canary-restart.sh` use this same runner.

Core Env Knobs
--------------

- `APPLEWORM_MODEL`: deep Claude model, default `claude-opus-5-5`.
- `APPLEWORM_TRIAGE_MODEL`: breadth Claude model, default `claude-sonnet-5`.
- `APPLEWORM_ESCALATE_MODEL`: depth-first escalation model, default `APPLEWORM_MODEL`.
- `APPLEWORM_CLAUDE_BREADTH_REASONING`: Claude prompt reasoning lane, default `brief`.
- `APPLEWORM_CLAUDE_ESCALATION_REASONING`: Claude prompt reasoning lane, default `normal` (`deep` for hard conversion/debugging).
- `APPLEWORM_MAX_WORKERS`: hard worker ceiling before resource governor.
- `APPLEWORM_CODEX_MODEL`: force all Codex lanes to one exact model. Unset, APPLEWORM refreshes the live `codex debug models` catalog and ranks model tiers per lane.
- `APPLEWORM_CODEX_<ROLE>_MODEL`: force one Codex role, e.g. `APPLEWORM_CODEX_HUNT_MODEL` or `APPLEWORM_CODEX_OVERSEER_MODEL`.
- `APPLEWORM_CODEX_REASONING_EFFORT`: Codex reasoning intensity, default `low`; this is separate from model tier (`gpt-6-sol` vs Luna/Terra/Spark).
- `APPLEWORM_CODEX_CHEAP_MODEL`: optional Terra/Luna/Spark cheap-lane candidate list for recoverable scan/summarization lanes.
- `APPLEWORM_CODEX_MODEL_CACHE`: ignored runtime cache for the live model catalog, default `data/codex-models.cache.json`.
- `APPLEWORM_CODEX_MODEL_CACHE_TTL_MS`: catalog refresh TTL, default one hour.
- `APPLEWORM_CODEX_MAX_WORKERS`: Codex fallback concurrency cap, default `1`.
- `APPLEWORM_CODEX_CYCLE_TIMEOUT_MS`: Codex fallback hard timeout. The live launcher defaults to `5400000` ms.
- `APPLEWORM_CODEX_CYCLE_STALL_MS`: Codex fallback no-output stall timeout. The live launcher defaults to `1800000` ms.
- `APPLEWORM_PROMPT_*` and `APPLEWORM_CODEX_PROMPT_*`: prompt memory/hot-target/audit/coverage caps. The live launcher sets compact defaults and every value remains env-overrideable.
- `APPLEWORM_FIRST_DIGEST_SEC`: first post-restart health digest delay, default `300`; later digests use `APPLEWORM_DIGEST_SEC`.
- `APPLEWORM_CYCLES`: number of cycles; `0` means run until interrupted.
- `APPLEWORM_MEM_BIN`: alternate `appleworm-mem` path.
- `APPLEWORM_VENICE_SCRUBBED_CHAIN`: enable the bounded, no-tool Venice chain lane,
  default `1`; set `0` to disable it. Provider/model IDs come from
  `config/model-providers.json` and the endpoint must remain the official origin.
- `APPLEWORM_VENICE_QUOTA_COOLDOWN_SEC`: cooldown after a typed Venice quota/billing
  response, default `3600` seconds.

Verify
------

Before deploy:

`node --check runner/hunt-orchestrator.mjs`

`make verify`

On the M2, deploy changed files, run the same checks, then restart with:

`scripts/canary-restart.sh --build`

The canary is considered healthy only when the restarted loop survives the health window and `appleworm-mem doctor` remains green.
