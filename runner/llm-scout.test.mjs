// Unit tests for runner/llm-scout.mjs transcript normalization.
// Run: `node runner/llm-scout.test.mjs`
import assert from "node:assert";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as llmScout from "./llm-scout.mjs";

const {
  appendScoutModelTaskOutcome,
  classifyScoutFailure,
  modelTaskOutcomeForScoutAttempt,
  normalizeClaudeTranscriptMessages,
  normalizeSuccessfulSpawnOutput,
  scoutSystemPrompt,
  validateBackendScoutOutput,
  validateScoutArtifactText,
} = llmScout;

{
  assert.equal(classifyScoutFailure("[llm-scout] all backends failed\n[llm-scout] claude: 401 OAuth access token has expired\n[llm-scout] codex: refresh token has expired\n[llm-scout] k3: 429 account is suspended due to insufficient balance\n[llm-scout] mlx: local MLX unhealthy"), "provider");
  assert.equal(classifyScoutFailure("[llm-scout] all backends failed\n[llm-scout] claude: Failed to authenticate: OAuth token revoked. Please log in again"), "provider");
  assert.equal(classifyScoutFailure("[llm-scout] all backends failed\n[llm-scout] claude: invalid scout artifact: candidate 1 missing expected_gate0"), "contract");
  assert.equal(
    classifyScoutFailure("[llm-scout] all backends failed\n[llm-scout] venice: Venice API key not configured"),
    "provider",
    "an unavailable preferred Venice backend is a provider failure, not a scout-contract failure",
  );
}

{
  assert.equal(typeof llmScout.resolveScoutBackends, "function", "llm-scout must expose the backend-order resolver used by the runner");
  assert.deepEqual(
    llmScout.resolveScoutBackends(""),
    ["venice", "claude", "codex", "k3", "mlx"],
    "Venice must be the first default scout backend",
  );

  assert.equal(typeof llmScout.scoutAgentPolicy, "function", "agentic scout backends must share one bounded tool policy");
  const policy = llmScout.scoutAgentPolicy();
  assert.deepEqual(policy.allowedTools, ["Read", "Grep", "Glob", "Bash", "Write", "Edit"]);
  assert.ok(policy.disallowedTools.includes("Bash(rm -rf *)"), "shared scout policy must block recursive deletion");
  assert.ok(policy.disallowedTools.includes("Bash(git reset --hard*)"), "shared scout policy must block destructive git reset");
  const findingWrite = { tool_name: "Write", tool_input: { file_path: "findings/venice-scout.md" } };
  assert.ok(
    policy.hooks.some((hook) => hook(findingWrite)?.hookSpecificOutput?.permissionDecision === "deny"),
    "shared scout hooks must retain the Gate-0 finding-write denial",
  );

  assert.equal(typeof llmScout.scoutBackendModel, "function", "scout telemetry must resolve each backend's concrete model label");
  const veniceModel = llmScout.scoutBackendModel("venice");
  assert.ok(veniceModel && veniceModel !== "venice", "Venice telemetry must use the configured model, not the provider alias");
  const veniceRow = modelTaskOutcomeForScoutAttempt({
    backend: "venice",
    model: veniceModel,
    outcome: "contract-pass",
    correct: true,
  });
  assert.equal(veniceRow.backend, "venice");
  assert.equal(veniceRow.model, veniceModel);
  assert.equal(veniceRow.combo, `venice:${veniceModel}+llm-scout-output-contract`);
}

{
  // Regression: the Codex CLI usage-limit error is a multi-line banner; only its
  // first physical line carries the "[llm-scout] codex: " prefix. The typed
  // class= markers emitted by runScout's catch block must classify the whole
  // outage as provider (previously misclassified as contract).
  const multiline = [
    "[llm-scout] all backends failed",
    "[llm-scout] claude: 401 OAuth access token has expired",
    "[llm-scout] codex: OpenAI Codex v0.155.1",
    "--------",
    "ERROR: You've hit your usage limit.",
    "[llm-scout] k3: 429 account is suspended due to insufficient balance",
    "[llm-scout] mlx: local MLX unhealthy",
  ].join("\n");
  assert.equal(classifyScoutFailure(multiline), "provider", "multi-line codex banner outage must classify as provider");
  // Fresh logs carry typed markers; a mixed marker set must still classify contract.
  const withMarkers = [
    "[llm-scout] all backends failed",
    "[llm-scout] class=provider backend=claude",
    "[llm-scout] class=provider backend=codex",
    "[llm-scout] class=provider backend=k3",
    "[llm-scout] class=provider backend=mlx",
  ].join("\n");
  assert.equal(classifyScoutFailure(withMarkers), "provider", "all-provider typed markers classify as provider");
  const mixedMarkers = withMarkers.replace("class=provider backend=codex", "class=contract backend=codex");
  assert.equal(classifyScoutFailure(mixedMarkers), "contract", "one contract marker flips the verdict to contract");
}

const candidateBlock = [
  "candidate=airdrop-ask-plist-preaccept-unarchive",
  "source_intel=research-intel-airdrop-sharingd-preauth-parser-state-machine",
  "apple_victim=sharingd",
  "delivery=AirDrop proximity receive",
  "attacker_field=bplist objectCount",
  "primitive_hypothesis=count trusted past buffer",
  "first_cheap_proof=disassemble sharingd pre-accept parser",
  "expected_gate0=sharingd crash IPS",
  "not_duplicate=distinct AirDrop plist walk",
  "next_skill=airdrop-sharingd",
].join("\n");
const secondCandidateBlock = candidateBlock.replace(
  "candidate=airdrop-ask-plist-preaccept-unarchive",
  "candidate=messages-preview-webgpu-offset",
);

{
  const prompt = scoutSystemPrompt();
  assert.match(prompt, /exactly one concrete Apple victim process or service/i);
  assert.match(prompt, /test -f/i);
  assert.match(prompt, /dyld shared cache admission/i);
  assert.match(prompt, /absolute \/usr\/bin\/log/i);
  assert.match(prompt, /source_intel and not_duplicate must each cite the Scout Packet cue or lead/i);
}

{
  const transcript = normalizeClaudeTranscriptMessages([
    { type: "assistant", message: { content: [{ type: "text", text: candidateBlock }] } },
    { type: "result", result: candidateBlock },
  ]);
  assert.equal(transcript, candidateBlock, "Claude result must replace streamed assistant text, not concatenate it");
  assert.equal((transcript.match(/^candidate=/gm) || []).length, 1, "candidate block should appear once");
}

{
  const transcript = normalizeClaudeTranscriptMessages([
    { type: "assistant", message: { content: [{ type: "text", text: candidateBlock }] } },
  ]);
  assert.equal(transcript, candidateBlock, "streamed assistant text remains usable when no final result is present");
}

{
  assert.equal(
    normalizeSuccessfulSpawnOutput(`${candidateBlock}\n`, "[stderr] tool log that must not enter artifact\n"),
    candidateBlock,
    "successful child-process runners should prefer stdout over stderr telemetry",
  );
  assert.equal(
    normalizeSuccessfulSpawnOutput("", `${candidateBlock}\n`),
    candidateBlock,
    "stderr remains a fallback only when stdout is empty",
  );
}

{
  const result = validateScoutArtifactText(`${candidateBlock}\n\n${secondCandidateBlock}\n`);
  assert.equal(result.ok, true, "complete 2-candidate artifact should validate");
  assert.equal(result.candidateCount, 2, "validator should count candidate blocks");
}

{
  const pccPrompt = [
    "## Scout Packet",
    "cue=pcc-darwin-init-cryptex-provisioning-path-traversal",
    "lead=research-intel-pcc-darwin-init-cryptex-provisioning-path-traversal",
  ].join("\n");
  const quickLookCandidate = candidateBlock
    .replace("candidate=airdrop-ask-plist-preaccept-unarchive", "candidate=quicklook-media-parser")
    .replace("source_intel=research-intel-airdrop-sharingd-preauth-parser-state-machine", "source_intel=research-intel-thumbnail-zero-click-victim-artifact-template")
    .replace("apple_victim=sharingd", "apple_victim=QuickLookThumbnailsAgent")
    .replace("not_duplicate=distinct AirDrop plist walk", "not_duplicate=distinct QuickLook media parser, not a duplicate of prior thumbnail work");
  const otherQuickLookCandidate = quickLookCandidate.replace("candidate=quicklook-media-parser", "candidate=quicklook-media-parser-2");
  const result = validateScoutArtifactText(`${quickLookCandidate}\n\n${otherQuickLookCandidate}\n`, { promptText: pccPrompt });
  assert.equal(result.ok, false, "packet-linked validation must reject candidates unrelated to the leased cue");
  assert.match(result.errors.join("\n"), /candidate 1 source_intel .*scout packet cue\/lead/i);
  assert.match(result.errors.join("\n"), /candidate 1 not_duplicate .*scout packet cue\/lead/i);
  assert.match(result.errors.join("\n"), /candidate 2 source_intel .*scout packet cue\/lead/i);
  assert.match(result.errors.join("\n"), /candidate 2 not_duplicate .*scout packet cue\/lead/i);
}

{
  const fenced = `\`\`\`text\n${candidateBlock}\n\n${secondCandidateBlock}\n\`\`\`\n`;
  const result = validateScoutArtifactText(fenced);
  assert.equal(result.ok, true, "validator should accept a single whole-artifact text fence");
  assert.equal(result.candidateCount, 2, "fenced artifact should count candidate blocks");
}

{
  const malformed = `${candidateBlock}\n\n${secondCandidateBlock
    .split("\n")
    .filter((line) => !line.startsWith("expected_gate0="))
    .join("\n")}\n`;
  const result = validateScoutArtifactText(malformed);
  assert.equal(result.ok, false, "candidate missing expected_gate0 must be rejected");
  assert.match(result.errors.join("\n"), /candidate 2 missing expected_gate0/);
  assert.throws(
    () => validateBackendScoutOutput(malformed),
    /invalid scout artifact:.*candidate 2 missing expected_gate0/,
    "backend output validation must reject malformed scout text before accepting a backend",
  );
}

{
  const validated = validateBackendScoutOutput(`${candidateBlock}\n\n${secondCandidateBlock}\n`);
  assert.equal(validated.result.ok, true);
  assert.equal(validated.result.candidateCount, 2);
  assert.match(validated.text, /^candidate=/);

  // Regression: backend-time validation must enforce the scout-packet cue/lead
  // guards when given the prompt context, so a cue-missing artifact rejects
  // inline and the backend loop falls through instead of stranding the lane.
  const prompt = [
    " scout instructions ",
    "",
    "## Scout Packet",
    "cue=research-intel-webkit-gpu-process-ipc-sandbox-hop",
    "lead=zero-click-scout:researchintelwebkitgpuprocessipcsandboxhop",
  ].join("\n");
  assert.throws(
    () => validateBackendScoutOutput(`${candidateBlock}\n\n${secondCandidateBlock}\n`, { promptText: prompt }),
    /invalid scout artifact:.*source_intel does not reference scout packet cue\/lead/,
    "cue-missing candidate must reject inline when prompt context is supplied",
  );
  const cueBoundBlock = candidateBlock.replace(
    "source_intel=research-intel-airdrop-sharingd-preauth-parser-state-machine",
    "source_intel=research-intel-webkit-gpu-process-ipc-sandbox-hop",
  ).replace(
    "not_duplicate=distinct AirDrop plist walk",
    "not_duplicate=distinct from lead zero-click-scout:researchintelwebkitgpuprocessipcsandboxhop",
  );
  const cueBound = validateBackendScoutOutput(`${cueBoundBlock}\n\n${cueBoundBlock.replace("candidate=airdrop-ask-plist-preaccept-unarchive", "candidate=webkit-gpu-ipc-descriptor-count")}\n`, { promptText: prompt });
  assert.equal(cueBound.result.ok, true, "cue-referencing candidates must pass with prompt context");

  const row = modelTaskOutcomeForScoutAttempt({
    backend: "claude",
    model: "claude-opus-5-5",
    outcome: "contract-pass",
    correct: true,
    oracle: "deterministic output contract",
    artifact: "work/leads/zero-click-scout_fixture/zero_click_scout.md",
    note: "candidate_count=2",
  });
  assert.equal(row.backend, "claude");
  assert.equal(row.model, "claude-opus-5-5");
  assert.equal(row.task_class, "leadgen:zero-click-scout");
  assert.equal(row.correct, true);
  assert.equal(row.false_negative, false);
  assert.match(row.combo, /llm-scout-output-contract/);
}

{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "appleworm-llm-scout-ledger-"));
  const ledger = path.join(dir, "model_task_outcomes.jsonl");
  appendScoutModelTaskOutcome({ unix: 1, backend: "claude", model: "a", task_class: "leadgen:zero-click-scout", correct: true }, { file: ledger, maxRows: 2 });
  appendScoutModelTaskOutcome({ unix: 2, backend: "codex", model: "b", task_class: "leadgen:zero-click-scout", correct: true }, { file: ledger, maxRows: 2 });
  appendScoutModelTaskOutcome({ unix: 3, backend: "k3", model: "c", task_class: "leadgen:zero-click-scout", correct: false }, { file: ledger, maxRows: 2 });
  assert.deepEqual(
    fs.readFileSync(ledger, "utf8").trim().split("\n").map((line) => JSON.parse(line).unix),
    [2, 3],
    "scout model-task telemetry must use the locked JSONL helper and honor bounded rows",
  );
  assert.equal(fs.existsSync(`${ledger}.lockdir`), false, "scout ledger lock directory must be released after append");

  const prior = process.env.APPLEWORM_LLM_SCOUT_MODEL_TASK_LEDGER;
  process.env.APPLEWORM_LLM_SCOUT_MODEL_TASK_LEDGER = "0";
  try {
    assert.equal(
      appendScoutModelTaskOutcome({ unix: 4, backend: "mlx" }, { file: ledger, maxRows: 2 }),
      false,
      "disabled scout model-task telemetry should report no write",
    );
    assert.deepEqual(
      fs.readFileSync(ledger, "utf8").trim().split("\n").map((line) => JSON.parse(line).unix),
      [2, 3],
      "disabled scout model-task telemetry must not mutate the ledger",
    );
  } finally {
    if (prior == null) delete process.env.APPLEWORM_LLM_SCOUT_MODEL_TASK_LEDGER;
    else process.env.APPLEWORM_LLM_SCOUT_MODEL_TASK_LEDGER = prior;
  }
}

{
  assert.throws(
    () => validateBackendScoutOutput(`[mlx local-model]\n${candidateBlock}\n\n${secondCandidateBlock}\n`),
    /invalid scout artifact:.*malformed line/,
    "fallback backends must not prepend non-contract banners to scout artifacts",
  );
}

{
  const cacheUnawareSystemPath = candidateBlock
    .replace("candidate=airdrop-ask-plist-preaccept-unarchive", "candidate=cache-unaware-system-path")
    .replace(
      "first_cheap_proof=disassemble sharingd pre-accept parser",
      "first_cheap_proof=bounded RE: nm -m /System/Library/PrivateFrameworks/Sharing.framework/Sharing | rg -i thumbnail",
    );
  const bareLogCommand = candidateBlock
    .replace("candidate=airdrop-ask-plist-preaccept-unarchive", "candidate=bare-log-command")
    .replace("apple_victim=sharingd", "apple_victim=VTDecoderXPCService")
    .replace(
      "first_cheap_proof=disassemble sharingd pre-accept parser",
      "first_cheap_proof=log show --last 2h --predicate 'process == \"VTDecoderXPCService\"' --info",
    );
  const unresolvedVictim = candidateBlock
    .replace("candidate=airdrop-ask-plist-preaccept-unarchive", "candidate=unresolved-victim")
    .replace(
      "apple_victim=sharingd",
      "apple_victim=to be pinned this cycle: candidates: Model3D/RealityKit preview XPC service, QuickLookUIService, or SceneKit/ModelIO importer host",
    );
  const result = validateScoutArtifactText(`${cacheUnawareSystemPath}\n\n${bareLogCommand}\n\n${unresolvedVictim}\n`);
  assert.equal(result.ok, false, "semantic-invalid scout artifacts must be rejected");
  assert.match(result.errors.join("\n"), /candidate 1 .*dyld cache admission/i);
  assert.match(result.errors.join("\n"), /candidate 2 .*absolute \/usr\/bin\/log/i);
  assert.match(result.errors.join("\n"), /candidate 3 .*concrete Apple victim/i);
}

{
  const invalidSharedCacheFallback = candidateBlock
    .replace("candidate=airdrop-ask-plist-preaccept-unarchive", "candidate=invalid-dyld-info-cache-fallback")
    .replace(
      "first_cheap_proof=disassemble sharingd pre-accept parser",
      "first_cheap_proof=test -f /System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO && nm /System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO || (dyld_info -list /System/Library/dyld/dyld_shared_cache_arm64e | rg ImageIO)",
    );
  const validSharedCacheFallback = secondCandidateBlock
    .replace(
      "first_cheap_proof=disassemble sharingd pre-accept parser",
      "first_cheap_proof=test -f /System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO && nm /System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO || scripts/bounded-command.sh --deadline 30 -- ipsw dyld image /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e ImageIO",
    );
  const result = validateScoutArtifactText(`${invalidSharedCacheFallback}\n\n${validSharedCacheFallback}\n`);
  assert.equal(result.ok, false, "dyld_info must not be accepted as a dyld shared-cache fallback");
  assert.match(result.errors.join("\n"), /candidate 1 .*dyld_info.*shared cache/i);
  assert.doesNotMatch(result.errors.join("\n"), /candidate 2/, "bounded ipsw dyld image fallback must remain valid");
}

console.log("ok - llm-scout.test.mjs");

{
  // Typed zero-candidate outcome (source request zero-click-scout-empty-result-20261008).
  const gpuPrompt = [
    "## Scout Packet",
    "cue=webkit-gpu-process-ipc-sandbox-hop",
    "lead=research-intel-webkit-gpu-process-ipc-sandbox-hop",
  ].join("\n");
  const noCandidate = [
    "no_candidate=no-delivery-bridge",
    "source_intel=research-intel-webkit-gpu-process-ipc-sandbox-hop",
    "exclusion=MessagesBlastDoorService has no WebKit load dependency for webkit-gpu-process-ipc-sandbox-hop on this build",
    "next_evidence_needed=documented Messages-to-WebKit-GPU delivery bridge",
  ].join("\n");
  const ok = validateScoutArtifactText(`${noCandidate}\n`, { promptText: gpuPrompt });
  assert.equal(ok.ok, true, `packet-linked no_candidate artifact must validate: ${ok.errors.join("; ")}`);
  assert.equal(ok.candidateCount, 0);
  assert.equal(ok.noCandidate, "no-delivery-bridge");
  assert.equal(validateBackendScoutOutput(`\`\`\`text\n${noCandidate}\n\`\`\``, { promptText: gpuPrompt }).result.noCandidate, "no-delivery-bridge");

  const mixed = validateScoutArtifactText(`${noCandidate}\n\n${candidateBlock}\n`, { promptText: gpuPrompt });
  assert.equal(mixed.ok, false, "no_candidate mixed with candidate blocks must be rejected");
  assert.match(mixed.errors.join("\n"), /must not contain candidate blocks/);

  const untyped = validateScoutArtifactText(noCandidate.replace("no-delivery-bridge", "nothing-found"), { promptText: gpuPrompt });
  assert.equal(untyped.ok, false, "no_candidate reason outside the typed enum must be rejected");

  const offCue = validateScoutArtifactText(noCandidate.replaceAll("webkit-gpu-process-ipc-sandbox-hop", "airdrop-sharingd"), { promptText: gpuPrompt });
  assert.equal(offCue.ok, false, "no_candidate must cite the packet cue/lead in source_intel and exclusion");
  assert.match(offCue.errors.join("\n"), /no_candidate source_intel does not reference/);

  const noNext = validateScoutArtifactText(noCandidate.split("\n").slice(0, 3).join("\n"), { promptText: gpuPrompt });
  assert.equal(noNext.ok, false, "no_candidate without next_evidence_needed must be rejected");
  assert.match(noNext.errors.join("\n"), /no_candidate missing next_evidence_needed/);

  const single = validateScoutArtifactText(`${candidateBlock}\n`);
  assert.equal(single.ok, false, "candidate-bearing output keeps the 2-4 requirement");
  assert.match(single.errors.join("\n"), /candidate count 1 outside required range 2-4/);
}
