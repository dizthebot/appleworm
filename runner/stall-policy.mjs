export const DEFAULT_MIN_STALL_RUNTIME_MS = 30 * 60 * 1000;

function finiteMs(value, fallback = 0) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
}

function finiteNumber(value, fallback = null) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

export function stallDecision(opts = {}) {
  const nowMs = finiteMs(opts.nowMs, Date.now());
  const cycleStartedMs = finiteMs(opts.cycleStartedMs, nowMs);
  const lastProgressMs = finiteMs(opts.lastProgressMs, cycleStartedMs);
  const stallMs = finiteMs(opts.stallMs, 0);
  const hungStallMs = finiteMs(opts.hungStallMs, 0);
  const minRuntimeMs = finiteMs(opts.minRuntimeMs, DEFAULT_MIN_STALL_RUNTIME_MS);
  const runtimeMs = Math.max(0, nowMs - cycleStartedMs);
  const idleMs = Math.max(0, nowMs - lastProgressMs);
  const currentCpuSeconds = finiteNumber(opts.currentCpuSeconds);
  const lastCpuSeconds = finiteNumber(opts.lastCpuSeconds);
  const cpuEpsilonSeconds = finiteNumber(opts.cpuEpsilonSeconds, 1);
  const hungCpuEpsilonSeconds = finiteNumber(opts.hungCpuEpsilonSeconds, cpuEpsilonSeconds);
  const canMeasureCpu = currentCpuSeconds != null && lastCpuSeconds != null;
  const cpuDeltaSeconds = canMeasureCpu
    ? Math.max(0, currentCpuSeconds - lastCpuSeconds)
    : 0;
  const pastMinRuntime = !(minRuntimeMs > 0) || runtimeMs >= minRuntimeMs;

  // Fast hung-child reap: output-idle for hungStallMs (< stallMs) with a MEASURABLE and FLAT CPU
  // trace is a dead child — a claude/codex CLI blocked at startup (auth/network/MCP init with no
  // internal timeout) emits nothing AND burns no CPU, so it would otherwise waste the full stallMs
  // (90m) window. A CPU-burning but output-silent cycle (VM verify, fuzzer) fails the flat-CPU test
  // and is left to the normal stallMs path below, which defers on cpu-progress — so this never
  // false-kills a slow-but-working cycle. Gated by minRuntimeMs so a cycle merely slow to its first
  // output is not reaped too soon, and only fires when CPU is measurable (an unreadable sample never
  // causes an early kill). Reported as a normal "stall" kill (same downstream taxonomy/counting) with
  // a hung=1 marker; early stays false because this is a real no-progress kill, not a too-soon one.
  if (
    hungStallMs > 0 &&
    idleMs >= hungStallMs &&
    idleMs < stallMs &&
    pastMinRuntime &&
    canMeasureCpu &&
    cpuDeltaSeconds <= hungCpuEpsilonSeconds
  ) {
    return {
      action: "kill",
      reason: "stall",
      hung: true,
      runtimeMs,
      idleMs,
      cpuDeltaSeconds,
      nextCpuSeconds: currentCpuSeconds,
      early: false,
    };
  }

  if (stallMs <= 0 || idleMs < stallMs) {
    return { action: "wait", runtimeMs, idleMs, cpuDeltaSeconds };
  }
  if (cpuDeltaSeconds > cpuEpsilonSeconds) {
    return {
      action: "defer",
      reason: "cpu-progress",
      runtimeMs,
      idleMs,
      cpuDeltaSeconds,
      resetProgressClock: true,
      nextCpuSeconds: currentCpuSeconds,
    };
  }
  if (minRuntimeMs > 0 && runtimeMs < minRuntimeMs) {
    return {
      action: "defer",
      reason: "min-runtime",
      runtimeMs,
      idleMs,
      cpuDeltaSeconds,
      resetProgressClock: true,
      nextCpuSeconds: currentCpuSeconds,
      early: true,
    };
  }
  return {
    action: "kill",
    reason: "stall",
    runtimeMs,
    idleMs,
    cpuDeltaSeconds,
    nextCpuSeconds: currentCpuSeconds,
    early: minRuntimeMs > 0 && runtimeMs < minRuntimeMs,
  };
}

export function timingKillSuffix(opts = {}) {
  const parts = [];
  if (Number.isFinite(Number(opts.runtimeMs))) parts.push(`runtime=${Math.max(0, Math.floor(Number(opts.runtimeMs)))}ms`);
  if (Number.isFinite(Number(opts.idleMs))) parts.push(`idle=${Math.max(0, Math.floor(Number(opts.idleMs)))}ms`);
  if (Number.isFinite(Number(opts.deferrals)) && Number(opts.deferrals) > 0) parts.push(`deferrals=${Math.floor(Number(opts.deferrals))}`);
  if (opts.early) parts.push("early=1");
  if (opts.hung) parts.push("hung=1");
  if (Number.isFinite(Number(opts.cpuSeconds))) parts.push(`cpu=${Math.round(Number(opts.cpuSeconds) * 10) / 10}s`);
  return parts.length ? ` (${parts.join(" ")})` : "";
}
