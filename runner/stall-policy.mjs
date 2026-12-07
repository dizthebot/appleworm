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
  const minRuntimeMs = finiteMs(opts.minRuntimeMs, DEFAULT_MIN_STALL_RUNTIME_MS);
  const runtimeMs = Math.max(0, nowMs - cycleStartedMs);
  const idleMs = Math.max(0, nowMs - lastProgressMs);
  const currentCpuSeconds = finiteNumber(opts.currentCpuSeconds);
  const lastCpuSeconds = finiteNumber(opts.lastCpuSeconds);
  const cpuEpsilonSeconds = finiteNumber(opts.cpuEpsilonSeconds, 1);
  const cpuDeltaSeconds = currentCpuSeconds != null && lastCpuSeconds != null
    ? Math.max(0, currentCpuSeconds - lastCpuSeconds)
    : 0;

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
  if (Number.isFinite(Number(opts.cpuSeconds))) parts.push(`cpu=${Math.round(Number(opts.cpuSeconds) * 10) / 10}s`);
  return parts.length ? ` (${parts.join(" ")})` : "";
}
