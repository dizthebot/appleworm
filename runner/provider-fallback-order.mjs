export function chooseFallbackBackend({
  claudeCapped,
  claudeApiUsable = false,
  claudeApiBusy = false,
  preferVenice = false,
  veniceUsable = false,
  preferCodexOverK3,
  codexAuthDead,
  codexCapped,
  codexCapFresh,
  codexContentFlagFresh = false,
  k3Usable,
  mlxUsable = false,
  mlxEnabled = false,
}) {
  if (preferVenice && veniceUsable) return "venice";
  if (!claudeCapped) return "claude";
  if (claudeApiUsable && !claudeApiBusy) return "claude-api";
  const codexDown = codexAuthDead || (codexCapped && codexCapFresh) || codexContentFlagFresh;
  if (preferCodexOverK3 && !codexDown) return "codex";
  if (k3Usable) return "k3";
  if (!codexDown) return "codex";
  if (mlxEnabled && mlxUsable) return "mlx";
  return "none";
}

export function fallbackWorkerCapForState({
  claudeCapped,
  claudeApiUsable = false,
  preferVenice = false,
  veniceUsable = false,
  preferCodexOverK3,
  codexAuthDead,
  codexCapped,
  codexCapFresh,
  codexContentFlagFresh = false,
  k3Usable,
  mlxUsable = false,
  mlxEnabled = false,
  maxWorkers,
  codexMaxWorkers,
  k3MaxWorkers,
  veniceMaxWorkers = 1,
  mlxActive = false,
}) {
  if (!claudeCapped) return maxWorkers;
  const backend = chooseFallbackBackend({
    claudeCapped,
    claudeApiUsable,
    preferVenice,
    veniceUsable,
    preferCodexOverK3,
    codexAuthDead,
    codexCapped,
    codexCapFresh,
    codexContentFlagFresh,
    k3Usable,
    mlxUsable,
    mlxEnabled,
  });
  if (backend === "venice") return Math.min(maxWorkers, veniceMaxWorkers);
  if (backend === "mlx") return 1;
  if (backend === "claude-api") {
    // One serial API worker keeps first pick; the remaining slots go to the next
    // free fallback (Codex/K3 cap-safe lanes) instead of idling the pool.
    const rest = fallbackWorkerCapForState({
      claudeCapped,
      claudeApiUsable: false,
      preferVenice,
      veniceUsable,
      preferCodexOverK3,
      codexAuthDead,
      codexCapped,
      codexCapFresh,
      codexContentFlagFresh,
      k3Usable,
      mlxUsable,
      mlxEnabled,
      maxWorkers,
      codexMaxWorkers,
      k3MaxWorkers,
      veniceMaxWorkers,
      mlxActive,
    });
    return Math.min(maxWorkers, 1 + (Number.isFinite(rest) ? rest : 0));
  }
  if (backend === "codex") {
    const cap = preferCodexOverK3 ? codexMaxWorkers : (mlxActive ? 1 : maxWorkers);
    return Math.min(maxWorkers, cap);
  }
  if (backend === "k3") return Math.min(maxWorkers, k3MaxWorkers);
  return 0;
}

export function claudeCredentialEnv(env, apiKey = "") {
  const credentials = { ...env };
  // The Venice credential belongs only to the scrubbed Go chain-synthesis call,
  // which reads its dedicated key file itself. Never expose it to tool-capable
  // Claude/Codex/K3/MLX workers through the inherited process environment.
  delete credentials.APPLEWORM_VENICE_API_KEY;
  delete credentials.ANTHROPIC_API_KEY;
  delete credentials.ANTHROPIC_AUTH_TOKEN;
  if (apiKey) {
    delete credentials.CLAUDE_CODE_OAUTH_TOKEN;
    delete credentials.CLAUDE_CODE_OAUTH_REFRESH_TOKEN;
    credentials.ANTHROPIC_API_KEY = apiKey;
  }
  return credentials;
}

// Structured CLI/API error shapes that mean the backend/account itself failed the
// request: an HTTP status after "API Error", a JSON error `type`, or an account/credit
// phrase. Deliberately NOT bare words like "authentication"/"billing"/"overloaded":
// those are routine hunter-transcript vocabulary (auth-bypass / mie-bypass are focus
// classes), and matching them cooled down the whole API fallback after a productive
// cycle (structured-signals-not-substring rule).
const CLAUDE_API_FAILURE_RE = /\bAPI Error:?\s*(?:4\d\d|5\d\d)\b|"type":\s*"(?:authentication_error|permission_error|invalid_request_error|rate_limit_error|overloaded_error|api_error|billing_error)"|invalid[_ -]?x[_ -]?api[_ -]?key|invalid api key|credit balance is too low|insufficient[_ ](?:credit|quota)|exceeded your current quota|spend(?:ing)? limit/i;
// The per-cycle `--max-budget-usd` cap stopping a cycle. Operator cost policy keeps this
// a cooldown (bounds spend to one expensive cycle per reprobe window).
const CLAUDE_API_BUDGET_RE = /reached max budget|error_max_budget_usd|exceeded\b[^.\n]{0,40}\bbudget|\bbudget\b[^.\n]{0,40}\bexceeded/i;

export function isClaudeApiFailure(output, exitCode) {
  const text = String(output || "");
  if (CLAUDE_API_FAILURE_RE.test(text) || CLAUDE_API_BUDGET_RE.test(text)) return true;
  // A non-zero exit with (almost) no output = the request never ran (connectivity, auth,
  // or a CLI crash) → cool down. A non-zero exit AFTER a substantial transcript is a
  // benign cycle end (max-turns, a last-turn tool error): the backend is healthy, so do
  // not cool it down just because the cycle produced work and then exited non-zero.
  if (exitCode !== 0 && text.trim().length < 200) return true;
  return false;
}
