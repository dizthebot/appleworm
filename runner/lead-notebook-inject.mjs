/**
 * lead-notebook-inject.mjs — pre-fetch a lead's workspace dossier into the resume prompt.
 *
 * The per-lead workspace/dossier (facts, shaping_tried, next_mutation, recent) is the
 * mature "resumable notebook" APPLEWORM already keeps — see §2 STATUS in
 * docs/appleworm-divergent-investigation-loop-design.md. The resume prompt already TELLS the
 * agent to run `appleworm-mem workspace -lead <lead>`; this module runs that once at
 * prompt-assembly and injects a clipped copy, so the cold agent starts with its prior
 * investigation without spending a tool-call round-trip.
 *
 * Purely additive + fail-open: any error/empty result injects nothing (never blocks
 * prompt assembly), and the whole thing is gated by APPLEWORM_LEAD_NOTEBOOK_INJECT.
 */

const DEFAULT_MAX_CHARS = 1600;

/**
 * @param {Object} lead  Escalation lead ({lead_key, surface}).
 * @param {Object} opts
 * @param {Function} opts.exec  Injected runner: (argsArray) -> string (prod wraps execText(MEM, args)).
 * @param {number} [opts.maxChars]  Clip cap for the injected dossier.
 * @returns {string}  A prompt block, or "" when there is nothing to inject.
 */
export function leadWorkspacePrefetch(lead, { exec, maxChars = DEFAULT_MAX_CHARS } = {}) {
  const key = lead && (lead.lead_key || lead.leadKey);
  if (!key || typeof exec !== "function") return "";
  let out;
  try {
    out = String(exec(["workspace", "-lead", key, "-surface", lead.surface || key, "-json"]) || "").trim();
  } catch {
    return ""; // fail-open: a workspace fetch must never block prompt assembly
  }
  if (!out) return "";
  let body = out;
  if (body.length > maxChars) {
    body = body.slice(0, maxChars) + "\n…[dossier clipped — run `workspace -lead` for the full record + run_tmp/evidence paths]";
  }
  return `PRE-FETCHED WORKSPACE DOSSIER for ${key} (your prior investigation across cycles — CONTINUE it, do not re-derive; you need NOT re-run \`workspace -lead\` unless you want fresh run_tmp/evidence paths):\n${body}`;
}
