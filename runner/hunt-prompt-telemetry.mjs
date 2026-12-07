export function formatPromptPayloadLogLine({ cycle, backend, model, mode, scope, chars, estTokens, extra = "" }) {
  const fields = [
    `[prompt] cycle=${cycle}`,
    `backend=${backend}`,
    `model=${model}`,
    `mode=${mode}`,
    String(scope || "").trim(),
  ].filter(Boolean);
  const suffix = String(extra || "").trim();
  if (suffix) fields.push(suffix);
  fields.push(`chars=${chars}`, `est_tokens=${estTokens}`);
  return fields.join(" ");
}
