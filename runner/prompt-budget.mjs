export function clipPromptSection(value, maxChars, label = "section") {
  const text = String(value || "");
  const n = Number(maxChars);
  const limit = Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
  if (!limit || text.length <= limit) return text;

  const omitted = text.length - limit;
  const marker = `\n...(truncated ${omitted} chars from ${label})...`;
  if (marker.length >= limit) return marker.slice(0, limit);
  return text.slice(0, limit - marker.length) + marker;
}

export function clipPromptMiddle(value, maxChars, label = "prompt") {
  const text = String(value || "");
  const n = Number(maxChars);
  const limit = Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
  if (!limit || text.length <= limit) return text;

  const omitted = text.length - limit;
  const marker = `\n...(truncated ${omitted} chars from ${label} middle)...\n`;
  if (marker.length >= limit) return marker.slice(0, limit);

  const available = limit - marker.length;
  const head = Math.ceil(available * 0.58);
  const tail = available - head;
  return text.slice(0, head) + marker + text.slice(text.length - tail);
}
