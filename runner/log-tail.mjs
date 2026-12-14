// Single bounded tail reader for append-only logs that grow without bound (hunt.log is hundreds of MB).
// Readers that only need recent lines or the last occurrence of a marker must use this instead of
// reading the whole file into a JS string and splitting it into an array of millions of lines.
import fs from "node:fs";

export const DEFAULT_LOG_TAIL_MAX_BYTES = 64 * 1024 * 1024;
const DEFAULT_START_BYTES = 4 * 1024 * 1024;

// Hard cap on how far back any reader looks. Env-overridable, read at call time.
export function logTailMaxBytes(env = process.env) {
  const n = Number(env.APPLEWORM_LOG_TAIL_MAX_BYTES);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : DEFAULT_LOG_TAIL_MAX_BYTES;
}

// Read the last `n` bytes of `file` as whole lines (the partial first line is dropped when the window
// does not begin at the start of the file). Returns { text, whole } where whole means the file fit.
function readWindow(fd, size, n) {
  if (n >= size) {
    const buf = Buffer.alloc(size);
    let off = 0;
    while (off < size) {
      const got = fs.readSync(fd, buf, off, size - off, off);
      if (got <= 0) break;
      off += got;
    }
    return { text: buf.subarray(0, off).toString("utf8"), whole: true };
  }
  // One extra leading byte tells whether the window begins exactly on a line boundary.
  const len = n + 1;
  const buf = Buffer.alloc(len);
  let off = 0;
  while (off < len) {
    const got = fs.readSync(fd, buf, off, len - off, size - len + off);
    if (got <= 0) break;
    off += got;
  }
  let view = buf.subarray(0, off);
  if (view[0] === 0x0a) view = view.subarray(1);
  else {
    const nl = view.indexOf(0x0a);
    view = nl < 0 ? view.subarray(view.length) : view.subarray(nl + 1);
  }
  return { text: view.toString("utf8"), whole: false };
}

function tailWindowed(file, { maxBytes, startBytes, accept }) {
  let fd;
  try {
    fd = fs.openSync(file, "r");
  } catch {
    return null;
  }
  try {
    const size = fs.fstatSync(fd).size;
    const cap = Math.max(1, Math.floor(maxBytes ?? logTailMaxBytes()));
    const limit = Math.min(cap, size);
    let n = Math.min(Math.max(1, Math.floor(startBytes ?? DEFAULT_START_BYTES)), limit);
    for (;;) {
      const w = readWindow(fd, size, n);
      if (w.whole || n >= limit || accept(w.text)) return w.text;
      n = Math.min(n * 2, limit);
    }
  } catch {
    return null;
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

function toLines(text) {
  return String(text || "").split("\n").map((l) => l.trim()).filter(Boolean);
}

// Raw tail text. Same expansion contract as readLogTailLines, with `until(text)`.
export function readLogTailText(file, { maxBytes, startBytes, until } = {}) {
  const t = tailWindowed(file, { maxBytes, startBytes, accept: (text) => !until || until(text) });
  return t == null ? "" : t;
}

// Trimmed, non-blank lines from the tail of `file` (matches the legacy whole-file `lines(read(...))`
// shape). If `until(lines)` is given, the window doubles from startBytes toward the cap only while it
// returns false, so a marker far back is found without reading more than needed. A missing file is [].
export function readLogTailLines(file, { maxBytes, startBytes, until } = {}) {
  const t = tailWindowed(file, { maxBytes, startBytes, accept: (text) => !until || until(toLines(text)) });
  return t == null ? [] : toLines(t);
}
