// Single source of truth for locating user-installed CLIs (claude, rtk, ...) that live in the owner's
// ~/.local/bin. A launchd job started with a wrong $HOME (an open-source scrub once left a placeholder
// home) or a minimal PATH must never silently lose them: after the explicit override we also try the
// passwd-database home (os.userInfo().homedir, independent of $HOME) and every PATH entry.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

function defaultIsExecutable(p) {
  try {
    if (!fs.statSync(p).isFile()) return false;
    fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function defaultHomedir() {
  try { return os.userInfo().homedir || ""; } catch { return ""; }
}

// Ordered, de-duplicated candidate list: [{ source, path }]. Used both for resolution and for error text.
export function binaryCandidates(name, opts = {}) {
  const env = opts.env || process.env;
  const homedir = typeof opts.homedir === "function" ? opts.homedir() : (opts.homedir ?? defaultHomedir());
  const out = [];
  const seen = new Set();
  const add = (source, p) => {
    if (!p || !path.isAbsolute(p) || seen.has(p)) return;
    seen.add(p);
    out.push({ source, path: p });
  };
  if (opts.envVar && env[opts.envVar]) add(`env:${opts.envVar}`, String(env[opts.envVar]));
  if (env.HOME) add("$HOME/.local/bin", path.join(env.HOME, ".local/bin", name));
  if (homedir) add("passwd-home/.local/bin", path.join(homedir, ".local/bin", name));
  for (const dir of String(env.PATH || "").split(path.delimiter)) {
    if (dir) add("PATH", path.join(dir, name));
  }
  return out;
}

// Absolute path of the first executable candidate, or null.
export function resolveUserBinary(name, opts = {}) {
  const isExecutable = opts.isExecutable || defaultIsExecutable;
  for (const c of binaryCandidates(name, opts)) {
    if (isExecutable(c.path)) return c.path;
  }
  return null;
}
