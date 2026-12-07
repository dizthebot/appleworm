// Tool-permission policy for the operator-review Claude agent: deny by default,
// allow read-only tools, a vetted read-only Bash command allowlist, and
// Write/Edit confined to work/operator-review/.
import path from "node:path";

const READ_TOOLS = new Set(["Read", "Grep", "Glob"]);
const BASH_ALLOWED = new Set([
  "ls", "cat", "head", "tail", "wc", "grep", "jq", "date", "stat", "file", "sort", "uniq", "cut", "tr", "echo", "pwd", "test",
]);
// Read-only appleworm-mem subcommands; mutating ones (release, observe, verify-vm, mark...) are denied.
const MEM_READONLY = new Set(["doctor", "recall", "hot-targets", "workspace", "lab-resources", "coverage", "effect", "summary"]);
const MEM_NESTED_READONLY = { "research-intel": new Set(["summary", "list", "leads", "stats"]), "apple-cves": new Set(["summary", "matrix", "leads"]), verdict: new Set(["list"]), feedback: new Set(["summary"]) };
const GIT_READONLY = new Set(["status", "diff", "log", "show", "rev-parse", "ls-files", "branch", "blame"]);
const SHELL_META = /[;`<>\n\r]|\$\(|\$\{|&(?!&)/;

function segmentAllowed(seg) {
  const words = seg.trim().split(/\s+/).filter(Boolean);
  if (!words.length) return false;
  const [cmd, sub] = words;
  if (cmd === "git") return GIT_READONLY.has(sub) && !words.includes("-c") && !words.some((w) => w.startsWith("--output") || w === "--ext-diff");
  if (cmd === "sed") return /^sed -n '\d+(,\d+)?p' [\w.\/-]+$/.test(seg.trim());
  if (cmd === "find") return !words.some((w) => /^-(delete|exec.*|ok.*|fprint.*|fls)$/.test(w));
  if (cmd === "rg") return !words.some((w) => /^(--pre|--pre-glob|-z|--search-zip)(=|$)/.test(w) || /^-[a-zA-Z]*z[a-zA-Z]*$/.test(w));
  if (cmd === "sort") return !words.some((w) => /^(-[a-zA-Z]*o[a-zA-Z]*|--output.*)$/.test(w));
  if (cmd === "node") return words.length === 3 && sub === "--check" && /^runner\/[\w.-]+\.mjs$/.test(words[2]);
  if (cmd === "python3") return /^scripts\/[\w.-]+\.py$/.test(sub || "") && !/\.\./.test(seg);
  if (cmd === "./bin/appleworm-mem" || cmd === "bin/appleworm-mem") {
    const nested = MEM_NESTED_READONLY[sub];
    return nested ? nested.has(words[2]) : MEM_READONLY.has(sub);
  }
  return BASH_ALLOWED.has(cmd);
}

export function bashCommandAllowed(command) {
  if (typeof command !== "string" || !command.trim() || SHELL_META.test(command)) return false;
  return command.split(/&&|\|\|?/).every(segmentAllowed);
}

export function decideToolUse(toolName, input, root) {
  if (READ_TOOLS.has(toolName)) return { behavior: "allow", updatedInput: input };
  if (toolName === "Bash") {
    return bashCommandAllowed(input?.command)
      ? { behavior: "allow", updatedInput: input }
      : { behavior: "deny", message: "Bash command outside the operator-review read-only allowlist" };
  }
  if (toolName === "Write" || toolName === "Edit") {
    const target = path.resolve(root, String(input?.file_path || ""));
    const scope = path.join(root, "work", "operator-review") + path.sep;
    return target.startsWith(scope)
      ? { behavior: "allow", updatedInput: input }
      : { behavior: "deny", message: "Write/Edit is scoped to work/operator-review/" };
  }
  return { behavior: "deny", message: `tool ${toolName} not permitted` };
}
