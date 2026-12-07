// Minimal YAML parser sufficient for APPLEWORM static-audit campaign configs.
// Supports top-level scalars, nested block objects/arrays, list-item maps,
// inline arrays, and inline comments (outside quoted strings).

export function parseSimpleYaml(text) {
  const lines = text.split(/\r?\n/);
  const root = {};
  const stack = [{ obj: root, indent: -1, kind: "object" }];
  let lastKey = null;

  function current() {
    return stack[stack.length - 1];
  }

  function popToIndent(indent) {
    while (stack.length > 1) {
      const top = current();
      if (top.kind === "pending") break;
      if (top.isListItemObject && top.indent === indent) break;
      if (top.kind === "array" && top.indent === indent) break;
      if (top.indent < indent) break;
      stack.pop();
    }
  }

  function materializePending(kind, childIndent) {
    const pending = stack.pop();
    const parent = current().obj;
    const created = kind === "array" ? [] : {};
    parent[pending.key] = created;
    stack.push({
      obj: created,
      indent: kind === "array" ? childIndent : pending.indent,
      kind,
      isListItemObject: pending.isListItemObject,
    });
    return created;
  }

  function parseScalar(raw) {
    const v = raw.trim();
    if (v === "true") return true;
    if (v === "false") return false;
    if (v === "null" || v === "~") return null;
    if (/^-?\d+$/.test(v)) return parseInt(v, 10);
    if (/^-?\d+\.\d+$/.test(v)) return parseFloat(v);
    if (v.startsWith("[") && v.endsWith("]")) {
      const inner = v.slice(1, -1).trim();
      if (!inner) return [];
      return inner.split(",").map((s) => parseScalar(s.trim()));
    }
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      return v.slice(1, -1);
    }
    return v;
  }

  for (let rawLine of lines) {
    let stripped = "";
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < rawLine.length; i++) {
      const ch = rawLine[i];
      if (ch === '"' && !inSingle) inDouble = !inDouble;
      else if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === "#" && !inSingle && !inDouble) break;
      stripped += ch;
    }
    const line = stripped.replace(/\s+$/, "");
    if (!line.trim()) continue;

    const indent = line.search(/\S/);
    const content = line.trim();

    if (content.startsWith("- ")) {
      popToIndent(indent);
      if (current().kind === "pending") {
        materializePending("array", indent);
      }
      const parent = current();
      let arr;
      if (parent.kind === "array" && parent.indent === indent) {
        arr = parent.obj;
      } else {
        arr = [];
        parent.obj[lastKey] = arr;
        stack.push({ obj: arr, indent, kind: "array" });
      }

      const itemContent = content.slice(2).trim();
      if (itemContent.includes(":")) {
        const colonIdx = itemContent.indexOf(":");
        const k = itemContent.slice(0, colonIdx).trim();
        const rest = itemContent.slice(colonIdx + 1).trim();
        const item = {};
        arr.push(item);
        if (rest) {
          item[k] = parseScalar(rest);
        }
        stack.push({ obj: item, indent: indent + 2, kind: "object", isListItemObject: true });
        lastKey = k;
      } else {
        arr.push(parseScalar(itemContent));
      }
      continue;
    }

    if (!content.includes(":")) continue;
    const colonIdx = content.indexOf(":");
    const key = content.slice(0, colonIdx).trim();
    const rest = content.slice(colonIdx + 1).trim();

    popToIndent(indent);
    if (current().kind === "pending") {
      materializePending("object");
    }
    const parent = current().obj;

    if (!rest) {
      stack.push({ obj: null, indent, kind: "pending", key });
    } else {
      parent[key] = parseScalar(rest);
    }
    lastKey = key;
  }

  return root;
}
