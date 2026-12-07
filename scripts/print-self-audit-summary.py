#!/usr/bin/env python3
import json
import os
import sys


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("APPLEWORM_ROOT", ".")
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 12
    path = os.path.join(root, "data", "self_audit_summary.json")
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    text = str(doc.get("summary_text") or doc.get("head") or "").strip()
    for line in text.splitlines()[:limit]:
        print(line)


if __name__ == "__main__":
    main()
