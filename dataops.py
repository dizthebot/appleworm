#!/usr/bin/env python3
# APPLEWORM data ops (run with daemon stopped): (1) neutralize the dimprod-canary bandit arm so the
# Goodhart farm is not preferred, (2) collapse the ~37 near-duplicate canary gate-trip knowledge
# entries to a single representative so recall budget goes to real leads. Atomic temp+replace.
import json, os, sys

ROOT = os.path.expanduser("~/appleworm/data/learning")

def load(p):
    with open(p) as f: return json.load(f)
def save_atomic(p, obj):
    t = p + ".tmp"
    with open(t, "w") as f: json.dump(obj, f, indent=2)
    os.replace(t, p)

# --- 1. neutralize canary strategy arm -------------------------------------
sp = os.path.join(ROOT, "strategy.json")
st = load(sp)
canary_key = None
for k in st:
    if "dimprod-canary" in k:
        canary_key = k
if canary_key:
    e = st[canary_key]
    before = e.get("mean_reward")
    e["sum_reward"] = 0.0
    e["mean_reward"] = 0.0
    save_atomic(sp, st)
    print(f"strategy: canary arm '{canary_key.replace(chr(0),'/')}' mean {before} -> 0.0 (attempts kept {e.get('attempts')})")
else:
    print("strategy: no dimprod-canary arm found")

# --- 2. collapse canary gate-trip knowledge dupes --------------------------
kp = os.path.join(ROOT, "knowledge.json")
kn = load(kp)

def is_canary_dupe(claim):
    c = claim.lower()
    if "far-control" in c or "shared-alloc" in c or "one shared" in c:   # keep: exploit-grade signal
        return False
    if "ioreg" in c or "moondancer" in c or "handlerxpacket" in c or "bus reset" in c:  # keep: real cynthion reach
        return False
    return ("canary[v]" in c or "gate-trip" in c) and ("consecutive" in c or "re-fire" in c or "rock-stable" in c or "bit-identical" in c)

dupes = {k: v for k, v in kn.items() if isinstance(v, dict) and is_canary_dupe(v.get("claim", ""))}
keep = {k: v for k, v in kn.items() if k not in dupes}

if dupes:
    # keep ONE representative canary entry: the most detailed (longest claim, prefer leaf-addr/sigcatch one)
    def score(kv):
        c = kv[1].get("claim", "")
        return (("0x1e1d95344" in c) + ("sigaction" in c.lower()) + ("lldb" in c.lower()), len(c))
    rep_k, rep_v = max(dupes.items(), key=score)
    keep[rep_k] = rep_v
    save_atomic(kp, keep)
    print(f"knowledge: {len(kn)} entries -> {len(keep)} (collapsed {len(dupes)} canary dupes to 1 representative)")
else:
    print("knowledge: no canary dupes matched")
