#@category APPLEWORM

import json
import os
import re

from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import TaskMonitor


def run():
    args = getScriptArgs()
    if len(args) < 3:
        println("Usage: ExportFunction <binary> <symbol_or_addr> <output.json>")
        return

    binary_path = args[0]
    target = args[1]
    out_path = args[2]

    result = {
        "binary": binary_path,
        "function": target,
        "provider": "ghidra",
        "cached": False,
        "limitations": [],
    }
    limitations = result["limitations"]

    func = resolve_function(target)
    if func is None:
        limitations.append("function not found")
        write_json(result, out_path)
        return

    result["function"] = func.getName()
    result["address"] = str(func.getEntryPoint())

    # Assembly
    assembly = []
    listing = currentProgram.getListing()
    iit = listing.getInstructions(func.getBody(), True)
    while iit.hasNext():
        ins = iit.next()
        assembly.append(str(ins.getAddress()) + "\t" + str(ins))
    result["assembly"] = assembly

    # Pseudocode
    pseudocode = decompile(func)
    if pseudocode:
        result["pseudocode"] = pseudocode
    else:
        limitations.append("decompilation failed or unavailable")

    # Callers
    callers = []
    ref_mgr = currentProgram.getReferenceManager()
    try:
        for ref in ref_mgr.getReferencesTo(func.getEntryPoint()):
            caller = getFunctionContaining(ref.getFromAddress())
            if caller is not None:
                callers.append(caller.getName() + " @ " + str(ref.getFromAddress()))
    except Exception as e:
        limitations.append("caller enumeration failed: " + str(e))
    result["callers"] = callers

    # Callees
    callees = []
    try:
        for callee in func.getCalledFunctions(TaskMonitor.DUMMY):
            callees.append(callee.getName() + " @ " + str(callee.getEntryPoint()))
    except Exception as e:
        limitations.append("callee enumeration failed: " + str(e))
    result["callees"] = callees

    # Data references and referenced strings
    xrefs = []
    strings = []
    seen_strings = set()
    try:
        iit = listing.getInstructions(func.getBody(), True)
        while iit.hasNext():
            ins = iit.next()
            refs = ref_mgr.getReferencesFrom(ins.getAddress())
            for ref in refs:
                if ref.getReferenceType().isData():
                    xrefs.append({
                        "kind": "data",
                        "from": str(ref.getFromAddress()),
                        "to": str(ref.getToAddress()),
                    })
                    data = listing.getDataAt(ref.getToAddress())
                    if data is not None and data.hasStringValue():
                        s = data.getDefaultValueRepresentation()
                        if s and s not in seen_strings:
                            seen_strings.add(s)
                            strings.append(s)
    except Exception as e:
        limitations.append("data reference enumeration failed: " + str(e))
    result["xrefs"] = xrefs
    result["strings"] = strings

    result["trusted_field_candidates"] = extract_candidates(assembly)
    write_json(result, out_path)


def resolve_function(target):
    if target.startswith("0x"):
        addr = toAddr(target)
        return getFunctionAt(addr)
    f = getFunction(target)
    if f is not None:
        return f
    fm = currentProgram.getFunctionManager()
    it = fm.getFunctions(True)
    while it.hasNext():
        candidate = it.next()
        if candidate.getName() == target or candidate.getName(True) == target:
            return candidate
    return None


def decompile(func):
    di = DecompInterface()
    try:
        if not di.openProgram(currentProgram):
            return None
        dr = di.decompileFunction(func, 60, TaskMonitor.DUMMY)
        if dr is not None and dr.decompileCompleted():
            df = dr.getDecompiledFunction()
            if df is not None:
                return df.getC()
    except Exception as e:
        println("decompile error: " + str(e))
    finally:
        try:
            di.dispose()
        except Exception:
            pass
    return None


def extract_candidates(assembly):
    out = []
    seen = set()
    pattern = re.compile(r".*\b(ldrb|ldrh|ldr|ldp)\s+\w+,\s*\[.*?#(0x[0-9a-fA-F]+|\d+)\].*", re.IGNORECASE)
    for line in assembly:
        m = pattern.match(line)
        if not m:
            continue
        op = m.group(1).lower()
        off = m.group(2)
        name = "offset_" + off
        if name in seen:
            continue
        seen.add(name)
        width = 4
        if op == "ldrb":
            width = 1
        elif op == "ldrh":
            width = 2
        elif op == "ldp":
            width = 8
        out.append({
            "name": name,
            "offset": off,
            "width": width,
            "feeds": "load",
            "source_line": line,
        })
        if len(out) >= 20:
            break
    return out


def write_json(obj, path):
    with open(path, "w") as f:
        json.dump(obj, f, indent=2)


run()
