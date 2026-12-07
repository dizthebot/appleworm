//@category APPLEWORM

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.app.decompiler.*;
import ghidra.util.task.TaskMonitor;

import java.io.*;
import java.util.*;

public class ExportFunction extends GhidraScript {

    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            println("Usage: ExportFunction <binary> <symbol_or_addr> <output.json>");
            return;
        }
        String binaryPath = args[0];
        String target = args[1];
        String outPath = args[2];

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("binary", binaryPath);
        root.put("function", target);
        root.put("provider", "ghidra");
        root.put("cached", false);
        List<String> limitations = new ArrayList<>();

        Function func = resolveFunction(target);
        if (func == null) {
            root.put("function", target);
            limitations.add("function not found");
            root.put("limitations", limitations);
            writeJSON(root, outPath);
            return;
        }

        root.put("function", func.getName());
        root.put("address", func.getEntryPoint().toString());

        // Assembly.
        List<String> assembly = new ArrayList<>();
        Listing listing = currentProgram.getListing();
        InstructionIterator iit = listing.getInstructions(func.getBody(), true);
        while (iit.hasNext()) {
            Instruction ins = iit.next();
            assembly.add(ins.getAddress().toString() + "\t" + ins.toString());
        }
        root.put("assembly", assembly);

        // Pseudocode.
        String pseudocode = decompile(func);
        if (pseudocode != null && !pseudocode.isEmpty()) {
            root.put("pseudocode", pseudocode);
        } else {
            limitations.add("decompilation failed or unavailable");
        }

        // Callers.
        List<String> callers = new ArrayList<>();
        ReferenceManager refMgr = currentProgram.getReferenceManager();
        try {
            for (Reference ref : refMgr.getReferencesTo(func.getEntryPoint())) {
                Function caller = getFunctionContaining(ref.getFromAddress());
                if (caller != null) {
                    callers.add(caller.getName() + " @ " + ref.getFromAddress().toString());
                }
            }
        } catch (Exception e) {
            limitations.add("caller enumeration failed: " + e.getMessage());
        }
        root.put("callers", callers);

        // Callees.
        List<String> callees = new ArrayList<>();
        try {
            for (Function callee : func.getCalledFunctions(TaskMonitor.DUMMY)) {
                callees.add(callee.getName() + " @ " + callee.getEntryPoint().toString());
            }
        } catch (Exception e) {
            limitations.add("callee enumeration failed: " + e.getMessage());
        }
        root.put("callees", callees);

        // Data references and referenced strings.
        List<Map<String, String>> xrefs = new ArrayList<>();
        List<String> strings = new ArrayList<>();
        Set<String> seenStrings = new HashSet<>();
        try {
            ReferenceIterator rit = refMgr.getReferencesFrom(func.getBody());
            while (rit.hasNext()) {
                Reference ref = rit.next();
                if (ref.getReferenceType().isData()) {
                    Map<String, String> xr = new LinkedHashMap<>();
                    xr.put("kind", "data");
                    xr.put("from", ref.getFromAddress().toString());
                    xr.put("to", ref.getToAddress().toString());
                    xrefs.add(xr);

                    Data data = listing.getDataAt(ref.getToAddress());
                    if (data != null && data.hasStringValue()) {
                        String s = data.getDefaultValueRepresentation();
                        if (s != null && !s.isEmpty() && !seenStrings.contains(s)) {
                            seenStrings.add(s);
                            strings.add(s);
                        }
                    }
                }
            }
        } catch (Exception e) {
            limitations.add("data reference enumeration failed: " + e.getMessage());
        }
        root.put("xrefs", xrefs);
        root.put("strings", strings);

        // Trusted-field candidates from assembly.
        root.put("trusted_field_candidates", extractCandidates(assembly));

        root.put("limitations", limitations);
        writeJSON(root, outPath);
    }

    private Function resolveFunction(String target) {
        if (target.startsWith("0x")) {
            Address addr = toAddr(target);
            return getFunctionAt(addr);
        }
        Function f = getFunction(target);
        if (f != null) {
            return f;
        }
        FunctionManager fm = currentProgram.getFunctionManager();
        Iterator<Function> iter = fm.getFunctions(true);
        while (iter.hasNext()) {
            Function candidate = iter.next();
            String name = candidate.getName();
            String full = candidate.getName(true);
            if (name.equals(target) || full.equals(target)) {
                return candidate;
            }
        }
        return null;
    }

    private String decompile(Function func) {
        DecompInterface di = new DecompInterface();
        try {
            if (!di.openProgram(currentProgram)) {
                return null;
            }
            DecompileResults dr = di.decompileFunction(func, 60, TaskMonitor.DUMMY);
            if (dr != null && dr.decompileCompleted()) {
                DecompiledFunction df = dr.getDecompiledFunction();
                if (df != null) {
                    return df.getC();
                }
            }
        } catch (Exception e) {
            println("decompile error: " + e.getMessage());
        } finally {
            try {
                di.dispose();
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private List<Map<String, String>> extractCandidates(List<String> assembly) {
        List<Map<String, String>> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String line : assembly) {
            String l = line.toLowerCase();
            if (!l.matches(".*\\b(ldr[bh]?|ldp)\\s+\\w+,\\s*\\[.*?#(0x[0-9a-f]+|\\d+)\\].*")) {
                continue;
            }
            int idx = l.indexOf('#');
            if (idx < 0) continue;
            int end = l.indexOf(']', idx);
            if (end < 0) continue;
            String off = l.substring(idx + 1, end).trim();
            String name = "offset_" + off;
            if (seen.contains(name)) continue;
            seen.add(name);
            int width = 4;
            if (l.contains("ldrb")) width = 1;
            else if (l.contains("ldrh")) width = 2;
            else if (l.contains("ldp")) width = 8;
            Map<String, String> c = new LinkedHashMap<>();
            c.put("name", name);
            c.put("offset", off);
            c.put("width", String.valueOf(width));
            c.put("feeds", "load");
            c.put("source_line", line);
            out.add(c);
            if (out.size() >= 20) break;
        }
        return out;
    }

    private void writeJSON(Map<String, Object> map, String path) throws IOException {
        try (Writer w = new FileWriter(path)) {
            w.write(toJSON(map));
        }
    }

    private String toJSON(Object o) {
        if (o == null) return "null";
        if (o instanceof String) return "\"" + escape((String) o) + "\"";
        if (o instanceof Number) return o.toString();
        if (o instanceof Boolean) return o.toString();
        if (o instanceof List) {
            StringBuilder sb = new StringBuilder("[");
            List<?> list = (List<?>) o;
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append(toJSON(list.get(i)));
            }
            return sb.append("]").toString();
        }
        if (o instanceof Map) {
            StringBuilder sb = new StringBuilder("{");
            Map<?, ?> map = (Map<?, ?>) o;
            boolean first = true;
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (!first) sb.append(",");
                first = false;
                sb.append("\"").append(escape(String.valueOf(e.getKey()))).append("\":");
                sb.append(toJSON(e.getValue()));
            }
            return sb.append("}").toString();
        }
        return "\"" + escape(o.toString()) + "\"";
    }

    private String escape(String s) {
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }
}
