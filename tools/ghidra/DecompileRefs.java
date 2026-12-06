// Decompile every function that references (reads/writes/points to) an address in [lo, hi).
// Headless usage: -postScript DecompileRefs.java <outfile> <lo> <hi>
// @category nba2k10
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.io.PrintWriter;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

public class DecompileRefs extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String out = args[0];
        Address lo = toAddr(Long.decode(args[1]));
        Address hi = toAddr(Long.decode(args[2]));

        Map<Address, TreeSet<String>> funcs = new TreeMap<>();
        for (Address a = lo; a.compareTo(hi) < 0; a = a.add(1)) {
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(a);
            while (it.hasNext()) {
                Reference r = it.next();
                Function f = getFunctionContaining(r.getFromAddress());
                if (f != null) {
                    funcs.computeIfAbsent(f.getEntryPoint(), k -> new TreeSet<>()).add(a.toString());
                }
            }
        }
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        try (PrintWriter pw = new PrintWriter(out, "UTF-8")) {
            for (Map.Entry<Address, TreeSet<String>> e : funcs.entrySet()) {
                Function f = getFunctionAt(e.getKey());
                DecompileResults r = ifc.decompileFunction(f, 120, monitor);
                pw.println("// ===== " + f.getName() + " @ " + f.getEntryPoint() + " refs " + e.getValue());
                if (r != null && r.decompileCompleted()) {
                    pw.println(r.getDecompiledFunction().getC());
                } else {
                    pw.println("// decompile failed");
                }
            }
        }
        println("wrote " + funcs.size() + " functions to " + out);
    }
}
