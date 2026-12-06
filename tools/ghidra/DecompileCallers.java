// Decompile the callers of the functions at the given addresses, up to <depth> levels up.
// Headless usage: -postScript DecompileCallers.java <outfile> <depth> <addr1> [addr2 ...]
// @category nba2k10
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

import java.io.PrintWriter;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.Set;

public class DecompileCallers extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        int depth = Integer.parseInt(args[1]);
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        Set<Function> seen = new LinkedHashSet<>();
        Deque<Object[]> todo = new ArrayDeque<>();
        for (int i = 2; i < args.length; i++) {
            Function f = getFunctionContaining(toAddr(Long.decode(args[i])));
            if (f != null) todo.add(new Object[] { f, 0 });
        }
        try (PrintWriter pw = new PrintWriter(args[0], "UTF-8")) {
            while (!todo.isEmpty()) {
                Object[] it = todo.poll();
                Function f = (Function) it[0];
                int d = (Integer) it[1];
                if (!seen.add(f)) continue;
                if (d > 0) {
                    DecompileResults r = ifc.decompileFunction(f, 120, monitor);
                    pw.println("// ===== " + f.getName() + " @ " + f.getEntryPoint() + " (level " + d + ")");
                    pw.println(r != null && r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// failed");
                }
                if (d < depth) {
                    for (Function c : f.getCallingFunctions(monitor)) todo.add(new Object[] { c, d + 1 });
                }
            }
        }
        println("wrote " + (seen.size()) + " functions to " + args[0]);
    }
}
