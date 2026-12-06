// Decompile the functions containing the given addresses (and optionally their callees)
// and write the C output to a file.
// Headless usage: -postScript DecompileAt.java <outfile> <depth> <addr1> [addr2 ...]
//   depth 0 = only the functions at the addresses, 1 = also direct callees, ...
// @category nba2k10
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

import java.io.PrintWriter;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.Set;

public class DecompileAt extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String out = args[0];
        int depth = Integer.parseInt(args[1]);

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);

        Set<Function> seen = new LinkedHashSet<>();
        Deque<Object[]> todo = new ArrayDeque<>();
        for (int i = 2; i < args.length; i++) {
            Address a = toAddr(Long.decode(args[i]));
            Function f = getFunctionContaining(a);
            if (f == null) {
                f = createFunction(a, null);
            }
            if (f == null) {
                println("no function at " + args[i]);
                continue;
            }
            todo.add(new Object[] { f, 0 });
        }
        try (PrintWriter pw = new PrintWriter(out, "UTF-8")) {
            while (!todo.isEmpty()) {
                Object[] item = todo.poll();
                Function f = (Function) item[0];
                int d = (Integer) item[1];
                if (!seen.add(f)) continue;
                DecompileResults r = ifc.decompileFunction(f, 120, monitor);
                pw.println("// ===== " + f.getName() + " @ " + f.getEntryPoint() + " (depth " + d + ")");
                if (r != null && r.decompileCompleted()) {
                    pw.println(r.getDecompiledFunction().getC());
                } else {
                    pw.println("// decompile failed: " + (r == null ? "null" : r.getErrorMessage()));
                }
                if (d < depth) {
                    for (Function c : f.getCalledFunctions(monitor)) {
                        todo.add(new Object[] { c, d + 1 });
                    }
                }
            }
        }
        println("wrote " + seen.size() + " functions to " + out);
    }
}
