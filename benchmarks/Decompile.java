// Ghidra headless post-script for benchmarks/bench.py: decompiles the functions listed in a file
// (one hex RVA per line) with one decompiler process and writes one "rva ok milliseconds" line each.
//
//   -postScript Decompile.java <rva-file> <out-file> <repeats>
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;

public class Decompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        int repeats = Integer.parseInt(args[2]);
        // PE addresses are RVAs on the image base. Ghidra loads a position-independent ELF at
        // 0x100000; other ELFs keep their own addresses.
        long image = currentProgram.getImageBase().getOffset();
        boolean pe = currentProgram.getExecutableFormat().startsWith("Portable");
        long base = pe || image == 0x100000L ? image : 0;
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(args[1])) {
            for (String line : Files.readAllLines(Path.of(args[0]))) {
                Address at = toAddr(base + Long.parseLong(line.trim(), 16));
                for (int i = 0; i < repeats; i++) {
                    long start = System.nanoTime();
                    Function function = getFunctionAt(at);
                    if (function == null) {
                        disassemble(at);
                        function = createFunction(at, null);
                    }
                    boolean ok = false;
                    if (function != null) {
                        DecompileResults results = decompiler.decompileFunction(function, 120, monitor);
                        ok = results.decompileCompleted() && results.getDecompiledFunction() != null
                                && results.getDecompiledFunction().getC().contains("{");
                    }
                    decompiler.flushCache();
                    out.println(line.trim() + " " + (ok ? 1 : 0) + " " + (System.nanoTime() - start) / 1e6);
                }
            }
        } finally {
            decompiler.dispose();
        }
    }
}
