// Ghidra headless post-script for benchmarks/bench.py: writes the C of every function listed in a
// file (one hex RVA per line) into one log, on Ghidra's own ParallelDecompiler (every core), the
// way its C exporter does. Functions are written as they finish.
//
//   -postScript DumpAll.java <rva-file> <log>
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompileConfigurer;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public class DumpAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        // PE addresses are RVAs on the image base. Ghidra loads a position-independent ELF at
        // 0x100000; other ELFs keep their own addresses.
        long image = currentProgram.getImageBase().getOffset();
        boolean pe = currentProgram.getExecutableFormat().startsWith("Portable");
        long base = pe || image == 0x100000L ? image : 0;
        List<Function> functions = new ArrayList<>();
        List<String> lines = Files.readAllLines(Path.of(args[0]));
        for (String line : lines) {
            Address at = toAddr(base + Long.parseLong(line.trim(), 16));
            Function function = getFunctionAt(at);
            if (function == null) {
                disassemble(at);
                function = createFunction(at, null);
            }
            if (function != null) {
                functions.add(function);
            }
        }
        AtomicInteger written = new AtomicInteger();
        try (PrintWriter out = new PrintWriter(args[1])) {
            DecompileConfigurer configurer = decompiler -> {
                decompiler.toggleSyntaxTree(false);
            };
            DecompilerCallback<Void> callback = new DecompilerCallback<>(currentProgram, configurer) {
                @Override
                public Void process(DecompileResults results, TaskMonitor m) {
                    if (results.decompileCompleted() && results.getDecompiledFunction() != null) {
                        Function f = results.getFunction();
                        String c = results.getDecompiledFunction().getC();
                        synchronized (out) {
                            out.println("// " + f.getName(true) + "  " + f.getEntryPoint());
                            out.println(c);
                            if (written.getAndIncrement() == 0) {
                                out.flush();
                            }
                        }
                    }
                    return null;
                }
            };
            callback.setTimeout(120);
            try {
                ParallelDecompiler.decompileFunctions(callback, functions, monitor);
            } finally {
                callback.dispose();
            }
        }
        println("DumpAll: asked " + lines.size() + " wrote " + written.get());
    }
}
