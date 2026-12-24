// Ghidra headless pre-script for the game binary: keeps the analyzers that load the PDB's symbols
// and types and turns off the whole-program passes that did not finish on an 80 MB server in over
// an hour.
import ghidra.app.script.GhidraScript;

public class CapAnalysis extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (String name : new String[] { "Decompiler Switch Analysis", "Decompiler Parameter ID",
                "Call Convention ID", "Non-Returning Functions - Discovered", "Stack" }) {
            setAnalysisOption(currentProgram, name, "false");
        }
    }
}
