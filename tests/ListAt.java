// Disassembles from given sw addresses (script arguments, hex; prefix "i:" = 48-bit ISA code, otherwise VISA)
// and lists 24 instructions from each. Lines are prefixed "LIST ".
import java.math.BigInteger;
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;

public class ListAt extends GhidraScript {
    public void run() throws Exception {
        Listing l = currentProgram.getListing();
        Register visa = currentProgram.getProgramContext().getRegister("visa");
        for (String s : getScriptArgs()) {
            boolean isa = s.startsWith("i:");
            Address a = currentProgram.getAddressFactory().getAddress("sw:" + (isa ? s.substring(2) : s));
            if (isa) { l.clearCodeUnits(a, a.add(0x300), false); currentProgram.getProgramContext().setValue(visa, a, a.add(0x300), BigInteger.ZERO); }
            new DisassembleCommand(a, null, true).applyTo(currentProgram, monitor);
            println("LIST == " + s + " -> " + a);
            Instruction i = l.getInstructionAt(a);
            for (int k = 0; i != null && k < 200; k++) { println("LIST   " + i.getAddress() + "  " + i); i = i.getNext(); }
            if (l.getInstructionAt(a) == null) println("LIST   (no instruction)");
        }
    }
}
