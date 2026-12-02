// Smoke test for tests/smoke.sh.  Prints the memory blocks the loader made,
// disassembles in address order and prints one line per instruction, then
// prints the analyzers whose class name starts with the prefix given as the
// first script argument.  Further arguments are start/end address pairs to
// disassemble; without them every initialized executable block is.
// smoke.sh compares the output with the case's expected.txt.
//@category Test
import java.util.ArrayList;
import java.util.List;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.Analyzer;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.classfinder.ClassSearcher;

public class SmokeTest extends GhidraScript {

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		String prefix = args.length > 0 ? args[0].toLowerCase() : "";

		List<AddressRange> ranges = new ArrayList<>();
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			println("SMOKE block " + block.getName() + " " + block.getStart() + "-" +
				block.getEnd() + " " + (block.isInitialized() ? "init " : "uninit ") +
				(block.isRead() ? "r" : "-") + (block.isWrite() ? "w" : "-") +
				(block.isExecute() ? "x" : "-"));
			if (args.length <= 1 && block.isInitialized() && block.isExecute()) {
				ranges.add(new AddressRangeImpl(block.getStart(), block.getEnd()));
			}
		}
		for (int i = 1; i + 1 < args.length; i += 2) {
			ranges.add(new AddressRangeImpl(toAddr(args[i]), toAddr(args[i + 1])));
		}

		for (AddressRange r : ranges) {
			AddressSet range = new AddressSet(r);
			Address addr = r.getMinAddress();
			while (addr != null && addr.compareTo(r.getMaxAddress()) <= 0) {
				Instruction insn = getInstructionAt(addr);
				if (insn == null) {
					new DisassembleCommand(new AddressSet(addr), range, false)
							.applyTo(currentProgram, monitor);
					insn = getInstructionAt(addr);
				}
				if (insn == null) {
					println("SMOKE " + addr + " ??");
					addr = addr.next();
					continue;
				}
				PcodeOp[] pcode = insn.getPcode();
				println("SMOKE " + addr + " " + insn + (pcode.length == 0 ? "  (no p-code)" : ""));
				addr = insn.getMaxAddress().next();
			}
		}

		List<Analyzer> analyzers = ClassSearcher.getInstances(Analyzer.class);

		// SMOKE_ANALYZE names analyzers to run over the disassembled ranges; the flow type
		// of every instruction that does not fall through is then printed.
		String analyze = System.getenv("SMOKE_ANALYZE");
		if (analyze != null && !analyze.isBlank()) {
			AddressSet all = new AddressSet();
			ranges.forEach(all::add);
			int tx = currentProgram.startTransaction("smoke analyze");
			try {
				for (String name : analyze.split(",")) {
					Analyzer a = analyzers.stream()
							.filter(x -> x.getName().equals(name.trim()))
							.findFirst()
							.orElseThrow(() -> new IllegalArgumentException("no analyzer " + name));
					// SMOKE_OPTIONS: "name=value;name=value", string options for the analyzers
					Options opts = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES + "." + a.getName());
					a.registerOptions(opts, currentProgram);
					String extra = System.getenv("SMOKE_OPTIONS");
					if (extra != null && !extra.isBlank()) {
						for (String kv : extra.split(";")) {
							int eq = kv.indexOf('=');
							// \0 stands for a NUL character, which no path may contain
							opts.setString(kv.substring(0, eq).trim(),
								kv.substring(eq + 1).trim().replace("\\0", "\u0000"));
						}
					}
					a.optionsChanged(opts, currentProgram);
					MessageLog analyzerLog = new MessageLog();
					a.added(currentProgram, all, monitor, analyzerLog);
					for (String line : analyzerLog.toString().split("\r?\n")) {
						if (!line.isBlank()) {
							println("SMOKE log " + line.trim());
						}
					}
				}
			}
			finally {
				currentProgram.endTransaction(tx, true);
			}
			for (Instruction insn : currentProgram.getListing().getInstructions(all, true)) {
				if (!insn.getFlowType().isFallthrough()) {
					println("SMOKE flow " + insn.getAddress() + " " + insn.getFlowType());
				}
				for (Reference ref : insn.getReferencesFrom()) {
					if (ref.getReferenceType().isFlow()) {
						println("SMOKE ref " + insn.getAddress() + " -> " + ref.getToAddress() + " " +
							ref.getReferenceType());
					}
				}
			}
			for (Function fn : currentProgram.getFunctionManager().getFunctions(true)) {
				println("SMOKE function " + fn.getEntryPoint());
			}
		}

		analyzers.stream()
				.filter(a -> a.getClass().getSimpleName().toLowerCase().startsWith(prefix))
				.filter(a -> a.canAnalyze(currentProgram))
				.map(Analyzer::getName)
				.sorted()
				.forEach(name -> println("SMOKE analyzer " + name));
	}
}
