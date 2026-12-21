// Smoke test for tests/smoke.sh.  Prints the memory blocks the loader made,
// disassembles in address order and prints one line per instruction, then
// prints the analyzers whose class name starts with the prefix given as the
// first script argument.  Further arguments are start/end address pairs to
// disassemble; without them every initialized executable block is.
// smoke.sh compares the output with the case's expected.txt.
//@category Test
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.emulator.EmulatorHelper;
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

		// SMOKE_EMULATE names a file of code to run in the p-code emulator, see emulate()
		String emulate = System.getenv("SMOKE_EMULATE");
		if (emulate != null && !emulate.isBlank()) {
			for (String line : Files.readAllLines(Path.of(emulate))) {
				line = line.replaceFirst("#.*", "").trim();
				if (!line.isEmpty()) {
					emulate(line.split("\\s*\\|\\s*"));
				}
			}
		}

		analyzers.stream()
				.filter(a -> a.getClass().getSimpleName().toLowerCase().startsWith(prefix))
				.filter(a -> a.canAnalyze(currentProgram))
				.map(Analyzer::getName)
				.sorted()
				.forEach(name -> println("SMOKE analyzer " + name));
	}

	private static final int MAX_STEPS = 1000;

	/**
	 * Run one line of an emulation file, "label | start | stop | inputs | outputs", from start
	 * until stop is reached, and print the number of instructions executed and the outputs.
	 * Inputs are "name=value" pairs and outputs names, separated by spaces; a name is a
	 * register or a dm:address word.
	 */
	private void emulate(String[] f) throws Exception {
		EmulatorHelper emu = new EmulatorHelper(currentProgram);
		try {
			for (String in : f[3].split(" +")) {
				String[] kv = in.split("=");
				long value = Long.decode(kv[1]);
				if (kv[0].startsWith("dm:")) {
					emu.writeMemoryValue(toAddr(kv[0]), 4, value);
				}
				else {
					emu.writeRegister(kv[0], value);
				}
			}
			Address stop = toAddr(f[2]);
			emu.getEmulator().setExecuteAddress(toAddr(f[1]).getAddressableWordOffset());
			int steps = 0;
			while (!emu.getExecutionAddress().equals(stop)) {
				Address pc = emu.getExecutionAddress();
				if (steps == MAX_STEPS) {
					println("SMOKE emu " + f[0] + " did not reach " + stop + ", at " + pc);
					return;
				}
				if (!emu.step(monitor)) {
					println("SMOKE emu " + f[0] + " failed at " + pc + ": " + emu.getLastError());
					return;
				}
				steps++;
			}
			StringBuilder out = new StringBuilder("SMOKE emu " + f[0] + " steps=" + steps);
			for (String name : f[4].split(" +")) {
				BigInteger value = name.startsWith("dm:")
						? new BigInteger(1, emu.readMemory(toAddr(name), 4))
						: emu.readRegister(name);
				out.append(" " + name + "=0x" + value.toString(16));
			}
			println(out.toString());
		}
		finally {
			emu.dispose();
		}
	}
}
