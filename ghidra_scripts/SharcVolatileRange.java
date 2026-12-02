// Mark an unmapped SHARC+ data range as volatile without assuming a device map.
//@category SHARC
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class SharcVolatileRange extends GhidraScript {
	private static final long SC5_L1_GLOBAL_START = 0x28000000L;
	private static final long SC5_L1_GLOBAL_END = 0x30000000L;

	private long number(String text) {
		if (!text.matches("(?i)(0x[0-9a-f]+|[0-9]+)")) {
			throw new IllegalArgumentException("address must be an unsigned integer");
		}
		try {
			return text.regionMatches(true, 0, "0x", 0, 2)
				? Long.parseLong(text.substring(2), 16) : Long.parseLong(text);
		}
		catch (NumberFormatException ex) {
			throw new IllegalArgumentException("address is too large", ex);
		}
	}

	@Override
	protected void run() throws Exception {
		if (!"SHARC:BE:32:SHARCPLUS".equals(currentProgram.getLanguageID().toString())) {
			throw new IllegalArgumentException("this script requires SHARCPLUS");
		}
		String[] args = getScriptArgs();
		String unit, first, last;
		if (args.length == 0) {
			unit = askChoice("Address units", "Use global byte or normal-word addresses?",
				List.of("byte", "word"), "byte");
			first = askString("Volatile range", "First " + unit + " address");
			last = askString("Volatile range", "Last " + unit + " address (inclusive)");
		}
		else if (args.length == 3) {
			unit = args[0];
			first = args[1];
			last = args[2];
		}
		else {
			throw new IllegalArgumentException("expected: byte|word first last");
		}
		long start = number(first), end = number(last);
		if (end < start) {
			throw new IllegalArgumentException("end must not precede start");
		}
		long startWord, endWord;
		if ("byte".equals(unit)) {
			if ((start & 3) != 0 || (end & 3) != 3) {
				throw new IllegalArgumentException("byte range must be aligned to whole words");
			}
			if (start < SC5_L1_GLOBAL_END && end >= SC5_L1_GLOBAL_START) {
				throw new IllegalArgumentException(
					"byte ranges intersecting the SHARC+ L1 window must use normal-word addresses");
			}
			startWord = start / 4;
			endWord = end / 4;
		}
		else if ("word".equals(unit)) {
			startWord = start;
			endWord = end;
		}
		else {
			throw new IllegalArgumentException("unit must be byte or word");
		}
		if (endWord > 0x3fffffffL) {
			throw new IllegalArgumentException("address exceeds the 32-bit byte address space");
		}
		long bytes = (endWord - startWord + 1) * 4;
		if (bytes > Memory.MAX_BLOCK_SIZE) {
			throw new IllegalArgumentException("range exceeds maximum memory block size");
		}
		AddressSpace dm = currentProgram.getAddressFactory().getAddressSpace("dm");
		Address from = dm.getAddress(startWord, true);
		Address to = dm.getAddress(endWord, true).add(3);
		Memory memory = currentProgram.getMemory();
		if (memory.intersects(from, to)) {
			throw new IllegalArgumentException("range overlaps existing memory");
		}
		MemoryBlock block = memory.createUninitializedBlock(
			String.format("volatile_%x", startWord), from, bytes, false);
		block.setRead(true);
		block.setWrite(true);
		block.setVolatile(true);
		println("Created volatile data block " + block.getStart() + "-" + block.getEnd());
	}
}
