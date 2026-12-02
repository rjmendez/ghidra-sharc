package ghidra.app.util.opinion;

import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public final class SharcPlusMmrDefaultsInstaller {
	public static final class Range {
		private final String name;
		private final long firstByte;
		private final Address start;
		private final Address end;
		private final long size;
		private final String source;

		public Range(String name, long firstByte, Address start, Address end, long size,
				String source) {
			this.name = name;
			this.firstByte = firstByte;
			this.start = start;
			this.end = end;
			this.size = size;
			this.source = source;
		}
	}

	private SharcPlusMmrDefaultsInstaller() {
	}

	public static void install(Program program, List<Range> planned) throws Exception {
		Memory memory = program.getMemory();
		for (Range range : planned) {
			if (memory.intersects(range.start, range.end)) {
				throw new IllegalArgumentException("MMR default " + range.name +
					" intersects existing memory; no defaults were installed. Source: " +
					range.source);
			}
		}

		int transaction = program.startTransaction("Install ADSP-2156x MMR defaults");
		boolean committed = false;
		try {
			for (Range range : planned) {
				MemoryBlock block = memory.createUninitializedBlock(
					range.name + "_" + Long.toHexString(range.firstByte / 4),
					range.start, range.size, false);
				block.setRead(true);
				block.setWrite(true);
				block.setVolatile(true);
				block.setComment(range.source);
			}
			committed = true;
		}
		finally {
			program.endTransaction(transaction, committed);
		}
	}
}
