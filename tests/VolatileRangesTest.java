//@category Test
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.MemoryBlock;

public class VolatileRangesTest extends GhidraScript {
	private void check(boolean condition, String message) {
		if (!condition) {
			throw new AssertionError(message);
		}
	}

	private void mark(String unit, String start, String end) throws Exception {
		runScript("SharcVolatileRange.java", new String[] { unit, start, end });
	}

	private void expectRejected(String unit, String start, String end, String message)
			throws Exception {
		try {
			mark(unit, start, end);
		}
		catch (IllegalArgumentException ex) {
			check(ex.getMessage().contains(message), "unexpected error: " + ex);
			return;
		}
		throw new AssertionError("range should have been rejected: " + message);
	}

	@Override
	protected void run() throws Exception {
		AddressSpace dm = currentProgram.getAddressFactory().getAddressSpace("dm");
		Address byteStart = dm.getAddress(0x100000, true);
		check(currentProgram.getMemory().getBlock(byteStart) == null, "fixture is not unmapped");
		mark("byte", "0x400000", "0x40000f");
		MemoryBlock b = currentProgram.getMemory().getBlock(byteStart);
		check(b != null && b.isVolatile() && b.isRead() && b.isWrite(), "byte range attributes");
		check(b.getStart().equals(byteStart), "byte start must be divided by four");
		check(b.getEnd().equals(byteStart.add(15)), "byte range inclusive end");
		check(currentProgram.getMemory().getBlock(byteStart.subtract(1)) == null, "before byte range");
		check(currentProgram.getMemory().getBlock(byteStart.add(16)) == null, "after byte range");

		Address wordStart = dm.getAddress(0x200000, true);
		mark("word", "0x200000", "0x200002");
		MemoryBlock w = currentProgram.getMemory().getBlock(wordStart);
		check(w != null && w.isVolatile(), "word range volatile");
		check(w.getStart().equals(wordStart) && w.getEnd().equals(wordStart.add(11)), "word endpoints");
		check(currentProgram.getMemory().getBlock(wordStart.add(12)) == null, "after word range");

		expectRejected("byte", "0x400001", "0x40000f", "aligned");
		expectRejected("byte", "0x500000", "0x50000e", "aligned");
		expectRejected("word", "0x200001", "0x200003", "overlap");
		expectRejected("word", "0x300002", "0x300001", "end");
		check(currentProgram.getMemory().getBlock(wordStart.add(12)) == null, "rejection changed memory");
		check(currentProgram.getMemory().getBlock(dm.getAddress(0x300001, true)) == null,
			"reversed range changed memory");
		println("VOLATILE_TEST: PASS");
	}
}
