//@category Test
import java.util.Arrays;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.opinion.SharcPlusMmrDefaultsInstaller;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.Memory;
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
		check(b.getEnd().equals(dm.getAddress(0x100003, true).add(3)),
			"byte range ends at the last byte of the fourth word");
		check(currentProgram.getMemory().getBlock(byteStart.subtract(1)) == null, "before byte range");
		check(currentProgram.getMemory().getBlock(byteStart.add(16)) == null, "after byte range");
		mark("byte", "0x400010", "0x400013");
		MemoryBlock adjacent = currentProgram.getMemory().getBlock(dm.getAddress(0x100004, true));
		check(adjacent != null && adjacent.isVolatile(), "adjacent word must be accepted");
		check(adjacent.getEnd().equals(dm.getAddress(0x100004, true).add(3)),
			"adjacent range contains exactly one word");

		Address wordStart = dm.getAddress(0x200000, true);
		mark("word", "0x200000", "0x200002");
		MemoryBlock w = currentProgram.getMemory().getBlock(wordStart);
		check(w != null && w.isVolatile(), "word range volatile");
		check(w.getStart().equals(wordStart) && w.getEnd().equals(wordStart.add(11)), "word endpoints");
		check(currentProgram.getMemory().getBlock(wordStart.add(12)) == null, "after word range");

		mark("word", "0x210001", "0x210001");
		mark("word", "0x210000", "0x210000");
		MemoryBlock before = currentProgram.getMemory().getBlock(dm.getAddress(0x210000, true));
		check(before != null && before.isVolatile(), "word before existing block must be accepted");
		check(before.getEnd().equals(dm.getAddress(0x210000, true).add(3)), "preceding word end");

		expectRejected("byte", "0x400001", "0x40000f", "aligned");
		expectRejected("byte", "0x500000", "0x50000e", "aligned");
		expectRejected("byte", "0x28280000", "0x28280003", "L1 window");
		expectRejected("byte", "0x27fffffc", "0x28000003", "L1 window");
		expectRejected("byte", "0x2ffffffc", "0x30000003", "L1 window");
		expectRejected("word", "0x200001", "0x200003", "overlap");
		expectRejected("word", "0x300002", "0x300001", "end");
		check(currentProgram.getMemory().getBlock(wordStart.add(12)) == null, "rejection changed memory");
		check(currentProgram.getMemory().getBlock(dm.getAddress(0x300001, true)) == null,
			"reversed range changed memory");

		Address l1WordStart = dm.getAddress(0xa0000, true);
		check(currentProgram.getMemory().getBlock(l1WordStart) == null,
			"normal-word L1 fixture is already mapped");
		mark("word", "0xa0000", "0xa0000");
		MemoryBlock l1Word = currentProgram.getMemory().getBlock(l1WordStart);
		check(l1Word != null && l1Word.isVolatile() &&
			l1Word.getEnd().equals(l1WordStart.add(3)),
			"normal-word L1 range remains available");

		Memory memory = currentProgram.getMemory();
		Address firstMmr = dm.getAddress(0x30042100L / 4, true);
		Address scb1 = dm.getAddress(0x30200020L / 4, true);
		Address lastMmr = dm.getAddress(0x31141000L / 4, true);
		Address unrelatedEditAddress = dm.getAddress(0x220000, true);
		check(memory.getBlock(firstMmr) == null, "ADSP-2156x defaults must be opt-in");
		check(memory.getBlock(unrelatedEditAddress) == null, "outer transaction fixture is already mapped");
		MemoryBlock collision = memory.createUninitializedBlock(
			"fixture_mmr_collision", lastMmr, 4, false);
		int outerTransaction = currentProgram.startTransaction("preserve unrelated edit");
		boolean commitOuter = false;
		try {
			memory.createUninitializedBlock("fixture_unrelated_edit", unrelatedEditAddress, 4, false);
			boolean rejected = false;
			try {
				SharcPlusMmrDefaultsInstaller.install(currentProgram, Arrays.asList(
					new SharcPlusMmrDefaultsInstaller.Range("MMR_TEST_FIRST", 0x30042100L,
						firstMmr, firstMmr.add(3), 4, "fixture citation"),
					new SharcPlusMmrDefaultsInstaller.Range("MMR_TEST_LAST", 0x31141000L,
						lastMmr, lastMmr.add(3), 4, "fixture citation")));
			}
			catch (IllegalArgumentException ex) {
				check(ex.getMessage().contains("intersects existing memory"),
					"unexpected MMR collision error: " + ex);
				rejected = true;
			}
			check(rejected, "MMR defaults must reject a pre-existing mapped range");
			commitOuter = true;
		}
		finally {
			currentProgram.endTransaction(outerTransaction, commitOuter);
		}
		MemoryBlock preservedEdit = memory.getBlock(unrelatedEditAddress);
		check(preservedEdit != null && preservedEdit.getName().equals("fixture_unrelated_edit"),
			"collision must preserve unrelated edits in an enclosing transaction");
		check(memory.getBlock(firstMmr) == null, "collision must not partially install defaults");
		memory.removeBlock(collision, monitor);

		runScript("SharcPlusMmrDefaults.java", new String[] { "ADSP-2156x" });
		int mmrBlockCount = 0;
		for (MemoryBlock block : memory.getBlocks()) {
			if (block.getName().startsWith("MMR_")) {
				mmrBlockCount++;
			}
		}
		check(mmrBlockCount == 171, "all and only documented ADSP-2156x MMR ranges installed");
		MemoryBlock first = memory.getBlock(firstMmr);
		check(first != null && first.isVolatile() && first.isRead() && first.isWrite(),
			"first documented MMR block attributes");
		check(first.getEnd().equals(dm.getAddress(0x30042104L / 4, true).add(3)),
			"first documented MMR endpoint");
		check(first.getComment().contains("Table A-84") &&
			first.getComment().contains("PDF pp. 2376-2380"), "first MMR source citation");
		MemoryBlock scb1Block = memory.getBlock(scb1);
		check(scb1Block != null && scb1Block.isVolatile() &&
			scb1Block.getEnd().equals(scb1.add(3)), "documented SCB1 MMR word");
		check(scb1Block.getComment().contains("Table A-4") &&
			scb1Block.getComment().contains("PDF p. 2312"), "SCB1 source citation");
		check(memory.getBlock(dm.getAddress(0x30042108L / 4, true)) == null,
			"sparse SCB0 gap remains unmapped");
		MemoryBlock dma = memory.getBlock(dm.getAddress(0x31022000L / 4, true));
		check(dma != null &&
			dma.getEnd().equals(dm.getAddress(0x3102614cL / 4, true).add(3)),
			"documented DDE/DMA aperture endpoints");
		check(dma.getComment().contains("Tables A-18-A-27, A-30-A-32, A-39, A-42, A-47, A-51-A-53"),
			"DDE/DMA citation lists only contributing tables");
		MemoryBlock last = memory.getBlock(lastMmr);
		check(last != null &&
			last.getEnd().equals(dm.getAddress(0x3114108cL / 4, true).add(3)),
			"last documented MMR endpoint");
		println("VOLATILE_TEST: PASS");
	}
}
