//@category Test
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class VolatileRangesPostTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		AddressSpace dm = currentProgram.getAddressFactory().getAddressSpace("dm");
		Memory memory = currentProgram.getMemory();
		int mmrBlockCount = 0;
		for (MemoryBlock block : memory.getBlocks()) {
			if (block.getName().startsWith("MMR_")) {
				mmrBlockCount++;
			}
		}
		if (mmrBlockCount != 171) {
			throw new AssertionError("committed MMR map must contain exactly 171 ranges");
		}

		Address firstMmr = dm.getAddress(0x30042100L / 4, true);
		MemoryBlock first = memory.getBlock(firstMmr);
		if (first == null || !first.isVolatile()) {
			throw new AssertionError("committed MMR map lost its first range");
		}
		println("VOLATILE_POST_TEST: PASS");
	}
}
