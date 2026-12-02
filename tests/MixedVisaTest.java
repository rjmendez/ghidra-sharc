//@category Test
import java.math.BigInteger;

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;

public class MixedVisaTest extends GhidraScript {
	private void check(boolean ok, String message) {
		if (!ok) {
			throw new AssertionError(message);
		}
	}

	private void register(EmulatorHelper emu, String name, long expected) {
		BigInteger actual = emu.readRegister(name);
		check(actual.equals(BigInteger.valueOf(expected)),
			name + ": expected " + expected + ", got " + actual);
	}

	private void step(EmulatorHelper emu, Address next) throws Exception {
		check(emu.step(monitor), "emulation failed: " + emu.getLastError());
		check(next.equals(emu.getExecutionAddress()),
			"expected next address " + next + ", got " + emu.getExecutionAddress());
	}

	@Override
	protected void run() throws Exception {
		AddressSpace sw = currentProgram.getAddressFactory().getAddressSpace("sw");
		AddressSpace dm = currentProgram.getAddressFactory().getAddressSpace("dm");
		Address start = sw.getAddress("1d0000");
		Instruction first = getInstructionAt(start);
		check(first != null && first.getLength() == 4, "expected 32-bit instruction");
		check(getInstructionAt(sw.getAddress("1d0002")).getLength() == 6, "expected 48-bit instruction");
		check(getInstructionAt(sw.getAddress("1d0005")).getLength() == 2, "expected 16-bit instruction");

		EmulatorHelper emu = new EmulatorHelper(currentProgram);
		try {
			emu.writeRegister("PC", 0x1d0000);
			emu.writeRegister("I0", 0x200);
			emu.writeRegister("M0", 1);
			emu.writeRegister("I8", 0x300);
			emu.writeRegister("M8", 2);
			emu.writeRegister("R2", 0x12345678);
			emu.writeRegister("R3", 3);
			emu.writeMemoryValue(dm.getAddress("200"), 4, 0x11223344);
			emu.writeMemoryValue(dm.getAddress("300"), 4, 0xaabbccddL);
			step(emu, sw.getAddress("1d0002"));
			register(emu, "R0", 0x11223344);
			register(emu, "I0", 0x201);
			register(emu, "I8", 0x302);
			check(new BigInteger(1, emu.readMemory(dm.getAddress("300"), 4))
				.equals(BigInteger.valueOf(0x12345678)), "PM store value");
			step(emu, sw.getAddress("1d0005"));
			register(emu, "R4", 0x10203040);
			step(emu, sw.getAddress("1d0006"));
			register(emu, "R2", 0x12345675);
			println("MixedVisaTest.java: PASS");
		}
		finally {
			emu.dispose();
		}
	}
}
