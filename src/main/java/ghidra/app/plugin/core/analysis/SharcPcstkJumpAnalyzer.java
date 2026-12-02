/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.plugin.core.analysis;

import java.util.ArrayList;
import java.util.List;

import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Turns {@code MOVE PCSTK = <x>; RTS} into an indirect jump.
 * <p>
 * RTS returns through the top of the PC stack, so an RTS preceded by an instruction that
 * writes PCSTK does not return: it jumps to the value just written (a computed dispatch).
 * The language models every RTS as a return, which makes the decompiler show a function
 * return and hides the target.  This analyzer finds an RTS whose immediately preceding
 * instruction (the one that falls through into it) writes PCSTK and overrides its flow to a
 * computed jump.  Only that adjacent form is recognised; a write further back, or in a
 * delay slot, is not.
 */
public class SharcPcstkJumpAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "SHARC PCSTK Jump";
	private static final String DESCRIPTION =
		"Marks an RTS right after a write to PCSTK as an indirect jump instead of a return.";

	public SharcPcstkJumpAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after().after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return "SHARC".equals(program.getLanguage().getProcessor().toString()) &&
			program.getLanguage().getRegister("PCSTK") != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
			MessageLog log) throws CancelledException {
		Register pcstk = program.getLanguage().getRegister("PCSTK");
		List<Instruction> jumps = new ArrayList<>();
		for (Instruction ins : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			if (ins.isInDelaySlot() || ins.getFlowOverride() != FlowOverride.NONE ||
				!"RTS".equals(ins.getMnemonicString())) {
				continue;
			}
			Instruction prev = ins.getPrevious();
			if (prev != null && ins.getAddress().equals(prev.getFallThrough()) &&
				writes(prev, pcstk)) {
				jumps.add(ins);
			}
		}
		for (Instruction ins : jumps) {
			ins.setFlowOverride(FlowOverride.BRANCH);
		}
		return true;
	}

	private static boolean writes(Instruction ins, Register reg) {
		for (PcodeOp op : ins.getPcode()) {
			Varnode out = op.getOutput();
			if (out != null && out.isRegister() && out.getAddress().equals(reg.getAddress())) {
				return true;
			}
		}
		return false;
	}
}
