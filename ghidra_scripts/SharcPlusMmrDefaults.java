//@category SHARC
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class SharcPlusMmrDefaults extends GhidraScript {
	private static final String SOURCE =
		"ADI ADSP-21562/3/5/6/7/9 SHARC+ Processor Hardware Reference, " +
		"Rev. 1.1 (Oct. 2022), ";

	private static class MmrRange {
		private final String name;
		private final long firstByte;
		private final long lastByte;
		private final String citation;

		MmrRange(String name, long firstByte, long lastByte, String citation) {
			this.name = name;
			this.firstByte = firstByte;
			this.lastByte = lastByte;
			this.citation = citation;
		}
	}

	private static class PlannedRange {
		private final MmrRange source;
		private final Address start;
		private final Address end;
		private final long size;

		PlannedRange(MmrRange source, Address start, Address end, long size) {
			this.source = source;
			this.start = start;
			this.end = end;
			this.size = size;
		}
	}

	private static final MmrRange[] DEFAULT_RANGES = {
		new MmrRange("MMR_SCB0", 0x30042100L, 0x30042107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30043100L, 0x30043107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30044100L, 0x30044107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30045100L, 0x30045107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30046100L, 0x30046107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30047100L, 0x30047107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30048100L, 0x30048107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30049100L, 0x30049107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3004a100L, 0x3004a107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3004b100L, 0x3004b107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3004c100L, 0x3004c107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3004d100L, 0x3004d107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3004e100L, 0x3004e107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3004f100L, 0x3004f107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30050100L, 0x30050107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30051100L, 0x30051107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30052100L, 0x30052107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30055100L, 0x30055107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30056100L, 0x30056107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30057100L, 0x30057107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30058100L, 0x30058107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30059100L, 0x30059107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3005a100L, 0x3005a107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3005b100L, 0x3005b107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3005c100L, 0x3005c107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3005d100L, 0x3005d107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3005e100L, 0x3005e107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3005f100L, 0x3005f107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30060100L, 0x30060107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30061100L, 0x30061107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30062100L, 0x30062107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30063100L, 0x30063107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30064100L, 0x30064107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30065100L, 0x30065107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30066100L, 0x30066107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30067100L, 0x30067107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30068100L, 0x30068107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3006a100L, 0x3006a107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3006b100L, 0x3006b107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3006d100L, 0x3006d107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30071100L, 0x30071107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30074100L, 0x30074107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30075100L, 0x30075107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30078100L, 0x30078107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30079100L, 0x30079107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3007a100L, 0x3007a107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3007b100L, 0x3007b107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3007c100L, 0x3007c107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x3007d100L, 0x3007d107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30088100L, 0x30088107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB0", 0x30089100L, 0x30089107L, "Table A-84, PDF pp. 2376-2380"),
		new MmrRange("MMR_SCB3", 0x30105020L, 0x30105023L, "Table A-69, PDF p. 2364"),
		new MmrRange("MMR_SCB1", 0x30200020L, 0x30200023L, "Table A-4, PDF p. 2312"),
		new MmrRange("MMR_SCB4", 0x30301fd0L, 0x30301fffL, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB4", 0x30343100L, 0x3034310bL, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB4", 0x30344100L, 0x3034410bL, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB4", 0x30345024L, 0x30345027L, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB4", 0x30345100L, 0x3034510bL, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB4", 0x30346024L, 0x30346027L, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB4", 0x30346100L, 0x3034610bL, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB4", 0x30347024L, 0x30347027L, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB4", 0x30347100L, 0x3034710bL, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB4", 0x30348024L, 0x30348027L, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB4", 0x30348100L, 0x3034810bL, "Table A-86, PDF pp. 2394-2395"),
		new MmrRange("MMR_SCB5", 0x30400000L, 0x30400003L, "Table A-97, PDF pp. 2411-2412"),
		new MmrRange("MMR_SCB5", 0x30401fd0L, 0x30401fffL, "Table A-97, PDF pp. 2411-2412"),
		new MmrRange("MMR_SCB5", 0x30403008L, 0x3040300bL, "Table A-97, PDF pp. 2411-2412"),
		new MmrRange("MMR_SCB5", 0x30403108L, 0x3040310bL, "Table A-97, PDF pp. 2411-2412"),
		new MmrRange("MMR_SCB5", 0x30442108L, 0x3044210bL, "Table A-97, PDF pp. 2411-2412"),
		new MmrRange("MMR_LP0", 0x30ffe000L, 0x30ffe00bL, "Table A-64, PDF pp. 2361-2362"),
		new MmrRange("MMR_LP0", 0x30ffe010L, 0x30ffe01fL, "Table A-64, PDF pp. 2361-2362"),
		new MmrRange("MMR_LP1", 0x30ffe100L, 0x30ffe10bL, "Table A-65, PDF p. 2362"),
		new MmrRange("MMR_LP1", 0x30ffe110L, 0x30ffe11fL, "Table A-65, PDF p. 2362"),
		new MmrRange("MMR_DMA30", 0x30fff000L, 0x30fff01bL, "Table A-40, PDF pp. 2344-2345"),
		new MmrRange("MMR_DMA30", 0x30fff024L, 0x30fff03bL, "Table A-40, PDF pp. 2344-2345"),
		new MmrRange("MMR_DMA30", 0x30fff040L, 0x30fff04fL, "Table A-40, PDF pp. 2344-2345"),
		new MmrRange("MMR_DMA36", 0x30fff080L, 0x30fff09bL, "Table A-43, PDF pp. 2346-2347"),
		new MmrRange("MMR_DMA36", 0x30fff0a4L, 0x30fff0bbL, "Table A-43, PDF pp. 2346-2347"),
		new MmrRange("MMR_DMA36", 0x30fff0c0L, 0x30fff0cfL, "Table A-43, PDF pp. 2346-2347"),
		new MmrRange("MMR_TWI3", 0x31001000L, 0x3100108fL, "Table A-122, PDF pp. 2449-2450"),
		new MmrRange("MMR_TWI4", 0x31001100L, 0x3100118fL, "Table A-123, PDF pp. 2450-2451"),
		new MmrRange("MMR_TWI5", 0x31001200L, 0x3100128fL, "Table A-124, PDF p. 2451"),
		new MmrRange("MMR_TWI0", 0x31001400L, 0x3100148fL, "Table A-119, PDF p. 2448"),
		new MmrRange("MMR_TWI1", 0x31001500L, 0x3100158fL, "Table A-120, PDF pp. 2448-2449"),
		new MmrRange("MMR_TWI2", 0x31001600L, 0x3100168fL, "Table A-121, PDF p. 2449"),
		new MmrRange("MMR_SPORT0", 0x31002000L, 0x310020cfL, "Table A-98, PDF pp. 2412-2413"),
		new MmrRange("MMR_SPORT1", 0x31002100L, 0x310021cfL, "Table A-99, PDF pp. 2413-2414"),
		new MmrRange("MMR_SPORT2", 0x31002200L, 0x310022cfL, "Table A-100, PDF pp. 2414-2415"),
		new MmrRange("MMR_SPORT3", 0x31002300L, 0x310023cfL, "Table A-101, PDF pp. 2416-2417"),
		new MmrRange("MMR_SPORT4", 0x31002400L, 0x310024cfL, "Table A-102, PDF pp. 2417-2418"),
		new MmrRange("MMR_SPORT5", 0x31002500L, 0x310025cfL, "Table A-103, PDF pp. 2418-2419"),
		new MmrRange("MMR_SPORT6", 0x31002600L, 0x310026cfL, "Table A-104, PDF pp. 2419-2420"),
		new MmrRange("MMR_SPORT7", 0x31002700L, 0x310027cfL, "Table A-105, PDF pp. 2420-2421"),
		new MmrRange("MMR_UART0", 0x31003004L, 0x3100303bL, "Table A-125, PDF pp. 2451-2452"),
		new MmrRange("MMR_UART1", 0x31003404L, 0x3100343bL, "Table A-126, PDF p. 2452"),
		new MmrRange("MMR_UART2", 0x31003804L, 0x3100383bL, "Table A-127, PDF pp. 2452-2453"),
		new MmrRange("MMR_PORT", 0x31004000L, 0x3100404bL, "Table A-80, PDF pp. 2373-2374"),
		new MmrRange("MMR_PORT0", 0x31004080L, 0x310040cbL, "Table A-81, PDF p. 2374"),
		new MmrRange("MMR_PORT0", 0x31004100L, 0x3100414bL, "Table A-82, PDF p. 2375"),
		new MmrRange("MMR_PADS0", 0x31004404L, 0x310044dfL, "Table A-72, PDF p. 2366"),
		new MmrRange("MMR_PINT0", 0x31005000L, 0x31005027L, "Table A-74, PDF p. 2367"),
		new MmrRange("MMR_PINT1", 0x31005100L, 0x31005127L, "Table A-75, PDF pp. 2367-2368"),
		new MmrRange("MMR_PINT2", 0x31005200L, 0x31005227L, "Table A-76, PDF p. 2368"),
		new MmrRange("MMR_WDOG0", 0x31008000L, 0x3100800fL, "Table A-128, PDF p. 2453"),
		new MmrRange("MMR_WDOG1", 0x31008800L, 0x3100880fL, "Table A-129, PDF p. 2453"),
		new MmrRange("MMR_CNT0", 0x3100b000L, 0x3100b01fL, "Table A-8, PDF p. 2314"),
		new MmrRange("MMR_OTPC0", 0x31011004L, 0x3101102fL, "Table A-71, PDF pp. 2365-2366"),
		new MmrRange("MMR_HADC0", 0x31016000L, 0x3101601fL, "Table A-61, PDF pp. 2359-2360"),
		new MmrRange("MMR_TMU0", 0x31016800L, 0x3101683bL, "Table A-116, PDF p. 2442"),
		new MmrRange("MMR_TIMER0", 0x31018004L, 0x31018193L, "Table A-115, PDF pp. 2439-2441"),
		new MmrRange("MMR_DDE_DMA_CHANNELS", 0x31022000L, 0x3102614fL,
			"Tables A-18-A-27, A-30-A-32, A-39, A-42, A-47, A-51-A-53, PDF pp. 2328-2354"),
		new MmrRange("MMR_DMA34", 0x31026180L, 0x310261cfL, "Table A-41, PDF p. 2345"),
		new MmrRange("MMR_DMA38", 0x31026200L, 0x3102624fL, "Table A-45, PDF p. 2348"),
		new MmrRange("MMR_DMA37", 0x31026280L, 0x310262cfL, "Table A-44, PDF p. 2347"),
		new MmrRange("MMR_OSPI0", 0x31027000L, 0x310270ffL, "Table A-70, PDF p. 2365"),
		new MmrRange("MMR_DMA22", 0x3102d000L, 0x3102d04fL, "Table A-33, PDF pp. 2339-2340"),
		new MmrRange("MMR_DMA23", 0x3102d080L, 0x3102d0cfL, "Table A-34, PDF p. 2340"),
		new MmrRange("MMR_DMA24", 0x3102d100L, 0x3102d14fL, "Table A-35, PDF pp. 2340-2341"),
		new MmrRange("MMR_DMA25", 0x3102d180L, 0x3102d1cfL, "Table A-36, PDF pp. 2341-2342"),
		new MmrRange("MMR_DMA26", 0x3102d200L, 0x3102d24fL, "Table A-37, PDF p. 2342"),
		new MmrRange("MMR_DMA27", 0x3102d280L, 0x3102d2cfL, "Table A-38, PDF p. 2343"),
		new MmrRange("MMR_SPI0", 0x3102e004L, 0x3102e067L, "Table A-94, PDF pp. 2409-2410"),
		new MmrRange("MMR_SPI1", 0x3102f004L, 0x3102f05bL, "Table A-95, PDF p. 2410"),
		new MmrRange("MMR_SPI2", 0x31030004L, 0x31030067L, "Table A-96, PDF p. 2411"),
		new MmrRange("MMR_DMC0", 0x31070004L, 0x3107017fL, "Table A-56, PDF pp. 2355-2357"),
		new MmrRange("MMR_DMC0", 0x31071000L, 0x31071083L, "Table A-1, PDF p. 2311"),
		new MmrRange("MMR_L2CTL0", 0x31080000L, 0x310800ffL, "Table A-63, PDF p. 2361"),
		new MmrRange("MMR_SMPU2", 0x31083000L, 0x3108383fL, "Table A-89, PDF pp. 2400-2402"),
		new MmrRange("MMR_SMPU_SMPU3", 0x31084000L, 0x3108483fL,
			"Tables A-87 (PDF pp. 2395-2397) and A-90 (PDF pp. 2402-2404)"),
		new MmrRange("MMR_SEC0", 0x31089000L, 0x31089e07L, "Table A-85, PDF pp. 2380-2394"),
		new MmrRange("MMR_TRU0", 0x3108a000L, 0x3108a7f7L, "Table A-118, PDF pp. 2444-2447"),
		new MmrRange("MMR_SPU0", 0x3108b000L, 0x3108bc23L, "Table A-106, PDF pp. 2422-2430"),
		new MmrRange("MMR_RCU0", 0x3108c000L, 0x3108c077L, "Table A-83, PDF pp. 2375-2376"),
		new MmrRange("MMR_CGU", 0x3108d000L, 0x3108d04bL, "Table A-6, PDF pp. 2312-2313"),
		new MmrRange("MMR_CGU1", 0x3108e000L, 0x3108e04bL, "Table A-7, PDF pp. 2313-2314"),
		new MmrRange("MMR_CDU0", 0x3108f000L, 0x3108f04bL, "Table A-5, PDF p. 2312"),
		new MmrRange("MMR_DPM0", 0x31090000L, 0x31090087L, "Table A-57, PDF p. 2357"),
		new MmrRange("MMR_SWU1", 0x31093000L, 0x3109308fL, "Table A-107, PDF pp. 2431-2432"),
		new MmrRange("MMR_SWU2", 0x31094000L, 0x3109408fL, "Table A-111, PDF pp. 2435-2436"),
		new MmrRange("MMR_SWU11", 0x31097000L, 0x3109708fL, "Table A-108, PDF pp. 2432-2433"),
		new MmrRange("MMR_DMA39", 0x3109a000L, 0x3109a04fL, "Table A-46, PDF pp. 2348-2349"),
		new MmrRange("MMR_DMA40", 0x3109a080L, 0x3109a0cfL, "Table A-48, PDF p. 2350"),
		new MmrRange("MMR_DMA43", 0x3109b000L, 0x3109b04fL, "Table A-49, PDF pp. 2350-2351"),
		new MmrRange("MMR_DMA44", 0x3109b080L, 0x3109b0cfL, "Table A-50, PDF pp. 2351-2352"),
		new MmrRange("MMR_MLB0", 0x3109d000L, 0x3109d3dfL, "Table A-68, PDF pp. 2363-2364"),
		new MmrRange("MMR_SWU13", 0x3109e000L, 0x3109e08fL, "Table A-110, PDF pp. 2434-2435"),
		new MmrRange("MMR_SMPU9", 0x310a0000L, 0x310a083fL, "Table A-91, PDF pp. 2404-2406"),
		new MmrRange("MMR_SMPU11", 0x310a1000L, 0x310a183fL, "Table A-88, PDF pp. 2398-2400"),
		new MmrRange("MMR_MEC0", 0x310a3000L, 0x310a3fffL, "Table A-66, PDF pp. 2362-2363"),
		new MmrRange("MMR_CRC0", 0x310a5000L, 0x310a5053L, "Table A-9, PDF pp. 2314-2315"),
		new MmrRange("MMR_CRC1", 0x310a6000L, 0x310a6053L, "Table A-10, PDF p. 2315"),
		new MmrRange("MMR_DMA8", 0x310a7000L, 0x310a704fL, "Table A-54, PDF p. 2354"),
		new MmrRange("MMR_DMA9", 0x310a7080L, 0x310a70cfL, "Table A-55, PDF p. 2355"),
		new MmrRange("MMR_DMA18", 0x310a7100L, 0x310a714fL, "Table A-28, PDF pp. 2335-2336"),
		new MmrRange("MMR_DMA19", 0x310a7180L, 0x310a71cfL, "Table A-29, PDF pp. 2336-2337"),
		new MmrRange("MMR_SWU12", 0x310a8000L, 0x310a808fL, "Table A-109, PDF pp. 2433-2434"),
		new MmrRange("MMR_MISCREG", 0x310a9000L, 0x310a902bL, "Table A-67, PDF p. 2363"),
		new MmrRange("MMR_FIR0", 0x310c3000L, 0x310c307fL, "Table A-60, PDF pp. 2358-2359"),
		new MmrRange("MMR_IIR0", 0x310c4000L, 0x310c407fL, "Table A-62, PDF p. 2360"),
		new MmrRange("MMR_ASRC_DAI_PCG_SPDIF", 0x310c90c0L, 0x310ca3bfL,
			"Tables A-2 (p. 2311), A-3 (pp. 2311-2312), A-15 (pp. 2325-2326), " +
			"A-16 (pp. 2326-2327), A-73 (p. 2367), A-92 (pp. 2406-2407), " +
			"and A-93 (pp. 2407-2408)"),
		new MmrRange("MMR_PKTE0", 0x310cd000L, 0x310cd803L, "Table A-79, PDF pp. 2369-2372"),
		new MmrRange("MMR_TRNG0", 0x310d0000L, 0x310d0077L, "Table A-117, PDF pp. 2442-2443"),
		new MmrRange("MMR_PKA0", 0x310d4000L, 0x310d6003L, "Table A-77, PDF pp. 2368-2369"),
		new MmrRange("MMR_PKIC0", 0x310d8000L, 0x310d8017L, "Table A-78, PDF p. 2369"),
		new MmrRange("MMR_EMDMA0_EMDMA1", 0x310e002cL, 0x310e00efL,
			"Tables A-58 and A-59, PDF pp. 2357-2358"),
		new MmrRange("MMR_DAPROM0", 0x31100000L, 0x31100037L, "Table A-17, PDF pp. 2327-2328"),
		new MmrRange("MMR_CSPFT0_CTI0", 0x31102000L, 0x31103fffL,
			"Tables A-11 (PDF pp. 2315-2319) and A-14 (PDF pp. 2323-2324)"),
		new MmrRange("MMR_CTI1_CTI2", 0x3110c000L, 0x3110dfffL,
			"Tables A-12 (PDF pp. 2319-2321) and A-13 (PDF pp. 2321-2323)"),
		new MmrRange("MMR_TAPC", 0x31130000L, 0x31131003L, "Table A-114, PDF p. 2439"),
		new MmrRange("MMR_SWU7", 0x31140000L, 0x3114008fL, "Table A-112, PDF pp. 2437-2438"),
		new MmrRange("MMR_SWU8", 0x31141000L, 0x3114108fL, "Table A-113, PDF pp. 2438-2439")
	};

	@Override
	protected void run() throws Exception {
		if (!"SHARC:BE:32:SHARCPLUS".equals(currentProgram.getLanguageID().toString())) {
			throw new IllegalArgumentException("this script requires SHARCPLUS");
		}
		String[] args = getScriptArgs();
		if (args.length == 0) {
			if (!askYesNo("Install ADSP-2156x MMR map?",
					"This installs the ADSP-2156x HRM Rev. 1.1 map. Continue only for a " +
					"matching device; existing mapped memory is never overwritten.")) {
				return;
			}
		}
		else if (args.length != 1 || !"ADSP-2156x".equals(args[0])) {
			throw new IllegalArgumentException("expected no arguments or the profile name ADSP-2156x");
		}

		AddressSpace dm = currentProgram.getAddressFactory().getAddressSpace("dm");
		Memory memory = currentProgram.getMemory();
		List<PlannedRange> planned = new ArrayList<>();
		long previousEnd = -1;
		for (MmrRange range : DEFAULT_RANGES) {
			if ((range.firstByte & 3) != 0 || (range.lastByte & 3) != 3 ||
					range.lastByte < range.firstByte || range.firstByte <= previousEnd) {
				throw new IllegalStateException("invalid or overlapping documented MMR defaults");
			}
			long size = range.lastByte - range.firstByte + 1;
			if (size > Memory.MAX_BLOCK_SIZE) {
				throw new IllegalStateException("documented MMR range exceeds maximum block size");
			}
			Address start = dm.getAddress(range.firstByte / 4, true);
			Address end = dm.getAddress(range.lastByte / 4, true).add(3);
			planned.add(new PlannedRange(range, start, end, size));
			previousEnd = range.lastByte;
		}

		int transaction = currentProgram.startTransaction("Install ADSP-2156x MMR defaults");
		boolean committed = false;
		try {
			for (PlannedRange range : planned) {
				if (memory.intersects(range.start, range.end)) {
					throw new IllegalArgumentException("MMR default " + range.source.name +
						" intersects existing memory; no defaults were installed. Source: " +
						SOURCE + range.source.citation);
				}
			}
			for (PlannedRange range : planned) {
				MemoryBlock block = memory.createUninitializedBlock(
					range.source.name + "_" + Long.toHexString(range.source.firstByte / 4),
					range.start, range.size, false);
				block.setRead(true);
				block.setWrite(true);
				block.setVolatile(true);
				block.setComment(SOURCE + range.source.citation);
			}
			committed = true;
		}
		finally {
			currentProgram.endTransaction(transaction, committed);
		}
		println("Installed " + DEFAULT_RANGES.length +
			" ADSP-2156x volatile MMR ranges; each block comment contains its HRM citation.");
	}
}
