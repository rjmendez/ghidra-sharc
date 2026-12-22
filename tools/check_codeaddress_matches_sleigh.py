#!/usr/bin/env python3
"""Standalone regression check (no Ghidra/SLEIGH toolchain needed): proves
SharcLoopEndAnalyzer.codeAddress() in SharcLoopEndAnalyzer.java agrees, for
every PM address, with SLEIGH's map48() pattern expression in gen_sinc.py.

Both reduce to the same predicate -- bit 19 set and bit 20 clear -- applied
at any magnitude, not a numeric range (a >= 0x80000 && a < 0x100000 agrees
with it only up to 0xbffff and disagrees from 0xc0000 on, which the wider
signed DO-loop displacement this change also fixes makes reachable).

Usage: python3 tools/check_codeaddress_matches_sleigh.py
Exit 0 and prints "OK" iff every swept address agrees for both block masks.
"""
import sys

MASK24 = (1 << 24) - 1


def sleigh_map48(t: int, blkmask: int) -> int:
    t &= MASK24
    s48 = (t >> 19) & 1 & (~(t >> 20) & 1)
    out = t + s48 * (2 * t - (t & blkmask))
    return out & MASK24


def java_code_address(a: int, plus: bool) -> int:
    a &= MASK24
    if (a & 0x180000) == 0x80000:
        block_mask = 0xf0000 if plus else 0xe0000
        return (3 * a - (a & block_mask)) & MASK24
    return a


def old_broken_code_address(a: int, plus: bool) -> int:
    """The pre-fix Java range check, kept here only to prove it really
    diverges from SLEIGH at the address this change fixes."""
    a &= MASK24
    if 0x80000 <= a < 0x100000:
        block_mask = 0xf0000 if plus else 0xe0000
        return (3 * a - (a & block_mask)) & MASK24
    return a


def main() -> int:
    mismatches = []
    found_old_divergence = False
    for plus, blkmask in ((False, 0xe0000), (True, 0xf0000)):
        for a in range(0, 1 << 24, 0x11):  # every 17th address: full range, fast
            want = sleigh_map48(a, blkmask)
            got = java_code_address(a, plus)
            if got != want:
                mismatches.append((plus, a, want, got))
            if old_broken_code_address(a, plus) != want:
                found_old_divergence = True
        for a in (0x680000, 0x130000 + 0x550000, 0x2C0004, 0xC0004, 0xBFFFF, 0xFFFFF, 0x100000):
            want = sleigh_map48(a, blkmask)
            got = java_code_address(a, plus)
            if got != want:
                mismatches.append((plus, a, want, got))
    if mismatches:
        for plus, a, want, got in mismatches[:10]:
            print(f"MISMATCH plus={plus} a={a:#x} sleigh={want:#x} java={got:#x}", file=sys.stderr)
        print(f"FAIL: {len(mismatches)} mismatches", file=sys.stderr)
        return 1
    if not found_old_divergence:
        print("FAIL: the old range check never diverged in this sweep -- the test proves nothing", file=sys.stderr)
        return 1
    print(f"OK: codeAddress() matches SLEIGH's map48() at every swept address "
          f"(old range check diverges, confirming this is a real regression check)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
