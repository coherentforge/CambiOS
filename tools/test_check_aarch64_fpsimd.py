# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""Host tests for tools/check-aarch64-fpsimd.py: which disassembly lines
the gate flags (ADR-041 § 1).

The gate is a pattern match on llvm-objdump text, not a decoder, so the
classes it claims to cover (every FP/SIMD register view, FPCR/FPSR, SVE
and SME names, undecodable words) are asserted here, and so is what it
must leave alone (general-purpose code whose immediates and symbol names
happen to contain letters followed by digits). Run with `make test-tools`.
Stdlib only.
"""
import importlib.util
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_aarch64_fpsimd", _HERE / "check-aarch64-fpsimd.py")
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

HEADER = [
    "",
    "target/aarch64-unknown-none-softfloat/release/cambios_microkernel:\tfile format elf64-littleaarch64",
    "",
    "Disassembly of section .text:",
    "",
]


def listing(*symbols):
    """A listing from (name, [instruction text, ...]) pairs, addresses made up."""
    lines = list(HEADER)
    addr = 0xFFFFFFFF80000000
    for name, insns in symbols:
        lines.append(f"{addr:016x} <{name}>:")
        for text in insns:
            lines.append(f"{addr:016x}:      \t{text}")
            addr += 4
        lines.append("")
    return lines


def kinds(result):
    return [(v.symbol, v.kind) for v in result.violations]


class FpSimdRegisters(unittest.TestCase):
    """Every view of the FP/SIMD register file is flagged."""

    CASES = {
        "v with arrangement": "movi\tv0.2d, #0000000000000000",
        "v lane": "mov\tx0, v1.d[1]",
        "v31": "ld1\t{ v31.16b }, [x0]",
        "q pair": "stp\tq0, q1, [sp, #0x10]",
        "d": "fmov\td0, x1",
        "s": "scvtf\ts0, w1",
        "h": "fcvt\th0, s1",
        "b": "mov\tb0, v1.b[0]",
        "q31": "ldr\tq31, [x8]",
        "d30": "str\td30, [sp, #0x8]",
    }

    def test_each_register_view_is_fp(self):
        for name, text in self.CASES.items():
            with self.subTest(name):
                r = gate.scan(listing(("memcpy", [text])))
                self.assertEqual(kinds(r), [("memcpy", gate.KIND_FP)])

    def test_control_registers(self):
        for text in ("mrs\tx0, fpcr", "msr\tfpsr, x0", "mrs\tx1, FPSR"):
            with self.subTest(text):
                r = gate.scan(listing(("f", [text])))
                self.assertEqual(kinds(r), [("f", gate.KIND_FP)])

    def test_sve_and_sme_names(self):
        for text in ("ptrue\tp0.b", "ld1b\t{ z0.b }, p0/z, [x0]", "zero\t{ za }",
                     "smstart", "smstop\tsm", "rdffr\tp1.b", "movt\tzt0, z0",
                     "ld1w\t{ z31.s }, p7/z, [x1]"):
            with self.subTest(text):
                r = gate.scan(listing(("f", [text])))
                self.assertEqual(kinds(r), [("f", gate.KIND_FP)])


class GeneralPurposeCode(unittest.TestCase):
    """What the gate must leave alone: GPR code whose text contains letters
    followed by digits that are not FP registers."""

    CLEAN = [
        "stp\tx30, x19, [sp, #-0x10]!",
        "add\tx0, x1, #0x5b",
        "ldr\tx0, [x1, #0x1d0]",
        "movk\tx0, #0xb5, lsl #16",
        "ldrb\tw0, [x1]",
        "strh\tw2, [x3, #0x2]",
        "ldrsb\tx4, [x5]",
        "b\t0xffffffff8000009c <core::ptr::drop_in_place::<core::option::Option<alloc::boxed::Box<s1::d1>>>+0x9c>",
        "bl\t0xffffffff80001000 <fpsimd_helpers::b0::v1>",
        "tbz\tw0, #5, 0xffffffff80000010 <f+0x10>",
        "b.vs\t0xffffffff80000020 <f+0x20>",
        "ccmp\tx0, #1, #0, vs",
        "csel\tx0, x1, x2, hs",
        "mrs\tx0, s3_0_c4_c0_1",
        "msr\tdaifset, #2",
        "tlbi\tvmalle1is",
        "at\ts1e1r, x0",
        "dc\tcivac, x0",
        "ic\tiallu",
        "dsb\tsy",
        "prfm\tpldl1keep, [x0]",
        "stlxr\tw1, x2, [x0]",
        "svc\t#0",
        "udf\t#0",
        "brk\t#0x1",
        "hint\t#0x1d",
        "ret",
        "eret",
        "nop",
        "adrp\tx8, 0xffffffff80020000 <USER_FP_STATE+0x3b>",
        "ubfx\tx0, x1, #4, #8",
        "sbfiz\tw0, w1, #3, #5",
    ]

    def test_clean_lines(self):
        r = gate.scan(listing(("f", self.CLEAN)))
        self.assertEqual(r.violations, [], [v.line for v in r.violations])
        self.assertEqual(r.instructions, len(self.CLEAN))
        self.assertEqual(r.symbols, {"f"})

    def test_zero_run_and_furniture_are_not_instructions(self):
        lines = listing(("f", ["ret"])) + ["\t\t...", ""]
        r = gate.scan(lines)
        self.assertEqual(r.violations, [])
        self.assertEqual(r.instructions, 1)


class FailClosed(unittest.TestCase):
    def test_undecodable_words(self):
        for text in ("<unknown>", ".inst\t0x12345678", ".word\t0x00000000", ".long\t0x0", ".short\t0x1", ".byte\t0x0"):
            with self.subTest(text):
                r = gate.scan(listing(("f", [text])))
                self.assertEqual(kinds(r), [("f", gate.KIND_UNDECODABLE)])

    def test_unrecognised_line_is_undecodable(self):
        lines = listing(("f", ["ret"])) + ["warning: something the parser has never seen"]
        r = gate.scan(lines)
        self.assertEqual(kinds(r), [("f", gate.KIND_UNDECODABLE)])

    def test_empty_listing_has_no_instructions(self):
        r = gate.scan(HEADER)
        self.assertEqual(r.instructions, 0)
        self.assertEqual(r.violations, [])


class AllowList(unittest.TestCase):
    def test_allowed_symbol_may_hold_fp(self):
        r = gate.scan(listing(("fpsimd_save", ["stp\tq0, q1, [x0]", "mrs\tx1, fpcr", "ret"]),
                              ("other", ["ret"])),
                      allowed=("fpsimd_save",))
        self.assertEqual(r.violations, [])
        self.assertEqual(r.allowed_seen, {"fpsimd_save"})

    def test_allowed_symbol_may_not_hold_undecodable(self):
        r = gate.scan(listing(("fpsimd_save", ["stp\tq0, q1, [x0]", "<unknown>"])), allowed=("fpsimd_save",))
        self.assertEqual(kinds(r), [("fpsimd_save", gate.KIND_UNDECODABLE)])

    def test_fp_outside_allowed_symbol_is_flagged(self):
        r = gate.scan(listing(("fpsimd_save", ["ret"]), ("memcpy", ["ldp\tq0, q1, [x1]"])), allowed=("fpsimd_save",))
        self.assertEqual(kinds(r), [("memcpy", gate.KIND_FP)])

    def test_missing_allowed_symbol_is_reported(self):
        r = gate.scan(listing(("other", ["ret"])), allowed=("fpsimd_save",))
        self.assertEqual(r.allowed_seen, set())
        import io
        import contextlib
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            missing = gate.report(r, ("fpsimd_save",))
        self.assertEqual(missing, ["fpsimd_save"])

    def test_default_allow_list_is_a_tuple(self):
        self.assertIsInstance(gate.ALLOWED_SYMBOLS, tuple)


class ObjdumpInvocation(unittest.TestCase):
    def test_arguments(self):
        args = gate.objdump_args("/x/llvm-objdump", Path("/k"))
        self.assertEqual(args[0], "/x/llvm-objdump")
        for flag in ("-d", "--demangle", "--no-show-raw-insn"):
            self.assertIn(flag, args)
        self.assertEqual(args[-1], "/k")


if __name__ == "__main__":
    sys.exit(unittest.main())
