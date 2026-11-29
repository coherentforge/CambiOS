#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""
check-aarch64-fpsimd: the aarch64 kernel binary holds no FP/SIMD
instruction outside an allow-list (ADR-041 § 1).

Disassembles every executable section of the kernel ELF with the pinned
toolchain's llvm-objdump and flags, per symbol:

  - an instruction whose operands name a V, Q, D, S, H or B register (the
    Advanced SIMD and floating-point register file);
  - an access to FPCR or FPSR (`mrs` / `msr`);
  - an SVE or SME name: Z and P registers, FFR, ZA, ZT0, `smstart` /
    `smstop`;
  - a word the disassembler could not decode (`<unknown>`, `.inst`,
    `.word`, `.long`, `.short`, `.byte`), and any line of the listing this
    script does not recognise. An encoding the patterns above cannot
    classify fails the build instead of passing silently: the check fails
    closed.

ALLOWED_SYMBOLS is the allow-list: the save and restore routines of
ADR-041 § 3, the only FP/SIMD code the kernel may contain. Empty until
they land. An allow-listed symbol may hold FP/SIMD instructions; it may
not hold undecodable words; and an allow-listed name the binary lacks is
a failure (a stale allow-list is not a pass).

This is a pattern match on disassembly text, not a decoder. What it
covers of the classes it names is what tools/test_check_aarch64_fpsimd.py
asserts. The soft-float target (aarch64-unknown-none-softfloat) is the
first line of defence; this is the second, because a dependency's inline
assembly, a prebuilt runtime routine or a toolchain change can carry NEON
past a target flag without a build error.

Usage: check-aarch64-fpsimd.py [KERNEL_ELF]
  KERNEL_ELF defaults to the aarch64 release kernel under target/.
  LLVM_OBJDUMP=<path> overrides the objdump lookup (the pinned
  toolchain's `llvm-tools` component, then PATH).

Exit status:
  0 - no FP/SIMD instruction outside the allow-list, nothing undecodable
  1 - violations
  2 - the kernel ELF or llvm-objdump is missing, objdump failed, or the
      disassembly held no instruction (an empty listing is not a pass)
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_KERNEL = ROOT / "target" / "aarch64-unknown-none-softfloat" / "release" / "cambios_microkernel"

# ADR-041 § 3: the only symbols that may contain FP/SIMD instructions.
# Empty until the save and restore routines land (ADR-041 § Sequencing,
# step 2), when it becomes ("fpsimd_save", "fpsimd_restore").
ALLOWED_SYMBOLS = ()

# One header per symbol: `ffffffff80000000 <name>:`. Names are demangled
# and may themselves contain `<` and `>`.
SYMBOL_RE = re.compile(r"^[0-9a-f]+ <(.+)>:\s*$")
# One instruction per line (`--no-show-raw-insn`): address, mnemonic, operands.
INSN_RE = re.compile(r"^\s*[0-9a-f]+:\s+(\S+)\s*(.*?)\s*$")
# Listing furniture that carries no instruction.
FURNITURE_RE = re.compile(r"^(?:.*:\s+file format \S+|Disassembly of section .*:|\s*\.\.\.)\s*$")

# A register of the FP/SIMD file: v0-v31 (with or without an arrangement
# such as `.16b` or `.d[1]`), and the q/d/s/h/b scalar views. `\b` on both
# sides keeps `0x5b`, `s3_0_c4_c0_1` and `vmalle1is` out; symbol
# annotations are cut off before matching.
_REG = r"(?:[0-9]|[12][0-9]|3[01])"
FP_REG_RE = re.compile(r"\b[vqdshb]" + _REG + r"\b")
FP_SYSREG_RE = re.compile(r"\b(?:fpcr|fpsr)\b", re.IGNORECASE)
SVE_SME_REG_RE = re.compile(r"\b(?:[zp]" + _REG + r"|za|zt0|ffr)\b")
SVE_SME_MNEMONIC_RE = re.compile(r"^(?:smstart|smstop)$")
UNDECODABLE_MNEMONICS = {"<unknown>", ".inst", ".word", ".long", ".short", ".byte"}

KIND_FP = "FP/SIMD"
KIND_UNDECODABLE = "undecodable"


class Violation:
    __slots__ = ("symbol", "kind", "line")

    def __init__(self, symbol, kind, line):
        self.symbol, self.kind, self.line = symbol, kind, line

    def __repr__(self):
        return f"Violation({self.symbol!r}, {self.kind!r}, {self.line!r})"


class Scan:
    """What one disassembly listing contained."""

    def __init__(self):
        self.instructions = 0
        self.symbols = set()
        self.violations = []
        self.allowed_seen = set()


def classify(mnemonic, operands):
    """KIND_FP, KIND_UNDECODABLE or None for one instruction line."""
    if mnemonic in UNDECODABLE_MNEMONICS:
        return KIND_UNDECODABLE
    # `0xffffffff8000009c <core::ptr::drop_in_place::<...>+0x9c>`: the
    # annotation is a symbol name, which may contain anything.
    operands = operands.split(" <", 1)[0]
    operands = operands.split("//", 1)[0]
    if SVE_SME_MNEMONIC_RE.match(mnemonic):
        return KIND_FP
    if FP_REG_RE.search(operands) or FP_SYSREG_RE.search(operands) or SVE_SME_REG_RE.search(operands):
        return KIND_FP
    return None


def scan(lines, allowed=ALLOWED_SYMBOLS):
    """Scan an llvm-objdump listing (an iterable of lines). Every line is
    a symbol header, an instruction, listing furniture or blank; anything
    else is an undecodable violation under the current symbol."""
    result = Scan()
    allowed = set(allowed)
    symbol = "(no symbol)"
    for raw in lines:
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        m = SYMBOL_RE.match(line)
        if m:
            symbol = m.group(1)
            result.symbols.add(symbol)
            if symbol in allowed:
                result.allowed_seen.add(symbol)
            continue
        m = INSN_RE.match(line)
        if m:
            result.instructions += 1
            kind = classify(m.group(1), m.group(2))
            if kind == KIND_FP and symbol in allowed:
                continue
            if kind is not None:
                result.violations.append(Violation(symbol, kind, line.strip()))
            continue
        if FURNITURE_RE.match(line):
            continue
        result.violations.append(Violation(symbol, KIND_UNDECODABLE, line.strip()))
    return result


def find_objdump():
    """The pinned toolchain's llvm-objdump (the `llvm-tools` component),
    else one on PATH, else None. `rustc` runs from the repository root so
    rust-toolchain.toml picks the toolchain."""
    env = os.environ.get("LLVM_OBJDUMP")
    if env:
        return env
    try:
        sysroot = subprocess.run(["rustc", "--print", "sysroot"], cwd=ROOT, check=True,
                                 capture_output=True, text=True).stdout.strip()
        host = subprocess.run(["rustc", "-vV"], cwd=ROOT, check=True,
                              capture_output=True, text=True).stdout
        host = re.search(r"^host: (\S+)$", host, re.M)
        if sysroot and host:
            candidate = Path(sysroot) / "lib" / "rustlib" / host.group(1) / "bin" / "llvm-objdump"
            if candidate.is_file():
                return str(candidate)
    except (OSError, subprocess.CalledProcessError):
        pass
    return shutil.which("llvm-objdump")


def objdump_args(objdump, kernel):
    # -d: every executable section. --demangle: symbol names a reader and
    # the allow-list can use. --no-show-raw-insn: one token for the
    # mnemonic, so an undecodable word shows as `<unknown>`.
    return [objdump, "-d", "--demangle", "--no-show-raw-insn", str(kernel)]


def report(result, allowed):
    by_symbol = {}
    for v in result.violations:
        by_symbol.setdefault(v.symbol, []).append(v)
    n_fp = sum(1 for v in result.violations if v.kind == KIND_FP)
    n_und = sum(1 for v in result.violations if v.kind == KIND_UNDECODABLE)
    print(f"check-aarch64-fpsimd: {result.instructions} instructions in {len(result.symbols)} symbols; "
          f"{n_fp} FP/SIMD outside the allow-list in {len({v.symbol for v in result.violations if v.kind == KIND_FP})} symbols; "
          f"{n_und} undecodable")
    for sym in sorted(by_symbol, key=lambda s: -len(by_symbol[s])):
        vs = by_symbol[sym]
        print(f"  {sym}: {len(vs)}")
        for v in vs[:3]:
            print(f"      [{v.kind}] {v.line}")
        if len(vs) > 3:
            print(f"      ... {len(vs) - 3} more")
    missing = sorted(set(allowed) - result.allowed_seen)
    for sym in missing:
        print(f"  allow-list names `{sym}`, which the binary does not contain")
    return missing


def main(argv):
    kernel = Path(argv[1]) if len(argv) > 1 else DEFAULT_KERNEL
    if not kernel.is_file():
        print(f"check-aarch64-fpsimd: no kernel at {kernel} (build it: make kernel-aarch64)", file=sys.stderr)
        return 2
    objdump = find_objdump()
    if not objdump:
        print("check-aarch64-fpsimd: no llvm-objdump: `rustup component add llvm-tools` "
              "(rust-toolchain.toml lists it), or set LLVM_OBJDUMP", file=sys.stderr)
        return 2
    try:
        proc = subprocess.run(objdump_args(objdump, kernel), check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as e:
        detail = getattr(e, "stderr", "") or str(e)
        print(f"check-aarch64-fpsimd: {objdump} failed: {detail.strip()}", file=sys.stderr)
        return 2
    result = scan(proc.stdout.splitlines(), ALLOWED_SYMBOLS)
    if result.instructions == 0:
        print(f"check-aarch64-fpsimd: the disassembly of {kernel} holds no instruction; not a pass", file=sys.stderr)
        return 2
    missing = report(result, ALLOWED_SYMBOLS)
    if result.violations or missing:
        print("check-aarch64-fpsimd FAILED: kernel code holds no FP/SIMD instruction outside the save and restore "
              "routines (ADR-041 § 1). Move the work to user space or scalar code; a kernel path that must use "
              "the unit is the bracket ADR-041 § Open Problems describes, decided in an ADR first.")
        return 1
    allowed = ", ".join(ALLOWED_SYMBOLS) if ALLOWED_SYMBOLS else "none"
    print(f"check-aarch64-fpsimd OK: no FP/SIMD instruction outside the allow-list ({allowed}), nothing undecodable")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
