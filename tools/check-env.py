#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""
check-env: what this machine has, and lacks, for working on CambiOS.

Three tiers, each named by the make targets it gates:

  needed  `make check-all`, `make test`, `make check-clippy` and the
          commit hooks. A missing item here is the exit code.
  image   building boot images and booting them under QEMU
          (`make iso`, `make run-quiet`, `make run-aarch64`, ...).
  extra   proofs (`make verify-all`), fuzzing (`make fuzz-build`), and
          the code-navigation aids an agent uses: the rust-analyzer
          MCP (Model Context Protocol) server `.mcp.json` configures,
          and the gitignored `.symbols` index `make symbols` writes.

Nothing here installs anything, and nothing here starts a toolchain
download: the pinned toolchain is looked up with `rustup toolchain list`,
and cargo / rustc are only run once it is known to be installed.

The architecture list, the triples, the Limine pin and the firmware
lookup are read from the Makefile (tools/_lists.py), so this report
cannot disagree with the build about what the build needs.

Exit status:
  0  every `needed` item is present
  1  a `needed` item is missing
  2  the lists could not be read (not a checkout, or the Makefile does
     not parse)
"""

import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

if sys.version_info < (3, 11):
    print(f"check-env: Python {platform.python_version()} is too old; the lints "
          "need 3.11 or newer (tomllib).", file=sys.stderr)
    sys.exit(1)

import tomllib  # noqa: E402
from datetime import date  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _lists  # noqa: E402

ROOT = _lists.ROOT
IS_MAC = sys.platform == "darwin"

missing_needed = 0


def run(*cmd, cwd=ROOT):
    """(exit status, stdout + stderr) of a command; (127, "") if absent."""
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""
    return p.returncode, (p.stdout + p.stderr).strip()


def ok(what, detail=""):
    print(f"  ok       {what}" + (f"  ({detail})" if detail else ""))


def missing(tier, what, gates, fix):
    """Report an absent item. Only the `needed` tier affects the exit code."""
    global missing_needed
    if tier == "needed":
        missing_needed += 1
    label = "MISSING" if tier == "needed" else "absent "
    print(f"  {label}  {what}: {gates}")
    print(f"           -> {fix}")


def pkg(mac, linux):
    return f"brew install {mac}" if IS_MAC else f"install the `{linux}` package (Debian/Ubuntu name)"


def tool(tier, name, gates, fix, version_arg="--version"):
    path = shutil.which(name)
    if not path:
        missing(tier, name, gates, fix)
        return False
    _, out = run(name, version_arg) if version_arg else (0, "")
    first = out.splitlines()[0] if out else ""
    ok(name, first[:70])
    return True


def x86_runner(tier, target, host, gates):
    """Report whether this non-x86_64 host can run `target`'s x86_64 binaries."""
    host_arch = host.split("-")[0]
    if IS_MAC:
        status, _ = run("arch", "-x86_64", "/usr/bin/true")
        if status == 0:
            ok("runs x86_64 binaries", "Rosetta 2")
        else:
            missing(tier, "Rosetta 2", f"{gates} runs {target} binaries",
                    "softwareupdate --install-rosetta")
        return
    cross = shutil.which("x86_64-linux-gnu-gcc")
    emu = any(Path(p).exists() for p in ("/proc/sys/fs/binfmt_misc/qemu-x86_64",
                                         "/proc/sys/fs/binfmt_misc/rosetta"))
    if cross and emu:
        ok("runs x86_64 binaries", "cross linker + binfmt emulation")
    else:
        missing(tier, "x86_64 cross linker and emulator",
                f"{gates} builds and runs {target} binaries on a {host_arch} host",
                "install `gcc-x86-64-linux-gnu` and `qemu-user-static` (Debian/Ubuntu names) "
                "and set CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc")


def main():
    try:
        arch_list = _lists.arches()
        triples = _lists.per_arch("TRIPLE", arch_list)
        kernel_triples = _lists.per_arch("KERNEL_TRIPLE", arch_list)
        pins = _lists.make_vars("LIMINE_DIR", "LIMINE_COMMIT", "ELF_LINK_TARGET")
    except _lists.ListError as e:
        print(f"check-env: {e}", file=sys.stderr)
        return 2
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]

    print("needed: make check-all, make test, make test-user, make check-clippy, the commit hooks")
    ok("python", platform.python_version())
    tool("needed", "make", "every target", pkg("make", "make"))
    tool("needed", "git", "the lints index repository files through git", pkg("git", "git"))
    tool("needed", "cc", "linking the host unit tests and host tools",
         "xcode-select --install" if IS_MAC else "install the `gcc` and `libc6-dev` packages (Debian/Ubuntu names)")

    have_rustup = tool("needed", "rustup", "the pinned toolchain in rust-toolchain.toml",
                       "install from https://rustup.rs")
    toolchain = None
    if have_rustup:
        _, listed = run("rustup", "toolchain", "list")
        for line in listed.splitlines():
            if line.startswith(channel + "-"):
                toolchain = line.split()[0]
        if toolchain:
            ok("pinned toolchain", toolchain)
        else:
            missing("needed", f"toolchain {channel}", "every cargo command in this tree",
                    f"rustup toolchain install {channel}  (or run any cargo command here: rustup installs it)")

    host = test_target = None
    if toolchain:
        _, installed = run("rustup", "target", "list", "--installed", "--toolchain", toolchain)
        installed = set(installed.split())
        host = _lists.make_vars("HOST_TARGET")["HOST_TARGET"][0]
        test_target = _lists.make_vars("TEST_TARGET")["TEST_TARGET"][0]
        wanted = [(kernel_triples[a][0], f"`make check-all` ({a} kernel)") for a in arch_list]
        # A user-crate triple that differs from the kernel's (aarch64: the
        # kernel is soft-float, ADR-041 § 1; user crates are not).
        wanted += [(triples[a][0], f"`make check-user` ({a} user crates)")
                   for a in arch_list if triples[a][0] != kernel_triples[a][0]]
        wanted.append((test_target, "`make test` (unit tests build for the host triple)"))
        if IS_MAC:
            wanted.append((pins["ELF_LINK_TARGET"][0], "`make test` links the unit tests as ELF on a macOS host"))
        for triple, gates in wanted:
            if triple in installed:
                ok(f"target {triple}")
            else:
                missing("needed", f"target {triple}", gates, f"rustup target add {triple}")
        _, comps = run("rustup", "component", "list", "--installed", "--toolchain", toolchain)
        if re.search(r"^clippy", comps, re.M):
            ok("clippy")
        else:
            missing("needed", "clippy", "`make check-clippy`", "rustup component add clippy")
        if re.search(r"^llvm-tools", comps, re.M):
            ok("llvm-tools", "llvm-objdump for the aarch64 FP/SIMD gate")
        else:
            missing("needed", "llvm-tools", "`make check-aarch64-fpsimd`, inside `make check-all` (ADR-041 § 1)",
                    "rustup component add llvm-tools")

        # Can this machine run the test binaries? Native when TEST_TARGET
        # is the host triple (the default); an override to another
        # architecture needs a way to run it.
        if test_target.split("-")[0] != host.split("-")[0]:
            x86_runner("needed", test_target, host, "`make test`")

        # The user crates' host tests build for an x86_64 triple of this
        # OS (USER_TEST_TARGET): libsys names x18, which Apple reserves.
        user_target = _lists.make_vars("USER_TEST_TARGET")["USER_TEST_TARGET"][0]
        if user_target in installed:
            ok(f"target {user_target}")
        else:
            missing("needed", f"target {user_target}", "`make test-user` (an x86_64 triple of this OS)",
                    f"rustup target add {user_target}")
        if user_target.split("-")[0] != host.split("-")[0]:
            x86_runner("needed", user_target, host, "`make test-user`")

    _, hooks = run("git", "config", "--get", "core.hooksPath")
    if hooks == ".githooks":
        ok("commit hooks", "core.hooksPath = .githooks")
    else:
        missing("needed", "commit hooks",
                f"core.hooksPath is {hooks or 'unset'}, so commits here skip the tracked hooks",
                "make install-hooks")

    print("\nimage: make iso, make run-quiet, make run-aarch64, make run-riscv64")
    tool("image", "xorriso", "`make iso` (x86_64)", pkg("xorriso", "xorriso"))
    for t in ("mformat", "mcopy", "mmd"):
        tool("image", t, "`make img-aarch64`, `make img-x86`", pkg("mtools", "mtools"), version_arg=None)
    tool("image", "qemu-img", "`make disk-img`", pkg("qemu", "qemu-utils"))
    qemu_pkg = {"x86_64": "qemu-system-x86", "aarch64": "qemu-system-arm", "riscv64": "qemu-system-riscv"}
    # Ubuntu 26.04 ships qemu-system-riscv64 in its own package; before
    # that release it was one of the emulators in qemu-system-misc.
    qemu_note = {"riscv64": "; before Ubuntu 26.04 it is in `qemu-system-misc`"}
    for a in arch_list:
        fix = pkg("qemu", qemu_pkg.get(a, "qemu-system"))
        if not IS_MAC:
            fix += qemu_note.get(a, "")
        tool("image", f"qemu-system-{a}", f"booting {a}", fix)
    if not IS_MAC:
        status, _ = run("pkg-config", "--exists", "libpcsclite")
        if status == 0:
            ok("libpcsclite")
        else:
            missing("image", "libpcsclite", "building tools/sign-elf (its smart-card backend links it)",
                    "install the `libpcsclite-dev` and `pkg-config` packages (Debian/Ubuntu names)")
    fw = _lists.make_vars("EFI_FW_AARCH64", "EFI_FW_X86", "EFI_VARS_X86")
    for var, gates in (("EFI_FW_AARCH64", "`make run-aarch64`"),
                       ("EFI_FW_X86", "`make run-uefi`, `make run-img-x86`"),
                       ("EFI_VARS_X86", "`make run-uefi`, `make run-img-x86`")):
        if fw[var] and Path(fw[var][0]).is_file():
            ok(var, fw[var][0])
        else:
            missing("image", var, gates,
                    f"set {var} to the edk2 image (QEMU ships it; some distributions package it separately)")
    limine = Path(pins["LIMINE_DIR"][0])
    if (limine / "BOOTX64.EFI").is_file():
        _, at = run("git", "rev-parse", "HEAD", cwd=limine)
        if at == pins["LIMINE_COMMIT"][0]:
            ok("Limine cache", f"{limine} at the pinned commit")
        else:
            missing("image", "Limine cache at the pinned commit",
                    f"{limine} is at {at[:12] or 'an unknown commit'}, the build pins {pins['LIMINE_COMMIT'][0][:12]}",
                    f"rm -rf {limine}  (the next image build fetches the pinned commit)")
    else:
        ok("Limine cache", "not fetched yet; the first image build fetches the pinned commit")
    tool("image", "sgdisk", "`make img-usb` (bare-metal USB image)", pkg("gptfdisk", "gdisk"))
    if not IS_MAC:
        print("  note     `make usb` and `make verify-usb` call diskutil and run on macOS only")

    print("\nextra: make verify-all, make fuzz-build")
    m = re.search(r'KANI_VERSION:\s*"([^"]+)"', (ROOT / ".github/workflows/proofs.yml").read_text())
    kani_pin = m.group(1) if m else None
    if shutil.which("cargo-kani"):
        _, v = run("cargo-kani", "--version")
        if kani_pin and kani_pin in v:
            ok("cargo-kani", v)
        else:
            missing("extra", f"cargo-kani {kani_pin}", f"found `{v}`; CI solves with {kani_pin}",
                    f"cargo install --locked kani-verifier@{kani_pin} && cargo kani setup")
    else:
        missing("extra", "cargo-kani", "`make verify-all` (CI runs the proofs either way)",
                f"cargo install --locked kani-verifier@{kani_pin} && cargo kani setup")
    if shutil.which("cargo-fuzz"):
        ok("cargo-fuzz")
    else:
        missing("extra", "cargo-fuzz", "`make fuzz-build`", "cargo install cargo-fuzz")
    if toolchain:
        fuzz_target = _lists.make_vars("FUZZ_TARGET")["FUZZ_TARGET"][0]
        if fuzz_target in installed:
            ok(f"target {fuzz_target}")
        else:
            missing("extra", f"target {fuzz_target}", "`make fuzz-build` (an x86_64 triple of this OS)",
                    f"rustup target add {fuzz_target}")
        if fuzz_target.split("-")[0] != host.split("-")[0]:
            x86_runner("extra", fuzz_target, host, "`make fuzz-syscall-dispatcher`")
    tool("extra", "c++", "`make fuzz-build` (libfuzzer-sys compiles libFuzzer from C++ source)",
         "xcode-select --install" if IS_MAC else "install the `g++` package (Debian/Ubuntu name)")

    print("\nnavigation: the rust-analyzer MCP server in .mcp.json, and `make symbols`")
    # rustup installs a `rust-analyzer` proxy that fails when the
    # component is absent, so presence on PATH is not enough: run it.
    status, v = run("rust-analyzer", "--version")
    if status == 0 and v:
        ok("rust-analyzer", v.splitlines()[0][:70])
    else:
        missing("extra", "rust-analyzer", "the MCP server .mcp.json configures runs it",
                "rustup component add rust-analyzer")
    if shutil.which("mcp-rust-analyzer"):
        ok("mcp-rust-analyzer")
    else:
        missing("extra", "mcp-rust-analyzer", "the code-navigation tools .mcp.json configures",
                "install it once per machine: CLAUDE.md § Code Navigation")
    symbols = ROOT / ".symbols"
    if symbols.is_file():
        ok(".symbols", f"written {date.fromtimestamp(symbols.stat().st_mtime)}; `make symbols` refreshes it")
    else:
        missing("extra", ".symbols", "the symbol index (gitignored, so a fresh clone has none)",
                "make symbols")

    print()
    if missing_needed:
        print(f"check-env FAILED: {missing_needed} needed item(s) missing")
        return 1
    print("check-env OK: everything `make check-all`, `make test` and `make test-user` need is present")
    return 0


if __name__ == "__main__":
    sys.exit(main())
