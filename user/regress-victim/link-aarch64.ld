/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors */

/* CambiOS user-space ELF linker script (regress-victim, AArch64).
 *
 * The entry is `_start_fp_capture`, not the runtime's `_start`: it stores
 * the FP/SIMD registers the kernel handed this program into a static and
 * then branches to `_start` (src/main.rs, the fp-fresh mode; ADR-041 § 2).
 */
OUTPUT_FORMAT("elf64-littleaarch64")
ENTRY(_start_fp_capture)

SECTIONS
{
    . = 0x400000;

    .text : {
        *(.text .text.*)
    }

    . = ALIGN(4096);

    .rodata : {
        *(.rodata .rodata.*)
    }

    . = ALIGN(4096);

    .data : {
        *(.data .data.*)
        *(.got .got.*)
    }

    .bss : {
        *(.bss .bss.*)
    }

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
        *(.gnu.hash)
    }
}
