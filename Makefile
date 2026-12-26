# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca

# CambiOS Makefile - Build kernel and Limine bootable ISO
#
# Usage:
#   make all     - Build kernel + ISO
#   make run     - Build + run in QEMU (BIOS)
#   make run-uefi - Build + run in QEMU (UEFI)
#   make clean   - Remove build artifacts
#   make test    - Run unit tests
#
# Signing (identity.md § The Bootstrap Principal). No key is committed: the
# kernel trusts bootstrap_pubkey.bin, which the build writes from the source
# SIGN_MODE names, and every module is signed with the matching secret.
#   make run                        # software (default): a key generated for this checkout
#   make run SIGN_MODE=yubikey      # the plugged-in YubiKey's OpenPGP signing key
#   CAMBIO_SIGN_PIN=123456 make run SIGN_MODE=yubikey   # its PIN via env var

# Force bash for all recipes. GNU make defaults SHELL to /bin/sh, which on Linux
# is dash — and dash's printf does NOT support `\xHH` hex escapes. Every
# user-crate rule builds CARGO_ENCODED_RUSTFLAGS via `printf '%s\x1f%s' ...` to
# join rustflags with the 0x1F separator byte; under dash that emits the literal
# text "\x1f", cargo then passes the whole rustflags blob as one unsplit linker
# arg, and the linker-script path mangles ("cannot find linker script
# link.ld\x1f..."). macOS /bin/sh is bash, so this was invisible until the Linux
# boot-smoke CI runner hit it.
SHELL := /bin/bash

KERNEL := target/x86_64-unknown-none/release/cambios_microkernel
ISO := cambios.iso
# Scratch files a recipe makes on the way to an image or a QEMU run: signed
# copies of modules, a writable copy of the UEFI variable store, a USB
# readback. The directory is inside the checkout and owned by whoever
# builds, so no other local user can plant a symlink at one of its paths
# the way one can at a fixed name in the shared /tmp, and two checkouts
# building at once do not overwrite each other's files. It sits under
# target/, so `make clean` removes it.
STAGE_DIR := target/stage
LIMINE_DIR := $(HOME)/.cache/cambios/limine
# The upstream branch moves with every binary release; the commit is the
# release this tree is built and booted against (v8.7.0). A fresh clone
# fetches exactly that commit. An existing cache is left alone:
# `make check-env` reports a cache that sits at a different commit.
LIMINE_BRANCH := v8.x-binary
LIMINE_COMMIT := aad3edd370955449717a334f0289dee10e2c5f01
LIMINE_REPO := https://github.com/limine-bootloader/limine.git

# =============================================================================
# Build lists
#
# Every per-architecture rule, image recipe and gate below is generated from
# these lists. Nothing else in this file spells out the set of architectures,
# of user crates, or of proof crates. `make print-<VAR>` prints any variable
# (the lints read the lists that way).
# =============================================================================

# The architectures are the backend directories under src/arch/.
ARCHES := $(sort $(patsubst src/arch/%/mod.rs,%,$(wildcard src/arch/*/mod.rs)))

# Per architecture: the kernel's Rust target triple, the user crates' triple
# (every user crate build passes it as `--target`, so none depends on a
# .cargo/config.toml default), make-target suffix, and the user crates'
# linker script. The two triples differ on aarch64: the kernel builds
# soft-float, so kernel code holds no FP/SIMD state (ADR-041 § 1;
# `check-aarch64-fpsimd` checks the binary), while user crates stay
# hard-float and may use the vector unit.
KERNEL_TRIPLE_x86_64  := x86_64-unknown-none
KERNEL_TRIPLE_aarch64 := aarch64-unknown-none-softfloat
KERNEL_TRIPLE_riscv64 := riscv64gc-unknown-none-elf
TRIPLE_x86_64  := x86_64-unknown-none
TRIPLE_aarch64 := aarch64-unknown-none
TRIPLE_riscv64 := riscv64gc-unknown-none-elf
SUFFIX_x86_64  :=
SUFFIX_aarch64 := -aarch64
SUFFIX_riscv64 := -riscv64
USER_LINK_x86_64  := link.ld
USER_LINK_aarch64 := link-aarch64.ld
USER_LINK_riscv64 := link-riscv64.ld

# A backend directory with no entries above stops the build here, instead of
# generating rules with an empty triple.
$(foreach a,$(ARCHES),$(if $(and $(TRIPLE_$(a)),$(KERNEL_TRIPLE_$(a))),,$(error src/arch/$(a)/ exists but this Makefile has no TRIPLE_$(a) or no KERNEL_TRIPLE_$(a): add the per-architecture entries above)))

# User crates staged into each architecture's boot image, in the order the
# image recipe copies them (for riscv64 that is the initrd's module order).
# `init` is staged by its own lines in each recipe and is not listed.
STAGE_x86_64 := policy-service key-store-service fs-service virtio-blk nvme \
	usb-host ccid virtio-net udp-stack shell compositor scanout-virtio-gpu \
	scanout-limine virtio-input terminal-window ping sprouty tree worm \
	hello-window faultme regression-probe regress-victim audit-tail fde-mount
STAGE_aarch64 := policy-service key-store-service fs-service virtio-blk \
	fde-mount usb-host ccid virtio-net udp-stack scanout-virtio-gpu \
	virtio-input compositor terminal-window tree hello-window faultme worm \
	ping sprouty shell audit-tail regression-probe regress-victim
STAGE_riscv64 := policy-service key-store-service fs-service virtio-blk \
	fde-mount usb-host ccid virtio-net udp-stack audit-tail shell faultme \
	regression-probe regress-victim

# User crates that build for the architecture but are not in its image.
#
# i219-net (x86_64, aarch64): the Intel I219-LM driver. No manifest.toml
# entry names it, so no image carries it.
# Revisit when: a manifest.toml entry names i219-net.
#
# scanout-limine (aarch64): omitted on purpose; limine-aarch64.conf gives
# the reason and its own trigger.
#
# The riscv64 display stack and the apps that need it: they build, but the
# riscv64 initrd ships no display stack.
# Revisit when: compositor + scanout-virtio-gpu + virtio-input ship in the
# riscv64 initrd.
UNSTAGED_x86_64  := i219-net
UNSTAGED_aarch64 := i219-net scanout-limine
UNSTAGED_riscv64 := scanout-virtio-gpu virtio-input compositor hello-window \
	tree worm ping sprouty terminal-window

# Every user crate with a build rule for the architecture.
$(foreach a,$(ARCHES),$(eval CRATES_$(a) := init $$(STAGE_$(a)) $$(UNSTAGED_$(a))))

# Image profiles: the values a manifest.toml `profile` tag may take.
# `default` is the QEMU image (`make iso`); `PROFILE=` picks one of the
# bare-metal ones for img-usb. `regress` is an add-on, never an image of
# its own: `make run-regress` builds `default,regress` (MANIFEST_PROFILES).
PROFILES := default headless framebuffer-fallback regress

# The profiles the QEMU manifests (manifest, manifest-aarch64,
# manifest-riscv64) are emitted for, comma-separated; build-manifest keeps
# an entry that is untagged or tagged with any of them.
MANIFEST_PROFILES ?= default

# The proof crates are the *-proofs directories under verification/.
PROOF_CRATES := $(sort $(patsubst verification/%/Cargo.toml,%,$(wildcard verification/*-proofs/Cargo.toml)))

# Host tests outside the kernel library. Every package under user/,
# cambios-*/ and tools/ whose source holds a `#[test]` is in exactly one
# of these two lists; check-lists fails when one is in neither (tests
# that nothing runs) or in both. `make test-user` runs the first list.
HOST_TEST_CRATES := cambios-abi cambios-blk-proto cambios-ccid-proto \
	cambios-fde-proto cambios-manifest tools/build-manifest \
	user/cambios-style user/fs-service user/init user/key-store-service \
	user/libfs user/libgui user/libgui-proto user/libinput-proto \
	user/libipc user/libscanout user/libsys user/libterm user/ping \
	user/sprouty user/terminal-window user/usb-host user/virtio-input \
	user/worm

# Binary-only crates whose tests cannot run: `#![no_std] #![no_main]`
# with their own panic handler, so the test harness cannot link them
# (duplicate lang item `panic_impl`). Empty, and meant to stay so: a
# crate whose tests would land here moves its pure modules into a lib
# target instead (ping, sprouty, worm, usb-host, virtio-input).
HOST_TEST_EXEMPT :=

# Extra cargo arguments for every user-crate build and host test. CI
# passes `CARGO_LOCKED=--locked`, so a Cargo.lock that no longer matches
# its Cargo.toml fails the build; locally cargo rewrites it, and the
# rewritten file shows up in `git status`.
CARGO_LOCKED ?=

# A newline, for recipes that expand a list into one command per line.
define NL


endef

# `make print-ARCHES`, `make print-CRATES_aarch64`, ...
print-%:
	@echo '$($*)'

# Hand-assembled test binary (x86_64). The Rust user crates are listed in
# "Build lists" below.
USER_ELF := user/hello.elf
USER_SRC := user/hello.S
USER_LD  := user/user.ld

# Host triples: detected, not assumed.
#
# HOST_TARGET: the triple the host tools (sign-elf, build-manifest,
# mkinitrd, gen-bootstrap-key, format-volume, bake-font) are built for.
# They are native binaries. Each tool crate's .cargo/config.toml replaces
# the parent's bare-metal default with `host-tuple`, and the rules below
# pass the triple explicitly so the output path is known. It is read from
# the pinned toolchain (`rustc -vV`) the first time a rule needs it, not
# when the Makefile is parsed: `make print-<VAR>` and the python lints
# must not start a toolchain download. Set it in the environment only to
# cross-build the tools.
#
# TEST_TARGET: the triple the kernel's unit tests build for. The host
# triple: the kernel library picks its architecture backend by
# `cfg(target_arch)`, and the x86_64 and aarch64 backends both carry host
# stand-ins (`fuzz_asm_stubs`) for the symbols their assembly defines on
# bare metal, so the tests link and run natively on either. A host runs
# the tests of its own backend: an Apple Silicon Mac the aarch64 ones, CI
# (x86_64 Linux) the x86_64 ones. FUZZ_TARGET (with the fuzz targets
# below) stays an x86_64 triple.
#
# QEMU_DISPLAY: empty by default (interactive `run-quiet` keeps its
# window); headless CI sets `QEMU_DISPLAY=-display none`.
# QEMU_GUI_DISPLAY: the window backend of the *-gui run targets.
# QEMU_CPU_X86: the CPU model every x86_64 run target passes. QEMU's
# default `qemu64` has no SMEP, SMAP or UMIP, so the kernel's CR4 would
# leave them off (ADR-040 § 6); they are spelled out rather than `max`,
# whose feature set changes between QEMU versions. CI's second boot sets
# `QEMU_CPU_X86=qemu64` so the feature-absent branches stay tested.
ifeq ($(origin HOST_TARGET),undefined)
HOST_TARGET = $(eval HOST_TARGET := $(or $(shell rustc -vV 2>/dev/null | sed -n 's/^host: //p'),unknown-host))$(HOST_TARGET)
endif
HOST_OS = $(subst $(firstword $(subst -, ,$(HOST_TARGET)))-,,$(HOST_TARGET))
TEST_TARGET ?= $(HOST_TARGET)
QEMU_DISPLAY ?=
QEMU_GUI_DISPLAY ?= $(if $(findstring apple-darwin,$(HOST_TARGET)),cocoa,gtk)
QEMU_CPU_X86 ?= qemu64,+smep,+smap,+umip
# QEMU_ACCEL_X86, QEMU_SMP_X86: `run-quiet` only. Accel is empty by default,
# so QEMU emulates in software (TCG). `QEMU_ACCEL_X86=kvm` runs the guest
# under the host's hardware virtualization on x86_64 Linux; with that one
# accelerator named QEMU exits when /dev/kvm is not usable and does not fall
# back, so a boot that asked for KVM ran under it. `-cpu host` exists only
# under an accelerator like it. They are knobs because a fault only one CPU
# vendor raises shows under KVM and not under emulation (issue #82, at one
# CPU and at two); the boot-smoke workflow's KVM job sets them.
# `run-regress` expects the default CPU count: its `[sched]` pattern has two
# tuples.
QEMU_ACCEL_X86 ?=
QEMU_SMP_X86 ?= 2

# RISC-V initrd artifacts
INITRD_RISCV64 := initrd-riscv64.img
MKINITRD_DIR := tools/mkinitrd
MKINITRD = $(MKINITRD_DIR)/target/$(HOST_TARGET)/release/mkinitrd

# Hand-assembled test binary (AArch64)
USER_ELF_AARCH64 := user/hello-aarch64.elf
USER_SRC_AARCH64 := user/hello-aarch64.S
USER_LD_AARCH64  := user/user-aarch64.ld

# ELF signing tool
SIGN_ELF_DIR := tools/sign-elf
SIGN_ELF = $(SIGN_ELF_DIR)/target/$(HOST_TARGET)/release/sign-elf

# Boot-manifest builder (ADR-018 step 2; input = manifest.toml, the
# ADR-037 Phase-2 endpoint-registry artifact)
BUILD_MANIFEST_DIR := tools/build-manifest
BUILD_MANIFEST = $(BUILD_MANIFEST_DIR)/target/$(HOST_TARGET)/release/build-manifest

# Bootstrap key generator (host-side). Derives, from a seed kept in this
# checkout, the key pair the kernel trusts and the build signs with. Writes
# bootstrap_pubkey.bin (the kernel's trust root), bootstrap_signing_seed.bin
# (sign-elf --seed-file) and user/key-store-service/dev_piv_secret.bin
# (SwPivBackend under key-store-service's --features dev-piv, and
# format-volume). All three are gitignored; make check-tracked-keys keeps
# them out of commits.
GEN_BOOTSTRAP_KEY_DIR := tools/gen-bootstrap-key
GEN_BOOTSTRAP_KEY = $(GEN_BOOTSTRAP_KEY_DIR)/target/$(HOST_TARGET)/release/gen-bootstrap-key
BOOTSTRAP_PUBKEY := bootstrap_pubkey.bin
BOOTSTRAP_SIGNING_SEED := bootstrap_signing_seed.bin
DEV_PIV_SECRET := user/key-store-service/dev_piv_secret.bin
# The seed the generator derives all three from.
BOOTSTRAP_MASTER_SEED := $(GEN_BOOTSTRAP_KEY_DIR)/.dev-seed.bin

# Format-volume host tool (stream A A-v.e). Writes a fresh signed
# ADR-032 § 4 volume header to a raw disk image file using the
# DPIV bundle gen-bootstrap-key produced. Sibling to sign-elf.
FORMAT_VOLUME_DIR := tools/format-volume
FORMAT_VOLUME = $(FORMAT_VOLUME_DIR)/target/$(HOST_TARGET)/release/format-volume

# Signing mode. The kernel trusts bootstrap_pubkey.bin and `make
# bootstrap-key` writes it from the source this names, so the trust root
# always matches the key the build signs with:
#   software (default): the key `make gen-bootstrap-key` generated for this
#     checkout; sign-elf reads its seed from a file, not the command line.
#   yubikey: the OpenPGP signing key of the YubiKey plugged in. Its public
#     key is exported without a PIN; each signature asks for the PIN
#     (CAMBIO_SIGN_PIN, or a prompt).
# Any other value stops the build. `seed` (a seed written in this file,
# whose public key was committed as the trust root) and `dev-piv` were
# removed on 2026-12-16.
SIGN_MODE ?= software

ifeq ($(SIGN_MODE),software)
  SIGN_FLAGS := --seed-file $(BOOTSTRAP_SIGNING_SEED)
else ifeq ($(SIGN_MODE),yubikey)
  SIGN_FLAGS :=
else
  $(error SIGN_MODE=$(SIGN_MODE): the signing modes are software (the default) and yubikey)
endif

.PHONY: manifest-profile all kernel iso run run-gui run-uefi test clean distclean symbols img-x86 run-img-x86 img-usb run-img-usb usb verify-usb disk-img kernel-aarch64 img-aarch64 run-aarch64 run-quiet-aarch64 run-aarch64-gui kernel-riscv64 img-riscv64 run-riscv64 run-quiet-riscv64 check-all check-stable check-x86 check-clippy check-clippy-x86 check-rustdoc check-adrs new-adr check-doc-refs update-doc-refs-baseline check-lists check-env check-elf-link check-dco install-hooks audit-taxonomy check-audit-taxonomy check-index-isolation check-deferrals update-deferrals-baseline check-fail-open update-fail-open-baseline check-sched-entries claude-preflight claude-rm sync-site sync-site-check user-elf user-elf-aarch64 sign-tool manifest manifest-headless manifest-aarch64 manifest-riscv64 mkinitrd gen-bootstrap-key format-volume bake-font bootstrap-key check-tracked-keys key-store-service-dev-piv iso-dev-piv run-quiet-dev-piv run-regress run-regress-aarch64 run-regress-riscv64

all: iso

# Optional cargo features for the x86_64 kernel build, e.g.
# `KERNEL_FEATURES=fbcon-hold` (diagnostic: keep the framebuffer text
# console mirrored after the scanout driver maps the display — the only
# way to read the boot log on a machine with no serial port). Flows
# through iso / img-x86 / img-usb / usb.
KERNEL_FEATURES ?=

kernel: bootstrap-key
	cargo build --target x86_64-unknown-none --release $(if $(KERNEL_FEATURES),--features "$(KERNEL_FEATURES)",)

# Key-store-service built with `--features dev-piv` — loads
# SwPivBackend with the slot-9C/9D keys from
# user/key-store-service/dev_piv_secret.bin so the kernel's PIV
# IPC clients can talk to a virtual YubiKey without real hardware.
key-store-service-dev-piv:
	@echo "=== Building Key Store service (--features dev-piv) ==="
	cd user/key-store-service && CARGO_ENCODED_RUSTFLAGS=$$(printf '%s\x1f%s\x1f%s\x1f%s' \
		'-Clink-arg=--script=link.ld' '-Clink-arg=-z' '-Clink-arg=noexecstack' \
		'-Crelocation-model=static') cargo build --target $(TRIPLE_x86_64) --release --features dev-piv
	@echo "=== Key Store service ready (dev-piv) ==="

user-elf:
	@echo "=== Building user-space ELF ==="
	clang -target x86_64-unknown-none -nostdlib -ffreestanding -c $(USER_SRC) -o user/hello.o
	ld.lld -T $(USER_LD) -nostdlib --no-dynamic-linker -static user/hello.o -o $(USER_ELF)
	@echo "=== $(USER_ELF) ready ==="

user-elf-aarch64:
	@echo "=== Building user-space ELF (AArch64) ==="
	clang -target aarch64-unknown-none -nostdlib -ffreestanding -c $(USER_SRC_AARCH64) -o user/hello-aarch64.o
	ld.lld -T $(USER_LD_AARCH64) -nostdlib --no-dynamic-linker -static user/hello-aarch64.o -o $(USER_ELF_AARCH64)
	@echo "=== $(USER_ELF_AARCH64) ready ==="

# -----------------------------------------------------------------------------
# User crates: one rule per (crate, architecture), generated from the lists.
#
# The recipe is the same for every crate. CARGO_ENCODED_RUSTFLAGS replaces the
# rustflags the repository's .cargo/config.toml sets for the kernel (kernel
# linker script, kernel code model) with the crate's own linker script.
#
# Targets are named <crate><suffix>: fs-service, fs-service-aarch64,
# fs-service-riscv64. Each rule also defines ELF_<crate>_<arch>, the path of
# the binary it produces.
#
# nvme serves the same block seam as virtio-blk; the bare-metal manifest
# profiles (headless / framebuffer-fallback) spawn it.
# -----------------------------------------------------------------------------

# Cargo features for one (crate, architecture). The headless image rebuilds
# the x86_64 shell with `headless-input` (the shell owns the input endpoint;
# see manifest.toml's second `shell` entry). Empty for the ISO and the GUI
# profiles.
SHELL_FEATURES ?=
FEATURES_shell_x86_64 = $(if $(SHELL_FEATURES),--features $(SHELL_FEATURES),)

# $(1) = crate directory under user/, $(2) = architecture
define USER_CRATE_RULE
ELF_$(1)_$(2) := user/$(1)/target/$$(TRIPLE_$(2))/release/cambios-$(1)
.PHONY: $(1)$$(SUFFIX_$(2))
$(1)$$(SUFFIX_$(2)):
	@echo "=== Building $(1) ($(2)) ==="
	cd user/$(1) && CARGO_ENCODED_RUSTFLAGS=$$$$(printf '%s\x1f%s\x1f%s\x1f%s' \
		'-Clink-arg=--script=$$(USER_LINK_$(2))' '-Clink-arg=-z' '-Clink-arg=noexecstack' \
		'-Crelocation-model=static') cargo build $$(strip $$(CARGO_LOCKED) --target $$(TRIPLE_$(2)) --release $$(FEATURES_$(1)_$(2)))
	@echo "=== $(1) ($(2)) ready ==="
endef
$(foreach a,$(ARCHES),$(foreach c,$(CRATES_$(a)),$(eval $(call USER_CRATE_RULE,$(c),$(a)))))

# Every user crate, for every architecture that has a rule for it:
# the staged crates the images build anyway, and the UNSTAGED ones no
# image builds.
.PHONY: check-user check-user-build
# A warning fails it: the build output is kept and searched, and cargo
# replays a fresh crate's cached warnings, so a warning cannot hide in a
# crate that did not rebuild. (Denying warnings through RUSTFLAGS instead
# would change every user crate's fingerprint, so the next image build
# would rebuild them all.)
CHECK_USER_LOG := target/check-user.log
check-user-build: $(foreach a,$(ARCHES),$(addsuffix $(SUFFIX_$(a)),$(CRATES_$(a))))

check-user:
	@mkdir -p target
	@{ $(MAKE) --no-print-directory check-user-build 2>&1; echo $$? > $(CHECK_USER_LOG).rc; } | tee $(CHECK_USER_LOG)
	@rc=$$(cat $(CHECK_USER_LOG).rc); [ "$$rc" = 0 ] || exit $$rc
	@if grep -q '^warning' $(CHECK_USER_LOG); then \
		echo "check-user: user crates built with warnings (fix them; see $(CHECK_USER_LOG)):"; \
		grep '^warning' $(CHECK_USER_LOG) | sort | uniq -c; exit 1; fi
	@echo "=== every user crate builds for every architecture that lists it, with no warning ==="

# Host tests of the packages in HOST_TEST_CRATES, one goal each
# (`make host-test-user-libsys`). They build for USER_TEST_TARGET, the
# x86_64 triple of the host's operating system, not for the host
# triple the kernel's tests use: libsys's aarch64 syscall stubs name
# x18, a register Apple's ABI reserves, so `aarch64-apple-darwin`
# cannot compile them. On Apple Silicon the binaries run under
# Rosetta 2; `make check-env` reports whether this machine can run
# them. A crate with a lib target runs its lib tests only; its bin
# target is `no_main` and cannot link a test harness.
USER_TEST_TARGET ?= x86_64-$(HOST_OS)
define HOST_TEST_RULE
.PHONY: host-test-$(subst /,-,$(1))
host-test-$(subst /,-,$(1)):
	@echo "=== host tests: $(1) ==="
	cd $(1) && cargo test $$(strip $$(CARGO_LOCKED) $(if $(wildcard $(1)/src/lib.rs),--lib) --target $$(USER_TEST_TARGET))
endef
$(foreach c,$(HOST_TEST_CRATES),$(eval $(call HOST_TEST_RULE,$(c))))

.PHONY: test-user
test-user: $(foreach c,$(HOST_TEST_CRATES),host-test-$(subst /,-,$(c)))
	@echo "=== host tests pass in $(words $(HOST_TEST_CRATES)) packages ==="

# Host tests for the Python tools under tools/ (stdlib unittest, files
# named tools/test_*.py). First: the pre-push gate's derived-lockfile rule.
.PHONY: test-tools
test-tools:
	python3 -m unittest discover -s tools -p 'test_*.py'

sign-tool:
	@echo "=== Building ELF signing tool ==="
	cd $(SIGN_ELF_DIR) && cargo build --release --target $(HOST_TARGET)
	@echo "=== sign-elf ready ==="

# Boot manifest (ADR-018 migration step 2). Emits manifest.bin from
# manifest.toml (the ADR-037 Phase-2 endpoint-registry artifact) via
# tools/build-manifest, then signs it with the same ARCSIG path +
# SIGN_MODE resolution as the boot-module ELFs. Not yet consumed by
# the ISO — boot wiring lands at ADR-018 migration step 7.
manifest: sign-tool bootstrap-key
	@echo "=== Building build-manifest tool ==="
	cd $(BUILD_MANIFEST_DIR) && cargo build --release --target $(HOST_TARGET)
	@echo "=== Emitting + signing manifest.bin (x86_64) ==="
	$(BUILD_MANIFEST) manifest.toml -o manifest.bin --arch x86_64 --profile $(MANIFEST_PROFILES)
	$(SIGN_ELF) $(SIGN_FLAGS) manifest.bin
	@echo "=== manifest.bin ready (signed) ==="

# Serial-console-only manifest for bare-metal first boot (see img-x86).
# Bare-metal image profile (manifest.toml `profile` tags). `headless`
# = no display stack, serial/framebuffer-console shell only;
# `framebuffer-fallback` = scanout-limine on the GOP framebuffer +
# compositor + terminal-window (keyboard via usb-host HID).
PROFILE ?= headless
MANIFEST_PROFILE_BIN := manifest-$(PROFILE).bin

manifest-profile: sign-tool bootstrap-key
	@echo "=== Building build-manifest tool ==="
	cd $(BUILD_MANIFEST_DIR) && cargo build --release --target $(HOST_TARGET)
	@echo "=== Emitting + signing $(MANIFEST_PROFILE_BIN) (x86_64, --profile $(PROFILE)) ==="
	$(BUILD_MANIFEST) manifest.toml -o $(MANIFEST_PROFILE_BIN) --arch x86_64 --profile $(PROFILE)
	$(SIGN_ELF) $(SIGN_FLAGS) $(MANIFEST_PROFILE_BIN)
	@echo "=== $(MANIFEST_PROFILE_BIN) ready (signed) ==="

manifest-headless:
	$(MAKE) manifest-profile PROFILE=headless

manifest-aarch64: sign-tool bootstrap-key
	@echo "=== Building build-manifest tool ==="
	cd $(BUILD_MANIFEST_DIR) && cargo build --release --target $(HOST_TARGET)
	@echo "=== Emitting + signing manifest-aarch64.bin ==="
	$(BUILD_MANIFEST) manifest.toml -o manifest-aarch64.bin --arch aarch64 --profile $(MANIFEST_PROFILES)
	$(SIGN_ELF) $(SIGN_FLAGS) manifest-aarch64.bin
	@echo "=== manifest-aarch64.bin ready (signed) ==="

manifest-riscv64: sign-tool bootstrap-key
	@echo "=== Building build-manifest tool ==="
	cd $(BUILD_MANIFEST_DIR) && cargo build --release --target $(HOST_TARGET)
	@echo "=== Emitting + signing manifest-riscv64.bin ==="
	$(BUILD_MANIFEST) manifest.toml -o manifest-riscv64.bin --arch riscv64 --profile $(MANIFEST_PROFILES)
	$(SIGN_ELF) $(SIGN_FLAGS) manifest-riscv64.bin
	@echo "=== manifest-riscv64.bin ready (signed) ==="

mkinitrd:
	@echo "=== Building mkinitrd host tool ==="
	cd $(MKINITRD_DIR) && cargo build --release --target $(HOST_TARGET)
	@echo "=== mkinitrd ready ==="

# Builds the gen-bootstrap-key tool (rebuilds only on source change) and
# runs it. The first run in a checkout generates its seed; every later run
# derives the same files from it and leaves a file whose bytes would not
# change untouched, so an unchanged key does not rebuild the kernel.
gen-bootstrap-key:
	@echo "=== Building bootstrap key generator ==="
	cd $(GEN_BOOTSTRAP_KEY_DIR) && cargo build --release --target $(HOST_TARGET)
	$(GEN_BOOTSTRAP_KEY)

# Builds the format-volume host tool. Doesn't run it — invoke
# directly with a disk image path (e.g.,
# `$(FORMAT_VOLUME) disk.img`). Requires gen-bootstrap-key to have
# run at least once (consumes user/key-store-service/dev_piv_secret.bin).
format-volume:
	@echo "=== Building format-volume host tool ==="
	cd $(FORMAT_VOLUME_DIR) && cargo build --release --target $(HOST_TARGET)
	@echo "=== format-volume ready: $(FORMAT_VOLUME) ==="

# Re-bake the JetBrains Mono Regular TTF in assets/fonts/ into the
# antialiased glyph table consumed by user/libgui at compile time. Run
# only when the font, target cell size, or pixel height changes — the
# generated file is checked in. Bake parameters live here as the source
# of truth (the tool's CLI lets you override at the command line).
JBM_PX_HEIGHT := 24
JBM_CELL := 16x32
bake-font:
	@echo "=== Building bake-font host tool ==="
	cd tools/bake-font && cargo build --release --target $(HOST_TARGET)
	@echo "=== Re-baking JetBrains Mono into user/libgui/src/font_jbmono_data.rs ==="
	./tools/bake-font/target/$(HOST_TARGET)/release/bake-font \
	    assets/fonts/JetBrainsMono-Regular.ttf \
	    user/libgui/src/font_jbmono_data.rs \
	    --px $(JBM_PX_HEIGHT) --cell $(JBM_CELL) --const-prefix JBM
	@echo "=== bake-font ready ==="

# The kernel's trust root, bootstrap_pubkey.bin, for this SIGN_MODE. Every
# kernel build and every signing step depends on it, so the kernel always
# trusts the key the same build signs with. software: gen-bootstrap-key.
# yubikey: export the YubiKey's signing public key (no PIN needed), and
# replace the file only when the key differs, so an unchanged key does not
# rebuild the kernel.
ifeq ($(SIGN_MODE),yubikey)
bootstrap-key: sign-tool
	$(SIGN_ELF) --export-pubkey $(BOOTSTRAP_PUBKEY).new
	@if cmp -s $(BOOTSTRAP_PUBKEY).new $(BOOTSTRAP_PUBKEY); then rm -f $(BOOTSTRAP_PUBKEY).new; \
	else mv $(BOOTSTRAP_PUBKEY).new $(BOOTSTRAP_PUBKEY); fi
else
bootstrap-key: gen-bootstrap-key
endif

# Auto-clone Limine if $(LIMINE_DIR) was cleaned or partially nibbled.
# rm -rf before clone defends against the macOS /tmp daily-cleanup case
# that prompted the move out of /tmp: per-file atime cleanup can leave
# the dir present but missing key files (e.g., BOOTX64.EFI gone while
# BOOTAA64.EFI survives), and `git clone` refuses a non-empty target.
$(LIMINE_DIR)/BOOTX64.EFI $(LIMINE_DIR)/BOOTAA64.EFI:
	@echo "=== Fetching Limine $(LIMINE_BRANCH) at $(LIMINE_COMMIT) ==="
	@# An unset HOME puts the cache at /.cache/...; refuse it rather than
	@# create, or rm -rf, a directory at the filesystem root.
	@case "$(LIMINE_DIR)" in /.cache/*) echo "ERROR: HOME is unset, so the Limine cache would be $(LIMINE_DIR). Set HOME, or pass LIMINE_DIR=<dir>."; exit 1;; esac
	rm -rf $(LIMINE_DIR)
	mkdir -p $(LIMINE_DIR)
	git -C $(LIMINE_DIR) init -q
	git -C $(LIMINE_DIR) fetch -q --depth=1 $(LIMINE_REPO) $(LIMINE_COMMIT)
	git -C $(LIMINE_DIR) checkout -q FETCH_HEAD

# Upstream's `limine-binary` branch ships the pre-built EFI stages but
# NOT the compiled macOS host tool `limine` (the `xxx bios-install $(ISO)`
# call at the bottom of `iso:`). The clone includes the single-file
# `limine.c` source; compile it in-place. Depends on BOOTX64.EFI to
# guarantee the clone has run.
$(LIMINE_DIR)/limine: $(LIMINE_DIR)/BOOTX64.EFI
	@echo "=== Building Limine host tool ==="
	$(MAKE) -C $(LIMINE_DIR)

limine: $(LIMINE_DIR)/BOOTX64.EFI $(LIMINE_DIR)/limine

# `iso-dev-piv` produces the same ISO as `iso`, but with
# key-store-service built under `--features dev-piv` (stream A FDE
# end-to-end): it loads SwPivBackend from the bundle gen-bootstrap-key
# wrote, whose signing key is the one the kernel trusts. Approach: build
# that variant first (after the key, which it compiles in), then
# re-invoke `iso` with `--assume-old` so make doesn't clobber it with the
# default cargo build. Software signing always: the bundle holds that key.
iso-dev-piv: gen-bootstrap-key key-store-service-dev-piv format-volume fde-mount sign-tool
	@echo "=== Re-assembling ISO with the --features dev-piv key-store-service ==="
	$(MAKE) --assume-old=key-store-service SIGN_MODE=software iso

iso: kernel $(STAGE_x86_64) init manifest sign-tool limine
	@echo "=== Building ISO (signing mode: $(SIGN_MODE)) ==="
	rm -rf iso_root
	mkdir -p iso_root/boot
	mkdir -p iso_root/boot/limine
	mkdir -p iso_root/EFI/BOOT
	# Copy kernel binary
	cp $(KERNEL) iso_root/boot/cambios_microkernel
	# Copy + sign boot modules (the set must cover limine.conf's
	# module_path lines; order is not load-bearing since ADR-018 step 9).
	# Both scanout drivers are staged; the manifest profile picks one.
	# `default` (QEMU, -device virtio-gpu-pci) spawns scanout-virtio-gpu;
	# `framebuffer-fallback` (bare metal over the GOP framebuffer,
	# `make img-usb PROFILE=framebuffer-fallback`) spawns scanout-limine.
	# A staged module the manifest does not declare is loaded but
	# unspawnable, so carrying both costs nothing but bytes.
	$(foreach c,$(STAGE_x86_64),cp $(ELF_$(c)_x86_64) iso_root/boot/$(c).elf$(NL))
	# ADR-018: init + the signed manifest blob (full reservation set —
	# the step-8 cutover shape). manifest.bin arrives already signed by
	# the `manifest` prerequisite — do NOT re-sign it here (sign-elf
	# appends a trailer; a second pass would stack trailers and break
	# verification).
	cp $(ELF_init_x86_64) iso_root/boot/init.elf
	cp manifest.bin iso_root/boot/manifest.bin
	$(SIGN_ELF) $(SIGN_FLAGS) iso_root/boot/init.elf
	$(foreach c,$(STAGE_x86_64),$(SIGN_ELF) $(SIGN_FLAGS) iso_root/boot/$(c).elf$(NL))
	# Copy Limine config (root + standard location)
	cp limine.conf iso_root/limine.conf
	cp limine.conf iso_root/boot/limine/limine.conf
	# Copy Limine BIOS files
	cp $(LIMINE_DIR)/limine-bios.sys iso_root/boot/limine/
	cp $(LIMINE_DIR)/limine-bios-cd.bin iso_root/boot/limine/
	# Copy Limine UEFI files
	cp $(LIMINE_DIR)/BOOTX64.EFI iso_root/EFI/BOOT/
	cp $(LIMINE_DIR)/BOOTIA32.EFI iso_root/EFI/BOOT/
	# Create ISO
	xorriso -as mkisofs \
		-b boot/limine/limine-bios-cd.bin \
		-no-emul-boot -boot-load-size 4 -boot-info-table \
		--efi-boot EFI/BOOT/BOOTX64.EFI \
		-efi-boot-part --efi-boot-image --protective-msdos-label \
		iso_root -o $(ISO) 2>&1
	# Install Limine BIOS stages
	$(LIMINE_DIR)/limine bios-install $(ISO)
	# iso_root is kept: img-x86 mirrors it into the FAT/USB image. It is
	# rebuilt from scratch at the top of this recipe and removed by clean.
	@echo "=== $(ISO) ready ==="

# Persistent backing file for the virtio-blk device. 64 MiB is enough for
# the Phase 4a.i DiskObjectStore with 4096-slot capacity (~32 MiB used) plus
# room to grow. The image file persists across `make run` invocations, which
# is the whole point — reboot-cycle testing needs the bytes to survive.
DISK_IMG := cambios-disk.img

# Which QEMU bus carries the disk: `virtio` (virtio-blk-pci, served by the
# virtio-blk driver in the `default` manifest profile) or `nvme` (an NVMe
# controller, served by the nvme driver in the bare-metal profiles —
# `make run-img-usb DISK_BUS=nvme PROFILE=headless` is the QEMU rehearsal
# for the Dell 3630's drive).
DISK_BUS ?= virtio
ifeq ($(DISK_BUS),nvme)
DISK_DEVICE_ARGS := -drive file=$(DISK_IMG),if=none,format=raw,id=cambios-disk0 -device nvme,serial=cambios0,drive=cambios-disk0
else
DISK_DEVICE_ARGS := -drive file=$(DISK_IMG),if=none,format=raw,id=cambios-disk0 -device virtio-blk-pci,drive=cambios-disk0
endif
DISK_SIZE_MB := 64

disk-img:
	@if [ ! -f $(DISK_IMG) ]; then \
		echo "=== Creating $(DISK_IMG) ($(DISK_SIZE_MB) MiB) ==="; \
		qemu-img create -f raw $(DISK_IMG) $(DISK_SIZE_MB)M; \
	else \
		echo "=== $(DISK_IMG) already exists; leaving it alone ==="; \
	fi

# `-vga virtio` replaces QEMU's default cirrus VGA with virtio-vga.
# virtio-vga is a virtio-gpu device (vendor 0x1AF4, device 0x1050,
# probed identically to virtio-gpu-pci) plus a VGA compatibility
# mode Limine uses for its boot framebuffer. With default `-vga std`
# + a *separate* `-device virtio-gpu-pci`, the Cocoa window shows
# the primary cirrus adapter — nobody writes to it in Scanout-4.b
# and the window is black. Unifying the adapter means what our
# driver programs (SET_SCANOUT / TRANSFER / FLUSH) is what Cocoa
# displays.
run: iso disk-img
	qemu-system-x86_64 \
		-cpu $(QEMU_CPU_X86) \
		-cdrom $(ISO) \
		-serial mon:stdio \
		-smp 2 \
		-m 4G \
		-netdev user,id=net0 \
		-device virtio-net-pci,netdev=net0 \
		$(DISK_DEVICE_ARGS) \
		-device qemu-xhci,id=xhci0 \
		-device usb-ccid,bus=xhci0.0 \
		-vga virtio \
		-no-reboot

# Filtered `run`: streams kernel output through tools/qemu-run-quiet.py,
# suppressing memory-map / Limine noise and exiting with a status code
# that reflects outcome (0 = success sentinel seen, 1 = panic/exception,
# 2 = hang). Default success sentinel is `cambios> ` (full boot to shell);
# override for pre-shell testing:  make run-quiet SUCCESS="virtio-net ready"
# Keep this QEMU command in sync with `run:` above.
# Liveness assertions for run-quiet: the shell banner alone proved too
# little for months (the policy upcall never answered and every boot
# still "passed"). Every `--require REGEX` must match a serial line
# before the run counts as success; the runner keeps reading after the
# banner until they all do, or the timeout. Default: the wave settled
# with nothing failed, and the compositor bound a display. The second
# one is there because a machine with no display now boots to the
# shell with a headless compositor (ADR-014 § Fallback rules) — right
# for the machine, but this recipe attaches `-vga virtio`, so a boot
# that finds no display here is a regression (the 2026-10-31
# "every driver reports no device" shape) and must not pass. The third
# is the kernel admitting the scanout driver to the rendering-limb
# cluster (ADR-027), which takes the compositor's create, the driver's
# Principal named for the role, and the driver's join: the cluster was
# refused at every boot from 2026-09-15 to 2026-12-15 and the only sign
# was a line saying the compositor would continue without it. CI adds
# the enforcement counters via EXTRA_REQUIRES (see
# .github/workflows/boot-smoke.yml).
RUN_QUIET_REQUIRES ?= --require 'boot wave settled: [0-9]+ ready, 0 spawn-failed, 0 dep-failed' \
	--require 'COMPOSITOR\] display connected: [0-9]+x[0-9]+' \
	--require '\[ClusterJoin\] pid=[0-9]+ cluster=0x[0-9a-f]+ role=Scanout'
EXTRA_REQUIRES ?=

run-quiet: iso disk-img
	python3 tools/qemu-run-quiet.py \
		$(if $(TIMEOUT),--timeout $(TIMEOUT),) \
		$(if $(SUCCESS),--success "$(SUCCESS)",) \
		$(RUN_QUIET_REQUIRES) $(EXTRA_REQUIRES) \
		-- qemu-system-x86_64 \
			$(if $(QEMU_ACCEL_X86),-accel $(QEMU_ACCEL_X86),) \
			-cpu $(QEMU_CPU_X86) \
			-cdrom $(ISO) \
			-serial mon:stdio \
			-smp $(QEMU_SMP_X86) \
			-m 4G \
			-netdev user,id=net0 \
			-device virtio-net-pci,netdev=net0 \
			$(DISK_DEVICE_ARGS) \
			-device qemu-xhci,id=xhci0 \
			-device usb-ccid,bus=xhci0.0 \
			-vga virtio \
			$(QEMU_DISPLAY) \
			-no-reboot

# Regression probe run (user/regression-probe): the x86_64 QEMU image with
# the `regress` profile's manifest row added, so init spawns the probe in
# the boot wave. It reruns the reproductions of fixed kernel findings from
# ring 3. Passes when the probe reports no failed stage, audit-tail prints
# the records of the two refusals the probe's denial-record stage provokes
# (a receive on endpoint 41, a spawn: syscall 25), and the kernel's
# `[sched]` line (x86_64 only, tick 2000) shows the reaper kept up with the
# probe's post-wave deaths: pending and high-water at most 1 on both CPUs
# (run-quiet boots -smp 2, hence two tuples; ADR-034 § Open Problems names
# a high-water above 1 as a reaper vehicle that stopped running). The same
# line must show no scheduler entry refused for running off its task's
# kernel stack, on either CPU (ADR-001 § Task Migration: with masking
# intact none is expected; a CPU whose count could not be read prints
# u64::MAX and fails the requirement).
# aarch64 / riscv64: `make run-regress-aarch64` and `make run-regress-riscv64`
# (beside each architecture's run-quiet target) require
# REGRESS_REQUIRES_COMMON only, because the `[sched]` line is not printed
# there.
# Deferred: the two `[sched]` requirements (reaper, off-stack entries) on
# aarch64 and riscv64.
# Why: only the x86_64 kernel prints the `[sched]` line they read.
# Revisit when: a `[sched]` line appears in a `make run-quiet-aarch64` log.
REGRESS_REQUIRES_COMMON := --require '\[REGRESS\] done: [0-9]+ pass, 0 fail' \
	--require 'cap\.denied pid=[0-9]+ endpoint=41 ' \
	--require 'enforce\.syscall_denied pid=[0-9]+ syscall=25 '
REGRESS_REQUIRES := $(REGRESS_REQUIRES_COMMON) \
	--require 'reaper \(passes, last pass tick, pending, high-water\)/cpu \[\([0-9]+, [0-9]+, [01], [01]\), \([0-9]+, [0-9]+, [01], [01]\)\]' \
	--require 'off-stack entries/cpu \[0, 0\]'

run-regress:
	$(MAKE) run-quiet MANIFEST_PROFILES=default,regress TIMEOUT=$(or $(TIMEOUT),120) \
		EXTRA_REQUIRES="$(REGRESS_REQUIRES) $(EXTRA_REQUIRES)"

# Quiet run under `--features dev-piv` — the stream A FDE end-to-end
# smoke test. Formats the disk image with a fresh signed volume
# header (idempotent under a constant master via --master-key-hex
# would be possible, but the default random master is what matches
# production semantics). Boots; fde-mount unwraps the master key
# via SwPivBackend; SYS_INSTALL_MASTER_KEY installs
# EncryptedBlockDevice<VirtioBlkDevice> as OBJECT_STORE; substrate
# now lives on XTS-AES-256. Success sentinel default
# `cambios> ` indicates the boot reached the shell.
run-quiet-dev-piv: iso-dev-piv disk-img
	@echo "=== Zeroing substrate superblock (LBA 4) for fresh-wrap detection ==="
	@# format-volume randomizes the master key each invocation, so any
	@# substrate state at LBA 4+ from a prior boot decrypts to garbage
	@# under the new master — kernel's open_strict refuses (correct
	@# wrong-master behavior, see A-v.d.4 design). Smoke test wants the
	@# fresh-wrap → format() path each run, so we zero just LBA 4 (the
	@# substrate's SUPERBLOCK_LBA after the FDE_SUBSTRATE_LBA_OFFSET = 4
	@# shift) to force the kernel's `is_fresh_wrap` check to fire.
	@# Leaves LBA 5+ untouched; persistence semantics are unchanged when
	@# the master is held stable (e.g., via --master-key-hex).
	dd if=/dev/zero of=$(DISK_IMG) bs=4096 count=1 seek=4 conv=notrunc status=none
	@echo "=== Formatting cambios-disk.img with fresh signed FDE header ==="
	$(FORMAT_VOLUME) $(DISK_IMG)
	python3 tools/qemu-run-quiet.py \
		$(if $(TIMEOUT),--timeout $(TIMEOUT),) \
		$(if $(SUCCESS),--success "$(SUCCESS)",) \
		-- qemu-system-x86_64 \
			-cpu $(QEMU_CPU_X86) \
			-cdrom $(ISO) \
			-serial mon:stdio \
			-smp 2 \
			-m 4G \
			-netdev user,id=net0 \
			-device virtio-net-pci,netdev=net0 \
			$(DISK_DEVICE_ARGS) \
			-device qemu-xhci,id=xhci0 \
			-device usb-ccid,bus=xhci0.0 \
			-vga virtio \
			-no-reboot

# Same as `run`, plus a graphical QEMU window so compositor / scanout
# output is visible; `run` stays headless (serial-only) for CI and
# text-mode work. The window backend is QEMU_GUI_DISPLAY (cocoa on a
# macOS host, gtk elsewhere); for a remote session pass
# `QEMU_GUI_DISPLAY="vnc=:0"` and connect with a VNC viewer.
run-gui: iso disk-img
	qemu-system-x86_64 \
		-cpu $(QEMU_CPU_X86) \
		-cdrom $(ISO) \
		-serial mon:stdio \
		-smp 2 \
		-m 4G \
		-netdev user,id=net0 \
		-device virtio-net-pci,netdev=net0 \
		$(DISK_DEVICE_ARGS) \
		-device virtio-keyboard-pci \
		-device virtio-mouse-pci \
		-device qemu-xhci,id=xhci0 \
		-device usb-ccid,bus=xhci0.0 \
		-vga virtio \
		-no-reboot \
		-display $(QEMU_GUI_DISPLAY)

run-uefi: iso
	@mkdir -p $(STAGE_DIR) && cp $(EFI_VARS_X86) $(EFI_VARS_RUN_X86)
	qemu-system-x86_64 \
		-cpu $(QEMU_CPU_X86) \
		-cdrom $(ISO) \
		-drive if=pflash,format=raw,readonly=on,file=$(EFI_FW_X86) \
		-drive if=pflash,format=raw,file=$(EFI_VARS_RUN_X86) \
		-serial mon:stdio \
		-m 4G \
		-no-reboot

# x86_64 FAT32 UEFI image — for USB boot on bare-metal x86_64 hardware.
# Usage: make img-x86 && sudo dd if=cambios-x86.img of=/dev/diskN bs=1M
IMG_X86 := cambios-x86.img

img-x86: iso manifest-profile
	@echo "=== Building x86_64 FAT boot image from iso_root (signing mode: $(SIGN_MODE)) ==="
	# The FAT image is the ISO's staging tree verbatim (kernel, every
	# signed module, init, Limine UEFI/BIOS files, limine.conf), so the
	# USB stick and the ISO can never drift apart — with ONE swap: the
	# manifest is the `$(PROFILE)` profile (default `headless`). Bare metal has no virtio-gpu,
	# and with the default manifest the compositor's scanout handshake
	# never completes and init's wave stalls before the shell. The GUI
	# modules are staged regardless (undeclared modules are registered
	# but unspawnable); `PROFILE=framebuffer-fallback` swaps in the
	# manifest that spawns scanout-limine + compositor + terminal-window.
	rm -f $(IMG_X86)
	dd if=/dev/zero of=$(IMG_X86) bs=1M count=64
	mformat -i $(IMG_X86) -F ::
	mcopy -s -i $(IMG_X86) iso_root/EFI iso_root/boot iso_root/limine.conf ::/
	mcopy -o -i $(IMG_X86) $(MANIFEST_PROFILE_BIN) ::/boot/manifest.bin
	# Second swap, headless only: the shell built as the input consumer
	# (`headless-input`), signed, replacing the ISO's plain shell in the
	# image. iso_root keeps the plain one so the ISO never carries it.
	if [ "$(PROFILE)" = "headless" ]; then \
		$(MAKE) shell SHELL_FEATURES=headless-input && \
		mkdir -p $(STAGE_DIR) && \
		cp $(ELF_shell_x86_64) $(STAGE_DIR)/shell-headless-signed.elf && \
		$(SIGN_ELF) $(SIGN_FLAGS) $(STAGE_DIR)/shell-headless-signed.elf && \
		mcopy -o -i $(IMG_X86) $(STAGE_DIR)/shell-headless-signed.elf ::/boot/shell.elf; \
	fi
	@echo "=== $(IMG_X86) ready ($(PROFILE) manifest) ==="
	@echo "To write to USB: make usb DEVICE=/dev/diskN  (or: sudo dd if=$(IMG_X86) of=/dev/diskN bs=1M)"

# UEFI firmware: the edk2 images QEMU itself ships, looked up where
# Homebrew (Apple Silicon, then Intel) and a QEMU installed under /usr or
# /usr/local put them. QEMU 10.x requires pflash loading (not -bios) per
# its firmware/*.json descriptors. aarch64 also finds the Debian/Ubuntu
# `qemu-efi-aarch64` package's image (EFI_FW_AARCH64, below). An x86_64
# distribution package (ovmf) needs EFI_FW_X86 + EFI_VARS_X86 (a matching
# code/vars pair) set by hand; `make check-env` prints what this lookup
# finds.
#
# Deferred: a lookup for x86_64 distribution firmware packages.
# Why: their code/vars file names and pairings differ per distribution,
# and none has booted this tree, so a list here would be a guess.
# Revisit when: a Linux host boots `make run-uefi` with firmware from a
# distribution package.
EFI_FW_DIRS := /opt/homebrew/Cellar/qemu /usr/local/Cellar/qemu /usr/local/share/qemu /usr/share/qemu
efi_fw = $(shell find $(EFI_FW_DIRS) -name '$(1)' 2>/dev/null | head -1)
EFI_FW_X86 ?= $(call efi_fw,edk2-x86_64-code.fd)
EFI_VARS_X86 ?= $(call efi_fw,edk2-i386-vars.fd)
# The writable copy a UEFI run boots with, fresh for each run, so a run
# starts from the firmware's shipped variables, not the last run's.
EFI_VARS_RUN_X86 := $(STAGE_DIR)/efivars-x86_64.fd

# Test x86_64 FAT image in QEMU UEFI (validates the image before writing to USB)
run-img-x86: img-x86
	@mkdir -p $(STAGE_DIR) && cp $(EFI_VARS_X86) $(EFI_VARS_RUN_X86)
	qemu-system-x86_64 \
		-cpu $(QEMU_CPU_X86) \
		-drive file=$(IMG_X86),format=raw \
		-drive if=pflash,format=raw,readonly=on,file=$(EFI_FW_X86) \
		-drive if=pflash,format=raw,file=$(EFI_VARS_RUN_X86) \
		-serial mon:stdio \
		-smp 2 \
		-m 4G \
		-netdev user,id=net0 \
		-device virtio-net-pci,netdev=net0 \
		-no-reboot

# ============================================================================
# USB boot image (GPT-partitioned, UEFI-bootable)
# ============================================================================
#
# Builds a GPT-partitioned disk image with a single EFI System Partition
# (ESP) containing all kernel + signed user-space modules. Suitable for
# `dd`-ing to a USB stick and booting on bare-metal UEFI systems.
#
# Layout:
#   LBA 0:        Protective MBR (created by sgdisk)
#   LBA 1:        Primary GPT header
#   LBA 2..33:    Primary GPT partition table
#   LBA 2048:     ESP partition start (FAT32, type C12A7328-...)
#   LBA -33..-1:  Backup GPT (header + table)
#
# Requires sgdisk (gptfdisk). Install via: brew install gptfdisk
#
# Usage:
#   make img-usb               # Build the image
#   make run-img-usb           # Test in QEMU UEFI
#   make usb DEVICE=/dev/diskN # Write to USB (with confirmation)
#   make verify-usb DEVICE=/dev/diskN # Read back and compare

IMG_USB := cambios-usb.img
IMG_USB_SIZE_MB := 96
ESP_SIZE_MB := 64

img-usb: img-x86
	@command -v sgdisk >/dev/null 2>&1 || { \
		echo "ERROR: sgdisk not found. Install with: brew install gptfdisk"; \
		exit 1; \
	}
	@echo "=== Building GPT-partitioned USB image ==="
	rm -f $(IMG_USB)
	# Create blank disk image
	dd if=/dev/zero of=$(IMG_USB) bs=1M count=$(IMG_USB_SIZE_MB) status=none
	# Create GPT with a single ESP partition starting at LBA 2048 (1 MiB).
	# Partition type C12A7328-F81F-11D2-BA4B-00A0C93EC93B = EFI System Partition.
	sgdisk --clear \
		--new=1:2048:+$(ESP_SIZE_MB)M \
		--typecode=1:EF00 \
		--change-name=1:"CambiOS ESP" \
		$(IMG_USB) >/dev/null
	# Embed the FAT32 ESP image at LBA 2048 (offset = 2048 * 512 = 1 MiB).
	dd if=$(IMG_X86) of=$(IMG_USB) bs=1M seek=1 conv=notrunc status=none
	@echo "=== $(IMG_USB) ready ($(IMG_USB_SIZE_MB) MiB, GPT + FAT32 ESP) ==="
	@echo "Test in QEMU:    make run-img-usb"
	@echo "Write to USB:    make usb DEVICE=/dev/diskN"

# Test the GPT image in QEMU UEFI (validates before writing to USB)
run-img-usb: img-usb disk-img
	@mkdir -p $(STAGE_DIR) && cp $(EFI_VARS_X86) $(EFI_VARS_RUN_X86)
	qemu-system-x86_64 \
		-cpu $(QEMU_CPU_X86) \
		-drive file=$(IMG_USB),format=raw \
		-drive if=pflash,format=raw,readonly=on,file=$(EFI_FW_X86) \
		-drive if=pflash,format=raw,file=$(EFI_VARS_RUN_X86) \
		-serial mon:stdio \
		-smp 2 \
		-m 4G \
		-netdev user,id=net0 \
		-device virtio-net-pci,netdev=net0 \
		$(DISK_DEVICE_ARGS) \
		-no-reboot

# Write the GPT image to a USB stick (with safety prompt).
# Usage: make usb DEVICE=/dev/diskN
usb: img-usb
	@if [ -z "$(DEVICE)" ]; then \
		echo "ERROR: specify the target device:"; \
		echo "  make usb DEVICE=/dev/diskN"; \
		echo ""; \
		echo "Available external disks:"; \
		diskutil list external 2>/dev/null || diskutil list; \
		exit 1; \
	fi
	@if [ ! -b "$(DEVICE)" ] && [ ! -c "$(DEVICE)" ]; then \
		echo "ERROR: $(DEVICE) is not a block/character device"; \
		exit 1; \
	fi
	@echo ""
	@echo "============================================================"
	@echo "  WARNING: This will OVERWRITE all data on $(DEVICE)"
	@echo "============================================================"
	@diskutil info $(DEVICE) 2>/dev/null | grep -E "(Device.*Identifier|Media Name|Disk Size|Protocol)" || true
	@echo ""
	@printf "Type 'yes' to continue: "
	@read confirm && [ "$$confirm" = "yes" ] || { echo "Aborted."; exit 1; }
	@echo "Unmounting $(DEVICE)..."
	@diskutil unmountDisk $(DEVICE) 2>/dev/null || true
	@echo "Writing $(IMG_USB) to $(DEVICE) (this may take a minute)..."
	sudo dd if=$(IMG_USB) of=$(DEVICE) bs=1M
	sync
	# The image's GPT backup header sits at the $(IMG_USB_SIZE_MB) MiB mark.
	# A real stick is larger, so after dd the backup header is not in the
	# device's last sector — a layout some firmware (Dell UEFI, observed
	# 2026-10-22 on a Precision 3630) treats as a corrupt GPT and silently
	# refuses to list as a boot device. QEMU's edk2 tolerated it because
	# the virtual disk was exactly image-sized. Relocate the backup
	# header + table to the end of the actual device (`sgdisk -e`) and
	# re-verify the table before ejecting.
	@echo "Relocating the GPT backup header to the end of $(DEVICE)..."
	sudo sgdisk -e $(DEVICE)
	sync
	sudo sgdisk -v $(DEVICE)
	@echo "Ejecting $(DEVICE)..."
	@diskutil eject $(DEVICE) 2>/dev/null || true
	@echo ""
	@echo "✓ USB ready. Boot the target machine from this device."

# Verify a USB stick by reading it back and comparing to the source image.
# Usage: make verify-usb DEVICE=/dev/diskN
verify-usb:
	@if [ -z "$(DEVICE)" ]; then \
		echo "ERROR: specify the device: make verify-usb DEVICE=/dev/diskN"; \
		exit 1; \
	fi
	@if [ ! -f $(IMG_USB) ]; then \
		echo "ERROR: $(IMG_USB) not found. Run 'make img-usb' first."; \
		exit 1; \
	fi
	@echo "Reading the ESP ($(ESP_SIZE_MB) MiB at +1 MiB) from $(DEVICE)..."
	@diskutil unmountDisk $(DEVICE) 2>/dev/null || true
	# ESP payload only (1 MiB .. 1 + ESP_SIZE_MB MiB): `make usb` relocates
	# the GPT backup header to the end of the device, which rewrites the
	# primary header's backup pointer + CRC in sector 1, so a whole-image
	# compare would always fail on a correctly written stick. The partition
	# table itself is checked by `sgdisk -v` below.
	# Only the read of the raw device needs root; the readback file is
	# written by an unprivileged dd on the far side of the pipe so the
	# user owns it and the cleanup below can remove it.
	mkdir -p $(STAGE_DIR)
	sudo dd if=$(DEVICE) bs=1M skip=1 count=$(ESP_SIZE_MB) status=none \
		| dd of=$(STAGE_DIR)/usb-readback.img bs=1M status=none
	dd if=$(IMG_USB) of=$(STAGE_DIR)/usb-expected.img bs=1M skip=1 count=$(ESP_SIZE_MB) status=none
	sudo sgdisk -v $(DEVICE)
	@echo "Comparing to $(IMG_USB)..."
	@if cmp -s $(STAGE_DIR)/usb-readback.img $(STAGE_DIR)/usb-expected.img; then \
		echo "✓ USB ESP matches source image (verified $(ESP_SIZE_MB) MiB)"; \
		rm -f $(STAGE_DIR)/usb-readback.img $(STAGE_DIR)/usb-expected.img; \
	else \
		echo "✗ MISMATCH: USB does not match $(IMG_USB)"; \
		echo "  Readback saved to $(STAGE_DIR)/usb-readback.img for inspection"; \
		exit 1; \
	fi

# Kernel unit tests on the host (TEST_TARGET, see the host-triples block).
#
# A macOS host links the test binary as Mach-O; CI links it as ELF. The
# two formats disagree about symbol names: a `#[no_mangle]` Rust symbol is
# `_name` in Mach-O and `name` in ELF, where an assembly label is `name`
# in both. A duplicate or missing symbol can therefore link here and fail
# in CI (`resched_isr_stub`, repaired in 6f3c914). So on a macOS host `make test`
# also links the test binary as ELF without running it (`check-elf-link`:
# the toolchain's own lld and static musl, no system linker or libraries).
# That link is x86_64, so an Apple Silicon Mac also compiles the x86_64
# backend's tests, which its native run does not.
test:
	RUST_MIN_STACK=8388608 cargo test --lib --target $(TEST_TARGET)
	$(if $(findstring apple-darwin,$(HOST_TARGET)),$(MAKE) --no-print-directory check-elf-link,@true)

ELF_LINK_TARGET := x86_64-unknown-linux-musl
check-elf-link:
	@echo "=== Linking the unit tests as ELF ($(ELF_LINK_TARGET), not run) ==="
	CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C linker=rust-lld -C link-self-contained=yes" \
		cargo test --lib --no-run --target $(ELF_LINK_TARGET)

# What this machine has and lacks for building, testing and booting
# CambiOS: toolchain, targets, host tools, emulator, firmware, hooks.
# Exit 0 when everything `make check-all` + `make test` need is present.
check-env:
	@python3 tools/check-env.py

# =============================================================================
# make verify — run Kani formal-verification proofs.
#
# Proofs live in `verification/<crate>/` and reuse kernel source via
# `#[path]` includes (no copy, no fork). Kani uses its own bundled
# nightly toolchain, so this works regardless of `rust-toolchain.toml`.
#
# Run after any change to a proven module. A proof failure means the property
# no longer holds — investigate before committing.
#
# `verify` is an alias for `verify-all`, which is the single canonical list of
# proof crates (defined below alongside the per-crate `verify-<crate>` targets).
# Keeping one list prevents the drift that previously left `dtb-proofs` out of
# the aggregate and a stale 4-crate enumeration here.
# =============================================================================
.PHONY: verify
verify: verify-all

# =============================================================================
# make stats — derive canonical counts from source code.
#
# CLAUDE.md and STATUS.md must not hardcode these numbers; they drift
# silently and become load-bearing lies. Run this target when a count
# actually matters. Intentionally cheap (no full build required for
# syscall/LOC counts; test count uses `--list` which only needs compiled
# test binaries).
# =============================================================================
.PHONY: stats
# Host triple used to enumerate --lib tests in `make stats`: the one
# `make test` builds for. The count includes the tests of that triple's
# architecture backend, so an Apple Silicon Mac and x86_64 CI report
# different totals; set STATS_TEST_TARGET to compare like with like.
STATS_TEST_TARGET ?= $(TEST_TARGET)

stats:
	@echo "=== CambiOS stats (derived from source) ==="
	@printf "Syscalls:        "
	@sed -n '/^pub enum SyscallNumber/,/^}/p' cambios-abi/src/lib.rs | grep -Ec '^[[:space:]]+[A-Z][A-Za-z]+ = [0-9]+,'
	@printf "Kernel .rs:      "
	@find src -name '*.rs' | wc -l | tr -d ' '
	@printf "Userspace .rs:   "
	@find user -name '*.rs' -not -path '*/target/*' | wc -l | tr -d ' '
	@printf "Kani harnesses:  "
	@grep -rh --include='*.rs' --exclude-dir=target '#\[kani::proof\]' verification 2>/dev/null | grep -vc '^[[:space:]]*//' || true
	@printf "Tests (lib):     "
	@RUST_MIN_STACK=8388608 cargo test --lib --target $(STATS_TEST_TARGET) -- --list 2>/dev/null | awk '/^[0-9]+ tests?,/ {print $$1; found=1; exit} END {if (!found) print "(build first: make test)"}'

# Generate machine-readable symbol index for AI-assisted development.
# Output: .symbols (gitignored). Read by Claude Code at session start
# to avoid repeated grep calls for symbol locations and line numbers.
symbols:
	python3 tools/gen-symbols.py

# Verify ADR cross-references and regenerate docs/adr/INDEX.md.
# Exit nonzero if any ADR references a missing or superseded ADR, or
# if two ADRs share a number. Run after any ADR edit or addition.
check-adrs:
	python3 tools/check-adrs.py

# Allocate the next ADR number and scaffold its file. The next number is derived
# from the actual docs/adr/*.md files (max + 1) so it is never eyeballed; the
# duplicate-number guard in check-adrs.py is the backstop. Usage:
#   make new-adr TITLE="Native App Framework"
new-adr:
	@test -n "$(TITLE)" || { echo 'usage: make new-adr TITLE="Title of the decision"'; exit 1; }
	python3 tools/new-adr.py "$(TITLE)"

# Verify source line-refs in docs resolve to live code (anti-drift / anti-hallucination).
# Catches the HD-01 class: an ASSUMPTIONS.md row citing a source line that has moved
# or a symbol that no longer sits there. Don't-grow-the-baseline gate; baseline in
# tools/check-doc-refs-baseline.txt, refresh with `make update-doc-refs-baseline`.
check-doc-refs:
	python3 tools/check-doc-refs.py

update-doc-refs-baseline:
	python3 tools/check-doc-refs.py --update-baseline

# Every file that has to repeat part of a build list (the toolchain file,
# the cargo config, the CI workflows, the Limine configs, workspace.exclude,
# the manifest's tags) agrees with the "Build lists" section at the top of
# this file. No baseline: a disagreement is fixed. See tools/check-lists.py.
check-lists:
	python3 tools/check-lists.py

# Regenerate docs/generated/audit-taxonomy.md from the canonical audit event
# taxonomy in cambios-abi (the `audit_taxonomy!` macro). The doc is rendered
# from the `TAXONOMY` const slice — never hand-edited. ADR-007 carries the
# categories and rationale; this generated file carries the enumeration.
audit-taxonomy:
	@mkdir -p docs/generated
	( cd tools/gen-audit-taxonomy && cargo run --release -q ) > $(CURDIR)/docs/generated/audit-taxonomy.md
	@echo "=== regenerated docs/generated/audit-taxonomy.md ==="

# Verify docs/generated/audit-taxonomy.md is in sync with cambios-abi.
# Regenerates to a temp file and diffs against the committed copy; fails if
# stale. Same generate-and-verify shape as check-adrs -> INDEX.md. Run after
# any audit-taxonomy change (and in the commit gate).
check-audit-taxonomy:
	@tmp=$$(mktemp); \
	( cd tools/gen-audit-taxonomy && cargo run --release -q ) > $$tmp 2>/dev/null; \
	if diff -u docs/generated/audit-taxonomy.md $$tmp >/dev/null; then \
		rm -f $$tmp; echo "=== audit-taxonomy.md in sync ==="; \
	else \
		echo "ERROR: docs/generated/audit-taxonomy.md is stale — run 'make audit-taxonomy'"; \
		diff -u docs/generated/audit-taxonomy.md $$tmp || true; rm -f $$tmp; exit 1; \
	fi

# Mirror kernel ADRs to the cambios-site repo. Reads tools/sync-to-site.toml
# for the slug map (kernel ADR stem -> site URL slug) and cross-doc reference
# maps. Idempotent: re-running on a synced state writes nothing. Override
# the site path with CAMBIOS_SITE_DIR or the script's --site-dir flag; the
# default in the toml assumes a sibling layout.
sync-site:
	python3 tools/sync-to-site.py

# Dry-run companion to `sync-site`: prints the would-update / would-create
# plan and writes nothing. Useful as a pre-commit sanity check, and as the
# smoke test after editing tools/sync-to-site.toml.
sync-site-check:
	python3 tools/sync-to-site.py --check

# Enforce STATUS.md commit-isolation (see tools/check-index-isolation.py).
# Rejects commits that bundle a structural STATUS.md change (> 20 lines
# changed) with any *.rs source file. Small Post-Change Review Step 8 row
# updates are unaffected. Wired into .githooks/pre-commit; also runnable
# manually via `make check-index-isolation`. Rationale: 2026-04-21 Tree v0
# incident — parallel sessions both touched STATUS.md and one bundled the
# other's restructure into a feature commit, requiring soft-reset + split.
check-index-isolation:
	@python3 tools/check-index-isolation.py

# Enforce that paths deleted from git stay deleted on disk (see
# tools/check-banned-paths.py and tools/banned-paths.txt). A `git rm
# --cached`, conflict-resolved merge, or cross-clone cherry-pick can
# leave a file in the working tree after the deletion commit lands;
# this lint catches the divergence at the commit boundary. Wired into
# .githooks/pre-commit; also runnable as `make check-banned-paths`.
# Rationale: 2026-04-21 third-strike recurrence — user/hello-riscv64.S
# and user/user-riscv64.ld survived afc4b11's deletion on disk and sat
# untracked for two days before a rebase surfaced them.
check-banned-paths:
	@python3 tools/check-banned-paths.py

# No commit carries a bootstrap key (identity.md § The Bootstrap
# Principal): fails when git tracks a file named like a gen-bootstrap-key
# output or one that begins with the CKEY or DPIV magic. The default kernel
# trusted a committed public key whose secret was a seed in this file until
# 2026-12-16. Wired into .githooks/pre-commit and CI.
check-tracked-keys:
	@python3 tools/check-tracked-keys.py

# Surface every new (crate, version) pair pulled into Cargo.lock by this
# commit (or, when run between commits, since HEAD). Advisory — does not
# block. The point is visibility: build.rs and proc macros run with full
# host privileges before any signature is checked, so a poisoned
# transitive dep is the highest-yield supply-chain attack on a Rust
# project. T-1 in docs/threat-model.md. Wired into .githooks/pre-commit;
# also runnable as `make check-lockfile`.
check-lockfile:
	@python3 tools/check-lockfile-additions.py

# STATUS.md freshness gate — warn (advisory only) when the file's
# `last_synced_to_code:` is more than 7 days behind today. Fires on
# pre-commit so per-landing increments stay cheaper than the catch-up
# sync that recovers from prolonged drift. Tightens to a hard block
# (exit 1) once the warn cycle proves it does not change behavior;
# see tools/check-status-freshness.py for the trigger and rationale.
check-status-freshness:
	@python3 tools/check-status-freshness.py

# Pre-edit audit for a file. Run before the first Edit on any file per
# session — especially under parallel-thread development. Surfaces
# uncommitted changes (HEAD commit, status, full diff) so the caller
# can distinguish "mine" (proceed) from "parallel session" (stop, ask
# the user to commit first). File-scoped `git add <file>` doesn't
# protect against within-file multi-authorship; this gate catches it
# at edit time. See CLAUDE.md § Stop-and-Ask Gate "Pre-edit audit"
# bullet and tools/claude-preflight.py.
# Usage: make claude-preflight FILE=<path>
claude-preflight:
	@test -n "$(FILE)" || { echo "usage: make claude-preflight FILE=<path>" >&2; exit 1; }
	@python3 tools/claude-preflight.py "$(FILE)"

# Delete a tracked file, or a directory of them, in a Claude session:
# `git rm`, plus a deletion record in the conversation's edit log. The
# pre-push edit-window gate reads that record; a deletion made with
# `git rm` alone has none, and the gate refuses the commit's push when
# no session ever edited the file. FILE is relative to this checkout,
# or absolute for a file in another worktree. See tools/claude-rm.py.
# Usage: make claude-rm FILE=<path>
claude-rm:
	@test -n "$(FILE)" || { echo "usage: make claude-rm FILE=<path>" >&2; exit 1; }
	@python3 tools/claude-rm.py "$(FILE)"

# Install the tracked pre-commit hook by pointing core.hooksPath at
# .githooks/. Run once per clone. Future hook changes propagate via
# `git pull` — no re-install needed. See .githooks/pre-commit.
#
# The target checks its own work: the setting reads back as .githooks and
# every tracked hook is executable. A clone whose hooksPath pointed at a
# stale copy ran one lint for months while the tracked hooks ran none.
install-hooks:
	@git config core.hooksPath .githooks
	@test "$$(git config --get core.hooksPath)" = ".githooks" || { echo "install-hooks: core.hooksPath did not take" >&2; exit 1; }
	@for h in .githooks/*; do test -x "$$h" || { echo "install-hooks: $$h is not executable (chmod +x $$h)" >&2; exit 1; }; done
	@echo "=== core.hooksPath -> .githooks; active hooks: $$(ls .githooks | tr '\n' ' ')==="

# Developer Certificate of Origin sign-off on every commit in a range
# (the commit-msg hook checks one commit at a time; CI checks the range
# a pull request adds). Usage: make check-dco RANGE=origin/main..HEAD
check-dco:
	@test -n "$(RANGE)" || { echo 'usage: make check-dco RANGE=<base>..<head>' >&2; exit 1; }
	python3 tools/check-dco.py --range "$(RANGE)"

# Enforce CLAUDE.md Development Convention 9 (every deferral is a
# conscious deferral). Scans kernel source + design docs for deferral
# tokens (TODO/FIXME/eventually/placeholder/TBD/for-now/etc.) and flags
# any without a Revisit when: / Replace when: / named-concept trigger
# within 3 lines. Baseline exemptions in tools/check-deferrals-baseline.txt.
# The goal is to not grow the baseline; don't treat clearing it as a
# session-end imperative. Exits nonzero on new violations.
check-deferrals:
	python3 tools/check-deferrals.py

# Regenerate the deferrals baseline from scratch. Use when you've
# intentionally added a deferral that carries a real (but unrecognized)
# trigger, or when a legitimate cleanup removed pre-existing entries.
# Review the diff before committing.
update-deferrals-baseline:
	python3 tools/check-deferrals.py --update-baseline

# Enforce CLAUDE.md Development Convention 8 (every numeric bound is
# a conscious bound). Scans src/**/*.rs for `const NAME: <numeric> = …`
# declarations and flags any whose preceding 10 lines don't carry one
# of SCAFFOLDING / ARCHITECTURAL / HARDWARE / TUNING. Baseline
# exemptions in tools/check-assumptions-baseline.txt. The goal is to
# not grow the baseline. Exits nonzero on new violations.
check-assumptions:
	python3 tools/check-assumptions.py

# Regenerate the assumptions baseline from scratch. Use when you've
# intentionally added a tagged bound the lint didn't recognize, or
# when a cleanup removed pre-existing entries. Review the diff.
update-assumptions-baseline:
	python3 tools/check-assumptions.py --update-baseline

# Enforce ADR-021 Phase C — no `.expect()` / `panic!()` /
# `unimplemented!()` / `todo!()` in boot-path init code. Scans a
# curated list of files (src/boot/**/*.rs, src/interrupts/mod.rs,
# arch init modules). Runtime fault handlers are out of scope
# (deferred per ADR-019). Baseline exemptions in
# tools/check-boot-panics-baseline.txt; expected empty after
# 021.B.1-B.3 migrations. Exits nonzero on any new site.
check-boot-panics:
	python3 tools/check-boot-panics.py

# Enforcement fails closed (CLAUDE.md § Formal Verification; ADR-006
# § Divergence 2026-10-28): no new fail-open path, in code or in the
# comment describing it, without a reviewed argument. Scans every Rust
# file in the repository; exempt a structural case with `// FAIL_OPEN_OK:`.
# Baseline at tools/check-fail-open-baseline.txt (expected empty).
check-fail-open:
	python3 tools/check-fail-open.py

# ADR-001 § Task Migration: the sites the migration constraints rely on
# are a fixed list (tools/sched-entry-sites.txt): `note_entry` once in
# each scheduler entry point, and the arch paths that call those entry
# points with interrupts masked. A new or missing site fails, keyed by
# file and enclosing function, not line. No update target, on purpose:
# a site is added by hand after re-reading that section.
check-sched-entries:
	python3 tools/check-sched-entries.py

update-fail-open-baseline:
	python3 tools/check-fail-open.py --update-baseline

# Regenerate the boot-panics baseline. Use only to acknowledge a
# regression you're intentionally accepting — review the diff and
# the justification before committing.
update-boot-panics-baseline:
	python3 tools/check-boot-panics.py --update-baseline

# Enforce CLAUDE.md Development Convention 1: every `unsafe { ... }`
# block must carry a `// SAFETY:` comment in its preceding comment
# block, in every Rust file in the repository except verification/.
# Comment-block-aware scanner; cluster + assignment-continuation
# + attribute-line aware. Baseline at
# tools/check-unsafe-coverage-baseline.txt: empty since 2026-11-27, every
# site in the tree covered. Exits nonzero on any new site.
check-unsafe-coverage:
	python3 tools/check-unsafe-coverage.py

# Regenerate the unsafe-coverage baseline. Use only to acknowledge a
# regression you're intentionally accepting — review the diff and
# the justification before committing.
update-unsafe-coverage-baseline:
	python3 tools/check-unsafe-coverage.py --update-baseline

# AArch64 targets
KERNEL_AARCH64 := target/$(KERNEL_TRIPLE_aarch64)/release/cambios_microkernel
IMG_AARCH64 := cambios-aarch64.img
# QEMU's own edk2 image first; then the -bios image of the Debian/Ubuntu
# `qemu-efi-aarch64` package, which the sandbox image (Ubuntu 24.04,
# QEMU 8.2) boots.
EFI_FW_AARCH64 ?= $(or $(call efi_fw,edk2-aarch64-code.fd),$(wildcard /usr/share/qemu-efi-aarch64/QEMU_EFI.fd))

kernel-aarch64: bootstrap-key
	cargo build --target $(KERNEL_TRIPLE_aarch64) --release

# ADR-041 § 1: the aarch64 kernel binary holds no FP/SIMD instruction
# outside the allow-list in tools/check-aarch64-fpsimd.py (empty until the
# save and restore routines of ADR-041 § 3 land). The soft-float triple is
# the first line of defence; a dependency's inline assembly or a prebuilt
# runtime routine can carry NEON past a target flag without a build error,
# so the binary is what is checked. Fails closed on any word llvm-objdump
# cannot decode. BUILD_GATE_aarch64 runs it as the second line of
# check-aarch64's recipe, so `make check-all` and CI's aarch64 build carry
# it; this target is the stand-alone form. llvm-objdump comes from the
# `llvm-tools` component rust-toolchain.toml pins.
.PHONY: check-aarch64-fpsimd
check-aarch64-fpsimd: kernel-aarch64
	python3 tools/check-aarch64-fpsimd.py $(KERNEL_AARCH64)
BUILD_GATE_aarch64 := python3 tools/check-aarch64-fpsimd.py $(KERNEL_AARCH64)

img-aarch64: kernel-aarch64 init-aarch64 manifest-aarch64 $(addsuffix $(SUFFIX_aarch64),$(STAGE_aarch64)) sign-tool limine
	@echo "=== Building AArch64 FAT boot image (signing mode: $(SIGN_MODE)) ==="
	rm -f $(IMG_AARCH64)
	dd if=/dev/zero of=$(IMG_AARCH64) bs=1M count=64
	mformat -i $(IMG_AARCH64) -F ::
	mmd -i $(IMG_AARCH64) ::/EFI
	mmd -i $(IMG_AARCH64) ::/EFI/BOOT
	mmd -i $(IMG_AARCH64) ::/boot
	mmd -i $(IMG_AARCH64) ::/boot/limine
	mcopy -i $(IMG_AARCH64) $(LIMINE_DIR)/BOOTAA64.EFI ::/EFI/BOOT/BOOTAA64.EFI
	mcopy -i $(IMG_AARCH64) $(KERNEL_AARCH64) ::/boot/cambios_microkernel
	# Copy + sign AArch64 boot modules (the set must cover
	# limine-aarch64.conf's module_path lines; order is not load-bearing
	# since ADR-018 step 9).
	rm -rf $(STAGE_DIR)/aarch64
	mkdir -p $(STAGE_DIR)/aarch64
	$(foreach c,$(STAGE_aarch64),cp $(ELF_$(c)_aarch64) $(STAGE_DIR)/aarch64/$(c)-signed.elf$(NL))
	$(foreach c,$(STAGE_aarch64),$(SIGN_ELF) $(SIGN_FLAGS) $(STAGE_DIR)/aarch64/$(c)-signed.elf$(NL))
	$(foreach c,$(STAGE_aarch64),mcopy -i $(IMG_AARCH64) $(STAGE_DIR)/aarch64/$(c)-signed.elf ::/boot/$(c).elf$(NL))
	# ADR-018 step 8 (commit D): init + the signed manifest blob.
	# manifest-aarch64.bin arrives signed by its prerequisite — do NOT
	# re-sign (stacked ARCSIG trailers break verification). Staged as
	# /boot/manifest.bin so the module name matches MANIFEST_MODULE_NAME.
	cp $(ELF_init_aarch64) $(STAGE_DIR)/aarch64/init-signed.elf
	$(SIGN_ELF) $(SIGN_FLAGS) $(STAGE_DIR)/aarch64/init-signed.elf
	mcopy -i $(IMG_AARCH64) $(STAGE_DIR)/aarch64/init-signed.elf ::/boot/init.elf
	mcopy -i $(IMG_AARCH64) manifest-aarch64.bin ::/boot/manifest.bin
	rm -rf $(STAGE_DIR)/aarch64
	mcopy -i $(IMG_AARCH64) limine-aarch64.conf ::/limine.conf
	mcopy -i $(IMG_AARCH64) limine-aarch64.conf ::/boot/limine/limine.conf
	@echo "=== $(IMG_AARCH64) ready ==="

# Serial-only run (no virtio-gpu device attached). The scanout driver
# finds no device and serves with zero displays; the compositor pairs
# with it and runs headless (ADR-014 § Fallback rules); the boot wave
# settles and the shell comes up on the serial console. This is the
# no-display machine, kept deliberately — `run-aarch64-gui` attaches
# the GPU.
QEMU_ARGS_AARCH64 = \
		-machine virt,gic-version=3 \
		-cpu cortex-a72 \
		-smp 2 \
		-m 4G \
		-serial mon:stdio \
		-display none \
		-device qemu-xhci,id=xhci0 \
		-device usb-ccid,bus=xhci0.0 \
		-no-reboot \
		-bios $(EFI_FW_AARCH64) \
		-drive file=$(IMG_AARCH64),format=raw

# First prerequisite of the aarch64 run targets, so a machine with no
# firmware stops here and not after the build: with EFI_FW_AARCH64 empty,
# `-bios` takes the next flag as its file and QEMU's error names that.
.PHONY: efi-fw-aarch64
efi-fw-aarch64:
	@test -n "$(EFI_FW_AARCH64)" && test -r "$(EFI_FW_AARCH64)" || { \
		echo "ERROR: no aarch64 UEFI firmware (EFI_FW_AARCH64='$(EFI_FW_AARCH64)'). Install QEMU's edk2 image or the qemu-efi-aarch64 package, or set EFI_FW_AARCH64; 'make check-env' prints what the lookup finds."; \
		exit 1; }

run-aarch64: efi-fw-aarch64 img-aarch64
	qemu-system-aarch64 $(QEMU_ARGS_AARCH64)

# `run-aarch64` under tools/qemu-run-quiet.py (exit codes: `run-quiet`,
# above), the boot CI's aarch64 job runs. Both recipes take the machine from
# QEMU_ARGS_AARCH64, so the boot that is checked is the boot a developer
# runs. Beyond the wave settling with nothing failed, the run must show the
# compositor paired with a scanout driver that has no display, and the
# driver joining the rendering-limb cluster: this machine has no GPU on
# purpose, and no other automated boot takes the zero-display path
# (ADR-014 § Fallback rules). The `[sched]` line is x86_64-only, so the
# policy counters CI requires of x86_64 cannot be required here.
RUN_QUIET_REQUIRES_AARCH64 ?= --require 'boot wave settled: [0-9]+ ready, 0 spawn-failed, 0 dep-failed' \
	--require 'COMPOSITOR\] paired with scanout-driver; headless until a display connects' \
	--require '\[ClusterJoin\] pid=[0-9]+ cluster=0x[0-9a-f]+ role=Scanout'

run-quiet-aarch64: efi-fw-aarch64 img-aarch64
	python3 tools/qemu-run-quiet.py \
		$(if $(TIMEOUT),--timeout $(TIMEOUT),) \
		$(if $(SUCCESS),--success "$(SUCCESS)",) \
		$(RUN_QUIET_REQUIRES_AARCH64) $(EXTRA_REQUIRES) \
		-- qemu-system-aarch64 $(QEMU_ARGS_AARCH64)

# Regression probe run on aarch64: run-regress's shape (see it for what
# the probe is and what the required lines show), less the `[sched]` line.
run-regress-aarch64:
	$(MAKE) run-quiet-aarch64 MANIFEST_PROFILES=default,regress TIMEOUT=$(or $(TIMEOUT),180) \
		EXTRA_REQUIRES="$(REGRESS_REQUIRES_COMMON) $(EXTRA_REQUIRES)"

# GUI-on-aarch64 run: attaches virtio-gpu-pci as the scanout carrier and
# virtio-keyboard-pci as an input carrier. The kernel's ECAM enumerator
# (src/pci/mod.rs `mod ecam`) discovers both; scanout-virtio-gpu +
# virtio-input + compositor + worm bind through them. The window
# backend is QEMU_GUI_DISPLAY (see the host-triples block at the top).
run-aarch64-gui: efi-fw-aarch64 img-aarch64
	qemu-system-aarch64 \
		-machine virt,gic-version=3 \
		-cpu cortex-a72 \
		-smp 2 \
		-m 4G \
		-serial mon:stdio \
		-display $(QEMU_GUI_DISPLAY) \
		-device virtio-gpu-pci \
		-device virtio-keyboard-pci \
		-device qemu-xhci,id=xhci0 \
		-device usb-ccid,bus=xhci0.0 \
		-no-reboot \
		-bios $(EFI_FW_AARCH64) \
		-drive file=$(IMG_AARCH64),format=raw

# ---------------------------------------------------------------------------
# RISC-V (riscv64gc) targets — Phase R-N (see docs/adr/013, plan file)
#
# Bootloader model: OpenSBI (M-mode) ships with QEMU via `-bios default`
# and hands control to our kernel in S-mode. The kernel's S-mode boot
# stub (src/boot/riscv.rs — Phase R-1) parses the DTB that OpenSBI
# passes in a1 and populates BootInfo. No Limine on RISC-V.
#
# Per the approved plan, hardware is TBD (CambiOS-designed); development
# target is QEMU `-machine virt` as the canonical standards-compliant
# RISC-V machine (NS16550 UART at 0x10000000, PLIC, CLINT, virtio-mmio).
# ---------------------------------------------------------------------------
KERNEL_RISCV64 := target/riscv64gc-unknown-none-elf/release/cambios_microkernel

kernel-riscv64: bootstrap-key
	cargo build --target riscv64gc-unknown-none-elf --release

# Build + sign all RISC-V boot modules and pack them into the initrd the
# kernel parses at boot (see src/boot/initrd.rs + src/boot/riscv.rs
# /chosen walker). Produces $(INITRD_RISCV64) in the repo root; QEMU
# passes this via `-initrd`.
#
# The display stack and the apps that need it (terminal-window among them)
# build for riscv64 but are not in this initrd: UNSTAGED_riscv64, near the
# top of this file, gives the reason and the trigger. Staging them means
# moving them to STAGE_riscv64 and adding riscv64 to their manifest.toml
# rows.
img-riscv64: init-riscv64 manifest-riscv64 $(addsuffix $(SUFFIX_riscv64),$(STAGE_riscv64)) sign-tool mkinitrd
	@echo "=== Building RISC-V initrd (signing mode: $(SIGN_MODE)) ==="
	rm -rf initrd_root_riscv64
	mkdir -p initrd_root_riscv64
	# ADR-018 step 8: init rides the initrd signed like any module;
	# manifest-riscv64.bin arrives signed by its prerequisite (no
	# re-sign — stacked trailers break verification) and enters the
	# archive under the name MANIFEST_MODULE_NAME expects. Both first.
	cp $(ELF_init_riscv64) initrd_root_riscv64/init.elf
	$(foreach c,$(STAGE_riscv64),cp $(ELF_$(c)_riscv64) initrd_root_riscv64/$(c).elf$(NL))
	$(SIGN_ELF) $(SIGN_FLAGS) initrd_root_riscv64/init.elf
	$(foreach c,$(STAGE_riscv64),$(SIGN_ELF) $(SIGN_FLAGS) initrd_root_riscv64/$(c).elf$(NL))
	# Order is not load-bearing since ADR-018 step 9: init spawns what
	# the manifest names, and the kernel finds each module by name.
	$(MKINITRD) --out $(INITRD_RISCV64) \
		--module manifest.bin=manifest-riscv64.bin \
		--module init=initrd_root_riscv64/init.elf \
		$(foreach c,$(STAGE_riscv64),--module $(c)=initrd_root_riscv64/$(c).elf)
	rm -rf initrd_root_riscv64
	@echo "=== $(INITRD_RISCV64) ready ==="

# Boot the RISC-V kernel in QEMU virt under OpenSBI, with the R-6
# signed boot modules delivered through -initrd.
QEMU_ARGS_RISCV64 = \
		-machine virt \
		-cpu rv64 \
		-smp 2 \
		-m 4G \
		-serial mon:stdio \
		-display none \
		-device qemu-xhci,id=xhci0 \
		-device usb-ccid,bus=xhci0.0 \
		-no-reboot \
		-bios default \
		-kernel $(KERNEL_RISCV64) \
		-initrd $(INITRD_RISCV64)

run-riscv64: kernel-riscv64 img-riscv64
	qemu-system-riscv64 $(QEMU_ARGS_RISCV64)

# `run-riscv64` under tools/qemu-run-quiet.py (exit codes: `run-quiet`,
# above), the boot CI's riscv64 job runs; the machine is QEMU_ARGS_RISCV64
# in both recipes. The display stack is not in the initrd
# (UNSTAGED_riscv64), so the wave settling with nothing failed is the one
# required line; the `[sched]` line is x86_64-only.
RUN_QUIET_REQUIRES_RISCV64 ?= --require 'boot wave settled: [0-9]+ ready, 0 spawn-failed, 0 dep-failed'

run-quiet-riscv64: kernel-riscv64 img-riscv64
	python3 tools/qemu-run-quiet.py \
		$(if $(TIMEOUT),--timeout $(TIMEOUT),) \
		$(if $(SUCCESS),--success "$(SUCCESS)",) \
		$(RUN_QUIET_REQUIRES_RISCV64) $(EXTRA_REQUIRES) \
		-- qemu-system-riscv64 $(QEMU_ARGS_RISCV64)

# Regression probe run on riscv64: run-regress's shape (see it for what
# the probe is and what the required lines show), less the `[sched]` line.
run-regress-riscv64:
	$(MAKE) run-quiet-riscv64 MANIFEST_PROFILES=default,regress TIMEOUT=$(or $(TIMEOUT),180) \
		EXTRA_REQUIRES="$(REGRESS_REQUIRES_COMMON) $(EXTRA_REQUIRES)"

# ---------------------------------------------------------------------------
# Tri-architecture regression gate. Any commit that breaks any arch is
# blocked. Tracks ADR-013's "Tri-Architecture Regression Discipline".
#
# R-6 landed 2026-04-19 — riscv64 now boots to shell end-to-end under
# QEMU virt. check-all is the permanent gate; check-stable is retained
# only as an escape hatch for future temporary backend breakage during
# deep refactors.
#
#   - check-all: x86_64 + aarch64 + riscv64. The gate every commit
#     must pass.
#
#   - check-stable: x86_64 + aarch64 only. Use ONLY when deliberately
#     in the middle of a refactor that intentionally breaks riscv64,
#     and name the fact in the commit message.
#
# The discipline is the same either way — no commits that regress any
# *currently buildable* architecture.
# ---------------------------------------------------------------------------
check-all: $(addprefix check-,$(ARCHES))
	@echo "=== All three architectures build cleanly ==="

check-stable: check-x86_64 check-aarch64
	@echo "=== x86_64 + aarch64 build cleanly (RISC-V intentionally excluded — see Makefile comment) ==="

# One build rule, one clippy rule and one rustdoc rule per architecture, on
# the kernel triple. BUILD_GATE_<arch>, where defined, runs on the built
# binary as the second recipe line (aarch64: check-aarch64-fpsimd); an
# undefined one expands to an empty line, which make skips. check-x86 and
# check-clippy-x86 are the historical names for the x86_64 pair.
define ARCH_GATE_RULES
.PHONY: check-$(1) check-clippy-$(1) check-rustdoc-$(1)
check-$(1): bootstrap-key
	cargo build --target $$(KERNEL_TRIPLE_$(1)) --release
	$$(BUILD_GATE_$(1))
check-clippy-$(1): bootstrap-key
	cargo clippy --target $$(KERNEL_TRIPLE_$(1)) --release --lib --bins -- -D warnings
check-rustdoc-$(1): bootstrap-key
	RUSTDOCFLAGS="-D warnings" cargo doc --target $$(KERNEL_TRIPLE_$(1)) --no-deps --document-private-items --lib --bins
endef
$(foreach a,$(ARCHES),$(eval $(call ARCH_GATE_RULES,$(a))))

check-x86: check-x86_64

# ---------------------------------------------------------------------------
# Tri-arch clippy gate — runs clippy on all three backends so the
# unsafe-discipline denies in Cargo.toml [lints.clippy]
# (multiple_unsafe_ops_per_block, undocumented_unsafe_blocks,
# missing_safety_doc; Dev Convention 1) are enforced on arch-specific code
# too: x86_64 clippy alone never compiles the cfg-gated aarch64/riscv64
# paths, so a per-op violation there would slip through. It lints the kernel
# binary as well as the library (`--bins`: src/microkernel/main.rs, the boot
# path, went unlinted under `--lib` alone and held five multi-op unsafe
# blocks no gate saw), and any warning fails it (`-D warnings`). CI runs
# this per-push; a genuinely-irreducible unsafe block takes a local
# `#[allow(...)]` + rationale.
# ---------------------------------------------------------------------------
check-clippy: $(addprefix check-clippy-,$(ARCHES))
	@echo "=== clippy clean on all three architectures ==="

check-clippy-x86: check-clippy-x86_64

# ---------------------------------------------------------------------------
# Tri-arch rustdoc gate. Builds the documentation of the kernel library
# and the kernel binary on all three backends, private items included,
# with every rustdoc warning an error. What it catches is a doc comment
# that names something that is not there: a link to a function that was
# renamed or removed, a `[text]` in prose that rustdoc reads as a link
# (write it as code), an unclosed `<T>` outside a code span. Tri-arch for
# the reason clippy is: an x86_64 build never sees the doc comments in the
# aarch64 and riscv64 backends, and a link from portable code to an item
# one architecture compiles resolves only there (write that one as code,
# not as a link). The one lint left off is in Cargo.toml [lints.rustdoc],
# with its reason. When it fails, rustdoc's own message names the file,
# the line and the name it could not find.
# ---------------------------------------------------------------------------
check-rustdoc: $(addprefix check-rustdoc-,$(ARCHES))
	@echo "=== rustdoc clean on all three architectures ==="

# ---------------------------------------------------------------------------
# Fuzzing
#
# The fuzz targets build for an x86_64 host triple: the fuzz build
# exercises the x86_64 backend, through its host stand-ins
# (`fuzz_asm_stubs`) for the symbols its `global_asm!` blocks define on
# bare metal. A new assembly symbol the kernel references needs a
# stand-in there, or every fuzz target fails to link (`make fuzz-build`
# is what notices). FUZZ_TARGET defaults to the x86_64 triple of this
# host's operating system, the backend CI fuzzes; on Apple Silicon the
# binaries run under Rosetta 2.
#
# cargo-fuzz runs under the nightly pinned in rust-toolchain.toml, the
# same compiler that builds the kernel.
#
# `make fuzz-syscall-dispatcher` smoke-runs for 60 s; pass extra
# libfuzzer args via FUZZ_ARGS, e.g.
#   make fuzz-syscall-dispatcher FUZZ_ARGS="-max_total_time=86400"
# for a 24 h run.
.PHONY: fuzz-build fuzz-syscall-dispatcher
FUZZ_ARGS ?= -max_total_time=60 -print_final_stats=1
FUZZ_TARGET ?= x86_64-$(HOST_OS)
fuzz-build:
	cargo fuzz build --fuzz-dir fuzz --target $(FUZZ_TARGET)

fuzz-syscall-dispatcher:
	cargo fuzz run --fuzz-dir fuzz --target $(FUZZ_TARGET) \
		fuzz_syscall_dispatcher -- $(FUZZ_ARGS)

# ---------------------------------------------------------------------------
# Kani proofs — Tier 1 step D (UserSlice invariants) plus the four prior
# proof crates. Each proof crate is workspace-excluded; cargo-kani uses its
# own pinned nightly toolchain. Run individual proof crates from this
# wrapper rather than `cd`-ing into each one.
# verify-<name> runs verification/<name>-proofs; the set is PROOF_CRATES.
VERIFY_TARGETS := $(patsubst %-proofs,verify-%,$(PROOF_CRATES))
.PHONY: verify-all $(VERIFY_TARGETS)
$(VERIFY_TARGETS): verify-%:
	cd verification/$*-proofs && cargo kani

verify-all: $(VERIFY_TARGETS)
	@echo "=== All proof crates verified ==="

# Every proof crate compiles under Kani (harnesses included, no solver):
# CI's kani-codegen job, locally. The pre-commit hook runs the same script
# on only the crates whose inputs are staged.
.PHONY: check-proof-codegen
check-proof-codegen:
	python3 tools/check-proof-codegen.py --all

clean:
	cargo clean
	rm -f $(ISO) $(IMG_X86) $(IMG_AARCH64) $(INITRD_RISCV64)
	rm -rf iso_root initrd_root_riscv64

# `clean`, plus everything else a build writes in the checkout: the disk
# and USB images, the signed manifests, the hand-built hello ELFs, and the
# build output of every crate outside the root workspace (user programs,
# host tools, protocol crates, proofs, fuzz targets). Fuzz corpora and
# crash artifacts stay. So does this checkout's bootstrap key: a kernel
# built from it, such as one installed on a machine, loads only modules
# signed with it. Deleting the four key files starts a new identity; the
# next build generates a new pair. dev_bootstrap_pubkey.bin and
# dev_slot_9c_seed.bin are removed: the dev-PIV build wrote them before
# each checkout generated its own key, and nothing reads them now.
distclean: clean
	rm -f $(DISK_IMG) $(IMG_USB) manifest*.bin $(BOOTSTRAP_PUBKEY).new
	rm -f $(USER_ELF) $(USER_ELF_AARCH64) user/hello.o user/hello-aarch64.o
	rm -f dev_bootstrap_pubkey.bin dev_slot_9c_seed.bin
	rm -rf user/*/target tools/*/target cambios-*/target verification/*/target fuzz/target
	@echo "Kept this checkout's bootstrap key: $(BOOTSTRAP_PUBKEY) $(BOOTSTRAP_SIGNING_SEED) $(DEV_PIV_SECRET) $(BOOTSTRAP_MASTER_SEED)"

# Sandbox VM egress control (stage G rung 2). The Mythos tool runs inside a
# Tart Linux VM under softnet default-deny; the only flow it may open is TCP
# to the host's allow-list proxy, which tunnels CONNECT to the hostnames in
# tools/sandbox/allowlist.txt (port 443 only) and logs every decision.
# `sandbox-net-up` must run after the VM is up: the proxy binds to the Tart
# bridge (bridge100), which only exists while a VM runs. Nothing here needs
# sudo; softnet's one-time SUID bit is set by `tart run` itself.
SANDBOX_HOME ?= $(HOME)/sandbox
SANDBOX_PROXY_PORT ?= 3128
SANDBOX_PROXY := tools/sandbox/allowlist-proxy.py
SANDBOX_ALLOWLIST := tools/sandbox/allowlist.txt
SANDBOX_PROXY_PID := $(SANDBOX_HOME)/proxy.pid
SANDBOX_PROXY_LOG := $(SANDBOX_HOME)/proxy.log
# Softnet policy for `tart run`: stateless default deny, then exactly two
# stateful flows - SSH from the host into the VM, and the VM to the proxy.
# `@host` is the bridge gateway, which softnet draws afresh on every run.
SANDBOX_SOFTNET_POLICY := --net-softnet-block=0.0.0.0/0 --net-softnet-allow="in proto tcp @host port 22,out proto tcp @host port $(SANDBOX_PROXY_PORT)"

.PHONY: sandbox-net-up sandbox-net-down sandbox-net-status
sandbox-net-up:
	@mkdir -p $(SANDBOX_HOME)
	@if [ -f $(SANDBOX_PROXY_PID) ] && kill -0 $$(cat $(SANDBOX_PROXY_PID)) 2>/dev/null; then \
		echo "sandbox proxy already running (pid $$(cat $(SANDBOX_PROXY_PID)))"; exit 1; fi
	@rm -f $(SANDBOX_PROXY_PID)
	@nohup python3 $(SANDBOX_PROXY) --iface bridge100 --wait 90 --port $(SANDBOX_PROXY_PORT) \
		--allow $(SANDBOX_ALLOWLIST) --log $(SANDBOX_PROXY_LOG) --pidfile $(SANDBOX_PROXY_PID) \
		> $(SANDBOX_HOME)/proxy.stdout 2>&1 &
	@for i in $$(seq 1 200); do [ -f $(SANDBOX_PROXY_PID) ] && break; sleep 0.5; done; \
		if [ -f $(SANDBOX_PROXY_PID) ]; then cat $(SANDBOX_HOME)/proxy.stdout; \
		else echo "sandbox proxy did not start:"; cat $(SANDBOX_HOME)/proxy.stdout; exit 1; fi

sandbox-net-down:
	@if [ -f $(SANDBOX_PROXY_PID) ]; then \
		kill $$(cat $(SANDBOX_PROXY_PID)) 2>/dev/null && echo "sandbox proxy stopped"; \
		rm -f $(SANDBOX_PROXY_PID); \
	else echo "sandbox proxy not running"; fi

sandbox-net-status:
	@if [ -f $(SANDBOX_PROXY_PID) ] && kill -0 $$(cat $(SANDBOX_PROXY_PID)) 2>/dev/null; then \
		echo "sandbox proxy running (pid $$(cat $(SANDBOX_PROXY_PID)))"; \
		lsof -nP -iTCP:$(SANDBOX_PROXY_PORT) -sTCP:LISTEN | tail -n +2; \
	else echo "sandbox proxy not running"; fi
	@echo "--- last decisions ($(SANDBOX_PROXY_LOG)) ---"; tail -n 10 $(SANDBOX_PROXY_LOG) 2>/dev/null || true

# Session lifecycle (stage G rung 5). tools/sandbox/session.sh holds the
# logic; these are wrappers that pass the shared settings. One session at a
# time: `sandbox-up` clones the sealed golden image, boots it under
# SANDBOX_SOFTNET_POLICY with the exchange repo mounted, starts the proxy,
# fast-forwards the guest checkout to this HEAD and copies
# $(SANDBOX_HOME)/credential.env onto the clone. `sandbox-down` powers the
# guest off from inside, deletes the clone and stops the proxy. The agent's
# work comes back as refs/heads/sandbox/* in the exchange (`sandbox-pull`).
SANDBOX_SESSION := tools/sandbox/session.sh
SANDBOX_SESSION_ENV := SANDBOX_HOME=$(SANDBOX_HOME) SANDBOX_PROXY_PORT=$(SANDBOX_PROXY_PORT) REPO=$(CURDIR)

.PHONY: sandbox-up sandbox-down sandbox-ssh sandbox-pull sandbox-status
sandbox-up:
	@$(SANDBOX_SESSION_ENV) $(SANDBOX_SESSION) up $(SESSION)

sandbox-down:
	@$(SANDBOX_SESSION_ENV) $(SANDBOX_SESSION) down

sandbox-ssh:
	@$(SANDBOX_SESSION_ENV) $(SANDBOX_SESSION) ssh

sandbox-pull:
	@$(SANDBOX_SESSION_ENV) $(SANDBOX_SESSION) pull

# One task into the current session: `make sandbox-run PROMPT=task.md
# [MODEL=claude-…] [JSON=1]`. The host session (or Jason) frames the task,
# the agent inside answers on stdout and pushes code as refs/heads/sandbox/*.
# Default model is the one the sandbox exists for, with its real context
# window declared. Mythos 5.2 has a 1M window, but a Claude Code that does not
# recognize the ID (the guest's 2.1.311 did not) assumed 200K before v2.1.323
# and auto-compacts there: task 002 compacted twice at a fifth of the window.
# The `[1m]` suffix is Claude Code's documented way to declare a 1M window for
# such an ID (code.claude.com/docs/en/model-config, "Correct the window for a
# gateway or custom model ID"); Claude Code strips it before the request, so
# the API sees `claude-mythos-5-2`, and it stays correct once the CLI knows
# the model. The suffix needs quoting through every shell (session.sh does).
# `modelUsage` in the run's result event is the record of what answered. The
# run is detached inside the guest; `sandbox-fetch RUN=<stamp>` collects one
# whose wait was interrupted (host slept, Ctrl-C).
SANDBOX_MODEL ?= claude-mythos-5-2[1m]
sandbox-run:
	@test -n "$(PROMPT)" || { echo "usage: make sandbox-run PROMPT=<file> [MODEL=<id>] [JSON=1]" >&2; exit 2; }
	@$(SANDBOX_SESSION_ENV) SANDBOX_MODEL='$(or $(MODEL),$(SANDBOX_MODEL))' $(SANDBOX_SESSION) run $(if $(JSON),--json,) $(PROMPT)

sandbox-fetch:
	@test -n "$(RUN)" || { echo "usage: make sandbox-fetch RUN=<stamp>   (stamps: ls ~/sandbox/runs)" >&2; exit 2; }
	@$(SANDBOX_SESSION_ENV) $(SANDBOX_SESSION) fetch $(RUN)

sandbox-status:
	@$(SANDBOX_SESSION_ENV) $(SANDBOX_SESSION) status

# Golden image (stage G rung 6). tools/sandbox/image.sh builds it from the
# stock base with provision.sh and stamps it with a hash over every input
# that changes what the image must hold offline (toolchain pin, every
# Cargo.lock, provision.sh, Limine pin, base image digest). `sandbox-up`
# refuses a stale golden. `sandbox-image-schedule` installs a user launchd
# job that rebuilds weekly (apt security updates, Claude Code stable); it
# touches ~/Library/LaunchAgents and nothing else.
SANDBOX_IMAGE := tools/sandbox/image.sh
SANDBOX_LAUNCHD_LABEL := com.cambios.sandbox-image
SANDBOX_LAUNCHD_PLIST := $(HOME)/Library/LaunchAgents/$(SANDBOX_LAUNCHD_LABEL).plist

.PHONY: sandbox-image sandbox-check sandbox-stamp sandbox-image-schedule sandbox-image-unschedule
sandbox-image:
	@$(SANDBOX_SESSION_ENV) $(SANDBOX_IMAGE) build

sandbox-check:
	@$(SANDBOX_SESSION_ENV) $(SANDBOX_IMAGE) check

sandbox-stamp:
	@$(SANDBOX_SESSION_ENV) $(SANDBOX_IMAGE) stamp

sandbox-image-schedule:
	@mkdir -p $(dir $(SANDBOX_LAUNCHD_PLIST))
	@printf '%s\n' \
	  '<?xml version="1.0" encoding="UTF-8"?>' \
	  '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
	  '<plist version="1.0"><dict>' \
	  '  <key>Label</key><string>$(SANDBOX_LAUNCHD_LABEL)</string>' \
	  '  <key>ProgramArguments</key><array>' \
	  '    <string>/usr/bin/make</string><string>-C</string><string>$(CURDIR)</string><string>sandbox-image</string>' \
	  '  </array>' \
	  '  <key>EnvironmentVariables</key><dict><key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$(HOME)/.cargo/bin</string></dict>' \
	  '  <key>StartCalendarInterval</key><dict><key>Weekday</key><integer>1</integer><key>Hour</key><integer>6</integer><key>Minute</key><integer>0</integer></dict>' \
	  '  <key>StandardOutPath</key><string>$(SANDBOX_HOME)/image-schedule.log</string>' \
	  '  <key>StandardErrorPath</key><string>$(SANDBOX_HOME)/image-schedule.log</string>' \
	  '</dict></plist>' > $(SANDBOX_LAUNCHD_PLIST)
	@launchctl bootout gui/$$(id -u)/$(SANDBOX_LAUNCHD_LABEL) 2>/dev/null || true
	@launchctl bootstrap gui/$$(id -u) $(SANDBOX_LAUNCHD_PLIST)
	@echo "weekly golden rebuild scheduled (Mondays 06:00): $(SANDBOX_LAUNCHD_PLIST)"

sandbox-image-unschedule:
	@launchctl bootout gui/$$(id -u)/$(SANDBOX_LAUNCHD_LABEL) 2>/dev/null || true
	@rm -f $(SANDBOX_LAUNCHD_PLIST)
	@echo "weekly golden rebuild unscheduled"
