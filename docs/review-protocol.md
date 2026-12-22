# Post-Change Review Protocol

Full protocol for verifying a code change before reporting it complete. [CLAUDE.md](../CLAUDE.md)'s Post-Change Review Protocol section carries the directive, the scope-triage rules, and the §8 concrete checklist (the most drift-prone part); this file holds §1–§7 and the §8 category table that are referenced on demand.

## 1. Build Verification

```bash
# Unit tests (host)
RUST_MIN_STACK=8388608 cargo test --lib --target x86_64-apple-darwin

# Clippy lint pass (catches correctness + style issues beyond warnings):
# the library and the kernel binary, all three arches, -D warnings.
# The baseline has been zero warnings since 2026-11-21, so any warning
# is new and fails the gate.
make check-clippy

# Kernel documentation: private items included, every rustdoc warning an
# error, all three arches. A doc comment that links to a renamed or
# removed item fails here, and so does `[text]` in prose that rustdoc
# reads as a link (write it as code).
make check-rustdoc

# Kernel build — x86_64 (debug + release)
cargo build --target x86_64-unknown-none
cargo build --target x86_64-unknown-none --release

# Kernel build — AArch64 (release, soft-float: ADR-041 § 1) and its FP/SIMD gate
cargo build --target aarch64-unknown-none-softfloat --release
make check-aarch64-fpsimd

# QEMU integration (when touching boot/runtime paths)
make run            # x86_64
make run-aarch64    # AArch64
```
All builds and clippy must pass with zero errors. Do not skip any step.

**Flag pre-existing warnings.** Any build/test/clippy warning — even pre-existing — must be acknowledged, not silently passed through. "Pre-existing and unrelated" is how technical debt becomes invisible. Two responses:

- **Tiny and safe → fix it in the same change.** Unused imports/variables, dead bindings, trivially redundant casts. Seconds to clear, keeps build output clean.
- **Otherwise → report and track.** Surface it to the user (file:line + warning text) and add to [STATUS.md](../STATUS.md)'s Known Issues. Silent pass-through loses signal for formal-verification prep and human review.

## 2. Safety Audit
- Every `unsafe` block has a `// SAFETY:` comment explaining the invariants
- New unsafe code cites what guarantees make it sound (alignment, bounds, aliasing, lifetime)
- No raw pointer dereference without a bounds or null check nearby

## 3. Lock Ordering
Verify no change introduces a lock ordering violation against the canonical hierarchy in [.claude/rules/locks.md](../.claude/rules/locks.md). **Do not duplicate the hierarchy here** — it drifted once and will drift again. Checklist:
- Lower-numbered locks must be acquired before higher-numbered ones
- `try_lock()` in ISR context is acceptable (already established pattern)
- Holding multiple locks simultaneously requires explicit justification
- If you are *adding or reordering a lock*, trip the Stop-and-Ask gate before editing — lock hierarchy changes are cross-subsystem and formally relevant

## 4. Architecture Portability
- New x86-specific code is behind `#[cfg(target_arch = "x86_64")]`
- New x86-specific code lives under `src/arch/x86_64/`, not in portable modules
- Portable modules (the Portability Boundary list in [.claude/rules/kernel.md](../.claude/rules/kernel.md)) contain no arch-specific code beyond the one cfg that list names

## 5. Memory Safety
- Large structs are constructed in place (Convention 4, `.claude/rules/kernel.md`): `new_boxed()` or an in-place initializer into a static, never `Box::new(T::new())`
- No heap allocation before `init_kernel_heap()` completes
- Frame allocator regions don't overlap with kernel heap or reserved memory

## 6. Security Review (for loader/IPC/syscall changes)
- ELF binaries pass through `BinaryVerifier` before any memory allocation
- W^X enforcement: no page is both writable and executable
- User-space segments don't map into kernel address space
- Syscall handlers validate all user-provided pointers and lengths
- Capabilities are checked before granting IPC access

## 7. Test Coverage
- New logic has corresponding unit tests in `#[cfg(test)]` modules
- Edge cases are tested (boundary values, error paths, overflow)
- Tests run on host macOS target — no x86 hardware dependencies in test code

## 8. Documentation Sync — category table

Docs in this repo are categorized by how they relate to the code, and that determines whether they auto-refresh on a code change. The **concrete 8-item checklist** for §8 lives in CLAUDE.md (it fires every change and is the most drift-prone part of the protocol); the category rules below are the ruleset it draws from.

| Category | Files | Auto-refresh? | Rule |
|---|---|---|---|
| **implementation_reference** | [STATUS.md](../STATUS.md), [SCHEDULER.md](../src/scheduler/SCHEDULER.md), [ASSUMPTIONS.md](ASSUMPTIONS.md), [threat-model.md](threat-model.md), and any `*.md` colocated with code that documents *current* implementation | **Yes** | If your change moves a subsystem's status (built/in-progress/planned), test count, known issue, implementation detail, or numeric bound, update the matching doc *in the same change*. Set `last_synced_to_code:` in the frontmatter to today's date, and to nothing else: what changed goes in the doc's body (STATUS.md: Recent landings). `make check-status-freshness` fails on a STATUS.md field that is more than a date. |
| **decision_record** | [docs/adr/](adr/) ([INDEX.md](adr/INDEX.md)) | **Body is current, appendix is history** | The body states the current design, so a reader walking it top to bottom meets no contradiction. When implementation diverges from an ADR's plan (deferred work, changed approach, new information), show the user the planned diff first; once it is approved, rewrite the body to the current truth and add an entry to the **`## Divergence`** appendix at the end that preserves the prior wording with the date and the commit. The appendix is where superseded designs are remembered, never where new design lives. Write a new ADR when the content is new and fits no existing ADR's scope. The rule of record is [CLAUDE.md](../CLAUDE.md) § Stop-and-Ask Gate, "ADR edit". ADRs must NOT contain status info ("X tests passing", "currently implemented in Y") — that drifts. They can name files and structs as a starting point, but never as a current-state claim. **No forward numeric ADR references.** Do not write "future ADR-NNN" or link to an ADR number that doesn't exist yet — such references age into lies when ADR-NNN lands with different content (or lands at a different number entirely). Reference future work by concept ("future init-process ADR", "when the bulk-channel decision lands") instead. After editing any ADR, run `make check-adrs` to verify every `ADR-NNN` reference resolves to an existing, non-superseded ADR and to regenerate [docs/adr/INDEX.md](adr/INDEX.md). |
| **design / source_of_truth** | [CambiOS.md](CambiOS.md), [identity.md](identity.md), [FS-and-ID-design-plan.md](FS-and-ID-design-plan.md), [win-compat.md](win-compat.md), [PHILOSOPHY.md](PHILOSOPHY.md), [SECURITY.md](SECURITY.md), [GOVERNANCE.md](GOVERNANCE.md), and the two design-context syntheses the storage and identity ADRs were cut from: [storage-planning.md](storage-planning.md), [identity-synthesis.md](identity-synthesis.md) | **No** — human only | These describe intent and design, not current state. If implementation reveals a design problem, propose the change to the user; don't silently rewrite. They link to STATUS.md for the implementation status of any phase or feature. Where a synthesis and the ADR cut from it disagree, the ADR is the decision. |
| **index** | [README.md](../README.md), [CLAUDE.md](../CLAUDE.md), [AGENTS.md](../AGENTS.md), [CONTRIBUTING.md](../CONTRIBUTING.md), this file | **Light touch** | Update only when the structure or the process changes (new doc, new ADR, new build command, new lock in the hierarchy, a new gate). Status info goes in STATUS.md, not here. |
| **narrative** | [developer-experience.md](developer-experience.md), [SYSCALLS.md](SYSCALLS.md), [INTERRUPT_ROUTING.md](INTERRUPT_ROUTING.md), [manuals/](manuals/) | **No** | Explanations and walkthroughs, corrected when someone notices; never the source for a claim about current state. Where one disagrees with the code, the code wins (the syscall list is `cambios-abi/src/lib.rs`), and fixing the doc in passing is welcome. |
| **working notes** | [dev-notes/](dev-notes/) | **Procedures only** | A procedure CLAUDE.md links to ([syscall-workflow.md](dev-notes/syscall-workflow.md), [adding-a-user-crate.md](dev-notes/adding-a-user-crate.md), [failure-signatures.md](dev-notes/failure-signatures.md), [convention-10-exceptions.md](dev-notes/convention-10-exceptions.md), [prompt-shaping-changelog.md](dev-notes/prompt-shaping-changelog.md)) changes in the same change as the procedure. A note with a date in its name (a review, an audit) is a record of what was true on that date and is not refreshed. [net-crosswalk-pr9.md](dev-notes/net-crosswalk-pr9.md) is live until the ADR-039 merge it carries is done (ADR-039 § 7). |
| **generated** | [generated/](generated/), [adr/INDEX.md](adr/INDEX.md) | **By tool only** | Never edited by hand. The make target that writes each one (`make audit-taxonomy`, `make check-adrs`) is named in its header, and a lint fails when it is out of step with its source. |
