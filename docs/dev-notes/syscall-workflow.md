# Adding a New Syscall — Worked Example

The places below must change together. Canonical reference: `TryRecvMsg = 37` landing. Skipping any step produces a specific failure mode named below.

This walkthrough used to live in CLAUDE.md but was moved to `docs/dev-notes/` because it's only relevant when adding a syscall — a rare event that didn't justify loading 66 lines into context on every turn. CLAUDE.md § Worked Examples points here.

---

**(1) Declare the variant** — [cambios-abi/src/lib.rs](../../cambios-abi/src/lib.rs), in the `SyscallNumber` enum ([ADR-024](../adr/024-syscall-abi-crate.md); [src/syscalls/mod.rs](../../src/syscalls/mod.rs) re-exports it).
```rust
/// SYS_TRY_RECV_MSG (37): non-blocking variant of RecvMsg. Returns 0
/// immediately if no message is queued, instead of parking the task
/// on `MessageWait(endpoint)`. …
TryRecvMsg = 37,
```
*Skipping:* userspace hits `SyscallError::Enosys` because `from_u64` doesn't know the number.

*The number:* the next one above both the enum's highest and the highest in [.claude/rules/syscalls.md § Numbers an ADR has reserved](../../.claude/rules/syscalls.md#numbers-an-adr-has-reserved). An ADR may have reserved a number the enum does not show yet. If the syscall being added is one of those rows, it takes that number and the same commit removes the row. `make check-adrs` fails on a row the enum has reached, and on an ADR that reserves a number with no row.

**(2) Classify identity requirement** — same file, `requires_identity()` match.
```rust
Self::Write | Self::Read | Self::RecvMsg | Self::TryRecvMsg |
```
*Skipping:* if the new syscall touches identity-bearing state and you forget this arm, unidentified processes can call it. The `identity_required_syscalls_are_gated` test below fails — that is the safety net. **Do not silence the test by adding the syscall to the `EXEMPT` set unless the syscall genuinely needs no identity** (check the small exempt list for precedent).

**(3) Wire `from_u64`** — same file.
```rust
37 => Some(Self::TryRecvMsg),
```
*Skipping:* runtime dispatch returns `None`, the kernel returns `Enosys`, the syscall appears un-implemented.

**(4) Name it** — same file, `SyscallNumber::NAMES`.
```rust
("try-recv-msg", Self::TryRecvMsg),
```
*Skipping:* `all_syscall_numbers_covered` fails (step 5): with the number's `PINNED` row in, the row's name does not resolve, and with the row left out too, the number decodes and has no row. What the test keeps from shipping: `from_name` does not resolve the name, so `tools/build-manifest` refuses any `syscalls` list that carries it ("unknown syscall name") and no manifest entry can be allowed the call (step 9); and `name()` returns `"unknown"`, which is what the policy service's denial line then prints.

**(5) Update test coverage** — same file, `#[cfg(test)] mod tests`.
```rust
// Add to the `all` array in identity_required_syscalls_are_gated:
SyscallNumber::TryRecvMsg,

// Add the number and its name to PINNED, which all_syscall_numbers_covered reads:
(37, "try-recv-msg"),
```
*Skipping:* a missing `PINNED` row fails `all_syscall_numbers_covered`, which refuses any number that decodes and has no row; the row then has to agree with the variant's number and with its `NAMES` entry. A `PINNED` row is never edited afterwards: it is the second copy that keeps a number from moving. The `all` array has no such check. The new variant isn't checked against the exempt set (the test passes because it iterates `all`, not the enum), so that test is *cooperative*: it only catches an omission when you also maintain the array.

**(6) Dispatch the call** — [src/syscalls/dispatcher.rs](../../src/syscalls/dispatcher.rs), in `dispatch`'s match on the number.
```rust
SyscallNumber::TryRecvMsg => Self::handle_try_recv_msg(args, &ctx),
```
*Skipping:* compile error (match non-exhaustive). This is the one step the compiler catches for free.

**(7) Implement the handler** — same file.
```rust
fn handle_try_recv_msg(args: SyscallArgs, ctx: &SyscallContext) -> SyscallResult {
    let endpoint_id = args.arg1_u32();
    let user_buf = args.arg2;
    let buf_len = args.arg_usize(3);
    // … capability check → IPC recv → page-walk to user buffer …
}
```
*Skipping:* compile error at step (6). Paired with it.

A handler that refuses a caller returns `Err(deny(ctx))`, or `Err(deny_endpoint(ctx, endpoint))` when the capability table refused an endpoint, and checks a system capability with `require_system_capability(ctx, kind)?`. Each helper writes the audit record and returns `PermissionDenied`.
*Skipping:* a handler that names `SyscallError::PermissionDenied` itself fails the host test `every_permission_denied_goes_through_a_recording_helper` (`make test`). Before that test existed, about fifty refusals in this file wrote no audit record.

**(8) Expose the userspace wrapper** — [user/libsys/src/lib.rs](../../user/libsys/src/lib.rs). Add the safe wrapper. It passes the enum variant as the number: libsys keeps no `SYS_*` constants of its own, it re-exports `SyscallNumber` from `cambios-abi` ([ADR-024](../adr/024-syscall-abi-crate.md)), so the number is written once, in step 1.
```rust
pub fn try_recv_msg(endpoint: u32, buf: &mut [u8]) -> i64 {
    syscall_raw3(SyscallNumber::TryRecvMsg as u64, endpoint as u64, buf.as_mut_ptr() as u64, buf.len() as u64)
}
```
*Skipping:* userspace services can't call the syscall without raw `asm!`. The kernel side works; every consumer is broken until libsys catches up.

**(9) Allow it in the manifest** — [manifest.toml](../../manifest.toml). Add the name from step 4 to the `syscalls` list of each entry that makes the call. `[init]` has its own list.
```toml
syscalls = ["get-pid", …, "try-recv-msg", "write"]
```
No list names `exit` or `yield`: the kernel asks the policy service about neither ([ADR-006](../adr/006-policy-service.md) § Failure modes), and `build-manifest` rejects a list that names one.
*Skipping:* the policy service allows an entry exactly the syscalls its list names. The call returns `PermissionDenied`, the refusal is audited, and the policy service prints once per entry that the entry may not make the call and that the name belongs in its `syscalls`. A syscall no entry calls yet needs no list change. The list becomes a bitmap of `cambios_manifest::SYSCALL_MASK_WORDS` words; a number past its last bit cannot be allowed until that constant grows.

**Verification:** `make test` (the kernel library, which holds step 7's recording-helper test) + `make test-user` (step 5's two tests are in `cambios-abi`; `make host-test-cambios-abi` runs that crate alone) + `make check-all` + `make check-user` (every user crate builds against the changed libsys). A bare `cargo test --lib` fails: the default cargo target is bare metal. **Flow-specific stop-and-ask:** syscall in exempt set? (default: no). New capability-check kind? (unread-subsystem gate on `src/ipc/capability.rs`). New arch backend helper? (all three arches).
