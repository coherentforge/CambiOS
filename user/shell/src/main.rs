// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! CambiOS interactive shell
//!
//! A minimal command-line shell over the serial console. Supports built-in
//! commands and spawning boot module ELFs by name.

#![no_std]
#![no_main]
#![deny(unsafe_code)]

use cambios_libsys as sys;
use cambios_style::{format, style};
use core::fmt::Write;

// ============================================================================
// Entry point
// ============================================================================

/// Shell's own IPC endpoint — used to receive replies from services
/// (fs-service, eventually key-store etc.). Not in use until `arcobj` is
/// invoked, but registered at startup so the first call doesn't have to
/// race endpoint setup.
const SHELL_ENDPOINT: u32 = 18;

/// Stack buffer size for the rendered prompt. The fully-styled
/// `cambios@<short-did>:HH:MM> ` form runs to ~70 bytes once ANSI
/// escapes are factored in; 128 leaves comfortable slack for any
/// future segment without revisiting the type.
const PROMPT_BUF_SIZE: usize = 128;

/// Input events arrive here from usb-host in the headless profile
/// (the compositor's input endpoint in the GUI profiles; the manifest
/// reserves it to whichever consumer the profile ships).
#[cfg(feature = "headless-input")]
const INPUT_ENDPOINT: u32 = 30;

#[cfg(not(feature = "headless-input"))]
cambios_libsys_rt::service_main! {
    name: "Shell",
    endpoint: SHELL_ENDPOINT,
    main: run,
}

#[cfg(feature = "headless-input")]
cambios_libsys_rt::service_main! {
    name: "Shell",
    endpoints: [SHELL_ENDPOINT, INPUT_ENDPOINT],
    main: run,
}

fn run() -> ! {
    sys::print(b"[Shell] ready on endpoint 18\n");

    sys::print(b"\r\n");
    sys::print(b"CambiOS Shell v0.1\r\n");
    sys::print(b"Type 'help' for available commands.\r\n");

    loop {
        let mut prompt_buf = [0u8; PROMPT_BUF_SIZE];
        sys::print(render_prompt(&mut prompt_buf));

        let mut line_buf = [0u8; 128];
        let len = read_line(&mut line_buf);

        if len == 0 {
            continue;
        }

        let line = &line_buf[..len];
        dispatch_command(line);
    }
}

// ============================================================================
// Prompt rendering — identity- and time-aware (ADR-022)
// ============================================================================

/// Render the styled prompt into `buf`, return the populated slice.
///
/// Pulls the caller's bound Principal via `sys::get_principal` and the
/// current Unix-seconds wall clock via `sys::get_wallclock`. The
/// `cambios_style::format::prompt` helper renders the full
/// `cambios@<short-did>:HH:MM> ` shape with sections dropped out
/// when their inputs are unavailable (anonymous principal, unset
/// wallclock).
///
/// The stack writer uses `core::fmt::Write` and tolerates buffer
/// overflow by truncating silently — the caller's buffer should be
/// sized for the worst-case prompt (see `PROMPT_BUF_SIZE`).
fn render_prompt(buf: &mut [u8]) -> &[u8] {
    let mut principal = [0u8; 32];
    let _ = sys::get_principal(&mut principal);
    let wall = sys::get_wallclock();

    let mut writer = StackWriter::new(buf);
    let _ = write!(writer, "{}", format::prompt(&principal, wall));
    writer.into_slice()
}

/// Tiny `core::fmt::Write` adapter over a borrowed `&mut [u8]`. Used
/// so `write!` macros can drive the styled-prompt rendering without
/// allocation. Truncates on overflow rather than panicking.
struct StackWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> StackWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Consume the writer and return the populated bytes. Reborrowed
    /// from the underlying buffer with the writer's recorded length.
    fn into_slice(self) -> &'a [u8] {
        &self.buf[..self.pos]
    }
}

impl<'a> core::fmt::Write for StackWriter<'a> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let space = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(space);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
        if n < bytes.len() {
            // Buffer full — caller's buffer was undersized. Returning
            // an Err signals the failure to `write!`; rendering
            // silently truncates after this point.
            Err(core::fmt::Error)
        } else {
            Ok(())
        }
    }
}

// ============================================================================
// Line reader (polling serial input)
// ============================================================================

/// One keystroke from the kernel console (serial / PS/2), or `None`.
fn console_byte() -> Option<u8> {
    let mut byte_buf = [0u8; 1];
    if sys::console_read(&mut byte_buf) > 0 {
        Some(byte_buf[0])
    } else {
        None
    }
}

/// One keystroke from the input endpoint (USB keyboard via usb-host),
/// or `None`. Key-down and auto-repeat events become bytes the line
/// reader already understands; everything else (key-up, pointer,
/// unmapped keys) is consumed and dropped. The wire format's ASCII
/// field covers printable keys only, so Enter and Backspace are mapped
/// from the HID usage code here.
#[cfg(feature = "headless-input")]
fn input_endpoint_byte() -> Option<u8> {
    use cambios_libinput_proto::{decode_event, EventType, EVENT_SIZE};
    const HID_ENTER: u32 = 0x28;
    const HID_BACKSPACE: u32 = 0x2A;
    const HID_KEYPAD_ENTER: u32 = 0x58;

    let mut recv_buf = [0u8; 36 + EVENT_SIZE];
    let msg = sys::try_recv_verified(INPUT_ENDPOINT, &mut recv_buf)?;
    let event = decode_event(msg.payload())?;
    match event.event_type {
        EventType::KeyDown | EventType::KeyRepeat => {}
        _ => return None,
    }
    let key = event.keyboard();
    match key.keycode {
        HID_ENTER | HID_KEYPAD_ENTER => Some(b'\r'),
        HID_BACKSPACE => Some(0x08),
        _ if (0x20..0x7F).contains(&key.unicode) => Some(key.unicode as u8),
        _ => None,
    }
}

#[cfg(not(feature = "headless-input"))]
fn input_endpoint_byte() -> Option<u8> {
    None
}

fn read_line(buf: &mut [u8]) -> usize {
    let mut pos = 0;

    loop {
        let ch = match console_byte().or_else(input_endpoint_byte) {
            Some(ch) => ch,
            None => {
                sys::yield_now();
                continue;
            }
        };

        match ch {
            // Enter (CR or LF) — submit line
            b'\r' | b'\n' => {
                sys::print(b"\r\n");
                return pos;
            }
            // Backspace (DEL or BS)
            0x7F | 0x08 => {
                if pos > 0 {
                    pos -= 1;
                    // Erase character on terminal: backspace, space, backspace
                    sys::print(b"\x08 \x08");
                }
            }
            // Ctrl-C — abandon line
            0x03 => {
                sys::print(b"^C\r\n");
                return 0;
            }
            // Printable characters
            0x20..=0x7E => {
                if pos < buf.len() {
                    buf[pos] = ch;
                    pos += 1;
                    // Echo the character
                    sys::print(&[ch]);
                }
            }
            // Ignore other control characters
            _ => {}
        }
    }
}

// ============================================================================
// Command dispatch
// ============================================================================

fn dispatch_command(line: &[u8]) {
    // Trim leading/trailing whitespace
    let trimmed = trim(line);
    if trimmed.is_empty() {
        return;
    }

    // Split into command and arguments at first space
    let (cmd, args) = split_first_space(trimmed);

    match cmd {
        b"help" => cmd_help(),
        b"echo" => cmd_echo(args),
        b"time" => cmd_time(),
        b"pid" => cmd_pid(),
        b"clear" => cmd_clear(),
        b"arcobj" => cmd_arcobj(args),
        b"did-key" | b"didkey" => cmd_did_key(args),
        b"play" => cmd_play(args),
        b"fde-test" => cmd_fde_test(),
        b"disk" => cmd_disk(),
        b"exit" => sys::exit(0),
        _ => cmd_spawn(cmd),
    }
}

// ============================================================================
// Built-in commands
// ============================================================================

fn cmd_help() {
    // Help table — command names in emphasis, descriptions in dim,
    // section headers in plain default. The 7-char command-column
    // width fits every current entry and gives a fixed alignment
    // point regardless of terminal width.
    print_help_section("Built-in commands:");
    print_help_row("help", "show this help");
    print_help_row("echo", "print text");
    print_help_row("time", "show system ticks");
    print_help_row("pid", "show shell process ID");
    print_help_row("clear", "clear screen");
    print_help_row("arcobj", "CambiObject store ops (put/get/list/delete/name/names)");
    print_help_row("did-key", "render Principal as did:key, or encode/decode one");
    print_help_row("play", "launch a game; `play` alone lists available games");
    print_help_row("fde-test", "FDE volume header sign+verify round-trip (Stream A A-iv)");
    print_help_row("disk", "ask the block driver what it found (capacity, health)");
    print_help_row("exit", "exit shell");
    sys::print(b"\r\n");
    print_help_section("External commands (boot modules):");
    sys::print(b"  hello, key-store-service, fs-service, ...\r\n");
}

fn print_help_section(text: &str) {
    let mut buf = [0u8; 128];
    let mut w = StackWriter::new(&mut buf);
    let _ = write!(w, "{}\r\n", text);
    sys::print(w.into_slice());
}

fn print_help_row(cmd: &str, desc: &str) {
    // Render: `  <emph cmd, padded to 8>  <dim desc>`. The `key_value`
    // helper would produce a colon-bearing form; here we want
    // colonless (verbs, not key-value pairs), so render manually.
    let mut buf = [0u8; 192];
    let mut w = StackWriter::new(&mut buf);
    let _ = write!(
        w,
        "  {:<8}  {}\r\n",
        StyledPad { inner: style::emphasis(cmd), visible_len: cmd.len(), width: 8 },
        style::dim(desc),
    );
    sys::print(w.into_slice());
}

/// Helper: format a styled value left-padded to a *visible* width
/// (i.e., padding accounts for the unstyled length, not the byte
/// length including ANSI escapes). Standard Rust padding uses byte
/// length, which would over-pad styled text.
struct StyledPad<S: core::fmt::Display> {
    inner: S,
    visible_len: usize,
    width: usize,
}

impl<S: core::fmt::Display> core::fmt::Display for StyledPad<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.inner)?;
        let pad = self.width.saturating_sub(self.visible_len);
        for _ in 0..pad {
            f.write_str(" ")?;
        }
        Ok(())
    }
}

fn cmd_echo(args: &[u8]) {
    sys::print(args);
    sys::print(b"\r\n");
}

fn cmd_time() {
    let ticks = sys::get_time();
    // Print as decimal — no format! macro available in no_std without alloc
    sys::print(b"System ticks: ");
    print_u64(ticks);
    sys::print(b"\r\n");
}

fn cmd_pid() {
    let pid = sys::get_pid();
    sys::print(b"Shell PID: ");
    print_u64(pid as u64);
    sys::print(b"\r\n");
}

fn cmd_clear() {
    // ANSI escape: clear screen + move cursor to top-left
    sys::print(b"\x1b[2J\x1b[H");
}

// ============================================================================
// `did-key` — render / encode / decode Principals as did:key
//
// Modes:
//   did-key                   this process's Principal as did:key
//   did-key <64-hex>          encode a raw Ed25519 pubkey as did:key
//   did-key did:key:z6Mk...   decode a did:key into raw hex bytes
//
// This is the userspace half of identity.md Phase 4: CambiOS Principals
// expressed in the W3C DID Core vocabulary, without changing how the
// kernel enforces them.
// ============================================================================

fn cmd_did_key(args: &[u8]) {
    let trimmed = trim(args);

    if trimmed.is_empty() {
        // Self mode.
        let mut pk = [0u8; 32];
        let n = sys::get_principal(&mut pk);
        if n != 32 {
            print_styled_error("did-key", "failed to read this process's Principal");
            return;
        }
        if pk == [0u8; 32] {
            print_styled_error(
                "did-key",
                "this process has no bound Principal (anonymous)",
            );
            return;
        }
        print_styled_did_key(&pk);
        return;
    }

    // Decode mode: input looks like did:key:z...
    if trimmed.starts_with(b"did:key:") {
        match sys::did_key_decode(trimmed) {
            Some(bytes) => print_styled_hex32(&bytes),
            None => print_styled_error("did-key", "not a valid Ed25519 did:key"),
        }
        return;
    }

    // Encode mode: input is 64 hex chars (raw pubkey).
    let mut pk = [0u8; 32];
    if !parse_hex32(trimmed, &mut pk) {
        print_styled_error(
            "did-key",
            "argument must be 64 hex chars OR a did:key:z... string",
        );
        return;
    }
    print_styled_did_key(&pk);
}

/// Print a `did:key:z6Mk…` value with principal styling. Used by all
/// three did-key modes (self / encode / decode) so the styled rendering
/// is identical across them.
fn print_styled_did_key(pubkey: &[u8; 32]) {
    let rendered = sys::did_key_encode(pubkey);
    let rendered_str = rendered.as_str().unwrap_or("did:key:?");
    let mut buf = [0u8; 192];
    let mut w = StackWriter::new(&mut buf);
    let _ = write!(w, "{}\r\n", style::principal(rendered_str));
    sys::print(w.into_slice());
}

/// Print a 32-byte hash as 64 hex chars styled dim. The dim treatment
/// keeps "raw bytes" visually subordinate to the did:key form when
/// both appear in the same demo flow.
fn print_styled_hex32(bytes: &[u8; 32]) {
    let mut hex = [0u8; 64];
    for i in 0..32 {
        hex[i * 2] = hex_nibble(bytes[i] >> 4);
        hex[i * 2 + 1] = hex_nibble(bytes[i] & 0xF);
    }
    let hex_str = core::str::from_utf8(&hex).unwrap_or("?");
    let mut buf = [0u8; 96];
    let mut w = StackWriter::new(&mut buf);
    let _ = write!(w, "{}\r\n", style::dim(hex_str));
    sys::print(w.into_slice());
}

/// Print `<command>: <message>` with the command name dim and the
/// message in error red. The shape matches the existing
/// `<cmd>: <msg>` convention used throughout the shell.
fn print_styled_error(command: &str, message: &str) {
    let mut buf = [0u8; 256];
    let mut w = StackWriter::new(&mut buf);
    let _ = write!(
        w,
        "{}{} {}\r\n",
        style::dim(command),
        style::dim(":"),
        style::error(message),
    );
    sys::print(w.into_slice());
}

// ============================================================================
// `play` — curated game launcher
//
// Thin wrapper over `cmd_spawn` that enforces an allowlist of first-party
// games. Unknown names print a readable error rather than falling through
// to the generic "Unknown command" path. `play` alone lists the games so
// the shell self-documents.
//
// When a new game lands (e.g. sprouty), add it to GAMES in the
// same commit that registers it as a boot module.
// ============================================================================

const GAMES: &[&[u8]] = &[b"tree", b"worm", b"ping", b"sprouty"];

fn cmd_play(args: &[u8]) {
    let name = trim(args);
    if name.is_empty() {
        sys::print(b"Available games:\r\n");
        for game in GAMES {
            sys::print(b"  ");
            sys::print(game);
            sys::print(b"\r\n");
        }
        return;
    }
    if !GAMES.iter().any(|g| *g == name) {
        sys::print(b"play: unknown game '");
        sys::print(name);
        sys::print(b"'. Run `play` for the list.\r\n");
        return;
    }
    cmd_spawn(name);
}

// ============================================================================
// `fde-test` — FDE volume header sign + verify round-trip (Stream A A-iv)
// ============================================================================
//
// End-to-end exercise of the new key-store-service PIV contract +
// `SYS_VERIFY_VOLUME_HEADER` syscall. The shell builds a minimal
// volume header (HEADER_MIN_LEN = 176 bytes, 0 slots) per ADR-032 §
// 4, signs it via `piv_sign(slot=Signature)`, then hands it to the
// kernel via `sys::verify_volume_header`. The kernel parses + checks
// `volume_uuid == bootstrap_pubkey` + ed25519-verifies the signature.
//
// Round-trip success requires the kernel and key-store-service both
// built with `--features dev-piv` so SwPivBackend's slot-9C pubkey
// matches the kernel-baked bootstrap pubkey. Default builds answer
// the PIV health probe with `NotPresent` and the command exits
// early — no signing attempted.

fn cmd_fde_test() {
    use cambios_fde_proto::{
        HEADER_MIN_LEN, OFF_CIPHER_ID, OFF_FORMAT_GEN, OFF_HEADER_LEN, OFF_KDF_ID,
        OFF_MAGIC, OFF_VOLUME_UUID, SIGNATURE_BYTES, VOLUME_MAGIC,
    };
    use cambios_libsys::keystore::PivSlot;
    const SIG_OFFSET: usize = HEADER_MIN_LEN - SIGNATURE_BYTES;

    // Step 1: probe the PIV backend's health.
    match cambios_libsys::keystore::piv_health(SHELL_ENDPOINT) {
        Ok(state) => {
            let label: &[u8] = match state {
                cambios_libsys::keystore::PivHealthState::NotPresent => b"NotPresent",
                cambios_libsys::keystore::PivHealthState::Ready => b"Ready",
                cambios_libsys::keystore::PivHealthState::NotReady => b"NotReady",
                cambios_libsys::keystore::PivHealthState::AuthRequired => b"AuthRequired",
            };
            sys::print(b"[fde-test] PIV health: ");
            sys::print(label);
            sys::print(b"\r\n");
            if matches!(
                state,
                cambios_libsys::keystore::PivHealthState::NotPresent
            ) {
                sys::print(
                    b"[fde-test] no PIV backend; rebuild kernel + key-store-service with `--features dev-piv`.\r\n",
                );
                return;
            }
        }
        Err(_) => {
            sys::print(b"[fde-test] FAIL: piv_health IPC error\r\n");
            return;
        }
    }

    // Step 2: verify the DEV PIN (only meaningful under --features
    // dev-piv; matches the standard PIV factory default).
    if let Err(err) = cambios_libsys::keystore::piv_verify_pin(SHELL_ENDPOINT, b"123456") {
        sys::print(b"[fde-test] FAIL: piv_verify_pin returned ");
        print_piv_error(err);
        return;
    }
    sys::print(b"[fde-test] PIN verified.\r\n");

    // Step 3: read the slot-9C pubkey. This is what the kernel has
    // baked in as the bootstrap pubkey under --features dev-piv.
    let pubkey = match cambios_libsys::keystore::piv_get_pubkey(
        SHELL_ENDPOINT,
        PivSlot::Signature,
    ) {
        Ok(pk) => pk,
        Err(err) => {
            sys::print(b"[fde-test] FAIL: piv_get_pubkey returned ");
            print_piv_error(err);
            return;
        }
    };

    // Step 4: construct a minimal valid header (0 slots, no padding).
    let mut header = [0u8; HEADER_MIN_LEN];
    header[OFF_MAGIC..OFF_MAGIC + 8].copy_from_slice(VOLUME_MAGIC);
    header[OFF_HEADER_LEN..OFF_HEADER_LEN + 4]
        .copy_from_slice(&(HEADER_MIN_LEN as u32).to_le_bytes());
    header[OFF_CIPHER_ID..OFF_CIPHER_ID + 4].copy_from_slice(&1u32.to_le_bytes()); // AES-256-XTS
    header[OFF_VOLUME_UUID..OFF_VOLUME_UUID + 32].copy_from_slice(pubkey.as_slice());
    header[OFF_FORMAT_GEN..OFF_FORMAT_GEN + 4].copy_from_slice(&1u32.to_le_bytes());
    header[OFF_KDF_ID..OFF_KDF_ID + 4].copy_from_slice(&1u32.to_le_bytes());
    // slot_count = 0, master_rotation_progress = 0, reserved_flags = 0,
    // kdf_params + reserved bytes all stay zero.

    // Step 5: sign the bytes that come before the signature slot.
    let signed_range = &header[..SIG_OFFSET];
    let sig = match cambios_libsys::keystore::piv_sign(
        SHELL_ENDPOINT,
        PivSlot::Signature,
        signed_range,
    ) {
        Ok(s) => s,
        Err(err) => {
            sys::print(b"[fde-test] FAIL: piv_sign returned ");
            print_piv_error(err);
            return;
        }
    };
    header[SIG_OFFSET..HEADER_MIN_LEN].copy_from_slice(&sig.0);

    // Step 6: hand it to the kernel for verification.
    let result = sys::verify_volume_header(&header);
    if result == 0 {
        sys::print(b"[fde-test] OK: kernel-side verify accepted the SwPivBackend-signed header.\r\n");
    } else {
        sys::print(b"[fde-test] FAIL: sys::verify_volume_header returned ");
        print_i64(result);
        sys::print(b"\r\n");
    }
}

fn print_piv_error(err: cambios_libsys::keystore::PivError) {
    use cambios_libsys::keystore::PivError;
    let label: &[u8] = match err {
        PivError::Generic => b"Generic",
        PivError::NotPresent => b"NotPresent",
        PivError::AuthRequired => b"AuthRequired",
        PivError::SlotEmpty => b"SlotEmpty",
        PivError::WrongAlgorithm => b"WrongAlgorithm",
        PivError::PinLocked => b"PinLocked",
        PivError::CardTransport => b"CardTransport",
        PivError::WireFormat => b"WireFormat",
        PivError::Ipc => b"Ipc",
    };
    sys::print(label);
    sys::print(b"\r\n");
}

fn print_i64(n: i64) {
    let mut buf = [0u8; 24];
    let mut w = StackWriter::new(&mut buf);
    let _ = write!(w, "{}", n);
    sys::print(w.into_slice());
}

// ============================================================================
// disk — query the block driver on its user endpoint
// ============================================================================

/// One request to the block driver (endpoint 24), reply polled on the
/// shell's own endpoint. The driver answers `msg.from_endpoint()`, which
/// is the shell's first registered endpoint. `None` on transport failure
/// or timeout.
fn blk_call(req: &[u8], out: &mut [u8; 16]) -> Option<usize> {
    if sys::write(cambios_blk_proto::BLK_ENDPOINT, req) < 0 {
        return None;
    }
    let mut recv_buf = [0u8; 292];
    for _ in 0..400 {
        if let Some(msg) = sys::recv_verified(SHELL_ENDPOINT, &mut recv_buf) {
            let payload = msg.payload();
            let n = core::cmp::min(payload.len(), out.len());
            out[..n].copy_from_slice(&payload[..n]);
            return Some(n);
        }
        sys::yield_now();
    }
    None
}

fn print_blk_status(status: u8) {
    use cambios_blk_proto::*;
    match status {
        STATUS_NO_DEVICE => sys::print(b"disk: the driver found no block device on this machine\r\n"),
        STATUS_DEVICE_DEAD => sys::print(b"disk: the device is marked dead (a command timed out)\r\n"),
        STATUS_UNIMPLEMENTED => sys::print(b"disk: command not implemented by this driver\r\n"),
        STATUS_ERROR => sys::print(b"disk: driver reported an error\r\n"),
        _ => print_unknown_status("disk", status),
    }
}

/// `disk` — the operator's view of the block seam: is a driver answering,
/// did it find a device, how big is it, is it still alive. Reads nothing
/// from the disk itself (block reads on the user endpoint are kernel-only).
fn cmd_disk() {
    use cambios_blk_proto::*;
    let mut buf = [0u8; 16];

    let n = match blk_call(&[CMD_GET_CAPACITY], &mut buf) {
        Some(n) => n,
        None => {
            sys::print(b"disk: no block driver answered on endpoint 24\r\n");
            return;
        }
    };
    if n == 0 || buf[0] != STATUS_OK {
        print_blk_status(if n == 0 { STATUS_ERROR } else { buf[0] });
        return;
    }
    let sectors = match decode_u64_reply(&buf[..n]) {
        Some((_, v)) => v,
        None => {
            sys::print(b"disk: short capacity reply\r\n");
            return;
        }
    };
    sys::print(b"disk: ");
    print_i64(sectors as i64);
    sys::print(b" sectors of 512 B = ");
    print_i64((sectors / 2048) as i64);
    sys::print(b" MiB, ");
    print_i64((sectors / SECTORS_PER_LOGICAL_BLOCK) as i64);
    sys::print(b" logical blocks of 4 KiB\r\n");

    match blk_call(&[CMD_GET_STATUS], &mut buf) {
        Some(n) if n >= 2 && buf[0] == STATUS_OK => {
            sys::print(if buf[1] != 0 { b"disk: device alive\r\n" as &[u8] } else { b"disk: device DEAD\r\n" });
        }
        Some(n) if n >= 1 => print_blk_status(buf[0]),
        _ => sys::print(b"disk: no reply to the status query\r\n"),
    }
}

// ============================================================================
// External command (spawn boot module)
// ============================================================================

fn cmd_spawn(name: &[u8]) {
    let result = sys::spawn(name);
    if result < 0 {
        sys::print(b"Unknown command: ");
        sys::print(name);
        sys::print(b"\r\n");
        return;
    }

    // Keep the full (slot, generation) handle — do not truncate to the slot,
    // or wait_task can't tell a reaped+reused slot from our child (ADR-034).
    let task_handle = result as u64;
    let exit_code = sys::wait_task(task_handle);

    // Print exit info
    sys::print(b"[");
    sys::print(name);
    sys::print(b" exited with code ");
    print_u64(exit_code as u64);
    sys::print(b"]\r\n");
}

// ============================================================================
// `arcobj` — CambiObject store CLI
//
// Sub-commands:
//   arcobj put <text>           store bytes, print the 32-byte content hash
//   arcobj get <hex-hash>       fetch an object's content by hash
//   arcobj list                 list all stored hashes (up to 7 per reply)
//   arcobj delete <hex-hash>    delete an object (must be its owner)
//
// Talks to fs-service on FS_ENDPOINT (16). Uses SHELL_ENDPOINT (18) as
// the return address. Payload caps at the 256-byte IPC control frame —
// content up to ~240 bytes for a single put/get roundtrip.
// ============================================================================

const FS_ENDPOINT: u32 = 16;
const FS_CMD_PUT: u8 = 1;
const FS_CMD_GET: u8 = 2;
const FS_CMD_DELETE: u8 = 3;
const FS_CMD_LIST: u8 = 4;
const FS_CMD_PUT_BY_NAME: u8 = 6;
const FS_CMD_STAT: u8 = 7;
const FS_CMD_LIST_NAMED: u8 = 8;

const FS_MAX_NAME_LEN: usize = 64;

// STAT reply byte offsets (mirror libfs-proto::STAT_OFF_*; the shell mirrors
// them locally rather than pulling libfs-proto as a dependency to keep the
// shell's build graph small).
const STAT_OFF_HASH: usize = 1;
const STAT_OFF_AUTHOR: usize = 33;
const STAT_OFF_OWNER: usize = 65;
// STAT_OFF_NAME_LEN (136) intentionally omitted — the shell only reads
// hash / author / owner. Name comes back too but we don't surface it
// (we already know what we asked for). STAT_OFF_NAME below is the floor
// the reply must reach to contain all three of our fields.
const STAT_OFF_NAME: usize = 137;

const FS_STATUS_OK: u8 = 0;
const FS_STATUS_NOT_FOUND: u8 = 1;
const FS_STATUS_FULL: u8 = 2;
const FS_STATUS_DENIED: u8 = 3;
const FS_STATUS_INVALID: u8 = 4;

fn cmd_arcobj(args: &[u8]) {
    let (sub, rest) = split_first_space(args);
    match sub {
        b"put" => arcobj_put(rest),
        b"get" => arcobj_get(rest),
        b"list" => arcobj_list(),
        b"name" => arcobj_name(rest),
        b"names" => arcobj_names(),
        b"delete" | b"del" | b"rm" => arcobj_delete(rest),
        b"" => arcobj_usage(),
        _ => {
            sys::print(b"arcobj: unknown subcommand '");
            sys::print(sub);
            sys::print(b"'\r\n");
            arcobj_usage();
        }
    }
}

fn arcobj_usage() {
    sys::print(b"Usage: arcobj <put|get|list|name|names|delete> [args]\r\n");
    sys::print(b"  arcobj put <text>            store bytes, print hash\r\n");
    sys::print(b"  arcobj get <hex-hash>        retrieve by hash\r\n");
    sys::print(b"  arcobj list                  list all hashes\r\n");
    sys::print(b"  arcobj name <name> <text>    store + bind a human name\r\n");
    sys::print(b"  arcobj names                 list named objects with author+owner did:keys\r\n");
    sys::print(b"  arcobj delete <hex-hash>     delete by hash\r\n");
}

fn arcobj_put(content: &[u8]) {
    if content.is_empty() {
        sys::print(b"arcobj put: missing content\r\n");
        return;
    }
    if content.len() > 254 {
        sys::print(b"arcobj put: content exceeds 254-byte limit\r\n");
        return;
    }

    let mut req = [0u8; 256];
    req[0] = FS_CMD_PUT;
    req[1..1 + content.len()].copy_from_slice(content);
    let req_len = 1 + content.len();

    let reply = match fs_call(&req[..req_len]) {
        Some(r) => r,
        None => return,
    };
    let (status, payload) = reply.split();

    match status {
        FS_STATUS_OK => {
            if payload.len() < 32 {
                sys::print(b"arcobj put: short OK reply\r\n");
                return;
            }
            sys::print(b"stored: ");
            print_hex32(&payload[..32]);
            sys::print(b"\r\n");
        }
        FS_STATUS_FULL => sys::print(b"arcobj put: store full\r\n"),
        FS_STATUS_DENIED => sys::print(b"arcobj put: denied (key-store unavailable)\r\n"),
        FS_STATUS_INVALID => sys::print(b"arcobj put: invalid request\r\n"),
        _ => print_unknown_status("put", status),
    }
}

fn arcobj_get(hex: &[u8]) {
    let mut hash = [0u8; 32];
    if !parse_hex32(hex, &mut hash) {
        sys::print(b"arcobj get: argument must be a 64-character hex hash\r\n");
        return;
    }

    let mut req = [0u8; 256];
    req[0] = FS_CMD_GET;
    req[1..33].copy_from_slice(&hash);

    let reply = match fs_call(&req[..33]) {
        Some(r) => r,
        None => return,
    };
    let (status, payload) = reply.split();

    match status {
        FS_STATUS_OK => {
            sys::print(b"content (");
            print_u64(payload.len() as u64);
            sys::print(b" bytes):\r\n");
            sys::print(payload);
            sys::print(b"\r\n");
        }
        FS_STATUS_NOT_FOUND => sys::print(b"arcobj get: not found\r\n"),
        FS_STATUS_DENIED => sys::print(b"arcobj get: denied (signature verification failed)\r\n"),
        FS_STATUS_INVALID => sys::print(b"arcobj get: invalid request\r\n"),
        _ => print_unknown_status("get", status),
    }
}

fn arcobj_list() {
    let req = [FS_CMD_LIST];
    let reply = match fs_call(&req) {
        Some(r) => r,
        None => return,
    };
    let (status, payload) = reply.split();

    if status != FS_STATUS_OK {
        print_unknown_status("list", status);
        return;
    }
    if payload.is_empty() {
        sys::print(b"arcobj list: short OK reply\r\n");
        return;
    }
    let count = payload[0] as usize;
    let hashes = &payload[1..];
    if hashes.len() < count * 32 {
        sys::print(b"arcobj list: truncated reply\r\n");
        return;
    }
    sys::print(b"objects (");
    print_u64(count as u64);
    sys::print(b"):\r\n");
    for i in 0..count {
        sys::print(b"  ");
        print_hex32(&hashes[i * 32..(i + 1) * 32]);
        sys::print(b"\r\n");
    }
    if count == 0 {
        sys::print(b"  (none)\r\n");
    }
}

fn arcobj_delete(hex: &[u8]) {
    let mut hash = [0u8; 32];
    if !parse_hex32(hex, &mut hash) {
        sys::print(b"arcobj delete: argument must be a 64-character hex hash\r\n");
        return;
    }

    let mut req = [0u8; 256];
    req[0] = FS_CMD_DELETE;
    req[1..33].copy_from_slice(&hash);

    let reply = match fs_call(&req[..33]) {
        Some(r) => r,
        None => return,
    };
    let (status, _) = reply.split();

    match status {
        FS_STATUS_OK => sys::print(b"deleted\r\n"),
        FS_STATUS_NOT_FOUND => sys::print(b"arcobj delete: not found\r\n"),
        FS_STATUS_DENIED => sys::print(b"arcobj delete: denied (not the owner)\r\n"),
        FS_STATUS_INVALID => sys::print(b"arcobj delete: invalid request\r\n"),
        _ => print_unknown_status("delete", status),
    }
}

// ----------------------------------------------------------------------------
// `arcobj name` / `arcobj names` — name-bound objects with did:key principals
//
// `arcobj name` is one-shot put-by-name: stores content + binds a name in a
// single fs-service round trip. `arcobj names` walks the name table and
// surfaces each entry's hash, author Principal, and owner Principal — both
// principals rendered as `did:key:z6Mk…` via the libsys encoder.
//
// The author/owner fields land on every CambiObject at write time via the
// kernel's identity gate ([identity.md](docs/identity.md), Architectural
// Invariant 2). This view makes that stamping observable.
// ----------------------------------------------------------------------------

fn arcobj_name(args: &[u8]) {
    let (name, content) = split_first_space(args);
    if name.is_empty() {
        sys::print(b"arcobj name: missing name\r\n");
        return;
    }
    if name.len() > FS_MAX_NAME_LEN {
        sys::print(b"arcobj name: name exceeds 64-byte limit\r\n");
        return;
    }
    if content.is_empty() {
        sys::print(b"arcobj name: missing content\r\n");
        return;
    }
    if content.len() > 200 {
        sys::print(b"arcobj name: content exceeds 200-byte limit\r\n");
        return;
    }

    // Request layout (matches user/libfs/src/lib.rs:271-287):
    //   [CMD:1][name_len:1][has_parent:1=0][parent:32=0][content_type:1=0]
    //   [content_len:4 LE][name:N][content:M]
    // Header = 40 bytes; fits well inside the 256-byte IPC frame for any
    // (name ≤ 64) + (content ≤ 200).
    let mut req = [0u8; 256];
    req[0] = FS_CMD_PUT_BY_NAME;
    req[1] = name.len() as u8;
    // bytes 2..40 stay zeroed: has_parent=0, parent=0…0, content_type=0.
    let content_len = content.len() as u32;
    req[36..40].copy_from_slice(&content_len.to_le_bytes());
    let header_len = 40;
    req[header_len..header_len + name.len()].copy_from_slice(name);
    let content_start = header_len + name.len();
    req[content_start..content_start + content.len()].copy_from_slice(content);
    let req_len = content_start + content.len();

    let reply = match fs_call(&req[..req_len]) {
        Some(r) => r,
        None => return,
    };
    let (status, payload) = reply.split();

    match status {
        FS_STATUS_OK => {
            if payload.len() < 32 {
                sys::print(b"arcobj name: short OK reply\r\n");
                return;
            }
            sys::print(b"named: ");
            sys::print(name);
            sys::print(b" -> ");
            print_hex32(&payload[..32]);
            sys::print(b"\r\n");
        }
        FS_STATUS_FULL => sys::print(b"arcobj name: store full\r\n"),
        FS_STATUS_DENIED => sys::print(b"arcobj name: denied (the name belongs to another Principal)\r\n"),
        FS_STATUS_INVALID => sys::print(b"arcobj name: invalid request\r\n"),
        _ => print_unknown_status("name", status),
    }
}

fn arcobj_names() {
    let mut cursor: u32 = 0;
    let mut total: u64 = 0;
    let mut printed_header = false;

    loop {
        // LIST_NAMED request: [CMD][cursor:4 LE][prefix_len:1=0]
        let mut req = [0u8; 6];
        req[0] = FS_CMD_LIST_NAMED;
        req[1..5].copy_from_slice(&cursor.to_le_bytes());
        // req[5] = prefix_len = 0 (already zero-initialized)

        let reply = match fs_call(&req) {
            Some(r) => r,
            None => return,
        };
        let (status, payload) = reply.split();

        if status != FS_STATUS_OK {
            print_unknown_status("names", status);
            return;
        }
        // Reply layout (matches fs-service handle_list_named):
        //   [count:1][next_cursor:4 LE][[name_len:1][name:N]]…
        if payload.len() < 5 {
            sys::print(b"arcobj names: short OK reply\r\n");
            return;
        }
        let count = payload[0] as usize;
        let next_cursor =
            u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);

        if !printed_header {
            sys::print(b"named objects:\r\n");
            printed_header = true;
        }

        // Walk entries in this page and STAT each one.
        let mut off = 5;
        for _ in 0..count {
            if off >= payload.len() {
                sys::print(b"arcobj names: truncated entry\r\n");
                return;
            }
            let nlen = payload[off] as usize;
            off += 1;
            if off + nlen > payload.len() || nlen == 0 || nlen > FS_MAX_NAME_LEN {
                sys::print(b"arcobj names: bad name length\r\n");
                return;
            }
            // Copy the name out so the borrow on `payload` ends before we
            // issue the STAT call (which reuses the underlying recv buffer).
            let mut name_buf = [0u8; FS_MAX_NAME_LEN];
            name_buf[..nlen].copy_from_slice(&payload[off..off + nlen]);
            off += nlen;
            print_named_entry(&name_buf[..nlen]);
            total += 1;
        }

        if next_cursor == 0 {
            break;
        }
        cursor = next_cursor;
    }

    if total == 0 {
        sys::print(b"  (none)\r\n");
    } else {
        sys::print(b"  (");
        print_u64(total);
        sys::print(b" total)\r\n");
    }
}

/// Send a STAT for `name` and print one formatted line. Silently skips
/// (with a single line of error context) if the STAT fails — `arcobj names`
/// is a survey command, not a transaction.
fn print_named_entry(name: &[u8]) {
    let mut req = [0u8; 256];
    req[0] = FS_CMD_STAT;
    req[1] = name.len() as u8;
    req[2..2 + name.len()].copy_from_slice(name);
    let req_len = 2 + name.len();

    let reply = match fs_call(&req[..req_len]) {
        Some(r) => r,
        None => return,
    };
    let (status, _) = reply.split();
    if status != FS_STATUS_OK {
        sys::print(b"  ");
        sys::print(name);
        sys::print(b"  (stat failed: status ");
        print_u64(status as u64);
        sys::print(b")\r\n");
        return;
    }
    // STAT reply layout: STATUS at 0, then (at absolute offsets matching
    // libfs-proto::STAT_OFF_*): hash@1, author@33, owner@65, … name_len@136,
    // name@137. We need hash + author + owner.
    if reply.len < STAT_OFF_NAME {
        sys::print(b"  ");
        sys::print(name);
        sys::print(b"  (stat reply truncated)\r\n");
        return;
    }
    let hash = &reply.buf[STAT_OFF_HASH..STAT_OFF_HASH + 32];
    let mut author = [0u8; 32];
    author.copy_from_slice(&reply.buf[STAT_OFF_AUTHOR..STAT_OFF_AUTHOR + 32]);
    let mut owner = [0u8; 32];
    owner.copy_from_slice(&reply.buf[STAT_OFF_OWNER..STAT_OFF_OWNER + 32]);

    // Render one entry as a four-line block: emphasized name, then
    // dim-labeled hash / author / owner. Multiline beats single-line
    // for IIW hands-on density (1–5 entries typical) — each row sits
    // long enough for a reader to absorb, and the principal_short
    // form anchors identity in cyan-dim so the eye finds it first.
    let mut buf = [0u8; 192];
    let mut w = StackWriter::new(&mut buf);

    // Name line
    let _ = write!(
        w,
        "  {}\r\n",
        style::emphasis(core::str::from_utf8(name).unwrap_or("?"))
    );

    // Hash, author, owner labeled rows. The leading spaces give a
    // hanging-indent visual for a "this is a record" feel.
    let hash_buf = hex_short_str(hash);
    let _ = write!(
        w,
        "    {}\r\n",
        format::key_value(
            "hash",
            style::dim(core::str::from_utf8(&hash_buf).unwrap_or("?")),
            6,
        )
    );

    write_principal_row(&mut w, "author", &author);
    write_principal_row(&mut w, "owner", &owner);
    let _ = write!(w, "\r\n");

    sys::print(w.into_slice());
}

/// Render one `<label>: <principal>` row into the writer. Anonymous
/// principals render as a dim italic-style "anonymous" so the absence
/// of an identity is visible without becoming the focal point.
fn write_principal_row<'a>(
    w: &mut StackWriter<'a>,
    label: &str,
    principal: &[u8; 32],
) {
    if *principal == [0u8; 32] {
        let _ = write!(
            w,
            "    {}\r\n",
            format::key_value(label, style::dim("(anonymous)"), 6)
        );
        return;
    }
    let short = format::principal_short(principal);
    // Render with the full `did:key:` URI prefix preserved so the
    // identity surface explicitly says "this is a did:key" — for
    // hands-on demo readability. The short form omits the URI
    // prefix; we add it back here.
    let mut did_buf = [0u8; 32];
    let did_str = render_did_with_prefix(&mut did_buf, short.as_str());
    let _ = write!(
        w,
        "    {}\r\n",
        format::key_value(label, style::principal(did_str), 6)
    );
}

/// Compose `did:key:<short>` into a stack buffer, return the populated
/// `&str`. The buffer must be at least
/// `"did:key:".len() + DidShort::MAX_LEN` (= 8 + 16 = 24 bytes); 32
/// gives slack.
fn render_did_with_prefix<'a>(buf: &'a mut [u8; 32], short: &'a str) -> &'a str {
    const PREFIX: &[u8] = b"did:key:";
    let short_bytes = short.as_bytes();
    let total = PREFIX.len() + short_bytes.len();
    if total > buf.len() {
        // Caller passed an undersized buffer — fall back to the short
        // form alone rather than panic. The compile-time buffer size
        // makes this branch unreachable in practice.
        return short;
    }
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    buf[PREFIX.len()..total].copy_from_slice(short_bytes);
    core::str::from_utf8(&buf[..total]).unwrap_or(short)
}

/// Build the short hex form (16 chars + ASCII `...`) into a stack
/// buffer. Returns a 19-byte array (16 hex + 3-byte ASCII ellipsis);
/// caller renders the prefix slice as `&str` after. ASCII `...`
/// chosen over Unicode `…` for terminal-encoding compatibility — see
/// `cambios_style::format::ELLIPSIS` for the full rationale.
fn hex_short_str(bytes: &[u8]) -> [u8; 19] {
    let mut out = [0u8; 19];
    let n = core::cmp::min(bytes.len(), 8);
    for i in 0..n {
        let hi = bytes[i] >> 4;
        let lo = bytes[i] & 0xF;
        out[i * 2] = hex_nibble(hi);
        out[i * 2 + 1] = hex_nibble(lo);
    }
    out[16] = b'.';
    out[17] = b'.';
    out[18] = b'.';
    out
}

fn print_unknown_status(op: &str, status: u8) {
    sys::print(b"arcobj ");
    sys::print(op.as_bytes());
    sys::print(b": unexpected status ");
    print_u64(status as u64);
    sys::print(b"\r\n");
}

/// Owned copy of an fs-service reply. The IPC payload is separated from
/// the 36-byte principal + from-endpoint header.
struct FsReply {
    buf: [u8; 256],
    len: usize,
}

impl FsReply {
    fn split(&self) -> (u8, &[u8]) {
        if self.len == 0 {
            return (FS_STATUS_INVALID, &[]);
        }
        (self.buf[0], &self.buf[1..self.len])
    }
}

/// Send a request to fs-service (endpoint 16) and poll the shell's own
/// endpoint (18) for the verified reply. Returns `None` on transport
/// failure or timeout.
fn fs_call(req: &[u8]) -> Option<FsReply> {
    if sys::write(FS_ENDPOINT, req) < 0 {
        sys::print(b"arcobj: fs-service unreachable\r\n");
        return None;
    }

    // Poll with yields. fs-service may itself block on key-store (for PUT)
    // or on the disk-backed ObjectStore — iteration bound is generous.
    let mut recv_buf = [0u8; 292];
    for _ in 0..400 {
        if let Some(msg) = sys::recv_verified(SHELL_ENDPOINT, &mut recv_buf) {
            let payload = msg.payload();
            let mut out = FsReply {
                buf: [0u8; 256],
                len: 0,
            };
            let n = core::cmp::min(payload.len(), out.buf.len());
            out.buf[..n].copy_from_slice(&payload[..n]);
            out.len = n;
            return Some(out);
        }
        sys::yield_now();
    }
    sys::print(b"arcobj: timed out waiting for fs-service reply\r\n");
    None
}

// ============================================================================
// Hex encode/decode (32-byte fixed width)
// ============================================================================

fn print_hex32(bytes: &[u8]) {
    let n = core::cmp::min(bytes.len(), 32);
    let mut buf = [0u8; 64];
    for i in 0..n {
        let hi = bytes[i] >> 4;
        let lo = bytes[i] & 0xF;
        buf[i * 2] = hex_nibble(hi);
        buf[i * 2 + 1] = hex_nibble(lo);
    }
    sys::print(&buf[..n * 2]);
}

fn hex_nibble(n: u8) -> u8 {
    if n < 10 {
        b'0' + n
    } else {
        b'a' + (n - 10)
    }
}

/// Parse a 64-char hex string into a 32-byte array. Accepts lowercase or
/// uppercase; any other character (including whitespace) is a parse error.
fn parse_hex32(input: &[u8], out: &mut [u8; 32]) -> bool {
    if input.len() != 64 {
        return false;
    }
    for i in 0..32 {
        let hi = match parse_hex_digit(input[i * 2]) {
            Some(v) => v,
            None => return false,
        };
        let lo = match parse_hex_digit(input[i * 2 + 1]) {
            Some(v) => v,
            None => return false,
        };
        out[i] = (hi << 4) | lo;
    }
    true
}

fn parse_hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Utility functions
// ============================================================================

fn trim(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&b| b != b' ').unwrap_or(s.len());
    let end = s.iter().rposition(|&b| b != b' ').map_or(start, |i| i + 1);
    if start >= end { &[] } else { &s[start..end] }
}

fn split_first_space(s: &[u8]) -> (&[u8], &[u8]) {
    match s.iter().position(|&b| b == b' ') {
        Some(i) => {
            let args = &s[i + 1..];
            let args = trim(args);
            (&s[..i], args)
        }
        None => (s, &[]),
    }
}

/// Print a u64 as decimal to the serial console.
fn print_u64(mut val: u64) {
    if val == 0 {
        sys::print(b"0");
        return;
    }
    let mut buf = [0u8; 20]; // max digits for u64
    let mut pos = buf.len();
    while val > 0 {
        pos -= 1;
        buf[pos] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    sys::print(&buf[pos..]);
}

