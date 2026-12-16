// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2024-2026 Jason Ricca

//! Compositor-internal scanout abstraction — Phase Scanout-1 (ADR-014).
//!
//! Wire-format types, message tags, and bound constants live in
//! `cambios-libscanout` (shared with every `user/scanout-*` implementation).
//! This module owns:
//!
//! - The `ScanoutBackend` trait — the compositor's *consumer-side*
//!   abstraction over whichever scanout-driver is bound.
//! - `ScanoutBuffer` — process-local handle to a mapped scanout region
//!   (carries the compositor's vaddr; not on the wire).
//! - `HeadlessBackend` — the no-display state: what the compositor
//!   runs on before a display connects, and for good when none ever
//!   does (no driver paired, or a driver with nothing to drive).
//! - `LimineFbBackend` — a thin IPC client over `cambios-libscanout`'s
//!   wire encoders. Both drivers speak that protocol, so it serves
//!   whichever one paired (scanout-virtio-gpu or scanout-limine).
//!
//! The compositor picks between the two through the [`Backend`] enum.
//! ADR-014's `Box<dyn ScanoutBackend>`, chosen at a startup probe, is
//! the shape for when per-hardware clients land; `Backend`'s doc says
//! what that waits on.

// Re-export everything compositor consumers need so they can import from
// a single place. Keeps the `use scanout::Foo` surface stable as
// libscanout grows. Some re-exports are unused by main.rs today (Phase
// Scanout-1 only consumes COMPOSITOR_ENDPOINT + ScanoutBackend +
// HeadlessBackend); they exist as the consumer-facing surface for the
// LimineFbBackend impl that lands next.
#[allow(unused_imports)]
pub use cambios_libscanout::{
    DisplayInfo, DisplayState, Geometry, MAX_DAMAGE_RECTS_PER_FRAME, MAX_DISPLAYS_PER_DRIVER,
    Mode, MsgTag, PixelFormat, Rect, SCANOUT_DRIVER_ENDPOINT, SCANOUT_DRIVER_HANDSHAKE_TIMEOUT_TICKS,
    ScanoutError,
    COMPOSITOR_ENDPOINT,
};

// ============================================================================
// Compositor-side types (not on the wire)
// ============================================================================

/// Async event surfaced from a backend's `poll_event`.
///
/// Modeled compositor-side rather than as a wire type because it carries
/// process-local state (the compositor's mapping of newly-arrived
/// scanout buffers, etc.). When a backend decodes a libscanout protocol
/// message, it translates into this enum for the compositor to consume.
#[derive(Clone, Copy, Debug)]
pub enum ScanoutEvent {
    DisplayConnected { info: DisplayInfo, scanout_channel_id: u64 },
    // ADR-014 § Hotplug + mode change events; no driver sends these yet.
    // Revisit when: Scanout-4.c hotplug or mode change lands.
    #[allow(dead_code)]
    DisplayDisconnected { display_id: u32 },
    #[allow(dead_code)]
    DisplayModeChanged { info: DisplayInfo, new_scanout_channel_id: u64 },
    // The compositor reads none of these fields: the back-pressure and
    // presentation timing of ADR-014 § Frame lifecycle are not built.
    // Revisit when: frame back-pressure is built.
    #[allow(dead_code)]
    FrameDisplayed { display_id: u32, seq: u32, present_time_ticks: u64 },
    // ADR-014 § Frame lifecycle: a driver may drop a frame; none does yet.
    // Revisit when: frame back-pressure is built.
    #[allow(dead_code)]
    FrameDropped { display_id: u32, seq: u32 },
}

/// Handle to a scanout buffer mapped into the compositor's address space.
/// The buffer is allocated by the scanout-driver (it knows hardware
/// constraints — alignment, GPU-visible memory) and shared via a channel.
#[derive(Clone, Copy, Debug)]
pub struct ScanoutBuffer {
    pub display_id: u32,
    pub geometry: Geometry,
    // The blit writes XRGB8888, the only format a driver announces today.
    // Revisit when: a driver announces another pixel format.
    #[allow(dead_code)]
    pub format: PixelFormat,
    /// User vaddr of the mapped scanout region (compositor writes here).
    pub vaddr: u64,
    /// Channel ID for teardown / re-attach.
    // Revisit when: Scanout-4.c hotplug or mode change lands.
    #[allow(dead_code)]
    pub channel_id: u64,
}

// ============================================================================
// ScanoutBackend trait
// ============================================================================

/// What the compositor can ask of any scanout-driver.
///
/// Implemented by `HeadlessBackend` (no-display fallback),
/// `LimineFbBackend` (the IPC client) and the [`Backend`] enum that
/// dispatches between them. ADR-014 § "Trait abstraction in the
/// compositor (userspace dyn dispatch)" specifies the trait; per-hardware
/// clients (`VirtioGpuBackend`, `IntelGpuBackend`) are not built.
pub trait ScanoutBackend {
    /// All currently-connected displays this backend knows about.
    // ADR-014 § Trait abstraction; the single-display compositor calls
    // neither this nor `attach_scanout`. Revisit when: Scanout-4.c
    // multi-display lands.
    #[allow(dead_code)]
    fn enumerate_displays(&self) -> &[DisplayInfo];

    /// Attach to a display's scanout buffer and return a handle to the
    /// mapped region. Driver allocates; compositor writes.
    #[allow(dead_code)]
    fn attach_scanout(&mut self, display_id: u32) -> Result<ScanoutBuffer, ScanoutError>;

    /// Tell the driver this frame is ready, optionally with damage
    /// rects. `damage` is a *hint*, not a constraint; conformant
    /// drivers may ignore it and do full-frame flips. If
    /// `damage.len() > MAX_DAMAGE_RECTS_PER_FRAME`, compositor MUST
    /// send "full surface dirty" instead.
    fn submit_frame(&mut self, display_id: u32, damage: &[Rect]) -> Result<(), ScanoutError>;

    /// Feed a scanout-driver message (already received from the
    /// compositor endpoint, with the 36-byte IPC header stripped) into
    /// this backend. Returns a decoded event on success, `None` if the
    /// payload is malformed or of a tag this backend doesn't consume.
    ///
    /// Scanout-3 split this out of the old `poll_event()`: the
    /// compositor now owns the `try_recv_msg` loop at ep28 (it has to,
    /// so client messages reach the client dispatch path) and hands
    /// scanout-direction payloads down.
    fn handle_scanout_payload(&mut self, payload: &[u8]) -> Option<ScanoutEvent>;

    /// Request a mode change for a display (e.g. user resized
    /// resolution). Driver responds asynchronously with
    /// `ScanoutEvent::DisplayModeChanged` (success) or `ModeRejected`.
    // Revisit when: Scanout-4.c RequestModeChange lands.
    #[allow(dead_code)]
    fn request_mode(&mut self, display_id: u32, mode: Mode) -> Result<(), ScanoutError>;
}

// ============================================================================
// HeadlessBackend — the no-display fallback
// ============================================================================

/// The backend the compositor starts on, and stays on while no display
/// is connected: no driver paired, a driver with no device, or a
/// display that has not been announced yet. Compositor remains alive,
/// accepts clients, and swallows all display operations. It leaves
/// this state when the paired driver sends `DisplayConnected` — at
/// boot or any time after (ADR-014 § Fallback rules: "same
/// `DisplayConnected` flow as a hotplug").
pub struct HeadlessBackend;

impl HeadlessBackend {
    pub const fn new() -> Self {
        HeadlessBackend
    }
}

impl Default for HeadlessBackend {
    fn default() -> Self { Self::new() }
}

impl ScanoutBackend for HeadlessBackend {
    fn enumerate_displays(&self) -> &[DisplayInfo] {
        &[]
    }

    fn attach_scanout(&mut self, _display_id: u32) -> Result<ScanoutBuffer, ScanoutError> {
        Err(ScanoutError::Headless)
    }

    fn submit_frame(&mut self, _display_id: u32, _damage: &[Rect]) -> Result<(), ScanoutError> {
        Err(ScanoutError::Headless)
    }

    fn handle_scanout_payload(&mut self, payload: &[u8]) -> Option<ScanoutEvent> {
        // The one driver message that means something with no display
        // bound: a display arriving. The compositor binds it and
        // replaces this backend. Anything else is noise here.
        decode_display_connected_event(payload)
    }

    fn request_mode(&mut self, _display_id: u32, _mode: Mode) -> Result<(), ScanoutError> {
        Err(ScanoutError::Headless)
    }
}

/// Decode a `DisplayConnected` payload into the compositor-side event.
/// Shared by every backend: a display can arrive while Headless (the
/// first one) or while one is already bound. `None` for any other tag
/// or a malformed payload.
fn decode_display_connected_event(payload: &[u8]) -> Option<ScanoutEvent> {
    let (info, scanout_channel_id) = decode_display_connected(payload)?;
    Some(ScanoutEvent::DisplayConnected { info, scanout_channel_id })
}

// ============================================================================
// LimineFbBackend — Phase Scanout-2 fallback (talks to user/scanout-limine)
// ============================================================================

use cambios_libscanout::{
    decode_display_connected, decode_frame_displayed, encode_frame_ready,
};
use cambios_libsys as sys;

/// IPC client for the paired scanout-driver, `user/scanout-virtio-gpu`
/// or `user/scanout-limine`.
///
/// Holds the display the driver announced and the scanout buffer the
/// compositor writes pixels into. `submit_frame` encodes a
/// `FrameReady` and sends it to `SCANOUT_DRIVER_ENDPOINT`;
/// `handle_scanout_payload` decodes the driver-side events the
/// compositor's dispatch loop hands down (`FrameDisplayed`, and
/// `DisplayConnected` for a further display).
pub struct LimineFbBackend {
    /// The single scanout buffer this backend owns. Limine fallback is
    /// single-display by construction; multi-display lands with
    /// virtio-gpu / Intel where it actually matters.
    pub scanout: ScanoutBuffer,
    // Read only by `enumerate_displays`. Revisit when: Scanout-4.c
    // multi-display lands.
    #[allow(dead_code)]
    displays: [DisplayInfo; 1],
    next_seq: u32,
    /// Latest received FrameDisplayed seq, for back-pressure / diagnostics.
    pub last_displayed_seq: Option<u32>,
    /// Latest received present time, for animation-clock alignment.
    pub last_present_time: u64,
}

impl LimineFbBackend {
    /// Build from a `DisplayConnected` event: its `DisplayInfo` and
    /// the scanout channel, which the compositor has already attached
    /// (`SYS_CHANNEL_ATTACH`) to obtain the scanout vaddr.
    pub fn from_handshake(info: DisplayInfo, scanout: ScanoutBuffer) -> Self {
        Self {
            scanout,
            displays: [info],
            next_seq: 0,
            last_displayed_seq: None,
            last_present_time: 0,
        }
    }
}

impl ScanoutBackend for LimineFbBackend {
    fn enumerate_displays(&self) -> &[DisplayInfo] {
        &self.displays
    }

    fn attach_scanout(&mut self, display_id: u32) -> Result<ScanoutBuffer, ScanoutError> {
        if display_id != self.scanout.display_id {
            return Err(ScanoutError::NoSuchDisplay);
        }
        Ok(self.scanout)
    }

    fn submit_frame(&mut self, display_id: u32, damage: &[Rect]) -> Result<(), ScanoutError> {
        if display_id != self.scanout.display_id {
            return Err(ScanoutError::NoSuchDisplay);
        }
        let mut buf = [0u8; cambios_libscanout::MAX_MESSAGE_SIZE];
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);

        // If damage exceeds the per-frame cap, send "full surface dirty"
        // (zero rects) per ADR-014 § Reserved bounds.
        let used_damage: &[Rect] = if damage.len() > MAX_DAMAGE_RECTS_PER_FRAME {
            &[]
        } else {
            damage
        };

        let n = encode_frame_ready(&mut buf, display_id, seq, used_damage)
            .ok_or(ScanoutError::InvalidMessage)?;
        let rc = sys::write(SCANOUT_DRIVER_ENDPOINT, &buf[..n]);
        if rc < 0 {
            return Err(ScanoutError::TransportFailed);
        }
        Ok(())
    }

    fn handle_scanout_payload(&mut self, payload: &[u8]) -> Option<ScanoutEvent> {
        if payload.len() < 4 {
            return None;
        }
        let tag_bytes: [u8; 4] = payload[0..4].try_into().ok()?;
        let tag = MsgTag::from_u32(u32::from_le_bytes(tag_bytes))?;
        match tag {
            MsgTag::FrameDisplayed => {
                let (display_id, seq, present_time) = decode_frame_displayed(payload)?;
                self.last_displayed_seq = Some(seq);
                self.last_present_time = present_time;
                Some(ScanoutEvent::FrameDisplayed { display_id, seq, present_time_ticks: present_time })
            }
            // Surfaced so the compositor can say what it did with it;
            // it composes one scanout today and ignores a second.
            MsgTag::DisplayConnected => decode_display_connected_event(payload),
            // DisplayDisconnected / DisplayModeChanged / FrameDropped:
            // no driver sends them yet. Drop silently rather than
            // fail loudly.
            _ => None,
        }
    }

    fn request_mode(&mut self, _display_id: u32, _mode: Mode) -> Result<(), ScanoutError> {
        // Limine FB has no mode change. Real backends (virtio-gpu,
        // intel) implement this.
        Err(ScanoutError::ModeRejected)
    }
}

// ============================================================================
// Backend dispatch
// ============================================================================

/// Runtime backend selection, by enum: the no-display state and the one
/// IPC client both scanout drivers speak to. ADR-014's
/// `Box<dyn ScanoutBackend>` would replace it only if a second IPC
/// client is written and the compositor gains a heap allocator; with
/// one wire protocol covering both drivers, it may never need to
/// (ADR-014 § Divergence 2026-12-16).
pub enum Backend {
    Headless(HeadlessBackend),
    Limine(LimineFbBackend),
}

impl ScanoutBackend for Backend {
    fn enumerate_displays(&self) -> &[DisplayInfo] {
        match self {
            Self::Headless(b) => b.enumerate_displays(),
            Self::Limine(b) => b.enumerate_displays(),
        }
    }

    fn attach_scanout(&mut self, display_id: u32) -> Result<ScanoutBuffer, ScanoutError> {
        match self {
            Self::Headless(b) => b.attach_scanout(display_id),
            Self::Limine(b) => b.attach_scanout(display_id),
        }
    }

    fn submit_frame(&mut self, display_id: u32, damage: &[Rect]) -> Result<(), ScanoutError> {
        match self {
            Self::Headless(b) => b.submit_frame(display_id, damage),
            Self::Limine(b) => b.submit_frame(display_id, damage),
        }
    }

    fn handle_scanout_payload(&mut self, payload: &[u8]) -> Option<ScanoutEvent> {
        match self {
            Self::Headless(b) => b.handle_scanout_payload(payload),
            Self::Limine(b) => b.handle_scanout_payload(payload),
        }
    }

    fn request_mode(&mut self, display_id: u32, mode: Mode) -> Result<(), ScanoutError> {
        match self {
            Self::Headless(b) => b.request_mode(display_id, mode),
            Self::Limine(b) => b.request_mode(display_id, mode),
        }
    }
}
