---
paths:
  - "user/compositor/**"
  - "user/scanout-virtio-gpu/**"
  - "user/scanout-limine/**"
  - "user/libgui/**"
  - "user/libgui-proto/**"
  - "user/hello-window/**"
  - "user/terminal-window/**"
  - "user/libinput-proto/**"
  - "user/virtio-input/**"
---

# Graphics, GUI client library and input

The decisions are [ADR-011](../../docs/adr/011-graphics-architecture-and-scaling.md) (graphics architecture), [ADR-014](../../docs/adr/014-compositor-scanout-driver-protocol.md) (compositor and scanout protocol) and [ADR-012](../../docs/adr/012-input-architecture-and-device-classes.md) (input). Channel transport is [ADR-005](../../docs/adr/005-ipc-primitives-control-and-bulk.md). Endpoint numbers are in the header of [manifest.toml](../../manifest.toml).

The wire formats are code, and these files are authoritative for them: [user/libscanout/src/lib.rs](../../user/libscanout/src/lib.rs) (compositor and scanout driver), [user/libgui-proto/src/lib.rs](../../user/libgui-proto/src/lib.rs) (client and compositor, with the authority model), [user/libinput-proto/src/lib.rs](../../user/libinput-proto/src/lib.rs) (input events). `user/hello-window/` is the canonical client.

## What a change here keeps

- **`scanout-virtio-gpu` is the default driver; `scanout-limine` is the fallback.**
- **Pairing comes before the cluster.** A scanout driver joins only on `JoinCluster` from the compositor it paired with. The shape is interim (ADR-027 § Divergence 3), and `make run-quiet` requires the driver's `[ClusterJoin]` line.
- **libgui is an in-process library, and v0 is drawing primitives only** (ADR-011). Drawing needs no kernel syscalls: it is CPU writes into the attached surface channel.
- **`TileGrid::hit_test` is not built.** Don't add it without a consumer; [user/libgui/src/tile_grid.rs](../../user/libgui/src/tile_grid.rs) says where it would go.
- **`signature_block` in the input event format is reserved from day one** so ADR-012 Input-5 (signed events) lands without a format revision; keep it in every change to the format.
- **The Input Hub is not built.** Revisit when: a second input consumer appears, or signed-carrier input hardware does.
