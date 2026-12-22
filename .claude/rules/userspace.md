---
paths:
  - "user/**"
  - "manifest.toml"
  - "cambios-manifest/**"
  - "cambios-blk-proto/**"
  - "src/syscalls/dispatcher.rs"
  - "src/fs/block_driver_client.rs"
---

# Service endpoints

The assignment of record is the endpoint map in the header of [manifest.toml](../../manifest.toml) ("change endpoints HERE"); it lists every assigned endpoint. What the map does not show:

- **Endpoint 0** is not an endpoint: it is the value a message's `from` carries when its sender has registered none. Nothing registers it, sends to it or reserves it.
- **Four endpoints have the kernel at one end:** policy queries and replies (22, 23), block-driver commands and replies (26, 25). They are the `KernelEndpoint` table in `src/ipc/kernel_endpoint.rs`, and their gates run before the capability pipeline because every manifest row grants send on every endpoint.
- **Which receive a service uses is load-bearing.** A user-facing endpoint receives with `recv_verified`, which accepts only a stamped Principal. A kernel-origin endpoint receives with libsys `recv_kernel` or libipc `poll_kernel`, which accept only the kernel-origin sender.
- **The block driver** is virtio-blk in the `default` profile and nvme in the bare-metal profiles; the seam both serve is `cambios-blk-proto`.
- **Endpoint 30, the input consumer,** is the compositor in the GUI profiles and the shell in `headless`. The manifest's two `shell` entries with disjoint `profile` tags pick the owner.
