# pinnace-core

The shared Rust core of the Pinnace protocol, version 1 (`#![forbid(unsafe_code)]`). It holds the transport every host
and client runs: frames, P-256 device keys, TLS 1.3 pinning (with `mlkem768` hybrid post-quantum key exchange), the two
carriers (TLS over a byte stream, and QUIC), `PathGroup` multi-path racing and live migration, ICE for connecting
directly through NATs, the `version = 0` signed remote update bootstrap stream, and the embedded userspace Tailscale /
Headscale node. What a frame carries (control messages, input, blobs, video headers, receiver reports, pairing) is
encoded by `codec` in the binding crate `ffi/`, so every app, on every platform, speaks the protocol through the same
code; the carriers only peek at a pointer event's buttons and a video packet's sequence.

The spec is `../Protocol/v1.md`. Where this crate and the spec disagree, the spec wins.

## Modules

- `wire`: preamble (including `version = 0` update streams), frame header and decoder, datagrams, timer constants. The
  decoder knows which end it reads from, holds each channel to its own length, and joins a video packet the stream
  carrier sent in parts.
- `identity`: P-256 device keys and self-signed certificates.
- `tls`: TLS 1.3 configs that accept peers by key and require `pinnace/1`, with the hybrid post-quantum key exchange
  in `mlkem768`.
- `tailnet`: the embedded userspace Tailscale / Headscale node (`ts2021` control, DERP, disco active probing, peer
  relay, WireGuard) with zero system VPN or TUN dependencies.
- `transport`: `Connection` over either carrier, `PathGroup` (confirming, ranking and migrating across saved addresses,
  ICE pairs and Tailnet peers without dropping the session), ICE `IceAgent`, and the host `Listener` on port 5988. A
  connection knows which end its peer is, answers pings, and enforces shorter liveness deadlines once a session begins.

## Running the tests

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo test
cargo clippy --all-targets
```

- Unit tests live beside each module.
- `src/transport/tests.rs` runs both carriers, `PathGroup` migration, and `version = 0` update streams over loopback
  sockets with real TLS and pinned keys.
- `tests/vectors.rs` checks frames and device keys against the shared vectors in `../Protocol/vectors/v1.json`, and
  `ffi/tests/vectors.rs` checks the rest of the file against the codec. The file is required: the tests fail if it is
  missing.

## Bindings

The apps call this crate through UniFFI via the proc-macro interface in `ffi/` (crate `pinnace-ffi`, a member of this
workspace), keeping `pinnace-core` free of FFI boilerplate. It exposes `Identity`, the host's `Listener` (including
`next_update`), a client's `PathGroup` (including `connect` and `update`), `IceAgent`, `Tailnet` and `TailnetLogin`,
and `Connection`, with frames crossing as a `Frame` record of channel and payload bytes. Its `codec` module turns those
bytes into typed messages and back: each message or payload writes itself with its `encode` method, and
`decode_request`, `decode_response` and their counterparts read control messages, input events, blobs, video packet
headers (each app inspects NAL units in place, `../Protocol/v1.md` section 7), receiver reports and tunnel steps. It
also says which phases a request may be sent in (`phases`), and computes pairing codes / passkey commitments. Messages
follow the spec's deterministic CBOR profile in `codec/cbor.rs`; `ffi/uniffi.toml` maps domain scalars to idiomatic
Swift types (`Int`, `CGRect`). Transport errors map to a flat `PinnaceError`; decoders reject anything outside the
spec, and encoding is infallible. Async futures run on an internal tokio runtime entered around each poll so any
foreign executor (such as Swift Concurrency) can await them directly. `ffi/tests/bindings.rs` exercises the bindings
from plain OS threads without an ambient tokio runtime.

For the Apple apps, `ffi/build-apple.sh` builds a universal macOS (`arm64` + `x86_64`), iOS (`arm64`) and iOS Simulator
(`arm64`) static library into `../Packages/PinnaceCore/pinnace_ffiFFI.xcframework` alongside the generated Swift
bindings. Both are gitignored build outputs: run `ffi/build-apple.sh` after modifying `Core/` and before the first
Xcode build of a fresh checkout.
