# pq-boringtun

**Hybrid post-quantum WireGuard in Rust.** A research fork of Cloudflare's [boringtun](https://github.com/cloudflare/boringtun) 0.7.0 that adds ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) to the WireGuard handshake alongside X25519, so session keys stay secret even against an attacker who records traffic today and owns a quantum computer later.

> **Research code.** It is tested and benchmarked, but it has not been audited or formally verified. Don't rely on it to protect anything that matters yet.

## Why

WireGuard's handshake ([Noise_IKpsk2](https://noiseprotocol.org/noise.html)) gets every secret from X25519, which Shor's algorithm breaks. Traffic recorded today could be decrypted once a large quantum computer exists ("harvest now, decrypt later"). The symmetric parts (ChaCha20-Poly1305, BLAKE2s) are fine; the key exchange is what needs replacing.

This repository compares two ways to fix it:

- **The PSK slot.** Run an ML-KEM exchange outside WireGuard and put the 32-byte result into WireGuard's existing pre-shared-key slot. Zero changes to the protocol.
- **A hybrid handshake.** Put ML-KEM inside the handshake itself, next to X25519. An attacker then has to break both X25519 and ML-KEM.

## The four configurations

| Configuration | Wire types | Initiation / response | What ML-KEM adds | PQ confidentiality | PQ authentication | Talks to stock WireGuard |
| --- | --- | --- | --- | --- | --- | --- |
| Vanilla | 1 / 2 | 148 / 92 B | Nothing | No | No | Yes |
| PSK slot (`pq-psk-tool`) | 1 / 2 | 148 / 92 B | One out-of-band ML-KEM exchange; its secret becomes the PSK | Only as fresh as the PSK rotation | No | Yes |
| Hybrid, ephemeral | 5 / 6 | 1332 / 1180 B | A fresh ML-KEM-768 key pair per handshake: the key travels in message 1, the ciphertext in message 2 | Yes, per session | No (identity is still X25519) | No |
| Hybrid, static auth | 8 / 9, sent as type-7 segments | 2420 / 2268 B | The ephemeral exchange, plus long-term ML-KEM keys: each side encapsulates to the other's | Yes, per session | Yes, hybrid (X25519 + ML-KEM) | No |

The PQ modes change the wire format, so both peers must run this fork. There is deliberately no fallback to classical WireGuard: a fallback would be a downgrade path.

## Branches

| Branch | What it holds |
| --- | --- |
| [`master`](../../tree/master) | The thesis implementation: the `pq` Cargo feature (hybrid ephemeral handshake, types 5/6), the PSK-slot tool [`pq-psk-tool`](pq-psk-tool), Criterion benchmarks, and the cross-device test scripts for macOS and Raspberry Pi |
| [`pq-mtu-and-static-mlkem-auth`](../../tree/pq-mtu-and-static-mlkem-auth) | Phase 2: static ML-KEM authentication (types 8/9), handshake segmentation for small path MTUs (type 7), an end-to-end MTU test over real UDP, pre-authentication benchmarks and the [phase-2 measurements](../../blob/pq-mtu-and-static-mlkem-auth/docs/measurements/phase2-static-auth.md). This is the version [Helio](https://github.com/mihaicristianfarcas/helio) uses |
| [`thesis`](../../tree/thesis) | LaTeX source of the bachelor's thesis (`thesis/`) and the defence slides (`presentation/`) |
| [`paper`](../../tree/paper) | LaTeX source of the paper (`paper/arxiv/`) and its raw measurement logs (`paper/measurements/`) |
| [`demo`](../../tree/demo) | The live "handshake X-ray" demo from the thesis defence (`demo/`): runs real vanilla, PSK-slot and hybrid handshakes, captures each with `tcpdump`, and sends a file through every tunnel |

`master` does not include phase 2 yet. For static authentication or segmentation, use `pq-mtu-and-static-mlkem-auth`.

## Quick start

You need a recent stable Rust toolchain.

```bash
git clone https://github.com/mihaicristianfarcas/pq-boringtun
cd pq-boringtun

# The CLI with the post-quantum handshake (types 5/6)
cargo build --release -p boringtun-cli --features boringtun/pq

# Tests
cargo test -p boringtun --features pq

# Benchmarks (vanilla, then PQ)
cargo bench -p boringtun --bench handshake_benches
cargo bench -p boringtun --features pq --bench handshake_benches
cargo bench -p boringtun --features pq --bench crypto_benches
```

On `master`, building with `--features pq` makes every handshake the hybrid type 5/6. The CLI is otherwise upstream boringtun: start it with `boringtun-cli <interface>` and configure it with `wg` as usual. Both ends must be built with `pq`.

### The PSK slot, with stock WireGuard

`pq-psk-tool` runs the ML-KEM-768 exchange by hand and writes a WireGuard-ready PSK. It works with any WireGuard implementation.

```bash
# Peer A: make a key pair, send mlkem_ek.b64 to peer B
cargo run -p pq-psk-tool -- keygen

# Peer B: encapsulate to A's key, send mlkem_ct.b64 back to A
cargo run -p pq-psk-tool -- encaps mlkem_ek.b64

# Peer A: decapsulate; both peers now hold the same psk.b64
cargo run -p pq-psk-tool -- decaps mlkem_dk.b64 mlkem_ct.b64

# Both peers
wg set <iface> peer <PUBKEY> preshared-key psk.b64
```

[`pq-psk-tool/psk-exchange.sh`](pq-psk-tool/psk-exchange.sh) automates this, including a local demo (`./psk-exchange.sh demo`).

### Static authentication (branch `pq-mtu-and-static-mlkem-auth`)

```bash
git checkout pq-mtu-and-static-mlkem-auth
cargo test -p boringtun --features pq
cargo test -p boringtun --features pq --test pq_path_mtu    # real UDP path with a hard MTU ceiling
cargo bench -p boringtun --features pq --bench preauth_benches
```

Static authentication is set per peer. As a library:

```rust
use std::sync::Arc;
use boringtun::noise::Tunn;
use boringtun::noise::handshake::{MlKemPublicKey, MlKemStaticSecret};

let my_mlkem = Arc::new(MlKemStaticSecret::from_seed(&my_seed)); // 64-byte FIPS 203 seed (d, z)
let peer_mlkem = MlKemPublicKey::from_bytes(&peer_ek)?;          // peer's 1184-byte encapsulation key

let mut tunn = Tunn::new(my_x25519, peer_x25519, None, Some(25), index, None);
tunn.set_pq_path_mtu(1280)?;                    // first: static auth refuses a path MTU below 1280
tunn.set_pq_static_auth(my_mlkem, peer_mlkem)?; // this peer now uses types 8/9
```

Through the userspace API (the `device` feature), the same branch adds three keys:

- `mlkem_private_key` (device): the 64-byte ML-KEM seed.
- `pq_path_mtu` (device): the path MTU to segment handshakes for. `0` disables segmentation; static auth needs at least `1280`.
- `mlkem_public_key` (peer): the peer's encapsulation key. It is rejected unless the device key is set and the path MTU is `0` or at least `1280`, so a peer can't silently fall back to the weaker mode.

## Wire format

| Type | Message | Size |
| --- | --- | --- |
| 1 / 2 | Classical initiation / response | 148 / 92 B |
| 5 / 6 | Hybrid initiation / response | 1332 / 1180 B |
| 7 | Handshake segment (phase 2) | up to the path MTU |
| 8 / 9 | Static-auth initiation / response (phase 2) | 2420 / 2268 B |

A static-auth initiation puts its authenticating prefix (the ciphertext to the responder's long-term key, the encrypted identity and the timestamp) first. That prefix is 1172 bytes; with 60 bytes of segment overhead and 48 bytes of IPv6 and UDP headers it is exactly 1280. Segment 0 therefore fits any IPv6 path, and the responder authenticates it before buffering the rest.

## Results

Full handshake, both sides in one process, no network (Criterion, 500 samples; [phase-2 measurements](../../blob/pq-mtu-and-static-mlkem-auth/docs/measurements/phase2-static-auth.md)):

| Configuration | Apple M4 Pro | x vanilla | Raspberry Pi 5 | x vanilla |
| --- | --- | --- | --- | --- |
| Vanilla | 154.96 µs | 1.00 | 1.3126 ms | 1.00 |
| PSK slot | 155.65 µs | 1.00 | 1.3128 ms | 1.00 |
| Hybrid, ephemeral (5/6) | 248.26 µs | 1.60 | 1.6485 ms | 1.26 |
| Static auth (8/9) | 366.71 µs | 2.37 | 2.1124 ms | 1.61 |
| Static auth, segmented at MTU 1280 | 391.67 µs | 2.53 | 2.1540 ms | 1.64 |

The cost is in handshake size and a fraction of a millisecond of CPU, not in throughput: after the handshake the data plane is the same ChaCha20-Poly1305 (473.1 vs 469.4 Mbit/s on M4 loopback, overlapping confidence intervals).

## Security notes

- **Hybrid combiner.** ML-KEM's shared secret is mixed into the Noise chaining key next to the X25519 results, and the KEM key and ciphertexts are hashed into the transcript. The session keys stay secret as long as either X25519 or ML-KEM holds.
- **Domain separation.** The PQ transcripts start from their own construction strings, so a PQ message can't be truncated and replayed as a classical one. This closes a downgrade denial-of-service found during development (commit `bf526a1`).
- **KEM binding.** ML-KEM is not MAL-BIND-K-PK, so the static-auth handshake hashes each encapsulation key into the transcript before using a ciphertext made for it.
- **Key hygiene.** ML-KEM decapsulation keys are zeroized after use.
- **What is not post-quantum.** In types 5/6, authentication and identity hiding are still X25519. Types 8/9 add hybrid authentication and post-quantum identity hiding.
- **Not formally verified.** The designs are tested (tampering, replay, ciphertext swaps, downgrades, out-of-order and forged segments), not machine-checked.

## Paper and thesis

- **Thesis:** Mihai-Cristian Farcaș and Sergiu Adrian Darabant, *Hybrid Post-Quantum Key Exchange for WireGuard: Integrating ML-KEM into a Production Rust Userspace Implementation*, bachelor's thesis, Babeș-Bolyai University, Cluj-Napoca, 2026. Source on the [`thesis`](../../tree/thesis) branch.
- **Paper:** Mihai-Cristian Farcaș (Babeș-Bolyai University), same title. Source and measurements on the [`paper`](../../tree/paper) branch.

## Related work

- [Post-Quantum WireGuard](https://eprint.iacr.org/2020/379), Hülsing, Ning, Schwabe, Weber and Zimmermann: a KEM-only WireGuard with post-quantum authentication.
- [Rosenpass](https://rosenpass.eu/): a post-quantum key exchange that feeds WireGuard's PSK slot.
- [Keeping Up with the KEMs](https://eprint.iacr.org/2023/1933), Cremers, Dax and Medinger: the KEM binding properties behind the transcript hashing above.

## License and credits

BSD-3-Clause, like upstream; see [LICENSE.md](LICENSE.md). Built on Cloudflare's boringtun; all credit for the base implementation goes to its authors.

<sub>WireGuard is a registered trademark of Jason A. Donenfeld. This project is not sponsored or endorsed by Jason A. Donenfeld.</sub>
