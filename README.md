# Delta-T

**Delta-T** is a serverless, peer-to-peer encrypted file transfer tool, forked from ClockWork.
Two machines talk directly to each other. There is no relay, no account and no rendezvous server.
On the wire, every packet looks like the same random noise.

---

## Features

- **Direct P2P over one UDP port.** Works on a LAN and across the internet:
  - through a port forward,
  - through automatic UPnP-IGD router mapping,
  - or through UDP hole punching when both peers are behind NAT.
- **Sniffer-resistant wire format.** Every datagram is exactly 1280 bytes:
  - a 24-byte nonce followed by XChaCha20-Poly1305 ciphertext;
  - no plaintext headers, magic bytes, lengths or packet types;
  - padding and decoy ("ghost") packets hide file size and traffic pattern.
- **Keys:**
  - The pre-shared passphrase (PSK) is stretched with Argon2id.
  - Each session runs an ephemeral X25519 handshake, giving per-direction keys with forward secrecy.
  - Ed25519 identity keys are optional (stealth profile).
- **Large files.** Streamed with constant memory:
  - zstd compression, skipped automatically for incompressible data;
  - selective-repeat ARQ with SACK;
  - BBR-style congestion control, so it is fast on a LAN and holds up on lossy, high-latency links.
- **Integrity and resume:**
  - End-to-end BLAKE2b-256 file hash.
  - An interrupted transfer resumes from where it stopped: run the same transfer again.
- **Tripwire.** A flood of forged packets or a sustained shift in round-trip time (possible interception) wipes the session keys and aborts. A canary log is written.
- **Profiles:**
  - `default`: LAN or internet.
  - `fast`: fewer decoys.
  - `stealth`: Ed25519, rate-limited jittered pacing, more decoys.
  - `lan`: no STUN/UPnP traffic at all.

---

## Build

Requirements: GCC (>= 9), `libsodium`, `libzstd`, POSIX threads.

### Ubuntu / Debian

```sh
sudo apt install build-essential libsodium-dev libzstd-dev
gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -O2 Delta-T.c -o delta-t -lsodium -lzstd -lm -lpthread
```

### Fedora

```sh
sudo dnf install gcc libsodium-devel libzstd-devel
gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -O2 Delta-T.c -o delta-t -lsodium -lzstd -lm -lpthread
```

### Arch Linux

```sh
sudo pacman -S base-devel libsodium zstd
gcc -std=c11 -D_GNU_SOURCE -Wall -Wextra -O2 Delta-T.c -o delta-t -lsodium -lzstd -lm -lpthread
```

---

## Usage

Run `./delta-t` on both machines and pick **1) Send / Receive a file**.

1. **Receiver** chooses *Receive*. It can generate a PSK; give the PSK to the sender over a secure channel (Signal, in person).
2. The receiver prints its addresses:
   - **LAN**: use this one on the same network.
   - **UPnP**: the router forwarded the port automatically.
   - **STUN**: the receiver's public internet address.
3. **Sender** chooses *Send*, enters the same PSK, the file and the receiver's address.
4. If **both** peers are behind NAT and UPnP is unavailable, the receiver also enters the sender's address when asked. Both sides then punch through at the same time.

Other menu entries:
- *Listen*: receive repeatedly.
- *Self-test*: loopback transfers plus unit tests.
- *Benchmark*: loopback throughput.
- *Contacts*: saved peers.

Command-line options:
- `./delta-t --test`: unit tests.
- `./delta-t --selftest`: unit tests plus loopback transfers.
- `./delta-t --bench`: loopback throughput benchmark.

### Configuration

The optional config file is `~/.config/mpcp/mpcp.conf`, one `key = value` per line. It overrides the profile you pick.

| key | meaning |
|-----|---------|
| `port_base` | local UDP port (default 10000) |
| `nat_mode` | `auto` (STUN + UPnP) or `direct` (LAN only) |
| `rate_limit_kbps` | send-rate cap in KB/s, 0 = unlimited |
| `slow_mode` | jitter the pacing (stealth) |
| `ghost_chunks_enabled`, `ghost_chunk_min`, `ghost_chunk_max` | decoy packets per 1000 data packets |
| `zstd_level` | compression level |
| `tripwire`, `canary_log` | interception tripwire and its log file |
| `auth_mode`, `auth_keydir` | `psk` or `ed25519`, key directory |
| `psk`, `psk_min_entropy` | stored PSK, minimum PSK strength in bits |

Keys from the v2 transport are still accepted and ignored.

### Limits

- If **both** peers are behind symmetric NAT (common on mobile carrier networks), a direct path cannot be punched without a relay. Use a port forward on one side.

---

## License

AGPL-3.0. See `LICENSE` and `NOTICE`.
