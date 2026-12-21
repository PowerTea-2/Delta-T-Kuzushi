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
- **Contacts and pairing.**
  - Pair once with a short one-time code.
  - After that, the two devices know each other's Ed25519 identity and share a 256-bit pair secret.
  - Transfers between paired contacts need no passphrase.
- **Server mode.**
  - An always-on inbox/outbox that only accepts paired contacts, and only from their stored address.
  - Every file it accepts is quarantined (locked, mode 000) until you release it.
- **Transaction log.**
  - Every send, receive, pairing, release and refused attempt is recorded.
  - The log is hash-chained, so an edited or deleted line is detected.
- **Files and folders.**
  - A folder is sent as one stream.
  - On arrival it is unpacked safely: no symlinks, no `..`, no absolute paths, no executable bits.
- **Sniffer-resistant wire format.** Every datagram is exactly 1280 bytes:
  - a 24-byte nonce followed by XChaCha20-Poly1305 ciphertext;
  - no plaintext headers, magic bytes, lengths or packet types, not even during the handshake;
  - decoy ("ghost") packets hide the traffic pattern;
  - Padmé padding hides the exact file size.
- **Keys:**
  - Each session runs an ephemeral X25519 handshake, giving per-direction keys with forward secrecy.
  - Session keys are ratcheted forward every 30 seconds.
  - Between paired contacts, the pair secret is mixed into every session key. Recorded traffic stays safe even if X25519 is broken later.
  - A one-time PSK, for anyone not yet paired, is stretched with Argon2id. Generated PSKs are 8 words (64 bits).
- **Large files.** Streamed with constant memory:
  - zstd compression, skipped automatically for incompressible data;
  - selective-repeat ARQ with SACK;
  - BBR-style congestion control, so it is fast on a LAN and holds up on lossy, high-latency links.
- **Integrity and resume:**
  - End-to-end BLAKE2b-256 hash of every file.
  - An interrupted transfer resumes from where it stopped: run the same transfer again.
- **Tripwire.** A flood of forged packets or a sustained shift in round-trip time (possible interception) wipes the session keys and aborts. A canary log is written.
- **Hardening:**
  - The PSK and pairing code are typed hidden.
  - Secrets are kept in locked memory.
  - No core dumps; ptrace by other processes of the same user is blocked.
  - The contacts and log files are private (0600).
- **Profiles:**
  - `default`: LAN or internet.
  - `fast`: fewer decoys, no size padding.
  - `stealth`: paired contacts only, rate-limited jittered pacing, more decoys.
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

Run `./delta-t` for the menu:

```
1  Send / Receive
2  Contacts & pairing
3  Server mode
4  Inbox & log
5  Self-test
6  Benchmark
```

### 1. Pair with someone you trust (once)

Both run *Contacts & pairing → Pair*.

1. One person picks **Show a pairing code** and gives the code to the other person, in person or over Signal.
2. The other person picks **Enter the code** and types it, with the first person's address.
3. Both screens show a **safety code**. Check they match: if they do, nobody sat in between.
4. Each side names the contact and stores its address. A dynamic-DNS hostname works if the IP changes.

From the command line:

```sh
./delta-t pair --invite
./delta-t pair --join 203.0.113.7
```

If both of you are behind NAT without UPnP, the inviter also gives the joiner's address (`--invite --from ADDR`), so both sides punch through at once.

### 2. Send and receive

- **Paired contact:** the sender sends to the contact's alias. The receiver accepts from any paired contact, or from one alias. No passphrase is needed.
- **Anyone else:** use a one-time PSK.
  - The receiver can generate one; share it over a secure channel.
  - The sender enters it and the receiver's address.
  - If both peers are behind NAT without UPnP, the receiver also enters the sender's address.

```sh
./delta-t recv --out ~/Downloads
./delta-t send ./photos --to alice
./delta-t recv --psk-file psk.txt --out .
./delta-t send big.iso --to 203.0.113.7 --psk-file psk.txt
```

The receiver prints its addresses:
- **LAN**: use this one on the same network.
- **UPnP**: the router forwarded the port automatically.
- **STUN**: the public internet address.

### 3. Server mode

`./delta-t serve`, or menu → *Server mode*, runs an always-on endpoint for your paired contacts.

- **Who may connect.** The server needs the contact's identity *and* the address you stored for them. The contact needs your address. A packet from any other address is dropped before any key is tried, and the attempt is logged.
- **A contact sends to you.** The file lands in `~/Delta-T/inbox/<alias>/` as `<name>.quarantine`:
  - mode 000: not readable, not executable;
  - folders stay packed;
  - it is never opened or unpacked automatically.
- **Releasing a file.** Use *Inbox & log* or `./delta-t inbox --release N`:
  - files are moved to `~/Delta-T/released/<alias>/` with mode 0600, never executable;
  - folders are unpacked there with the same safe extraction.
- **A contact fetches from you.** Put files or folders in `~/Delta-T/outbox/<alias>/`.
  - When that contact runs `recv --from <server alias>`, it gets the oldest item.
  - The item then moves to `outbox/<alias>/sent/`.
  - An empty outbox answers "nothing queued".
- **Reachability.** The server must be reachable: a LAN, a port forward or UPnP.

### 4. Log

`~/.config/mpcp/transfers.log` gets one line per event: time, event, contact, address, identity, file name, size, BLAKE2b hash, status. Each line also carries a chain value.

```sh
./delta-t log --tail 50
./delta-t log --verify
```

`--verify` exits 3 if any line was changed or removed.

### Command-line reference

```
delta-t                                  interactive menu
delta-t send PATH --to PEER              file or folder
delta-t recv [--from PEER] [--out DIR]   default: from any paired contact
delta-t serve                            server mode
delta-t pair [--invite [--from ADDR] | --join ADDR]
delta-t contacts | id
delta-t inbox [--release N [--into DIR] | --delete N]
delta-t log [--verify] [--tail N]
delta-t --test | --selftest | --bench

Options: --port N  --profile default|fast|stealth|lan  --timeout SECONDS
         --psk-file FILE  --open-firewall
```

### Configuration

The optional config file is `~/.config/mpcp/mpcp.conf`, one `key = value` per line. It overrides the profile you pick.

| key | meaning |
|-----|---------|
| `port_base` | local UDP port (default 10000) |
| `nat_mode` | `auto` (STUN + UPnP) or `direct` (LAN only) |
| `rate_limit_kbps` | send-rate cap in KB/s, 0 = unlimited |
| `slow_mode` | jitter the pacing (stealth) |
| `ghost_chunks_enabled`, `ghost_chunk_min`, `ghost_chunk_max` | decoy packets per 1000 data packets |
| `pad_traffic` | Padmé size padding (default on) |
| `zstd_level` | compression level |
| `tripwire`, `canary_log` | interception tripwire and its log file |
| `auth_mode`, `auth_keydir` | `ed25519` = paired contacts only; identity key directory |
| `psk_min_entropy` | minimum one-time PSK strength in bits (default 60) |
| `server_dir` | server inbox/outbox root (default `~/Delta-T`) |
| `log_file` | transaction log (default `~/.config/mpcp/transfers.log`) |

Other files:
- `~/.config/mpcp/contacts`: contacts and pair secrets, mode 0600.
- `~/.config/mpcp/keys/`: this device's Ed25519 identity.
- PSKs are never read from the config file.

### Security notes

- **What a sniffer sees.**
  - Fixed-size random-looking UDP datagrams between two addresses, plus the timing and total volume.
  - It does not see file names, types or exact sizes, and cannot tell handshake, data, acknowledgements and decoys apart.
- **Offline attacks.** Paired sessions have nothing to brute-force offline: the outer key is the 256-bit pair secret. One-time PSK sessions rely on Argon2id plus a 64-bit generated PSK.
- **Pairing.** Pairing is the one step a man-in-the-middle could target. Comparing the safety code defeats that, so do it.
- **Released files.** Release files only from people you trust, and scan them before opening.

### Limits

- **Symmetric NAT on both sides.** Common on mobile carriers. A direct path cannot be punched without a third party: use a port forward or UPnP on one side.
- **Changing IP addresses.** Server mode checks the stored address. Store a dynamic-DNS hostname for contacts whose IP changes.
- **IPv4 only.**

---

## License

AGPL-3.0. See `LICENSE` and `NOTICE`.
