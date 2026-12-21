# Delta-T

**Delta-T** is a serverless, peer-to-peer encrypted file transfer tool, forked from ClockWork.
Two machines talk directly to each other. There is no relay, no account and no rendezvous server.
On the wire, every packet looks like the same random noise.

---

## Features

- **Direct P2P over one UDP port, IPv4 and IPv6.** Works on a LAN and across the internet:
  - over IPv6, which needs no NAT traversal at all (gets past carrier-grade NAT);
  - through a port forward,
  - through automatic UPnP-IGD router mapping,
  - or through UDP hole punching when both peers are behind NAT or a firewall.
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
  - A one-time code (PSK), for anyone not yet paired, is stretched with Argon2id. Generated codes are 8 words (64 bits).
- **Large files.** Streamed with constant memory:
  - zstd compression, skipped automatically for incompressible data;
  - selective-repeat ARQ with SACK;
  - BBR-style congestion control, so it is fast on a LAN and holds up on lossy, high-latency links.
- **Integrity and resume:**
  - End-to-end BLAKE2b-256 hash of every file.
  - An interrupted transfer resumes from where it stopped: run the same transfer again.
- **Tripwire.** A flood of forged packets or a sustained shift in round-trip time (possible interception) wipes the session keys and aborts. A canary log is written.
- **Hardening:**
  - One-time and pairing codes are typed hidden.
  - Secrets are kept in locked memory.
  - No core dumps; ptrace by other processes of the same user is blocked.
  - The contacts and log files are private (0600).
- **Easy to drive:**
  - A numbered menu; contacts are picked by number.
  - Files and folders are picked in your desktop's own file chooser window, or in a built-in terminal browser when there is no desktop (SSH, server).
  - Settings are changed from the menu and saved.
  - Received files go to your Downloads folder by default.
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
1  Send a file or folder
2  Receive
3  Contacts & pairing
4  Server mode
5  Inbox & log
6  Settings
7  Self-test & benchmark
q  Quit
```

Every screen takes a number or a letter; `q` goes back.

### Picking files

When you send, press **Enter** to pick a file or **d** to pick a folder. You can also type, paste or drag-and-drop a path.

- **On a desktop** (X11 or Wayland), the system's own file chooser window opens: `zenity` (GNOME and most desktops), `kdialog` (KDE), `yad` or `qarma`, whichever is installed.
- **Without a desktop**, or if none of those is installed, a built-in browser lists the folder in the terminal:
  - folders first, with sizes;
  - type a number to open a folder or choose a file;
  - `0` goes up, `~` goes home, `h` shows hidden files, `.` chooses the current folder, `q` cancels;
  - long folders are split into pages (`Enter`/`n`, `p`).

No shell is involved: Delta-T starts the picker program directly, so it works the same under bash, zsh, fish or anything else. *Settings → File picker* switches to the terminal browser for good.

### 1. Pair with someone you trust (once)

Both run *Contacts & pairing → Pair*.

1. One person picks **Show a pairing code** and gives the code to the other person, face to face or over a secure messenger.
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

**In the menu:**

- **Send:** choose a contact by number (or type an IP or hostname), pick the file, press Enter.
- **Receive:** press Enter to accept from any paired contact (or type one contact's number), confirm the folder, press Enter.

**Paired contacts** need nothing else. **Anyone else** uses a one-time code:

- The receiver presses Enter to make one (8 words) and tells it to the sender, face to face or over a secure messenger.
- The sender types it (it is not shown on screen).
- Either side can make the code; the other one types it.
- If both peers are behind NAT without UPnP, the receiver also types the sender's address.

Received files go to the download folder: `~/Downloads` if it exists, otherwise your home folder. Change it in *Settings*.

**Command line:**

```sh
./delta-t recv
./delta-t send ./photos --to alice
./delta-t send --to alice
./delta-t recv --psk-file psk.txt --out ~/incoming
./delta-t send big.iso --to 203.0.113.7 --psk-file psk.txt
```

`send` without a path opens the file picker. `recv` without `--out` saves into the download folder.

Addresses can be written `203.0.113.7`, `203.0.113.7:10000`, `host.example`, `2001:db8::7` or `[2001:db8::7]:10000`. A name with several addresses (IPv6 and IPv4) is tried on all of them at once; the first that answers is used.

### Finding your address

No website needed. When it starts, Delta-T prints every address the other person could use:
- **LAN**: for the same network.
- **INTERNET (IPv6)**: your machine's own global IPv6 address. There is no NAT, so it works even behind carrier-grade NAT (mobile, some ISPs).
- **INTERNET (UPnP)**: your router's public IPv4 address, with the port forwarded automatically. Only your router is asked.
- **INTERNET (STUN)**: your public IPv4 address as seen by a public STUN server (Google, Cloudflare).
  - They see only your IP and port, the same as a "what is my IP" website.
  - They never see your peer or your files.
  - Turn it off in *Settings → Discovery*, with `stun = off`, `--no-stun` or the `stealth` profile. UPnP still works.

Send the right address to the other person yourself (face to face, a secure messenger). Paired contacts store it once.

Delta-T also warns when the router's own internet address is private (carrier-grade NAT or two routers): then nobody on the internet can reach that IPv4 address, and IPv6 or the other side being reachable is the way through.

### Firewalls

- If **firewalld** or **ufw** is active, Delta-T offers to open the UDP port for the length of the transfer (it asks for your password through `sudo`) and closes it again afterwards, also after Ctrl-C or a kill.
- Without them nothing is asked: a plain iptables/nftables setup usually lets the replies through.
- `--open-firewall` opens the port without asking (firewalld, ufw, else iptables + ip6tables).

### 3. Server mode

`./delta-t serve`, or menu → *Server mode*, runs an always-on endpoint for your paired contacts.

- **Who may connect.** The server needs the contact's identity *and* the address you stored for them. The contact needs your address. A packet from any other address is dropped before any key is tried, and the attempt is logged.
  - For IPv6 contacts the check is on their /64 network, because IPv6 hosts rotate the last part of their address (privacy addresses).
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
- **Reachability.** The server must be reachable:
  - IPv4: a LAN, a port forward or UPnP;
  - IPv6: allow inbound UDP 10000 to the server in the router's IPv6 firewall. No port forward is needed.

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
delta-t send [PATH] --to PEER            file or folder; no PATH = pick one
delta-t recv [--from PEER] [--out DIR]   default: any paired contact, into the download folder
delta-t serve                            server mode
delta-t pair [--invite [--from ADDR] | --join ADDR]
delta-t contacts | id
delta-t inbox [--release N [--into DIR] | --delete N]
delta-t log [--verify] [--tail N]
delta-t --test | --selftest | --bench

Options: --port N  --profile default|fast|stealth|lan  --timeout SECONDS
         --psk-file FILE  --no-stun  --open-firewall
```

### Configuration

*Settings* in the menu covers the common options and saves them to `~/.config/mpcp/mpcp.conf`. The file can also be edited by hand: one `key = value` per line, `#` for comments. The `profile` line is applied first, and the other lines adjust it. `--profile` on the command line replaces the file's profile.

| key | meaning |
|-----|---------|
| `profile` | `default`, `fast`, `stealth` or `lan` |
| `download_dir` | where received files go (default `~/Downloads`, else `~`) |
| `file_picker` | `window` (file chooser window on a desktop, default) or `terminal` |
| `port_base` | local UDP port (default 10000) |
| `nat_mode` | `auto` (STUN + UPnP) or `direct` (LAN only) |
| `rate_limit_kbps` | send-rate cap in KB/s, 0 = unlimited |
| `slow_mode` | jitter the pacing (stealth) |
| `ghost_chunks_enabled`, `ghost_chunk_min`, `ghost_chunk_max` | decoy packets per 1000 data packets |
| `pad_traffic` | Padmé size padding (default on) |
| `stun` | ask public STUN servers for your IPv4 address (default on; off in `stealth`) |
| `zstd_level` | compression level |
| `tripwire`, `canary_log` | interception tripwire and its log file |
| `auth_mode`, `auth_keydir` | `ed25519` = paired contacts only; identity key directory |
| `psk_min_entropy` | minimum one-time code strength in bits (default 60) |
| `server_dir` | server inbox/outbox root (default `~/Delta-T`) |
| `log_file` | transaction log (default `~/.config/mpcp/transfers.log`) |

Other files:
- `~/.config/mpcp/contacts`: contacts and pair secrets, mode 0600.
- `~/.config/mpcp/keys/`: this device's Ed25519 identity.
- One-time codes are never read from the config file. `--psk-file FILE` reads one from the first line of FILE.

### Security notes

- **What a sniffer sees.**
  - Fixed-size random-looking UDP datagrams between two addresses, plus the timing and total volume.
  - It does not see file names, types or exact sizes, and cannot tell handshake, data, acknowledgements and decoys apart.
- **Offline attacks.** Paired sessions have nothing to brute-force offline: the outer key is the 256-bit pair secret. One-time code sessions rely on Argon2id plus a 64-bit generated code.
- **Versions.** Both sides must run the same version (4). An older peer is recognised and reported.
- **Pairing.** Pairing is the one step a man-in-the-middle could target. Comparing the safety code defeats that, so do it.
- **Released files.** Release files only from people you trust, and scan them before opening.

### Limits

- **Symmetric or carrier-grade NAT on both sides (IPv4).** Common on mobile carriers. A direct IPv4 path cannot be punched without a third party. Use IPv6 if both sides have it, otherwise a port forward or UPnP on one side.
- **IPv6 router firewalls.** Most home routers block unsolicited inbound IPv6. For one-off transfers, both sides enter each other's address so both punch. For server mode, allow the port in the router.
- **Changing IP addresses.** Server mode checks the stored address. Store a dynamic-DNS hostname for contacts whose IP changes.

---

## License

AGPL-3.0. See `LICENSE` and `NOTICE`.
